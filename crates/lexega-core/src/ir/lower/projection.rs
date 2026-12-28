// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A select list: its items, blocks, generators and `OUTPUT` clauses.

use super::*;
use crate::ast::{
    AstExpr, AstObjectRef, AstOutputClause, AstProjectionKind, AstTableNameKind, AstTableRef,
    ProjectionItemKind,
};
use crate::context::node_metadata::{IdentKey, TableRef};
use crate::dialect::SelectListGenerators;
use crate::ir::column::{ColumnId, ColumnName, ColumnOrigin, WrittenColumn};
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    DmlOutput, GeneratedColumn, Ordinality, ProjectExpr, ProjectItem, ProjectStar, RelPlan,
    ResolvedFunc, StarExclude, StarQualifier, StarRename, StarReplace,
};
use crate::ir::scalar::ScalarExpr;
use crate::ir::slice_span;
use crate::ir::strict::OpaqueReason;
use crate::lexer::Span;

/// The session's own schema of temporary tables, by the name the dialect in
/// force gives it (PostgreSQL's `pg_temp`).
fn temporaries_schema() -> Option<&'static str> {
    let dialect = crate::ir::normalize::dialect_in_force();
    dialect.syntax_meaning().temporary_tables.session_schema()
}

impl<'src> LowerCtx<'src> {
    /// The table `tr` reads by name ([`Self::table_ref_of_name`]); `None`
    /// for a source read under no name.
    pub(super) fn lower_table_ref(&self, tr: &AstTableRef) -> Option<TableRef> {
        read_name(tr).map(|name| self.known_on_path(self.table_ref_of_name(name)))
    }

    /// A T-SQL `OUTPUT` clause: the table its `INTO` puts the rows in, a
    /// session table where it names a temporary table or a table variable,
    /// and the columns of it they go into: those the `INTO` lists, else the
    /// table's first ones, where they are known.
    pub(super) fn lower_output_clause(
        &mut self,
        o: &AstOutputClause,
        statement: crate::ast::NodeId,
        written: Vec<(IdentKey, ColumnId)>,
        versions: RowVersions,
    ) -> Result<DmlOutput, LowerError> {
        let into_target = o.into.as_ref().map(|into| {
            self.note_session_table(&into.target);
            self.table_ref_of_name(&into.target)
        });
        // The list's items, read as a `RETURNING` list's are: `deleted.`
        // names the row before the statement, `inserted.` the row after it.
        let items = match o.items.is_empty() {
            true => Vec::new(),
            false => {
                let names = VersionNames {
                    stored: IdentKey::new_as("deleted", crate::dialect::NameKind::TableAlias),
                    written: IdentKey::new_as("inserted", crate::dialect::NameKind::TableAlias),
                };
                self.lower_returned_items(&o.items, o.span, names, statement, written, versions)?
                    .items
            }
        };
        let mut output = DmlOutput {
            items,
            into_target,
            into_columns: Vec::new(),
            to_caller: o.to_caller.is_some(),
            span: o.span,
        };
        if let (Some(into), Some(target)) = (&o.into, &output.into_target) {
            let node = into.target.node_id;
            let listed = self.declared_insert_columns(&into.columns, into.columns_span, None);
            let listed = self.in_column_list_of(target, None, node, |ctx| {
                let names = ctx.declared_column_names(&listed);
                let columns =
                    ctx.bind_declared_target_columns(&listed, &names, statement, into.span);
                ctx.note_declared_of_target(&listed, &columns, node);
                columns
            });
            let columns = match listed.is_empty() {
                false => listed,
                true => {
                    let width = width_of(&output.positional_columns());
                    self.catalogued_written_columns(target, node, statement, into.span, width)
                        .map(|(columns, _)| columns)
                        .unwrap_or_default()
                }
            };
            self.record_written_column_tags(node, target);
            self.target_written.remove(&node);
            output.into_columns = columns;
        }
        Ok(output)
    }

    /// [`Self::lower_target_name`] for the relation a statement makes,
    /// `temporary` or not: a temporary one is in the session's own schema of
    /// them, where the dialect has one.
    pub(super) fn lower_made_name(
        &mut self,
        name: &AstObjectRef,
        temporary: bool,
        fallback_span: Span,
    ) -> Result<TableRef, LowerError> {
        let made = self.lower_target_name(Some(name), fallback_span)?;
        Ok(match temporaries_schema().filter(|_| temporary) {
            Some(schema) => TableRef {
                db: None,
                schema: Some(schema.to_string()),
                ..made
            },
            None => made,
        })
    }

    /// The session's own schema of temporary tables (PostgreSQL's
    /// `pg_temp`), where `tref`, a name of `scope` written with no database
    /// or schema, names a temporary table an earlier statement made there,
    /// on every path to here: such a name reaches it before any schema the
    /// session's path gives.
    fn session_temporary_schema(
        &self,
        tref: &TableRef,
        scope: crate::ir::ddl_plan::NameScope,
    ) -> Option<&'static str> {
        use crate::ir::ddl_plan::NameScope;
        let schema = temporaries_schema()?;
        let of_the_path = match scope {
            NameScope::Catalog => true,
            // Found in a place of its own, whatever the path.
            NameScope::Session | NameScope::Temporary => false,
        };
        (of_the_path
            && tref.db.is_none()
            && tref.schema.is_none()
            && self.relations.temporary(tref, &self.session))
        .then_some(schema)
    }

    /// The table `name` names, with the session's defaults for the parts
    /// it omits. A stage, or a rowset function's call, is its reference as
    /// written. A name written with no database or schema that names the
    /// session's temporary table is in the session's schema of them
    /// ([`Self::session_temporary_schema`]).
    pub(super) fn table_ref_of_name(&self, name: &AstObjectRef) -> TableRef {
        use crate::context::node_metadata::UnknownName;
        let raw = slice_span(self.source, name.span).unwrap_or("");
        // An earlier statement's result in a flow (`FROM $1`).
        if name.name_kind == AstTableNameKind::StatementResult {
            if let Ok(position) = raw.trim().trim_start_matches('$').parse::<u32>() {
                let mut tref = TableRef::new(raw.trim().to_string());
                tref.span = Some(name.span);
                tref.unknown = Some(UnknownName::StatementResult { position });
                return tref;
            }
        }
        // A stage named by its parts is those parts, read as no table.
        let stage = match name.name_kind {
            AstTableNameKind::Stage if name.parts.is_some() => Some(UnknownName::Stage),
            AstTableNameKind::TableStage => Some(UnknownName::TableStage),
            AstTableNameKind::Stage | AstTableNameKind::Rowset | AstTableNameKind::UserStage => {
                let mut tref = TableRef::new(raw.to_string());
                tref.span = Some(name.span);
                tref.unknown = match name.name_kind {
                    AstTableNameKind::Stage => Some(UnknownName::Stage),
                    AstTableNameKind::UserStage => Some(UnknownName::UserStage),
                    AstTableNameKind::Rowset
                    | AstTableNameKind::Catalog
                    | AstTableNameKind::LocalTemp
                    | AstTableNameKind::GlobalTemp
                    | AstTableNameKind::TableVariable
                    | AstTableNameKind::Templated
                    | AstTableNameKind::Location
                    | AstTableNameKind::TableStage
                    | AstTableNameKind::StatementResult => None,
                };
                return tref;
            }
            // The files at a location written as a string.
            AstTableNameKind::Location => {
                let path =
                    crate::ir::span_extract::extract_string_literal_value(name.span, self.source)
                        .unwrap_or_else(|| raw.to_string());
                return TableRef::location(path, name.span);
            }
            AstTableNameKind::Catalog
            | AstTableNameKind::LocalTemp
            | AstTableNameKind::GlobalTemp
            | AstTableNameKind::TableVariable
            | AstTableNameKind::Templated
            | AstTableNameKind::StatementResult => None,
        };
        if stage.is_none() {
            // A name the statement computes when it runs is no name of the
            // session's or the catalog's.
            if crate::ir::utils::names_at_run_time(self.source, name) {
                return TableRef::named_when_run(raw.to_string(), name.span);
            }
            // The files at a path, read as a table: no table of the catalog,
            // and no part from the session.
            if let Some((format, path)) = crate::ir::utils::file_path_table(raw) {
                return TableRef::file_path(format, path, name.span);
            }
        }

        // Decompose the qualified name into (db, schema, name) parts.
        //
        // When the parser preserved per-identifier-token spans on
        // `tr.name.parts` (the common case for plain `db.schema.table`
        // forms), iterate those: each part span covers exactly one
        // identifier token and is by construction trivia-free, so
        // a `/* comment */` between dotted parts cannot reach the
        // identifier text. Falls back to `slice_span` + dot-splitting
        // the merged `name.span` only for the structureless
        // `AstObjectRef` shapes (IDENTIFIER(...), table-valued function
        // calls, etc.) — see `AstObjectRef::parts` for the full
        // enumeration. A part a template writes some of is its text as
        // written (`t_{{ s }}`).
        // Each part is the component text, or `None` for an omitted slot
        // (T-SQL `master..tbl`). An empty string from the raw-split
        // fallback is likewise treated as an omitted component.
        let split_parts: Vec<Option<String>> = match &name.parts {
            Some(parts) => parts
                .iter()
                .map(|opt| {
                    opt.as_ref().map(|part| {
                        slice_span(self.source, part.span())
                            .unwrap_or("")
                            .to_string()
                    })
                })
                .collect(),
            None => match crate::ir::utils::written_name_parts(self.source, name) {
                // `IDENTIFIER('…')`: the parts its string writes.
                Some((db, schema, table)) => [db, schema, Some(table)]
                    .into_iter()
                    .flatten()
                    .map(Some)
                    .collect(),
                None => split_object_ref(raw)
                    .into_iter()
                    .map(|s| if s.is_empty() { None } else { Some(s) })
                    .collect(),
            },
        };
        let split_parts = crate::ir::utils::relation_written_parts(split_parts);
        let mut tref = match split_parts.as_slice() {
            [Some(name)] => TableRef::new(name.clone()),
            [schema, Some(name)] => {
                let mut t = TableRef::new(name.clone());
                if let Some(schema) = schema {
                    t = t.with_schema(schema.clone());
                }
                t
            }
            [db, schema, Some(name)] => {
                let mut t = TableRef::new(name.clone());
                if let Some(schema) = schema {
                    t = t.with_schema(schema.clone());
                }
                t.db = db.clone();
                t
            }
            // T-SQL four-part name: server.database.schema.object (a
            // linked-server / distributed-query reference). Where the dialect
            // names no server so, the first two parts are the database's
            // path (BigQuery's `project.region-us`).
            [first, db, schema, Some(name)] => {
                let mut t = TableRef::new(name.clone());
                if let Some(schema) = schema {
                    t = t.with_schema(schema.clone());
                }
                if crate::ir::normalize::dialect_in_force().four_part_names_name_a_server() {
                    t.db = db.clone();
                    t.server = first.clone();
                } else {
                    t.db = match (first, db) {
                        (Some(first), Some(db)) => Some(format!("{first}.{db}")),
                        (first, db) => first.clone().or_else(|| db.clone()),
                    };
                }
                t
            }
            _ => TableRef::new(raw.to_string()),
        };

        // A T-SQL temporary table is in the dialect's namespace for them,
        // and a table variable is the session's own: no part of either
        // comes from the session.
        let scope = crate::ir::ddl_plan::NameScope::of(name.name_kind);
        match self.session_temporary_schema(&tref, scope) {
            Some(schema) => tref.schema = Some(schema.to_string()),
            None => tref.place_in(scope, &self.session),
        }
        if stage.is_some() {
            tref.unknown = stage;
        }

        tref.span = Some(name.span);
        tref
    }

    // ── Projection ──────────────────────────────────────────────────────

    /// The select list's items, which of them a position names, the
    /// generators its items call, and where the items each item of the
    /// list lowered to begin.
    /// `input` is the block's FROM, lowered.
    pub(super) fn lower_projection(
        &mut self,
        block: &SelectBlock<'_>,
        input: &RelPlan,
    ) -> Result<LoweredProjection, LowerError> {
        let projection = match block.projection {
            BlockProjection::Written(projection) => projection,
            BlockProjection::Items(items) => {
                let items = items.iter().map(BlockItem::Written);
                return self.lower_block_items(block.node_id, items, &[], input);
            }
            BlockProjection::Star(star) => {
                let items = std::iter::once(BlockItem::Star(star));
                return self.lower_block_items(block.node_id, items, &[], input);
            }
            BlockProjection::Extend { star, items } => {
                let items = std::iter::once(BlockItem::Star(star))
                    .chain(items.iter().map(BlockItem::Written));
                return self.lower_block_items(block.node_id, items, &[], input);
            }
            BlockProjection::Aggregate { keys, items } => {
                let keys = match keys {
                    AggregateKeys::Items(keys) => keys,
                    AggregateKeys::Grouping => &[],
                };
                let items = keys
                    .iter()
                    .map(BlockItem::Key)
                    .chain(items.iter().map(BlockItem::Aggregate));
                return self.lower_block_items(block.node_id, items, &[], input);
            }
        };
        // Redshift projection-level trailing `EXCLUDE (cols)` clause. Folded
        // into the star's exclude set (before expansion) so analysis treats
        // `SELECT *, x EXCLUDE (c)` identically to the star-attached
        // `SELECT * EXCLUDE (c)`. Empty when no trailing clause is present.
        let proj_exclude = self.lower_star_exclude(projection.exclude.as_deref());
        match &projection.kind {
            AstProjectionKind::Star(star) => {
                // Top-level `SELECT *` / `SELECT t.*`. Lower to a
                // `ProjectItem::Star` preserving the qualifier +
                // modifier bag; when `from_scope` has resolved
                // source columns, additionally emit one
                // `ProjectItem::Expr` per enumerated column so
                // downstream analyses (lineage, output_schema,
                // GROUP BY ALL) see concrete per-column producers.
                let mut lowered = self.lower_top_star(star)?;
                lowered.exclude.extend(proj_exclude.iter().cloned());
                let items = self.expand_star_items(lowered, projection.node_id, projection.span);
                self.record_star_passage(block.node_id, &items, 0);
                let ordinals = Ordinals::of(&items);
                Ok((items, ordinals, Vec::new(), vec![0]))
            }
            AstProjectionKind::Columns(items) => {
                let items = items.iter().map(|item| BlockItem::Written(item));
                self.lower_block_items(block.node_id, items, &proj_exclude, input)
            }
        }
    }

    /// [`Self::lower_projection`] of a list of `items`, the select list of
    /// the block `node_id` over `input`; `proj_exclude` is left out of
    /// every star.
    pub(super) fn lower_block_items<'i>(
        &mut self,
        node_id: crate::ast::NodeId,
        items: impl Iterator<Item = BlockItem<'i>>,
        proj_exclude: &[StarExclude],
        input: &RelPlan,
    ) -> Result<LoweredProjection, LowerError> {
        // Build the alias map incrementally so item N+1 can
        // resolve a lateral SELECT-list alias defined by item
        // ≤N. Snowflake / BigQuery permit forward-only lateral
        // aliases inside the projection (e.g. `MAX(x) AS m,
        // m + 1 AS n`); without this incremental threading the
        // later reference falls into `lower_column_ref`'s
        // allocate-on-first-use fallback and registers a
        // synthetic orphan in `self.bindings`, which then
        // shadows the real alias for any downstream HAVING /
        // WHERE / QUALIFY / ORDER BY reference to the same
        // name. First-name-wins matches `AliasMap::from_projection`.
        let mut out = Vec::new();
        let mut starts = Vec::new();
        let mut running_aliases = AliasMap::default();
        let mut generators = Vec::new();
        // Where the items of the last star lowered begin.
        let mut star_start = 0;
        // Where the dialect runs them in lockstep, every
        // set-returning call of an item is taken as a generator
        // where it is lowered.
        let lockstep = crate::ir::normalize::dialect_in_force()
            .select_list_generators()
            .in_lockstep();
        if lockstep {
            self.generator_sinks.push(Vec::new());
        }
        let lowered_items = (|| {
            for item in items {
                let taken = self.generator_sinks.last().map_or(0, Vec::len);
                let mut lowered = self.lower_block_item(
                    item,
                    Some(&running_aliases),
                    proj_exclude,
                    &mut generators,
                    input,
                )?;
                self.write_taken_calls(&mut lowered, taken);
                running_aliases.add(&lowered);
                if let Some(ProjectItem::Star(_)) = lowered.last() {
                    star_start = out.len();
                }
                starts.push(out.len());
                out.extend(lowered);
            }
            Ok(())
        })();
        if lockstep {
            let taken = self.generator_sinks.pop().unwrap_or_default();
            generators.extend(taken.into_iter().map(|(generator, _)| generator));
        }
        lowered_items?;
        self.record_star_passage(node_id, &out, star_start);
        let ordinals = Ordinals::of(&out);
        Ok((out, ordinals, generators, starts))
    }

    /// One item of a select list over `input`, lowered: a written item, a
    /// star a pipe operator implies, or a key or aggregate of a pipe
    /// `AGGREGATE`.
    pub(super) fn lower_block_item(
        &mut self,
        item: BlockItem<'_>,
        aliases: Option<&AliasMap>,
        proj_exclude: &[StarExclude],
        generators: &mut Vec<SelectGenerator>,
        input: &RelPlan,
    ) -> Result<Vec<ProjectItem>, LowerError> {
        match item {
            BlockItem::Written(item) => match &item.kind {
                ProjectionItemKind::JinjaBlock(block) => Err(LowerError::opaque(
                    block.span,
                    OpaqueReason::UnresolvedJinja { macro_name: None },
                )),
                ProjectionItemKind::SelectItem(select_item) => self.lower_select_item(
                    ItemView::of(select_item),
                    aliases,
                    proj_exclude,
                    generators,
                ),
            },
            BlockItem::Star(star) => {
                let mut lowered = self.implied_star(star)?;
                lowered.exclude.extend(proj_exclude.iter().cloned());
                Ok(self.expand_star_items(lowered, star.node_id, star.span))
            }
            BlockItem::Key(item) => match self.key_position(&item.expr)? {
                // An integer key is the input's column at that position.
                Some(index) => {
                    let span = item.expr.span();
                    self.statement_facts.positions.push(span);
                    let column = self.input_column_at(input, index, span);
                    let named = self
                        .allocator
                        .bindings()
                        .get(column)
                        .map(|binding| binding.display_name.clone());
                    let read = ScalarExpr::Column { column, span };
                    Ok(self.select_item_of(ItemView::of_aggregate(item), read, generators, named))
                }
                None => self.lower_select_item(
                    ItemView::of_aggregate(item),
                    aliases,
                    proj_exclude,
                    generators,
                ),
            },
            BlockItem::Aggregate(item) => self.lower_select_item(
                ItemView::of_aggregate(item),
                aliases,
                proj_exclude,
                generators,
            ),
        }
    }

    /// The position (from 0) a `key` written as an integer alone names
    /// ([`Self::group_by_ordinal`]); `None` for any other key.
    pub(super) fn key_position(&self, key: &AstExpr) -> Result<Option<usize>, LowerError> {
        Ok(self
            .group_by_ordinal(&super::group::written_key(key))?
            .map(|(position, _)| position - 1))
    }

    /// The column at position `index` (from 0) of the current block's
    /// input, `input`, read at `span`: of its only source, the column `$n`
    /// reads ([`Self::column_at_position`]); of several, the column the
    /// input places there. No particular column where the position is
    /// past what the plan knows of the input's order.
    pub(super) fn input_column_at(
        &mut self,
        input: &RelPlan,
        index: usize,
        span: Span,
    ) -> ColumnId {
        let placed = match self.from_source_order.as_slice() {
            [source] => self.column_at_position(*source, index, span),
            [] | [_, _, ..] => input.positional_columns().at(index).column(),
        };
        placed.unwrap_or_else(|| {
            let position = u32::try_from(index).unwrap_or(u32::MAX);
            self.alloc_unattributed(None, WrittenColumn::Position(position), span, false)
        })
    }

    /// The star a pipe operator implies, unexpanded: every column, less
    /// those `DROP` names, with those `SET` assigns replaced and those
    /// `RENAME` renames renamed.
    pub(super) fn implied_star(
        &mut self,
        star: ImpliedStar<'_>,
    ) -> Result<ProjectStar, LowerError> {
        let mut exclude = Vec::new();
        let mut replace = Vec::new();
        let mut rename = Vec::new();
        match star.modifier {
            StarModifier::None => {}
            StarModifier::Exclude(columns) => {
                exclude = columns
                    .iter()
                    .map(|column| StarExclude {
                        name: self.column_at(column.span),
                        span: column.span,
                    })
                    .collect();
            }
            StarModifier::Replace(assignments) => {
                for assignment in assignments {
                    let expr = self.lower_expr(&assignment.value, None)?;
                    let span = assigned_column_span(assignment);
                    replace.push(StarReplace {
                        column: self.column_at(span),
                        expr,
                        span,
                    });
                }
            }
            StarModifier::Rename(items) => {
                rename = items
                    .iter()
                    .map(|item| StarRename {
                        from: self.column_at(item.from.span),
                        to: self.column_at(item.to.span),
                        from_span: item.from.span,
                        to_span: item.to.span,
                    })
                    .collect();
            }
        }
        Ok(ProjectStar {
            qualifier: StarQualifier::Unqualified,
            exclude,
            replace,
            rename,
            ilike: None,
            top_level_pure: false,
            enumerated: Vec::new(),
            itemized: Vec::new(),
            complete: false,
            unordered: 0,
            unplaced: 0,
            produced: 0,
            listed: Vec::new(),
            span: star.span,
        })
    }

    /// One select item, `item`, lowered: a star it is, the columns of a
    /// generator it calls, or its expression under its output.
    pub(super) fn lower_select_item(
        &mut self,
        item: ItemView<'_>,
        aliases: Option<&AliasMap>,
        proj_exclude: &[StarExclude],
        generators: &mut Vec<SelectGenerator>,
    ) -> Result<Vec<ProjectItem>, LowerError> {
        // `*` / `t.*` / `expr.*` may appear inline in a
        // mixed projection list (e.g. `SELECT a, t.*, b
        // FROM …`). Detect these before normal scalar
        // lowering so they produce a `ProjectItem::Star`
        // rather than passing through the `AstExpr` arms
        // that would otherwise error with
        // `ScalarShape::Star`.
        if let Some(mut star) = self.lower_inline_star(item.expr, item.span, aliases)? {
            // Fold the projection-level trailing EXCLUDE into this
            // star before expansion (Redshift `SELECT *, x EXCLUDE (c)`).
            star.exclude.extend(proj_exclude.iter().cloned());
            return Ok(self.expand_star_items(star, item.node_id, item.span));
        }
        let expr = self.lower_expr(item.expr, aliases)?;
        Ok(self.select_item_of(item, expr, generators, None))
    }

    /// The items of the select item `item`, its expression lowered to
    /// `expr`: the columns of a generator it calls, or its expression under
    /// its output, named by its alias, else `unaliased`, else its text.
    pub(super) fn select_item_of(
        &mut self,
        item: ItemView<'_>,
        expr: ScalarExpr,
        generators: &mut Vec<SelectGenerator>,
        unaliased: Option<ColumnName>,
    ) -> Vec<ProjectItem> {
        if let Some(columns) = self.select_generator_columns(item, &expr) {
            return self.project_generator(item, expr, columns, generators);
        }
        // The alias may be written as a string (`AS 'x'`).
        let alias_name = item.alias.and_then(crate::ast::AstSelectAlias::name);
        let alias = alias_name.map(|a| {
            IdentKey::from_normalized(crate::ir::normalize::normalize_string_name(
                slice_span(self.source, a.span).unwrap_or(""),
                crate::ir::normalize::dialect_in_force().as_ref(),
            ))
        });
        // display_name: user-visible alias if present; else the
        // source text of the projection expression so analyses
        // can recover the original identifier / call shape.
        let (display_name, named_by_text) = match (alias.as_ref(), unaliased) {
            (Some(alias), _) => (ColumnName::Folded(alias.clone()), None),
            (None, Some(name)) => (name, None),
            (None, None) => {
                let dialect = crate::ir::normalize::dialect_in_force();
                let name = item_name(item.expr, self.source, dialect.as_ref());
                (self.unaliased_name(&name), name.text_at())
            }
        };
        let output = self.allocator.fresh(
            ColumnOrigin::Computed {
                producing_node: item.node_id,
                expr_span: item.expr.span(),
            },
            display_name,
        );
        if let Some(span) = named_by_text {
            self.allocator.name_text_at(output, span);
        }
        // When the projection wraps a direct `Column(id)` ref with
        // an explicit alias, stamp the alias onto the referenced
        // binding (Computed-origin only — see
        // `BindingTable::stamp_alias_if_computed`). This is the
        // structural anchor that lets cross-side analyses (diff
        // aggregate pairing) recover the user's SQL name without
        // re-walking enclosing projections.
        if let (Some(alias_key), ScalarExpr::Column { column, .. }) = (alias.as_ref(), &expr) {
            self.allocator
                .stamp_alias_if_computed(*column, alias_key.clone());
        }
        vec![ProjectItem::Expr(ProjectExpr {
            generated: Vec::new(),
            output,
            expr,
            alias,
            alias_span: alias_name.map(|a| a.span),
            span: item.span,
        })]
    }

    /// The columns a select item's generator yields, where the dialect
    /// runs a select-list generator as a lateral source and `expr` calls a
    /// function that yields rows: the item's alias list, else its one
    /// alias, else the catalog's names where they are every column, else
    /// unnamed. A written list names every column: Spark refuses one of
    /// another length. `None` where the item is no such generator.
    pub(super) fn select_generator_columns(
        &self,
        item: ItemView<'_>,
        expr: &ScalarExpr,
    ) -> Option<GeneratorColumns> {
        // Lockstep generators are taken where their calls are lowered.
        match crate::ir::normalize::dialect_in_force().select_list_generators() {
            SelectListGenerators::Computed | SelectListGenerators::RowsFrom => return None,
            SelectListGenerators::LateralView => {}
        }
        let ScalarExpr::FuncCall {
            func: ResolvedFunc::Resolved { id, .. },
            ..
        } = expr
        else {
            return None;
        };
        if !self
            .catalog
            .signature(*id)
            .is_some_and(|signature| signature.generates_rows)
        {
            return None;
        }
        let written = |span: Span| {
            (
                self.column_at(span),
                slice_span(self.source, span).unwrap_or("").to_string(),
                Some(span),
            )
        };
        match item.alias {
            Some(crate::ast::AstSelectAlias::List(list)) => {
                return Some(GeneratorColumns::Named(
                    list.columns.iter().map(|c| written(c.span)).collect(),
                ));
            }
            Some(
                crate::ast::AstSelectAlias::Bare(name)
                | crate::ast::AstSelectAlias::As { name, .. }
                | crate::ast::AstSelectAlias::First { name, .. },
            ) => {
                return Some(GeneratorColumns::Named(vec![written(name.ident().span)]));
            }
            None => {}
        }
        Some(
            match self.catalog.yielded_columns(*id).filter(|c| c.complete) {
                Some(catalogued) => GeneratorColumns::Named(
                    catalogued
                        .names
                        .iter()
                        .map(|name| {
                            (
                                IdentKey::new_as(name, NameKind::Column),
                                name.to_string(),
                                None,
                            )
                        })
                        .collect(),
                ),
                None => GeneratorColumns::Unnamed,
            },
        )
    }

    /// The generators a select list or a `ROWS FROM` calls, run in
    /// lockstep: one alone is its `TableFunction`; several a `Lockstep` of
    /// theirs, at a node of its own. Where `ordinality` (where `WITH
    /// ORDINALITY` is written), the result numbers its rows. `None` where
    /// there are none; else the source, the span the generators cover and
    /// its row number's column, where it is numbered.
    pub(super) fn lockstep_generators(
        &mut self,
        generators: Vec<SelectGenerator>,
        ordinality: Option<Span>,
    ) -> Option<(RelPlan, Span, Option<ColumnId>)> {
        let covered = generators
            .iter()
            .map(|generator| generator.span)
            .reduce(merge_spans)?;
        if let [one] = generators.as_slice() {
            let node = one.node;
            // A column of the function no name reaches.
            let numbered = ordinality.map(|span| {
                let number = self.allocator.fresh(
                    ColumnOrigin::Table {
                        table_node: node,
                        column: WrittenColumn::Name("ordinality".to_string()),
                        span,
                    },
                    IdentKey::new_as("ordinality", NameKind::Column),
                );
                Ordinality {
                    output: self.columns.insert_unnamed(node, number),
                    span,
                }
            });
            let function = generators
                .into_iter()
                .next()
                .map(|generator| generator_function(generator, numbered))?;
            return Some((function, covered, numbered.map(|number| number.output)));
        }
        let node_id = self.synthetic_nodes.next();
        let numbered = ordinality.map(|span| Ordinality {
            output: self.allocator.fresh(
                ColumnOrigin::Computed {
                    producing_node: node_id,
                    expr_span: span,
                },
                IdentKey::new_as("ordinality", NameKind::Column),
            ),
            span,
        });
        let lockstep = RelPlan::Lockstep {
            functions: generators
                .into_iter()
                .map(|generator| generator_function(generator, None))
                .collect(),
            ordinality: numbered,
            hints: Vec::new(),
            node_id,
            span: covered,
        };
        Some((lockstep, covered, numbered.map(|number| number.output)))
    }

    /// The items of a select item calling a generator, which `generators`
    /// takes as a lateral source of the block: one per column it yields,
    /// reading that column of the generator; where its columns are not
    /// named, a star over the generator.
    pub(super) fn project_generator(
        &mut self,
        item: ItemView<'_>,
        call: ScalarExpr,
        columns: GeneratorColumns,
        generators: &mut Vec<SelectGenerator>,
    ) -> Vec<ProjectItem> {
        let node = item.node_id;
        let columns = match columns {
            GeneratorColumns::Named(columns) => columns,
            GeneratorColumns::Unnamed => {
                generators.push(SelectGenerator {
                    call,
                    node,
                    span: item.span,
                    level: 0,
                });
                return vec![ProjectItem::Star(ProjectStar {
                    qualifier: StarQualifier::Source(node),
                    exclude: Vec::new(),
                    replace: Vec::new(),
                    rename: Vec::new(),
                    ilike: None,
                    top_level_pure: false,
                    enumerated: Vec::new(),
                    itemized: Vec::new(),
                    complete: false,
                    unordered: 0,
                    unplaced: 0,
                    produced: 0,
                    listed: Vec::new(),
                    span: item.span,
                })];
            }
        };
        self.function_columns.insert(
            node,
            FunctionColumns {
                named: columns
                    .iter()
                    .map(|(key, written, _)| (key.clone(), written.clone()))
                    .collect(),
                catalogued: &[],
                value_alias: None,
                ordinality: None,
                complete: true,
            },
        );
        let items = columns
            .into_iter()
            .map(|(key, written, alias_span)| {
                let at = alias_span.unwrap_or(item.expr.span());
                let column = self.alloc_table_col(node, &written, at);
                let output = self.allocator.fresh(
                    ColumnOrigin::Computed {
                        producing_node: node,
                        expr_span: item.expr.span(),
                    },
                    key.clone(),
                );
                ProjectItem::Expr(ProjectExpr {
                    generated: vec![GeneratedColumn {
                        column,
                        generator: node,
                    }],
                    output,
                    expr: ScalarExpr::Column { column, span: at },
                    alias: Some(key),
                    alias_span,
                    span: item.span,
                })
            })
            .collect();
        generators.push(SelectGenerator {
            call,
            node,
            span: item.span,
            level: 0,
        });
        items
    }
}
