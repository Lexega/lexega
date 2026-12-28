// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Where a write lands: DML CTEs, the target name, the columns written, and
//! writes through a CTE.

use super::*;
use crate::ast::{AstExpr, AstObjectRef, AstStmt, AstTableRef, AstWithClause, CteItem};
use crate::context::node_metadata::{IdentKey, TableRef};
use crate::dialect::{CteWriteTarget, WriteTargetSource};
use crate::error::ExpectInvariant;
use crate::ir::catalog_context::TagRef;
use crate::ir::column::{ColumnId, ColumnName, ColumnOrigin};
use crate::ir::invalid_input::InvalidInputKind;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    AssignedValue, CteBinding, DmlTop, JoinKind, JoinMerges, RelPlan, SortKey, WrittenPart,
};
use crate::ir::scalar::{Lit, ScalarExpr};
use crate::ir::slice_span;
use crate::ir::span_extract::extract_table_ref_from_object_span;
use crate::ir::strict::{DmlShapeCategory, OpaqueReason};
use crate::lexer::Span;
use std::collections::HashMap;

impl<'src> LowerCtx<'src> {
    // ── DML helpers ────────────────────────────────────────────────────

    /// Lower a writable-CTE `WITH` clause wrapped around an INSERT /
    /// UPDATE / DELETE / MERGE body. Mirrors
    /// [`Self::lower_select_with_ctes`] but takes a closure producing
    /// the body plan so each DML kind can reuse the scope-management
    /// path without duplicating CTE-binding logic.
    pub(super) fn lower_dml_with_ctes<F>(
        &mut self,
        with_clause: &AstWithClause,
        outer_span: Span,
        outer_node: crate::ast::NodeId,
        body: F,
    ) -> Result<RelPlan, LowerError>
    where
        F: FnOnce(&mut Self) -> Result<RelPlan, LowerError>,
    {
        let ctes = with_clause.ctes.iter().map(|item| match item {
            CteItem::JinjaBlock(blk) => Err(LowerError::opaque(
                blk.span,
                OpaqueReason::UnresolvedJinja { macro_name: None },
            )),
            CteItem::Cte(cte) => Ok(CteParts::of(cte)),
        });
        let xml_namespaces = self.xml_namespaces_of(with_clause);
        self.lower_in_cte_scope(
            ctes,
            xml_namespaces,
            with_clause.recursive_span.is_some(),
            outer_span,
            outer_node,
            body,
        )
    }

    /// `body` lowered with `ctes` in scope, each by its name, as a
    /// `WithScope` over it.
    pub(super) fn lower_in_cte_scope<'c, F>(
        &mut self,
        ctes: impl IntoIterator<Item = Result<CteParts<'c>, LowerError>>,
        xml_namespaces: Vec<crate::ir::plan::XmlNamespace>,
        recursive: bool,
        outer_span: Span,
        outer_node: crate::ast::NodeId,
        body: F,
    ) -> Result<RelPlan, LowerError>
    where
        F: FnOnce(&mut Self) -> Result<RelPlan, LowerError>,
    {
        self.cte_scopes.push(HashMap::new());

        let result: Result<RelPlan, LowerError> = (|| {
            let mut bindings: Vec<CteBinding> = Vec::new();
            for cte in ctes {
                let cte = cte?;
                // Per-binding scope; see `lower_select_with_ctes` for the
                // ScopeId-uniqueness rationale.
                let scope = self.alloc_scope();
                let binding = self.lower_cte(cte, scope, recursive)?;
                let name_key = self.ident_at(cte.name.span, crate::dialect::NameKind::TableAlias);
                let declared_column_names = binding
                    .declared_columns
                    .as_ref()
                    .map(|d| d.iter().cloned().map(ColumnName::Folded).collect())
                    .unwrap_or_default();
                let body_column_names: Vec<ColumnName> = binding
                    .output_columns
                    .iter()
                    .map(|id| {
                        self.allocator
                            .bindings()
                            .get(*id)
                            .map(|b| b.display_name.clone())
                            .unwrap_or_default()
                    })
                    .collect();
                let rows_of = self.cte_rows_of(&binding);
                let renamed = self.renamed_slots(&binding);
                self.cte_scopes
                    .last_mut()
                    .expect_invariant("cte_scopes frame pushed above")
                    .insert(
                        name_key,
                        CteScopeEntry {
                            scope,
                            arity: binding.output_columns.len(),
                            placed: crate::ir::pairing::placed_slots(&binding),
                            renamed,
                            lists_every_column: binding_lists_every_column(&binding),
                            unplaced_body: binding_leaves_columns_unplaced(&binding),
                            declared_column_names,
                            body_column_names,
                            rows_of,
                        },
                    );
                bindings.push(binding);
            }
            let inner = body(self)?;
            Ok(RelPlan::WithScope {
                ctes: bindings,
                body: Box::new(inner),
                recursive,
                xml_namespaces,
                node_id: outer_node,
                span: outer_span,
                hints: Vec::new(),
            })
        })();

        self.cte_scopes.pop();
        result
    }

    /// Lower a FROM-like list of AstTableRef into an optional
    /// left-folded `Cross`-joined plan, each item on its own table
    /// reference's node id. Used by UPDATE (the tables listed before
    /// `SET`, `FROM …`) and DELETE (`USING …`). Returns [`None`] when
    /// the list is empty.
    pub(super) fn lower_dml_from_list<'t>(
        &mut self,
        mut list: impl Iterator<Item = &'t AstTableRef>,
    ) -> Result<Option<Box<RelPlan>>, LowerError> {
        let Some(first) = list.next() else {
            return Ok(None);
        };
        let mut plan =
            self.lower_table_ref_with_joins(first, first.node_id, false, ChainSide::FromItem)?;
        for next in list {
            let node_id = next.node_id;
            let right =
                self.lower_table_ref_with_joins(next, node_id, false, ChainSide::FromItem)?;
            let span = merge_spans(plan.span(), right.span());
            let clause_span = right.span();
            plan = RelPlan::Join {
                left: Box::new(plan),
                right: Box::new(right),
                kind: JoinKind::Cross,
                on: None,
                match_condition: None,
                using: Vec::new(),
                merges: JoinMerges::none(),
                natural: false,
                directed: false,
                lateral: false,
                origin: crate::ir::JoinOrigin::Comma,
                node_id,
                span,
                clause_span,
                hints: Vec::new(),
                written: None,
            };
        }
        Ok(Some(Box::new(plan)))
    }

    /// The cap on the rows an `UPDATE` or a `DELETE` writes: T-SQL's `TOP
    /// (n) [PERCENT]`, else MySQL's trailing `LIMIT n` with the `ORDER BY`
    /// before it, whose keys read the target's row.
    pub(super) fn lower_write_cap(
        &mut self,
        top: Option<&crate::ast::AstTop>,
        order_by: Option<&crate::ast::AstOrderBy>,
        limit: Option<&AstExpr>,
        limit_keyword: Option<Span>,
    ) -> Result<Option<DmlTop>, LowerError> {
        if let Some(top) = top {
            return self.lower_dml_top(top).map(Some);
        }
        let Some(limit) = limit else {
            return Ok(None);
        };
        let count = self.lower_row_count(limit)?;
        let span = limit_keyword.map_or(count.span(), |keyword| merge_spans(keyword, count.span()));
        let order_by = match order_by {
            Some(order_by) => {
                self.push_no_agg_frame();
                self.push_no_window_frame();
                let keys = self.with_target_row(TargetRow::AfterSources, |ctx| {
                    order_by
                        .items
                        .iter()
                        .map(|item| {
                            let expr = ctx.lower_expr(&item.expr, None)?;
                            Ok(ctx.sort_key(item, expr))
                        })
                        .collect::<Result<Vec<SortKey>, LowerError>>()
                });
                self.pop_no_window_frame();
                self.pop_no_agg_frame();
                keys?
            }
            None => Vec::new(),
        };
        Ok(Some(DmlTop {
            count,
            percent: false,
            span,
            order_by,
        }))
    }

    pub(super) fn lower_dml_top(&mut self, top: &crate::ast::AstTop) -> Result<DmlTop, LowerError> {
        let count = self.lower_row_count(&top.expr)?;
        Ok(DmlTop {
            count,
            percent: top.percent_span.is_some(),
            span: top.span,
            order_by: Vec::new(),
        })
    }

    /// `table`, a name a query or a write of a module's body or a view's query
    /// leaves without a schema, in the one of those it is looked for in that
    /// the run knows it in.
    pub(super) fn known_on_path(&self, table: TableRef) -> TableRef {
        if table.is_unknown() || self.session.making.is_none() {
            return table;
        }
        let found = self
            .relations
            .found_on_path(self.catalog_index, &table, &self.session)
            .and_then(|found| found.schema)
            .filter(|schema| self.session.names_schema(schema));
        match found {
            Some(schema) => TableRef {
                schema: Some(schema),
                ..table
            },
            None => table,
        }
    }

    /// Build a [`TableRef`] from a target-table span (the shape most
    /// DML statements expose on the AST).
    ///
    /// Delegates to [`extract_table_ref_from_object_span`] — the
    /// canonical token-aware extractor —
    /// rather than re-implementing byte-level slicing. Re-slicing the
    /// raw span text and splitting on `.` would pick up alias text,
    /// trailing trivia, and `/* ... */` comments that the parser
    /// includes inside `target_table_span` (e.g. for MERGE/INSERT/
    /// DELETE), corrupting `TableRef.name`. The extractor does
    /// proper tokenization, skips alias/keyword/punctuation tokens,
    /// and applies the same session defaults.
    pub(super) fn lower_table_ref_from_span_or_none(
        &self,
        span_opt: Option<Span>,
        fallback_span: Span,
    ) -> Result<TableRef, LowerError> {
        let span = match span_opt {
            Some(s) => s,
            None => {
                return Err(LowerError::invalid(
                    fallback_span,
                    InvalidInputKind::Dml(DmlShapeCategory::DmlWithoutTargetTable),
                ));
            }
        };
        match extract_table_ref_from_object_span(span, self.source, &self.session) {
            Some(tref) => Ok(tref),
            None => Err(LowerError::invalid(
                fallback_span,
                InvalidInputKind::Dml(DmlShapeCategory::DmlWithoutTargetTable),
            )),
        }
    }

    /// The table a written or created `target` names: the parser's parts or
    /// those the string of `IDENTIFIER('…')` writes
    /// ([`Self::table_ref_of_name`]), a name computed when the statement
    /// runs, or, for a target that is not one dotted name (`{{ … }}`, a
    /// shape the parser left unread), its text.
    pub(super) fn lower_target_name(
        &self,
        target: Option<&AstObjectRef>,
        fallback_span: Span,
    ) -> Result<TableRef, LowerError> {
        match target {
            Some(target)
                if target.parts.is_some()
                    || !names_a_catalog_object(target.name_kind)
                    || crate::ir::utils::written_name_parts(self.source, target).is_some()
                    || crate::ir::utils::names_at_run_time(self.source, target) =>
            {
                Ok(self.table_ref_of_name(target))
            }
            Some(target) => {
                self.lower_table_ref_from_span_or_none(Some(target.span), fallback_span)
            }
            None => self.lower_table_ref_from_span_or_none(None, fallback_span),
        }
    }

    /// Record `name` among the statement's session tables where it names a
    /// temporary table or a table variable.
    pub(super) fn note_session_table(&mut self, name: &AstObjectRef) {
        if names_a_session_table(name.name_kind) {
            self.statement_facts.session_tables.push(name.span);
        }
    }

    /// [`Self::lower_target_name`] for the DML target `target_node`,
    /// recording a target the catalog is never asked for.
    pub(super) fn lower_dml_target(
        &mut self,
        target: Option<&AstObjectRef>,
        target_node: crate::ast::NodeId,
        fallback_span: Span,
    ) -> Result<TableRef, LowerError> {
        let why = target.and_then(|t| {
            uncatalogued_name(
                t.name_kind,
                crate::ir::utils::names_at_run_time(self.source, t),
            )
        });
        if let Some(why) = why {
            self.uncatalogued_sources.insert(target_node, why);
        }
        if let Some(target) = target {
            self.note_session_table(target);
        }
        self.lower_target_name(target, fallback_span)
            .map(|table| self.known_on_path(table))
    }

    /// The name, as written, of the column the target `expr` of an assignment
    /// or of a column list writes: the name its reference ends in
    /// ([`assigned_reference`]), or the column's where it writes a field of
    /// one. `None` for a target that is no column reference.
    pub(super) fn written_column_name(&self, expr: &AstExpr) -> Option<String> {
        let column_ref = assigned_reference(expr)?.column_ref;
        Some(self.field_written_column(column_ref).unwrap_or_else(|| {
            slice_span(self.source, column_ref.name.span)
                .unwrap_or("")
                .to_string()
        }))
    }

    /// Allocate the [`ColumnId`] an assignment target writes, with the
    /// name it writes ([`Self::written_column_name`]). A target that is no
    /// column reference writes a column of no name. `span` is the
    /// assignment's.
    pub(super) fn bind_assignment_column(
        &mut self,
        expr: &AstExpr,
        span: Span,
    ) -> Result<(IdentKey, ColumnId), LowerError> {
        let written = self.written_column_name(expr).unwrap_or_default();
        let key = IdentKey::new_as(&written, NameKind::Column);
        let id = self.alloc_synthetic(span, ColumnName::Written(written));
        Ok((key, id))
    }

    /// Notes `column`, which the assignment target `reference` writes
    /// under `name`, as a column of the DML target `target_node` where
    /// the reference names one: a bare name, or one qualified by a name
    /// the target, or the source that is its row, is read under. A
    /// variable, a field of a column and a target that is no column
    /// reference name none.
    pub(super) fn note_target_written(
        &mut self,
        reference: &AstExpr,
        column: ColumnId,
        name: IdentKey,
        target_node: crate::ast::NodeId,
    ) {
        if self.names_target_column(reference, target_node) {
            self.note_written_by_name(target_node, column, name.clone());
            self.note_written_of_target(target_node, column, name);
        }
    }

    /// Whether the written column reference `reference` names a column of
    /// the DML target `target_node`: a bare name, or one qualified by a
    /// name the target, or the source that is its row, is read under, or a
    /// field of one of its columns ([`Self::field_written_column`]). A
    /// variable and a target that is no column reference name none.
    pub(super) fn names_target_column(
        &self,
        reference: &AstExpr,
        target_node: crate::ast::NodeId,
    ) -> bool {
        let Some(AssignedReference { column_ref, .. }) = assigned_reference(reference) else {
            return false;
        };
        match (&column_ref.name.kind, &column_ref.qualifier) {
            (crate::ast::AstIdentifierKind::Variable, _) => false,
            (
                crate::ast::AstIdentifierKind::Name | crate::ast::AstIdentifierKind::Default,
                None,
            ) => true,
            (
                crate::ast::AstIdentifierKind::Name | crate::ast::AstIdentifierKind::Default,
                Some(qualifier),
            ) => {
                let read_under = self.qualifier_alias(qualifier.span);
                match self.qualified_source(&read_under) {
                    Some((depth, node)) => {
                        depth == 0
                            && (node == target_node || Some(node) == self.target_row_source())
                    }
                    None => match crate::ir::normalize::dialect_in_force().columns_hold_fields() {
                        true => self.field_written_column(column_ref).is_some(),
                        // A server may compare the target's name without case.
                        false => self.dml_targets.iter().any(|target| {
                            target.node == target_node
                                && target
                                    .name
                                    .as_str()
                                    .eq_ignore_ascii_case(read_under.as_str())
                        }),
                    },
                }
            }
        }
    }

    /// The column an assignment target that writes a field of one names,
    /// where its qualifier is no source in scope: `col.field…`, or
    /// `alias.col.field…` where the first part names the target or the
    /// source that is its row.
    pub(super) fn field_written_column(
        &self,
        column_ref: &crate::ast::AstColumnRef,
    ) -> Option<String> {
        self.written_field_path(column_ref)
            .map(|(column, _)| column)
    }

    /// The column a reference that writes a field of one names, and the
    /// path below it (`o.shipping.city`: `shipping`, `[city]`); `None`
    /// where the reference is no field of a column.
    pub(super) fn written_field_path(
        &self,
        column_ref: &crate::ast::AstColumnRef,
    ) -> Option<(String, Vec<String>)> {
        if !crate::ir::normalize::dialect_in_force().columns_hold_fields() {
            return None;
        }
        let qualifier = column_ref.qualifier.as_ref()?;
        if self
            .qualified_source(&self.qualifier_alias(qualifier.span))
            .is_some()
        {
            return None;
        }
        // The qualifier's parts, read as `qualifier_alias` reads its last.
        let parts = split_object_ref(slice_span(self.source, qualifier.span)?);
        let names_target = |part: &str| {
            self.qualified_source(&IdentKey::new_as(part, NameKind::TableAlias))
                .is_some_and(|(depth, node)| {
                    depth == 0
                        && (self.dml_targets.iter().any(|target| target.node == node)
                            || Some(node) == self.target_row_source())
                })
        };
        let field = slice_span(self.source, column_ref.name.span)?.to_string();
        let path = |below: &[String]| below.iter().cloned().chain([field.clone()]).collect();
        match parts.as_slice() {
            [first, column, below @ ..] if names_target(first) => {
                Some((column.clone(), path(below)))
            }
            [column, below @ ..] if !column.is_empty() => Some((column.clone(), path(below))),
            [..] => None,
        }
    }

    /// The part of its column the assignment `a` sets through `reference`:
    /// a T-SQL mutator's slice or method, a field path, else the whole.
    pub(super) fn written_part(
        &self,
        a: &crate::ast::AstSetAssignment,
        reference: &AstExpr,
    ) -> WrittenPart {
        if a.equals_span.is_none() {
            // `col.Method(…)`, or a call whose name is `col.Method`: the
            // method is the name's last part.
            let method = if let AstExpr::MethodCall {
                method_name_span, ..
            } = a.value.as_ref()
            {
                slice_span(self.source, *method_name_span).map(str::to_string)
            } else if let AstExpr::FunctionCall { func_name, .. } = a.value.as_ref() {
                slice_span(self.source, func_name.span)
                    .and_then(|name| split_object_ref(name).pop())
            } else {
                None
            };
            if let Some(method) = method {
                return match method.eq_ignore_ascii_case("WRITE") {
                    true => WrittenPart::Slice,
                    false => WrittenPart::Method(method),
                };
            }
        }
        let Some(written) = assigned_reference(reference) else {
            return WrittenPart::Whole;
        };
        let path = self.written_field_path(written.column_ref);
        let mut path = path.map(|(_, path)| path).unwrap_or_default();
        path.extend(written.fields.iter().filter_map(|field| {
            let field = slice_span(self.source, *field)?;
            let named = crate::ir::span_extract::string_literal_value(field);
            Some(named.unwrap_or_else(|| field.to_string()))
        }));
        match path.is_empty() {
            true => WrittenPart::Whole,
            false => WrittenPart::Field(path),
        }
    }

    /// Notes `column`, which an `UPDATE` assignment, a `MERGE` branch or an
    /// upsert's update action writes under `name`, as a column of the
    /// source `node`, whose row it writes: the catalog's tags of the column
    /// are recorded where that source is seeded
    /// ([`Self::record_written_column_tags`]).
    pub(super) fn note_written_by_name(
        &mut self,
        node: crate::ast::NodeId,
        column: ColumnId,
        name: IdentKey,
    ) {
        self.written_by_name
            .entry(node)
            .or_default()
            .push((column, name));
    }

    /// Record, for each column noted as written by name of the source
    /// `node` ([`Self::note_written_by_name`]), the tags the catalog
    /// attaches to that column of `table` and to `table` itself. No-op
    /// where nothing is written of `node` or the catalog does not resolve
    /// `table`; a column the catalog lists `table` without is no column
    /// written and has no record.
    pub(super) fn record_written_column_tags(
        &mut self,
        node: crate::ast::NodeId,
        table: &TableRef,
    ) {
        let Some(written) = self.written_by_name.remove(&node) else {
            return;
        };
        let Some(catalog_table) = self.source_table(node, table) else {
            return;
        };
        let columns_known = self.columns_known(catalog_table);
        let tag_ref = |tag: &crate::catalog::CatalogTag| TagRef {
            qualified_name: tag.qualified_name(),
            value: tag.tag_value.clone(),
        };
        let by_name: HashMap<IdentKey, &[crate::catalog::CatalogTag]> = catalog_table
            .columns
            .iter()
            .map(|column| {
                (
                    IdentKey::new_as(&column.name.name, NameKind::Column),
                    column.tags.as_slice(),
                )
            })
            .collect();
        for (column, name) in written {
            let declared = by_name.get(&name).copied();
            if declared.is_none() && columns_known {
                continue;
            }
            let tags = declared
                .unwrap_or_default()
                .iter()
                .chain(&catalog_table.tags)
                .map(tag_ref)
                .collect();
            self.catalog_ctx.insert_written_column_tags(column, tags);
        }
    }

    /// Notes `column`, written under `name`, as a column of the DML
    /// target `target_node`: it is checked against the target's catalog
    /// columns as a read of the target's column is.
    pub(super) fn note_written_of_target(
        &mut self,
        target_node: crate::ast::NodeId,
        column: ColumnId,
        name: IdentKey,
    ) {
        self.target_written
            .entry(target_node)
            .or_default()
            .push((column, name));
    }

    /// The FROM source that is the row of the DML target named in the
    /// current block, where the statement names its target by one.
    pub(super) fn target_row_source(&self) -> Option<crate::ast::NodeId> {
        let level = self.outer_alias_frames.len();
        let sources = self.sources_in_scope();
        match self.target_among(level, TargetRow::AfterSources, &self.from_aliases, sources) {
            TargetIn::Source(source) => Some(source),
            TargetIn::Absent | TargetIn::Beside(_) => None,
        }
    }

    /// Whether `target`, the reference a write names its target by, is one
    /// unqualified name of a CTE in scope that the dialect writes through.
    pub(super) fn names_cte_written_through(&self, target: &AstTableRef) -> bool {
        target.alias.is_none()
            && read_name(target).is_some_and(|name| self.cte_written_through(name).is_some())
    }

    /// The CTE in scope that `name`, one unqualified name a write names its
    /// target by, names, where the dialect writes through one.
    pub(super) fn cte_written_through(&self, name: &AstObjectRef) -> Option<&CteScopeEntry> {
        match self.meaning.cte_write_target {
            CteWriteTarget::WritesThroughCte => {}
            CteWriteTarget::NotStated => return None,
        }
        let [Some(part)] = name.parts.as_deref()? else {
            return None;
        };
        self.lookup_cte(&self.ident_at(part.span(), crate::dialect::NameKind::TableAlias))
    }

    /// `target`, the table a write whose target is written `name` writes;
    /// where `name` is a CTE the dialect writes through, the one table its
    /// rows are, the DML target of `node` named so.
    pub(super) fn target_through_cte(
        &mut self,
        target: TableRef,
        name: Option<&AstObjectRef>,
        node: crate::ast::NodeId,
    ) -> TableRef {
        let table = name
            .and_then(|name| self.cte_written_through(name))
            .and_then(|cte| cte.rows_of.clone());
        match table {
            Some(table) => {
                self.retarget_dml(node, &table);
                table
            }
            None => target,
        }
    }

    /// The table a write's target is written through: the one table the
    /// query that is the target's row reads (`target_row` among the sources
    /// `from` joins, a derived table or a CTE the dialect writes through),
    /// else, where `target` names such a CTE beside them, the CTE's. `None`
    /// where the target is a table, or the query's rows are no one table's.
    pub(super) fn table_written_through(
        &self,
        from: Option<&RelPlan>,
        target_row: Option<crate::ast::NodeId>,
        through_cte: bool,
        target: &AstTableRef,
    ) -> Option<TableRef> {
        let row = from
            .zip(target_row)
            .and_then(|(from, node)| from.joined_source(node));
        if let Some(row) = row {
            let of_a_query = match row {
                RelPlan::DerivedTable { .. } => true,
                RelPlan::CteRef { .. } => match self.meaning.cte_write_target {
                    CteWriteTarget::WritesThroughCte => true,
                    CteWriteTarget::NotStated => false,
                },
                // A table is written itself, and the rows of no other source
                // are a table's.
                RelPlan::Scan { .. }
                | RelPlan::ModelRef { .. }
                | RelPlan::Values { .. }
                | RelPlan::TableFunction { .. }
                | RelPlan::Lockstep { .. }
                | RelPlan::TableSample { .. }
                | RelPlan::Pivot { .. }
                | RelPlan::Unpivot { .. }
                | RelPlan::MatchRecognize { .. }
                | RelPlan::Unnest { .. }
                | RelPlan::ConnectBy { .. }
                | RelPlan::Join { .. }
                | RelPlan::Project { .. }
                | RelPlan::Filter { .. }
                | RelPlan::Aggregate { .. }
                | RelPlan::Window { .. }
                | RelPlan::SetOp { .. }
                | RelPlan::Sort { .. }
                | RelPlan::Limit { .. }
                | RelPlan::WithScope { .. }
                | RelPlan::Insert { .. }
                | RelPlan::Update { .. }
                | RelPlan::Delete { .. }
                | RelPlan::Merge { .. }
                | RelPlan::MultiInsert { .. }
                | RelPlan::Explain { .. }
                | RelPlan::CreateAsQuery { .. }
                | RelPlan::CreateTableForm { .. }
                | RelPlan::InvalidInput { .. }
                | RelPlan::ParseRecovery { .. }
                | RelPlan::Opaque { .. } => false,
            };
            return of_a_query.then(|| self.rows_of(row)).flatten();
        }
        if !through_cte {
            return None;
        }
        self.cte_written_through(read_name(target)?)?
            .rows_of
            .clone()
    }

    /// Names `table` as the table the DML target `node` writes.
    pub(super) fn retarget_dml(&mut self, node: crate::ast::NodeId, table: &TableRef) {
        if let Some(target) = self.dml_targets.iter_mut().rev().find(|t| t.node == node) {
            target.table = table.clone();
        }
    }

    /// The table reference among `from`, its join chains included, that
    /// is read under the alias `target` is written as: a target of one
    /// unqualified name with no alias of its own names that table
    /// (T-SQL `UPDATE r SET … FROM dbo.real AS r`) or that derived table
    /// (`UPDATE x SET … FROM (SELECT …) x`). Only a reference that reads a
    /// table or a query answers, and only where the dialect names a write's
    /// target by a FROM source ([`Self::write_target_sources`]). With it,
    /// the node of the source it is lowered as.
    pub(super) fn item_aliased_as<'a>(
        &self,
        target: &AstTableRef,
        from: impl IntoIterator<Item = &'a AstTableRef>,
    ) -> Option<(&'a AstTableRef, crate::ast::NodeId)> {
        match self.write_target_sources() {
            TargetSources::MayNameTarget => {}
            TargetSources::BesideTarget => return None,
        }
        if target.alias.is_some() {
            return None;
        }
        let [Some(part)] = read_name(target)?.parts.as_deref()? else {
            return None;
        };
        let written = self.ident_at(part.span(), crate::dialect::NameKind::TableAlias);
        let aliased = |tr: &AstTableRef| {
            (names_a_table(tr) || tr.source.subquery().is_some())
                && tr.alias.as_ref().is_some_and(|alias| {
                    self.ident_at(alias.span, crate::dialect::NameKind::TableAlias) == written
                })
        };
        from.into_iter()
            .find_map(|tr| item_in_chain(tr, tr.node_id, &aliased))
    }

    /// The item among `from`, their join chains included, that `written`,
    /// a `DELETE` target named among a FROM list, names, as
    /// [`Self::target_in`] finds the source a target is the row of: the
    /// one aliased as it ([`Self::item_aliased_as`]), else one with no
    /// alias read under its name that reads its table, else any that reads
    /// its table ([`Self::reads_target_table`]); with the node of the
    /// source it is lowered as. `None` where none does, or the dialect
    /// names no target by a FROM source: the target is a table of its own
    /// beside the list.
    pub(super) fn item_named_by<'a>(
        &self,
        written: &AstTableRef,
        from: impl IntoIterator<Item = &'a AstTableRef> + Clone,
    ) -> Option<(&'a AstTableRef, crate::ast::NodeId)> {
        match self.write_target_sources() {
            TargetSources::MayNameTarget => {}
            TargetSources::BesideTarget => return None,
        }
        if let Some(item) = self.item_aliased_as(written, from.clone()) {
            return Some(item);
        }
        let table = self.lower_table_ref(written)?;
        let written_table = self.catalogued_table(&table);
        let name = IdentKey::new_as(&table.name, crate::dialect::NameKind::Relation);
        let reads = |tr: &AstTableRef, answers: bool| {
            self.lower_table_ref(tr)
                .is_some_and(|read| self.reads_target_table(&read, &table, written_table, answers))
        };
        let answering = |tr: &AstTableRef| {
            tr.alias.is_none()
                && self.lower_table_ref(tr).is_some_and(|read| {
                    IdentKey::new_as(&read.name, crate::dialect::NameKind::Relation) == name
                })
                && reads(tr, true)
        };
        from.clone()
            .into_iter()
            .find_map(|tr| item_in_chain(tr, tr.node_id, &answering))
            .or_else(|| {
                from.into_iter()
                    .find_map(|tr| item_in_chain(tr, tr.node_id, &|tr| reads(tr, false)))
            })
    }

    /// How the FROM / `USING` sources of an `UPDATE` or a `DELETE` stand to
    /// its target, as the dialect reads the statement.
    pub(super) fn write_target_sources(&self) -> TargetSources {
        match self.meaning.write_target_source {
            WriteTargetSource::NamedBySource | WriteTargetSource::NotStated => {
                TargetSources::MayNameTarget
            }
            WriteTargetSource::BesideSources => TargetSources::BesideTarget,
        }
    }

    /// The source a multi-table `UPDATE`'s assignment target `reference`
    /// writes: the one a read of the reference in `SET` finds, read as
    /// such a read is, so that it raises what the read raises. `None`
    /// where that is the target's row, `target_row`, or no one source
    /// holds the name.
    pub(super) fn written_source(
        &mut self,
        reference: &AstExpr,
        target_row: Option<crate::ast::NodeId>,
    ) -> Result<Option<crate::ast::NodeId>, LowerError> {
        let Some(reference) = assigned_reference(reference) else {
            return Ok(None);
        };
        let Some(column) = self.lower_expr(reference.expr, None)?.own_column() else {
            return Ok(None);
        };
        let holder = match self.allocator.bindings().get(column).map(|b| &b.origin) {
            Some(ColumnOrigin::Table { table_node, .. }) => Some(*table_node),
            Some(
                ColumnOrigin::Computed { .. }
                | ColumnOrigin::Merged { .. }
                | ColumnOrigin::SetOp { .. }
                | ColumnOrigin::OuterRef { .. }
                | ColumnOrigin::RecursiveRef { .. }
                | ColumnOrigin::Unattributed { .. }
                | ColumnOrigin::Variable { .. },
            )
            | None => None,
        };
        Ok(holder.filter(|holder| Some(*holder) != target_row))
    }

    /// The row and the subquery of a row compared with a subquery: each
    /// element lowered as a row constructor's is, the subquery as a
    /// scalar subquery's is.
    pub(super) fn lower_compared_row(
        &mut self,
        elements: &[&AstExpr],
        subquery: &AstStmt,
        aliases: Option<&AliasMap>,
    ) -> Result<(Vec<ScalarExpr>, RelPlan), LowerError> {
        let row = elements
            .iter()
            .map(|element| self.lower_expr_or_opaque_local(element, aliases))
            .collect::<Result<Vec<_>, _>>()?;
        let plan = self
            .lower_stmt_as_subquery(subquery, aliases)
            .unwrap_or_else(|e| e.into_terminal(crate::ast::NodeId::new(0)));
        Ok((row, plan))
    }

    /// The one value of an assignment to `width` columns, written
    /// `value`: with several columns, a parenthesised row or a `ROW` call
    /// is a row of its elements and a subquery is a query read by
    /// position; any other value is a row of one expression.
    pub(super) fn lower_assigned_value(
        &mut self,
        value: &AstExpr,
        width: usize,
    ) -> Result<AssignedValue, LowerError> {
        if width > 1 {
            if let Some(elements) = value.row_elements(self.source) {
                let mut row = Vec::with_capacity(elements.len());
                for element in elements {
                    row.push(self.lower_written_value(element)?);
                }
                return Ok(AssignedValue::Row(row));
            }
            if let AstExpr::ScalarSubquery { subquery, span, .. } = value {
                let plan = self
                    .lower_stmt_as_subquery(subquery, None)
                    .unwrap_or_else(|e| e.into_terminal(crate::ast::NodeId::new(0)));
                return Ok(AssignedValue::Query {
                    subquery: Box::new(plan),
                    correlates_with: Vec::new(),
                    span: *span,
                });
            }
        }
        Ok(AssignedValue::Row(vec![self.lower_written_value(value)?]))
    }

    /// The call of a DML target that is a table function (`UPDATE
    /// OPENQUERY(srv, 'q') SET …`), lowered; `None` for any other target.
    pub(super) fn dml_target_call(
        &mut self,
        target: &AstTableRef,
    ) -> Result<Option<ScalarExpr>, LowerError> {
        if let crate::ast::AstTableSource::TableFunction(function) = &target.source {
            if let Some(call) = &function.call {
                return self.lower_expr(call, None).map(Some);
            }
        }
        Ok(None)
    }

    /// An `INSERT`'s `PARTITION ( … )` items: partition names, or, where
    /// the dialect reads them as partition columns, each with its value.
    pub(super) fn insert_partition(
        &mut self,
        clause: Option<&crate::ast::AstInsertPartition>,
    ) -> Result<(Vec<Span>, Vec<crate::ir::plan::PartitionValue>), LowerError> {
        let Some(clause) = clause else {
            return Ok((Vec::new(), Vec::new()));
        };
        if !crate::ir::normalize::dialect_in_force().insert_partition_names_columns() {
            return Ok((
                clause.items.iter().map(|item| item.name).collect(),
                Vec::new(),
            ));
        }
        let mut values = Vec::with_capacity(clause.items.len());
        for item in &clause.items {
            let value = match &item.value {
                Some(value) => Some(self.lower_expr(value, None)?),
                None => None,
            };
            values.push(crate::ir::plan::PartitionValue {
                column: item.name,
                value,
            });
        }
        Ok((Vec::new(), values))
    }

    /// `expr` where a value is written to a column: the keyword `DEFAULT`
    /// is the column's default, anything else the expression.
    pub(super) fn lower_written_value(&mut self, expr: &AstExpr) -> Result<ScalarExpr, LowerError> {
        match default_keyword(expr) {
            Some(default) => Ok(default),
            None => self.lower_expr(expr, None),
        }
    }
}

/// The keyword `DEFAULT`, where `expr` is it alone: the default of the
/// column it is written to, or of the parameter it is passed for.
pub(super) fn default_keyword(expr: &AstExpr) -> Option<ScalarExpr> {
    let AstExpr::Ident { column_ref, .. } = expr else {
        return None;
    };
    let bare = column_ref.qualifier.is_none()
        && matches!(column_ref.name.kind, crate::ast::AstIdentifierKind::Default);
    bare.then_some(ScalarExpr::Lit {
        value: Lit::Default,
        span: column_ref.name.span,
    })
}
