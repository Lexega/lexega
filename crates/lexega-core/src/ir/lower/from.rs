// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `FROM` items and table references: scans, subqueries, derived tables,
//! table functions, `VALUES`, `ROWS FROM` and joined sources.

use super::*;
use crate::ast::{
    AstExpr, AstJoin, AstNamePart, AstNamePiece, AstObjectRef, AstSelect, AstStmt, AstTableRef,
    AstTableSource, FromItem, FromItemKind,
};
use crate::context::node_metadata::{IdentKey, TableRef};
use crate::error::ExpectInvariant;
use crate::ir::column::{ColumnId, ColumnName, ColumnOrigin};
use crate::ir::model_catalog::ModelResolution;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    DmlOutput, Ordinality, ProjectExpr, ProjectItem, ProjectStar, RelPlan, RelationAlias,
    ResolvedFunc, ResolvedModel, ReturningItem, ScanModifier, StarQualifier, TableSample,
};
use crate::ir::scalar::ScalarExpr;
use crate::ir::schema::Unplaced;
use crate::ir::slice_span;
use crate::ir::strict::OpaqueReason;
use crate::lexer::Span;
use std::collections::BTreeSet;

impl<'src> LowerCtx<'src> {
    // ── FROM items and joins ────────────────────────────────────────────

    /// Lower one FROM clause item, including its join chain; with
    /// `views_left`, that many joins at the chain's end are left out.
    pub(super) fn lower_from_item(
        &mut self,
        item: &FromItem,
        views_left: Option<usize>,
    ) -> Result<RelPlan, LowerError> {
        let table_ref = match &item.kind {
            FromItemKind::TableRef(tr) => tr.as_ref(),
            FromItemKind::JinjaBlock(blk) => {
                return Err(LowerError::opaque(
                    blk.span,
                    OpaqueReason::UnresolvedJinja { macro_name: None },
                ));
            }
            FromItemKind::JinjaTableName(blk) => {
                return Err(LowerError::opaque(
                    blk.span,
                    OpaqueReason::UnresolvedJinja { macro_name: None },
                ));
            }
        };
        let joins = &table_ref.joins[..table_ref.joins.len() - views_left.unwrap_or(0)];
        self.lower_table_ref_with_chain(table_ref, joins, item.node_id, false, ChainSide::FromItem)
    }

    /// Lower a table reference plus its `joins` chain, left-folding each
    /// join into a [`RelPlan::Join`] node.
    ///
    /// Appends scope entries for the base FROM source AS SOON AS it is
    /// lowered, and for each subsequent join's right side inside
    /// [`Self::lower_join`]. This lets ON-clause column refs lowered
    /// during FROM assembly resolve through `from_scope` to the source-
    /// owned ColumnId (the bridge-chainable slot), rather than falling
    /// to the allocate-on-first-use path which creates a fresh Table-
    /// origin ColumnId pointing at the FROM-item NodeId — a per-shape
    /// equivalence break that prevents cross-scope contradiction
    /// detection (Q-PROP-CONTRA) from resolving the consumer's ColumnId
    /// to the boundary's body column. The end-of-FROM
    /// [`Self::populate_from_scope`] call clears and rebuilds the same
    /// final scope, so the incremental adds are idempotent. `lateral`
    /// says the reference is the right side of a lateral join, `side`
    /// what it is in the FROM clause.
    pub(super) fn lower_table_ref_with_joins(
        &mut self,
        tr: &AstTableRef,
        from_item_node: crate::ast::NodeId,
        lateral: bool,
        side: ChainSide,
    ) -> Result<RelPlan, LowerError> {
        self.lower_table_ref_with_chain(tr, &tr.joins, from_item_node, lateral, side)
    }

    /// As [`Self::lower_table_ref_with_joins`], folding `joins`, a leading
    /// run of `tr`'s.
    pub(super) fn lower_table_ref_with_chain(
        &mut self,
        tr: &AstTableRef,
        joins: &[Box<AstJoin>],
        from_item_node: crate::ast::NodeId,
        lateral: bool,
        side: ChainSide,
    ) -> Result<RelPlan, LowerError> {
        let Some(_frame) = enter_nested() else {
            return Err(LowerError::opaque(
                tr.span,
                OpaqueReason::NestingTooDeep {
                    depth: nested_depth(),
                },
            ));
        };
        let base_lateral = tr.lateral_keyword_span.is_some();
        // Where the chain's scope entries and sources begin: the left
        // side of each join is everything the chain added before its
        // right side.
        let chain_start = ScopeMark {
            entries: self.from_scope.len(),
            sources: self.from_source_order.len(),
        };
        let left = self.lower_base_table_ref(tr, from_item_node, lateral || base_lateral)?;
        self.lower_joins_onto(left, tr, joins, from_item_node, chain_start, side)
    }

    /// `joins`, a leading run of `tr`'s, folded onto `left`, its base
    /// reference lowered, as [`Self::lower_table_ref_with_joins`] folds
    /// them: in a frame outside the one a nested query recurses through.
    /// `chain_start` is where the chain's scope entries and sources begin.
    #[inline(never)]
    pub(super) fn lower_joins_onto(
        &mut self,
        mut left: RelPlan,
        tr: &AstTableRef,
        joins: &[Box<AstJoin>],
        from_item_node: crate::ast::NodeId,
        chain_start: ScopeMark,
        side: ChainSide,
    ) -> Result<RelPlan, LowerError> {
        let base_lateral = tr.lateral_keyword_span.is_some();
        let wrapped = tr.pivot.is_some() || tr.unpivot.is_some() || tr.match_recognize.is_some();
        let wrapper_alias = tr.result_alias.as_deref().filter(|_| wrapped).map(|alias| {
            let columns = tr.result_alias_columns.as_deref().map(Vec::as_slice);
            (alias, columns)
        });
        self.begin_join_chain(&left, from_item_node, wrapper_alias);
        // A join of a FROM item's chain may read the items written before
        // it; one inside a group read as one source reads the group alone.
        let then_earlier = match side {
            ChainSide::FromItem => true,
            ChainSide::JoinRight => false,
        };
        for join in joins {
            left = self.lower_join(left, chain_start, join, base_lateral, then_earlier)?;
        }
        Ok(left)
    }

    /// What a join chain records of its base, `left`, the source at
    /// `from_item_node`, before its joins: the base's positions, the alias
    /// written after a wrapper on it with its column list, and its columns,
    /// visible to the conditions of the chain's joins.
    pub(super) fn begin_join_chain(
        &mut self,
        left: &RelPlan,
        from_item_node: crate::ast::NodeId,
        wrapper_alias: Option<(
            &crate::ast::AstIdentifier,
            Option<&[crate::ast::AstIdentifier]>,
        )>,
    ) {
        if let Some(positions) = self.positions_of(left) {
            self.positional.insert(from_item_node, positions);
        }
        if let Some((alias, columns)) = wrapper_alias {
            let alias = self.ident_at(alias.span, crate::dialect::NameKind::TableAlias);
            self.result_aliases.insert(from_item_node, alias);
            if let Some(columns) = columns {
                let names = columns.iter().map(|c| self.column_at(c.span)).collect();
                self.result_alias_columns.insert(from_item_node, names);
            }
        }
        self.collect_scope_entries(left, None);
    }

    /// Whether `call` is a call of a function whose signature says it
    /// yields one value column, which the alias after the call names.
    pub(super) fn yields_one_value(&self, call: &ScalarExpr) -> bool {
        let ScalarExpr::FuncCall {
            func: ResolvedFunc::Resolved { id, .. },
            ..
        } = call
        else {
            return false;
        };
        self.catalog
            .signature(*id)
            .is_some_and(|signature| signature.yields_one_value)
    }

    /// The columns the table function source `call` is known to yield,
    /// from what `names` its statement writes: the columns the call
    /// declares, every column it yields; else the names of the alias's
    /// column list where one is written, in place of the first of the names
    /// the function catalog gives the call's columns; else the catalog's
    /// names, unless a schema clause the parser did not read declares the
    /// columns, and, for a
    /// function that yields one value column, the alias; where neither is
    /// known and the dialect names that column so, the function's name.
    /// They are every column it yields where the catalog says its names
    /// are.
    pub(super) fn yielded_columns(
        &self,
        call: &ScalarExpr,
        names: WrittenNames,
    ) -> Option<FunctionColumns> {
        let WrittenNames {
            listed,
            alias,
            declared,
            schema_written,
            ordinality,
        } = names;
        let listed_len = listed.as_ref().map_or(0, Vec::len);
        // The columns the call declares are every column it yields, the
        // alias's column list naming the first of them.
        if let Some(declared) = declared {
            let own = declared.len();
            let named = match listed {
                Some(listed) => {
                    let past = listed.len();
                    listed
                        .into_iter()
                        .chain(declared.into_iter().skip(past))
                        .collect()
                }
                None => declared,
            };
            let columns = FunctionColumns {
                named,
                catalogued: &[],
                value_alias: None,
                ordinality: None,
                complete: true,
            };
            return Some(columns.numbered(ordinality, listed_len, Some(own)));
        }
        let resolved = match call.called_function() {
            Some(ResolvedFunc::Resolved { id, .. }) => Some(*id),
            Some(ResolvedFunc::Unresolved { .. }) | None => None,
        };
        let catalogued = match (resolved, schema_written) {
            (Some(id), false) => self.catalog.yielded_columns(id),
            (Some(_), true) | (None, _) => None,
        };
        let one_value = self.yields_one_value(call);
        let own = catalogued
            .as_ref()
            .filter(|columns| columns.complete)
            .map(|columns| columns.names.len());
        if let Some(named) = listed {
            let (catalogued, complete) = match catalogued {
                Some(columns) => (
                    columns.names.get(named.len()..).unwrap_or(&[]),
                    columns.complete,
                ),
                None => (&[][..], false),
            };
            let columns = FunctionColumns {
                named,
                catalogued,
                value_alias: None,
                ordinality: None,
                complete,
            };
            return Some(columns.numbered(ordinality, listed_len, own));
        }
        let function_name = || {
            let signature = self.catalog.signature(resolved?)?;
            let name = signature.display_name.clone();
            Some((IdentKey::new_as(&name, NameKind::Column), name))
        };
        let columns = match (catalogued, one_value, alias) {
            (Some(columns), true, Some((alias, _))) => FunctionColumns {
                named: Vec::new(),
                catalogued: columns.names,
                value_alias: Some(alias),
                ordinality: None,
                complete: columns.complete,
            },
            (Some(columns), true, None) | (Some(columns), false, _) => FunctionColumns {
                named: Vec::new(),
                catalogued: columns.names,
                value_alias: None,
                ordinality: None,
                complete: columns.complete,
            },
            (None, true, Some(alias)) => FunctionColumns {
                named: vec![alias],
                catalogued: &[],
                value_alias: None,
                ordinality: None,
                complete: false,
            },
            (None, true, None) if self.catalog.names_value_for_function() => FunctionColumns {
                named: function_name().into_iter().collect(),
                catalogued: &[],
                value_alias: None,
                ordinality: None,
                complete: false,
            },
            (None, true, None) | (None, false, _) => return None,
        };
        Some(columns.numbered(ordinality, listed_len, own))
    }

    /// How a position names a column of the FROM item `item`; `None`
    /// where it names the item's column `$n`.
    pub(super) fn positions_of(&self, item: &RelPlan) -> Option<Positions> {
        let fixed = |columns: &[ColumnId]| {
            ColumnRun::of(columns).map_or(Positions::Unknown, Positions::Fixed)
        };
        match item {
            RelPlan::TableSample { input, .. } => self.positions_of(input),
            RelPlan::Values { columns, .. } => Some(fixed(columns)),
            RelPlan::DerivedTable { input, columns, .. } => {
                body_is_itemized(input).then(|| fixed(columns))
            }
            RelPlan::CteRef { scope, columns, .. } => {
                self.itemized_bodies.contains(scope).then(|| fixed(columns))
            }
            RelPlan::Pivot { .. } | RelPlan::Unpivot { .. } | RelPlan::MatchRecognize { .. } => {
                Some(Positions::Unknown)
            }
            RelPlan::Scan { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Insert { .. }
            | RelPlan::Update { .. }
            | RelPlan::Delete { .. }
            | RelPlan::Merge { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => None,
        }
    }

    /// DerivedTable branch of [`Self::lower_base_table_ref`]: the
    /// subquery `subquery` of `tr` (`FROM (SELECT …)`).
    ///
    /// Extracted from the monolithic `lower_base_table_ref` so each
    /// debug-build stack frame on a nested-derived-table chain
    /// (`FROM (SELECT * FROM (SELECT * FROM (...)))`) only carries
    /// this branch's locals when this branch is the one taken,
    /// instead of every sibling branch's locals too. The previous
    /// monolithic frame consumed ~123 KB per nesting level on debug,
    /// which exhausted the 12 MB test-thread stack at ~57 nested
    /// derived tables.
    #[inline(never)]
    pub(super) fn lower_base_table_ref_subquery_branch(
        &mut self,
        tr: &AstTableRef,
        subquery: &AstStmt,
        from_item_node: crate::ast::NodeId,
        lateral: bool,
    ) -> Result<RelPlan, LowerError> {
        reject_scan_modifiers(tr)?;
        let inner_plan = match lateral {
            true => self.lower_stmt_as_subquery(subquery, None)?,
            false => self.lower_stmt_beside_siblings(subquery)?,
        };
        self.subquery_source(inner_plan, tr, from_item_node)
    }

    /// A PostgreSQL `ROWS FROM (…)` item, `rows_from` of `tr`: a derived
    /// table over its functions in lockstep, built as a lateral block of
    /// its own.
    #[inline(never)]
    pub(super) fn lower_base_table_ref_rows_from_branch(
        &mut self,
        tr: &AstTableRef,
        rows_from: &crate::ast::AstRowsFromSource,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        let ordinality = rows_from.tail.with_ordinality_span;
        let body = self.in_nested_frame(false, None, |this| {
            this.with_own_names(|this| this.rows_from_body(&rows_from.rows_from, ordinality))
        })?;
        self.subquery_source(body, tr, from_item_node)
    }

    /// The body of a `ROWS FROM` item: a `Project` over its functions in
    /// lockstep, with an item per column a function declares or the
    /// catalog names, a star over a function whose columns are unknown,
    /// and, where `ordinality` (where `WITH ORDINALITY` is written), the
    /// row number.
    pub(super) fn rows_from_body(
        &mut self,
        rows_from: &crate::ast::AstRowsFrom,
        ordinality: Option<Span>,
    ) -> Result<RelPlan, LowerError> {
        let mut generators = Vec::with_capacity(rows_from.functions.len());
        // Each function's node, span and the columns its alias names.
        type FunctionColumns = (crate::ast::NodeId, Span, Option<Vec<(IdentKey, String)>>);
        let mut columns: Vec<FunctionColumns> = Vec::with_capacity(rows_from.functions.len());
        for function in &rows_from.functions {
            let call = self.lower_expr(&function.call, None)?;
            let (node, span) = (function.call.node_id(), function.call.span());
            let named = match function.columns.as_deref() {
                Some(declared) => Some(
                    declared
                        .iter()
                        .map(|column| {
                            let span = column.name.span;
                            (
                                self.column_at(span),
                                slice_span(self.source, span).unwrap_or("").to_string(),
                            )
                        })
                        .collect(),
                ),
                None => self.complete_yielded_names(&call),
            };
            columns.push((node, span, named));
            generators.push(SelectGenerator {
                call,
                node,
                span,
                level: 0,
            });
        }
        let (functions, _, number) = self
            .lockstep_generators(generators, ordinality)
            .expect_invariant("the parser reads a function into every ROWS FROM");
        let producing_node = rows_from.node_id;
        let mut items = Vec::new();
        for (node, span, named) in columns {
            match named {
                Some(named) => {
                    for (key, written) in named {
                        let column = self.alloc_table_col(node, &written, span);
                        let output = self.allocator.fresh(
                            ColumnOrigin::Computed {
                                producing_node,
                                expr_span: span,
                            },
                            key.clone(),
                        );
                        items.push(ProjectItem::Expr(ProjectExpr {
                            output,
                            expr: ScalarExpr::Column { column, span },
                            alias: Some(key),
                            alias_span: None,
                            span,
                            generated: Vec::new(),
                        }));
                    }
                }
                None => items.push(ProjectItem::Star(ProjectStar {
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
                    span,
                })),
            }
        }
        if let Some(number) = number {
            let span = rows_from.span;
            let number = ScalarExpr::Column {
                column: number,
                span,
            };
            let key = IdentKey::new_as("ordinality", NameKind::Column);
            let output = self.allocator.fresh(
                ColumnOrigin::Computed {
                    producing_node,
                    expr_span: span,
                },
                key.clone(),
            );
            items.push(ProjectItem::Expr(ProjectExpr {
                output,
                expr: number,
                alias: Some(key),
                alias_span: None,
                span,
                generated: Vec::new(),
            }));
        }
        Ok(RelPlan::Project {
            input: Box::new(functions),
            items,
            distinct: false,
            distinct_on: Vec::new(),
            hints: Vec::new(),
            node_id: producing_node,
            select_span: rows_from.span,
            span: rows_from.span,
            select_as: None,
            tail: None,
        })
    }

    /// The names of every column `call` yields, where it is a call of a
    /// function the catalog says they are all the names of.
    pub(super) fn complete_yielded_names(
        &self,
        call: &ScalarExpr,
    ) -> Option<Vec<(IdentKey, String)>> {
        let ScalarExpr::FuncCall {
            func: ResolvedFunc::Resolved { id, .. },
            ..
        } = call
        else {
            return None;
        };
        let yielded = self
            .catalog
            .yielded_columns(*id)
            .filter(|yielded| yielded.complete)?;
        Some(
            yielded
                .names
                .iter()
                .map(|name| (IdentKey::new_as(name, NameKind::Column), name.to_string()))
                .collect(),
        )
    }

    /// The source [`Self::lower_base_table_ref_subquery_branch`] makes of
    /// `inner_plan`, the subquery of `tr` lowered: in a frame outside the
    /// one a nested query recurses through.
    #[inline(never)]
    pub(super) fn subquery_source(
        &mut self,
        inner_plan: RelPlan,
        tr: &AstTableRef,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        // Alias fallback: post-transform `result_alias` from
        // PIVOT/UNPIVOT/MATCH_RECOGNIZE surfaces here when no
        // pre-transform `alias` is present. Its column list names the
        // wrapper's columns, not the subquery's.
        let (alias, alias_columns_src) = if let Some(a) = tr.alias.as_ref() {
            (Some(a), tr.alias_columns.as_deref())
        } else {
            (tr.result_alias.as_ref(), None)
        };
        let alias = alias.map(|a| self.relation_alias(a.span));
        let alias_columns: Vec<IdentKey> = alias_columns_src
            .map(|cols| cols.iter().map(|c| self.column_at(c.span)).collect())
            .unwrap_or_default();
        // Written `LATERAL`, or the right side of a `JOIN LATERAL` or an
        // `APPLY`.
        let lateral = tr.lateral_keyword_span.is_some()
            || self.lateral_join_rights.contains(&from_item_node)
            || self.apply_join_rights.contains(&from_item_node);
        let derived = self.derived_table_source(
            inner_plan,
            alias,
            alias_columns,
            from_item_node,
            tr.node_id,
            tr.span,
            if lateral {
                DerivedOrigin::Lateral
            } else {
                DerivedOrigin::Written
            },
        );
        self.maybe_wrap_match_recognize(derived, tr, from_item_node)
            .and_then(|r| self.maybe_wrap_table_sample(r, tr, from_item_node))
            .and_then(|r| self.maybe_wrap_pivot(r, tr, from_item_node))
            .and_then(|r| self.maybe_wrap_unpivot(r, tr, from_item_node))
    }

    /// Register each of `names` as a table name the derived table
    /// `derived` carries: the name stands for the derived table, under the
    /// name's own node, and reads the source of the block below it the name
    /// names there.
    pub(super) fn register_carried_names(
        &mut self,
        derived: crate::ast::NodeId,
        names: Vec<NameToCarry>,
    ) {
        for name in names {
            self.reference_nodes.insert(name.node);
            self.from_aliases
                .entry(name.qualifier.clone())
                .or_insert(name.node);
            self.carried_names.insert(
                name.node,
                CarriedName {
                    derived,
                    qualifier: name.qualifier,
                    source: name.source,
                },
            );
            self.carried_of.entry(derived).or_default().push(name.node);
        }
    }

    /// A `DerivedTable` over `inner_plan` under `alias`, registered as a
    /// source of the current block with node id `from_item_node`; its
    /// columns are computed on `column_node`. The explicit columns are
    /// the body's by position, renamed by the alias list; an alias name
    /// at a position the star ending the body's select list reads of its
    /// source is paired with that source's column there, where one is
    /// known ([`Self::star_holding`]), read at `span`, and one past the
    /// body's columns with none. The columns the body lists without
    /// placing follow under their own names. A column read through the
    /// alias that none of them answers is demanded from the body.
    pub(super) fn derived_table_source(
        &mut self,
        inner_plan: RelPlan,
        alias: Option<RelationAlias>,
        alias_columns: Vec<IdentKey>,
        from_item_node: crate::ast::NodeId,
        column_node: crate::ast::NodeId,
        span: Span,
        origin: DerivedOrigin,
    ) -> RelPlan {
        self.register_from_source(alias.as_ref().map(|a| a.name.clone()), from_item_node);
        self.reference_nodes.insert(from_item_node);
        let body_positions = inner_plan.positional_columns();
        if self.body_root_is_open(&inner_plan) {
            self.open_references.insert(from_item_node);
        } else if body_positions.lists_every_column() {
            self.listing_references.insert(from_item_node);
        }
        let mut slots = listed_slots(
            &body_positions,
            inner_plan.output_schema(),
            alias_columns.len(),
        );
        self.slots_through_star(&inner_plan, &mut slots, alias_columns.len(), &[], span);
        let body_columns = slots;
        let columns: Vec<ColumnId> = body_columns
            .iter()
            .enumerate()
            .map(|(position, body)| {
                let display = match alias_columns.get(position) {
                    Some(name) => ColumnName::Folded(name.clone()),
                    None => body
                        .column()
                        .and_then(|inner_id| self.allocator.bindings().get(inner_id))
                        .map(|b| b.display_name.clone())
                        .unwrap_or_default(),
                };
                self.alloc_computed_col(column_node, span, display)
            })
            .collect();
        let placed: Vec<ColumnId> = columns
            .iter()
            .take(alias_columns.len().max(body_positions.known.len()))
            .copied()
            .collect();
        if matches!(body_positions.rest, Unplaced::Listed(_))
            && !self.open_references.contains(&from_item_node)
        {
            self.unordered_references.insert(from_item_node);
        }
        self.placed_columns.insert(from_item_node, placed);
        RelPlan::DerivedTable {
            input: Box::new(inner_plan),
            alias,
            columns,
            alias_columns,
            body_columns,
            lateral: origin == DerivedOrigin::Lateral,
            piped: origin == DerivedOrigin::Piped,
            node_id: from_item_node,
            span,
            hints: Vec::new(),
        }
    }

    /// TableFunction branch of [`Self::lower_base_table_ref`]: the table
    /// function `function` of `tr`. What `TABLE( … )` holds unread is no
    /// call to lower.
    #[inline(never)]
    pub(super) fn lower_base_table_ref_table_function_branch(
        &mut self,
        tr: &AstTableRef,
        function: &crate::ast::AstTableFunctionSource,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        let Some(func_expr) = function.call.as_ref() else {
            return Err(LowerError::parse_upstream(tr.span));
        };
        let (call, partitioned) = match (self.declared_alone(func_expr), func_expr) {
            (Some(variable), _) => (variable, None),
            (None, AstExpr::WindowFn { .. }) => self.lower_partitioned_call(func_expr, tr.span)?,
            (None, _) => (self.lower_expr(func_expr, None)?, None),
        };
        let call = self.rows_of_variable(call, tr.alias_columns.as_deref(), from_item_node);
        let written = TableFunctionWritten {
            alias: tr.alias.as_deref(),
            alias_columns: tr.alias_columns.as_deref().map(Vec::as_slice),
            tail: &function.tail,
            // `OPENJSON(…) WITH (…)` after an `APPLY` is read as one expression.
            schema_in_call: matches!(func_expr, AstExpr::TvfWithSchema { .. }),
            time_travel: tr.time_travel.as_deref(),
            changes: tr.changes.as_deref(),
            sample: tr.sample.as_deref(),
            table_hints: tr.table_hints.as_deref(),
            partitioned,
            lateral: tr.lateral_keyword_span.is_some(),
            span: tr.span,
        };
        let (tvf, lowered_sample) = self.table_function_source(call, written, from_item_node)?;
        let result = self.maybe_wrap_match_recognize(tvf, tr, from_item_node)?;
        let result = if let Some(ts) = lowered_sample {
            RelPlan::TableSample {
                input: Box::new(result),
                sample: ts,
                node_id: from_item_node,
                span: tr.span,
                hints: Vec::new(),
            }
        } else {
            result
        };
        let result = self.maybe_wrap_pivot(result, tr, from_item_node)?;
        let result = self.maybe_wrap_unpivot(result, tr, from_item_node)?;
        Ok(result)
    }

    /// The variable declared around the statement that `call`, what a table
    /// function reads, names alone and bare: `TABLE(rs)`, where no column can
    /// stand.
    fn declared_alone(&mut self, call: &AstExpr) -> Option<ScalarExpr> {
        let AstExpr::Ident { column_ref, .. } = call else {
            return None;
        };
        if column_ref.qualifier.is_some() {
            return None;
        }
        let span = column_ref.name.span;
        let name = self.column_at(span);
        self.declared.declared(&name)?;
        let written = slice_span(self.source, span)?.to_string();
        Some(self.variable_read(name, &written, false, span))
    }

    /// `call`, what a table function at `node` reads: a variable alone gives
    /// the rows it holds (`TABLE(rs)`), whose columns are the function's, the
    /// first of them named by `listed` where it is written.
    fn rows_of_variable(
        &mut self,
        call: ScalarExpr,
        listed: Option<&Vec<crate::ast::AstIdentifier>>,
        node: crate::ast::NodeId,
    ) -> ScalarExpr {
        let ScalarExpr::Lit {
            value:
                Lit::Variable {
                    name,
                    written,
                    column: _,
                },
            span,
        } = call
        else {
            return call;
        };
        let variable = self.declared.variable(&written, false);
        let held = self.relations.variable(&variable);
        if let Some(row) = held.and_then(|held| held.row.as_ref()) {
            let renamed = listed.map(|listed| {
                listed
                    .iter()
                    .map(|name| self.column_at(name.span))
                    .collect::<Vec<_>>()
            });
            let fields = row.fields.iter().enumerate().map(|(at, (own, value))| {
                let listed = renamed.as_ref().and_then(|listed| listed.get(at));
                (listed.or(own.as_ref()).cloned(), value.clone())
            });
            self.held_rows.insert(node, fields.collect());
        }
        // Its rows are read, not its value.
        let column = match self.held_rows.contains_key(&node) {
            true => VariableColumn::RowsRead,
            false => VariableColumn::NotKnown,
        };
        ScalarExpr::Lit {
            value: Lit::Variable {
                name,
                written,
                column,
            },
            span,
        }
    }

    /// The names of every column of the rows the variable `call` reads at
    /// `node` holds; `None` where they are not all known.
    fn held_row_names(
        &self,
        call: &ScalarExpr,
        node: crate::ast::NodeId,
    ) -> Option<Vec<(IdentKey, String)>> {
        let ScalarExpr::Lit {
            value: Lit::Variable { written, .. },
            ..
        } = call
        else {
            return None;
        };
        let variable = self.declared.variable(written, false);
        let every = self.relations.variable(&variable)?.row.as_ref()?.every;
        let names = self.held_rows.get(&node)?.iter().map(|(name, _)| {
            let name = name.clone()?;
            let written = name.as_str().to_string();
            Some((name, written))
        });
        names.collect::<Option<Vec<_>>>().filter(|_| every)
    }

    /// The table function source of `call`, lowered, at `from_item_node`,
    /// with what `written` writes beside it; and the sample written on it,
    /// lowered, which wraps it after any `MATCH_RECOGNIZE`.
    pub(super) fn table_function_source(
        &mut self,
        call: ScalarExpr,
        written: TableFunctionWritten<'_>,
        from_item_node: crate::ast::NodeId,
    ) -> Result<(RelPlan, Option<TableSample>), LowerError> {
        let tail = written.tail;
        let alias = written.alias.map(|a| Box::new(self.relation_alias(a.span)));
        self.register_from_source(alias.as_ref().map(|a| a.name.clone()), from_item_node);
        let name_at = |span: Span| {
            (
                self.column_at(span),
                slice_span(self.source, span).unwrap_or("").to_string(),
            )
        };
        let listed: Option<Vec<(IdentKey, String)>> = written
            .alias_columns
            .map(|listed| listed.iter().map(|c| name_at(c.span)).collect());
        let written_alias = written.alias.map(|a| name_at(a.span));
        let declared: Option<Vec<(IdentKey, String)>> = tail
            .columns
            .as_deref()
            .map(|declared| declared.iter().map(|c| name_at(c.name.span)).collect());
        let schema_written = tail.schema_span.is_some() || written.schema_in_call;
        let names = WrittenNames {
            listed,
            alias: written_alias,
            declared,
            schema_written,
            ordinality: tail.with_ordinality_span.is_some(),
        };
        // The rows a variable holds are every column the function yields,
        // where each has a name.
        let held = self.held_row_names(&call, from_item_node);
        let yielded = match held {
            Some(named) => Some(FunctionColumns {
                named,
                catalogued: &[],
                value_alias: None,
                ordinality: None,
                complete: true,
            }),
            None => self.yielded_columns(&call, names),
        };
        if let Some(yielded) = yielded {
            self.function_columns.insert(from_item_node, yielded);
        }
        // The row number, a column of the source under its name, where
        // the plan knows which column it is.
        let numbered = self
            .function_columns
            .get(&from_item_node)
            .and_then(|yielded| yielded.ordinality.as_ref())
            .map(|(_, written)| written.clone());
        let ordinality = match (tail.with_ordinality_span, numbered) {
            (Some(span), Some(written)) => Some(Box::new(Ordinality {
                output: self.alloc_table_col(from_item_node, &written, span),
                span,
            })),
            (Some(_), None) | (None, Some(_)) | (None, None) => None,
        };
        let time_travel = written
            .time_travel
            .map(|tt| self.lower_time_travel_clause(tt))
            .transpose()?;
        let changes = written
            .changes
            .map(|c| self.lower_changes_clause(c))
            .transpose()?;
        let lowered_sample = written
            .sample
            .map(|s| self.lower_sample_clause(s))
            .transpose()?;
        let tvf_modifier = ScanModifier {
            time_travel,
            changes,
            sample: lowered_sample.clone(),
            with_offset: tail
                .with_offset
                .as_ref()
                .map(|w| self.lower_with_offset_clause(w)),
            table_hints: written
                .table_hints
                .map(|hints| self.lower_scan_table_hints(hints))
                .unwrap_or_default(),
            tvf_schema: tail.schema_span,
            column_list: match (written.alias_columns, tail.columns.as_deref()) {
                (Some(listed), _) => listed.iter().map(|c| c.span).collect::<Vec<_>>(),
                (None, Some(declared)) => declared.iter().map(|c| c.name.span).collect(),
                (None, None) => Vec::new(),
            }
            .into_iter()
            .map(|span| {
                (
                    slice_span(self.source, span).unwrap_or("").to_string(),
                    span,
                )
            })
            .collect(),
            with_ordinality: tail.with_ordinality_span,
            partitioned: written.partitioned,
            ..ScanModifier::default()
        };
        let tvf = RelPlan::TableFunction {
            call,
            alias,
            output_columns: Vec::new(),
            ordinality,
            lateral: written.lateral || self.lateral_join_rights.contains(&from_item_node),
            modifier: tvf_modifier,
            node_id: from_item_node,
            span: written.span,
            hints: Vec::new(),
        };
        Ok((tvf, lowered_sample))
    }

    /// The name the dialect gives the column at `position` of a `VALUES`
    /// list that no alias names; empty where it states none.
    pub(super) fn values_column_name(&self, position: usize) -> ColumnName {
        let name = self.meaning.values_column_names.at(position);
        name.map_or_else(ColumnName::default, |name| {
            ColumnName::Folded(IdentKey::new_as(&name, crate::dialect::NameKind::Column))
        })
    }

    /// Values branch of [`Self::lower_base_table_ref`]: the rows
    /// `values` of `tr` (`FROM VALUES (…)`).
    #[inline(never)]
    pub(super) fn lower_base_table_ref_values_branch(
        &mut self,
        tr: &AstTableRef,
        values: &crate::ast::AstValues,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        reject_scan_modifiers(tr)?;
        let mut rows: Vec<Vec<ScalarExpr>> = Vec::with_capacity(values.rows.len());
        self.push_no_agg_frame();
        self.push_no_window_frame();
        let lowered = (|| -> Result<(), LowerError> {
            for row in &values.rows {
                let mut lowered_row = Vec::with_capacity(row.len());
                for expr in row {
                    lowered_row.push(self.lower_expr(expr, None)?);
                }
                rows.push(lowered_row);
            }
            Ok(())
        })();
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        lowered?;
        let arity = rows.first().map(|r| r.len()).unwrap_or(0);
        let mut all_named = true;
        let mut columns: Vec<ColumnId> = Vec::with_capacity(arity);
        for idx in 0..arity {
            let written = tr.alias_columns.as_ref().and_then(|names| names.get(idx));
            let display = written
                .map(|ident| {
                    let kind = crate::dialect::NameKind::Column;
                    ColumnName::Folded(self.ident_at(ident.span, kind))
                })
                .unwrap_or_else(|| self.values_column_name(idx));
            all_named &= !display.is_empty();
            let column = self.alloc_tuple_col(from_item_node, values.span, display);
            if let Some(ident) = written {
                self.allocator.name_written_at(column, ident.span);
            }
            columns.push(column);
        }
        if all_named {
            self.named_values.insert(from_item_node);
        }
        let alias = tr
            .alias
            .as_ref()
            .map(|a| self.ident_at(a.span, crate::dialect::NameKind::TableAlias));
        self.register_from_source(alias.clone(), from_item_node);
        let values_plan = RelPlan::Values {
            rows,
            columns,
            alias,
            node_id: from_item_node,
            span: tr.span,
            hints: Vec::new(),
        };
        self.maybe_wrap_match_recognize(values_plan, tr, from_item_node)
            .and_then(|r| self.maybe_wrap_table_sample(r, tr, from_item_node))
            .and_then(|r| self.maybe_wrap_pivot(r, tr, from_item_node))
            .and_then(|r| self.maybe_wrap_unpivot(r, tr, from_item_node))
    }

    /// Lower a table reference in isolation (no joins). Rejects
    /// table-ref features outside the current scope. `lateral` says the
    /// reference reads the FROM items before it.
    pub(super) fn lower_base_table_ref(
        &mut self,
        tr: &AstTableRef,
        from_item_node: crate::ast::NodeId,
        lateral: bool,
    ) -> Result<RelPlan, LowerError> {
        // The plan holds no resampling: the rows it adds are not read.
        if tr.resample.is_some() {
            self.partly_held.insert(tr.span);
        }
        // Two-phase build:
        //
        // 1. Lower the *inner* source — `DerivedTable` (subquery),
        //    `TableFunction` (`FROM TABLE(udtf(…))` / `FLATTEN(…)` /
        //    `UNNEST(…)`), `Values` (`FROM VALUES (...) AS t(c1,...)`),
        //    `CteRef` (name matches a CTE binding in
        //    scope), or `Scan` (base table, optionally with scan
        //    modifiers).
        // 2. Wrap the inner in any structurally-distinct wrapper
        //    nodes whose variants already exist: `MatchRecognize`.
        //    Columns the enclosing block reads are listed on the inner
        //    source once the statement is lowered.
        //
        // Each source is lowered in a frame of its own, outside the one a
        // nested query recurses through.
        match &tr.source {
            AstTableSource::TableFunction(function) => {
                self.lower_base_table_ref_table_function_branch(tr, function, from_item_node)
            }
            AstTableSource::RowsFrom(rows_from) => {
                self.lower_base_table_ref_rows_from_branch(tr, rows_from, from_item_node)
            }
            AstTableSource::Subquery(subquery) => self.lower_base_table_ref_subquery_branch(
                tr,
                &subquery.query,
                from_item_node,
                lateral,
            ),
            AstTableSource::Values(values) => {
                self.lower_base_table_ref_values_branch(tr, &values.values, from_item_node)
            }
            AstTableSource::Named(name) => {
                self.lower_base_table_ref_named(tr, name, from_item_node)
            }
            // A stage is read as the stage its name names.
            AstTableSource::Stage(stage) => self.lower_base_table_ref_scan_branch(
                tr,
                &stage.stage.name,
                Some(stage),
                from_item_node,
            ),
            AstTableSource::Joined(joined) => {
                self.lower_base_table_ref_joined_branch(tr, joined, from_item_node, lateral)
            }
            // A semantic view is read as the view, with what is asked of it.
            AstTableSource::SemanticView(semantic) => {
                let request = self.semantic_request(semantic);
                self.lower_base_table_ref_scan_branch_with(
                    tr,
                    &semantic.view,
                    None,
                    Some(Box::new(request)),
                    from_item_node,
                )
            }
        }
    }

    /// What the query of a semantic view `semantic` asks of it.
    pub(super) fn semantic_request(
        &self,
        semantic: &crate::ast::AstSemanticViewSource,
    ) -> crate::ir::plan::SemanticRequest {
        let written = |span: Span| {
            (
                slice_span(self.source, span).unwrap_or("").to_string(),
                span,
            )
        };
        let items = |items: &[crate::ast::AstSemanticItem]| {
            items
                .iter()
                .map(|item| crate::ir::plan::SemanticItem {
                    name: if let AstExpr::Ident { column_ref, .. } = &item.expr {
                        Some(written(column_ref.name.span))
                    } else {
                        None
                    },
                    written: written(item.expr.span()),
                    alias: item.alias.as_ref().map(|alias| written(alias.span)),
                })
                .collect()
        };
        crate::ir::plan::SemanticRequest {
            metrics: items(&semantic.metrics),
            facts: items(&semantic.facts),
            dimensions: items(&semantic.dimensions),
            filtered: semantic.filter.is_some(),
            variables: semantic
                .variables
                .iter()
                .map(|variable| written(variable.name.span))
                .collect(),
        }
    }

    /// [`Self::lower_base_table_ref`] of a reference that reads a table
    /// reference with its joins as one source. A group that is one table
    /// is that table, read with the alias, column list and sample written
    /// after the group where it has none of its own. A group with an alias
    /// is the derived table over the block `SELECT *` over the group, a
    /// block built here with node ids lowering mints. Any other group
    /// stands where its first table would, its joins folded in, their
    /// conditions reading the group's tables alone. The reference's
    /// wrapper goes over what the group is read as, the group's own scope
    /// entries giving way to the wrapper's.
    #[inline(never)]
    pub(super) fn lower_base_table_ref_joined_branch(
        &mut self,
        tr: &AstTableRef,
        joined: &crate::ast::AstJoinedSource,
        from_item_node: crate::ast::NodeId,
        lateral: bool,
    ) -> Result<RelPlan, LowerError> {
        let group = joined.table.as_ref();
        let unaliased = group.alias.is_none() && group.alias_columns.is_none();
        if group.joins.is_empty() && (unaliased || tr.alias.is_none()) {
            let mut table = group.clone();
            if unaliased {
                table.alias = tr.alias.clone();
                table.alias_columns = tr.alias_columns.clone();
            }
            let sampled = table.sample.is_some();
            if !sampled {
                table.sample = tr.sample.clone();
            }
            let plan = self.lower_base_table_ref(&table, from_item_node, lateral)?;
            return self.wrap_joined(plan, tr, from_item_node, sampled);
        }
        if tr.alias.is_some() {
            let select = self.select_star_over(group);
            return self.lower_base_table_ref_subquery_branch(
                tr,
                &AstStmt::Select(Box::new(select)),
                from_item_node,
                lateral,
            );
        }
        let wrapped = tr.pivot.is_some()
            || tr.unpivot.is_some()
            || tr.match_recognize.is_some()
            || tr.sample.is_some();
        // Unwrapped, the group's first table is the FROM item, as a chain
        // written without the group's delimiters reads it.
        let group_node = match wrapped {
            true => group.node_id,
            false => from_item_node,
        };
        let entries = self.from_scope.len();
        let plan =
            self.lower_table_ref_with_joins(group, group_node, lateral, ChainSide::JoinRight)?;
        if wrapped {
            self.from_scope.truncate(entries);
        }
        self.wrap_joined(plan, tr, from_item_node, true)
    }

    /// `plan`, what a reference `tr` reads a group as, under the wrappers
    /// written after the group, and the sample written after it where
    /// `sampled`, unless the group's table took it.
    pub(super) fn wrap_joined(
        &mut self,
        plan: RelPlan,
        tr: &AstTableRef,
        from_item_node: crate::ast::NodeId,
        sampled: bool,
    ) -> Result<RelPlan, LowerError> {
        let plan = self.maybe_wrap_match_recognize(plan, tr, from_item_node)?;
        let plan = match sampled {
            true => self.maybe_wrap_table_sample(plan, tr, from_item_node)?,
            false => plan,
        };
        let plan = self.maybe_wrap_pivot(plan, tr, from_item_node)?;
        self.maybe_wrap_unpivot(plan, tr, from_item_node)
    }

    /// The block `SELECT *` over `group`, a table reference with its joins:
    /// what an alias written after the group names. Its nodes are minted
    /// here; the group keeps its own.
    pub(super) fn select_star_over(&mut self, group: &AstTableRef) -> AstSelect {
        use crate::ast::{
            AstProjection, AstProjectionKind, AstStarProjection, FromItem, FromItemKind,
        };
        let span = group.span;
        let star = AstProjection {
            node_id: self.synthetic_nodes.next(),
            kind: AstProjectionKind::Star(Box::new(AstStarProjection {
                node_id: self.synthetic_nodes.next(),
                star_span: span,
                qualifier: None,
                ilike: None,
                exclude: None,
                replace: None,
                rename: None,
            })),
            exclude: None,
            span,
        };
        let from = vec![FromItem {
            node_id: self.synthetic_nodes.next(),
            kind: FromItemKind::TableRef(Box::new(group.clone())),
        }];
        crate::parser::sql_stmt::build_select(
            self.synthetic_nodes.next(),
            span,
            span, // select_span
            None, // select_as_qualifier
            None, // set_quantifier
            None, // set_quantifier_span
            None, // top
            star,
            from,
            Vec::new(), // statement_fragments
            None,       // where_clause
            None,       // group_by
            None,       // having
            None,       // connect_by
            None,       // order_by
            None,       // qualify
            None,       // into_target
            None,       // limit
            None,       // offset
            None,       // limit_keyword_span
            None,       // fetch_clause_span
            None,       // offset_keyword_span
            None,       // for_update
            None,       // semicolon_token
            None,       // window_clause
        )
    }

    /// [`Self::lower_base_table_ref`] of a reference that reads the
    /// relation `name` names: a CTE or a table.
    #[inline(never)]
    pub(super) fn lower_base_table_ref_named(
        &mut self,
        tr: &AstTableRef,
        name: &AstObjectRef,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        // A name that is one part made of one template piece (`{{ ref('m') }}`,
        // a `{% … %}` block) may render any relation. One a template writes
        // parts of is read below, never asked of the catalog.
        let one_template = matches!(
            name.parts.as_deref(),
            Some([Some(AstNamePart::Templated { name, .. })])
                if matches!(name.pieces.as_slice(), [AstNamePiece::Template(_)])
        );
        if one_template {
            return Err(LowerError::opaque(
                name.span,
                OpaqueReason::UnresolvedJinja { macro_name: None },
            ));
        }
        if let Some(handled) = self.lower_base_table_ref_cte_ref_branch(tr, name, from_item_node)? {
            return Ok(handled);
        }
        self.lower_base_table_ref_scan_branch(tr, name, None, from_item_node)
    }

    /// CteRef branch of [`Self::lower_base_table_ref`]. Returns
    /// `Ok(Some)` when the bare single-segment name resolves to a
    /// CTE binding in the current scope; `Ok(None)` otherwise.
    #[inline(never)]
    pub(super) fn lower_base_table_ref_cte_ref_branch(
        &mut self,
        tr: &AstTableRef,
        name: &AstObjectRef,
        from_item_node: crate::ast::NodeId,
    ) -> Result<Option<RelPlan>, LowerError> {
        let single_segment = match &name.parts {
            Some(parts) => parts.len() == 1,
            None => {
                let raw_name = slice_span(self.source, name.span).unwrap_or("");
                split_object_ref(raw_name).len() == 1
            }
        };
        if !single_segment {
            return Ok(None);
        }
        let key = self.ident_at(name.span, crate::dialect::NameKind::TableAlias);
        let Some(entry) = self.lookup_cte(&key).cloned() else {
            return Ok(None);
        };
        self.cte_reads.insert(entry.scope);
        let mut columns: Vec<ColumnId> = Vec::with_capacity(entry.arity);
        let cte_ref_span = tr.span;
        let cte_ref_node = tr.node_id;
        let alias_names: &[crate::ast::AstIdentifier] = tr
            .alias_columns
            .as_deref()
            .map_or(&[], |names| names.as_slice());
        // An alias's column list renames the leading columns it may
        // ([`Self::renamed_slots`]); a name past them reads the
        // reference's column at its position.
        if alias_names.len() > entry.renamed {
            let names = alias_names
                .iter()
                .map(|name| self.column_at(name.span))
                .collect();
            self.reference_alias_names.insert(from_item_node, names);
        }
        for idx in 0..entry.arity {
            let renamed = alias_names.get(idx).filter(|_| idx < entry.renamed);
            let display = renamed
                .map(|name| ColumnName::Folded(self.column_at(name.span)))
                .or_else(|| entry.declared_column_names.get(idx).cloned())
                .filter(|n| !n.is_empty())
                .or_else(|| {
                    entry
                        .body_column_names
                        .get(idx)
                        .cloned()
                        .filter(|n| !n.is_empty())
                })
                .unwrap_or_default();
            let column = self.alloc_computed_col(cte_ref_node, cte_ref_span, display);
            if let Some(name) = renamed {
                self.allocator.name_written_at(column, name.span);
            }
            columns.push(column);
        }
        let alias = tr
            .alias
            .as_ref()
            .map(|a| self.ident_at(a.span, crate::dialect::NameKind::TableAlias));
        self.register_source(from_item_node, alias.clone(), Some(key.clone()));
        self.reference_nodes.insert(from_item_node);
        if self.open_bodies.contains(&entry.scope) {
            self.open_references.insert(from_item_node);
        } else if entry.lists_every_column {
            self.listing_references.insert(from_item_node);
            if entry.unplaced_body {
                self.unordered_references.insert(from_item_node);
            }
        }
        let placed = columns.iter().take(entry.placed).copied().collect();
        self.placed_columns.insert(from_item_node, placed);
        let cte_ref = RelPlan::CteRef {
            name: key,
            name_span: name.span,
            scope: entry.scope,
            columns,
            demanded: Vec::new(),
            alias,
            node_id: from_item_node,
            span: tr.span,
            hints: Vec::new(),
        };
        let wrapped = self.maybe_wrap_match_recognize(cte_ref, tr, from_item_node)?;
        let wrapped = self.maybe_wrap_table_sample(wrapped, tr, from_item_node)?;
        let wrapped = self.maybe_wrap_pivot(wrapped, tr, from_item_node)?;
        let wrapped = self.maybe_wrap_unpivot(wrapped, tr, from_item_node)?;
        Ok(Some(wrapped))
    }

    /// The path within `stage`, which starts after its `/`.
    pub(super) fn stage_path(&self, stage: &crate::ast::AstStageRef) -> Option<(String, Span)> {
        let at = stage.path?;
        let path = slice_span(self.source, at).unwrap_or("").trim();
        Some((path.strip_prefix('/').unwrap_or(path).to_string(), at))
    }

    /// The path and options `stage`, a stage read, writes.
    pub(super) fn stage_read(
        &self,
        stage: &crate::ast::AstStageSource,
    ) -> crate::ir::plan::StageRead {
        let written = |span: Span| slice_span(self.source, span).unwrap_or("").trim();
        let option = |key: &str| {
            stage
                .options
                .as_ref()?
                .entries
                .iter()
                .find(|entry| written(entry.key).eq_ignore_ascii_case(key))
                .map(|entry| {
                    let at = entry.value.span();
                    (
                        crate::ir::span_extract::literal_value_or_name(written(at)),
                        at,
                    )
                })
        };
        crate::ir::plan::StageRead {
            path: self.stage_path(&stage.stage),
            file_format: option("FILE_FORMAT"),
            pattern: option("PATTERN"),
        }
    }

    /// Scan/ModelRef terminal branch of [`Self::lower_base_table_ref`]:
    /// the relation `name` names, a table or a stage with its options
    /// `stage_options`, where no CTE answers it. Resolves to
    /// `RelPlan::ModelRef` when the canonical name matches the active
    /// `ModelCatalog`; otherwise `RelPlan::Scan` with the per-source
    /// `ScanModifier`.
    #[inline(never)]
    pub(super) fn lower_base_table_ref_scan_branch(
        &mut self,
        tr: &AstTableRef,
        name: &AstObjectRef,
        stage: Option<&crate::ast::AstStageSource>,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        self.lower_base_table_ref_scan_branch_with(tr, name, stage, None, from_item_node)
    }

    /// [`Self::lower_base_table_ref_scan_branch`], the scan carrying what a
    /// query of a semantic view asks of it.
    pub(super) fn lower_base_table_ref_scan_branch_with(
        &mut self,
        tr: &AstTableRef,
        name: &AstObjectRef,
        stage: Option<&crate::ast::AstStageSource>,
        semantic: Option<Box<crate::ir::plan::SemanticRequest>>,
        from_item_node: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        let scan_node_id = from_item_node;
        let scan_span = tr.span;
        let scan_table = self.scan_table_named(name, scan_node_id);
        if let Some(alias) = tr.alias.as_ref() {
            self.note_table_alias(name.span, alias.span);
        }
        let scan_alias = tr
            .alias
            .as_ref()
            .map(|a| self.ident_at(a.span, crate::dialect::NameKind::TableAlias));
        if let Some(names) = tr.alias_columns.as_deref() {
            let names = names.iter().map(|name| self.column_at(name.span)).collect();
            self.alias_column_names.insert(scan_node_id, names);
        }

        // -- Model injection check (dbt cross-model refs) ----------
        // A relation the script's own statements made, altered or dropped
        // before here is the script's, whatever another script made of the
        // name. A model not analyzed yet is read as a relation no model
        // answers.
        let model = self
            .model_catalog
            .filter(|_| {
                !scan_table.is_unknown()
                    && !self
                        .relations
                        .names(self.catalog_index, &scan_table, &self.session)
            })
            .and_then(|catalog| match catalog.resolve(&scan_table) {
                ModelResolution::Model(table, entry) => Some((table, entry)),
                ModelResolution::Awaited(_) | ModelResolution::NoModel => None,
            });
        if let Some((model_table, entry)) = model {
            self.register_source(
                scan_node_id,
                scan_alias.clone(),
                Some(IdentKey::new_as(
                    &scan_table.name,
                    crate::dialect::NameKind::TableAlias,
                )),
            );
            // The reference as written, the parts it omits the model's.
            let named = TableRef {
                server: scan_table
                    .server
                    .as_ref()
                    .or(model_table.server.as_ref())
                    .cloned(),
                db: scan_table.db.as_ref().or(model_table.db.as_ref()).cloned(),
                schema: scan_table
                    .schema
                    .as_ref()
                    .or(model_table.schema.as_ref())
                    .cloned(),
                name: scan_table.name.clone(),
                span: scan_table.span,
                unknown: None,
            };
            let known: BTreeSet<IdentKey> = entry
                .constraint_set
                .iter()
                .map(|(name, _)| name.clone())
                .chain(
                    entry
                        .column_lineage
                        .iter()
                        .flat_map(|lineage| lineage.keys().cloned()),
                )
                .collect();
            self.model_known_columns.insert(scan_node_id, known);
            let taint_labels = self.with_catalog_tags(&named, &entry.taint_labels);
            let model_ref = RelPlan::ModelRef {
                model: ResolvedModel {
                    package: named.schema.clone(),
                    name: named.canonical(),
                    base_tables: entry.base_tables.clone(),
                    taint_labels,
                    nullable_columns: entry.nullable_columns.clone(),
                    constraint_set: entry.constraint_set.clone(),
                    column_lineage: entry.column_lineage.clone(),
                    has_filter: entry.has_filter,
                    node_id: scan_node_id,
                },
                columns: Vec::new(),
                alias: scan_alias,
                node_id: scan_node_id,
                span: scan_span,
                hints: Vec::new(),
            };
            let wrapped = self.maybe_wrap_match_recognize(model_ref, tr, from_item_node)?;
            let wrapped = self.maybe_wrap_table_sample(wrapped, tr, from_item_node)?;
            let wrapped = self.maybe_wrap_pivot(wrapped, tr, from_item_node)?;
            let wrapped = self.maybe_wrap_unpivot(wrapped, tr, from_item_node)?;
            return Ok(wrapped);
        }

        // -- Plain Scan terminal --------------------------------------
        let time_travel = tr
            .time_travel
            .as_deref()
            .map(|tt| self.lower_time_travel_clause(tt))
            .transpose()?;
        let changes = tr
            .changes
            .as_deref()
            .map(|c| self.lower_changes_clause(c))
            .transpose()?;
        let lowered_sample = tr
            .sample
            .as_deref()
            .map(|s| self.lower_sample_clause(s))
            .transpose()?;
        let stage_options = stage
            .and_then(|stage| stage.options.as_ref())
            .map(|options| options.span);
        let stage_read = stage.map(|stage| self.stage_read(stage)).filter(|read| {
            read.path.is_some() || read.file_format.is_some() || read.pattern.is_some()
        });
        let resample = match tr.resample.as_deref() {
            Some(resample) => {
                let written = |span: Span| {
                    (
                        slice_span(self.source, span)
                            .unwrap_or("")
                            .trim()
                            .to_string(),
                        span,
                    )
                };
                Some(Box::new(crate::ir::plan::Resample {
                    using: written(resample.using.span),
                    increment: self.lower_expr(&resample.increment, None)?,
                    partition_by: resample
                        .partition_by
                        .iter()
                        .map(|column| written(column.span()))
                        .collect(),
                    span: resample.span,
                }))
            }
            None => None,
        };
        let modifier = ScanModifier {
            stage_options,
            stage_read: stage_read.map(Box::new),
            resample,
            semantic,
            credential: tr.options.as_deref().and_then(|options| {
                options
                    .entries
                    .iter()
                    .filter(|entry| {
                        slice_span(self.source, entry.key_span)
                            .is_some_and(|key| key.eq_ignore_ascii_case("CREDENTIAL"))
                    })
                    .find_map(|entry| {
                        let value = entry.value.as_ref()?.span();
                        Some(Box::new(crate::ir::plan::ScanCredential {
                            name: slice_span(self.source, value)?.trim().to_string(),
                            span: value,
                        }))
                    })
            }),
            time_travel,
            changes,
            sample: lowered_sample.clone(),
            only: tr.only_span,
            table_hints: tr
                .table_hints
                .as_deref()
                .map(|hints| self.lower_scan_table_hints(hints))
                .unwrap_or_default(),
            options: tr
                .options
                .as_deref()
                .map(|options| {
                    options
                        .entries
                        .iter()
                        .map(|entry| {
                            let key = slice_span(self.source, entry.key_span).unwrap_or("");
                            crate::ir::plan::ReadOption {
                                key: (
                                    crate::ir::span_extract::literal_value_or_name(key.trim()),
                                    entry.key_span,
                                ),
                                value_literal: entry.value.as_ref().and_then(|value| {
                                    crate::ir::ddl_plan::written_literal(value, self.source)
                                }),
                            }
                        })
                        .collect()
                })
                .unwrap_or_default(),
            partitions: tr
                .partition_selection
                .as_deref()
                .map(|selection| {
                    selection
                        .partition_name_spans
                        .iter()
                        .map(|span| {
                            (
                                slice_span(self.source, *span).unwrap_or("").to_string(),
                                *span,
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
            streaming: tr.stream_span,
            index_hints: tr
                .index_hints
                .as_deref()
                .into_iter()
                .flatten()
                .map(|hint| crate::ir::plan::IndexHint {
                    kind: match hint.kind {
                        crate::ast::AstIndexHintKind::Use => crate::ir::plan::IndexHintKind::Use,
                        crate::ast::AstIndexHintKind::Force => {
                            crate::ir::plan::IndexHintKind::Force
                        }
                        crate::ast::AstIndexHintKind::Ignore => {
                            crate::ir::plan::IndexHintKind::Ignore
                        }
                    },
                    scope: hint.scope.map(|(scope, _)| match scope {
                        crate::ast::AstIndexHintScope::Join => {
                            crate::ir::plan::IndexHintScope::Join
                        }
                        crate::ast::AstIndexHintScope::OrderBy => {
                            crate::ir::plan::IndexHintScope::OrderBy
                        }
                        crate::ast::AstIndexHintScope::GroupBy => {
                            crate::ir::plan::IndexHintScope::GroupBy
                        }
                    }),
                    indexes: hint
                        .index_name_spans
                        .iter()
                        .map(|span| {
                            (
                                slice_span(self.source, *span).unwrap_or("").to_string(),
                                *span,
                            )
                        })
                        .collect(),
                    span: hint.span,
                })
                .collect(),
            ..ScanModifier::default()
        };
        let scan = self.registered_scan(scan_table, scan_alias, modifier, scan_node_id, scan_span);
        let result = self.maybe_wrap_match_recognize(scan, tr, from_item_node)?;
        let result = if let Some(ts) = lowered_sample {
            RelPlan::TableSample {
                input: Box::new(result),
                sample: ts,
                node_id: from_item_node,
                span: tr.span,
                hints: Vec::new(),
            }
        } else {
            result
        };
        let result = self.maybe_wrap_pivot(result, tr, from_item_node)?;
        let result = self.maybe_wrap_unpivot(result, tr, from_item_node)?;
        Ok(result)
    }

    /// The table `name` names, as a scan of it at `node_id` reads it: noted
    /// uncatalogued where it names no catalog object, and a session table
    /// where it names one.
    pub(super) fn scan_table_named(
        &mut self,
        name: &AstObjectRef,
        node_id: crate::ast::NodeId,
    ) -> TableRef {
        if let (AstTableNameKind::Catalog, Some(written)) =
            (name.name_kind, slice_span(self.source, name.span))
        {
            if self.relations.trigger_rows(written).is_some() {
                self.uncatalogued_sources
                    .insert(node_id, Uncatalogued::TriggerRows);
                let mut table = TableRef::new(written.to_string());
                table.span = Some(name.span);
                return table;
            }
        }
        let table = self.known_on_path(self.table_ref_of_name(name));
        if let Some(why) = uncatalogued_name(name.name_kind, table.is_unknown()) {
            self.uncatalogued_sources.insert(node_id, why);
        }
        self.note_session_table(name);
        table
    }

    /// A scan of `table` at `node_id`, registered as a source under
    /// `alias`, else its name.
    pub(super) fn registered_scan(
        &mut self,
        table: TableRef,
        alias: Option<IdentKey>,
        mut modifier: ScanModifier,
        node_id: crate::ast::NodeId,
        span: Span,
    ) -> RelPlan {
        modifier.given_rows =
            self.uncatalogued_sources.get(&node_id) == Some(&Uncatalogued::TriggerRows);
        self.register_source(
            node_id,
            alias.clone(),
            Some(IdentKey::new_as(
                &table.name,
                crate::dialect::NameKind::TableAlias,
            )),
        );
        self.scan_table_refs.insert(node_id, table.clone());
        RelPlan::Scan {
            table,
            columns: Vec::new(),
            modifier,
            alias,
            node_id,
            span,
            hints: Vec::new(),
        }
    }

    /// T-SQL `RECEIVE`: a `DELETE` of the messages it takes from its queue,
    /// which it reads as the row of each, with its `TOP` and its `WHERE`;
    /// what its column specifiers return, its `OUTPUT`, goes `INTO` its
    /// table variable as an `OUTPUT … INTO` does. A `*` returns each column
    /// and names none.
    pub(super) fn lower_receive(
        &mut self,
        receive: &crate::ast::AstMssqlReceive,
    ) -> Result<RelPlan, LowerError> {
        self.from_scope.clear();
        self.from_aliases.clear();
        self.from_source_order.clear();
        let queue = &receive.queue;
        let read = self.scan_table_named(queue, queue.node_id);
        let target = self.scan_table_named(queue, receive.queue_written);
        let scan = self.registered_scan(
            read,
            None,
            ScanModifier::default(),
            queue.node_id,
            queue.span,
        );
        let predicate = receive
            .where_clause
            .as_ref()
            .map(|expr| self.lower_expr(expr, None))
            .transpose()?;
        let top = receive
            .top
            .as_ref()
            .map(|top| self.lower_dml_top(top))
            .transpose()?;
        let specifiers: Vec<&crate::ast::AstSelectItem> = match &receive.columns.kind {
            crate::ast::AstProjectionKind::Columns(items) => items
                .iter()
                .filter_map(|item| match &item.kind {
                    crate::ast::ProjectionItemKind::SelectItem(si) => Some(si),
                    crate::ast::ProjectionItemKind::JinjaBlock(_) => None,
                })
                .collect(),
            crate::ast::AstProjectionKind::Star(_) => Vec::new(),
        };
        self.push_no_agg_frame();
        self.push_no_window_frame();
        let items = specifiers
            .into_iter()
            .map(|si| {
                Ok(ReturningItem::Expr {
                    expr: self.lower_expr(&si.expr, None)?,
                    alias: None,
                    output: None,
                })
            })
            .collect::<Result<Vec<_>, LowerError>>();
        self.pop_no_window_frame();
        self.pop_no_agg_frame();
        let output = Some(DmlOutput {
            items: items?,
            into_target: receive
                .into
                .as_ref()
                .map(|into| self.table_ref_of_name(into)),
            into_columns: Vec::new(),
            // `RECEIVE` returns its rows to the caller unless it puts them
            // `INTO` a table variable.
            to_caller: receive.into.is_none(),
            span: receive.columns.span,
        });
        Ok(RelPlan::Delete {
            target,
            target_call: None,
            target_node: receive.queue_written,
            target_read_columns: Vec::new(),
            partitions: Vec::new(),
            only: None,
            using: Some(Box::new(scan)),
            target_row: Some(queue.node_id),
            deleted_sources: Vec::new(),
            predicate,
            current_of: None,
            top,
            returning: None,
            output,
            hints: Vec::new(),
            target_hints: Vec::new(),
            node_id: receive.node_id,
            span: receive.span,
        })
    }

    /// Set the block's name-resolution state aside for the body of a
    /// `PIVOT` or `MATCH_RECOGNIZE` over `inner`: the body resolves
    /// names against `inner`'s scope entries and sources alone, a join's
    /// as a star over it lists them ([`Self::collect_wrapper_input`]),
    /// with a name cache of its own, so it reads no name the block cached
    /// and no column of another FROM item.
    pub(super) fn enter_wrapper_body(&mut self, inner: &RelPlan) -> BlockNames {
        let block = BlockNames {
            from_scope: std::mem::take(&mut self.from_scope),
            bindings: std::mem::take(&mut self.bindings),
            remembered: std::mem::take(&mut self.remembered),
            from_aliases: std::mem::take(&mut self.from_aliases),
            from_source_order: std::mem::take(&mut self.from_source_order),
        };
        self.collect_wrapper_input(inner, None);
        block
    }

    /// Restore what [`Self::enter_wrapper_body`] set aside; nothing the
    /// body resolved outlives it.
    pub(super) fn leave_wrapper_body(&mut self, block: BlockNames) {
        self.from_scope = block.from_scope;
        self.bindings = block.bindings;
        self.remembered = block.remembered;
        self.from_aliases = block.from_aliases;
        self.from_source_order = block.from_source_order;
    }
}
