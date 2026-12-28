// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Scopes: registering sources and their columns, wrappers, and resolving a
//! name from a scope.

use super::*;
use crate::context::node_metadata::IdentKey;
use crate::ir::column::{ColumnId, ColumnOrigin};
use crate::ir::normalize::NameKind;
use crate::ir::plan::{ProjectItem, RelPlan, RowsPerMatch, SlotColumn};
use crate::ir::scalar::{ScalarExpr, ScopeId};
use crate::ir::schema::columns_a_match_yields;
use crate::lexer::Span;
use std::collections::{BTreeMap, BTreeSet, HashMap};

impl<'src> LowerCtx<'src> {
    /// Populate `self.from_scope` from the fully-lowered FROM plan.
    ///
    /// The scope records, for each leaf source in the FROM plan,
    /// the source's alias (if any), every column's display name,
    /// and the ColumnId the source node owns. Entries are appended
    /// in traversal order; when two sources expose the same column
    /// name under the same alias (or no alias), the first-seen
    /// entry wins the unqualified lookup in [`Self::lower_column_ref`].
    ///
    /// A column whose [`ColumnBinding::display_name`] is empty is recorded
    /// with no name: none finds it.
    pub(super) fn populate_from_scope(&mut self, from_plan: &RelPlan) {
        self.from_scope.clear();
        self.collect_scope_entries(from_plan, None);
    }

    /// Register a source of the current block under the names a
    /// reference writes before a column — its alias and its own name —
    /// and give the qualifier its scope entries carry: the alias, else
    /// the name. The alias is recorded as the source's. Registering a
    /// source again is a no-op.
    pub(super) fn register_source(
        &mut self,
        node: crate::ast::NodeId,
        alias: Option<IdentKey>,
        name: Option<IdentKey>,
    ) -> Option<IdentKey> {
        let qualifier = alias.clone().or_else(|| name.clone());
        if let Some(alias) = alias.as_ref() {
            self.source_aliases
                .entry(node)
                .or_insert_with(|| alias.clone());
        }
        self.register_from_source(alias.into_iter().chain(name), node);
        qualifier
    }

    /// Walk a FROM-side `RelPlan` subtree, registering each source it
    /// holds and appending one [`FromScopeEntry`] per output
    /// column. A `Scan` is addressed by its alias and its table's name,
    /// a `CteRef` by its alias and the CTE's name, a `ModelRef` by its
    /// alias and the model's own name (the last segment of its
    /// canonical name), the other sources by their alias alone.
    ///
    /// The `override_alias` parameter lets an outer wrapper propagate
    /// its alias down to a pass-through input whose own alias is
    /// `None` (e.g. `FROM (... some inner ...) AS x` where the
    /// inner is wrapped by a filter or sort — such wrappers appear
    /// only if future lowering passes introduce them mid-FROM;
    /// currently FROM lowering produces leaf-level aliased nodes
    /// directly, so this parameter stays `None` at the top call
    /// and is propagated into pass-through operators as a safety
    /// net).
    ///
    /// Closed-enum match: every [`RelPlan`] variant is listed so a
    /// future variant surfaces here during review. Variants that
    /// cannot appear as a FROM source (DML roots, `WithScope`,
    /// `Explain`, `CreateAsQuery`) are documented no-ops.
    pub(super) fn collect_scope_entries(
        &mut self,
        plan: &RelPlan,
        override_alias: Option<IdentKey>,
    ) {
        let start = self.from_scope.len();
        match plan {
            RelPlan::Scan {
                table,
                columns,
                alias,
                node_id,
                ..
            } => {
                let registered = self.register_source(
                    *node_id,
                    alias.clone(),
                    Some(IdentKey::new_as(
                        &table.name,
                        crate::dialect::NameKind::TableAlias,
                    )),
                );
                self.append_scope_columns(columns, override_alias.or(registered), Some(*node_id));
                self.mark_read_through(start, *node_id);
            }
            RelPlan::Values {
                columns,
                alias,
                node_id,
                ..
            } => {
                let registered = self.register_source(*node_id, alias.clone(), None);
                self.append_scope_columns(columns, override_alias.or(registered), Some(*node_id));
                self.mark_read_through(start, *node_id);
            }
            RelPlan::CteRef {
                name,
                columns,
                alias,
                node_id,
                ..
            } => {
                let registered = self.register_source(*node_id, alias.clone(), Some(name.clone()));
                let source = self.closed_source(*node_id);
                self.append_scope_columns(columns, override_alias.or(registered), source);
                self.mark_read_through(start, *node_id);
            }
            RelPlan::ModelRef {
                model,
                columns,
                alias,
                node_id,
                ..
            } => {
                let name = model.name.rsplit('.').next().unwrap_or(&model.name);
                let registered = self.register_source(
                    *node_id,
                    alias.clone(),
                    Some(IdentKey::new_as(name, crate::dialect::NameKind::TableAlias)),
                );
                self.append_scope_columns(columns, override_alias.or(registered), Some(*node_id));
                self.mark_read_through(start, *node_id);
            }
            RelPlan::DerivedTable {
                input,
                columns,
                body_columns,
                alias,
                node_id,
                ..
            } => {
                let registered =
                    self.register_source(*node_id, alias.as_ref().map(|a| a.name.clone()), None);
                let source = self.closed_source(*node_id);
                self.append_scope_columns(columns, override_alias.or(registered), source);
                self.append_carried_columns(*node_id, input, columns, body_columns);
                self.mark_read_through(start, *node_id);
            }
            RelPlan::TableFunction {
                output_columns,
                alias,
                node_id,
                ..
            } => {
                let registered =
                    self.register_source(*node_id, alias.as_ref().map(|a| a.name.clone()), None);
                self.append_scope_columns(
                    output_columns,
                    override_alias.or(registered),
                    Some(*node_id),
                );
                self.mark_read_through(start, *node_id);
            }
            RelPlan::Join { left, right, .. } => {
                // Each side carries its own alias; do not propagate
                // an outer override across a join boundary.
                self.collect_scope_entries(left, None);
                self.collect_scope_entries(right, None);
            }
            // Functions in lockstep, what a `ROWS FROM` item's own block
            // or a select list's generators read: each function's entries,
            // as a lone function there gives its own. The row number is a
            // column no name reaches.
            RelPlan::Lockstep { functions, .. } => {
                for function in functions {
                    self.collect_scope_entries(function, None);
                }
            }
            // Pass-through unary operators that appear as FROM
            // wrappers today (MR / ConnectBy) derive their
            // user-visible columns from their own output lists. A
            // MATCH_RECOGNIZE's input source is walked only to learn
            // which columns it lists: the sources the walk registers are
            // dropped and its entries replaced by the wrapper's, under
            // the alias written after it. A CONNECT BY wraps a whole
            // block, whose columns no source lists.
            RelPlan::MatchRecognize {
                input,
                body,
                node_id,
                ..
            } => {
                // The alias written after the match names its rows, as a
                // source a nested query reaches too.
                let alias = self.wrapper_alias(override_alias, *node_id);
                let aliases = std::mem::take(&mut self.from_aliases);
                let order = std::mem::take(&mut self.from_source_order);
                let start = self.from_scope.len();
                self.collect_wrapper_input(input, alias.clone());
                let input_entries = self.from_scope.split_off(start);
                self.unnamed_columns.remove(node_id);
                self.from_aliases = aliases;
                self.from_source_order = order;
                let mut yielded = columns_a_match_yields(input, body);
                let own = yielded.split_off(yielded.len() - body.measures.len());
                // The declared columns of a table under the match that it
                // passes, which the table's scan lists, before its measures.
                let declared = match body.rows_per_match {
                    RowsPerMatch::AllRows(_) => self.declared_columns_under(input, *node_id),
                    RowsPerMatch::OneRow => Vec::new(),
                };
                let passed: Vec<ColumnId> = declared
                    .iter()
                    .copied()
                    .filter(|column| !yielded.contains(column))
                    .collect();
                self.append_wrapper_columns(&yielded, alias.clone(), &input_entries);
                self.append_scope_columns(&passed, alias.clone(), Some(*node_id));
                self.append_scope_columns(&own, alias, None);
                self.mark_wrapped(start);
                self.mark_read_through(start, *node_id);
                let placed = self.record_wrapper_positions(*node_id, plan, &declared);
                self.name_wrapper_columns(start, *node_id, &placed);
            }
            RelPlan::ConnectBy { output_columns, .. } => {
                self.append_scope_columns(output_columns, override_alias, None);
            }
            RelPlan::Pivot {
                input,
                pivot_columns,
                aggregates,
                output_columns,
                node_id,
                ..
            } => {
                // The input's sources are registered by walking it; the
                // entries that walk appends are replaced by the pivot's
                // own, mirroring `RelPlan::output_schema()` for Pivot:
                // pass-through input columns minus the pivot key and
                // aggregate argument columns, then synthesized pivot
                // output columns. The alias written after the pivot
                // names them all, and the pivoted source.
                let override_alias = self.wrapper_alias(override_alias, *node_id);
                let start = self.from_scope.len();
                self.collect_wrapper_input(input, override_alias.clone());
                let input_entries = self.from_scope.split_off(start);
                self.unnamed_columns.remove(node_id);
                let drop = crate::ir::schema::columns_a_pivot_takes(pivot_columns, aggregates);
                let pass_through: Vec<ColumnId> = input
                    .wrapped_columns()
                    .into_iter()
                    .filter(|c| !drop.contains(c))
                    .collect();
                // A pivot whose value columns the plan cannot count
                // lists its columns by no source a star enumerates.
                let open = self.open_pivots.contains(node_id);
                match open {
                    true => self.append_scope_columns(&pass_through, override_alias.clone(), None),
                    false => self.append_wrapper_columns(
                        &pass_through,
                        override_alias.clone(),
                        &input_entries,
                    ),
                }
                // The declared columns of a table under the pivot that
                // it groups by, which the table's scan lists.
                let declared = self.declared_columns_under(input, *node_id);
                let grouped: Vec<ColumnId> = declared
                    .iter()
                    .copied()
                    .filter(|c| !drop.contains(c) && !pass_through.contains(c))
                    .collect();
                let lister = (!open).then_some(*node_id);
                self.append_scope_columns(&grouped, override_alias.clone(), lister);
                if !open {
                    self.append_scope_columns(output_columns, override_alias, None);
                }
                self.mark_wrapped(start);
                self.mark_read_through(start, *node_id);
                let placed = self.record_wrapper_positions(*node_id, plan, &declared);
                self.name_wrapper_columns(start, *node_id, &placed);
            }
            RelPlan::Unnest {
                input,
                value_column,
                ordinality,
                ..
            } => {
                self.collect_scope_entries(input, override_alias.clone());
                let mut extras = vec![*value_column];
                extras.extend(ordinality.map(|ordinality| ordinality.output));
                self.append_scope_columns(&extras, override_alias, None);
            }
            RelPlan::Unpivot {
                input,
                value_columns,
                name_column,
                unpivoted_columns,
                node_id,
                ..
            } => {
                // Input columns minus the unpivoted source columns, all
                // under the alias written after the unpivot.
                let override_alias = self.wrapper_alias(override_alias, *node_id);
                let mut drop = std::collections::HashSet::new();
                for group in unpivoted_columns {
                    for c in &group.columns {
                        drop.insert(*c);
                    }
                }
                let start = self.from_scope.len();
                self.collect_wrapper_input(input, override_alias.clone());
                self.unnamed_columns.remove(node_id);
                self.from_scope
                    .retain_from(start, |e| !drop.contains(&e.column_id));
                // The declared columns of a table under the unpivot that it
                // passes, which the table's scan lists, then its own.
                let declared = self.declared_columns_under(input, *node_id);
                let listed: BTreeSet<ColumnId> = self.from_scope[start..]
                    .iter()
                    .map(|entry| entry.column_id)
                    .collect();
                let passed: Vec<ColumnId> = declared
                    .iter()
                    .copied()
                    .filter(|c| !drop.contains(c) && !listed.contains(c))
                    .collect();
                self.append_scope_columns(&passed, override_alias.clone(), Some(*node_id));
                let mut extras = vec![*name_column];
                extras.extend(value_columns.iter().copied());
                self.append_scope_columns(&extras, override_alias, None);
                self.mark_wrapped(start);
                self.mark_read_through(start, *node_id);
                let placed = self.record_wrapper_positions(*node_id, plan, &declared);
                self.name_wrapper_columns(start, *node_id, &placed);
            }
            // Pure pass-throughs: propagate into the input. `override_alias`
            // remains None at the top entry; if some future lowering
            // introduces an aliased wrapper it would flow the alias
            // downward, which matches SQL's single-alias visibility.
            RelPlan::Filter { input, .. }
            | RelPlan::Sort { input, .. }
            | RelPlan::Limit { input, .. }
            | RelPlan::TableSample { input, .. } => {
                self.collect_scope_entries(input, override_alias);
            }
            // Transforming unary ops whose `output_columns` define
            // the visible schema, replacing the input's.
            RelPlan::Aggregate { output_columns, .. } => {
                self.append_scope_columns(output_columns, override_alias, None);
            }
            RelPlan::SetOp { columns, .. } => {
                let outputs: Vec<ColumnId> = columns.iter().map(|column| column.output).collect();
                self.append_scope_columns(&outputs, override_alias, None);
            }
            // A Window node passes every input row through and
            // appends window-call outputs. `window_outputs` holds
            // only the appended ids; the visible from-scope must
            // be `input` schema followed by the window outputs.
            RelPlan::Window {
                input,
                window_outputs,
                ..
            } => {
                self.collect_scope_entries(input, override_alias.clone());
                self.append_scope_columns(window_outputs, override_alias, None);
            }
            // Parser-recovery fallback: an opaque FROM has no
            // exposable schema by construction (the subtree's
            // contents were replaced with `Opaque` or `ParseRecovery`
            // because lowering couldn't make sense of them). No entries
            // are contributed; the lineage walk surfaces the opaque
            // region via its own dedicated path.
            RelPlan::ParseRecovery { .. } | RelPlan::Opaque { .. } => {}
            RelPlan::InvalidInput { .. } => {}
            // The remaining variants are statement-level roots or
            // wrappers that the lowering never places under a FROM
            // item. A `Project` only appears as the outermost shape
            // of a SELECT body (inside a `DerivedTable` we recurse
            // through `DerivedTable.columns`, not through the
            // inner `Project`); `WithScope` wraps a whole statement
            // body; DML roots, `Explain`, and `CreateAsQuery` are
            // statement roots. Reaching any of these from
            // `collect_scope_entries` means a lowering pass has
            // changed shape in a way that invalidates the
            // FROM-scope population invariant, and any such change
            // must decide per-variant what entries to contribute
            // before it lands — hence a hard invariant violation
            // here rather than a silent empty scope.
            RelPlan::Project { span, .. }
            | RelPlan::WithScope { span, .. }
            | RelPlan::Insert { span, .. }
            | RelPlan::Update { span, .. }
            | RelPlan::Delete { span, .. }
            | RelPlan::Merge { span, .. }
            | RelPlan::MultiInsert { span, .. }
            | RelPlan::Explain { span, .. }
            | RelPlan::CreateAsQuery { span, .. }
            | RelPlan::CreateTableForm { span, .. } => {
                debug_assert!(
                    false,
                    "collect_scope_entries reached a non-FROM RelPlan variant at span {:?}",
                    span
                );
            }
        }
        self.note_unnamed_columns(start);
    }

    /// Records, for each FROM item the scope entries from `start` on are read
    /// through, the columns it lists whose names are not known.
    fn note_unnamed_columns(&mut self, start: usize) {
        for entry in self.from_scope.iter().skip(start) {
            let Some(item) = entry.item else {
                continue;
            };
            if entry.column_name.is_none() {
                let unnamed = self.unnamed_columns.entry(item).or_default();
                if !unnamed.contains(&entry.column_id) {
                    unnamed.push(entry.column_id);
                }
            }
        }
    }

    /// Walk `input`, the input of a `PIVOT`, `UNPIVOT` or
    /// `MATCH_RECOGNIZE`, for its scope entries, as
    /// [`Self::collect_scope_entries`] does, under the wrapper's `alias`. A
    /// join lists its columns as [`RelPlan::wrapped_columns`] does, all
    /// under the wrapper's alias where it has one.
    pub(super) fn collect_wrapper_input(&mut self, input: &RelPlan, alias: Option<IdentKey>) {
        let RelPlan::Join {
            left,
            right,
            using,
            merges,
            ..
        } = input
        else {
            return self.collect_scope_entries(input, alias);
        };
        self.append_scope_columns(merges.known(), alias.clone(), None);
        let start = self.from_scope.len();
        self.collect_wrapper_input(left, alias.clone());
        self.collect_wrapper_input(right, alias);
        let away = merges.stood_for(using);
        self.from_scope
            .retain_from(start, |entry| !away.contains(&entry.column_id));
    }

    /// The alias the scope entries of the `PIVOT` or `UNPIVOT` at `node`
    /// carry: `outer`, else the alias written after the wrapper, which
    /// is then registered as a name of the wrapped source.
    pub(super) fn wrapper_alias(
        &mut self,
        outer: Option<IdentKey>,
        node: crate::ast::NodeId,
    ) -> Option<IdentKey> {
        if outer.is_some() {
            return outer;
        }
        let alias = self.result_aliases.get(&node).cloned()?;
        self.register_from_source([alias.clone()], node);
        Some(alias)
    }

    /// `reference` as the source of the columns it lists, unless a star
    /// never enumerates it.
    pub(super) fn closed_source(
        &self,
        reference: crate::ast::NodeId,
    ) -> Option<crate::ast::NodeId> {
        (!self.open_references.contains(&reference)).then_some(reference)
    }

    /// Append an entry per column of `columns`, each listed by
    /// `source`.
    pub(super) fn append_scope_columns(
        &mut self,
        columns: &[ColumnId],
        source_alias: Option<IdentKey>,
        source: Option<crate::ast::NodeId>,
    ) {
        for id in columns {
            self.push_scope_column(*id, source_alias.clone(), source);
        }
    }

    /// Append, for the derived table at `node` over `input`, an entry under
    /// each table name it carries for each column it lists (`columns`,
    /// paired with `body_columns`) that the body's root item reads from a
    /// source under that name: a table column of the name's source, or a
    /// column read under the name below. A column a `USING` join merges is
    /// listed under neither side's name: each side's own column of the name
    /// is, read under that name.
    pub(super) fn append_carried_columns(
        &mut self,
        node: crate::ast::NodeId,
        input: &RelPlan,
        columns: &[ColumnId],
        body_columns: &[SlotColumn],
    ) {
        let Some(names) = self.carried_of.get(&node) else {
            return;
        };
        let names: Vec<(crate::ast::NodeId, CarriedName)> = names
            .iter()
            .filter_map(|name| Some((*name, self.carried_names.get(name)?.clone())))
            .collect();
        // The carried name a column of the body's sources is read under.
        let qualifier_of = |this: &Self, read: ColumnId| -> Option<IdentKey> {
            this.carried_columns.get(&read).cloned().or_else(|| {
                let Some(ColumnOrigin::Table { table_node, .. }) =
                    this.allocator.bindings().get(read).map(|b| &b.origin)
                else {
                    return None;
                };
                names
                    .iter()
                    .find(|(_, name)| name.source == *table_node)
                    .map(|(_, name)| name.qualifier.clone())
            })
        };
        let Some((_, items)) = input.naming_select_at_root() else {
            return;
        };
        for (column, body) in columns.iter().zip(body_columns) {
            let read = body.column().and_then(|body| {
                items.iter().find_map(|item| {
                    let ProjectItem::Expr(e) = item else {
                        return None;
                    };
                    let ScalarExpr::Column { column, .. } = &e.expr else {
                        return None;
                    };
                    (e.output == body).then_some(*column)
                })
            });
            let Some(read) = read else {
                continue;
            };
            let merged = match self.allocator.bindings().get(read).map(|b| &b.origin) {
                Some(ColumnOrigin::Merged { value, .. }) => Some(value.columns()),
                Some(
                    ColumnOrigin::Table { .. }
                    | ColumnOrigin::Computed { .. }
                    | ColumnOrigin::SetOp { .. }
                    | ColumnOrigin::OuterRef { .. }
                    | ColumnOrigin::RecursiveRef { .. }
                    | ColumnOrigin::Unattributed { .. }
                    | ColumnOrigin::Variable { .. },
                )
                | None => None,
            };
            if let Some(sides) = merged {
                let written = self
                    .allocator
                    .bindings()
                    .get(*column)
                    .map(|b| b.display_name.written())
                    .unwrap_or_default();
                let span = input.span();
                for side in sides {
                    let Some(qualifier) = qualifier_of(self, side) else {
                        continue;
                    };
                    let Some((sub, _)) = names.iter().find(|(_, name)| name.qualifier == qualifier)
                    else {
                        continue;
                    };
                    let own = self.alloc_source_col(*sub, &written, span);
                    self.push_scope_column(own, Some(qualifier), Some(node));
                }
                continue;
            }
            let Some(qualifier) = qualifier_of(self, read) else {
                continue;
            };
            self.carried_columns.insert(*column, qualifier.clone());
            self.push_scope_column(*column, Some(qualifier), Some(node));
        }
    }

    /// Append an entry per column of a wrapper over a FROM item,
    /// each listed by the source that lists it among `input`'s entries.
    pub(super) fn append_wrapper_columns(
        &mut self,
        columns: &[ColumnId],
        source_alias: Option<IdentKey>,
        input: &[FromScopeEntry],
    ) {
        let listed_by: BTreeMap<ColumnId, crate::ast::NodeId> = input
            .iter()
            .filter_map(|entry| entry.source.map(|source| (entry.column_id, source)))
            .collect();
        for id in columns {
            let source = listed_by.get(id).copied();
            self.push_scope_column(*id, source_alias.clone(), source);
        }
    }

    pub(super) fn push_scope_column(
        &mut self,
        id: ColumnId,
        source_alias: Option<IdentKey>,
        source: Option<crate::ast::NodeId>,
    ) {
        let Some(binding) = self.allocator.bindings().get(id) else {
            return;
        };
        let named = !binding.display_name.is_empty();
        let column_name = named.then(|| binding.display_name.key());
        self.from_scope.push(FromScopeEntry {
            source_alias,
            column_name,
            column_id: id,
            source,
            item: None,
            wrapped: false,
        });
    }

    /// The columns the catalog declares for the table the scan at `node`
    /// reads that are registered on it, in declared order; none where no
    /// catalog is attached, `node` is no scan, or the catalog does not
    /// know the table.
    pub(super) fn declared_columns_registered(&self, node: crate::ast::NodeId) -> Vec<ColumnId> {
        let Some(table) = self.scan_table_refs.get(&node) else {
            return Vec::new();
        };
        self.catalog_col_names_for_table(table)
            .iter()
            .filter_map(|name| {
                self.columns
                    .get_named(node, &IdentKey::new_as(name, NameKind::Column))
            })
            .collect()
    }

    /// Whether `name`, read through the FROM item at `node` and written
    /// quoted where `quoted`, may be a value column of a pivot whose value
    /// columns the plan cannot name: the item is such a pivot over a table
    /// whose columns the catalog knows ([`Self::columns_known`]), the table
    /// declares no column of the name, and the name is written quoted. Such
    /// a column is named by its value as a literal writes it, quotes
    /// included, which no bare name is.
    pub(super) fn may_be_a_pivoted_value(
        &self,
        node: crate::ast::NodeId,
        name: &IdentKey,
        quoted: bool,
    ) -> bool {
        if !quoted || !self.open_pivots.contains(&node) {
            return false;
        }
        let Some(table) = self.scan_table_refs.get(&node) else {
            return false;
        };
        let Some(catalogued) = self
            .catalogued_table(table)
            .filter(|t| self.columns_known(t))
        else {
            return false;
        };
        let mut declared = catalogued.columns.iter();
        !declared.any(|column| IdentKey::new_as(&column.name.name, NameKind::Column) == *name)
    }

    /// Register on the scan at `node` every column the catalog declares
    /// for its table, each once; `span` is where the read that lists them
    /// is written. No-op where [`Self::declared_columns_registered`]
    /// would find none to look for.
    pub(super) fn register_declared_columns(&mut self, node: crate::ast::NodeId, span: Span) {
        let Some(table) = self.scan_table_refs.get(&node).cloned() else {
            return;
        };
        for name in self.catalog_col_names_for_table(&table) {
            self.alloc_table_col(node, &name, span);
        }
    }

    /// The declared columns registered on the scan at `node`
    /// ([`Self::declared_columns_registered`]) where `input`, the input of
    /// a wrapper over the FROM item at `node`, is that table; none
    /// otherwise.
    pub(super) fn declared_columns_under(
        &self,
        input: &RelPlan,
        node: crate::ast::NodeId,
    ) -> Vec<ColumnId> {
        match is_table_source(input) {
            true => self.declared_columns_registered(node),
            false => Vec::new(),
        }
    }

    /// Record the columns `wrapper`, the `PIVOT`, `UNPIVOT` or
    /// `MATCH_RECOGNIZE` over the FROM item at `node`, places, where its
    /// node places any. `table` is every column of the table under it, in
    /// the catalog's order, where the wrapper lists them; empty where it
    /// does not. They are the table's positions only where the catalog
    /// records the order of its columns. Where it places none, what is
    /// recorded of the item stands: a reference under the wrapper does not
    /// say what it places, and a column the wrapper passes through at the
    /// place the item has it has no column dropped before it. Returns the
    /// columns the wrapper places.
    pub(super) fn record_wrapper_positions(
        &mut self,
        node: crate::ast::NodeId,
        wrapper: &RelPlan,
        table: &[ColumnId],
    ) -> Vec<ColumnId> {
        let ordered = self.records_column_order(node);
        let placed = wrapper
            .positional_columns_with(&mut |scan| {
                (scan == node && ordered && !table.is_empty()).then(|| table.to_vec())
            })
            .known;
        if !placed.is_empty() {
            self.placed_columns.insert(node, placed.clone());
        }
        placed
    }

    /// Name the scope entries from `start` on, the columns of the wrapper
    /// over the FROM item at `node`, by the column list written after its
    /// alias: the column at each position in `placed` takes the name
    /// written there. A name at a position the wrapper does not place
    /// names no column.
    pub(super) fn name_wrapper_columns(
        &mut self,
        start: usize,
        node: crate::ast::NodeId,
        placed: &[ColumnId],
    ) {
        let Some(names) = self.result_alias_columns.get(&node) else {
            return;
        };
        let renamed: HashMap<ColumnId, IdentKey> =
            placed.iter().copied().zip(names.iter().cloned()).collect();
        self.from_scope.rename_from(start, &renamed);
    }

    /// Mark the scope entries from `start` on as a wrapper's: the columns
    /// a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` over a FROM item lists.
    pub(super) fn mark_wrapped(&mut self, start: usize) {
        self.from_scope.mark_wrapped_from(start);
    }

    /// Record the FROM source `item` on the scope entries from `start` on
    /// that carry none.
    pub(super) fn mark_read_through(&mut self, start: usize, item: crate::ast::NodeId) {
        self.from_scope.read_through_from(start, item);
    }

    /// Catalog-driven classification of an unqualified column
    /// reference in a multi-source FROM scope. Walks
    /// `from_source_order`, looks up each source's [`TableRef`] in
    /// `scan_table_refs`, queries the attached `catalog_index` for
    /// that table's columns, and reports:
    ///
    /// - [`UnqualifiedColumnResolution::Unique(node)`] iff **exactly
    ///   one** in-scope source is known to expose the column. The
    ///   caller routes the binding to `node` so taint / lineage /
    ///   nullability seeded at that Scan reach the output column.
    /// - [`UnqualifiedColumnResolution::Ambiguous`] when two or more
    ///   in-scope sources expose the column. The caller leaves the
    ///   column unattributed and records it as ambiguous so
    ///   `CAT-COL-AMBIGUOUS` can fire on the public
    ///   `ColumnReferenceEvent.is_ambiguous`.
    /// - [`UnqualifiedColumnResolution::Absent`] when no in-scope
    ///   source can have the column: `sources` is empty, or each is
    ///   known not to have it: a table the catalog lists every column
    ///   of without it, a table function whose every column is known
    ///   without it, the one-row source of a FROM-less block, or a
    ///   reference that lists every column it has
    ///   ([`Self::lists_every_column`]: a column it lists under the name
    ///   is a scope entry, asked for before this).
    /// - [`UnqualifiedColumnResolution::Only(node)`] when no source is
    ///   known to have the column and `node` is the only one that could:
    ///   valid SQL then reads the column of `node`.
    /// - [`UnqualifiedColumnResolution::None`] otherwise: no source is
    ///   known to have the column and two or more could.
    ///
    /// A table function source exposes the columns it is known to yield
    /// ([`Self::yielded_columns`]) as a table the catalog declares them on
    /// does, and could have any other unless they are every column it
    /// yields; a model reference exposes the columns its model's export
    /// names, unless an alias's column list renames columns at positions
    /// the plan does not know, and could have any other, since an export
    /// is not said to be every column a model has. The other sources
    /// without a [`TableRef`] entry (a reference over a star that is not
    /// complete) and tables the catalog does not know could have any
    /// column.
    pub(super) fn classify_unqualified_column_resolution(
        &self,
        name: &IdentKey,
        sources: &[crate::ast::NodeId],
    ) -> UnqualifiedColumnResolution {
        let mut hit: Option<crate::ast::NodeId> = None;
        // The first source that could have the column, and whether
        // another could too.
        let mut could: Option<crate::ast::NodeId> = None;
        let mut several_could = false;
        for source in sources {
            if self.row_sources.contains(source) || self.lists_every_column(*source) {
                continue;
            }
            // A name an alias's column list gives is the source's.
            let alias_names = self.alias_column_names.get(source);
            let declared = if alias_names.is_some_and(|names| names.contains(name)) {
                Some(true)
            } else if let Some(exported) = self.model_known_columns.get(source) {
                (alias_names.is_none() && exported.contains(name)).then_some(true)
            } else {
                match self.function_columns.get(source) {
                    Some(yielded) => {
                        let has = yielded.has(name);
                        (has || yielded.complete).then_some(has)
                    }
                    None => self
                        .scan_table_refs
                        .get(source)
                        .and_then(|table_ref| self.catalog_declares(table_ref, name)),
                }
            };
            // One of its columns has a name that is not known.
            let declared =
                declared.filter(|has| *has || !self.unnamed_columns.contains_key(source));
            match declared {
                None if could.is_some() => several_could = true,
                None => could = Some(*source),
                Some(false) => {}
                Some(true) if hit.is_some() => return UnqualifiedColumnResolution::Ambiguous,
                Some(true) => hit = Some(*source),
            }
        }
        match (hit, could) {
            (Some(node), _) => UnqualifiedColumnResolution::Unique(node),
            (None, Some(_)) if several_could => UnqualifiedColumnResolution::None,
            (None, Some(node)) => UnqualifiedColumnResolution::Only(node),
            (None, None) => UnqualifiedColumnResolution::Absent,
        }
    }

    /// Whether `source` lists every column it has, by its name: a name it
    /// does not list is no column of it.
    pub(super) fn lists_every_column(&self, source: crate::ast::NodeId) -> bool {
        self.lists_every_place(source) && !self.unnamed_columns.contains_key(&source)
    }

    /// Whether `source` lists every column it has, whether or not it knows
    /// each one's name, and stands under no `PIVOT` whose value columns the
    /// plan cannot count: a `CteRef` or `DerivedTable` whose body places
    /// every column it has, each a column of the reference, a `VALUES` list,
    /// or an item a `MATCH_RECOGNIZE` giving one row per match wraps.
    pub(super) fn lists_every_place(&self, source: crate::ast::NodeId) -> bool {
        (self.listing_references.contains(&source)
            || self.values_sources.contains(&source)
            || self.one_row_matches.contains(&source))
            && !self.open_pivots.contains(&source)
    }

    /// The source among `sources` an unqualified `name` no scope entry
    /// names belongs to: the only one, else the one known to have the
    /// column, else the only one that could.
    pub(super) fn unqualified_source(
        &self,
        name: &IdentKey,
        sources: &[crate::ast::NodeId],
    ) -> UnqualifiedColumnResolution {
        // An item a match giving one row per match wraps holds no name it
        // does not list: the name is no column of the table it wraps.
        if let [only] = sources {
            if !self.one_row_matches.contains(only) {
                return UnqualifiedColumnResolution::Unique(*only);
            }
        }
        self.classify_unqualified_column_resolution(name, sources)
    }

    /// Whether a source among `sources` of `from_source_order` that lies
    /// outside the join whose merged column `merged` is is known to have
    /// `name`: it lists the name, or the catalog declares it on its table
    /// (as [`Self::classify_unqualified_column_resolution`] reads it). The
    /// join has then not merged every column of the name: an unqualified
    /// `name` is ambiguous between the merged column and that source's,
    /// as it is between any two sources known to have it.
    pub(super) fn declared_outside_merge(
        &self,
        merged: ColumnId,
        name: &IdentKey,
        sources: std::ops::Range<usize>,
    ) -> bool {
        let Some(&(from, to)) = self.merge_extents.get(&merged) else {
            return false;
        };
        let from = from.clamp(sources.start, sources.end);
        let to = to.clamp(from, sources.end);
        let declared = |outside: &[crate::ast::NodeId]| match self
            .classify_unqualified_column_resolution(name, outside)
        {
            UnqualifiedColumnResolution::Unique(_) | UnqualifiedColumnResolution::Ambiguous => true,
            UnqualifiedColumnResolution::Only(_)
            | UnqualifiedColumnResolution::None
            | UnqualifiedColumnResolution::Absent => false,
        } || self
            .from_scope
            .whole()
            .named(name)
            .any(|entry| entry.item.is_some_and(|item| outside.contains(&item)));
        declared(&self.from_source_order[sources.start..from])
            || declared(&self.from_source_order[to..sources.end])
    }

    /// Look up a column in `from_scope`.
    ///
    /// - When `qualifier` is `Some(alias)`, entries whose
    ///   `source_alias` equals `alias` are considered; this
    ///   resolves `x.col` to the column `col` owned by source
    ///   aliased / named `x`.
    /// - When `qualifier` is `None`, every entry is considered;
    ///   first match wins (matches SQL's "ambiguous reference"
    ///   tolerance).
    pub(super) fn resolve_from_scope(
        &self,
        qualifier: Option<&IdentKey>,
        name: &IdentKey,
    ) -> Option<ColumnId> {
        scope_lookup(self.from_scope.whole(), qualifier, name)
    }

    /// Resolve a qualified reference against the enclosing (outer) FROM
    /// scopes for correlation. Returns the resolved [`ColumnId`] paired
    /// with the **correlation depth** as a [`ScopeId`]: frames are
    /// iterated innermost-first, so depth 1 is the immediate parent, 2
    /// the grandparent, etc. Depth (not an absolute lowered scope id) is
    /// the right marker for [`ScalarExpr::OuterRef::scope`] because it is
    /// position-independent — structurally-identical correlated
    /// subqueries fingerprint alike.
    pub(super) fn resolve_outer_from_scope(
        &self,
        qualifier: Option<&IdentKey>,
        name: &IdentKey,
    ) -> Option<(ScopeId, ColumnId)> {
        self.outer_from_scope_frames
            .iter()
            .rev()
            .enumerate()
            .find_map(|(idx, frame)| {
                let depth = ScopeId(idx as u32 + 1);
                scope_lookup(frame.whole(), qualifier, name).map(|column| (depth, column))
            })
    }
}
