// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Seeding the catalog context, allocating scopes and columns, a CTE's rows,
//! and the frames aggregates and windows are lowered in.

use super::*;
use crate::context::node_metadata::{IdentKey, TableRef};
use crate::ir::catalog_context::{ColumnMetadata, TableColumns, TagRef};
use crate::ir::column::{
    ColumnId, ColumnKey, ColumnName, ColumnOrigin, MergedValue, WrittenColumn,
};
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    AggregateCall, CteBinding, CteBody, JoinKind, RelPlan, ResolvedModel, WindowCall,
};
use crate::ir::queries::RowStep;
use crate::ir::scalar::ScopeId;
use crate::lexer::Span;

impl<'src> LowerCtx<'src> {
    /// Resolve `table` against the attached [`CatalogIndex`] (with
    /// session defaults applied) and seed `self.catalog_ctx` with
    /// its column tags + table tags. `columns` is the `Scan`'s
    /// `ColumnId` list — only columns whose `display_name` matches
    /// a catalog column receive metadata; the rest are silently
    /// skipped (an unresolvable column simply produces no tags).
    /// `node` is the scan's or the target's: one the catalog is never asked
    /// for ([`Self::uncatalogued_sources`]) has no presence in it, and
    /// reads what [`Self::source_table`] gives.
    pub(super) fn seed_catalog_ctx_from_scan(
        &mut self,
        node: crate::ast::NodeId,
        table: &TableRef,
        columns: &[ColumnId],
    ) {
        if let Some(Uncatalogued::TriggerRows) = self.uncatalogued_sources.get(&node) {
            if let Some(rows) = self.relations.trigger_rows(&table.name) {
                for &column in columns {
                    let name = self
                        .allocator
                        .bindings()
                        .get(column)
                        .map(|binding| binding.display_name.key());
                    self.seed_row_column(column, name.as_ref(), rows);
                }
            }
            return;
        }
        let found = self.source_table(node, table);
        // The presence outcome the public `TableEvent.in_catalog`
        // projection fires `CAT-TBL-UNKNOWN` on, where the catalog says
        // one. Keyed under the *as-written* `TableRef` so the lookup at
        // the `Scan` node matches.
        if let Some(in_catalog) = self
            .catalog_index
            .filter(|_| !self.uncatalogued_sources.contains_key(&node))
            .and_then(|index| index.table_presence(table, found))
        {
            self.catalog_ctx
                .insert_table_in_catalog(table.clone(), in_catalog);
            self.record_table_searched(table, in_catalog);
        }
        // A table known only by the rows written into it gives what they
        // hold.
        let Some(catalog_table) = found.or_else(|| self.written_table(node, table)) else {
            return;
        };
        // Without a catalog, what the script's relations hold of a table
        // says nothing of what a catalog has.
        let columns_known = self.catalog_index.is_some() && self.columns_known(catalog_table);

        // Build per-column lookup keyed by normalized name. The
        // catalog stores names verbatim (often UPPERCASE for
        // Snowflake); user code references them in any case;
        // `IdentKey::new_as` normalizes to a single comparable form.
        let mut by_name: std::collections::HashMap<IdentKey, &crate::catalog::CatalogColumn> =
            std::collections::HashMap::with_capacity(catalog_table.columns.len());
        for col in &catalog_table.columns {
            by_name.insert(IdentKey::new_as(&col.name.name, NameKind::Column), col);
        }

        // Per-column constraints from the table-level constraint list:
        // PK / Unique → mark `is_primary_key` / `is_unique` on every
        // column the constraint mentions. FK → record an `FkTarget`
        // pointing at the referenced table+column. Multi-column FKs
        // attach a `FkTarget` to *each* local column on the LEFT side
        // (each pairs with the matching position on the RIGHT side).
        // The full FK list is also recorded on the catalog sidecar
        // under the table key so `Q-JOIN-FKVIOL-CENH` can detect
        // "this table has FKs declared but the join used different
        // columns" without consulting the upstream `CatalogIndex`.
        let mut pk_cols: std::collections::HashSet<IdentKey> = std::collections::HashSet::new();
        let mut unique_cols: std::collections::HashSet<IdentKey> = std::collections::HashSet::new();
        // Columns that are the SOLE member of some PK or UNIQUE
        // constraint (arity 1). Distinct from pk_cols / unique_cols,
        // which flatten composite constraints. Drives fan-out
        // detection in `join_pair_unique_key_backed`.
        let mut solo_unique_cols: std::collections::HashSet<IdentKey> =
            std::collections::HashSet::new();
        let mut fk_targets: std::collections::HashMap<IdentKey, crate::ir::FkTarget> =
            std::collections::HashMap::new();
        let mut fk_edges: Vec<crate::ir::FkEdge> = Vec::new();
        // Each PK / UNIQUE constraint's columns, whatever its arity.
        let mut keys: Vec<Vec<IdentKey>> = Vec::new();
        for cons in &catalog_table.constraints {
            let named = || -> Vec<IdentKey> {
                cons.columns
                    .iter()
                    .map(|c| IdentKey::new_as(&c.name, NameKind::Column))
                    .collect()
            };
            match cons.kind {
                crate::catalog::CatalogConstraintKind::PrimaryKey => {
                    let key = named();
                    pk_cols.extend(key.iter().cloned());
                    if let [solo] = key.as_slice() {
                        solo_unique_cols.insert(solo.clone());
                    }
                    keys.push(key);
                }
                crate::catalog::CatalogConstraintKind::Unique => {
                    let key = named();
                    unique_cols.extend(key.iter().cloned());
                    if let [solo] = key.as_slice() {
                        solo_unique_cols.insert(solo.clone());
                    }
                    keys.push(key);
                }
                crate::catalog::CatalogConstraintKind::ForeignKey => {
                    let Some(ref_obj) = cons.ref_table.as_ref() else {
                        continue;
                    };
                    let ref_table = TableRef {
                        server: None,
                        db: Some(ref_obj.database.name.clone()),
                        schema: Some(ref_obj.schema.name.clone()),
                        name: ref_obj.name.name.clone(),
                        span: None,
                        unknown: None,
                    };
                    // Pre-compute the full local-column tuple once
                    // per constraint so every emitted edge can carry
                    // a clone — sibling-completeness checks at join
                    // classification time consult this directly
                    // instead of reconstructing the constraint
                    // grouping from a flat edge list.
                    let composite_columns = named();
                    for (i, local_col) in cons.columns.iter().enumerate() {
                        let Some(remote_col) = cons.ref_columns.get(i) else {
                            continue;
                        };
                        let local_key = IdentKey::new_as(&local_col.name, NameKind::Column);
                        let remote_key = IdentKey::new_as(&remote_col.name, NameKind::Column);
                        fk_targets.insert(
                            local_key.clone(),
                            crate::ir::FkTarget {
                                ref_table: ref_table.clone(),
                                ref_column_name: remote_key.clone(),
                            },
                        );
                        fk_edges.push(crate::ir::FkEdge {
                            local_column_name: local_key,
                            ref_table: ref_table.clone(),
                            ref_column_name: remote_key,
                            composite_columns: composite_columns.clone(),
                        });
                    }
                }
                crate::catalog::CatalogConstraintKind::Unknown => {}
            }
        }
        if !fk_edges.is_empty() {
            self.catalog_ctx.insert_table_fks(table.clone(), fk_edges);
        }
        // A column of a relation a script made from a query whose rows hold
        // no value twice in it is a key of the relation.
        for column in &catalog_table.columns {
            let key = IdentKey::new_as(&column.name.name, NameKind::Column);
            let unique = self
                .relations
                .column_value(catalog_table, &key)
                .is_some_and(|value| value.unique);
            if unique && !keys.iter().any(|held| held.as_slice() == [key.clone()]) {
                keys.push(vec![key]);
            }
        }
        if !keys.is_empty() {
            self.catalog_ctx.insert_table_keys(table.clone(), keys);
        }

        // Build per-column (ColumnKey, ColumnId) pairs so the
        // catalog sidecar can answer `resolve_table_columns(table)`
        // for cardinality / temporal queries. Without this the
        // post-attach IR queries cannot enumerate a Scan's columns
        // by name; a position is listed under no name.
        let mut table_pairs: Vec<(ColumnKey, ColumnId)> = Vec::with_capacity(columns.len());
        for &cid in columns {
            let Some(binding) = self.allocator.bindings().get(cid) else {
                continue;
            };
            let key = binding.display_name.key();
            // Record the authoritative scan origin even when the
            // matched catalog column carries no metadata (so the
            // join-key reverse lookup still resolves a TableRef).
            let origin_key = match binding.origin.table_column() {
                Some(WrittenColumn::Position(index)) => ColumnKey::Position(*index),
                Some(WrittenColumn::Others) => ColumnKey::Others,
                Some(WrittenColumn::Name(_)) | None => ColumnKey::Name(key.clone()),
            };
            table_pairs.push((origin_key.clone(), cid));
            self.catalog_ctx
                .insert_column_origin(cid, table.clone(), origin_key.clone());
            let position = match origin_key {
                ColumnKey::Name(_) => None,
                ColumnKey::Position(index) => Some(index),
                // The columns a table has beside those listed carry the tags
                // of the table alone.
                ColumnKey::Others => continue,
            };
            // Record catalog-presence outcome for this column: true
            // when the scan-bound name matched a declared catalog
            // column, false when alloc-on-first-use produced a
            // dangler (typo, dropped column, mis-qualified ref).
            // Drives `CAT-COL-UNKNOWN`. Recorded for every scan-
            // bound `ColumnId` regardless of whether the catalog
            // column carried per-column metadata. A column of a table
            // whose columns are not known has no outcome; one the
            // catalog names still has its metadata.
            //
            // A position the catalog does not place may be any listed
            // column of the table: it holds the tags of each, and is in
            // the catalog where the table has a column there.
            if let Some(position) = position {
                if let Some(listed) = self.listed_columns(catalog_table) {
                    if columns_known {
                        let within =
                            usize::try_from(position).is_ok_and(|position| position < listed.len());
                        self.catalog_ctx.insert_column_in_catalog(cid, within);
                    }
                    let mut tags: Vec<TagRef> = Vec::new();
                    for tag in listed.iter().flat_map(|column| &column.tags) {
                        let tag = TagRef {
                            qualified_name: tag.qualified_name(),
                            value: tag.tag_value.clone(),
                        };
                        if !tags.contains(&tag) {
                            tags.push(tag);
                        }
                    }
                    if !tags.is_empty() {
                        self.catalog_ctx.insert_column_metadata(
                            cid,
                            ColumnMetadata {
                                nullable: None,
                                nullable_from: None,
                                default: None,
                                constraints: crate::ir::ColumnConstraints::default(),
                                tags,
                                policy: None,
                                data_type: None,
                                data_type_from: None,
                                fk_target: None,
                            },
                        );
                    }
                }
                continue;
            }
            if columns_known {
                self.record_column_presence(cid, &key, by_name.contains_key(&key));
            }
            let value = self.relations.column_value(catalog_table, &key);
            if let Some(value) = value {
                let held = self.relations.made_as(catalog_table);
                self.seed_made_value(cid, value, held);
            }
            let Some(catalog_col) = by_name.get(&key) else {
                continue;
            };
            let tags: Vec<TagRef> = catalog_col
                .tags
                .iter()
                .map(|t| TagRef {
                    qualified_name: t.qualified_name(),
                    value: t.tag_value.clone(),
                })
                .collect();
            // Rows that hold none hold none in any column.
            let mut constraints = value
                .map(|value| value.constraints.clone())
                .unwrap_or_default();
            constraints.holds_no_row = self.relations.holds_no_row(catalog_table);
            if constraints != crate::ir::constraint_types::IrColumnConstraints::default() {
                self.catalog_ctx
                    .insert_column_value_constraints(cid, constraints);
            }
            // A column a script made from a query is a key of its rows
            // where no two of them hold one value in it.
            let made_unique = value.is_some_and(|value| value.unique);
            // A column that may be NULL holds none where no row written does.
            let held = value.and_then(|value| value.nullable);
            let nullable = match held {
                Some(false) => Some(false),
                Some(true) | None => catalog_col.nullable.or(held),
            };
            let is_pk = pk_cols.contains(&key);
            let is_unique = unique_cols.contains(&key) || made_unique;
            let is_solo_unique_key = solo_unique_cols.contains(&key) || made_unique;
            let fk_target = fk_targets.get(&key).cloned();
            // Only emit metadata when at least one fact is
            // resolvable. An entry with all-default fields is
            // semantically identical to "no entry" for every
            // current consumer (taint, nullability seed, policy,
            // cardinality / temporal classification all check the
            // corresponding sub-field before reading it), but
            // emitting empty entries would needlessly bloat the
            // sidecar for the common catalog-with-no-tags case.
            if tags.is_empty()
                && nullable.is_none()
                && catalog_col.data_type.is_none()
                && !is_pk
                && !is_unique
                && fk_target.is_none()
            {
                continue;
            }
            let meta = ColumnMetadata {
                nullable,
                nullable_from: nullable
                    .filter(|nullable| catalog_col.nullable == Some(*nullable))
                    .map(|_| catalog_col.declared.nullable),
                default: None,
                constraints: crate::ir::ColumnConstraints {
                    is_primary_key: is_pk,
                    is_unique,
                    is_solo_unique_key,
                    check: None,
                },
                tags,
                policy: None,
                data_type: catalog_col.data_type.clone(),
                data_type_from: catalog_col
                    .data_type
                    .as_ref()
                    .map(|_| catalog_col.declared.data_type),
                fk_target,
            };
            self.catalog_ctx.insert_column_metadata(cid, meta);
        }
        if !table_pairs.is_empty() {
            self.catalog_ctx
                .insert_table_columns(table.clone(), TableColumns::of_keys(table_pairs));
        }

        // Table-level tags: every column of the scan inherits
        // them at taint-derivation time via
        // `CatalogContext::resolve_table_tags`. Stored under the
        // *as-written* `TableRef` (not the session-resolved one)
        // so the lookup at `RelPlan::Scan` uses the same key the
        // scan node carries.
        let table_tags: Vec<TagRef> = catalog_table
            .tags
            .iter()
            .map(|t| TagRef {
                qualified_name: t.qualified_name(),
                value: t.tag_value.clone(),
            })
            .collect();
        if !table_tags.is_empty() {
            self.catalog_ctx
                .insert_table_tags(table.clone(), table_tags);
        }

        // Table-level row count estimate is
        // consumed by the IR's cardinality queries
        // (`is_high_cardinality_column`, large-table heuristics).
        // Stored under the *as-written* `TableRef` so the lookup
        // at `RelPlan::Scan` uses the same key the scan node
        // carries.
        if let Some(row_count) = catalog_table.row_count_estimate {
            self.catalog_ctx
                .insert_table_row_count(table.clone(), row_count);
        }

        // Capture the temporal-typed columns up-front from the full
        // `CatalogTable.columns` list — the per-column `column_metadata`
        // seed below only stamps the scan-referenced subset, which
        // would silently miss unreferenced DATE/TIMESTAMP columns.
        // Names feed the public `TemporalJoinTable.temporal_column_names`;
        // the `bool` flag is the cached "any" answer for hot-path
        // consumers.
        let temporal_column_names: Vec<crate::context::node_metadata::IdentKey> = catalog_table
            .columns
            .iter()
            .filter(|c| {
                c.data_type
                    .as_deref()
                    .map(crate::ir::catalog::is_temporal_data_type)
                    .unwrap_or(false)
            })
            .map(|c| {
                crate::context::node_metadata::IdentKey::new_as(&c.name.name, NameKind::Column)
            })
            .collect();
        let has_temporal_column = !temporal_column_names.is_empty();
        // Columns listed in part say which of them are temporal, not that
        // the table has no other.
        if has_temporal_column || self.listed_columns(catalog_table).is_some() {
            self.catalog_ctx
                .insert_table_has_temporal_column(table.clone(), has_temporal_column);
            self.catalog_ctx
                .insert_table_temporal_column_names(table.clone(), temporal_column_names);
        }

        // Surface the catalog object kind onto the IR sidecar so
        // post-lowering analyses (`Q-VIEW-REF-CENH`) can predicate
        // on `table.kind: view` without reaching back to the
        // upstream `CatalogIndex`, where the catalog records it.
        let Some(kind) = self
            .catalog_index
            .and_then(|index| index.listed_kind(catalog_table))
        else {
            return;
        };
        let ir_kind = match kind {
            crate::catalog::CatalogTableKind::Table => crate::ir::IrTableKind::Table,
            crate::catalog::CatalogTableKind::View => crate::ir::IrTableKind::View,
            crate::catalog::CatalogTableKind::MaterializedView => {
                crate::ir::IrTableKind::MaterializedView
            }
            crate::catalog::CatalogTableKind::ExternalTable => {
                crate::ir::IrTableKind::ExternalTable
            }
            crate::catalog::CatalogTableKind::Temporary => crate::ir::IrTableKind::Temporary,
            crate::catalog::CatalogTableKind::Unknown => crate::ir::IrTableKind::Unknown,
        };
        self.catalog_ctx.insert_table_kind(table.clone(), ir_kind);
    }

    /// Seed `column_metadata` for a [`RelPlan::ModelRef`]'s output
    /// columns from the upstream [`ResolvedModel::taint_labels`].
    ///
    /// The fact-extractor's projection-taint pipeline reads tags via
    /// [`crate::ir::catalog_context::CatalogContext::column_metadata`],
    /// which is only seeded for [`RelPlan::Scan`] columns by
    /// [`Self::seed_catalog_ctx_from_scan`]. Without this seed,
    /// taint that reaches a projection through a `ModelRef` would
    /// carry no tags to report.
    ///
    /// Each upstream [`crate::context::node_metadata::TaintLabel`]
    /// projects onto a single [`TagRef`] with `qualified_name =
    /// tag_name` and `value = tag_value`. The bare `tag_name` form
    /// is what `project_taint_labels` reads (see
    /// `src/facts/extract/query_parts.rs::project_taint_labels`);
    /// `source_table` / `source_column` are not carried because the
    /// `TagRef` channel is not source-keyed.
    pub(super) fn seed_catalog_ctx_from_model_ref(
        &mut self,
        model: &ResolvedModel,
        columns: &[ColumnId],
    ) {
        if model.taint_labels.is_empty() {
            return;
        }
        for &cid in columns {
            let Some(binding) = self.allocator.bindings().get(cid) else {
                continue;
            };
            // A column read by no name has none the model's labels are
            // keyed by.
            match binding.origin.table_column() {
                Some(WrittenColumn::Position(_) | WrittenColumn::Others) => continue,
                Some(WrittenColumn::Name(_)) | None => {}
            }
            let key = binding.display_name.key();
            let Some(labels) = model.taint_labels.get(&key) else {
                continue;
            };
            if labels.is_empty() {
                continue;
            }
            let tags: Vec<TagRef> = labels
                .iter()
                .map(|lbl| TagRef {
                    qualified_name: lbl.tag_name.clone(),
                    value: lbl.tag_value.clone(),
                })
                .collect();
            let meta = ColumnMetadata {
                nullable: None,
                nullable_from: None,
                default: None,
                constraints: crate::ir::ColumnConstraints {
                    is_primary_key: false,
                    is_unique: false,
                    is_solo_unique_key: false,
                    check: None,
                },
                tags,
                policy: None,
                data_type: None,
                data_type_from: None,
                fk_target: None,
            };
            self.catalog_ctx.insert_column_metadata(cid, meta);
        }
    }

    /// Allocate a fresh [`ScopeId`] for a new `WithScope` frame.
    /// [`ScopeId(0)`] is intentionally skipped so hand-constructed
    /// unit tests that default to 0 stay disjoint from lowered scopes.
    pub(super) fn alloc_scope(&mut self) -> ScopeId {
        let id = ScopeId(self.next_scope_id);
        self.next_scope_id = self.next_scope_id.saturating_add(1);
        id
    }

    /// Return the ordered list of column names for `table_ref` from
    /// the attached [`CatalogIndex`], applying session defaults for
    /// unqualified names.
    ///
    /// Returns an empty vec when no `catalog_index` is attached, the
    /// table is absent from the snapshot, the table has no declared
    /// columns, or its columns are not known ([`Self::listed_columns`]).
    /// The returned names are in catalog-declared positional
    /// order (matching `SELECT *` expansion semantics). Callers own
    /// the result and may perform mutable allocations on `self`
    /// immediately after this call.
    pub(super) fn catalog_col_names_for_table(&self, table_ref: &TableRef) -> Vec<String> {
        let Some(listed) = self
            .catalogued_table(table_ref)
            .and_then(|table| self.listed_columns(table))
        else {
            return Vec::new();
        };
        listed.iter().map(|c| c.name.name.clone()).collect()
    }

    // ── ColumnId allocation helpers ─────────────────────────────────
    //
    // These are the only paths into `self.allocator.fresh(…)` that
    // lowering code should use. Each helper corresponds to one
    // [`ColumnOrigin`] variant and exists so every allocation site
    // names its origin explicitly at the call site. See the
    // [`ColumnBinding`] side-table discussion in `src/ir/column.rs`.

    /// The [`ColumnId`] of column `column_name` of the source `table_node`:
    /// the id already registered for the pair, or a fresh one with origin
    /// [`ColumnOrigin::Table`] carrying this first reference's `span`.
    /// This is the only path that allocates a table-origin id.
    ///
    /// `column_name` carries the **raw source text** for the
    /// identifier — i.e. quote-preserving for case-sensitive
    /// identifiers (`"ABM_Tier"` stays as `"ABM_Tier"`, with the
    /// surrounding quote bytes). Consumers feed it through
    /// `normalize_identifier` (see
    /// `derived_facts.rs::visit_plan_for_scan_source`, etc.); the
    /// raw form is the only one that lets `normalize_identifier`
    /// distinguish quoted-mixed-case from unquoted-uppercase. Mirrors
    /// [`crate::context::node_metadata::ColumnRef`]'s `name`, which is
    /// also raw-with-quotes.
    ///
    /// `display_name` is derived here as the IdentKey-canonical form
    /// (via `IdentKey::new_as`), not the raw bytes — display_name is
    /// used as a lookup-key surface in many places and must be in
    /// canonical form for HashMap-by-IdentKey comparisons to work.
    pub(super) fn alloc_table_col(
        &mut self,
        table_node: crate::ast::NodeId,
        column_name: &str,
        span: Span,
    ) -> ColumnId {
        self.table_col(
            table_node,
            WrittenColumn::Name(column_name.to_string()),
            span,
        )
    }

    /// The [`ColumnId`] of the column of the source `table_node` the
    /// statement reads as `column`, by a name or by position: the id
    /// registered under its key, or a fresh table-origin one carrying this
    /// first reference's `span`, displayed as the key is.
    pub(super) fn table_col(
        &mut self,
        table_node: crate::ast::NodeId,
        column: WrittenColumn,
        span: Span,
    ) -> ColumnId {
        let key = column.key();
        if let Some(id) = self.columns.get(table_node, &key) {
            return id;
        }
        let display = key.display_name();
        let held = self.held_rows.get(&table_node).and_then(|row| match &key {
            ColumnKey::Name(name) => row
                .iter()
                .find(|(field, _)| field.as_ref() == Some(name))
                .map(|(_, value)| value.clone()),
            ColumnKey::Position(index) => row
                .get(usize::try_from(*index).ok()?)
                .map(|(_, value)| value.clone()),
            ColumnKey::Others => None,
        });
        let id = self.allocator.fresh(
            ColumnOrigin::Table {
                table_node,
                column,
                span,
            },
            display,
        );
        self.columns.get_or_insert(table_node, key, || id);
        if let Some(value) = held {
            self.seed_held_value(id, &value);
        }
        id
    }

    /// The [`ColumnId`] of column `column_name` of the source `node`
    /// when no listed column of the source answers it: for a name an
    /// alias's column list gives, the column at its position; else the
    /// table column of a table source, or, for a `CteRef` or
    /// `DerivedTable`, a computed-origin id owned by the reference that
    /// [`Self::resolve_demands`] pairs with the body's column of that
    /// name. Either is registered once per (source, name).
    pub(super) fn alloc_source_col(
        &mut self,
        node: crate::ast::NodeId,
        column_name: &str,
        span: Span,
    ) -> ColumnId {
        let key = IdentKey::new_as(column_name, NameKind::Column);
        let position = self
            .alias_column_names
            .get(&node)
            .or_else(|| self.reference_alias_names.get(&node))
            .and_then(|names| names.iter().position(|name| *name == key));
        if let Some(column) = position.and_then(|at| self.column_at_position(node, at, span)) {
            return column;
        }
        match self.unnamed_column_read(node, &key, column_name, span) {
            Some(column) => column,
            None => self.unlisted_source_col(node, key, column_name, span),
        }
    }

    /// What `name`, written `written` and read at `span` of the FROM item
    /// `node`, which lists none of the name, reads where the item lists
    /// columns whose names are not known: the one such column where the item
    /// has no other, else a column that is one of them, or the item's
    /// table's of the name where the table may have one. `None` where the
    /// catalog declares the name on the table, where the item lists no such
    /// column, and where it has several and is no `PIVOT` or
    /// `MATCH_RECOGNIZE`, which holds such reads: the name is then asked of
    /// the item's body.
    fn unnamed_column_read(
        &mut self,
        node: crate::ast::NodeId,
        name: &IdentKey,
        written: &str,
        span: Span,
    ) -> Option<ColumnId> {
        let mut alternatives = self.unnamed_columns.get(&node)?.clone();
        let declared = self
            .scan_table_refs
            .get(&node)
            .and_then(|table| self.catalog_declares(table, name));
        if declared == Some(true) {
            return None;
        }
        let reads = self.unnamed_reads.get(&node);
        if let Some((_, read)) = reads.into_iter().flatten().find(|(read, _)| read == name) {
            return Some(read.column);
        }
        let holds_reads = reads.is_some();
        if declared.is_none() && !self.lists_every_place(node) {
            alternatives.push(self.unlisted_source_col(node, name.clone(), written, span));
        }
        if let [only] = alternatives.as_slice() {
            return Some(*only);
        }
        if !holds_reads {
            return None;
        }
        let column = self.alloc_computed_col(node, span, ColumnName::Written(written.to_string()));
        let read = MergedRead {
            column,
            alternatives,
        };
        let reads = self.unnamed_reads.entry(node).or_default();
        reads.push((name.clone(), read));
        Some(column)
    }

    /// As [`Self::alloc_source_col`], of an item that lists each column it is
    /// known to have by name.
    fn unlisted_source_col(
        &mut self,
        node: crate::ast::NodeId,
        key: IdentKey,
        column_name: &str,
        span: Span,
    ) -> ColumnId {
        if !self.reference_nodes.contains(&node) {
            return self.alloc_table_col(node, column_name, span);
        }
        if let Some(id) = self.columns.get_named(node, &key) {
            return id;
        }
        let id = self.fresh_reference_col(node, ColumnKey::Name(key.clone()), span);
        let qualifier = self
            .carried_names
            .get(&node)
            .map(|carried| carried.qualifier.clone());
        self.pending_demands.push(Demand::Name(NameDemand {
            reference: node,
            name: key,
            written: column_name.to_string(),
            span,
            qualifier,
        }));
        id
    }

    /// The [`ColumnId`] of the column at position `index` (from 0) of the
    /// source `node`, read at `span`, where nothing the plan or the catalog
    /// fixes says which column is there: one id per source and position.
    /// A table's is its table column at the position; a reference's, a
    /// computed-origin id owned by the reference that
    /// [`Self::resolve_demands`] pairs with the body's column there.
    pub(super) fn alloc_positional_col(
        &mut self,
        node: crate::ast::NodeId,
        index: u32,
        span: Span,
    ) -> ColumnId {
        if !self.reference_nodes.contains(&node) {
            return self.table_col(node, WrittenColumn::Position(index), span);
        }
        let key = ColumnKey::Position(index);
        if let Some(id) = self.columns.get(node, &key) {
            return id;
        }
        let id = self.fresh_reference_col(node, key, span);
        self.pending_demands.push(Demand::Position {
            reference: node,
            index,
            span,
        });
        id
    }

    /// A fresh computed-origin id for the column `key` of the reference
    /// `node`, read at `span` and registered on it under `key`. A column
    /// read under a name a derived table carries is the derived table's.
    pub(super) fn fresh_reference_col(
        &mut self,
        node: crate::ast::NodeId,
        key: ColumnKey,
        span: Span,
    ) -> ColumnId {
        let carried = self.carried_names.get(&node).cloned();
        let owner = carried.as_ref().map_or(node, |carried| carried.derived);
        let id = self.alloc_computed_col(owner, span, key.display_name());
        self.columns.get_or_insert(node, key, || id);
        if let Some(carried) = carried {
            self.carried_columns.insert(id, carried.qualifier);
        }
        id
    }

    /// Record of `column`, the column `name` of the rows of a trigger's table
    /// the body names, or the whole row where `None`, which columns of the
    /// table it is, the tags the catalog has on them, and what the write that
    /// fires the trigger gave it.
    pub(super) fn seed_row_column(
        &mut self,
        column: ColumnId,
        name: Option<&IdentKey>,
        rows: crate::catalog::TriggerRows<'src>,
    ) {
        use crate::ir::made_from::{ColumnOfRows, DrawnColumn, MadeAs};
        let written = self
            .allocator
            .bindings()
            .get(column)
            .map(|binding| binding.display_name.clone())
            .unwrap_or_default();
        let mut tags: Vec<TagRef> = Vec::new();
        let mut of = ColumnOfRows {
            columns: Vec::new(),
            complete: true,
        };
        // Of no known table, it is read by its name alone.
        if rows.name.tables.is_empty() {
            of.columns.push(DrawnColumn::new(None, written.clone()));
        }
        for table in rows.tables() {
            let known = self.catalogued_table(table);
            let listed = known.map_or(&[][..], |known| known.columns.as_slice());
            let read = listed.iter().filter(|listed| {
                name.is_none_or(|name| {
                    IdentKey::new_as(&listed.name.name, NameKind::Column) == *name
                })
            });
            for tag in read
                .flat_map(|column| &column.tags)
                .chain(known.iter().flat_map(|known| &known.tags))
            {
                let tag = TagRef {
                    qualified_name: tag.qualified_name(),
                    value: tag.tag_value.clone(),
                };
                if !tags.contains(&tag) {
                    tags.push(tag);
                }
            }
            let drawn = |name: ColumnName| DrawnColumn::new(Some(table.clone()), name);
            match name {
                Some(_) => of.columns.push(drawn(written.clone())),
                None => {
                    of.columns.extend(
                        listed
                            .iter()
                            .map(|column| drawn(ColumnName::Written(column.name.name.clone()))),
                    );
                    of.complete &=
                        known.is_some_and(|known| self.relations.lists_every_column(known));
                }
            }
        }
        self.catalog_ctx.insert_column_of_rows(column, of);
        if !tags.is_empty() {
            self.catalog_ctx.insert_column_metadata(
                column,
                ColumnMetadata {
                    nullable: None,
                    nullable_from: None,
                    default: None,
                    constraints: crate::ir::ColumnConstraints::default(),
                    tags,
                    policy: None,
                    data_type: None,
                    data_type_from: None,
                    fk_target: None,
                },
            );
        }
        let value = match name {
            Some(name) => rows.column(name),
            None => rows.whole(),
        };
        if let Some(value) = value {
            self.seed_made_value(column, &value, MadeAs::Table);
        }
    }

    /// Record what an earlier statement left in `column`, a column of what
    /// holds its values as `held` says: where they come from, and the tags
    /// that reach them.
    fn seed_made_value(
        &mut self,
        column: ColumnId,
        value: &crate::catalog::MadeValue,
        held: crate::ir::made_from::MadeAs,
    ) {
        if let Some(from) = &value.from {
            self.catalog_ctx
                .insert_column_made_from(column, from.clone(), held);
        }
        if let Some(exposure) = value.exposure {
            self.catalog_ctx.insert_column_exposure(column, exposure);
        }
        if !value.tags.is_empty() {
            let tags = value
                .tags
                .iter()
                .map(|t| TagRef {
                    qualified_name: t.qualified_name(),
                    value: t.tag_value.clone(),
                })
                .collect();
            self.catalog_ctx.insert_column_value_tags(column, tags);
        }
    }

    /// The variables the assignment `a` sets, each with a column for the
    /// value it is given.
    pub(super) fn assigned_variables(
        &mut self,
        a: &crate::ast::AstSetAssignment,
    ) -> Vec<crate::ir::plan::AssignedVariable> {
        super::dml::assignment_variables(a)
            .into_iter()
            .map(|name| {
                let written = slice_span(self.source, name).unwrap_or("").to_string();
                crate::ir::plan::AssignedVariable {
                    name,
                    column: self.alloc_synthetic(a.value.span(), ColumnName::Written(written)),
                }
            })
            .collect()
    }

    /// The variable written `written` at `span`, `marked` where the syntax
    /// tree says it is a session variable (`$name`); `name` is its identity.
    pub(super) fn variable_read(
        &mut self,
        name: IdentKey,
        written: &str,
        marked: bool,
        span: Span,
    ) -> ScalarExpr {
        let column = match self.held_column(written, marked, None, span) {
            Some(column) => VariableColumn::Held(column),
            None if crate::ir::normalize::dialect_in_force().engine_sets_variable(written) => {
                VariableColumn::Engine
            }
            None => VariableColumn::NotKnown,
        };
        ScalarExpr::Lit {
            value: Lit::Variable {
                name,
                written: written.to_string(),
                column,
            },
            span,
        }
    }

    /// The read at `span` of the parameter marker of the key `marker`: what
    /// the statement that runs the text binds to it, where that is known.
    pub(super) fn marker_read(&mut self, marker: IdentKey, span: Span) -> ScalarExpr {
        let variable = self.declared.marker(marker.clone());
        let column = match self.column_of_variable(variable, "?", None, span) {
            Some(column) => VariableColumn::Held(column),
            None => VariableColumn::NotKnown,
        };
        ScalarExpr::Lit {
            value: Lit::Variable {
                name: marker,
                written: "?".to_string(),
                column,
            },
            span,
        }
    }

    /// The column that is what the script left in the variable written
    /// `written`, or in the `field` of the row it holds; one for each the
    /// statement reads, first at `span`. `None` where that is not known.
    pub(super) fn held_column(
        &mut self,
        written: &str,
        marked: bool,
        field: Option<&str>,
        span: Span,
    ) -> Option<ColumnId> {
        let variable = self.declared.variable(written, marked);
        self.column_of_variable(variable, written, field, span)
    }

    /// [`Self::held_column`] of `variable`, written `written`.
    fn column_of_variable(
        &mut self,
        variable: crate::ir::variable::FlowVariable,
        written: &str,
        field: Option<&str>,
        span: Span,
    ) -> Option<ColumnId> {
        let field_key = field.map(|field| IdentKey::new_as(field, NameKind::Column));
        let read = (variable, field_key.clone().map(ColumnKey::Name));
        if let Some(column) = self.variables.get(&read) {
            return Some(*column);
        }
        let value = self.relations.variable(&read.0)?.read(field_key.as_ref())?;
        let column = self.allocator.fresh_variable(
            read.0.clone(),
            read.1.clone(),
            span,
            ColumnName::Written(field.unwrap_or(written).to_string()),
        );
        self.seed_held_value(column, value);
        self.variables.insert(read, column);
        Some(column)
    }

    /// Record what a variable holds of `column`: its value, or a column of the
    /// rows it holds.
    fn seed_held_value(&mut self, column: ColumnId, value: &crate::catalog::MadeValue) {
        self.seed_made_value(column, value, crate::ir::made_from::MadeAs::Variable);
        if value.constraints != crate::ir::constraint_types::IrColumnConstraints::default() {
            self.catalog_ctx
                .insert_column_value_constraints(column, value.constraints.clone());
        }
        if value.nullable.is_some() {
            self.catalog_ctx.insert_column_metadata(
                column,
                ColumnMetadata {
                    nullable: value.nullable,
                    nullable_from: None,
                    default: None,
                    constraints: crate::ir::ColumnConstraints::default(),
                    tags: Vec::new(),
                    policy: None,
                    data_type: None,
                    data_type_from: None,
                    fk_target: None,
                },
            );
        }
    }

    /// The [`ColumnId`] of `column_name`, a column of the current block
    /// no source can be chosen for: the block's one id for the qualifier
    /// and the name, or a fresh one with origin
    /// [`ColumnOrigin::Unattributed`] carrying this first reference's raw
    /// text and `span`. `qualifier` is the reference's whole qualifier
    /// as written; two qualifiers are one where every segment is. No
    /// source lists the column. It is recorded as ambiguous where the
    /// catalog found several sources that declare the name.
    pub(super) fn alloc_unattributed_col(
        &mut self,
        qualifier: Option<&str>,
        column_name: &str,
        span: Span,
        ambiguous: bool,
    ) -> ColumnId {
        let column = WrittenColumn::Name(column_name.to_string());
        self.alloc_unattributed(qualifier, column, span, ambiguous)
    }

    /// As [`Self::alloc_unattributed_col`], for a column read as `column`:
    /// by a name, or by position.
    pub(super) fn alloc_unattributed(
        &mut self,
        qualifier: Option<&str>,
        column: WrittenColumn,
        span: Span,
        ambiguous: bool,
    ) -> ColumnId {
        let id = unattributed_in(
            &mut self.unattributed,
            &mut self.allocator,
            qualifier,
            column,
            span,
        );
        if ambiguous {
            self.catalog_ctx.insert_column_ambiguous(id);
        }
        id
    }

    /// The [`ColumnId`] of the bare name `column_name`, read at `span`,
    /// as a column of no source of the block `depth` subquery boundaries
    /// out: that block's one id for the name ([`Self::alloc_unattributed_col`]),
    /// which its own clauses read too. Recorded as ambiguous where
    /// `ambiguous`. None where no enclosing block is that far out.
    pub(super) fn alloc_enclosing_unattributed_col(
        &mut self,
        depth: u32,
        column_name: &str,
        span: Span,
        ambiguous: bool,
    ) -> Option<ColumnId> {
        let at = self
            .outer_source_frames
            .len()
            .checked_sub(usize::try_from(depth).ok()?)?;
        let frame = self.outer_source_frames.get_mut(at)?;
        let id = unattributed_in(
            &mut frame.unattributed,
            &mut self.allocator,
            None,
            WrittenColumn::Name(column_name.to_string()),
            span,
        );
        if ambiguous {
            self.catalog_ctx.insert_column_ambiguous(id);
        }
        Some(id)
    }

    /// Register a FROM-item's resolution aliases against the source's
    /// `NodeId`. Called immediately after the source's `RelPlan` node
    /// is constructed (Scan, CteRef, DerivedTable, TableFunction,
    /// Values) so JOIN ON clauses lowered against the next sibling
    /// can already see this source's alias and root column allocations
    /// on the correct `table_node`.
    ///
    /// `aliases` lists every name the user could write before a
    /// column: the explicit `AS` alias plus the bare table-name
    /// fallback (last segment of a multi-part name) for Scan / CteRef.
    /// Empty for DerivedTable when no alias was provided.
    ///
    /// First-insertion-wins matches the standard SQL rule that an
    /// explicit alias hides the underlying table name. The source is
    /// also pushed onto [`Self::from_source_order`] so the leftmost
    /// FROM source is recoverable for unqualified-no-match fallback.
    pub(super) fn register_from_source(
        &mut self,
        aliases: impl IntoIterator<Item = IdentKey>,
        source: crate::ast::NodeId,
    ) {
        for alias in aliases {
            self.from_aliases.entry(alias).or_insert(source);
        }
        if !self.from_source_order.contains(&source) {
            self.from_source_order.push(source);
        }
    }

    /// Allocate a [`ColumnId`] for a column computed by an
    /// expression in the enclosing plan node. Origin =
    /// [`ColumnOrigin::Computed`]. `display_name` is the user-visible
    /// name (alias, or empty for anonymous intermediates).
    pub(super) fn alloc_computed_col(
        &mut self,
        producing_node: crate::ast::NodeId,
        expr_span: Span,
        display_name: impl Into<ColumnName>,
    ) -> ColumnId {
        self.allocator.fresh(
            ColumnOrigin::Computed {
                producing_node,
                expr_span,
            },
            display_name,
        )
    }

    /// Records whether the tables `column`, read or written by `name`, may be of
    /// have a column of the name; a column no catalog records
    /// ([`Dialect::is_system_column`](crate::dialect::Dialect::is_system_column))
    /// is not known to be absent.
    pub(super) fn record_column_presence(
        &mut self,
        column: ColumnId,
        name: &IdentKey,
        present: bool,
    ) {
        if present || !crate::ir::normalize::dialect_in_force().is_system_column(name.as_str()) {
            self.catalog_ctx.insert_column_in_catalog(column, present);
        }
    }

    /// Allocate the [`ColumnId`] a join of `kind` at `join` exposes for
    /// the `left` and `right` columns it merges under `name`.
    pub(super) fn alloc_merged_col(
        &mut self,
        join: crate::ast::NodeId,
        kind: JoinKind,
        span: Span,
        name: &IdentKey,
        left: ColumnId,
        right: ColumnId,
    ) -> ColumnId {
        self.allocator.fresh(
            ColumnOrigin::Merged {
                producing_node: join,
                expr_span: span,
                value: MergedValue::of(kind, left, right),
            },
            name.clone(),
        )
    }

    /// Allocate a [`ColumnId`] for a SetOp-unified output slot.
    /// `inputs` records the per-branch source ids; `display_name`
    /// conventionally takes the first branch's binding.
    pub(super) fn alloc_setop_col(
        &mut self,
        inputs: Vec<ColumnId>,
        display_name: impl Into<ColumnName>,
    ) -> ColumnId {
        self.allocator
            .fresh(ColumnOrigin::SetOp { inputs }, display_name)
    }

    /// Allocate a [`ColumnId`] for a correlated outer reference.
    //
    // Kept on the impl as part of the closed-enum's full API surface:
    // every [`ColumnOrigin`] variant has a corresponding allocator
    // helper so that future lowering steps do not reintroduce
    // `self.allocator.fresh(...)` with an ad-hoc origin.
    #[allow(dead_code)]
    pub(super) fn alloc_outer_ref_col(
        &mut self,
        scope: ScopeId,
        outer_column: ColumnId,
        display_name: impl Into<ColumnName>,
    ) -> ColumnId {
        self.allocator.fresh(
            ColumnOrigin::OuterRef {
                scope,
                outer_column,
            },
            display_name,
        )
    }

    /// Allocate a [`ColumnId`] for a recursive CTE self-reference.
    //
    // See [`Self::alloc_outer_ref_col`] for why this is kept even
    // while unused: closed-enum completeness across allocator
    // helpers.
    #[allow(dead_code)]
    pub(super) fn alloc_recursive_ref_col(
        &mut self,
        binding_index: u32,
        display_name: impl Into<ColumnName>,
    ) -> ColumnId {
        self.allocator
            .fresh(ColumnOrigin::RecursiveRef { binding_index }, display_name)
    }

    /// Allocate a [`ColumnId`] whose origin is an expression inside
    /// the currently-lowered statement but whose fine-grained
    /// producing-node isn't individually tracked (e.g. the i-th
    /// value-column of a `VALUES (…)` row set, where the per-column
    /// producer is one or more scalar exprs in the row's
    /// corresponding slot). `stmt_span` is the enclosing statement's
    /// span — the `Computed` origin records it as `expr_span` so
    /// lineage analyses can still locate the source text.
    ///
    /// Kept separate from [`Self::alloc_computed_col`] to make
    /// callers name the case explicitly: a tuple-column allocation
    /// that inherits the statement span is semantically different
    /// from a specific projection item.
    pub(super) fn alloc_tuple_col(
        &mut self,
        stmt_node: crate::ast::NodeId,
        stmt_span: Span,
        display_name: impl Into<ColumnName>,
    ) -> ColumnId {
        self.allocator.fresh(
            ColumnOrigin::Computed {
                producing_node: stmt_node,
                expr_span: stmt_span,
            },
            display_name,
        )
    }

    /// Allocate a [`ColumnId`] whose fine-grained producer is the
    /// currently-lowered statement's root. Used for columns whose
    /// origin is structurally reachable only at the statement level
    /// (e.g. DML target columns resolved from the catalog; INSERT's
    /// declared `(c1, …)` list; subquery-produced slots where the
    /// inner `NodeId` is already captured structurally by the
    /// enclosing `Aggregate`/`Project`/`Window` node).
    ///
    /// Records `ColumnOrigin::Computed { producing_node: <stmt root>,
    /// expr_span: <provided span> }`. Downstream analyses treat
    /// this identically to [`Self::alloc_computed_col`]; the
    /// distinction is purely at the call site.
    pub(super) fn alloc_synthetic(
        &mut self,
        expr_span: Span,
        display_name: impl Into<ColumnName>,
    ) -> ColumnId {
        let producing_node = self.current_stmt_node;
        self.allocator.fresh(
            ColumnOrigin::Computed {
                producing_node,
                expr_span,
            },
            display_name,
        )
    }

    /// The one table each row of `binding`'s body is a row of, through
    /// the CTEs registered before it.
    pub(super) fn cte_rows_of(&self, binding: &CteBinding) -> Option<TableRef> {
        match &binding.body {
            CteBody::NonRecursive(body) => self.rows_of(body),
            CteBody::Recursive { .. } => None,
        }
    }

    /// The one table each row `query` returns is a row of, through the
    /// CTEs in scope ([`RelPlan::one_table_steps`]).
    pub(super) fn rows_of(&self, query: &RelPlan) -> Option<TableRef> {
        match query.one_table_steps()?.pop()? {
            RowStep::Table(table) => Some(table.clone()),
            RowStep::Cte { scope, .. } => self
                .cte_scopes
                .iter()
                .rev()
                .flat_map(|frame| frame.values())
                .find(|entry| entry.scope == scope)?
                .rows_of
                .clone(),
            RowStep::Where(_) | RowStep::Limit { .. } => None,
        }
    }

    /// Look up a CTE binding by normalized identifier, searching from
    /// innermost `WithScope` frame outward. Returns the entry (scope +
    /// arity) when found.
    pub(super) fn lookup_cte(&self, key: &IdentKey) -> Option<&CteScopeEntry> {
        for frame in self.cte_scopes.iter().rev() {
            if let Some(entry) = frame.get(key) {
                return Some(entry);
            }
        }
        None
    }

    /// Push a new aggregate-collection frame. Aggregate calls lowered
    /// while this frame is on top end up in its vec.
    pub(super) fn push_agg_frame(&mut self) {
        self.aggregate_sinks.push(Some(Vec::new()));
    }

    /// Pop the innermost aggregate-collection frame. Panics if the
    /// frame is not a collection frame; see [`push_no_agg_frame`] for
    /// the "forbid aggregates" variant.
    pub(super) fn pop_agg_frame(&mut self) -> Vec<AggregateCall> {
        match self.aggregate_sinks.pop() {
            Some(Some(v)) => v,
            Some(None) => panic!("pop_agg_frame called on a no-agg frame; use pop_no_agg_frame"),
            None => panic!("pop_agg_frame called with empty sink stack"),
        }
    }

    /// Push a "forbid aggregates" frame: lowering an aggregate call
    /// while this frame is on top produces a typed error. Used for
    /// `WHERE`, `FILTER (WHERE …)`, and `WITHIN GROUP (ORDER BY …)`.
    pub(super) fn push_no_agg_frame(&mut self) {
        self.aggregate_sinks.push(None);
    }

    pub(super) fn pop_no_agg_frame(&mut self) {
        match self.aggregate_sinks.pop() {
            Some(None) => {}
            Some(Some(_)) => panic!("pop_no_agg_frame called on a collection frame"),
            None => panic!("pop_no_agg_frame called with empty sink stack"),
        }
    }

    /// Current aggregate sink, if the innermost frame collects
    /// aggregates. Returns [`None`] when the stack is empty (no
    /// aggregate context) or when the innermost frame forbids them.
    pub(super) fn innermost_agg_sink(&mut self) -> Option<&mut Vec<AggregateCall>> {
        match self.aggregate_sinks.last_mut() {
            Some(slot) => slot.as_mut(),
            None => None,
        }
    }

    /// True if the innermost frame forbids aggregates.
    pub(super) fn innermost_forbids_aggs(&self) -> bool {
        matches!(self.aggregate_sinks.last(), Some(None))
    }

    /// Push a new window-collection frame.
    pub(super) fn push_window_frame(&mut self) {
        self.window_sinks.push(Some(Vec::new()));
    }

    /// Pop the innermost window-collection frame.
    pub(super) fn pop_window_frame(&mut self) -> Vec<WindowCall> {
        match self.window_sinks.pop() {
            Some(Some(v)) => v,
            Some(None) => {
                panic!("pop_window_frame called on a no-window frame; use pop_no_window_frame")
            }
            None => panic!("pop_window_frame called with empty sink stack"),
        }
    }

    /// Push a "forbid windows" frame. Lowering an `AstExpr::WindowFn`
    /// while this frame is on top is a typed lowering error.
    pub(super) fn push_no_window_frame(&mut self) {
        self.window_sinks.push(None);
    }

    pub(super) fn pop_no_window_frame(&mut self) {
        match self.window_sinks.pop() {
            Some(None) => {}
            Some(Some(_)) => {
                panic!("pop_no_window_frame called on a collection frame")
            }
            None => panic!("pop_no_window_frame called with empty sink stack"),
        }
    }

    /// Current window sink, if the innermost frame collects windows.
    pub(super) fn innermost_window_sink(&mut self) -> Option<&mut Vec<WindowCall>> {
        match self.window_sinks.last_mut() {
            Some(slot) => slot.as_mut(),
            None => None,
        }
    }

    /// True if the innermost frame forbids windows.
    pub(super) fn innermost_forbids_windows(&self) -> bool {
        matches!(self.window_sinks.last(), Some(None))
    }
}
