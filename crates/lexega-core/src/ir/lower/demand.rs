// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Column demands: the columns a reference asks of a body, followed through
//! stars and returned columns, and the plan rewrite that lists them.

use super::*;
use crate::context::node_metadata::{IdentKey, TableRef};
use crate::error::ExpectInvariant;
use crate::ir::column::ColumnId;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    CteBinding, CteBody, DemandedColumn, MergedRead, ProjectItem, RelPlan, ReturnedStarRange,
    Returning, ReturningItem, SlotColumn, StarQualifier,
};
use crate::ir::scalar::{ScalarExpr, ScopeId};
use crate::ir::schema::Position;
use crate::ir::slice_span;
use crate::ir::visitor::{walk_rel_plan, walk_rel_plan_mut, RelPlanMutator, RelPlanVisitor};
use crate::lexer::Span;
use std::collections::{BTreeMap, BTreeSet};

/// The listing pass of [`LowerCtx::list_registered_columns`]: one
/// mutable walk over the finished plan that appends each source's
/// registered ids to it, appends the demand slots to each binding and
/// seeds `Scan` and `ModelRef` sources.
pub(super) struct ListColumns<'c, 'src> {
    pub(super) ctx: &'c mut LowerCtx<'src>,
    /// Registered ids per source node, in registration order; an entry
    /// is taken when its source is visited.
    pub(super) by_source: BTreeMap<crate::ast::NodeId, Vec<ColumnId>>,
}

impl ListColumns<'_, '_> {
    /// What names the `PIVOT` or `MATCH_RECOGNIZE` over the FROM item at
    /// `node` gives none of its columns read; of two over one item, the
    /// outer's, which is met first.
    fn unnamed_reads(&mut self, node: crate::ast::NodeId) -> impl Iterator<Item = MergedRead> {
        let reads = self.ctx.unnamed_reads.remove(&node).unwrap_or_default();
        reads.into_iter().map(|(_, read)| read)
    }

    /// Places the items made for the names demanded through the stars
    /// of `returning`, the list of `statement`: each directly before
    /// its star, at a position the plan does not know. Returns the row
    /// the statement proposed, where the names were read against one.
    fn returned_row(
        &mut self,
        statement: crate::ast::NodeId,
        returning: &mut Option<Returning>,
    ) -> Option<ReturnedRow> {
        let kept = self.ctx.returned_rows.remove(&statement);
        let demanded = self.ctx.returned_demands.remove(&statement);
        if let (Some(returning), Some(demanded)) = (returning, demanded) {
            let listed = std::mem::take(&mut returning.items);
            for (index, mut item) in listed.into_iter().enumerate() {
                if let ReturningItem::Star(star) = &mut item {
                    for made in demanded.iter().filter(|made| made.star == index) {
                        returning.items.push(ReturningItem::Expr {
                            expr: ScalarExpr::Column {
                                column: made.column,
                                span: made.span,
                            },
                            alias: None,
                            output: Some(made.output),
                        });
                        star.unplaced += 1;
                    }
                }
                returning.items.push(item);
            }
        }
        kept
    }
}

impl RelPlanMutator for ListColumns<'_, '_> {
    fn visit_rel_plan_mut(&mut self, plan: &mut RelPlan) {
        match plan {
            RelPlan::Scan {
                table,
                columns,
                node_id,
                ..
            } => {
                columns.extend(self.by_source.remove(node_id).unwrap_or_default());
                self.ctx
                    .seed_catalog_ctx_from_scan(*node_id, table, columns);
                self.ctx.record_written_column_tags(*node_id, table);
            }
            RelPlan::ModelRef {
                model,
                columns,
                node_id,
                ..
            } => {
                columns.extend(self.by_source.remove(node_id).unwrap_or_default());
                self.ctx.seed_catalog_ctx_from_model_ref(model, columns);
            }
            RelPlan::Values {
                columns, node_id, ..
            } => columns.extend(self.by_source.remove(node_id).unwrap_or_default()),
            // A column demanded through a reference is listed with the
            // number of the binding's slot for its key.
            RelPlan::CteRef {
                scope,
                demanded,
                node_id,
                ..
            } => {
                self.by_source.remove(node_id);
                let ctx = &*self.ctx;
                if let Some(slots) = ctx.demand_slots.get(scope) {
                    for (key, column) in ctx.columns.columns_of(*node_id) {
                        let slot = slots
                            .by_key
                            .get(key)
                            .expect_invariant("a column registered on a CteRef has no demand slot");
                        let slot = u32::try_from(slots.first + slot)
                            .expect_invariant("a binding has more slots than a u32 counts");
                        demanded.push(DemandedColumn { slot, column });
                    }
                }
            }
            RelPlan::DerivedTable {
                columns,
                body_columns,
                node_id,
                ..
            } => {
                self.by_source.remove(node_id);
                let ctx = &*self.ctx;
                // Its own columns, then those read under the names it carries.
                let derived = *node_id;
                let carried = ctx.carried_of.get(&derived).into_iter().flatten().copied();
                for reference in std::iter::once(derived).chain(carried) {
                    let paired = ctx.derived_demands.get(&reference);
                    for (key, column) in ctx.columns.columns_of(reference) {
                        columns.push(column);
                        let slot = paired.and_then(|p| p.get(key)).copied();
                        body_columns.push(slot.unwrap_or(SlotColumn::Unknown));
                    }
                }
            }
            // Its row number is no column of `output_columns`.
            RelPlan::TableFunction {
                output_columns,
                ordinality,
                node_id,
                ..
            } => {
                let numbered = ordinality.as_deref().map(|ordinality| ordinality.output);
                output_columns.extend(
                    self.by_source
                        .remove(node_id)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|column| Some(*column) != numbered),
                );
            }
            RelPlan::WithScope { ctes, .. } => {
                for binding in ctes.iter_mut() {
                    let Some(slots) = self.ctx.demand_slots.get(&binding.scope) else {
                        continue;
                    };
                    for (output, slot) in &slots.slots {
                        binding.output_columns.push(*output);
                        binding.slot_columns.push(*slot);
                    }
                }
            }
            // A DML target is a source for what the statement reads of it,
            // seeded as a `Scan` is. A name demanded through a star of
            // the statement's `RETURNING` list is an item before the star.
            RelPlan::Insert {
                target,
                target_node,
                target_read_columns,
                unplaced_columns,
                returning,
                returned_merges,
                node_id,
                ..
            } => {
                target_read_columns.extend(self.by_source.remove(target_node).unwrap_or_default());
                self.ctx
                    .populate_target_table_columns(target, *target_node, target_read_columns);
                // What a demanded name made of the proposed row follows
                // what the list made of it.
                let proposed = self
                    .returned_row(*node_id, returning)
                    .and_then(|kept| kept.proposed);
                if let Some(row) = proposed {
                    let unplaced = row.unplaced.into_iter().skip(unplaced_columns.len());
                    unplaced_columns.extend(unplaced.map(|(_, column)| column));
                    let merges = row.merges.into_iter().skip(returned_merges.len());
                    returned_merges.extend(merges.map(|(_, merge)| merge));
                }
            }
            RelPlan::Update {
                target,
                target_node,
                target_read_columns,
                returning,
                node_id,
                ..
            }
            | RelPlan::Delete {
                target,
                target_node,
                target_read_columns,
                returning,
                node_id,
                ..
            } => {
                target_read_columns.extend(self.by_source.remove(target_node).unwrap_or_default());
                self.ctx
                    .populate_target_table_columns(target, *target_node, target_read_columns);
                self.returned_row(*node_id, returning);
            }
            RelPlan::Merge {
                target,
                target_node,
                target_read_columns,
                returning,
                returned_merges,
                node_id,
                ..
            } => {
                target_read_columns.extend(self.by_source.remove(target_node).unwrap_or_default());
                self.ctx
                    .populate_target_table_columns(target, *target_node, target_read_columns);
                // What a demanded name made of the branches' writes follows
                // what the list made of them.
                let merging = self
                    .returned_row(*node_id, returning)
                    .and_then(|kept| kept.merging);
                if let Some(row) = merging {
                    let merges = row.merges.into_iter().skip(returned_merges.len());
                    returned_merges.extend(merges.map(|(_, merge)| merge));
                }
            }
            RelPlan::MultiInsert {
                unconditional_clauses,
                when_clauses,
                else_clauses,
                ..
            } => {
                let whens = when_clauses.iter_mut().flat_map(|when| &mut when.targets);
                let targets = unconditional_clauses
                    .iter_mut()
                    .chain(whens)
                    .chain(else_clauses.iter_mut());
                for target in targets {
                    let read = self.by_source.remove(&target.target_node);
                    target.target_read_columns.extend(read.unwrap_or_default());
                    self.ctx.populate_target_table_columns(
                        &target.target,
                        target.target_node,
                        &target.target_read_columns,
                    );
                }
            }
            RelPlan::Pivot {
                unnamed_reads,
                node_id,
                ..
            } => unnamed_reads.extend(self.unnamed_reads(*node_id)),
            RelPlan::MatchRecognize { body, node_id, .. } => {
                body.unnamed_reads.extend(self.unnamed_reads(*node_id));
            }
            RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => {}
        }
        walk_rel_plan_mut(self, plan);
        plan.list_passed_columns();
    }
}

/// What a reference's body is, for [`LowerCtx::resolve_demands`].
pub(super) enum ReferenceBody<'p> {
    Cte(ScopeId),
    /// A derived table's body, and the columns it lists by position.
    Derived {
        input: &'p RelPlan,
        columns: &'p [ColumnId],
    },
}

/// One walk's record of every reference and every binding of a plan.
#[derive(Default)]
pub(super) struct DemandIndex<'p> {
    references: BTreeMap<crate::ast::NodeId, ReferenceBody<'p>>,
    bindings: BTreeMap<ScopeId, &'p CteBinding>,
}

impl<'p> RelPlanVisitor<'p> for DemandIndex<'p> {
    fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
        match plan {
            RelPlan::CteRef { scope, node_id, .. } => {
                self.references.insert(*node_id, ReferenceBody::Cte(*scope));
            }
            RelPlan::DerivedTable {
                input,
                columns,
                node_id,
                ..
            } => {
                self.references.insert(
                    *node_id,
                    ReferenceBody::Derived {
                        input: input.as_ref(),
                        columns,
                    },
                );
            }
            RelPlan::WithScope { ctes, .. } => {
                self.bindings
                    .extend(ctes.iter().map(|binding| (binding.scope, binding)));
            }
            RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::ModelRef { .. }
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
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => {}
        }
        walk_rel_plan(self, plan);
    }
}

/// One walk of the bodies of a reference for the tables they read
/// ([`LowerCtx::tables_listed_under`]).
pub(super) struct BodyTables<'c, 'src, 'p> {
    ctx: &'c LowerCtx<'src>,
    index: &'c DemandIndex<'p>,
    /// The bindings whose bodies were walked.
    followed: BTreeSet<ScopeId>,
    /// A table was read.
    read: bool,
    /// Every table read lists its columns.
    listed: bool,
}

impl<'p> RelPlanVisitor<'p> for BodyTables<'_, '_, 'p> {
    fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
        match plan {
            RelPlan::Scan { table, node_id, .. } => {
                self.read = true;
                self.listed &= self.ctx.scan_lists_its_columns(*node_id, table);
            }
            RelPlan::CteRef { scope, .. } => {
                if !self.followed.insert(*scope) {
                    return;
                }
                match self
                    .index
                    .bindings
                    .get(scope)
                    .copied()
                    .map(|binding| &binding.body)
                {
                    Some(CteBody::NonRecursive(body)) => self.visit_rel_plan(body),
                    Some(CteBody::Recursive { anchor, step, .. }) => {
                        self.visit_rel_plan(anchor);
                        self.visit_rel_plan(step);
                    }
                    None => self.listed = false,
                }
            }
            RelPlan::Insert {
                target,
                target_node,
                ..
            }
            | RelPlan::Update {
                target,
                target_node,
                ..
            }
            | RelPlan::Delete {
                target,
                target_node,
                ..
            }
            | RelPlan::Merge {
                target,
                target_node,
                ..
            } => {
                self.read = true;
                self.listed &= self.ctx.scan_lists_its_columns(*target_node, target);
                walk_rel_plan(self, plan);
            }
            RelPlan::MultiInsert { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => self.listed = false,
            // Its bindings are read where a reference reads them.
            RelPlan::WithScope { body, .. } => self.visit_rel_plan(body),
            RelPlan::Values { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::TableSample { .. } => walk_rel_plan(self, plan),
        }
    }

    // A query nested in an expression gives the body no column.
    fn visit_scalar_expr(&mut self, _expr: &'p ScalarExpr) {}
}

impl<'src> LowerCtx<'src> {
    /// Pair every column demanded through a reference with the body
    /// column it is: a name with the column of that name at its body's
    /// root, resolved there as a reference in that block would be, and a
    /// position with the body's column there
    /// ([`Self::column_at_body_position`]); a column that resolves to a
    /// reference of the body is demanded through it in turn. A `CteRef`
    /// demand becomes a slot appended to its binding, shared by every
    /// reference demanding that key; a `DerivedTable` demand is recorded
    /// by key. A name's pairing is `None` where the body's root is
    /// neither a projection nor a statement with a `RETURNING` list, and
    /// for a name no item has and no star of the root exposes or that
    /// several sources could own: the binding's slot is no column of the
    /// body. A position's is `None` where nothing fixes the column there:
    /// the slot is a column the plan does not know. A name demanded of a
    /// recursive binding is paired with the column its anchor places
    /// under that name, and with none where the anchor places no such
    /// column; a position with the anchor's column there.
    /// A body's root scope is built once, however many names are
    /// demanded of it. Once the demands made so far are paired, each
    /// column a star reads through a reference is demanded
    /// ([`Self::demand_known_columns`]), until no round demands one.
    pub(super) fn resolve_demands(&mut self, plan: &RelPlan) {
        let mut index = DemandIndex::default();
        index.visit_rel_plan(plan);
        let mut scopes: BTreeMap<BodyKey, RootScope> = BTreeMap::new();
        // Resolving a demand may append demands on the body's references.
        let mut next = 0;
        loop {
            self.pair_demands_from(&mut next, &index, &mut scopes);
            if !self.demand_known_columns(&index, &mut scopes) {
                break;
            }
        }
    }

    /// Pairs the demands from `*next` on, and any they append, leaving
    /// `*next` past the last.
    pub(super) fn pair_demands_from(
        &mut self,
        next: &mut usize,
        index: &DemandIndex<'_>,
        scopes: &mut BTreeMap<BodyKey, RootScope>,
    ) {
        while *next < self.pending_demands.len() {
            let demand = self.pending_demands[*next].clone();
            *next += 1;
            // A name a derived table carries demands of its body.
            let carried = self.carried_names.get(&demand.reference()).cloned();
            let reference = carried
                .as_ref()
                .map_or(demand.reference(), |carried| carried.derived);
            match index.references.get(&reference) {
                Some(ReferenceBody::Cte(scope)) => {
                    let binding = index.bindings.get(scope).expect_invariant(
                        "a CteRef of the plan names a scope no binding of it has",
                    );
                    let key = demand.key();
                    let bodies: Vec<&RelPlan> = match &binding.body {
                        CteBody::NonRecursive(body) => vec![body.as_ref()],
                        CteBody::Recursive { anchor, step, .. } => {
                            vec![anchor.as_ref(), step.as_ref()]
                        }
                    };
                    let held = self.demand_slots.get(scope).and_then(|slots| {
                        let at = *slots.by_key.get(&key)?;
                        slots.slots.get(at).map(|(_, slot)| *slot)
                    });
                    if let Some(slot) = held {
                        self.note_read_absent_from_body(&demand, slot, &bodies, index);
                        continue;
                    }
                    let paired = match (&demand, &binding.body) {
                        (Demand::Name(name), CteBody::NonRecursive(body)) => {
                            self.column_at_body_root(body, name, BodyKey::Cte(*scope), scopes)
                        }
                        (Demand::Name(name), CteBody::Recursive { anchor, .. }) => {
                            let listed: Vec<ColumnId> =
                                anchor.positional_columns().columns().collect();
                            self.column_named_among(&listed, &name.name)
                        }
                        (
                            Demand::Position {
                                index: at, span, ..
                            },
                            CteBody::NonRecursive(body),
                        ) => self.column_at_body_position(body, *at, *span),
                        (
                            Demand::Position {
                                index: at, span, ..
                            },
                            CteBody::Recursive { anchor, .. },
                        ) => self.column_at_body_position(anchor, *at, *span),
                    };
                    let slot = demanded_slot(paired, &demand, binding_lists_every_column(binding));
                    let output =
                        self.alloc_computed_col(binding.node_id, binding.span, key.display_name());
                    let slots = self
                        .demand_slots
                        .entry(*scope)
                        .or_insert_with(|| DemandSlots {
                            first: binding.output_columns.len(),
                            slots: Vec::new(),
                            by_key: BTreeMap::new(),
                        });
                    slots.by_key.insert(key, slots.slots.len());
                    slots.slots.push((output, slot));
                    self.note_read_absent_from_body(&demand, slot, &bodies, index);
                }
                Some(ReferenceBody::Derived { input, .. }) => {
                    let column = match (&demand, &carried) {
                        (Demand::Name(name), None | Some(_)) => self.column_at_body_root(
                            input,
                            name,
                            BodyKey::Derived(reference),
                            scopes,
                        ),
                        (
                            Demand::Position {
                                index: at, span, ..
                            },
                            Some(carried),
                        ) => self.carried_column_at(input, carried.source, *at, *span),
                        (
                            Demand::Position {
                                index: at, span, ..
                            },
                            None,
                        ) => self.column_at_body_position(input, *at, *span),
                    };
                    let lists = input.positional_columns().lists_every_column();
                    let slot = demanded_slot(column, &demand, lists);
                    self.derived_demands
                        .entry(demand.reference())
                        .or_default()
                        .insert(demand.key(), slot);
                    self.note_read_absent_from_body(&demand, slot, &[*input], index);
                }
                // The reference sat in a subtree lowering discarded.
                None => {}
            }
        }
    }

    /// Records the column `demand` reads through a reference, paired as
    /// `slot`, as one the catalog has no column of where it is a name no
    /// column of the reference's `bodies` is in a body that lists every
    /// column (`Absent`), a catalog is attached, and each table the bodies
    /// read is one whose columns the catalog, or a statement of the
    /// script, lists ([`Self::tables_listed_under`]).
    pub(super) fn note_read_absent_from_body(
        &mut self,
        demand: &Demand,
        slot: SlotColumn,
        bodies: &[&RelPlan],
        index: &DemandIndex<'_>,
    ) {
        match (demand, slot) {
            (Demand::Name(_), SlotColumn::Absent) => {}
            (
                Demand::Name(_) | Demand::Position { .. },
                SlotColumn::Column(_) | SlotColumn::Unknown,
            )
            | (Demand::Position { .. }, SlotColumn::Absent) => return,
        }
        if self.catalog_index.is_none() || !self.tables_listed_under(bodies, index) {
            return;
        }
        if let Some(column) = self.columns.get(demand.reference(), &demand.key()) {
            self.catalog_ctx.insert_column_in_catalog(column, false);
        }
    }

    /// Whether `bodies` read a table, and each table they read, through
    /// the references among their sources too, is one whose columns the
    /// catalog, or a statement of the script, lists
    /// ([`Self::columns_known`]). A write's target is a table it reads. A
    /// query nested in an expression gives a body no column and is not
    /// read here; a statement lowering did not understand leaves it
    /// unsaid.
    pub(super) fn tables_listed_under(&self, bodies: &[&RelPlan], index: &DemandIndex<'_>) -> bool {
        let mut tables = BodyTables {
            ctx: self,
            index,
            followed: BTreeSet::new(),
            read: false,
            listed: true,
        };
        for body in bodies {
            tables.visit_rel_plan(body);
        }
        tables.read && tables.listed
    }

    /// Whether the scan or write target `node` of `table` reads a table
    /// whose columns the catalog, or a statement of the script, lists every
    /// one of ([`Self::source_table`]).
    pub(super) fn scan_lists_its_columns(
        &self,
        node: crate::ast::NodeId,
        table: &TableRef,
    ) -> bool {
        self.source_table(node, table)
            .is_some_and(|table| self.columns_known(table))
    }

    /// Demands through each reference a projection's star ranges over the
    /// columns its body is known to have, where the reference lists no
    /// column and its body does not recur and has a projection at its
    /// root: a reference to a binding with no explicit slot, or a derived
    /// table with none. They are the names registered on the sources a
    /// star of the body's root ranges over, wherever the statement reads
    /// them, each where a read of the name through the reference finds a
    /// body column. Each is demanded as such a read is, so the reference
    /// has an id of its own for it, paired with the body column; the
    /// reference stays one no star enumerates. Returns whether any name
    /// was demanded.
    pub(super) fn demand_known_columns(
        &mut self,
        index: &DemandIndex<'_>,
        scopes: &mut BTreeMap<BodyKey, RootScope>,
    ) -> bool {
        let mut demanded = false;
        let references: Vec<(crate::ast::NodeId, Span)> = self
            .star_read_references
            .iter()
            .map(|(reference, span)| (*reference, *span))
            .collect();
        for (reference, span) in references {
            let (key, body) = match index.references.get(&reference) {
                Some(ReferenceBody::Cte(scope)) => {
                    let Some(binding) = index.bindings.get(scope) else {
                        continue;
                    };
                    if !binding.output_columns.is_empty() {
                        continue;
                    }
                    match &binding.body {
                        CteBody::NonRecursive(body) => (BodyKey::Cte(*scope), body.as_ref()),
                        CteBody::Recursive { .. } => continue,
                    }
                }
                Some(ReferenceBody::Derived { input, columns }) => {
                    if !columns.is_empty() {
                        continue;
                    }
                    (BodyKey::Derived(reference), *input)
                }
                // The reference sat in a subtree lowering discarded.
                None => continue,
            };
            let (items, input) = match body_root(body).node {
                BodyRootNode::Projection { items, input, .. } => (items, input),
                BodyRootNode::SetOp(_) | BodyRootNode::Returned { .. } | BodyRootNode::Other => {
                    continue
                }
            };
            let names = self.in_root_scope(Some(input), key, scopes, |ctx| {
                ctx.names_under_root_stars(items)
            });
            for name in names {
                if self.columns.get_named(reference, &name).is_some() {
                    continue;
                }
                // Spelled so that it reads back as the same name.
                let Some(written) = written_as(&name, NameKind::Column) else {
                    continue;
                };
                let demand = NameDemand {
                    reference,
                    name,
                    written,
                    span,
                    qualifier: None,
                };
                if self
                    .column_at_body_root(body, &demand, key, scopes)
                    .is_some()
                {
                    self.alloc_source_col(reference, &demand.written, span);
                    demanded = true;
                }
            }
        }
        demanded
    }

    /// The names registered on the sources the stars among `items` range
    /// over, in the root scope the context holds, each once. A position
    /// is no name.
    pub(super) fn names_under_root_stars(&self, items: &[ProjectItem]) -> BTreeSet<IdentKey> {
        let mut names = BTreeSet::new();
        for item in items {
            let ProjectItem::Star(star) = item else {
                continue;
            };
            let sources: Vec<crate::ast::NodeId> = match &star.qualifier {
                StarQualifier::Unqualified => self.from_source_order.clone(),
                StarQualifier::Named(path) => path
                    .last()
                    .and_then(|part| self.from_aliases.get(&part.name))
                    .copied()
                    .into_iter()
                    .collect(),
                StarQualifier::FromExpr(_) => Vec::new(),
                StarQualifier::Source(source) => vec![*source],
            };
            for source in sources {
                names.extend(
                    self.columns
                        .named_columns_of(source)
                        .map(|(name, _)| name.clone()),
                );
            }
        }
        names
    }

    /// The column named by `demand` at the root of `body`: an item of
    /// the root projection of that name, else the column a star of the
    /// root exposes under it, resolved in the root's scope as a
    /// reference there would be and registered on its source. At a
    /// statement with a `RETURNING` list, the returned item of that
    /// name.
    pub(super) fn column_at_body_root(
        &mut self,
        body: &RelPlan,
        demand: &NameDemand,
        key: BodyKey,
        scopes: &mut BTreeMap<BodyKey, RootScope>,
    ) -> Option<ColumnId> {
        let root = body_root(body);
        for window_outputs in root.window_outputs {
            if let Some(id) = self.column_named_among(window_outputs, &demand.name) {
                return Some(id);
            }
        }
        match root.node {
            BodyRootNode::Projection { items, input, .. } => {
                self.column_through_root_items(items, input, demand, key, scopes)
            }
            BodyRootNode::Returned {
                returning,
                statement,
                sources,
            } => match self.column_named_among(&returning.columns(), &demand.name) {
                Some(id) => Some(id),
                None => self.column_through_returned_stars(
                    returning, statement, sources, demand, key, scopes,
                ),
            },
            BodyRootNode::SetOp(_) | BodyRootNode::Other => None,
        }
    }

    /// The column at position `index` (from 0) of `body`, a reference's
    /// body, read at `span`: where the position falls in the star that
    /// ends the body's root select list, the column of the star's source
    /// there ([`Self::star_holding`]); else the column the body places
    /// there. `None` where neither is known, and past the columns of a
    /// body that lists every column.
    pub(super) fn column_at_body_position(
        &mut self,
        body: &RelPlan,
        index: u32,
        span: Span,
    ) -> Option<ColumnId> {
        let at = usize::try_from(index).ok()?;
        let placed = body.positional_columns().at(at);
        match (self.star_holding(body, at, placed), placed) {
            (Some((source, at)), _) => self.column_at_position(source, at, span),
            (None, placed) => placed.column(),
        }
    }

    /// The source and its position (from 0) that position `index` of
    /// `body` reads, where it falls in the star that ends the body's root
    /// select list ([`StarPassage`]), at or past the items before the
    /// star, and `placed` is what the body says of it: a position it does
    /// not place; one it places over a table or a reference, which holds
    /// it in the table's order, known only where a catalog lists the
    /// table's columns in order. `None` where the body places the position
    /// over any other source, which the star's item there is, or has no
    /// column there; for any other body and position; and under a window,
    /// whose columns follow the list's.
    pub(super) fn star_holding(
        &self,
        body: &RelPlan,
        index: usize,
        placed: Position,
    ) -> Option<(crate::ast::NodeId, usize)> {
        let root = body_root(body);
        if !root.window_outputs.is_empty() {
            return None;
        }
        let node_id = match root.node {
            BodyRootNode::Projection { node_id, .. } => node_id,
            BodyRootNode::SetOp(_) | BodyRootNode::Returned { .. } | BodyRootNode::Other => {
                return None
            }
        };
        let passage = self.star_passages.get(&node_id)?;
        let through = match placed {
            Position::Unknown => true,
            Position::Column(_) => self.holds_a_tables_order(passage.source),
            Position::Absent | Position::Null => false,
        };
        if !through {
            return None;
        }
        Some((passage.source, index.checked_sub(passage.before)?))
    }

    /// Whether the columns of the FROM item `node` are in the order of a
    /// table's: a table or a reference, not a wrapper's output.
    pub(super) fn holds_a_tables_order(&self, node: crate::ast::NodeId) -> bool {
        let wrapped = matches!(self.positional.get(&node), Some(Positions::Unknown));
        !wrapped
            && (self.scan_table_refs.contains_key(&node) || self.reference_nodes.contains(&node))
    }

    /// Pairs each of the first `named` of `slots`, a reference's explicit
    /// slots over `body`, which names a list gives the body's first
    /// positions, with the column the star that ends the body's select
    /// list reads there of its source, where it does
    /// ([`Self::star_holding`]): read at its name in `names`, else at
    /// `span`, and not known where the source has no column there.
    pub(super) fn slots_through_star(
        &mut self,
        body: &RelPlan,
        slots: &mut [SlotColumn],
        named: usize,
        names: &[crate::ast::AstIdentifier],
        span: Span,
    ) {
        let positions = body.positional_columns();
        for (position, slot) in slots.iter_mut().enumerate().take(named) {
            let Some((source, at)) = self.star_holding(body, position, positions.at(position))
            else {
                continue;
            };
            let read = names.get(position).map_or(span, |name| name.span);
            *slot = match self.column_at_position(source, at, read) {
                Some(column) => SlotColumn::Column(column),
                None => SlotColumn::Unknown,
            };
        }
    }

    /// How many leading slots of `binding` an alias list on a reference to
    /// it renames ([`Self::renamed_body_slots`]).
    pub(super) fn renamed_slots(&self, binding: &CteBinding) -> usize {
        let body = match &binding.body {
            CteBody::NonRecursive(body) => body.as_ref(),
            CteBody::Recursive { anchor, .. } => anchor.as_ref(),
        };
        let declared = binding.declared_columns.as_ref().map_or(0, Vec::len);
        self.renamed_body_slots(body, declared, crate::ir::pairing::placed_slots(binding))
    }

    /// How many of the `placed` leading slots of a binding over `body`,
    /// the first `declared` of them declared names, an alias list on a
    /// reference renames: up to the first slot past the declared ones
    /// that the star ending the body's select list holds in a table's
    /// order ([`Self::star_holding`]), whose position a name of the list
    /// reads instead.
    pub(super) fn renamed_body_slots(
        &self,
        body: &RelPlan,
        declared: usize,
        placed: usize,
    ) -> usize {
        let positions = body.positional_columns();
        (declared..placed)
            .find(|position| {
                self.star_holding(body, *position, positions.at(*position))
                    .is_some()
            })
            .unwrap_or(placed)
    }

    /// The column at position `index` (from 0) of `source`, the source a
    /// name a derived table over `body` carries names, read at `span`, as
    /// the body's block read it: the item of the body's root select list
    /// that passes it unchanged, else the source's column.
    pub(super) fn carried_column_at(
        &mut self,
        body: &RelPlan,
        source: crate::ast::NodeId,
        index: u32,
        span: Span,
    ) -> Option<ColumnId> {
        let column = self.column_at_position(source, usize::try_from(index).ok()?, span)?;
        let passed = match body_root(body).node {
            BodyRootNode::Projection { items, .. } => item_passing(items, column),
            BodyRootNode::SetOp(_) | BodyRootNode::Returned { .. } | BodyRootNode::Other => None,
        };
        Some(passed.unwrap_or(column))
    }

    /// Records the star that ends `items`, the select list of the block
    /// `node`, whose own items begin at `start`, where a position past the
    /// items before it reads its one source ([`StarPassage`]): over one
    /// source of the block, with no `EXCLUDE`, `REPLACE` or `ILIKE`, and
    /// no star before it that is not complete.
    pub(super) fn record_star_passage(
        &mut self,
        node: crate::ast::NodeId,
        items: &[ProjectItem],
        start: usize,
    ) {
        let Some((ProjectItem::Star(star), rest)) = items.split_last() else {
            return;
        };
        let Some(before) = rest.get(..start) else {
            return;
        };
        let earlier_open = before.iter().any(|item| match item {
            ProjectItem::Star(star) => !star.complete,
            ProjectItem::Expr(_) => false,
        });
        if earlier_open
            || !star.exclude.is_empty()
            || !star.replace.is_empty()
            || star.ilike.is_some()
        {
            return;
        }
        let source = match &star.qualifier {
            StarQualifier::Unqualified => match self.from_source_order.as_slice() {
                [only] => Some(*only),
                [] | [_, _, ..] => None,
            },
            StarQualifier::Named(path) => path
                .last()
                .and_then(|part| self.from_aliases.get(&part.name))
                .copied(),
            StarQualifier::FromExpr(_) => None,
            StarQualifier::Source(source) => Some(*source),
        };
        if let Some(source) = source {
            self.star_passages.insert(
                node,
                StarPassage {
                    source,
                    before: start,
                },
            );
        }
    }

    /// The column `demand` names through the stars of `returning`, the
    /// list of `statement`: the output of a returned item made for the
    /// name, which reads the column [`Self::returned_star_column`]
    /// finds. One item per name. `sources` is what the statement reads
    /// beside its target.
    pub(super) fn column_through_returned_stars(
        &mut self,
        returning: &Returning,
        statement: crate::ast::NodeId,
        sources: Option<&RelPlan>,
        demand: &NameDemand,
        key: BodyKey,
        scopes: &mut BTreeMap<BodyKey, RootScope>,
    ) -> Option<ColumnId> {
        let made = self
            .returned_demands
            .get(&statement)
            .and_then(|items| items.iter().find(|item| item.name == demand.name));
        if let Some(item) = made {
            return Some(item.output);
        }
        let mut row = self.returned_rows.remove(&statement)?;
        // The name is read against the statement's row, as the list was.
        if let Some(proposed) = row.proposed.as_mut() {
            proposed.returning = true;
        }
        let written = std::mem::take(&mut row.written);
        let saved_written = std::mem::replace(&mut self.returned_written, written);
        let saved_versions = std::mem::replace(&mut self.returned_versions, row.versions);
        let saved_proposed = std::mem::replace(&mut self.proposed, row.proposed.take());
        let saved_merging = std::mem::replace(&mut self.merging, row.merging.take());
        let saved_unattributed = std::mem::take(&mut self.unattributed);
        let found = self.in_root_scope(sources, key, scopes, |ctx| {
            ctx.returned_star_column(returning, &row, sources, demand)
        });
        row.written = std::mem::replace(&mut self.returned_written, saved_written);
        self.returned_versions = saved_versions;
        row.proposed = std::mem::replace(&mut self.proposed, saved_proposed);
        row.merging = std::mem::replace(&mut self.merging, saved_merging);
        if let Some(proposed) = row.proposed.as_mut() {
            proposed.returning = false;
        }
        self.unattributed = saved_unattributed;
        self.returned_rows.insert(statement, row);
        let (star, span, column) = found?;
        let output = self.alloc_computed_col(statement, span, demand.name.clone());
        self.returned_demands
            .entry(statement)
            .or_default()
            .push(DemandedItem {
                star,
                name: demand.name.clone(),
                output,
                column,
                span,
            });
        Some(output)
    }

    /// The column `demand` names through the stars of `returning`, the
    /// `RETURNING` list of the statement of `row`, in the scope of
    /// `sources`, what the statement reads beside its target, with the
    /// index and the span of the star it is a column of. The stars are
    /// asked as a projection's are, but what a bare star ranges over is
    /// answered by [`Self::returned_star_source`]; the name found of the
    /// target is what the returned row, or the version its star names,
    /// holds under it.
    pub(super) fn returned_star_column(
        &mut self,
        returning: &Returning,
        row: &ReturnedRow,
        sources: Option<&RelPlan>,
        demand: &NameDemand,
    ) -> Option<(usize, Span, ColumnId)> {
        let star_at = |at: usize| match returning.items.get(at) {
            Some(ReturningItem::Star(star)) => Some(star),
            Some(ReturningItem::Expr { .. }) | None => None,
        };
        let qualifier_at = |at: usize| row.qualifiers.get(&at).copied().flatten();
        let target = row.target.node;
        let stars: Vec<ExposingStar> = returning
            .items
            .iter()
            .enumerate()
            .filter_map(|(at, _)| {
                let star = star_at(at)?;
                let replaced = star.replaced.contains(&demand.name);
                let (name, span) = star_exposes(
                    &star.exclude,
                    &star.rename,
                    replaced,
                    None,
                    &demand.name,
                    demand.span,
                )?;
                let (listed, sources) = match star.range {
                    // What the statement's sources list is asked with the
                    // target, by `returned_star_source`.
                    ReturnedStarRange::Statement => {
                        let others = self.from_source_order.iter().copied();
                        let others = others.filter(|source| *source != target);
                        (None, std::iter::once(target).chain(others).collect())
                    }
                    ReturnedStarRange::Row
                    | ReturnedStarRange::Stored
                    | ReturnedStarRange::Written => (None, vec![target]),
                    ReturnedStarRange::Source(node) => {
                        let alias = qualifier_at(at).and_then(|q| self.qualifier_key(q))?;
                        (Some(Some(alias)), vec![node])
                    }
                    ReturnedStarRange::Unresolved => return None,
                };
                Some(ExposingStar {
                    at,
                    name,
                    span,
                    listed,
                    sources,
                })
            })
            .collect();
        // The first star over every source of the statement that exposes
        // the name: a column the sources list is that star's.
        let over_statement = stars
            .iter()
            .map(|star| star.at)
            .find(|at| star_at(*at).is_some_and(|star| star.range == ReturnedStarRange::Statement));
        let (exposed, name, span) = match self.exposed_through(stars.into_iter())? {
            Exposed::Listed { star, column } => return Some((star, star_at(star)?.span, column)),
            Exposed::Among {
                sources,
                name,
                span,
            } => (sources, name, span),
        };
        let nodes: Vec<crate::ast::NodeId> = exposed.iter().map(|(source, _)| *source).collect();
        let quoted = is_quoted(&self.demanded_text(&name, span, demand));
        let listed = over_statement.is_some();
        let node = match self.returned_star_source(row, &nodes, &name, quoted, listed, sources) {
            Holder::Of(node) => node,
            Holder::Listed(column) => {
                let at = over_statement?;
                return Some((at, star_at(at)?.span, column));
            }
            Holder::Unknown => self.the_one_read_of(&nodes, &name)?,
            Holder::Alias | Holder::Several | Holder::Absent => return None,
        };
        let (_, at) = exposed.into_iter().find(|(source, _)| *source == node)?;
        let star = star_at(at)?;
        if node != target {
            let column = self.demanded_source_column(node, &name, span, demand);
            return Some((at, star.span, column));
        }
        let version = match star.range {
            ReturnedStarRange::Stored => RowVersion::Stored,
            ReturnedStarRange::Written => RowVersion::Written,
            ReturnedStarRange::Statement | ReturnedStarRange::Row => self.returned_version(),
            ReturnedStarRange::Source(_) | ReturnedStarRange::Unresolved => return None,
        };
        let raw = self.demanded_text(&name, span, demand);
        let qualifier = qualifier_at(at).and_then(|q| slice_span(self.source, q));
        let column = self.row_version_column(version, target, &name, &raw, qualifier, span);
        Some((at, star.span, column))
    }

    /// What holds `name` among `sources`, which stars of the `RETURNING`
    /// list of the statement of `row` range over. Where the target is
    /// among them, [`Self::holder`] answers over the others with the
    /// target, in the order a bare name read directly in the list is
    /// answered: a name several hold first, then one the statement
    /// writes, which is the target's, then the holder. Under
    /// [`TargetRow::ReturnedStar`] a name several sources could have and
    /// none is known to is no source's. The name is written quoted where
    /// `quoted`. `listed` says a star ranges over every source of the
    /// statement, so what they list and what the joins of `read`, what
    /// the statement reads beside its target, merge answer too. Otherwise
    /// the one source that can own the name ([`Self::one_source`]).
    pub(super) fn returned_star_source(
        &self,
        row: &ReturnedRow,
        sources: &[crate::ast::NodeId],
        name: &IdentKey,
        quoted: bool,
        listed: bool,
        read: Option<&RelPlan>,
    ) -> Holder {
        let target = row.target.node;
        if !sources.contains(&target) {
            return self
                .one_source(sources, name, quoted)
                .map_or(Holder::Unknown, Holder::Of);
        }
        let others: Vec<crate::ast::NodeId> = sources
            .iter()
            .copied()
            .filter(|source| *source != target)
            .collect();
        let (entries, merged) = match listed {
            true => {
                let merged = read
                    .and_then(|plan| {
                        using_merged_in(plan, name, self.allocator.bindings(), &self.merge_extents)
                    })
                    .and_then(|column| {
                        self.merged_among(name, column, 0..self.from_source_order.len())
                    });
                (self.from_scope.whole(), merged)
            }
            false => (self.from_scope.part(0..0), None),
        };
        let beside = self.target_in(
            &row.target,
            TargetRow::ReturnedStar,
            &self.from_aliases,
            &others,
        );
        let scope = ScopeRead {
            sources: &others,
            entries,
            merged,
            aliased: false,
            quoted,
            target: beside.beside(),
        };
        let writes = self
            .returned_written
            .iter()
            .any(|(written, _)| written == name);
        match self.holder(name, &scope) {
            Holder::Several => Holder::Several,
            Holder::Listed(_)
            | Holder::Alias
            | Holder::Of(_)
            | Holder::Unknown
            | Holder::Absent
                if writes =>
            {
                Holder::Of(target)
            }
            holder @ (Holder::Listed(_)
            | Holder::Alias
            | Holder::Of(_)
            | Holder::Unknown
            | Holder::Absent) => holder,
        }
    }

    /// Runs `f` in the scope of a body's root block: the one `scopes`
    /// holds under `key`, built from `input`, what the block reads, the
    /// first time the body is asked; an empty one for a block that
    /// reads nothing.
    pub(super) fn in_root_scope<T>(
        &mut self,
        input: Option<&RelPlan>,
        key: BodyKey,
        scopes: &mut BTreeMap<BodyKey, RootScope>,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        match scopes.remove(&key) {
            Some(scope) => {
                self.from_scope = scope.entries;
                self.from_aliases = scope.aliases;
                self.from_source_order = scope.order;
            }
            None => {
                self.from_scope.clear();
                self.from_aliases.clear();
                self.from_source_order.clear();
                if let Some(input) = input {
                    self.collect_scope_entries(input, None);
                }
            }
        }
        let out = f(self);
        scopes.insert(
            key,
            RootScope {
                entries: std::mem::take(&mut self.from_scope),
                aliases: std::mem::take(&mut self.from_aliases),
                order: std::mem::take(&mut self.from_source_order),
            },
        );
        out
    }

    /// The column among `columns` whose display name is `name`.
    pub(super) fn column_named_among(
        &self,
        columns: &[ColumnId],
        name: &IdentKey,
    ) -> Option<ColumnId> {
        columns.iter().copied().find(|id| {
            self.allocator
                .bindings()
                .get(*id)
                .is_some_and(|b| b.display_name.key() == *name)
        })
    }

    /// The column `demand` names among the `items` of a body's root
    /// projection over `input`: the item of that name, else the column
    /// a star exposes under it. The root's scope is the one `scopes`
    /// holds under `key`, built from `input` the first time the body
    /// is asked; a qualified star looks among its source's columns, an
    /// unqualified one among every source's, and a name no listed
    /// column answers is registered on the one source that can own it.
    pub(super) fn column_through_root_items(
        &mut self,
        items: &[ProjectItem],
        input: &RelPlan,
        demand: &NameDemand,
        key: BodyKey,
        scopes: &mut BTreeMap<BodyKey, RootScope>,
    ) -> Option<ColumnId> {
        // A name read under a table name is that table's column as the
        // block read it: the item that passes it unchanged, else the
        // table's column itself, which a `SET` or `DROP` of the block does
        // not change; where the scope lists none, the stars are asked.
        if let Some(qualifier) = demand.qualifier.clone() {
            return self.in_root_scope(Some(input), key, scopes, |ctx| {
                let read = ctx.resolve_from_scope(Some(&qualifier), &demand.name);
                read.and_then(|column| item_passing(items, column))
                    .or(read)
                    .or_else(|| ctx.column_through_stars(items, demand))
            });
        }
        let outputs: Vec<ColumnId> = items
            .iter()
            .filter_map(|item| match item {
                ProjectItem::Expr(e) => Some(e.output),
                ProjectItem::Star(_) => None,
            })
            .collect();
        if let Some(id) = self.column_named_among(&outputs, &demand.name) {
            return Some(id);
        }
        self.in_root_scope(Some(input), key, scopes, |ctx| {
            ctx.column_through_stars(items, demand)
        })
    }

    /// The column `demand` names through the stars among `items`, in
    /// the root scope the context holds.
    pub(super) fn column_through_stars(
        &mut self,
        items: &[ProjectItem],
        demand: &NameDemand,
    ) -> Option<ColumnId> {
        let stars = items.iter().enumerate().filter_map(|(at, item)| {
            let ProjectItem::Star(star) = item else {
                return None;
            };
            // A name read under a table name reads the table's column, which
            // the star's modifiers do not change.
            let (name, span) = match demand.qualifier {
                Some(_) => (demand.name.clone(), demand.span),
                None => star_exposes(
                    &star.exclude,
                    &star.rename,
                    star.replace.iter().any(|r| r.column == demand.name),
                    star.ilike.as_deref(),
                    &demand.name,
                    demand.span,
                )?,
            };
            // A generator's columns are in no scope: its star's source
            // lists none of them.
            let (listed, sources) = match &star.qualifier {
                StarQualifier::Unqualified => (Some(None), self.from_source_order.clone()),
                StarQualifier::Named(path) => {
                    let qualifier = path.last()?.name.clone();
                    let sources = self.from_aliases.get(&qualifier).copied();
                    (Some(Some(qualifier)), sources.into_iter().collect())
                }
                StarQualifier::FromExpr(_) => return None,
                StarQualifier::Source(source) => (None, vec![*source]),
            };
            // A name read under a table name: what the star covers of that
            // table alone.
            let (listed, sources) = match &demand.qualifier {
                None => (listed, sources),
                Some(qualifier) => {
                    let named = self.from_aliases.get(qualifier).copied()?;
                    let covered = sources.contains(&named)
                        || self
                            .carried_names
                            .get(&named)
                            .is_some_and(|carried| sources.contains(&carried.derived));
                    if !covered {
                        return None;
                    }
                    let listed = match listed {
                        Some(None) => Some(Some(qualifier.clone())),
                        Some(Some(written)) if written == *qualifier => Some(Some(written)),
                        Some(Some(_)) => return None,
                        None => None,
                    };
                    (listed, vec![named])
                }
            };
            Some(ExposingStar {
                at,
                name,
                span,
                listed,
                sources,
            })
        });
        match self.exposed_through(stars)? {
            Exposed::Listed { column, .. } => Some(column),
            Exposed::Among {
                sources,
                name,
                span,
            } => {
                let sources: Vec<crate::ast::NodeId> =
                    sources.into_iter().map(|(source, _)| source).collect();
                let quoted = is_quoted(&self.demanded_text(&name, span, demand));
                let node = self.one_source(&sources, &name, quoted)?;
                Some(self.demanded_source_column(node, &name, span, demand))
            }
        }
    }

    /// What `stars`, the stars at the root of a body that expose a
    /// demanded name, in the list's order, expose it as in the root
    /// scope the context holds: the column the scope lists under it for
    /// the first star that has one listed, else the sources of every
    /// star, each once. None where no star exposes the name.
    pub(super) fn exposed_through(
        &self,
        stars: impl Iterator<Item = ExposingStar>,
    ) -> Option<Exposed> {
        let mut sources: Vec<(crate::ast::NodeId, usize)> = Vec::new();
        let mut seen: BTreeSet<crate::ast::NodeId> = BTreeSet::new();
        let mut exposed: Option<(IdentKey, Span)> = None;
        for star in stars {
            if let Some(qualifier) = &star.listed {
                if let Some(column) = self.resolve_from_scope(qualifier.as_ref(), &star.name) {
                    return Some(Exposed::Listed {
                        star: star.at,
                        column,
                    });
                }
            }
            for source in star.sources {
                if seen.insert(source) {
                    sources.push((source, star.at));
                }
            }
            exposed.get_or_insert((star.name, star.span));
        }
        let (name, span) = exposed?;
        Some(Exposed::Among {
            sources,
            name,
            span,
        })
    }

    /// The one of `sources`, each given once, that can own `name`,
    /// written quoted where `quoted`, for a read through a star that
    /// ranges over them. Where no catalog decides, the one the statement
    /// reads `name` of ([`Self::the_one_read_of`]). None where several can
    /// and none is so read, where none can, or where the name may be a
    /// pivoted value.
    pub(super) fn one_source(
        &self,
        sources: &[crate::ast::NodeId],
        name: &IdentKey,
        quoted: bool,
    ) -> Option<crate::ast::NodeId> {
        let node = match self.unqualified_source(name, sources) {
            UnqualifiedColumnResolution::Unique(node) => node,
            // Another source known to lack the name could hold it as a
            // value column of its pivot.
            UnqualifiedColumnResolution::Only(node) => {
                let pivoted = sources
                    .iter()
                    .any(|source| self.may_be_a_pivoted_value(*source, name, quoted));
                (!pivoted).then_some(node)?
            }
            UnqualifiedColumnResolution::None => self.the_one_read_of(sources, name)?,
            UnqualifiedColumnResolution::Ambiguous | UnqualifiedColumnResolution::Absent => {
                return None
            }
        };
        (!self.may_be_a_pivoted_value(node, name, quoted)).then_some(node)
    }

    /// The one of `sources`, a star's, that the statement reads `name` of,
    /// where it reads it of exactly one: a name read through the star is
    /// that source's column, as two sources of the name would give the
    /// star two columns of it.
    pub(super) fn the_one_read_of(
        &self,
        sources: &[crate::ast::NodeId],
        name: &IdentKey,
    ) -> Option<crate::ast::NodeId> {
        let mut read = sources
            .iter()
            .copied()
            .filter(|source| self.columns.get_named(*source, name).is_some());
        match (read.next(), read.next()) {
            (Some(node), None) => Some(node),
            (Some(_), Some(_)) | (None, _) => None,
        }
    }

    /// The column `name` of the source `node`, read at `span` for
    /// `demand` and registered on the source.
    pub(super) fn demanded_source_column(
        &mut self,
        node: crate::ast::NodeId,
        name: &IdentKey,
        span: Span,
        demand: &NameDemand,
    ) -> ColumnId {
        let written = self.demanded_text(name, span, demand);
        self.alloc_source_col(node, &written, span)
    }

    /// `name` as written where it is read at `span` for `demand`: as
    /// the demand wrote it, or, for a name a star renames, as the star
    /// wrote it.
    pub(super) fn demanded_text(&self, name: &IdentKey, span: Span, demand: &NameDemand) -> String {
        if *name == demand.name {
            return demand.written.clone();
        }
        slice_span(self.source, span).map_or_else(|| name.as_str().to_string(), str::to_string)
    }
}
