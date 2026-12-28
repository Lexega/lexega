// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Renames applied to a lowered plan's column references.

use crate::ir::column::ColumnId;
use crate::ir::plan::{
    AggregateCall, FrameBound, GroupKey, GroupingSpec, ProjectItem, RelPlan, WindowCall,
};
use crate::ir::scalar::ScalarExpr;
use crate::ir::visitor::{walk_scalar_expr_standalone_mut, ScalarExprMutator};
use std::collections::HashMap;

pub(super) type RenameMap = HashMap<ColumnId, ColumnId>;

/// `ScalarExprMutator` that substitutes every `ScalarExpr::Column`
/// whose `ColumnId` appears in `map` with the mapped target. Other
/// `ScalarExpr` variants descend via the standard mutator walk;
/// scalar subqueries are processed as their own scope (a fresh
/// `rebind_stale_column_refs` walk over the subquery plan).
///
/// `OuterRef` is intentionally not substituted: it references a
/// column in an enclosing scope, not the current one. If a future
/// corpus mismatch shows OuterRef-bearing renames matter, this is
/// the place to extend.
pub(super) struct ScalarRebindMutator<'a> {
    map: &'a RenameMap,
}

impl<'a> ScalarExprMutator for ScalarRebindMutator<'a> {
    fn visit_scalar_expr_mut(&mut self, expr: &mut ScalarExpr) {
        if let Some(column) = expr.own_column_mut() {
            if let Some(&new_id) = self.map.get(column) {
                *column = new_id;
            }
        }
        walk_scalar_expr_standalone_mut(self, expr);
    }

    fn visit_scalar_subquery_mut(
        &mut self,
        plan: &mut RelPlan,
        _correlates_with: &mut Vec<ColumnId>,
    ) {
        rebind_stale_column_refs(plan);
    }
}

pub(super) fn apply_renames_to_scalar(expr: &mut ScalarExpr, map: &RenameMap) {
    if map.is_empty() {
        return;
    }
    let mut m = ScalarRebindMutator { map };
    m.visit_scalar_expr_mut(expr);
}

fn apply_renames_to_columns<'c>(columns: impl Iterator<Item = &'c mut ColumnId>, map: &RenameMap) {
    for column in columns {
        if let Some(renamed) = map.get(column) {
            *column = *renamed;
        }
    }
}

pub(super) fn apply_renames_to_grouping(grouping: &mut GroupingSpec, map: &RenameMap) {
    if map.is_empty() {
        return;
    }
    let visit = |keys: &mut [GroupKey], map: &RenameMap| {
        for k in keys {
            apply_renames_to_scalar(&mut k.expr, map);
            for written in &mut k.written_again {
                apply_renames_to_scalar(written, map);
            }
        }
    };
    match grouping {
        GroupingSpec::None => {}
        GroupingSpec::Standard(keys)
        | GroupingSpec::Cube(keys)
        | GroupingSpec::Rollup(keys)
        | GroupingSpec::All { keys, .. } => visit(keys, map),
        GroupingSpec::GroupingSets(sets) => visit(&mut sets.keys, map),
    }
}

pub(super) fn apply_renames_to_aggregate_call(agg: &mut AggregateCall, map: &RenameMap) {
    if map.is_empty() {
        return;
    }
    for operand in aggregate_operands_mut(agg) {
        apply_renames_to_scalar(operand, map);
    }
}

/// The operands of an aggregate call, in order: its arguments, its named
/// arguments, its `FILTER`, and the keys of its argument order and of its
/// `WITHIN GROUP` order.
pub(super) fn aggregate_operands_mut(
    call: &mut AggregateCall,
) -> impl Iterator<Item = &mut ScalarExpr> {
    call.args
        .iter_mut()
        .chain(call.named_args.iter_mut().map(|(_, value)| value))
        .chain(call.filter.iter_mut())
        .chain(call.arg_order.iter_mut().map(|key| &mut key.expr))
        .chain(call.within_group_order.iter_mut().map(|key| &mut key.expr))
}

pub(super) fn apply_renames_to_window_call(call: &mut WindowCall, map: &RenameMap) {
    if map.is_empty() {
        return;
    }
    for operand in window_operands_mut(call) {
        apply_renames_to_scalar(operand, map);
    }
}

/// The operands of a window call, in order: its arguments, its partition
/// keys, its sort keys and the offsets of its frame bounds.
pub(super) fn window_operands_mut(call: &mut WindowCall) -> impl Iterator<Item = &mut ScalarExpr> {
    let offsets = call.frame.iter_mut().flat_map(|frame| {
        [&mut frame.start, &mut frame.end]
            .into_iter()
            .filter_map(|bound| match bound {
                FrameBound::Preceding(offset) | FrameBound::Following(offset) => Some(offset),
                FrameBound::UnboundedPreceding
                | FrameBound::CurrentRow
                | FrameBound::UnboundedFollowing => None,
            })
    });
    call.args
        .iter_mut()
        .chain(&mut call.partition_by)
        .chain(call.order_by.iter_mut().map(|key| &mut key.expr))
        .chain(offsets)
}

pub(super) fn collect_grouping_renames(grouping: &GroupingSpec, out: &mut RenameMap) {
    let visit = |keys: &[GroupKey], out: &mut RenameMap| {
        for k in keys {
            if let ScalarExpr::Column { column, .. } = &k.expr {
                out.insert(*column, k.output);
            }
        }
    };
    match grouping {
        GroupingSpec::None => {}
        GroupingSpec::Standard(keys)
        | GroupingSpec::Cube(keys)
        | GroupingSpec::Rollup(keys)
        | GroupingSpec::All { keys, .. } => visit(keys, out),
        GroupingSpec::GroupingSets(sets) => visit(&sets.keys, out),
    }
}

/// Public entry point. Walks `plan` and rebinds any stale column
/// references in-place; the top-level rename map is discarded
/// because the statement plan has no parent to hand it to.
pub(crate) fn rebind_stale_column_refs(plan: &mut RelPlan) {
    let _ = rebind_walk(plan);
}

/// Bottom-up walker. Returns the rename map this subtree exposes to
/// its parent.
///
/// Closed-enum exhaustive on `RelPlan`: every variant
/// must have an arm so a new variant fails to compile until the pass
/// decides what (if anything) it contributes.
pub(super) fn rebind_walk(plan: &mut RelPlan) -> RenameMap {
    match plan {
        // ── Leaves: no input renames ────────────────────────────────────
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. }
        | RelPlan::InvalidInput { .. } => RenameMap::new(),

        // ── Aggregate: the only operator that adds renames ──────────────
        RelPlan::Aggregate {
            input,
            grouping,
            aggregates,
            having,
            computed,
            ..
        } => {
            let mut renames = rebind_walk(input);
            // Apply child renames to Aggregate's own scalar fields
            // BEFORE adding own renames, since grouping/having/aggregate
            // args reference pre-Aggregate (input-scope) columns.
            apply_renames_to_grouping(grouping, &renames);
            for item in computed {
                apply_renames_to_scalar(&mut item.expr, &renames);
            }
            for agg in aggregates {
                apply_renames_to_aggregate_call(agg, &renames);
            }
            if let Some(h) = having {
                apply_renames_to_scalar(h, &renames);
            }
            // Add this Aggregate's own renames: each Column-typed
            // grouping key consumes its input ColumnId and re-exposes
            // it as the grouping key's `output`.
            collect_grouping_renames(grouping, &mut renames);
            renames
        }

        // ── Pass-through unary ops ──────────────────────────────────────
        RelPlan::Project {
            input,
            items,
            distinct_on,
            ..
        } => {
            let renames = rebind_walk(input);
            for item in items {
                if let ProjectItem::Expr(pe) = item {
                    apply_renames_to_scalar(&mut pe.expr, &renames);
                }
            }
            for e in distinct_on {
                apply_renames_to_scalar(e, &renames);
            }
            renames
        }

        RelPlan::Filter {
            input,
            computed,
            predicate,
            ..
        } => {
            let renames = rebind_walk(input);
            for item in computed {
                apply_renames_to_scalar(&mut item.expr, &renames);
            }
            apply_renames_to_scalar(predicate, &renames);
            renames
        }

        RelPlan::Window {
            input,
            windows,
            computed,
            ..
        } => {
            let renames = rebind_walk(input);
            for item in computed {
                apply_renames_to_scalar(&mut item.expr, &renames);
            }
            for w in windows {
                apply_renames_to_window_call(w, &renames);
            }
            renames
        }

        RelPlan::Sort { input, keys, .. } => {
            let renames = rebind_walk(input);
            for k in keys {
                apply_renames_to_scalar(&mut k.expr, &renames);
            }
            renames
        }

        RelPlan::Limit {
            input,
            limit,
            offset,
            ..
        } => {
            let renames = rebind_walk(input);
            if let Some(l) = limit {
                apply_renames_to_scalar(l, &renames);
            }
            if let Some(o) = offset {
                apply_renames_to_scalar(o, &renames);
            }
            renames
        }

        RelPlan::TableSample { input, .. } => rebind_walk(input),

        RelPlan::Unnest { input, array, .. } => {
            let renames = rebind_walk(input);
            apply_renames_to_scalar(array, &renames);
            renames
        }

        RelPlan::Pivot {
            input,
            aggregates,
            items,
            pivot_columns,
            unnamed_reads,
            default_on_null,
            ..
        } => {
            let renames = rebind_walk(input);
            for a in aggregates {
                apply_renames_to_aggregate_call(a, &renames);
            }
            for value in items.iter_mut().filter_map(|item| item.value.as_mut()) {
                apply_renames_to_scalar(value, &renames);
            }
            let read = unnamed_reads.iter_mut().flat_map(|r| &mut r.alternatives);
            apply_renames_to_columns(pivot_columns.iter_mut().chain(read), &renames);
            if let Some(d) = default_on_null {
                apply_renames_to_scalar(d, &renames);
            }
            renames
        }

        RelPlan::Unpivot { input, .. } => rebind_walk(input),

        RelPlan::MatchRecognize {
            input,
            body,
            output_columns,
            ..
        } => {
            let renames = rebind_walk(input);
            for key in &mut body.partition_by {
                apply_renames_to_scalar(&mut key.expr, &renames);
            }
            let keys = body.partition_by.iter_mut().map(|key| &mut key.output);
            let read = body.unnamed_reads.iter_mut();
            let read = read.flat_map(|r| &mut r.alternatives);
            apply_renames_to_columns(output_columns.iter_mut().chain(keys).chain(read), &renames);
            for k in &mut body.order_by {
                apply_renames_to_scalar(&mut k.expr, &renames);
            }
            for meas in &mut body.measures {
                apply_renames_to_scalar(&mut meas.expr, &renames);
            }
            for d in &mut body.define {
                apply_renames_to_scalar(&mut d.predicate, &renames);
            }
            renames
        }

        RelPlan::ConnectBy {
            input,
            start_with,
            connect,
            ..
        } => {
            let renames = rebind_walk(input);
            if let Some(sw) = start_with {
                apply_renames_to_scalar(sw, &renames);
            }
            apply_renames_to_scalar(connect, &renames);
            renames
        }

        // ── Multi-input ops ─────────────────────────────────────────────
        RelPlan::Join {
            left,
            right,
            on,
            match_condition,
            ..
        } => {
            let mut renames = rebind_walk(left);
            for (k, v) in rebind_walk(right) {
                renames.insert(k, v);
            }
            if let Some(p) = on {
                apply_renames_to_scalar(p, &renames);
            }
            if let Some(p) = match_condition {
                apply_renames_to_scalar(p, &renames);
            }
            renames
        }

        // ── Scope boundaries: process inner subtree, expose nothing ────
        // SetOp's `output_columns` are positional fresh IDs; branch
        // IDs are not visible above. DerivedTable's `columns` and
        // WithScope's CteRef columns are likewise outer-scope fresh
        // IDs by construction. Pre-rename refs from outside these
        // boundaries are a separate (lowering-time) name-resolution
        // problem, not a stale-rebind one.
        RelPlan::SetOp { inputs, .. } => {
            for branch in inputs {
                let _ = rebind_walk(branch);
            }
            RenameMap::new()
        }

        RelPlan::DerivedTable { input, .. } => {
            let _ = rebind_walk(input);
            RenameMap::new()
        }

        RelPlan::WithScope { ctes, body, .. } => {
            for c in ctes {
                match &mut c.body {
                    crate::ir::plan::CteBody::NonRecursive(p) => {
                        let _ = rebind_walk(p);
                    }
                    crate::ir::plan::CteBody::Recursive { anchor, step, .. } => {
                        let _ = rebind_walk(anchor);
                        let _ = rebind_walk(step);
                    }
                }
            }
            let _ = rebind_walk(body);
            RenameMap::new()
        }

        // TableFunction's `call` is a self-contained scalar (function
        // identity + literal-or-correlated args); no input plan to
        // produce renames from. Apply an empty map as a structural
        // no-op for closed-enum hygiene.
        RelPlan::TableFunction { call, .. } => {
            let empty = RenameMap::new();
            apply_renames_to_scalar(call, &empty);
            empty
        }

        // Functions in lockstep, each its own call: as a join of them.
        RelPlan::Lockstep { functions, .. } => {
            let mut renames = RenameMap::new();
            for function in functions {
                renames.extend(rebind_walk(function));
            }
            renames
        }

        // ── DML and statement roots: process query subtrees, no
        //    renames exposed (statement roots have no parent to
        //    consume them). Scalar fields (assignments, predicates,
        //    on_conflict, etc.) reference target-table columns which
        //    are not subject to inner-Aggregate renames; if a future
        //    corpus mismatch shows otherwise, extend per-arm.
        RelPlan::Insert { source, .. } => {
            match source {
                crate::ir::plan::InsertSource::Query(p)
                | crate::ir::plan::InsertSource::Values(p) => {
                    let _ = rebind_walk(p);
                }
                crate::ir::plan::InsertSource::DefaultValues
                | crate::ir::plan::InsertSource::FromClient => {}
            }
            RenameMap::new()
        }

        RelPlan::Update { from, .. } => {
            if let Some(f) = from {
                let _ = rebind_walk(f);
            }
            RenameMap::new()
        }

        RelPlan::Delete { using, .. } => {
            if let Some(u) = using {
                let _ = rebind_walk(u);
            }
            RenameMap::new()
        }

        RelPlan::Merge { source, .. } => {
            let _ = rebind_walk(source);
            RenameMap::new()
        }

        RelPlan::MultiInsert { source, .. } => {
            let _ = rebind_walk(source);
            RenameMap::new()
        }

        RelPlan::Explain { body, .. } => {
            let _ = rebind_walk(body);
            RenameMap::new()
        }

        RelPlan::CreateTableForm { template, .. } => {
            if let Some(t) = template.as_deref_mut() {
                let _ = rebind_walk(t);
            }
            RenameMap::new()
        }

        RelPlan::CreateAsQuery { body, .. } => {
            if let Some(body) = body.as_deref_mut() {
                let _ = rebind_walk(body);
            }
            RenameMap::new()
        }
    }
}
