// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Set operations: branches, their pairing by position or name, the output
//! columns, and a query tail over them.

use super::*;
use crate::ast::{AstQuery, AstSetBranch, AstSetModifier, AstSetOpKind, AstSetSelect};
use crate::context::node_metadata::IdentKey;
use crate::ir::column::{ColumnId, ColumnName};
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    CreateAsKind, LimitKind, RelPlan, SetColumn, SetColumnMode, SetOpKind, SetPairingKind, SortKey,
};
use crate::ir::schema::{ColumnPositions, Position, Unplaced};
use crate::ir::strict::OpaqueReason;
use crate::lexer::Span;
use std::collections::HashMap;
use std::rc::Rc;

// ────────────────────────────────────────────────────────────────────────
// Helpers
// ────────────────────────────────────────────────────────────────────────

/// The operators of `set` before its last, each with its query.
fn ops_before_last(set: &AstSetSelect) -> &[AstSetBranch] {
    set.rest.split_last().map_or(&[], |(_, before)| before)
}

/// `set` without its last operator and query: the queries before them.
pub(super) fn before_last(set: &AstSetSelect) -> std::borrow::Cow<'_, AstQuery> {
    use std::borrow::Cow;
    match ops_before_last(set) {
        [] => Cow::Borrowed(&set.first),
        before => Cow::Owned(AstQuery::Set(AstSetSelect::new(
            (*set.first).clone(),
            before.to_vec(),
        ))),
    }
}

/// The span of `rest` applied to `first`.
fn chain_span(first: &AstQuery, rest: &[AstSetBranch]) -> Span {
    let last = rest.last().map_or(first, |branch| &branch.query);
    merge_spans(first.span(), last.span())
}

/// Translate the AST's `(op, modifier)` pair into the IR's
/// [`SetOpKind`]. `AstSetModifier::None` means the operator was
/// written without `ALL` / `DISTINCT`; SQL's default for all three
/// set operators is set-wise (duplicate-removing), so we fold `None`
/// into the `Distinct` kinds. `AstSetOpKind::Minus` is Snowflake's
/// synonym for `EXCEPT` and maps identically.
pub(super) fn make_set_op_kind(op: &AstSetOpKind, modifier: AstSetModifier) -> SetOpKind {
    use AstSetModifier as M;
    use AstSetOpKind as O;
    match (op, modifier) {
        (O::Union, M::All) => SetOpKind::UnionAll,
        (O::Union, M::Distinct | M::None) => SetOpKind::UnionDistinct,
        (O::Intersect, M::All) => SetOpKind::IntersectAll,
        (O::Intersect, M::Distinct | M::None) => SetOpKind::IntersectDistinct,
        (O::Except | O::Minus, M::All) => SetOpKind::ExceptAll,
        (O::Except | O::Minus, M::Distinct | M::None) => SetOpKind::ExceptDistinct,
    }
}

/// The table a `SELECT … INTO` makes, taken off `plan`, which is left the
/// query alone. `None` for any other plan.
fn take_select_into(plan: &mut RelPlan) -> Option<RelPlan> {
    let RelPlan::CreateAsQuery {
        kind: CreateAsKind::Table {
            select_into: true, ..
        },
        body,
        ..
    } = plan
    else {
        return None;
    };
    let query = *body.take()?;
    Some(std::mem::replace(plan, query))
}

/// `plan`, made into the table `makes` names where there is one
/// ([`take_select_into`]).
fn made_into(makes: Option<RelPlan>, plan: RelPlan) -> RelPlan {
    let Some(mut made) = makes else {
        return plan;
    };
    if let RelPlan::CreateAsQuery { body, .. } = &mut made {
        *body = Some(Box::new(plan));
    }
    made
}

impl<'src> LowerCtx<'src> {
    // ── SET operations ──────────────────────────────────────────────────

    /// Lower an [`AstSetSelect`] to [`RelPlan::SetOp`].
    ///
    /// The operators apply left to right. Branches that combine alike are
    /// one plan of as many inputs, so per-branch analyses can iterate
    /// `inputs` directly; where the operator changes (`a UNION b EXCEPT c`),
    /// what is before it is one input.
    ///
    /// Each `SetOp.output_columns` slot gets a fresh [`ColumnId`].
    /// Arity is the first branch's that places all of its columns.
    pub(super) fn lower_set_select(&mut self, set: &AstSetSelect) -> Result<RelPlan, LowerError> {
        let Some(with) = set.with_clause.as_deref() else {
            return self.lower_set_body(set);
        };
        // The table an `INTO t` makes is made of the query with its `WITH`.
        let mut makes = None;
        let span = chain_span(&set.first, ops_before_last(set));
        let scope = self.under_with(with, span, |this| {
            let mut body = this.lower_set_body(set)?;
            makes = take_select_into(&mut body);
            Ok(body)
        })?;
        Ok(made_into(makes, scope))
    }

    /// `set` but for its `WITH`.
    fn lower_set_body(&mut self, set: &AstSetSelect) -> Result<RelPlan, LowerError> {
        let (set_op, output_columns, makes) = self.lower_set_chain(&set.first, &set.rest)?;
        let plan = self.wrap_set_tails(set, set_op, &output_columns)?;
        Ok(made_into(makes, plan))
    }

    /// `rest` applied to `first`: the set operation, its output columns, and
    /// the table an `INTO t` its first query writes makes of every row.
    fn lower_set_chain(
        &mut self,
        first: &AstQuery,
        rest: &[AstSetBranch],
    ) -> Result<(RelPlan, Vec<ColumnId>, Option<RelPlan>), LowerError> {
        let span = chain_span(first, rest);
        let Some(_frame) = enter_nested() else {
            return Err(LowerError::opaque(
                span,
                OpaqueReason::NestingTooDeep {
                    depth: nested_depth(),
                },
            ));
        };
        let Some(last) = rest.last() else {
            let plan = self.lower_query(first)?;
            let columns = plan.output_schema();
            return Ok((plan, columns, None));
        };
        let op = make_set_op_kind(&last.op, last.modifier);
        let pairing = self.set_pairing(last.pairing.as_deref());
        let mut inputs: Vec<Box<RelPlan>> = Vec::new();
        self.collect_chain_branches(first, rest, op, &pairing, &mut inputs)?;
        let makes = inputs.first_mut().and_then(|first| take_select_into(first));
        let (set_op, output_columns) = self.set_op_over(inputs, op, &pairing, last.node_id, span);
        Ok((set_op, output_columns, makes))
    }

    /// `plan`, the operation of `set`, under the `ORDER BY` / `LIMIT` /
    /// `OFFSET` written over the whole of it.
    pub(super) fn wrap_set_tails(
        &mut self,
        set: &AstSetSelect,
        plan: RelPlan,
        output_columns: &[ColumnId],
    ) -> Result<RelPlan, LowerError> {
        let plan = self.wrap_query_tail(
            plan,
            QueryTail {
                order_by: set.order_by.as_deref(),
                limit: set.limit.as_deref(),
                offset: set.offset.as_deref(),
                fetch_clause_span: set.fetch_clause_span,
                with_ties: set.fetch_with_ties_span.is_some(),
            },
            output_columns,
            set.node_id,
            chain_span(&set.first, &set.rest),
        )?;
        self.wrap_outer_tail(plan, set.outer_tail.as_deref(), set.node_id)
    }

    /// The set operation `op` over `inputs`, its branches lowered, pairing
    /// their columns as `pairing` says, at node `node_id` over `span`; and
    /// its output columns. Each output is a fresh column.
    #[allow(clippy::vec_box)] // `RelPlan::SetOp::inputs` is a `Vec<Box<RelPlan>>`
    pub(super) fn set_op_over(
        &mut self,
        inputs: Vec<Box<RelPlan>>,
        op: SetOpKind,
        pairing: &SetPairing,
        node_id: crate::ast::NodeId,
        span: Span,
    ) -> (RelPlan, Vec<ColumnId>) {
        let branches: Vec<ColumnPositions> =
            inputs.iter().map(|p| p.positional_columns()).collect();
        let (pairing_kind, columns) = match pairing {
            SetPairing::Position => (
                SetPairingKind::Position,
                self.set_columns_by_position(&branches),
            ),
            SetPairing::Names { kept, padded, mode } => {
                let known = self.branch_names(&branches);
                let names = kept_names(&branches, &known, kept);
                (
                    SetPairingKind::Name { mode: *mode },
                    self.set_columns_named(&branches, &known, &names, *padded),
                )
            }
        };
        let output_columns: Vec<ColumnId> = columns.iter().map(|column| column.output).collect();
        let set_op = RelPlan::SetOp {
            op,
            inputs,
            pairing: pairing_kind,
            columns,
            node_id,
            span,
            hints: Vec::new(),
        };
        (set_op, output_columns)
    }

    /// Wrap a lowered query in `Sort` / `Limit` for a trailing `ORDER BY` /
    /// `LIMIT` / `OFFSET` that applies to the whole of it: a set operation's
    /// (`(SELECT …) UNION (SELECT …) ORDER BY x LIMIT n`), or the one written
    /// after a parenthesised query (`(SELECT …) ORDER BY x`). Mirrors the
    /// SELECT path; sort keys resolve against the query's output columns.
    pub(super) fn wrap_query_tail(
        &mut self,
        plan: RelPlan,
        tail: QueryTail<'_>,
        output_columns: &[ColumnId],
        node_id: crate::ast::NodeId,
        span: Span,
    ) -> Result<RelPlan, LowerError> {
        if tail.order_by.is_none() && tail.limit.is_none() && tail.offset.is_none() {
            return Ok(plan);
        }

        let mut plan = plan;

        if let Some(order_by) = tail.order_by {
            // Resolve `ORDER BY <name>` against the set op's output columns.
            let alias_map = {
                let mut by_name: HashMap<IdentKey, ColumnId> = HashMap::new();
                for &col in output_columns {
                    if let Some(b) = self.allocator.bindings().get(col) {
                        by_name.entry(b.display_name.key()).or_insert(col);
                    }
                }
                AliasMap {
                    by_name: Rc::new(by_name),
                    output_ids: output_columns.iter().copied().collect(),
                    replaced: HashMap::new(),
                    implicit: HashMap::new(),
                    precedence: AliasPrecedence::OutputFirst,
                }
            };

            self.push_no_agg_frame();
            self.push_no_window_frame();
            let mut keys: Vec<SortKey> = Vec::with_capacity(order_by.items.len());
            let mut key_err: Option<LowerError> = None;
            for item in &order_by.items {
                match self.lower_expr(&item.expr, Some(&alias_map)) {
                    Ok(expr) => keys.push(self.sort_key(item, expr)),
                    Err(e) => {
                        key_err = Some(e);
                        break;
                    }
                }
            }
            self.pop_no_window_frame();
            self.pop_no_agg_frame();
            if let Some(e) = key_err {
                return Err(e);
            }
            if let Some(all) = order_by.all {
                keys = sort_keys_of_all(all, output_columns.iter().copied());
            }
            plan = RelPlan::Sort {
                input: Box::new(plan),
                keys,
                node_id,
                span: order_by.span,
                hints: Vec::new(),
            };
        }

        if tail.limit.is_some() || tail.offset.is_some() || tail.fetch_clause_span.is_some() {
            let limit_expr = match tail.limit {
                Some(e) => Some(self.lower_row_count(e)?),
                None => None,
            };
            let offset_expr = match tail.offset {
                Some(e) => Some(self.lower_row_count(e)?),
                None => None,
            };
            let limit_span = tail
                .limit
                .map(|e| e.span())
                .or_else(|| tail.offset.map(|e| e.span()))
                .unwrap_or(span);
            plan = RelPlan::Limit {
                input: Box::new(plan),
                limit: limit_expr,
                offset: offset_expr,
                kind: LimitKind::Rows,
                with_ties: tail.with_ties,
                node_id,
                span: limit_span,
                hints: Vec::new(),
            };
        }

        Ok(plan)
    }

    /// `plan`, a parenthesised query lowered, under the `ORDER BY` /
    /// `LIMIT` / `OFFSET` written after its `)` where one is.
    pub(super) fn wrap_outer_tail(
        &mut self,
        plan: RelPlan,
        tail: Option<&crate::ast::AstQueryTail>,
        node_id: crate::ast::NodeId,
    ) -> Result<RelPlan, LowerError> {
        let Some(tail) = tail else {
            return Ok(plan);
        };
        let output_columns = plan.output_schema();
        self.wrap_query_tail(
            plan,
            QueryTail {
                order_by: tail.order_by.as_deref(),
                limit: tail.limit.as_deref(),
                offset: tail.offset.as_deref(),
                fetch_clause_span: tail.fetch_clause_span,
                with_ties: tail.fetch_with_ties_span.is_some(),
            },
            &output_columns,
            node_id,
            tail.query_span,
        )
    }

    /// The output columns of a set operation whose `branches` pair their
    /// columns by position: one column per position, as many as the first
    /// branch that lists all of its columns has, else as many as any
    /// branch places. A column takes its name from the first branch that
    /// knows its column there, and its inputs from each that does. Where
    /// the first branch lists columns it does not place, each of those is
    /// one column past the ones it places, under its name: its input in
    /// that branch, and in every other a column not known.
    pub(super) fn set_columns_by_position(
        &mut self,
        branches: &[ColumnPositions],
    ) -> Vec<SetColumn> {
        let arity = branches
            .iter()
            .find_map(|branch| branch.count())
            .or_else(|| branches.iter().map(|branch| branch.known.len()).max())
            .unwrap_or(0);
        let (by_slot, listed) = match branches.first().map(|first| (first, &first.rest)) {
            Some((first, Unplaced::Listed(listed))) => (first.known.len(), listed.as_slice()),
            Some((_, Unplaced::Nothing | Unplaced::Open)) | None => (arity, &[][..]),
        };
        let mut columns: Vec<SetColumn> = (0..by_slot)
            .map(|slot| {
                let positions: Vec<Position> =
                    branches.iter().map(|branch| branch.at(slot)).collect();
                let output = self.alloc_set_output(&positions, None);
                SetColumn {
                    output,
                    branches: positions,
                }
            })
            .collect();
        for column in listed {
            let positions: Vec<Position> = std::iter::once(Position::Column(*column))
                .chain(branches.iter().skip(1).map(|_| Position::Unknown))
                .collect();
            let output = self.alloc_set_output(&positions, None);
            columns.push(SetColumn {
                output,
                branches: positions,
            });
        }
        columns
    }

    /// The output column of a set operation whose branches give it
    /// `positions`, named after the first branch column there, else
    /// `name`.
    pub(super) fn alloc_set_output(
        &mut self,
        positions: &[Position],
        name: Option<&IdentKey>,
    ) -> ColumnId {
        let inputs: Vec<ColumnId> = positions
            .iter()
            .filter_map(|position| position.column())
            .collect();
        let display = inputs
            .first()
            .and_then(|id| self.allocator.bindings().get(*id))
            .map(|b| b.display_name.clone())
            .or_else(|| name.cloned().map(ColumnName::Folded))
            .unwrap_or_default();
        self.alloc_setop_col(inputs, display)
    }

    /// How the set operation's branches pair their columns, as `pairing`,
    /// what it writes, says.
    pub(super) fn set_pairing(&self, pairing: Option<&crate::ast::AstSetPairing>) -> SetPairing {
        use crate::ast::{AstSetModeKind, AstSetNames};
        use crate::dialect::SetByNameMode;
        // A mode with no names pairs by position.
        let Some((names, mode)) =
            pairing.and_then(|pairing| Some((pairing.names.as_ref()?, pairing.mode.as_ref())))
        else {
            return SetPairing::Position;
        };
        let written = mode.map(|mode| match mode.kind {
            AstSetModeKind::Inner => SetColumnMode::Inner,
            AstSetModeKind::Full => SetColumnMode::Full,
            AstSetModeKind::Left => SetColumnMode::Left,
        });
        // A `BY NAME` (or `STRICT CORRESPONDING`, which pairs as it does)
        // with no mode takes the dialect's.
        let plain_by_name = mode.is_none()
            && match names {
                AstSetNames::ByName { .. } => true,
                AstSetNames::Corresponding { strict, .. } => *strict,
                // The columns listed are those paired.
                AstSetNames::ByNameOn { .. } | AstSetNames::CorrespondingBy { .. } => false,
            };
        let mode = match plain_by_name {
            true => match crate::ir::normalize::dialect_in_force().set_by_name_mode() {
                SetByNameMode::Full => Some(AstSetModeKind::Full),
                SetByNameMode::Every => None,
            },
            false => mode.map(|mode| mode.kind),
        };
        let by_mode = |unmoded: PairedNames| match mode {
            Some(AstSetModeKind::Full) => PairedNames::Union,
            Some(AstSetModeKind::Left) => PairedNames::First,
            Some(AstSetModeKind::Inner) => PairedNames::Common,
            None => unmoded,
        };
        let kept = match names {
            AstSetNames::ByNameOn { columns, .. }
            | AstSetNames::CorrespondingBy { columns, .. } => {
                PairedNames::Listed(columns.iter().map(|c| self.column_at(c.span)).collect())
            }
            AstSetNames::ByName { .. } | AstSetNames::Corresponding { strict: true, .. } => {
                by_mode(PairedNames::Every)
            }
            AstSetNames::Corresponding { strict: false, .. } => by_mode(PairedNames::Common),
        };
        let padded = match mode {
            Some(AstSetModeKind::Full | AstSetModeKind::Left) => true,
            Some(AstSetModeKind::Inner) | None => false,
        };
        SetPairing::Names {
            kept,
            padded,
            mode: written,
        }
    }

    /// The columns each of `branches` knows, with their names.
    pub(super) fn branch_names(
        &self,
        branches: &[ColumnPositions],
    ) -> Vec<Vec<(IdentKey, ColumnId)>> {
        let bindings = self.allocator.bindings();
        branches
            .iter()
            .map(|branch| {
                branch
                    .columns()
                    .filter_map(|column| {
                        let name = bindings.get(column)?.display_name.as_str();
                        Some((IdentKey::new_as(name, NameKind::Column), column))
                    })
                    .collect()
            })
            .collect()
    }

    /// The output columns of a set operation that pairs its branches'
    /// columns by name, one per name of `names`, each with each branch's
    /// column of the name among those it knows (`known`): `Unknown` where
    /// the branch may hold one it does not place, `Null` where it lacks
    /// one and the operation pads (`padded`), `Absent` where it lacks one;
    /// never one by position.
    pub(super) fn set_columns_named(
        &mut self,
        branches: &[ColumnPositions],
        known: &[Vec<(IdentKey, ColumnId)>],
        names: &[IdentKey],
        padded: bool,
    ) -> Vec<SetColumn> {
        names
            .iter()
            .map(|name| {
                let positions: Vec<Position> = branches
                    .iter()
                    .zip(known)
                    .map(
                        |(branch, own)| match own.iter().find(|(own_name, _)| own_name == name) {
                            Some((_, column)) => Position::Column(*column),
                            None if !branch.lists_every_column() => Position::Unknown,
                            None if padded => Position::Null,
                            None => Position::Absent,
                        },
                    )
                    .collect();
                let output = self.alloc_set_output(&positions, Some(name));
                SetColumn {
                    output,
                    branches: positions,
                }
            })
            .collect()
    }

    /// The branches `rest` applied to `first` gives an operation `op` that
    /// pairs its columns as `pairing`: each query after the last operator
    /// that combines otherwise, and what is before it as one.
    #[allow(clippy::vec_box)] // fills `RelPlan::SetOp::inputs`, a `Vec<Box<RelPlan>>`
    fn collect_chain_branches(
        &mut self,
        first: &AstQuery,
        rest: &[AstSetBranch],
        op: SetOpKind,
        pairing: &SetPairing,
        inputs: &mut Vec<Box<RelPlan>>,
    ) -> Result<(), LowerError> {
        let other = rest.iter().rposition(|branch| {
            make_set_op_kind(&branch.op, branch.modifier) != op
                || self.set_pairing(branch.pairing.as_deref()) != *pairing
        });
        let (before, alike) = rest.split_at(other.map_or(0, |at| at + 1));
        match before {
            [] => self.collect_set_branches(first, op, pairing, inputs)?,
            [..] => {
                let plan = self.with_own_names(|this| {
                    let (plan, _, makes) = this.lower_set_chain(first, before)?;
                    Ok(made_into(makes, plan))
                })?;
                inputs.push(Box::new(plan));
            }
        }
        for branch in alike {
            self.collect_set_branches(&branch.query, op, pairing, inputs)?;
        }
        Ok(())
    }

    /// The branches `query`, one of an operation `op` that pairs its columns
    /// as `pairing`, gives it: those of a set operation that combines its own
    /// alike and has no clause over the whole of it, else one.
    #[allow(clippy::vec_box)] // fills `RelPlan::SetOp::inputs`, a `Vec<Box<RelPlan>>`
    pub(super) fn collect_set_branches(
        &mut self,
        query: &AstQuery,
        op: SetOpKind,
        pairing: &SetPairing,
        inputs: &mut Vec<Box<RelPlan>>,
    ) -> Result<(), LowerError> {
        let Some(_frame) = enter_nested() else {
            return Err(LowerError::opaque(
                query.span(),
                OpaqueReason::NestingTooDeep {
                    depth: nested_depth(),
                },
            ));
        };
        if let AstQuery::Set(inner) = query {
            let alike = inner.rest.last().is_some_and(|last| {
                make_set_op_kind(&last.op, last.modifier) == op
                    && self.set_pairing(last.pairing.as_deref()) == *pairing
            });
            if alike && inner.with_clause.is_none() && !inner.has_tail() {
                return self.collect_chain_branches(&inner.first, &inner.rest, op, pairing, inputs);
            }
        }
        // A branch resolves names among its own sources only, and
        // leaves none behind for the next branch or for the set
        // operation's `ORDER BY`. It is no subquery of the set
        // operation, so it adds no correlation depth.
        let plan = self.lower_query_with_own_names(query)?;
        inputs.push(Box::new(plan));
        Ok(())
    }

    /// The branches `set`'s queries before its last give an operation `op`
    /// ([`Self::collect_chain_branches`]).
    #[allow(clippy::vec_box)] // fills `RelPlan::SetOp::inputs`, a `Vec<Box<RelPlan>>`
    pub(super) fn collect_before_last(
        &mut self,
        set: &AstSetSelect,
        op: SetOpKind,
        pairing: &SetPairing,
        inputs: &mut Vec<Box<RelPlan>>,
    ) -> Result<(), LowerError> {
        self.collect_chain_branches(&set.first, ops_before_last(set), op, pairing, inputs)
    }
}
