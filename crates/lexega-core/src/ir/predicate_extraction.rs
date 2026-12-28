// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side predicate extraction — `ScalarExpr → PredicateFact`.
//!
//! Projects the predicate `ScalarExpr` trees carried on
//! [`RelPlan::Filter`] (`WHERE`, a `HAVING` that reads a select alias) and
//! [`RelPlan::Aggregate`] (`HAVING`) nodes onto the
//! [`crate::context::node_metadata::PredicateFact`] surface.
//!
//! ## Scope semantics
//!
//! [`extract_predicates_from_plan`] applies this scope
//! discipline for `where_predicates` /
//! `having_predicates` / `scoped_predicates`:
//!
//! - The walk descends through scope-preserving operators (`Filter`,
//!   `Project`, `Aggregate`, `Window`, `Sort`, `Limit`, `TableSample`,
//!   `Pivot`, `Unpivot`, `MatchRecognize`, `ConnectBy`, `Unnest`,
//!   `Join`) without changing scope.
//! - `WithScope` CTE bodies contribute their predicates with the CTE
//!   name tagged in `scoped_predicates`, and CTE predicate lists
//!   merge into the outer statement's set.
//! - `DerivedTable` is a scope boundary: its inner predicates are
//!   collected into `scoped_predicates` under `ScopeKind::DerivedTable`
//!   but do NOT flow into `where_predicates` or `having_predicates`.
//! - `SetOp` branches are walked with a fresh scope for
//!   `scoped_predicates`; their predicates do NOT propagate into the
//!   outer `where_predicates`.
//! - DML (`Update`, `Delete`, `Merge`) predicate fields are walked for
//!   `where_predicates`.
//!
//! ## Column resolution
//!
//! Uses [`BindingTable`] + [`ScanIndex`] to convert `ColumnId` →
//! `ColumnRef` with a resolved table, matching
//! [`crate::ir::expression_fact::scalar_to_expression_fact`]'s model.
//!
//! ## Closed-enum discipline
//!
//! Every [`ScalarExpr`] variant is matched exhaustively. No `_ =>`
//! catch-all. Adding a new variant fails compilation here, requiring
//! an explicit classification.

use std::collections::{HashMap, HashSet};

use crate::context::node_metadata::{
    ColumnRef, ColumnSourceType, FunctionCallFact, IdentKey, LogicalOperator, OperandStanding,
    OrOperand, PredicateContext, PredicateFact, PredicateOp, PredicateQuantifier, ScopeDescriptor,
    ScopeKind, ScopedPredicateFact, TableRef,
};
use crate::ir::column::{BindingTable, ColumnId, ColumnOrigin};
use crate::ir::constraint_types::{cast_text, pred_to_col_key};
use crate::ir::expression_fact::ScanIndex;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    AggregateCall, ConflictAction, CteBody, FilterKind, GroupingSpec, InsertSource, JoinKind,
    ProjectItem, RelPlan, ResolvedFunc,
};
use crate::ir::predicate_atom::{
    operand_variable, written_constant, Claim, Condition, Parts, Subject, Test,
};
use crate::ir::queries::LeftRows;
use crate::ir::scalar::{
    ColumnRead, ComparisonOp, FieldPath, Lit, LogicalOp, QuantifiedRhs, Quantifier, ScalarExpr,
};
use crate::ir::visitor::{walk_rel_plan, RelPlanVisitor};

// ── Temporal function classification ─────────────────────────────────────────

/// True iff the resolved call is a temporal-returning function per the
/// catalog's typed [`crate::ir::catalog::FunctionSignature::is_temporal`]
/// flag. A name-string match would never fire for
/// `ResolvedFunc::Resolved` because `resolved_func_name` returns the
/// synthetic `fn#NNN` display, not the source spelling — closed-enum
/// catalog lookup is the IR-canonical form.
#[inline]
fn is_temporal_func(
    func: &super::plan::ResolvedFunc,
    catalog: &crate::ir::catalog::FunctionCatalog,
) -> bool {
    crate::ir::catalog::is_temporal_function(func, catalog)
}

// ── Column resolution ────────────────────────────────────────────────────────

/// Resolve a `ColumnId` to a [`ColumnRef`] using the binding table and
/// scan index.  Mirrors the resolution in
/// [`crate::ir::expression_fact::scalar_to_expression_fact`] for
/// `ScalarExpr::Column`. A column a reference lists resolves to the
/// table of the table column the plan pairs it with.
pub(crate) fn column_id_to_ref(
    col: ColumnId,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
) -> ColumnRef {
    match bindings.get(col) {
        Some(binding) => {
            let resolved_table = scan_index.table_of(col, bindings).cloned();
            // `source_type` is paired with the column's source: a table
            // column, read directly or through a reference, is a
            // base-table read for downstream consumers (e.g., catalog
            // validation requires BaseTable to emit
            // DATA_ACCESS:COLUMN:UNKNOWN); every other column resolves to
            // `Unknown`, matching the absence of a `resolved_table`.
            let source_type = match scan_index.source_column(col, bindings) {
                Some(_) => ColumnSourceType::BaseTable,
                None => ColumnSourceType::Unknown,
            };
            let mut col_ref =
                ColumnRef::new(binding.display_name.written()).with_source_type(source_type);
            if let Some(t) = resolved_table {
                col_ref = col_ref.with_resolved_table(t);
            }
            col_ref
        }
        None => ColumnRef::new(String::new()),
    }
}

// ── Function-name extraction ─────────────────────────────────────────────────

pub(crate) fn resolved_func_name(func: &ResolvedFunc) -> String {
    match func {
        ResolvedFunc::Resolved { id, .. } => format!("{id}").to_uppercase(),
        ResolvedFunc::Unresolved { raw_name, .. } => raw_name.to_uppercase(),
    }
}

/// Extract a source-text slice for `span`, returning an empty string when
/// `source` is empty (callers without source bytes pass `""`).
#[inline]
pub(crate) fn span_text(source: &str, span: crate::lexer::Span) -> &str {
    let start = span.start as usize;
    let end = span.end as usize;
    if source.is_empty() || end > source.len() || start > end {
        return "";
    }
    &source[start..end]
}

/// Collect [`FunctionCallFact`]s from a scalar expression tree.
/// Does not descend into subquery plans.
fn collect_function_calls(source: &str, expr: &ScalarExpr, out: &mut Vec<FunctionCallFact>) {
    match expr {
        ScalarExpr::Row { elements, .. } => {
            for e in elements {
                collect_function_calls(source, e, out);
            }
        }
        ScalarExpr::FuncCall {
            func,
            args,
            named_args,
            span,
            ..
        } => {
            let name = resolved_func_name(func);
            out.push(FunctionCallFact {
                name,
                expression: span_text(source, *span).to_string(),
                span: *span,
            });
            for a in args {
                collect_function_calls(source, a, out);
            }
            for (_k, v) in named_args {
                collect_function_calls(source, v, out);
            }
        }
        ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::Lit { .. }
        | ScalarExpr::Opaque { .. } => {}
        ScalarExpr::BinOp { left, right, .. } => {
            collect_function_calls(source, left, out);
            collect_function_calls(source, right, out);
        }
        ScalarExpr::LogicalChain { operands, .. } | ScalarExpr::OperatorChain { operands, .. } => {
            for operand in operands {
                collect_function_calls(source, operand, out);
            }
        }
        ScalarExpr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            collect_function_calls(source, expr, out);
            collect_function_calls(source, pattern, out);
            if let Some(e) = escape {
                collect_function_calls(source, e, out);
            }
        }
        ScalarExpr::UnaryOp { arg, .. } => collect_function_calls(source, arg, out),
        ScalarExpr::Cast { expr, .. } => collect_function_calls(source, expr, out),
        ScalarExpr::Case {
            operand,
            branches,
            else_,
            ..
        } => {
            if let Some(op) = operand {
                collect_function_calls(source, op, out);
            }
            for (cond, result) in branches {
                collect_function_calls(source, cond, out);
                collect_function_calls(source, result, out);
            }
            if let Some(e) = else_ {
                collect_function_calls(source, e, out);
            }
        }
        ScalarExpr::InList { expr, list, .. } => {
            collect_function_calls(source, expr, out);
            for v in list {
                collect_function_calls(source, v, out);
            }
        }
        ScalarExpr::Between {
            expr, low, high, ..
        } => {
            collect_function_calls(source, expr, out);
            collect_function_calls(source, low, out);
            collect_function_calls(source, high, out);
        }
        ScalarExpr::FieldAccess { base, .. } => collect_function_calls(source, base, out),
        ScalarExpr::Lambda { body, .. } => collect_function_calls(source, body, out),
        ScalarExpr::PatternVarRef { .. } | ScalarExpr::WindowFn { .. } => {}
        // Subqueries: do not descend into the plan — only collect
        // from the scalar parts.
        ScalarExpr::RowCmp {
            quantifier: None,
            left,
            ..
        } => {
            for e in left {
                collect_function_calls(source, e, out);
            }
        }
        ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp {
            quantifier: Some(_),
            ..
        } => {}
    }
}

// ── Temporal / subquery presence ─────────────────────────────────────────────

fn scalar_has_temporal(expr: &ScalarExpr, catalog: &crate::ir::catalog::FunctionCatalog) -> bool {
    match expr {
        ScalarExpr::Row { elements, .. } => {
            elements.iter().any(|e| scalar_has_temporal(e, catalog))
        }
        ScalarExpr::FuncCall {
            func,
            args,
            named_args,
            ..
        } => {
            if is_temporal_func(func, catalog) {
                return true;
            }
            args.iter().any(|a| scalar_has_temporal(a, catalog))
                || named_args
                    .iter()
                    .any(|(_k, v)| scalar_has_temporal(v, catalog))
        }
        ScalarExpr::BinOp { left, right, .. } => {
            scalar_has_temporal(left, catalog) || scalar_has_temporal(right, catalog)
        }
        ScalarExpr::LogicalChain { operands, .. } | ScalarExpr::OperatorChain { operands, .. } => {
            operands.iter().any(|o| scalar_has_temporal(o, catalog))
        }
        ScalarExpr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            scalar_has_temporal(expr, catalog)
                || scalar_has_temporal(pattern, catalog)
                || escape
                    .as_deref()
                    .is_some_and(|e| scalar_has_temporal(e, catalog))
        }
        ScalarExpr::UnaryOp { arg, .. } => scalar_has_temporal(arg, catalog),
        ScalarExpr::Cast { expr, .. } => scalar_has_temporal(expr, catalog),
        ScalarExpr::Case {
            operand,
            branches,
            else_,
            ..
        } => {
            operand
                .as_deref()
                .map(|e| scalar_has_temporal(e, catalog))
                .unwrap_or(false)
                || branches.iter().any(|(c, r)| {
                    scalar_has_temporal(c, catalog) || scalar_has_temporal(r, catalog)
                })
                || else_
                    .as_deref()
                    .map(|e| scalar_has_temporal(e, catalog))
                    .unwrap_or(false)
        }
        ScalarExpr::InList { expr, list, .. } => {
            scalar_has_temporal(expr, catalog)
                || list.iter().any(|e| scalar_has_temporal(e, catalog))
        }
        ScalarExpr::Between {
            expr, low, high, ..
        } => {
            scalar_has_temporal(expr, catalog)
                || scalar_has_temporal(low, catalog)
                || scalar_has_temporal(high, catalog)
        }
        ScalarExpr::FieldAccess { base, .. } => scalar_has_temporal(base, catalog),
        ScalarExpr::RowCmp {
            quantifier: None,
            left,
            ..
        } => left.iter().any(|e| scalar_has_temporal(e, catalog)),
        ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::Lit { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp {
            quantifier: Some(_),
            ..
        }
        | ScalarExpr::Opaque { .. } => false,
    }
}

fn scalar_has_subquery(expr: &ScalarExpr) -> bool {
    match expr {
        ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. } => true,
        ScalarExpr::BinOp { left, right, .. } => {
            scalar_has_subquery(left) || scalar_has_subquery(right)
        }
        ScalarExpr::LogicalChain { operands, .. } | ScalarExpr::OperatorChain { operands, .. } => {
            operands.iter().any(scalar_has_subquery)
        }
        ScalarExpr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            scalar_has_subquery(expr)
                || scalar_has_subquery(pattern)
                || escape.as_deref().is_some_and(scalar_has_subquery)
        }
        ScalarExpr::UnaryOp { arg, .. } => scalar_has_subquery(arg),
        ScalarExpr::Cast { expr, .. } => scalar_has_subquery(expr),
        ScalarExpr::Case {
            operand,
            branches,
            else_,
            ..
        } => {
            operand.as_deref().map(scalar_has_subquery).unwrap_or(false)
                || branches
                    .iter()
                    .any(|(c, r)| scalar_has_subquery(c) || scalar_has_subquery(r))
                || else_.as_deref().map(scalar_has_subquery).unwrap_or(false)
        }
        ScalarExpr::InList { expr, list, .. } => {
            scalar_has_subquery(expr) || list.iter().any(scalar_has_subquery)
        }
        ScalarExpr::Between {
            expr, low, high, ..
        } => scalar_has_subquery(expr) || scalar_has_subquery(low) || scalar_has_subquery(high),
        ScalarExpr::Row { elements, .. } => elements.iter().any(scalar_has_subquery),
        ScalarExpr::FuncCall {
            args, named_args, ..
        } => {
            args.iter().any(scalar_has_subquery)
                || named_args.iter().any(|(_k, v)| scalar_has_subquery(v))
        }
        ScalarExpr::FieldAccess { base, .. } => scalar_has_subquery(base),
        ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::Lit { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::Opaque { .. } => false,
    }
}

// ── Outer-correlation lift infrastructure ────────────────────────────────────
//
// When an inner subquery's WHERE has an atom referencing an OUTER scope's
// column (a correlated reference — represented as `ScalarExpr::Column` whose
// `ColumnId` resolves through `BindingTable` to a column owned by an outer
// plan subtree), and a row that passes the outer condition shows that the
// subquery's WHERE held for it, the atom semantically constrains the
// outer's row alongside the outer's own predicates. The lift pass emits a
// duplicate `PredicateFact` tagged with the outer's `scope_id` so a
// per-scope grouping by column puts it with the outer's own atoms and
// Q-PRED-CONTRA fires correctly on the combined disjoint-equality set.
//
// Multi-level: the chain accumulates. If inner-inner sits inside a
// `NOT EXISTS` inside an `EXISTS`, nothing of it is lifted, because the
// middle `NOT EXISTS` breaks the chain. The outermost scope is `true` by
// convention.

/// What a row that passes its condition shows of an expression inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    /// It is true, or it is false.
    Truth(bool),
    /// It is a value that is not NULL: a comparison with it holds.
    Value,
    /// Nothing: it is a select item, an operand of an `OR`, the condition of
    /// a join that keeps the rows it matches nothing to.
    Nothing,
}

/// One subquery of an expression, and whether a row that passes shows that
/// the subquery's own conditions held of a row for it.
struct SubquerySite<'a> {
    plan: &'a RelPlan,
    held: bool,
}

/// What of its source rows a query's rows show.
enum RowsFrom<'a> {
    /// Each comes from rows its `WHERE` kept.
    Kept,
    /// It gives a row over no rows too: an aggregate with no grouping, whose
    /// one output, where the query returns nothing else, is this call.
    Any(Option<&'a AggregateCall>),
}

/// The aggregate a block's rows come from, under its select list, its
/// filters and its windows.
struct BlockAggregate<'a> {
    input: &'a RelPlan,
    grouping: &'a GroupingSpec,
    aggregates: &'a [AggregateCall],
    output_columns: &'a [ColumnId],
    has_having: bool,
    /// The one column the block returns, where it returns nothing else.
    returned: Option<ColumnId>,
}

impl<'a> BlockAggregate<'a> {
    /// Whether it gives totals: rows in which a grouped column is NULL
    /// whatever it is in the rows below.
    fn gives_totals(&self) -> bool {
        match self.grouping {
            GroupingSpec::Cube(_) | GroupingSpec::Rollup(_) | GroupingSpec::GroupingSets(_) => true,
            GroupingSpec::None | GroupingSpec::Standard(_) | GroupingSpec::All { .. } => false,
        }
    }

    /// Whether `column` is one of the rows grouped that no group has: a
    /// condition on a group that names it is about a select alias of its
    /// name (`MAX(y) AS y`), or about any row of the group.
    fn hides(&self, column: ColumnId, bindings: &BindingTable) -> bool {
        !self.output_columns.contains(&column) && LeftRows::of(self.input, bindings).holds(column)
    }

    /// The call whose value is all the block returns, no `HAVING` over it.
    fn returned_call(&self) -> Option<&'a AggregateCall> {
        if self.has_having {
            return None;
        }
        let at = self
            .output_columns
            .iter()
            .position(|output| Some(*output) == self.returned)?;
        self.aggregates.get(at)
    }
}

fn rows_from(plan: &RelPlan) -> RowsFrom<'_> {
    let Some(aggregate) = block_aggregate(plan) else {
        // Its rows are those its sources give and its conditions keep; a
        // scope of its own passes nothing on.
        return RowsFrom::Kept;
    };
    match aggregate.grouping {
        GroupingSpec::Standard(_) | GroupingSpec::All { .. } => RowsFrom::Kept,
        GroupingSpec::None => RowsFrom::Any(aggregate.returned_call()),
        // A set of no keys gives the grand total.
        GroupingSpec::Cube(_) | GroupingSpec::Rollup(_) | GroupingSpec::GroupingSets(_) => {
            RowsFrom::Any(None)
        }
    }
}

/// The aggregate `plan`'s block has, if any.
fn block_aggregate(plan: &RelPlan) -> Option<BlockAggregate<'_>> {
    let mut returned: Option<ColumnId> = None;
    let mut at = plan;
    loop {
        at = match at {
            RelPlan::Project { input, items, .. } => {
                returned = match items.as_slice() {
                    [ProjectItem::Expr(item)] => {
                        item.expr.column_read().and_then(|read| read.whole())
                    }
                    [] | [ProjectItem::Star(_)] | [_, _, ..] => None,
                };
                input
            }
            RelPlan::Filter { input, .. }
            | RelPlan::Window { input, .. }
            | RelPlan::Sort { input, .. }
            | RelPlan::Limit { input, .. }
            | RelPlan::TableSample { input, .. } => input,
            RelPlan::WithScope { body, .. } => body,
            RelPlan::Aggregate {
                input,
                grouping,
                aggregates,
                output_columns,
                having,
                ..
            } => {
                return Some(BlockAggregate {
                    input,
                    grouping,
                    aggregates,
                    output_columns,
                    has_having: having.is_some(),
                    returned,
                })
            }
            RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::Unnest { .. }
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
            | RelPlan::Opaque { .. } => return None,
        };
    }
}

/// Whether a row of `plan` shows that its `WHERE` kept one.
fn a_row_shows_its_where(plan: &RelPlan) -> bool {
    match rows_from(plan) {
        RowsFrom::Kept => true,
        RowsFrom::Any(_) => false,
    }
}

/// Whether a value of `plan` that is not NULL shows that its `WHERE` kept a
/// row: over none, `MAX` is NULL and `COUNT` is not.
fn a_value_shows_its_where(
    plan: &RelPlan,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
) -> bool {
    use crate::ir::catalog::NoRowsValue;
    match rows_from(plan) {
        RowsFrom::Kept => true,
        RowsFrom::Any(None) => false,
        RowsFrom::Any(Some(call)) => {
            let over_no_rows = match &call.func {
                ResolvedFunc::Resolved { id, .. } => func_catalog
                    .signature(*id)
                    .and_then(|signature| signature.over_no_rows),
                ResolvedFunc::Unresolved { .. } => None,
            };
            match over_no_rows {
                Some(NoRowsValue::Null) => true,
                Some(NoRowsValue::Zero) | None => false,
            }
        }
    }
}

/// Every subquery of `expr`, of which a row that passes shows `shown`.
fn subqueries_of<'a>(
    expr: &'a ScalarExpr,
    shown: Shown,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
) -> Vec<SubquerySite<'a>> {
    let mut sites = Vec::new();
    collect_subqueries(expr, shown, func_catalog, &mut sites);
    sites
}

/// [`subqueries_of`], added to `out`.
fn collect_subqueries<'a>(
    expr: &'a ScalarExpr,
    shown: Shown,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    out: &mut Vec<SubquerySite<'a>>,
) {
    let mut read =
        |expr: &'a ScalarExpr, shown: Shown| collect_subqueries(expr, shown, func_catalog, out);
    match shown {
        Shown::Truth(holds) => match (Claim { expr, holds }).parts() {
            Parts::Joined(op, claims) => {
                for claim in claims {
                    let shown = match op {
                        LogicalOp::And => Shown::Truth(claim.holds),
                        LogicalOp::Or => Shown::Nothing,
                    };
                    read(claim.expr, shown);
                }
            }
            Parts::One(claim) => collect_of_test(claim, func_catalog, out),
        },
        Shown::Value => match expr {
            ScalarExpr::ScalarSubquery {
                subquery,
                function_input: false,
                ..
            } => out.push(SubquerySite {
                plan: subquery,
                held: a_value_shows_its_where(subquery, func_catalog),
            }),
            // A cast of a value that is not NULL is of one.
            ScalarExpr::Cast { expr, .. } => read(expr, Shown::Value),
            ScalarExpr::ScalarSubquery {
                function_input: true,
                ..
            }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::InList { .. }
            | ScalarExpr::Between { .. }
            | ScalarExpr::Like { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => read(expr, Shown::Nothing),
        },
        Shown::Nothing => {
            struct Unread<'o, 'a>(&'o mut Vec<SubquerySite<'a>>);
            impl<'a> RelPlanVisitor<'a> for Unread<'_, 'a> {
                fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
                    self.0.push(SubquerySite { plan, held: false });
                }
            }
            Unread(out).visit_scalar_expr(expr);
        }
    }
}

/// [`collect_subqueries`] of a claim that holds of a row that passes and
/// joins no others.
fn collect_of_test<'a>(
    claim: Claim<'a>,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    out: &mut Vec<SubquerySite<'a>>,
) {
    let mut read =
        |expr: &'a ScalarExpr, shown: Shown| collect_subqueries(expr, shown, func_catalog, out);
    let test = match claim.expr.condition() {
        Condition::Test(test) => test,
        // True of one side alone, or never NULL.
        Condition::Joined(..)
        | Condition::Odd(_)
        | Condition::Not(_)
        | Condition::Same(_)
        | Condition::Truth { .. } => return read(claim.expr, Shown::Nothing),
    };
    match test {
        // It holds, or its negation does, of two values that are not NULL.
        Test::Compare { left, right, .. } => {
            read(left, Shown::Value);
            read(right, Shown::Value);
        }
        Test::Null { operand, negated } => read(
            operand,
            match negated == claim.holds {
                true => Shown::Value,
                false => Shown::Nothing,
            },
        ),
        // In a list it equals one member; in none it is unlike each.
        Test::Among {
            operand,
            members,
            negated,
        } => {
            read(operand, Shown::Value);
            for member in members {
                read(
                    member,
                    match negated == claim.holds {
                        true => Shown::Value,
                        false => Shown::Nothing,
                    },
                );
            }
        }
        Test::Between {
            operand,
            low,
            high,
            negated,
        } => {
            read(operand, Shown::Value);
            let bound = match negated == claim.holds {
                true => Shown::Nothing,
                false => Shown::Value,
            };
            read(low, bound);
            read(high, bound);
        }
        // Some row of the query compares as asked; `ALL` holds of no rows.
        Test::Quantified {
            quantifier,
            operand,
            right,
            ..
        } => {
            let some = match quantifier {
                Quantifier::Any => claim.holds,
                Quantifier::All => !claim.holds,
            };
            read(operand, Shown::Nothing);
            match right {
                QuantifiedRhs::Subquery(plan, _) => out.push(SubquerySite {
                    plan,
                    held: some && a_value_shows_its_where(plan, func_catalog),
                }),
                QuantifiedRhs::List(items) => {
                    for item in items {
                        read(item, Shown::Nothing);
                    }
                }
                QuantifiedRhs::Array(array) => read(array, Shown::Nothing),
            }
        }
        Test::NullSafe { .. } | Test::Strict(_) => read(claim.expr, Shown::Nothing),
        Test::Other => match claim.expr {
            ScalarExpr::Exists {
                subquery, negated, ..
            } => out.push(SubquerySite {
                plan: subquery,
                held: *negated != claim.holds && a_row_shows_its_where(subquery),
            }),
            // As the comparison of a row with a scalar subquery, or the
            // quantified comparison, it states.
            ScalarExpr::RowCmp {
                op: _,
                quantifier,
                negated,
                left,
                subquery,
                ..
            } => {
                for element in left {
                    read(element, Shown::Nothing);
                }
                let some = match quantifier {
                    None => true,
                    Some(Quantifier::Any) => *negated != claim.holds,
                    Some(Quantifier::All) => *negated == claim.holds,
                };
                out.push(SubquerySite {
                    plan: subquery,
                    held: some && a_row_shows_its_where(subquery),
                });
            }
            // A value standing as the condition.
            ScalarExpr::ScalarSubquery { .. } => read(claim.expr, Shown::Value),
            ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::InList { .. }
            | ScalarExpr::Between { .. }
            | ScalarExpr::Like { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => read(claim.expr, Shown::Nothing),
        },
    }
}

/// The conditions `plan`'s own node tests rows with, which
/// [`walk_plan`] reads the atoms of.
fn own_conditions(plan: &RelPlan) -> Vec<&ScalarExpr> {
    match plan {
        RelPlan::Filter { predicate, .. } => vec![predicate],
        RelPlan::Aggregate { having, .. } => having.iter().collect(),
        RelPlan::Join { on, .. } => on.iter().collect(),
        RelPlan::Update { predicate, .. } | RelPlan::Delete { predicate, .. } => {
            predicate.iter().collect()
        }
        RelPlan::Merge { on, branches, .. } => std::iter::once(on)
            .chain(
                branches
                    .iter()
                    .filter_map(|branch| branch.predicate.as_ref()),
            )
            .collect(),
        RelPlan::Insert { on_conflict, .. } => on_conflict
            .iter()
            .flat_map(|conflict| {
                let updated = match &conflict.action {
                    ConflictAction::DoUpdate { where_clause, .. } => where_clause.as_ref(),
                    ConflictAction::DoNothing | ConflictAction::MySqlDuplicateKeyUpdate { .. } => {
                        None
                    }
                };
                conflict.where_clause.as_ref().into_iter().chain(updated)
            })
            .collect(),
        RelPlan::ConnectBy {
            start_with,
            connect,
            ..
        } => start_with.iter().chain(std::iter::once(connect)).collect(),
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Window { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::Explain { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::WithScope { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => Vec::new(),
    }
}

/// The subqueries `plan`'s own node computes values with, outside its
/// conditions: in a select item, a sort key, an aggregate's argument, a value
/// a write sets. A row shows nothing of what theirs hold.
fn computed_subqueries<'a>(
    plan: &'a RelPlan,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
) -> Vec<SubquerySite<'a>> {
    #[derive(Default)]
    struct Own<'a> {
        exprs: Vec<&'a ScalarExpr>,
        queries: Vec<&'a RelPlan>,
    }
    impl<'a> RelPlanVisitor<'a> for Own<'a> {
        // An input: read for itself.
        fn visit_rel_plan(&mut self, _input: &'a RelPlan) {}
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            self.exprs.push(expr);
        }
        // `SET (a, b) = (SELECT …)`.
        fn visit_subquery(&mut self, plan: &'a RelPlan, _correlates_with: &'a [ColumnId]) {
            self.queries.push(plan);
        }
    }
    let mut own = Own::default();
    walk_rel_plan(&mut own, plan);
    let conditions = own_conditions(plan);
    let mut sites: Vec<SubquerySite<'a>> = own
        .queries
        .into_iter()
        .map(|plan| SubquerySite { plan, held: false })
        .collect();
    for expr in own.exprs {
        if !conditions.iter().any(|one| std::ptr::eq(*one, expr)) {
            collect_subqueries(expr, Shown::Nothing, func_catalog, &mut sites);
        }
    }
    sites
}

/// Collect every `ColumnId` AND scan-source `NodeId` (from `Scan` /
/// `Values` / `CteRef` / `ModelRef` nodes) produced by `plan`'s
/// subtree that belongs to THIS scope. Stops descent at nested scope
/// boundaries: `DerivedTable` bodies, `WithScope` CTE bodies, and
/// scalar subqueries inside `Exists` / `ScalarSubquery` /
/// `QuantifiedCmp::Subquery`. Those nested scopes own their own
/// identity sets, populated separately when `walk_plan` enters them.
///
/// The scan-NodeId set is the lift pass's primary lookup key:
/// correlated inner-atom columns have binding origin
/// `ColumnOrigin::Table { table_node }` where `table_node` matches
/// the outer's Scan node — but the lowerer allocates a FRESH
/// `ColumnId` for the correlated reference, so direct ColumnId
/// equality against the outer's `output_schema` misses.
fn collect_scope_owned_identities(
    plan: &RelPlan,
    cols: &mut std::collections::BTreeSet<ColumnId>,
    scan_nodes: &mut std::collections::BTreeSet<crate::ast::NodeId>,
) {
    use crate::ir::plan::InsertSource;
    match plan {
        RelPlan::Scan {
            columns, node_id, ..
        }
        | RelPlan::Values {
            columns, node_id, ..
        }
        | RelPlan::CteRef {
            columns, node_id, ..
        }
        | RelPlan::ModelRef {
            columns, node_id, ..
        } => {
            cols.extend(columns.iter().copied());
            scan_nodes.insert(*node_id);
        }
        RelPlan::Project { items, input, .. } => {
            for it in items {
                match it {
                    ProjectItem::Expr(e) => {
                        cols.insert(e.output);
                    }
                    // Its columns are those of the input below.
                    ProjectItem::Star(_) => {}
                }
            }
            collect_scope_owned_identities(input, cols, scan_nodes);
        }
        RelPlan::Filter {
            input, computed, ..
        } => {
            cols.extend(computed.iter().map(|item| item.output));
            collect_scope_owned_identities(input, cols, scan_nodes);
        }
        RelPlan::Sort { input, .. }
        | RelPlan::Limit { input, .. }
        | RelPlan::TableSample { input, .. }
        | RelPlan::Unnest { input, .. } => collect_scope_owned_identities(input, cols, scan_nodes),
        RelPlan::Aggregate {
            input,
            output_columns,
            computed,
            ..
        } => {
            cols.extend(output_columns.iter().copied());
            cols.extend(computed.iter().map(|item| item.output));
            collect_scope_owned_identities(input, cols, scan_nodes);
        }
        RelPlan::Window {
            input,
            window_outputs,
            computed,
            ..
        } => {
            cols.extend(window_outputs.iter().copied());
            cols.extend(computed.iter().map(|item| item.output));
            collect_scope_owned_identities(input, cols, scan_nodes);
        }
        RelPlan::SetOp {
            columns, inputs, ..
        } => {
            cols.extend(columns.iter().map(|column| column.output));
            for inp in inputs {
                collect_scope_owned_identities(inp, cols, scan_nodes);
            }
        }
        RelPlan::Join { left, right, .. } => {
            collect_scope_owned_identities(left, cols, scan_nodes);
            collect_scope_owned_identities(right, cols, scan_nodes);
        }
        RelPlan::Pivot {
            input,
            output_columns,
            ..
        } => {
            cols.extend(output_columns.iter().copied());
            collect_scope_owned_identities(input, cols, scan_nodes);
        }
        RelPlan::Unpivot {
            input,
            value_columns,
            ..
        } => {
            cols.extend(value_columns.iter().copied());
            collect_scope_owned_identities(input, cols, scan_nodes);
        }
        RelPlan::MatchRecognize {
            input,
            output_columns,
            ..
        } => {
            cols.extend(output_columns.iter().copied());
            collect_scope_owned_identities(input, cols, scan_nodes);
        }
        RelPlan::ConnectBy {
            input,
            output_columns,
            ..
        } => {
            cols.extend(output_columns.iter().copied());
            collect_scope_owned_identities(input, cols, scan_nodes);
        }
        // Scope boundaries: own the alias-side columns exposed to
        // this scope; the body is a separate scope and contributes
        // nothing here.
        RelPlan::DerivedTable { columns, .. } => {
            cols.extend(columns.iter().copied());
        }
        // WithScope's body is logically this scope; CTE bodies are
        // separate scopes (each gets its own scope_id at walk).
        RelPlan::WithScope { body, .. } => collect_scope_owned_identities(body, cols, scan_nodes),
        // DML: predicates reference the target's columns and any FROM/USING.
        RelPlan::Insert { source, .. } => match source {
            InsertSource::Values(p) | InsertSource::Query(p) => {
                collect_scope_owned_identities(p, cols, scan_nodes)
            }
            InsertSource::DefaultValues | InsertSource::FromClient => {}
        },
        RelPlan::Update {
            from: source,
            target_node,
            target_read_columns,
            ..
        }
        | RelPlan::Delete {
            using: source,
            target_node,
            target_read_columns,
            ..
        } => {
            scan_nodes.insert(*target_node);
            cols.extend(target_read_columns.iter().copied());
            if let Some(source) = source {
                collect_scope_owned_identities(source, cols, scan_nodes);
            }
        }
        RelPlan::Merge { source, .. } => collect_scope_owned_identities(source, cols, scan_nodes),
        RelPlan::MultiInsert { source, .. } => {
            collect_scope_owned_identities(source, cols, scan_nodes)
        }
        RelPlan::Explain { body, .. } => collect_scope_owned_identities(body, cols, scan_nodes),
        RelPlan::CreateTableForm { template, .. } => {
            if let Some(t) = template {
                collect_scope_owned_identities(t, cols, scan_nodes);
            }
        }
        RelPlan::CreateAsQuery { body, .. } => {
            if let Some(b) = body {
                collect_scope_owned_identities(b, cols, scan_nodes);
            }
        }
        RelPlan::Lockstep { functions, .. } => {
            for function in functions {
                collect_scope_owned_identities(function, cols, scan_nodes);
            }
        }
        // Terminal / opaque variants own no observable identities.
        RelPlan::TableFunction { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => {}
    }
}

/// Post-extraction pass: for each `ScopedPredicateFact` whose column
/// resolves to an outer scope's owned-columns set AND the atom sits at
/// AND-conjunctive non-negated position within the inner scope AND the
/// inner scope's `scope_lift_eligibility` is `true`, emit a duplicate
/// `ScopedPredicateFact` tagged with the outer scope's `scope_id`.
/// The duplicate lands in the outer scope's bucket under a
/// `(scope_id, col_key)` grouping,
/// enabling Q-PRED-CONTRA to detect contradictions that span the
/// outer/inner correlation boundary.
///
/// Idempotent for atoms whose columns are owned by the current scope:
/// no outer match, no emission.
fn apply_correlation_lift(result: &mut PlanPredicates, bindings: &BindingTable) {
    if result.scope_owned_scan_nodes.is_empty() || result.scope_lift_eligibility.is_empty() {
        return;
    }
    let mut lifted: Vec<ScopedPredicateFact> = Vec::new();
    for sp in &result.scoped_predicates {
        // An atom under an `OR` need not hold. One under a `NOT` does: its
        // operator is the negated one.
        if sp.predicate.or_branch_id != 0 {
            continue;
        }
        // Chain-from-outermost gate: the inner scope itself must be
        // reachable from the outermost via lift-eligible descents.
        if !result
            .scope_lift_eligibility
            .get(&sp.scope_id)
            .copied()
            .unwrap_or(false)
        {
            continue;
        }
        let Some(col_id) = sp.predicate.column_id else {
            continue;
        };
        // Resolve the column's origin to its source scan node.
        // The lowerer allocates fresh ColumnIds for correlated refs
        // but preserves the source Scan's NodeId on the binding's
        // `ColumnOrigin::Table { table_node }`. For nested OuterRef
        // chains, follow `outer_column` until a Table origin (or
        // exhaustion).
        let Some(source_node) = resolve_column_source_scan_node(col_id, bindings) else {
            continue;
        };
        // Find the outer scope that owns this scan node.
        let mut owner: Option<u32> = None;
        for (outer_scope_id, owned_scans) in &result.scope_owned_scan_nodes {
            if *outer_scope_id == sp.scope_id {
                continue;
            }
            if owned_scans.contains(&source_node) {
                owner = Some(*outer_scope_id);
                break;
            }
        }
        let Some(outer_scope_id) = owner else {
            continue;
        };
        // Also confirm via ColumnId membership when possible — for
        // CTE-aliased columns the inner reference's ColumnId may
        // directly match the outer's `CteRef.columns[i]`, in which
        // case the scan-node match alone could under-attribute.
        // Prefer the ColumnId-matching outer scope when one exists
        // distinct from the scan-node match.
        if let Some(col_owner) = result
            .scope_owned_columns
            .iter()
            .find(|(sid, owned)| **sid != sp.scope_id && owned.contains(&col_id))
            .map(|(sid, _)| *sid)
        {
            // Direct ColumnId ownership wins (matches CTE / aliased
            // direct references precisely).
            let mut clone = sp.clone();
            clone.scope_id = col_owner;
            clone.predicate.scope_id = col_owner;
            lifted.push(clone);
            continue;
        }
        let mut clone = sp.clone();
        clone.scope_id = outer_scope_id;
        clone.predicate.scope_id = outer_scope_id;
        lifted.push(clone);
    }
    result.scoped_predicates.extend(lifted);
}

/// Follow a `ColumnId`'s binding origin chain to its underlying source
/// `Scan` / `Values` / `CteRef` / `ModelRef` NodeId. Returns `None`
/// when the chain terminates at a `Computed` / `SetOp` / `RecursiveRef`
/// / `Unattributed` origin (no single source scan), or when the column
/// has no binding.
fn resolve_column_source_scan_node(
    col: ColumnId,
    bindings: &BindingTable,
) -> Option<crate::ast::NodeId> {
    let mut current = col;
    for _ in 0..32 {
        let binding = bindings.get(current)?;
        match &binding.origin {
            ColumnOrigin::Table { table_node, .. } => return Some(*table_node),
            ColumnOrigin::OuterRef { outer_column, .. } => current = *outer_column,
            ColumnOrigin::Computed { .. }
            | ColumnOrigin::Merged { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Unattributed { .. }
            | ColumnOrigin::Variable { .. } => return None,
        }
    }
    None
}

// ── Null-safe function detection ─────────────────────────────────────────────

/// What a call's argument shows of whether it is NULL.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Nullness {
    NotNull,
    /// NULL in some row, by what the expression itself shows.
    CanBeNull,
    /// Neither is shown.
    Unknown,
}

/// Returns `true` if `expr` is a call taken as not NULL.
///
/// An argument of a call is one of three kinds:
///
/// - not NULL: an argument that is no call and that `argument_not_null`
///   accepts, or a call this function accepts;
/// - can visibly be NULL: a column reference, or a field path over one,
///   that `argument_not_null` does not accept; a `NULL` literal; a scalar
///   `Strict` call with a positional argument of this kind (it returns
///   NULL for a NULL argument); a `COALESCE`-like call whose positional
///   arguments are all of this kind; an `NVL2`-like
///   or `IFF`-like call with a positional argument after the first
///   of this kind;
/// - unknown: anything else, such as a call the catalog does not classify,
///   a `Strict` call with no argument of the second kind, arithmetic, a
///   `CASE`, a cast or a subquery.
///
/// Accepted:
///
/// - a never-null function, whatever its arguments;
/// - a `COALESCE`-like function, unless every positional argument can
///   visibly be NULL;
/// - an `NVL2`-like function, unless a positional argument after the
///   first can visibly be NULL.
///
/// Refused: a `Strict` call, whatever its arguments (arguments that are
/// not NULL do not make it so: a function may return NULL for a value it
/// cannot use), a call the catalog does not classify, and an unresolved
/// call.
///
/// `argument_not_null` is asked about arguments that are not calls; a
/// call among the arguments is sorted here. A name that lowered to a
/// zero-argument call, as a date-part word does, is a call: it is
/// unknown, not a column that can be NULL.
///
/// The classification comes from the catalog-resident
/// [`crate::ir::catalog::FunctionSignature::null_behavior`], honouring
/// the architectural rule that analyses receive a [`FunctionId`](crate::ir::catalog::FunctionId) and
/// consult the catalog rather than reaching back through the resolved
/// id to recover the raw display name.
pub fn is_null_safe_scalar_func(
    expr: &ScalarExpr,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    argument_not_null: &dyn Fn(&ScalarExpr) -> bool,
) -> bool {
    match expr {
        ScalarExpr::FuncCall { func, args, .. } => {
            call_nullness(func, args, func_catalog, argument_not_null) == Nullness::NotNull
        }
        _ => false,
    }
}

/// The kind of a call, from its function's catalog NULL behaviour and the
/// kinds of its positional arguments.
fn call_nullness(
    func: &ResolvedFunc,
    args: &[ScalarExpr],
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    argument_not_null: &dyn Fn(&ScalarExpr) -> bool,
) -> Nullness {
    use crate::ir::catalog::{FunctionKind, NullBehavior};
    let signature = match func {
        ResolvedFunc::Resolved { id, .. } => func_catalog.signature(*id),
        ResolvedFunc::Unresolved { .. } => None,
    };
    let Some(sig) = signature else {
        return Nullness::Unknown;
    };
    let can_be_null = |argument: &ScalarExpr| {
        argument_nullness(argument, func_catalog, argument_not_null) == Nullness::CanBeNull
    };
    match sig.null_behavior {
        NullBehavior::NeverNull => Nullness::NotNull,
        NullBehavior::CoalesceLike => {
            if args.iter().all(can_be_null) {
                Nullness::CanBeNull
            } else {
                Nullness::NotNull
            }
        }
        NullBehavior::BranchOnCondition | NullBehavior::BranchOnNotNull => {
            if args.iter().skip(1).any(can_be_null) {
                Nullness::CanBeNull
            } else {
                Nullness::NotNull
            }
        }
        // NULL for a NULL argument; what it returns for the others is not
        // read. An aggregate or a window function takes its argument from
        // other rows too.
        NullBehavior::Strict => match sig.kind {
            FunctionKind::Scalar => {
                if args.iter().any(can_be_null) {
                    Nullness::CanBeNull
                } else {
                    Nullness::Unknown
                }
            }
            FunctionKind::Aggregate | FunctionKind::Window | FunctionKind::WindowAggregate => {
                Nullness::Unknown
            }
        },
        NullBehavior::NullOnlyWhenAllNull | NullBehavior::Unknown => Nullness::Unknown,
    }
}

/// The kind of one argument of a call.
fn argument_nullness(
    argument: &ScalarExpr,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    argument_not_null: &dyn Fn(&ScalarExpr) -> bool,
) -> Nullness {
    let shown = match argument {
        ScalarExpr::FuncCall { func, args, .. } => {
            return call_nullness(func, args, func_catalog, argument_not_null);
        }
        ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::FieldAccess { .. } => {
            if is_column_path(argument) {
                Nullness::CanBeNull
            } else {
                Nullness::Unknown
            }
        }
        ScalarExpr::Lit { value, .. } => {
            if matches!(value, Lit::Null) {
                Nullness::CanBeNull
            } else {
                Nullness::Unknown
            }
        }
        ScalarExpr::Row { .. }
        | ScalarExpr::BinOp { .. }
        | ScalarExpr::LogicalChain { .. }
        | ScalarExpr::OperatorChain { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::Case { .. }
        | ScalarExpr::Cast { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::Opaque { .. } => Nullness::Unknown,
    };
    if argument_not_null(argument) {
        Nullness::NotNull
    } else {
        shown
    }
}

/// Whether `expr` is a column reference, or field steps over one.
fn is_column_path(expr: &ScalarExpr) -> bool {
    match expr {
        ScalarExpr::FieldAccess { base, .. } => is_column_path(base),
        ScalarExpr::Column { .. }
        | ScalarExpr::OuterRef { .. }
        | ScalarExpr::PatternVarRef { .. } => true,
        ScalarExpr::Lit { .. }
        | ScalarExpr::BinOp { .. }
        | ScalarExpr::LogicalChain { .. }
        | ScalarExpr::OperatorChain { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::FuncCall { .. }
        | ScalarExpr::Row { .. }
        | ScalarExpr::Case { .. }
        | ScalarExpr::Cast { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::Opaque { .. } => false,
    }
}

/// The column a predicate filters: [`column_id_to_ref`] of `column`, named
/// by the table column it leads to where it leads to one. A filter on a
/// column a CTE or a derived table passes on unchanged is a filter on that
/// table column.
fn predicate_column_ref(
    column: ColumnId,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
) -> ColumnRef {
    let mut col_ref = column_id_to_ref(column, bindings, scan_index);
    if let Some((name, Some(_))) = scan_index.resolved_column(column, bindings) {
        col_ref.name = name;
    }
    col_ref
}

/// [`predicate_column_ref`] of `column`, named by the column followed by
/// `path`.
fn column_path_ref(
    column: ColumnId,
    path: &FieldPath,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
) -> ColumnRef {
    let mut col_ref = predicate_column_ref(column, bindings, scan_index);
    col_ref.name.push_str(&path.suffix_text());
    col_ref
}

// ── RHS text reconstruction ───────────────────────────────────────────────────

/// Reconstruct `rhs_text` from an IR RHS expression.
///
/// - Literals: the canonical literal text from the IR value.
/// - Column refs: "table.column" or "column".
/// - All other expressions: the raw source bytes at the expression's span
///   when `source` is non-empty; `None` when `source` is `""`.
fn rhs_as_text(
    source: &str,
    rhs: &ScalarExpr,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
) -> Option<String> {
    match rhs {
        // A bind parameter or a variable reads as it is written.
        ScalarExpr::Lit {
            value: Lit::Variant(_) | Lit::Variable { .. },
            span,
        } => Some(span_text(source, *span))
            .filter(|text| !text.is_empty())
            .map(str::to_string),
        ScalarExpr::Lit { value, .. } => value.atom_value(),
        ScalarExpr::Column { column, .. } => {
            let col_ref = column_id_to_ref(*column, bindings, scan_index);
            Some(if let Some(t) = &col_ref.resolved_table {
                format!("{}.{}", t.name, col_ref.name)
            } else if let Some(q) = &col_ref.qualifier {
                format!("{}.{}", q, col_ref.name)
            } else {
                col_ref.name.clone()
            })
        }
        // For complex expressions (functions, arithmetic, casts, etc.),
        // read the original source bytes via the span.
        _ => {
            let text = span_text(source, rhs.span());
            if text.is_empty() {
                None
            } else {
                Some(text.to_string())
            }
        }
    }
}

// ── Outer-ref detection ───────────────────────────────────────────────────────

/// Returns `true` if `col` has `ColumnOrigin::OuterRef` in the binding table —
/// meaning this column was introduced by an outer-scope correlation.
fn is_outer_ref_column(col: ColumnId, bindings: &BindingTable) -> bool {
    matches!(
        bindings.get(col),
        Some(b) if matches!(b.origin, ColumnOrigin::OuterRef { .. })
    )
}

// ── Subquery column / table extraction ───────────────────────────────────────

/// Walk `plan` to find the first base-table scan and return its [`TableRef`].
/// This is the `subquery_table` for IN/ANY subqueries.
fn first_scan_table_from_plan(plan: &RelPlan) -> Option<TableRef> {
    match plan {
        RelPlan::Scan { table, .. } => Some(table.clone()),
        RelPlan::CteRef { name, span, .. } => {
            Some(TableRef::written(name.as_str().to_string(), *span))
        }
        RelPlan::Filter { input, .. }
        | RelPlan::Project { input, .. }
        | RelPlan::Aggregate { input, .. }
        | RelPlan::Window { input, .. }
        | RelPlan::Sort { input, .. }
        | RelPlan::Limit { input, .. }
        | RelPlan::TableSample { input, .. }
        | RelPlan::Pivot { input, .. }
        | RelPlan::Unpivot { input, .. }
        | RelPlan::MatchRecognize { input, .. }
        | RelPlan::ConnectBy { input, .. }
        | RelPlan::Unnest { input, .. }
        | RelPlan::DerivedTable { input, .. } => first_scan_table_from_plan(input),
        RelPlan::Join { left, .. } => first_scan_table_from_plan(left),
        RelPlan::SetOp { inputs, .. } => inputs.first().and_then(|b| first_scan_table_from_plan(b)),
        RelPlan::WithScope { body, .. } => first_scan_table_from_plan(body),
        RelPlan::Explain { body, .. } => first_scan_table_from_plan(body),
        RelPlan::CreateAsQuery { body, .. } => body.as_deref().and_then(first_scan_table_from_plan),
        RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::Values { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::Opaque { .. } => None,
    }
}

/// Extract the first projected column and source table from a subquery plan.
/// Used to populate `subquery_column` and `subquery_table` on
/// [`PredicateFact`]. Neither where the plan does not know the column
/// at the first position.
fn subquery_column_and_table_from_plan(
    plan: &RelPlan,
    bindings: &BindingTable,
) -> (Option<ColumnRef>, Option<TableRef>) {
    let first_col_id = match plan.positional_columns().at(0).column() {
        Some(id) => id,
        None => return (None, None),
    };
    let col_ref = match bindings.get(first_col_id) {
        Some(binding) => ColumnRef::new(binding.display_name.written()),
        None => return (None, None),
    };
    let table_ref = first_scan_table_from_plan(plan);
    (Some(col_ref), table_ref)
}

// ── ScalarExpr → PredicateFact extraction ────────────────────────────────────

/// A [`PredicateFact`] together with the outer-scope column refs found in
/// the predicate's LHS column.  Used to populate `ScopedPredicateFact`
/// without requiring callers to carry extra state.
pub(crate) struct PredWithCorr {
    fact: PredicateFact,
    /// Columns from this predicate that reference outer scopes (i.e., whose
    /// `ColumnId` has `ColumnOrigin::OuterRef`).  Non-empty iff the predicate
    /// is correlated.
    outer_refs: Vec<ColumnRef>,
    /// The named or numbered parameter (`:lo`, `$1`) a comparison compares
    /// its column with, as written.
    parameter: Option<String>,
}

impl PredWithCorr {
    fn new(fact: PredicateFact, outer_refs: Vec<ColumnRef>) -> Self {
        Self {
            fact,
            outer_refs,
            parameter: None,
        }
    }

    fn comparing(self, parameter: Option<String>) -> Self {
        Self { parameter, ..self }
    }
}

/// The atoms of the condition `expr`, one per test of a column, a field or a
/// variable: what each states when the condition holds, read by
/// [`Claim::parts`].
///
/// - `context`: `Where`, `Having` or `JoinCondition`.
/// - `scope_id`: the scope the condition stands in.
/// - `or_counter`: incremented for each operand of an OR entered; the
///   `or_branch_id` each operand's atoms get. An atom outside every OR has
///   0, as those of the scope's other conditions.
#[allow(clippy::too_many_arguments)] // what the walk reads and where the condition stands
fn condition_atoms(
    source: &str,
    expr: &ScalarExpr,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    context: PredicateContext,
    scope_id: u32,
    or_counter: &mut u32,
) -> Vec<PredWithCorr> {
    let mut reader = AtomReader {
        source,
        bindings,
        scan_index,
        func_catalog,
        context,
        scope_id,
        or_counter,
        out: Vec::new(),
    };
    reader.read(
        Claim::of(expr),
        Standing {
            joined_by: None,
            branch: 0,
            disjunct: None,
        },
    );
    reader.out
}

/// Where a claim stands in its condition.
#[derive(Clone, Copy)]
struct Standing {
    /// The connective it is an operand of.
    joined_by: Option<LogicalOperator>,
    /// The `or_branch_id` of the conjunction it stands in.
    branch: u32,
    /// Where it stands in the operand of the innermost `OR` around it
    /// ([`PredicateFact::disjunct`]).
    disjunct: Option<OrOperand>,
}

struct AtomReader<'a> {
    source: &'a str,
    bindings: &'a BindingTable,
    scan_index: &'a ScanIndex,
    func_catalog: &'a crate::ir::catalog::FunctionCatalog,
    context: PredicateContext,
    scope_id: u32,
    or_counter: &'a mut u32,
    out: Vec<PredWithCorr>,
}

impl AtomReader<'_> {
    fn read(&mut self, claim: Claim<'_>, standing: Standing) {
        match claim.parts() {
            Parts::Joined(op, claims) => {
                let or = claim.expr.span();
                let count = u32::try_from(claims.len()).unwrap_or(u32::MAX);
                for claim in claims {
                    let standing = match op {
                        LogicalOp::And => Standing {
                            joined_by: Some(LogicalOperator::And),
                            disjunct: standing.disjunct.map(|held| held.conjunct(count)),
                            ..standing
                        },
                        LogicalOp::Or => {
                            *self.or_counter += 1;
                            Standing {
                                joined_by: Some(LogicalOperator::Or),
                                branch: *self.or_counter,
                                disjunct: Some(OrOperand {
                                    or,
                                    standing: OperandStanding::Whole,
                                }),
                            }
                        }
                    };
                    self.read(claim, standing);
                }
            }
            Parts::One(claim) => self.test(claim, standing),
        }
    }

    /// The atoms of a claim that joins no others.
    fn test(&mut self, claim: Claim<'_>, standing: Standing) {
        let refer = |read: &ColumnRead<'_>| {
            let mut named =
                column_path_ref(read.column, &read.path, self.bindings, self.scan_index);
            named
                .name
                .push_str(&read.cast.map(cast_text).unwrap_or_default());
            named
        };
        let reads_a_column =
            |expr: &ScalarExpr| expr.column_read().is_some_and(|read| read.cast.is_none());
        let atom = claim.atom(Some(self.source), &refer);
        let span = claim.expr.span();
        let test = match claim.expr.condition() {
            Condition::Test(test) => test,
            Condition::Truth { .. } => {
                if let Some(atom) = atom {
                    self.push(atom, standing, None);
                }
                return;
            }
            Condition::Joined(..) | Condition::Odd(_) | Condition::Not(_) | Condition::Same(_) => {
                return
            }
        };
        let about = |operand: &ScalarExpr, operator: PredicateOp| {
            Subject::of(operand, Some(self.source))
                .map(|subject| subject.atom(operator, span, &refer))
        };
        let signed = |operator: PredicateOp| match claim.holds {
            true => operator,
            false => operator.negated(),
        };
        match test {
            Test::Compare { left, right, .. } | Test::NullSafe { left, right, .. } => {
                let compared = match test {
                    Test::Compare { op, .. } => Some(op),
                    Test::NullSafe { .. }
                    | Test::Null { .. }
                    | Test::Among { .. }
                    | Test::Between { .. }
                    | Test::Quantified { .. }
                    | Test::Strict(_)
                    | Test::Other => None,
                };
                // The operand the atom compares its column with.
                let on_left = Subject::of(left, Some(self.source)).is_some()
                    && written_constant(left, Some(self.source)).is_none();
                let (operand, other) = if on_left {
                    (left, right)
                } else {
                    (right, left)
                };
                let atom = atom.or_else(|| {
                    // A comparison with no constant: with another column, a
                    // parameter or a value computed at run time.
                    let op = compared.filter(|_| {
                        reads_a_column(operand) && (on_left || self.parameter(other).is_some())
                    })?;
                    let op = if on_left { op } else { op.swapped() };
                    about(operand, signed(PredicateOp::Compare(op)))
                });
                let is_reflexive = atom.as_ref().is_some_and(|atom| atom.is_reflexive);
                if let Some(mut atom) = atom {
                    if atom.variable.is_none() || atom.is_reflexive {
                        atom.rhs_text =
                            rhs_as_text(self.source, other, self.bindings, self.scan_index);
                    }
                    if atom.variable.is_none() {
                        atom.has_temporal = scalar_has_temporal(other, self.func_catalog);
                        atom.has_subquery = scalar_has_subquery(other);
                        collect_function_calls(self.source, operand, &mut atom.function_calls);
                        collect_function_calls(self.source, other, &mut atom.function_calls);
                    }
                    let parameter = compared
                        .filter(|_| atom.variable.is_none())
                        .and_then(|_| self.parameter(other));
                    self.push(atom, standing, parameter);
                }
                // `a = b` keeps no row where `b` is NULL either.
                if compared.is_some() && !is_reflexive && reads_a_column(other) {
                    if let Some(atom) = about(other, PredicateOp::Strict) {
                        self.push(atom, standing, None);
                    }
                }
            }
            Test::Null { .. } | Test::Other => {
                if let Some(atom) = atom {
                    self.push(atom, standing, None);
                }
            }
            Test::Among {
                operand,
                members,
                negated,
            } => {
                let operator = match negated {
                    false => PredicateOp::In,
                    true => PredicateOp::NotIn,
                };
                let atom = atom.or_else(|| {
                    reads_a_column(operand).then(|| about(operand, signed(operator)))?
                });
                if let Some(mut atom) = atom {
                    if atom.variable.is_none() {
                        atom.has_temporal = members
                            .iter()
                            .any(|e| scalar_has_temporal(e, self.func_catalog));
                        for member in members {
                            collect_function_calls(self.source, member, &mut atom.function_calls);
                        }
                    }
                    self.push(atom, standing, None);
                }
            }
            // An interval with constant bounds is read as the two
            // comparisons it states, so the bounds compose with those of
            // other comparisons of the column.
            Test::Between {
                operand,
                low,
                high,
                negated,
            } => {
                let operator = match negated {
                    false => PredicateOp::Between,
                    true => PredicateOp::NotBetween,
                };
                let atom = atom.or_else(|| {
                    reads_a_column(operand).then(|| about(operand, signed(operator)))?
                });
                let Some(mut atom) = atom else {
                    return;
                };
                if atom.variable.is_none() {
                    atom.has_temporal = scalar_has_temporal(low, self.func_catalog)
                        || scalar_has_temporal(high, self.func_catalog);
                    collect_function_calls(self.source, low, &mut atom.function_calls);
                    collect_function_calls(self.source, high, &mut atom.function_calls);
                }
                match atom.between_bounds.take() {
                    Some(bounds) if atom.operator == PredicateOp::Between => {
                        let interval = Standing {
                            disjunct: standing.disjunct.map(|held| held.conjunct(2)),
                            ..standing
                        };
                        for (op, bound) in [
                            (ComparisonOp::GtEq, bounds.low),
                            (ComparisonOp::LtEq, bounds.high),
                        ] {
                            let bound = PredicateFact {
                                operator: PredicateOp::Compare(op),
                                literal_value: Some(bound),
                                ..atom.clone()
                            };
                            self.push(bound, interval, None);
                        }
                    }
                    bounds => {
                        atom.between_bounds = bounds;
                        self.push(atom, standing, None);
                    }
                }
            }
            Test::Quantified {
                op,
                quantifier,
                operand,
                right,
            } => {
                let quantifier = match quantifier {
                    Quantifier::Any => PredicateQuantifier::Any,
                    Quantifier::All => PredicateQuantifier::All,
                };
                if !reads_a_column(operand) {
                    return;
                }
                let operator = signed(PredicateOp::Quantified { op, quantifier });
                let queried = match right {
                    QuantifiedRhs::Subquery(plan, _) => Some(plan),
                    // Which elements it holds is not known: it is no list.
                    QuantifiedRhs::List(_) | QuantifiedRhs::Array(_) => None,
                };
                let operator = match (operator, queried) {
                    (
                        PredicateOp::Quantified {
                            op: ComparisonOp::Eq,
                            quantifier: PredicateQuantifier::Any,
                        },
                        Some(_),
                    ) => PredicateOp::In,
                    (
                        PredicateOp::Quantified {
                            op: ComparisonOp::NotEq,
                            quantifier: PredicateQuantifier::All,
                        },
                        Some(_),
                    ) => PredicateOp::NotIn,
                    (operator, _) => operator,
                };
                if let Some(mut atom) = about(operand, operator) {
                    if let Some(plan) = queried {
                        atom.has_subquery = true;
                        (atom.subquery_column, atom.subquery_table) =
                            subquery_column_and_table_from_plan(plan, self.bindings);
                    }
                    self.push(atom, standing, None);
                }
            }
            Test::Strict(operand) => {
                if reads_a_column(operand) {
                    if let Some(atom) = about(operand, PredicateOp::Strict) {
                        self.push(atom, standing, None);
                    }
                }
            }
        }
    }

    /// The named or numbered parameter `expr` is, as written: one value
    /// wherever the statement reads it. An anonymous `?` is a new one each
    /// time.
    fn parameter(&self, expr: &ScalarExpr) -> Option<String> {
        operand_variable(self.source, expr)?;
        Some(span_text(self.source, expr.span()).to_string()).filter(|text| !text.is_empty())
    }

    fn push(&mut self, atom: PredicateFact, standing: Standing, parameter: Option<String>) {
        let outer_refs = match atom.column_id {
            Some(column) if is_outer_ref_column(column, self.bindings) => {
                vec![atom.column.clone()]
            }
            Some(_) | None => Vec::new(),
        };
        let fact = PredicateFact {
            context: self.context,
            logical_operator: standing.joined_by,
            or_branch_id: standing.branch,
            disjunct: standing.disjunct,
            scope_id: self.scope_id,
            ..atom
        };
        self.out
            .push(PredWithCorr::new(fact, outer_refs).comparing(parameter));
    }
}

// ── ScopedPredicateFact wrapping ─────────────────────────────────────────────

fn wrap_in_scope(
    compared_parameters: &mut HashMap<crate::lexer::Span, String>,
    predicates: &[PredWithCorr],
    scope_path: Vec<ScopeDescriptor>,
    scope_id: u32,
    parent_scope_id: u32,
) -> Vec<ScopedPredicateFact> {
    compared_parameters.extend(predicates.iter().filter_map(|p| {
        p.parameter
            .as_ref()
            .map(|parameter| (p.fact.span, parameter.clone()))
    }));
    predicates
        .iter()
        .map(|p| ScopedPredicateFact {
            predicate: p.fact.clone(),
            scope_path: scope_path.clone(),
            scope_id,
            parent_scope_id,
            is_correlated: !p.outer_refs.is_empty(),
            outer_column_refs: p.outer_refs.clone(),
        })
        .collect()
}

// ── Plan walk ────────────────────────────────────────────────────────────────

/// Result of the plan-level predicate walk. All three vecs are in
/// document order (depth-first): outer-scope predicates come before
/// inner-scope predicates.
pub struct PlanPredicates {
    pub where_predicates: Vec<PredicateFact>,
    pub having_predicates: Vec<PredicateFact>,
    pub scoped_predicates: Vec<ScopedPredicateFact>,
    /// Per walk-plan scope_id, the set of `ColumnId`s owned by that
    /// scope's plan subtree (stopping at nested scope boundaries:
    /// subqueries inside `Exists`/`ScalarSubquery`/`QuantifiedCmp::Subquery`,
    /// `DerivedTable` bodies, `WithScope` CTE bodies). Populated by
    /// `walk_plan` at each scope-entry point and consumed by the
    /// post-extraction correlation-lift pass in
    /// `extract_predicates_from_plan`. Internal — not part of the
    /// public extraction contract.
    pub(crate) scope_owned_columns:
        std::collections::BTreeMap<u32, std::collections::BTreeSet<ColumnId>>,
    /// Per walk-plan scope_id, the set of AST `NodeId`s of `Scan` /
    /// `Values` / `CteRef` / `ModelRef` nodes in that scope's plan
    /// subtree (stopping at nested scope boundaries). Used by the
    /// correlation-lift pass to identify the owning scope of an
    /// inner-atom column whose binding origin is
    /// `ColumnOrigin::Table { table_node }` — the lowerer allocates
    /// fresh `ColumnId`s for correlated refs (so direct ColumnId
    /// lookup against `scope_owned_columns` misses), but the
    /// underlying scan NodeId is stable and unambiguously identifies
    /// the source scope.
    pub(crate) scope_owned_scan_nodes:
        std::collections::BTreeMap<u32, std::collections::BTreeSet<crate::ast::NodeId>>,
    /// Per walk-plan scope_id, `true` iff the chain of subquery
    /// descents from the outermost scope to this scope was uniformly
    /// lift-eligible — i.e., every intermediate descent was via
    /// `EXISTS`-positive / `IN`-positive / `= ANY`-positive / scalar
    /// subquery in `=` comparison position, AND each intermediate
    /// subquery sat in outer AND-conjunctive non-negated position.
    /// The outermost scope is always `true` (no descent).
    /// Populated by `walk_subqueries` / `walk_plan`
    /// and consumed by the lift post-pass.
    pub(crate) scope_lift_eligibility: std::collections::BTreeMap<u32, bool>,
    /// The named or numbered parameter each comparison compares its
    /// column with, by the comparison's span. Read by
    /// [`hold_named_parameters`].
    pub(crate) compared_parameters: HashMap<crate::lexer::Span, String>,
}

/// Extract [`PredicateFact`] and [`ScopedPredicateFact`] from a
/// lowered plan.
///
/// `source` is the original SQL text; used to populate `rhs_text` for
/// complex RHS expressions and `FunctionCallFact::expression`. Pass `""`
/// when source bytes are not available (e.g. in unit tests).
///
/// `scan_index` must be built for the same plan via
/// [`crate::ir::expression_fact::build_scan_index`] before calling
/// this function; it is required for column-to-table resolution.
pub fn extract_predicates_from_plan(
    source: &str,
    plan: &RelPlan,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
) -> PlanPredicates {
    let mut result = PlanPredicates {
        where_predicates: Vec::new(),
        having_predicates: Vec::new(),
        scoped_predicates: Vec::new(),
        scope_owned_columns: std::collections::BTreeMap::new(),
        scope_owned_scan_nodes: std::collections::BTreeMap::new(),
        scope_lift_eligibility: std::collections::BTreeMap::new(),
        compared_parameters: HashMap::new(),
    };
    let main_scope = vec![ScopeDescriptor::new(ScopeKind::MainQuery, 0)];
    let mut or_counter = 0u32;
    let mut scope_id_gen = 1u32;
    let mut join_scope_counter = 0u32;

    // Seed the outermost scope's owned columns + scan_nodes + lift
    // eligibility. The outermost is always lift-eligible from itself
    // (chain length 0).
    let mut outer_owned_cols = std::collections::BTreeSet::new();
    let mut outer_owned_scans = std::collections::BTreeSet::new();
    collect_scope_owned_identities(plan, &mut outer_owned_cols, &mut outer_owned_scans);
    result.scope_owned_columns.insert(0, outer_owned_cols);
    result.scope_owned_scan_nodes.insert(0, outer_owned_scans);
    result.scope_lift_eligibility.insert(0, true);

    walk_plan(
        source,
        plan,
        bindings,
        scan_index,
        func_catalog,
        &main_scope,
        0, // scope_id
        0, // parent_scope_id
        &mut or_counter,
        &mut scope_id_gen,
        &mut join_scope_counter,
        &mut result,
    );

    // Post-extraction correlation lift: emit duplicate
    // `ScopedPredicateFact`s tagged with the outer scope's id for each
    // inner atom that references an outer-owned column at lift-eligible
    // position. See [`apply_correlation_lift`] for the contract.
    apply_correlation_lift(&mut result, bindings);
    hold_named_parameters(&mut result);

    result
}

/// A named or numbered parameter is one value wherever the statement
/// reads it. Where every known value the statement compares a column's
/// name with is one such parameter, each comparison with it holds it,
/// as written, as its value, so the comparisons are read against each
/// other (`id > $1 AND id < $1`). Beside any other value (a literal,
/// another parameter) it is a value not known, as an anonymous `?` is.
fn hold_named_parameters(result: &mut PlanPredicates) {
    let parameters = std::mem::take(&mut result.compared_parameters);
    if parameters.is_empty() {
        return;
    }
    // Per column name: the one parameter its known values are, or `None`
    // where they are not one.
    let mut held: std::collections::BTreeMap<IdentKey, Option<&str>> =
        std::collections::BTreeMap::new();
    let facts = result
        .where_predicates
        .iter()
        .chain(&result.having_predicates)
        .chain(result.scoped_predicates.iter().map(|sp| &sp.predicate));
    for fact in facts {
        let value = match parameters.get(&fact.span) {
            Some(parameter) => Some(parameter.as_str()),
            None if fact.literal_value.is_some()
                || fact.in_list_values.is_some()
                || fact.between_bounds.is_some() =>
            {
                None
            }
            None => continue,
        };
        held.entry(IdentKey::new_as(&fact.column.name, NameKind::Column))
            .and_modify(|one| {
                if *one != value {
                    *one = None;
                }
            })
            .or_insert(value);
    }
    let hold = |fact: &mut PredicateFact| {
        if let Some(parameter) = parameters.get(&fact.span) {
            if held.get(&IdentKey::new_as(&fact.column.name, NameKind::Column))
                == Some(&Some(parameter.as_str()))
            {
                fact.literal_value = Some(parameter.clone());
            }
        }
    };
    result.where_predicates.iter_mut().for_each(hold);
    result.having_predicates.iter_mut().for_each(hold);
    result
        .scoped_predicates
        .iter_mut()
        .for_each(|sp| hold(&mut sp.predicate));
}

/// Recursive plan walk for predicate extraction.
///
/// - `source`: original SQL text for `rhs_text` / `expression` reconstruction.
/// - `scope_path`: current scope stack (for `ScopedPredicateFact.scope_path`).
/// - `scope_id`: scope identifier for the current level.
/// - `parent_scope_id`: parent's scope identifier.
/// - `or_counter`: shared OR-branch counter (reset per-scope).
/// - `scope_id_gen`: monotonic scope-id generator.
/// - `join_scope_counter`: monotonic counter incremented at each JOIN
///   node; predicates extracted from a JOIN's ON clause are stamped
///   with the incremented value so within-scope contradiction analysis
///   keeps sibling JOIN ONs in separate buckets.
#[allow(clippy::too_many_arguments)]
fn walk_plan(
    source: &str,
    plan: &RelPlan,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    scope_path: &[ScopeDescriptor],
    scope_id: u32,
    parent_scope_id: u32,
    or_counter: &mut u32,
    scope_id_gen: &mut u32,
    join_scope_counter: &mut u32,
    result: &mut PlanPredicates,
) {
    walk_subqueries(
        source,
        computed_subqueries(plan, func_catalog),
        bindings,
        scan_index,
        func_catalog,
        scope_path,
        scope_id,
        scope_id_gen,
        join_scope_counter,
        result,
    );
    match plan {
        // ── WHERE / HAVING / QUALIFY Filter ───────────────────────────────────
        RelPlan::Filter {
            input,
            predicate,
            kind,
            ..
        } => {
            let context = match kind {
                FilterKind::Where => PredicateContext::Where,
                // Each keeps rows of the block after its WHERE did.
                FilterKind::Having | FilterKind::Qualify => PredicateContext::Having,
            };
            let local_preds = condition_atoms(
                source,
                predicate,
                bindings,
                scan_index,
                func_catalog,
                context,
                scope_id,
                or_counter,
            );
            let facts = local_preds.iter().map(|p| p.fact.clone());
            match kind {
                // `where_predicates` only collects from the immediate scope (scope_id == 0
                // means main query or CTE body being merged into the outer list).
                FilterKind::Where => result.where_predicates.extend(facts),
                // A HAVING that reads a select alias sits here, above the
                // projection.
                FilterKind::Having => result.having_predicates.extend(facts),
                FilterKind::Qualify => {}
            }
            record_atoms(
                input,
                local_preds,
                bindings,
                scope_path,
                scope_id,
                parent_scope_id,
                scope_id_gen,
                result,
            );
            walk_subqueries(
                source,
                subqueries_of(predicate, Shown::Truth(true), func_catalog),
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                scope_id_gen,
                join_scope_counter,
                result,
            );
            walk_plan(
                source,
                input,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        // ── HAVING (inside Aggregate) ─────────────────────────────────────
        RelPlan::Aggregate { input, having, .. } => {
            if let Some(having_expr) = having {
                let local_preds = condition_atoms(
                    source,
                    having_expr,
                    bindings,
                    scan_index,
                    func_catalog,
                    PredicateContext::Having,
                    scope_id,
                    or_counter,
                );

                result
                    .having_predicates
                    .extend(local_preds.iter().map(|p| p.fact.clone()));
                record_atoms(
                    plan,
                    local_preds,
                    bindings,
                    scope_path,
                    scope_id,
                    parent_scope_id,
                    scope_id_gen,
                    result,
                );
                walk_subqueries(
                    source,
                    subqueries_of(having_expr, Shown::Truth(true), func_catalog),
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
            }
            walk_plan(
                source,
                input,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        // ── CTE scoping: merge CTE body predicates into outer scope ───────
        RelPlan::WithScope { ctes, body, .. } => {
            // Walk CTE bodies: each contributes its predicates with a
            // `ScopeKind::Cte` tag in `scoped_predicates` but flows into
            // the outer `where_predicates` / `having_predicates`.
            for cte in ctes {
                let cte_name = cte.name.as_str().to_string();
                let cte_scope_id = {
                    let id = *scope_id_gen;
                    *scope_id_gen += 1;
                    id
                };
                // Populate scope identity + lift eligibility maps for
                // this CTE body. CTE bodies are not correlated to the
                // enclosing scope (no outer-ref lift from inside).
                let mut cte_cols = std::collections::BTreeSet::new();
                let mut cte_scans = std::collections::BTreeSet::new();
                match &cte.body {
                    CteBody::NonRecursive(b) => {
                        collect_scope_owned_identities(b, &mut cte_cols, &mut cte_scans)
                    }
                    CteBody::Recursive { anchor, .. } => {
                        collect_scope_owned_identities(anchor, &mut cte_cols, &mut cte_scans)
                    }
                }
                result.scope_owned_columns.insert(cte_scope_id, cte_cols);
                result
                    .scope_owned_scan_nodes
                    .insert(cte_scope_id, cte_scans);
                result.scope_lift_eligibility.insert(cte_scope_id, false);
                let cte_scope = {
                    let mut path = scope_path.to_vec();
                    path.push(ScopeDescriptor::new(
                        ScopeKind::Cte { cte_name },
                        path.len() as u32,
                    ));
                    path
                };
                let mut cte_or = 0u32;
                walk_cte_body(
                    source,
                    &cte.body,
                    bindings,
                    scan_index,
                    func_catalog,
                    &cte_scope,
                    cte_scope_id,
                    scope_id,
                    &mut cte_or,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
            }
            walk_plan(
                source,
                body,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        // ── DerivedTable: scope boundary ──────────────────────────────────
        RelPlan::DerivedTable { input, alias, .. } => {
            let alias_str = alias.as_ref().map(|a| a.name.as_str().to_string());
            let derived_scope_id = {
                let id = *scope_id_gen;
                *scope_id_gen += 1;
                id
            };
            // Populate scope maps. DerivedTables are not correlated
            // subquery boundaries (standard FROM-derived tables; LATERAL
            // is a separate construct), so lift_eligibility = false.
            let mut dt_cols = std::collections::BTreeSet::new();
            let mut dt_scans = std::collections::BTreeSet::new();
            collect_scope_owned_identities(input, &mut dt_cols, &mut dt_scans);
            result.scope_owned_columns.insert(derived_scope_id, dt_cols);
            result
                .scope_owned_scan_nodes
                .insert(derived_scope_id, dt_scans);
            result
                .scope_lift_eligibility
                .insert(derived_scope_id, false);
            let derived_scope = {
                let mut path = scope_path.to_vec();
                path.push(ScopeDescriptor::new(
                    ScopeKind::DerivedTable { alias: alias_str },
                    path.len() as u32,
                ));
                path
            };
            let mut inner_or = 0u32;
            // Inner predicates go to scoped_predicates only — NOT
            // into where_predicates / having_predicates.
            let mut inner_result = PlanPredicates {
                where_predicates: Vec::new(),
                having_predicates: Vec::new(),
                scoped_predicates: Vec::new(),
                scope_owned_columns: std::collections::BTreeMap::new(),
                scope_owned_scan_nodes: std::collections::BTreeMap::new(),
                scope_lift_eligibility: std::collections::BTreeMap::new(),
                compared_parameters: HashMap::new(),
            };
            walk_plan(
                source,
                input,
                bindings,
                scan_index,
                func_catalog,
                &derived_scope,
                derived_scope_id,
                scope_id,
                &mut inner_or,
                scope_id_gen,
                join_scope_counter,
                &mut inner_result,
            );
            // Merge scoped_predicates only.
            result
                .scoped_predicates
                .extend(inner_result.scoped_predicates);
            result
                .compared_parameters
                .extend(inner_result.compared_parameters);
        }

        // ── DML predicates ────────────────────────────────────────────────
        RelPlan::Update {
            from, predicate, ..
        } => {
            if let Some(pred) = predicate {
                walk_subqueries(
                    source,
                    subqueries_of(pred, Shown::Truth(true), func_catalog),
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
                let mut local_or = *or_counter;
                let local_preds = condition_atoms(
                    source,
                    pred,
                    bindings,
                    scan_index,
                    func_catalog,
                    PredicateContext::Where,
                    scope_id,
                    &mut local_or,
                );
                *or_counter = local_or;
                result
                    .where_predicates
                    .extend(local_preds.iter().map(|p| p.fact.clone()));
                result.scoped_predicates.extend(wrap_in_scope(
                    &mut result.compared_parameters,
                    &local_preds,
                    scope_path.to_vec(),
                    scope_id,
                    parent_scope_id,
                ));
            }
            if let Some(f) = from {
                walk_plan(
                    source,
                    f,
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    parent_scope_id,
                    or_counter,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
            }
        }

        RelPlan::Delete {
            using, predicate, ..
        } => {
            if let Some(pred) = predicate {
                walk_subqueries(
                    source,
                    subqueries_of(pred, Shown::Truth(true), func_catalog),
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
                let mut local_or = *or_counter;
                let local_preds = condition_atoms(
                    source,
                    pred,
                    bindings,
                    scan_index,
                    func_catalog,
                    PredicateContext::Where,
                    scope_id,
                    &mut local_or,
                );
                *or_counter = local_or;
                result
                    .where_predicates
                    .extend(local_preds.iter().map(|p| p.fact.clone()));
                result.scoped_predicates.extend(wrap_in_scope(
                    &mut result.compared_parameters,
                    &local_preds,
                    scope_path.to_vec(),
                    scope_id,
                    parent_scope_id,
                ));
            }
            if let Some(u) = using {
                walk_plan(
                    source,
                    u,
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    parent_scope_id,
                    or_counter,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
            }
        }

        RelPlan::Merge {
            source: merge_source,
            on,
            branches,
            ..
        } => {
            // MERGE ON atoms describe the row-matching condition. They
            // get a dedicated scope_id so ON-internal contradictions
            // (e.g. `ON tgt.x = 'A' AND tgt.x = 'B'`) get detected by
            // Q-PRED-CONTRA on their own bucket. ON atoms emit to
            // `scoped_predicates` only (not `where_predicates`) so
            // downstream consumers that read `where_predicates`
            // (diff facts, etc.) see the unchanged set.
            use crate::ir::plan::MergeBranchKind;
            let merge_on_scope_id = {
                let id = *scope_id_gen;
                *scope_id_gen += 1;
                id
            };
            let mut on_or = 0u32;
            let on_preds = condition_atoms(
                source,
                on,
                bindings,
                scan_index,
                func_catalog,
                PredicateContext::Where,
                merge_on_scope_id,
                &mut on_or,
            );
            result.scoped_predicates.extend(wrap_in_scope(
                &mut result.compared_parameters,
                &on_preds,
                scope_path.to_vec(),
                merge_on_scope_id,
                scope_id,
            ));
            walk_subqueries(
                source,
                subqueries_of(on, Shown::Truth(true), func_catalog),
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                merge_on_scope_id,
                scope_id_gen,
                join_scope_counter,
                result,
            );

            // WHEN clause conditions: each WHEN branch is a logically
            // independent execution context (only one fires per row),
            // so allocate a fresh `scope_id` per branch. Within a
            // branch, `or_counter` starts at 0 so AND-chain atoms
            // share `or_branch_id = 0` and the within-scope
            // contradiction / range / redundant detectors pick them
            // up. Cross-branch contradictions are out of scope —
            // disjoint scope ids enforce that boundary structurally.
            for branch in branches {
                if let Some(ref cond) = branch.predicate {
                    let branch_scope_id = {
                        let id = *scope_id_gen;
                        *scope_id_gen += 1;
                        id
                    };
                    let mut local_or = 0u32;
                    let local_preds = condition_atoms(
                        source,
                        cond,
                        bindings,
                        scan_index,
                        func_catalog,
                        PredicateContext::Where,
                        branch_scope_id,
                        &mut local_or,
                    );
                    result
                        .where_predicates
                        .extend(local_preds.iter().map(|p| p.fact.clone()));
                    result.scoped_predicates.extend(wrap_in_scope(
                        &mut result.compared_parameters,
                        &local_preds,
                        scope_path.to_vec(),
                        branch_scope_id,
                        scope_id,
                    ));
                    // For WhenMatched branches: ALSO conjoin ON atoms
                    // into the branch's scope so the matched row's
                    // combined ON + WHEN MATCHED constraint set forms
                    // one Q-PRED-CONTRA bucket. WhenNotMatched* are
                    // intentionally excluded — the ON equality side
                    // didn't match for those branches, so the matched-
                    // row constraint semantics don't apply.
                    let on_holds = match branch.kind {
                        MergeBranchKind::WhenMatched => true,
                        MergeBranchKind::WhenNotMatched
                        | MergeBranchKind::WhenNotMatchedBySource => false,
                    };
                    if on_holds {
                        let mut branch_on_or = 0u32;
                        let on_into_branch = condition_atoms(
                            source,
                            on,
                            bindings,
                            scan_index,
                            func_catalog,
                            PredicateContext::Where,
                            branch_scope_id,
                            &mut branch_on_or,
                        );
                        // Emit to scoped_predicates only (avoid
                        // duplicate ON atoms in where_predicates).
                        result.scoped_predicates.extend(wrap_in_scope(
                            &mut result.compared_parameters,
                            &on_into_branch,
                            scope_path.to_vec(),
                            branch_scope_id,
                            scope_id,
                        ));
                    }
                    walk_subqueries(
                        source,
                        subqueries_of(cond, Shown::Truth(true), func_catalog),
                        bindings,
                        scan_index,
                        func_catalog,
                        scope_path,
                        branch_scope_id,
                        scope_id_gen,
                        join_scope_counter,
                        result,
                    );
                }
            }
            walk_plan(
                source,
                merge_source,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        // ── Scope-preserving single-input operators ───────────────────────
        RelPlan::Project { input, .. }
        | RelPlan::Window { input, .. }
        | RelPlan::Sort { input, .. }
        | RelPlan::Limit { input, .. }
        | RelPlan::TableSample { input, .. }
        | RelPlan::Pivot { input, .. }
        | RelPlan::Unpivot { input, .. }
        | RelPlan::MatchRecognize { input, .. }
        | RelPlan::Unnest { input, .. } => {
            walk_plan(
                source,
                input,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        // A row passes the one condition or the other: `START WITH` picks the
        // first rows, `CONNECT BY` those under them.
        RelPlan::ConnectBy { input, .. } => {
            walk_apart(
                source,
                own_conditions(plan),
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                scope_id_gen,
                join_scope_counter,
                result,
            );
            walk_plan(
                source,
                input,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        // ── Join: walk both sides + extract `on` predicates ───────────────
        //
        // Many shops put filter conditions in JOIN ON clauses rather than
        // WHERE (`ON s.status = 'CANCELLED' AND s.customer_id = c.id`).
        // Without this extraction the IR-fold view of `where_predicates`
        // silently drops those filters and downstream consumers (e.g.
        // `cross_scope_contra_findings`) miss real contradictions.
        //
        // Predicates from ALL join kinds are extracted uniformly with
        // `PredicateContext::JoinCondition`. Outer-join semantics (a
        // predicate on the null-padded side does not constrain that
        // side's rows) are enforced at *consumption time* — consumers
        // already filter via `derived_facts.nullable_tables`.
        RelPlan::Join {
            left,
            right,
            on,
            kind,
            ..
        } => {
            walk_plan(
                source,
                left,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
            walk_plan(
                source,
                right,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
            if let Some(on_expr) = on {
                let mut local_or = *or_counter;
                let mut local_preds = condition_atoms(
                    source,
                    on_expr,
                    bindings,
                    scan_index,
                    func_catalog,
                    PredicateContext::JoinCondition,
                    scope_id,
                    &mut local_or,
                );
                *or_counter = local_or;
                // INNER JOIN ON predicates are row filters at the
                // query scope (non-matching rows are dropped),
                // semantically identical to WHERE — they merge with
                // sibling INNER ONs and WHERE atoms via
                // `join_scope_id = 0`.
                //
                // OUTER joins (LEFT / RIGHT / FULL) and ASOF only
                // gate which right-side rows MATCH; non-matching
                // left rows survive with NULLs on the right. Sibling
                // OUTER ONs are independent gates, so each gets a
                // fresh non-zero `join_scope_id` to isolate its
                // atoms from siblings (without losing intra-ON
                // contradictions like `ON a=1 AND a=2`).
                //
                // SEMI / ANTI ON predicates have existence
                // semantics; the safe conservative choice is to
                // isolate them too — sibling SEMI joins do merge
                // semantically, but the existence-pattern is not a
                // value-domain constraint,
                // so isolating avoids edge-case FPs on the ANTI
                // (negated-existence) side without giving up real
                // detection (SEMI's existence-based contradiction
                // is not what Q-PRED-CONTRA targets).
                let (this_join_id, on_shows) = match kind {
                    JoinKind::Inner => (0, Shown::Truth(true)),
                    JoinKind::Cross
                    | JoinKind::LeftOuter
                    | JoinKind::RightOuter
                    | JoinKind::FullOuter
                    | JoinKind::Asof
                    | JoinKind::LeftSemi
                    | JoinKind::RightSemi
                    | JoinKind::LeftAnti
                    | JoinKind::RightAnti => {
                        *join_scope_counter += 1;
                        (*join_scope_counter, Shown::Nothing)
                    }
                };
                for p in &mut local_preds {
                    p.fact.join_scope_id = this_join_id;
                }
                result
                    .where_predicates
                    .extend(local_preds.iter().map(|p| p.fact.clone()));
                result.scoped_predicates.extend(wrap_in_scope(
                    &mut result.compared_parameters,
                    &local_preds,
                    scope_path.to_vec(),
                    scope_id,
                    parent_scope_id,
                ));
                walk_subqueries(
                    source,
                    subqueries_of(on_expr, on_shows, func_catalog),
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
            }
        }

        // Functions in lockstep are paired by position: no predicate.
        RelPlan::Lockstep { functions, .. } => {
            for function in functions {
                walk_plan(
                    source,
                    function,
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    parent_scope_id,
                    or_counter,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
            }
        }

        // ── SetOp: independent scopes — not merged into outer where_predicates
        RelPlan::SetOp { inputs, .. } => {
            for branch in inputs {
                let branch_scope_id = {
                    let id = *scope_id_gen;
                    *scope_id_gen += 1;
                    id
                };
                let mut branch_or = 0u32;
                let mut branch_result = PlanPredicates {
                    where_predicates: Vec::new(),
                    having_predicates: Vec::new(),
                    scoped_predicates: Vec::new(),
                    scope_owned_columns: std::collections::BTreeMap::new(),
                    scope_owned_scan_nodes: std::collections::BTreeMap::new(),
                    scope_lift_eligibility: std::collections::BTreeMap::new(),
                    compared_parameters: HashMap::new(),
                };
                walk_plan(
                    source,
                    branch,
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    branch_scope_id,
                    scope_id,
                    &mut branch_or,
                    scope_id_gen,
                    join_scope_counter,
                    &mut branch_result,
                );
                // Merge scoped_predicates only — where/having do not propagate.
                result
                    .scoped_predicates
                    .extend(branch_result.scoped_predicates);
                result
                    .compared_parameters
                    .extend(branch_result.compared_parameters);
            }
        }

        // ── Explain wrapper ───────────────────────────────────────────────
        RelPlan::Explain { body, .. } => {
            walk_plan(
                source,
                body,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        // ── CreateAsQuery: walk the body ──────────────────────────────────
        RelPlan::CreateTableForm { template, .. } => {
            if let Some(t) = template {
                walk_plan(
                    source,
                    t,
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    parent_scope_id,
                    or_counter,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
            }
        }
        RelPlan::CreateAsQuery { body, .. } => {
            if let Some(b) = body.as_deref() {
                walk_plan(
                    source,
                    b,
                    bindings,
                    scan_index,
                    func_catalog,
                    scope_path,
                    scope_id,
                    parent_scope_id,
                    or_counter,
                    scope_id_gen,
                    join_scope_counter,
                    result,
                );
            }
        }

        // ── Insert ───────────────────────────────────────────────────────
        RelPlan::Insert {
            source: insert_source,
            ..
        } => {
            // The WHERE of a conflict's target picks an index, that of its
            // update the rows updated.
            walk_apart(
                source,
                own_conditions(plan),
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                scope_id_gen,
                join_scope_counter,
                result,
            );
            walk_insert_source(
                source,
                insert_source,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        RelPlan::MultiInsert {
            source: multi_source,
            ..
        } => {
            walk_plan(
                source,
                multi_source,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }

        // ── Terminals: no predicates ──────────────────────────────────────
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => {}
    }
}

#[allow(clippy::too_many_arguments)] // the walk's inputs, scope position and counters, as each level passes them on
fn walk_cte_body(
    source: &str,
    body: &CteBody,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    scope_path: &[ScopeDescriptor],
    scope_id: u32,
    parent_scope_id: u32,
    or_counter: &mut u32,
    scope_id_gen: &mut u32,
    join_scope_counter: &mut u32,
    result: &mut PlanPredicates,
) {
    match body {
        CteBody::NonRecursive(plan) => {
            walk_plan(
                source,
                plan,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }
        CteBody::Recursive { anchor, step, .. } => {
            walk_plan(
                source,
                anchor,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
            walk_plan(
                source,
                step,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)] // the walk's inputs, scope position and counters, as each level passes them on
fn walk_insert_source(
    sql: &str,
    source: &InsertSource,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    scope_path: &[ScopeDescriptor],
    scope_id: u32,
    parent_scope_id: u32,
    or_counter: &mut u32,
    scope_id_gen: &mut u32,
    join_scope_counter: &mut u32,
    result: &mut PlanPredicates,
) {
    match source {
        InsertSource::Query(plan) | InsertSource::Values(plan) => {
            walk_plan(
                sql,
                plan,
                bindings,
                scan_index,
                func_catalog,
                scope_path,
                scope_id,
                parent_scope_id,
                or_counter,
                scope_id_gen,
                join_scope_counter,
                result,
            );
        }
        InsertSource::DefaultValues | InsertSource::FromClient => {}
    }
}

/// Records the atoms of a condition on the rows `rows` gives in the block's
/// scope, beside those of its `WHERE`.
///
/// Those of a condition on groups that say nothing of the rows the `WHERE`
/// kept have a scope of their own: a test of a column no group has, and,
/// where the grouping gives totals, one that a NULL passes, unless another
/// test of the column fails a NULL.
#[allow(clippy::too_many_arguments)] // the walk's inputs, scope position and counters, as each level passes them on
fn record_atoms(
    rows: &RelPlan,
    atoms: Vec<PredWithCorr>,
    bindings: &BindingTable,
    scope_path: &[ScopeDescriptor],
    scope_id: u32,
    parent_scope_id: u32,
    scope_id_gen: &mut u32,
    result: &mut PlanPredicates,
) {
    let (of_rows, mut apart) = match block_aggregate(rows) {
        Some(aggregate) => {
            let null_passes = |atom: &PredWithCorr| atom.fact.states().admits_null;
            let key = |atom: &PredWithCorr| pred_to_col_key(&atom.fact, bindings);
            let totals = aggregate.gives_totals();
            let not_null: HashSet<IdentKey> = atoms
                .iter()
                .filter(|atom| totals && atom.fact.or_branch_id == 0 && !null_passes(atom))
                .map(key)
                .collect();
            atoms.into_iter().partition(|atom| {
                let hidden = atom
                    .fact
                    .column_id
                    .is_some_and(|column| aggregate.hides(column, bindings));
                let of_a_total = totals
                    && atom.fact.or_branch_id == 0
                    && null_passes(atom)
                    && !not_null.contains(&key(atom));
                !hidden && !of_a_total
            })
        }
        None => (atoms, Vec::new()),
    };
    result.scoped_predicates.extend(wrap_in_scope(
        &mut result.compared_parameters,
        &of_rows,
        scope_path.to_vec(),
        scope_id,
        parent_scope_id,
    ));
    if apart.is_empty() {
        return;
    }
    let own_scope_id = *scope_id_gen;
    *scope_id_gen += 1;
    for atom in &mut apart {
        atom.fact.scope_id = own_scope_id;
    }
    result.scoped_predicates.extend(wrap_in_scope(
        &mut result.compared_parameters,
        &apart,
        scope_path.to_vec(),
        own_scope_id,
        scope_id,
    ));
}

/// Reads each of `conditions`, which keep rows apart from one another and
/// from the block's own `WHERE`, in a scope of its own.
#[allow(clippy::too_many_arguments)] // the walk's inputs, scope position and counters, as each level passes them on
fn walk_apart(
    source: &str,
    conditions: Vec<&ScalarExpr>,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    scope_path: &[ScopeDescriptor],
    parent_scope_id: u32,
    scope_id_gen: &mut u32,
    join_scope_counter: &mut u32,
    result: &mut PlanPredicates,
) {
    for condition in conditions {
        let scope_id = *scope_id_gen;
        *scope_id_gen += 1;
        let atoms = condition_atoms(
            source,
            condition,
            bindings,
            scan_index,
            func_catalog,
            PredicateContext::Where,
            scope_id,
            &mut 0,
        );
        result.scoped_predicates.extend(wrap_in_scope(
            &mut result.compared_parameters,
            &atoms,
            scope_path.to_vec(),
            scope_id,
            parent_scope_id,
        ));
        walk_subqueries(
            source,
            subqueries_of(condition, Shown::Truth(true), func_catalog),
            bindings,
            scan_index,
            func_catalog,
            scope_path,
            scope_id,
            scope_id_gen,
            join_scope_counter,
            result,
        );
    }
}

/// Walk the subqueries at `sites` (`EXISTS`, scalar subquery, `x IN
/// (SELECT …)` quantified-RHS) with a fresh scope id per subquery so within-subquery
/// `WHERE`/`HAVING` atoms get their own bucket in the per-(scope,
/// column) constraint map. Only `scoped_predicates` merge into the
/// outer result — the subquery body's atoms never leak into the
/// caller's `where_predicates` / `having_predicates`, matching the
/// `DerivedTable` / `SetOp` isolation pattern.
#[allow(clippy::too_many_arguments)]
fn walk_subqueries(
    source: &str,
    sites: Vec<SubquerySite<'_>>,
    bindings: &BindingTable,
    scan_index: &ScanIndex,
    func_catalog: &crate::ir::catalog::FunctionCatalog,
    outer_scope_path: &[ScopeDescriptor],
    outer_scope_id: u32,
    scope_id_gen: &mut u32,
    join_scope_counter: &mut u32,
    result: &mut PlanPredicates,
) {
    // Outer scope's cumulative lift-eligibility from the outermost.
    // For the lift chain to extend INTO a child subquery, this must
    // be true (parent reachable) AND the descent must be lift-eligible.
    let outer_lift_ok = result
        .scope_lift_eligibility
        .get(&outer_scope_id)
        .copied()
        .unwrap_or(false);
    for site in sites {
        let subquery_scope_id = {
            let id = *scope_id_gen;
            *scope_id_gen += 1;
            id
        };
        let sub_scope = {
            let mut path = outer_scope_path.to_vec();
            path.push(ScopeDescriptor::new(
                ScopeKind::ScalarSubquery,
                path.len() as u32,
            ));
            path
        };
        // Cumulative lift-eligibility for this subquery scope.
        let child_lift_ok = outer_lift_ok && site.held;
        // Populate scope identity + eligibility maps for the child
        // subquery scope BEFORE the recursive walk, so any further
        // descents from inside it can read the parent's eligibility.
        let mut sub_cols = std::collections::BTreeSet::new();
        let mut sub_scans = std::collections::BTreeSet::new();
        collect_scope_owned_identities(site.plan, &mut sub_cols, &mut sub_scans);
        result
            .scope_owned_columns
            .insert(subquery_scope_id, sub_cols);
        result
            .scope_owned_scan_nodes
            .insert(subquery_scope_id, sub_scans);
        result
            .scope_lift_eligibility
            .insert(subquery_scope_id, child_lift_ok);

        let mut sub_or = 0u32;
        let mut sub_result = PlanPredicates {
            where_predicates: Vec::new(),
            having_predicates: Vec::new(),
            scoped_predicates: Vec::new(),
            scope_owned_columns: std::collections::BTreeMap::new(),
            scope_owned_scan_nodes: std::collections::BTreeMap::new(),
            scope_lift_eligibility: std::collections::BTreeMap::new(),
            compared_parameters: HashMap::new(),
        };
        // Seed the sub_result's maps so the inner walk's nested
        // descents see the chain. The outer map already carries
        // entries for every scope we've allocated; mirror the entries
        // relevant to the inner walk into sub_result so its own
        // `walk_subqueries` calls (for nested
        // subqueries) can compute cumulative eligibility correctly.
        sub_result
            .scope_lift_eligibility
            .insert(subquery_scope_id, child_lift_ok);
        sub_result.scope_owned_columns.insert(
            subquery_scope_id,
            result
                .scope_owned_columns
                .get(&subquery_scope_id)
                .cloned()
                .unwrap_or_default(),
        );
        sub_result.scope_owned_scan_nodes.insert(
            subquery_scope_id,
            result
                .scope_owned_scan_nodes
                .get(&subquery_scope_id)
                .cloned()
                .unwrap_or_default(),
        );

        walk_plan(
            source,
            site.plan,
            bindings,
            scan_index,
            func_catalog,
            &sub_scope,
            subquery_scope_id,
            outer_scope_id,
            &mut sub_or,
            scope_id_gen,
            join_scope_counter,
            &mut sub_result,
        );
        // Merge inner's scoped_predicates AND inner's scope maps back
        // into the outer result so the lift post-pass sees every
        // scope's owned-columns and eligibility.
        result
            .scoped_predicates
            .extend(sub_result.scoped_predicates);
        result
            .compared_parameters
            .extend(sub_result.compared_parameters);
        for (sid, owned) in sub_result.scope_owned_columns {
            result.scope_owned_columns.entry(sid).or_insert(owned);
        }
        for (sid, scans) in sub_result.scope_owned_scan_nodes {
            result.scope_owned_scan_nodes.entry(sid).or_insert(scans);
        }
        for (sid, elig) in sub_result.scope_lift_eligibility {
            result.scope_lift_eligibility.entry(sid).or_insert(elig);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::catalog::{CatalogDialect, FunctionCatalog};
    use crate::ir::scalar::BinOpKind;
    use crate::lexer::Span;

    const NOWHERE: Span = Span { start: 0, end: 0 };

    const Y: u32 = 1;
    const Z: u32 = 2;

    fn column(id: u32) -> ScalarExpr {
        ScalarExpr::Column {
            column: ColumnId::new(id),
            span: NOWHERE,
        }
    }

    fn lit(value: Lit) -> ScalarExpr {
        ScalarExpr::Lit {
            value,
            span: NOWHERE,
        }
    }

    fn text(value: &str) -> ScalarExpr {
        lit(Lit::Str(value.to_string()))
    }

    fn one() -> ScalarExpr {
        lit(Lit::Integer("1".to_string()))
    }

    fn call_of(func: ResolvedFunc, args: Vec<ScalarExpr>) -> ScalarExpr {
        ScalarExpr::FuncCall {
            func,
            args,
            named_args: Vec::new(),
            distinct: false,
            span: NOWHERE,
            non_values: Vec::new(),
        }
    }

    fn snowflake() -> FunctionCatalog {
        FunctionCatalog::for_dialect(CatalogDialect::Snowflake)
    }

    /// A call of the Snowflake catalog's function `name`.
    fn call(name: &str, args: Vec<ScalarExpr>) -> ScalarExpr {
        let id = snowflake().lookup(name).expect("a function of the catalog");
        call_of(ResolvedFunc::Resolved { id, span: NOWHERE }, args)
    }

    /// A call of a function no catalog holds.
    fn unknown_call(args: Vec<ScalarExpr>) -> ScalarExpr {
        call_of(ResolvedFunc::unresolved("MY_UDF", None, NOWHERE), args)
    }

    /// Whether the call is accepted by a caller that vouches for a literal
    /// other than `NULL` and for the columns in `vouched`.
    fn accepted_with(expr: &ScalarExpr, vouched: &[u32]) -> bool {
        is_null_safe_scalar_func(expr, &snowflake(), &|argument| match argument {
            ScalarExpr::Lit { value, .. } => !matches!(value, Lit::Null),
            ScalarExpr::Column { column, .. } => vouched.contains(&column.as_u32()),
            ScalarExpr::OuterRef { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::InList { .. }
            | ScalarExpr::Between { .. }
            | ScalarExpr::Like { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => false,
        })
    }

    fn accepted(expr: &ScalarExpr) -> bool {
        accepted_with(expr, &[])
    }

    /// `COALESCE(y, <default>)`.
    fn defaulted(default: ScalarExpr) -> ScalarExpr {
        call("COALESCE", vec![column(Y), default])
    }

    #[test]
    fn a_default_that_is_not_null_settles_a_coalesce() {
        let _folding = crate::ir::normalize::default_folding();
        assert!(accepted(&defaulted(one())));
        assert!(accepted(&defaulted(call("CURRENT_DATE", vec![]))));
        assert!(accepted(&defaulted(defaulted(one()))));
        // A column the caller vouches for.
        assert!(accepted_with(&defaulted(column(Z)), &[Z]));
    }

    #[test]
    fn a_default_that_can_visibly_be_null_does_not() {
        let _folding = crate::ir::normalize::default_folding();
        for default in [
            column(Z),
            lit(Lit::Null),
            // A field path over a column.
            ScalarExpr::FieldAccess {
                base: Box::new(column(Z)),
                path: Vec::new(),
                cast: None,
                span: NOWHERE,
            },
            // NULL where `z` is.
            call("UPPER", vec![column(Z)]),
            call("CONCAT", vec![text("a"), column(Z)]),
            // NULL where both are.
            call("COALESCE", vec![column(Z), lit(Lit::Null)]),
            // One of its branches.
            call("IFF", vec![one(), column(Z), text("a")]),
        ] {
            assert!(!accepted(&defaulted(default.clone())), "{default:?}");
        }
    }

    #[test]
    fn a_default_of_which_nothing_is_shown_settles_a_coalesce() {
        let _folding = crate::ir::normalize::default_folding();
        for default in [
            // A function of values that are not NULL may still return NULL,
            // and is not shown to.
            call("UPPER", vec![text("a")]),
            call("TO_DATE", vec![text("9999-12-31")]),
            unknown_call(vec![column(Z)]),
            call("NULLIF", vec![column(Z), one()]),
            // A window function reads other rows.
            call("LAG", vec![column(Z)]),
            ScalarExpr::BinOp {
                op: BinOpKind::Add,
                left: Box::new(column(Z)),
                right: Box::new(one()),
                span: NOWHERE,
            },
        ] {
            assert!(accepted(&defaulted(default.clone())), "{default:?}");
        }
    }

    #[test]
    fn a_date_part_argument_is_no_column_that_can_be_null() {
        let _folding = crate::ir::normalize::default_folding();
        // `DATEADD(day, -1, CURRENT_DATE)`: the part is no value.
        let dateadd = |date: ScalarExpr| {
            let ScalarExpr::FuncCall {
                func,
                args,
                named_args,
                distinct,
                span,
                ..
            } = call("DATEADD", vec![one(), date])
            else {
                unreachable!("call builds a call");
            };
            ScalarExpr::FuncCall {
                func,
                args,
                named_args,
                distinct,
                non_values: vec![crate::ir::scalar::NonValueArg {
                    position: 0,
                    value: crate::ir::scalar::NonValue::Unit(crate::ast::DatePart::Day),
                }],
                span,
            }
        };
        assert!(accepted(&defaulted(dateadd(call("CURRENT_DATE", vec![])))));
        // With a column for the date it is NULL where the column is.
        assert!(!accepted(&defaulted(dateadd(column(Z)))));
    }

    #[test]
    fn an_iff_is_refused_where_a_branch_can_visibly_be_null() {
        let _folding = crate::ir::normalize::default_folding();
        let upper = || call("UPPER", vec![text("b")]);
        assert!(accepted(&call("IFF", vec![column(Y), text("a"), upper()])));
        assert!(accepted(&call("NVL2", vec![column(Y), one(), one()])));
        assert!(!accepted(&call("IFF", vec![one(), column(Y), one()])));
        let null_branch = call("IFF", vec![one(), text("a"), lit(Lit::Null)]);
        assert!(!accepted(&null_branch));
    }

    #[test]
    fn a_call_that_is_null_for_a_null_argument_is_refused_alone() {
        let _folding = crate::ir::normalize::default_folding();
        assert!(!accepted(&call("UPPER", vec![text("a")])));
        assert!(!accepted(&call("CONCAT", vec![text("a"), text("b")])));
        assert!(!accepted(&call("LAG", vec![one()])));
        assert!(!accepted(&call("NULLIF", vec![text("a"), text("b")])));
        assert!(!accepted(&unknown_call(vec![one()])));
    }

    #[test]
    fn a_subquerys_first_column_is_the_one_at_its_first_position() {
        let _folding = crate::ir::normalize::default_folding();
        for (src, first) in [
            ("SELECT email FROM users", Some("email")),
            ("SELECT email, * FROM users", Some("email")),
            ("SELECT *, upper(email) AS u FROM users", None),
            ("SELECT * FROM users", None),
        ] {
            let tokens = crate::lexer::tokenize(src);
            let script = crate::parser::parse_script(src, &tokens.tokens).expect("parse");
            let functions = FunctionCatalog::for_dialect(CatalogDialect::Default);
            let (plan, _, bindings, _) = crate::ir::lower_query_full_with_bindings(
                &script.stmts[0],
                src,
                crate::ir::StrictMode::Permissive,
                &functions,
                &crate::ir::SessionContext::default(),
                None,
            )
            .expect("lower");
            let (column, _) = subquery_column_and_table_from_plan(&plan, &bindings);
            assert_eq!(column.map(|c| c.name).as_deref(), first, "{src}");
        }
    }
}
