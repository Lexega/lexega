// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Structural query methods on `RelPlan`.
//!
//! These are pure functions of plan shape. Every per-statement fact
//! that can be answered by walking the plan tree lives here as an
//! `impl RelPlan` method — `some_branch_has_where`, `has_distinct`,
//! `has_implicit_cross_join`, etc. — instead of as a stored field:
//! `RelPlan` is the source of truth.
//!
//! # Scope: immediate vs anywhere
//!
//! - **Immediate** — only the current statement's outermost scope.
//!   Stops at scope boundaries: subqueries reached via
//!   `ScalarExpr::Exists` / `ScalarSubquery` / `QuantifiedCmp`,
//!   `WithScope.ctes[*].body` CTE bodies, and `DerivedTable.input`
//!   derived-table bodies. Examples: `some_branch_has_where` (a WHERE
//!   of the SELECT body or of a set operation's branch),
//!   `has_implicit_cross_join` (a top-level comma join).
//!
//! - **Anywhere** — full recursive walk including subqueries / CTE
//!   bodies / derived tables. Examples: `has_sample`,
//!   `tables_read`.
//!
//! # Implementation
//!
//! Both walks reuse `super::visitor::walk_rel_plan` (the canonical
//! exhaustive walker). The "anywhere" walk uses default visitor
//! behaviour: subqueries are entered via the default `visit_subquery`,
//! CTE bindings and derived-table bodies via `walk_rel_plan` default
//! arms. The "immediate" walk overrides `visit_subquery` to no-op and
//! overrides `visit_rel_plan` to skip CTE binding bodies and
//! derived-table bodies while continuing to walk all other arms.
//!
//! Every match on [`RelPlan`] / [`FilterKind`] / [`JoinKind`] inherits
//! the visitor's exhaustive arms — no `_ =>` arms in this file either.
#![allow(dead_code)]

use std::collections::HashSet;

use super::column::{BindingTable, ColumnId};
use super::plan::{
    CurrentOf, DmlTop, FilterKind, GroupingSpec, IndexHint, InsertPlacement, InsertSource,
    JoinKind, LimitKind, RelPlan, ResolvedModel, ScanTableHint, SetOpKind,
};
use super::predicate_atom::{Claim, Parts};
use super::scalar::{Lit, LogicalOp, ScalarExpr, ScopeId};
use super::visitor::{walk_rel_plan, RelPlanVisitor};
use crate::ast::NodeId;
use crate::context::node_metadata::{IdentKey, TableRef};

// ────────────────────────────────────────────────────────────────────────
// Public methods on RelPlan
// ────────────────────────────────────────────────────────────────────────

/// Onto `out`, the filters of the relations `plan`, a block's operators
/// over its FROM, reads whose rows reach the block
/// ([`RelPlan::feeding_filters`]), `ctes` the CTEs in scope, innermost last.
fn block_inputs<'a>(
    plan: &'a RelPlan,
    ctes: &mut Vec<&'a [super::plan::CteBinding]>,
    out: &mut Vec<(&'a ScalarExpr, &'a RelPlan)>,
) {
    match plan {
        RelPlan::WithScope {
            ctes: bound, body, ..
        } => {
            ctes.push(bound);
            block_inputs(body, ctes, out);
            ctes.pop();
        }
        RelPlan::Project { input, .. }
        | RelPlan::Filter { input, .. }
        | RelPlan::Aggregate { input, .. }
        | RelPlan::Window { input, .. }
        | RelPlan::Sort { input, .. }
        | RelPlan::Limit { input, .. } => block_inputs(input, ctes, out),
        RelPlan::CreateAsQuery {
            body: Some(body), ..
        } => block_inputs(body, ctes, out),
        RelPlan::Join {
            left, right, kind, ..
        } => {
            // The sides whose rows reach the block unpadded.
            let (left_reaches, right_reaches) = match kind {
                JoinKind::Inner | JoinKind::Cross | JoinKind::Asof => (true, true),
                JoinKind::LeftOuter | JoinKind::LeftSemi | JoinKind::LeftAnti => (true, false),
                JoinKind::RightOuter | JoinKind::RightSemi | JoinKind::RightAnti => (false, true),
                JoinKind::FullOuter => (false, false),
            };
            if left_reaches {
                block_inputs(left, ctes, out);
            }
            if right_reaches {
                block_inputs(right, ctes, out);
            }
        }
        RelPlan::CteRef { name, .. } => {
            let body = ctes
                .iter()
                .rev()
                .flat_map(|bound| bound.iter())
                .find(|cte| &cte.name == name)
                .map(|cte| &cte.body);
            // A recursive CTE's rows come from its rounds, which a filter
            // moved into it would not commute with.
            match body {
                Some(super::plan::CteBody::NonRecursive(body)) => filter_view(body, ctes, out),
                Some(super::plan::CteBody::Recursive { .. }) | None => {}
            }
        }
        RelPlan::DerivedTable { input, .. } => filter_view(input, ctes, out),
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::Explain { .. }
        | RelPlan::CreateAsQuery { body: None, .. }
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
}

/// Onto `out`, the WHERE filters of `body`, a CTE's or derived table's,
/// where it only filters, projects or sorts its input, and those of the
/// relations that input reads ([`block_inputs`]); nothing where an
/// aggregate, a window, a row cap, a QUALIFY or HAVING, a filter that
/// reads items computed for it, or anything else stands between, which a
/// filter moved into the body would not commute with.
fn filter_view<'a>(
    body: &'a RelPlan,
    ctes: &mut Vec<&'a [super::plan::CteBinding]>,
    out: &mut Vec<(&'a ScalarExpr, &'a RelPlan)>,
) {
    let mut wheres = Vec::new();
    let mut node = body;
    loop {
        match node {
            RelPlan::Project { input, .. } | RelPlan::Sort { input, .. } => node = input,
            RelPlan::Filter {
                predicate,
                kind,
                computed,
                input,
                ..
            } => match kind {
                FilterKind::Where if computed.is_empty() => {
                    wheres.push((predicate, node));
                    node = input;
                }
                FilterKind::Where | FilterKind::Qualify | FilterKind::Having => return,
            },
            RelPlan::Scan { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::Join { .. } => {
                out.extend(wheres);
                block_inputs(node, ctes, out);
                return;
            }
            RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Limit { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::Values { .. }
            | RelPlan::SetOp { .. }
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
            | RelPlan::Opaque { .. } => return,
        }
    }
}

impl RelPlan {
    // ── Boolean structural queries ────────────────────────────────

    /// The WHERE filters the rows of the outermost block pass before they
    /// reach it, beyond the block's own: those of each CTE or derived
    /// table the block's FROM reads on a side no outer join pads and no
    /// semi or anti join only tests, whose body only filters, projects or
    /// sorts its input (`WITH paid AS (SELECT … FROM orders WHERE paid)`),
    /// each with the filter node that holds it. A filter moved from the
    /// block's WHERE into such a body filters the same rows. None for a set
    /// operation, an `INSERT`, `UPDATE`, `DELETE` or `MERGE`.
    pub fn feeding_filters(&self) -> Vec<(&ScalarExpr, &RelPlan)> {
        let mut out = Vec::new();
        let mut ctes = Vec::new();
        block_inputs(self, &mut ctes, &mut out);
        out
    }

    /// Whether a `WHERE` filters the rows the query reads, as
    /// [`DerivedFacts::has_where`](super::derived_facts::DerivedFacts::has_where)
    /// states of a statement.
    pub fn has_where(&self) -> bool {
        let blocks = self.reading_blocks();
        !blocks.is_empty() && blocks.iter().all(|block| !block.filters.is_empty())
    }

    /// The blocks whose rows the query gives, each with every `WHERE` its
    /// rows pass: one, or, of a set operation, each branch that reads a
    /// source. One that reads none gives values the query writes.
    pub fn reading_blocks(&self) -> Vec<ReadingBlock<'_>> {
        let mut blocks = Vec::new();
        collect_blocks(self, &[], &[], &mut blocks);
        if blocks.len() > 1 {
            blocks.retain(|block| block.reads);
        }
        blocks
    }

    /// Whether this node gives rows of its own to the block that reads it,
    /// beside values the query writes.
    fn is_a_source(&self) -> bool {
        match self {
            RelPlan::Scan { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Insert { .. }
            | RelPlan::Update { .. }
            | RelPlan::Delete { .. }
            | RelPlan::Merge { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            // What it reads is not known.
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => true,
            RelPlan::Values { .. }
            // Each reads its input.
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::Explain { .. } => false,
        }
    }

    /// Whether this is a row of values of no source, as a condition a
    /// statement tests is, that queries of their own read tables for, each
    /// with a `WHERE`.
    pub fn values_read_filtered(&self) -> bool {
        let RelPlan::Values { rows, .. } = self else {
            return false;
        };
        let mut held = HeldQueries(Vec::new());
        for value in rows.iter().flatten() {
            held.visit_scalar_expr(value);
        }
        // A CTE's own rows are found where it is defined.
        let stored = |node: &RelPlan| match node.relation_read() {
            Some(RelationRead::Table(_) | RelationRead::Model(_)) => true,
            Some(RelationRead::Cte(_)) | None => false,
        };
        let reads = |plan: &RelPlan| any_anywhere(plan, stored);
        let mut reading = held.0.into_iter().filter(|plan| reads(plan)).peekable();
        reading.peek().is_some() && reading.all(RelPlan::has_where)
    }

    /// True iff a `WHERE`-shaped predicate is present somewhere in the
    /// immediate scope, in any branch of a set operation:
    ///
    /// - SELECT-shape: a [`RelPlan::Filter`] with
    ///   [`FilterKind::Where`]. A set operation answers true when some
    ///   branch has one: some row a branch reads may be missing from
    ///   its rows. Whether *every* branch has one, the statement's
    ///   `has_where` fact, is
    ///   [`DerivedFacts::has_where`](super::derived_facts::DerivedFacts::has_where).
    /// - UPDATE / DELETE: the variant's `predicate: Option<ScalarExpr>`
    ///   field is `Some`.
    /// - MERGE: always `true`. MERGE's `ON` clause is mandatory and
    ///   bounds the operation (only matched / unmatched rows are
    ///   touched) — "blast-radius-bounding" predicates count as
    ///   WHERE for the
    ///   `DML-WRITE-UNBOUNDED` rule. Tautology detection on the ON
    ///   clause is handled separately via `has_tautology_where`.
    ///
    /// For INSERT, the source query's WHERE is reachable because the
    /// immediate walker descends into `InsertSource::Query` (no scope
    /// boundary). The `Insert` arm itself returns `false`; any
    /// `Filter::Where` inside the source plan is found by the
    /// recursive walk.
    ///
    /// Does NOT recurse into subqueries, CTE bodies, or
    /// derived-table bodies — those have their own scopes.
    pub fn some_branch_has_where(&self) -> bool {
        any_immediate(self, RelPlan::states_where)
    }

    /// Whether this node itself is a WHERE-shaped predicate.
    fn states_where(&self) -> bool {
        self.where_stated().is_some()
    }

    /// The WHERE-shaped predicate this node itself is.
    fn where_stated(&self) -> Option<&ScalarExpr> {
        match self {
            RelPlan::Filter {
                kind, predicate, ..
            } => match kind {
                FilterKind::Where => Some(predicate),
                FilterKind::Having | FilterKind::Qualify => None,
            },
            // DML predicate-as-WHERE.
            RelPlan::Update { predicate, .. } | RelPlan::Delete { predicate, .. } => {
                predicate.as_ref()
            }
            // MERGE: ON clause bounds the operation.
            RelPlan::Merge { on, .. } => Some(on),
            // Sources: no WHERE.
            RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. } => None,
            // Other unary / binary / wrapper variants: walker continues
            // into their inputs via `for_each_immediate`; the variant
            // itself contributes no WHERE.
            RelPlan::Project { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Insert { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => None,
        }
    }

    /// True iff a [`RelPlan::Filter`] with [`FilterKind::Qualify`] is
    /// present in the immediate scope.
    pub fn has_qualify(&self) -> bool {
        any_immediate(self, |p| {
            matches!(
                p,
                RelPlan::Filter {
                    kind: FilterKind::Qualify,
                    ..
                }
            )
        })
    }

    /// True iff the immediate scope's outermost [`RelPlan::Project`]
    /// has `distinct: true`. Walks through Sort / Limit / Filter /
    /// Window wrappers that can sit above the top Project.
    pub fn has_distinct(&self) -> bool {
        let mut cursor = self;
        loop {
            match cursor {
                RelPlan::Project { distinct, .. } => return *distinct,
                RelPlan::Sort { input, .. }
                | RelPlan::Limit { input, .. }
                | RelPlan::Filter { input, .. }
                | RelPlan::Window { input, .. } => {
                    cursor = input;
                }
                RelPlan::Explain { body, .. } | RelPlan::WithScope { body, .. } => {
                    cursor = body;
                }
                RelPlan::Aggregate { .. }
                | RelPlan::Join { .. }
                | RelPlan::SetOp { .. }
                | RelPlan::CreateAsQuery { .. }
                | RelPlan::CreateTableForm { .. }
                | RelPlan::Unnest { .. }
                | RelPlan::Pivot { .. }
                | RelPlan::Unpivot { .. }
                | RelPlan::TableSample { .. }
                | RelPlan::InvalidInput { .. }
                | RelPlan::ParseRecovery { .. }
                | RelPlan::Opaque { .. }
                | RelPlan::Values { .. }
                | RelPlan::CteRef { .. }
                | RelPlan::ModelRef { .. }
                | RelPlan::TableFunction { .. }
                | RelPlan::Lockstep { .. }
                | RelPlan::Insert { .. }
                | RelPlan::Update { .. }
                | RelPlan::Delete { .. }
                | RelPlan::Merge { .. }
                | RelPlan::MultiInsert { .. }
                | RelPlan::Scan { .. }
                | RelPlan::MatchRecognize { .. }
                | RelPlan::ConnectBy { .. }
                | RelPlan::DerivedTable { .. } => return false,
            }
        }
    }

    /// True iff a `Scan` with a sample modifier or a `TableSample`
    /// node appears anywhere in the plan tree.
    pub fn has_sample(&self) -> bool {
        any_anywhere(self, |p| match p {
            RelPlan::TableSample { .. } => true,
            RelPlan::Scan { modifier, .. } => modifier.sample.is_some(),
            RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Insert { .. }
            | RelPlan::Update { .. }
            | RelPlan::Delete { .. }
            | RelPlan::Merge { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::WithScope { .. } => false,
        })
    }

    /// True iff a [`RelPlan::Limit`] node is present in the immediate
    /// scope. Walks through Sort / Filter / Window wrappers that can
    /// sit above the top Limit: the outer query's own
    /// LIMIT, not LIMIT inside subqueries / CTE bodies.
    pub fn has_limit(&self) -> bool {
        any_immediate(self, |p| matches!(p, RelPlan::Limit { .. }))
    }

    /// True iff a comma of the immediate scope's FROM list pairs every row
    /// before it with every row after it.
    pub fn has_implicit_cross_join(&self) -> bool {
        any_immediate(self, |plan| match plan {
            RelPlan::Join {
                kind,
                origin,
                left,
                right,
                ..
            } => crate::ir::correlation::is_comma_product(*kind, *origin, left, right),
            RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::TableSample { .. }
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
            | RelPlan::Opaque { .. } => false,
        })
    }
}

/// One step between a query and the one table each of its rows is a row
/// of ([`RelPlan::one_table_steps`]), outermost first.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RowStep<'p> {
    /// A `WHERE` keeps the rows its predicate passes.
    Where(&'p ScalarExpr),
    /// A row cap (`LIMIT`, `TOP`, `FETCH`, `OFFSET`): at most `count` rows,
    /// or that percentage of them under `percent`, after skipping those an
    /// `OFFSET` names. No `count` where only an `OFFSET` is written.
    Limit {
        count: Option<&'p ScalarExpr>,
        percent: bool,
    },
    /// The rows are those of the CTE `name` of `scope`, a query the caller
    /// resolves.
    Cte { name: &'p IdentKey, scope: ScopeId },
    /// The rows are this table's.
    Table(&'p TableRef),
}

/// Whether a lateral right side yields a row for each row to its left, by
/// its shape alone ([`RelPlan::row_yield`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowYield {
    /// It yields a row for every row to its left: `VALUES`, a select with
    /// no `FROM`, an aggregate with no grouping and no `HAVING`; or what
    /// can drop its rows reads no row to its left, so it keeps a row for
    /// every one of them or for none.
    AtLeastOne,
    /// It can yield none for some rows to its left and not for others: a
    /// filter, a join condition or a cap that reads the row to its left
    /// and is not always true. A cap of no rows, which yields none for
    /// any, is one too.
    MayBeNone,
    /// Neither is shown: the rows of a table or a table function.
    Undecided,
}

impl RowYield {
    /// The yield of a product of queries yielding `self` and `other`.
    fn product(self, other: RowYield) -> RowYield {
        match (self, other) {
            (RowYield::MayBeNone, _) | (_, RowYield::MayBeNone) => RowYield::MayBeNone,
            (RowYield::AtLeastOne, RowYield::AtLeastOne) => RowYield::AtLeastOne,
            (RowYield::Undecided, _) | (_, RowYield::Undecided) => RowYield::Undecided,
        }
    }

    /// The yield of a union of queries yielding `self` and `other`.
    fn union(self, other: RowYield) -> RowYield {
        match (self, other) {
            (RowYield::AtLeastOne, _) | (_, RowYield::AtLeastOne) => RowYield::AtLeastOne,
            (RowYield::MayBeNone, RowYield::MayBeNone) => RowYield::MayBeNone,
            (RowYield::Undecided, _) | (_, RowYield::Undecided) => RowYield::Undecided,
        }
    }

    /// The yield of `self` where something that reads no row to the left
    /// may drop every row: it stays none for some rows only where it was.
    fn or_none(self) -> RowYield {
        self.product(RowYield::Undecided)
    }
}

/// The rows to the left of a lateral right side: the columns its nodes
/// introduce and its sources, by which a read of them is known.
pub(crate) struct LeftRows<'p> {
    columns: std::collections::HashSet<super::column::ColumnId>,
    sources: std::collections::HashSet<NodeId>,
    /// Every condition counts as reading these rows, so none is taken to
    /// keep a row for each of them or for none.
    read_by_all: bool,
    bindings: &'p BindingTable,
}

impl<'p> LeftRows<'p> {
    /// The rows of `left`, the left side of a join.
    pub(crate) fn of(left: &RelPlan, bindings: &'p BindingTable) -> Self {
        Self {
            columns: super::correlation::produced_columns(left),
            sources: super::correlation::source_nodes(left),
            read_by_all: false,
            bindings,
        }
    }

    /// Rows whose columns are not known, any condition taken to read them.
    fn unknown(bindings: &'p BindingTable) -> Self {
        Self {
            columns: std::collections::HashSet::new(),
            sources: std::collections::HashSet::new(),
            read_by_all: true,
            bindings,
        }
    }

    /// The rows of `join`, a join one of whose sides, `side`, has these
    /// rows: these, and those its other side and its condition introduce.
    pub(crate) fn joined(mut self, join: &RelPlan, side: &RelPlan) -> Self {
        self.columns
            .extend(super::correlation::produced_columns_except(join, side));
        if let RelPlan::Join { left, right, .. } = join {
            let other = match std::ptr::eq(left.as_ref(), side) {
                true => right,
                false => left,
            };
            self.sources.extend(super::correlation::source_nodes(other));
        }
        self
    }

    /// Whether `column` is a column of these rows: one a node of them
    /// introduces, a column of one of their sources, or an outer
    /// reference to either.
    pub(crate) fn holds(&self, column: super::column::ColumnId) -> bool {
        use super::column::ColumnOrigin;
        if self.columns.contains(&column) {
            return true;
        }
        match self.bindings.get(column).map(|binding| &binding.origin) {
            Some(ColumnOrigin::Table { table_node, .. }) => self.sources.contains(table_node),
            Some(ColumnOrigin::OuterRef { outer_column, .. }) => {
                self.columns.contains(outer_column)
            }
            Some(
                ColumnOrigin::Computed { .. }
                | ColumnOrigin::Merged { .. }
                | ColumnOrigin::SetOp { .. }
                | ColumnOrigin::RecursiveRef { .. }
                | ColumnOrigin::Unattributed { .. }
                | ColumnOrigin::Variable { .. },
            )
            | None => false,
        }
    }

    /// Whether `expr`, its subqueries included, reads these rows.
    fn read_by(&self, expr: &ScalarExpr) -> bool {
        self.read_by_all
            || super::correlation::expr_referenced_columns(expr)
                .into_iter()
                .any(|column| self.holds(column))
    }

    /// Whether `plan`, at any depth, reads these rows.
    fn read_in(&self, plan: &RelPlan) -> bool {
        self.read_by_all
            || super::correlation::plan_referenced_columns(plan)
                .into_iter()
                .any(|column| self.holds(column))
    }
}

/// Whether the `ON` condition `on` of the join of `left` and `right` holds a
/// condition on the rows of one table alone, beside those that tie two: a
/// conjunct that reads one column, or columns of one item of the join and of
/// nothing else, no other table of the same side and no query around it.
pub(crate) fn conditions_one_table(on: &ScalarExpr, left: &RelPlan, right: &RelPlan) -> bool {
    let conjuncts = match Claim::of(on).parts() {
        Parts::Joined(LogicalOp::And, claims) => claims,
        Parts::Joined(LogicalOp::Or, _) => vec![Claim::of(on)],
        Parts::One(claim) => vec![claim],
    };
    // Read only for a conjunct of several columns.
    let mut items: Option<Vec<HashSet<ColumnId>>> = None;
    conjuncts.iter().any(|claim| {
        let mut reads = HashSet::new();
        super::correlation::collect_reads(claim.expr, &mut reads);
        if reads.len() < 2 {
            return reads.len() == 1 && !claim.compares_one_value();
        }
        let items = items.get_or_insert_with(|| {
            let joined = left.joined_items().into_iter().chain(right.joined_items());
            let columns = |item: &RelPlan| item.output_schema().into_iter().collect();
            joined.map(columns).collect()
        });
        items.iter().any(|columns| reads.is_subset(columns))
    })
}

/// Which rows a write reaches ([`RelPlan::write`]).
pub(crate) enum WrittenRows<'p> {
    /// Those its source gives or matches: no list joins the table it writes.
    /// `placements` says of each table it inserts into how the source's
    /// columns are matched to the table's; empty where it gives none.
    OfItsSource { placements: Vec<InsertPlacement> },
    /// Rows its table holds: `targets`, one per table written, is the
    /// source among those of `from` whose rows it writes, `None` where the
    /// table stands beside the list.
    Held {
        from: Option<&'p RelPlan>,
        targets: Vec<Option<NodeId>>,
        current_of: Option<CurrentOf>,
    },
}

/// A write of a table's rows, by what every kind says of them.
pub(crate) struct Write<'p> {
    pub rows: WrittenRows<'p>,
    pub top: Option<&'p DmlTop>,
}

/// A relation a node reads by name ([`RelPlan::relation_read`]).
pub enum RelationRead<'p> {
    /// A table or a view.
    Table(&'p TableRef),
    Cte(&'p IdentKey),
    /// A dbt model.
    Model(&'p ResolvedModel),
}

impl RelationRead<'_> {
    /// The relation as a table is named.
    pub fn named(&self) -> TableRef {
        match self {
            Self::Table(table) => (*table).clone(),
            Self::Cte(name) => TableRef::new(name.as_str().to_string()),
            Self::Model(model) => TableRef::new(model.name.clone()),
        }
    }
}

/// The hints a node gives on the table it reads or writes.
pub(crate) struct HintedTable<'p> {
    pub table: &'p TableRef,
    /// T-SQL `WITH (…)`.
    pub table_hints: &'p [ScanTableHint],
    /// MySQL `USE | FORCE | IGNORE INDEX (…)`.
    pub index_hints: &'p [IndexHint],
}

impl RelPlan {
    /// The `RETURNING` or `OUTPUT` list this node writes rows with. An
    /// `INSERT ALL` has none.
    pub(crate) fn returning(&self) -> Option<&super::plan::Returning> {
        match self {
            RelPlan::Insert { returning, .. }
            | RelPlan::Update { returning, .. }
            | RelPlan::Delete { returning, .. }
            | RelPlan::Merge { returning, .. } => returning.as_ref(),
            RelPlan::MultiInsert { .. }
            | RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::DerivedTable { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => None,
        }
    }

    /// The write this node is; `None` for a node that writes no rows, or
    /// makes the table it fills.
    pub(crate) fn write(&self) -> Option<Write<'_>> {
        match self {
            RelPlan::Update {
                from,
                target_node,
                target_row,
                assignments,
                current_of,
                top,
                ..
            } => {
                let mut targets = Vec::new();
                for assignment in assignments {
                    let row = match assignment.written_node == *target_node {
                        true => *target_row,
                        false => Some(assignment.written_node),
                    };
                    if !targets.contains(&row) {
                        targets.push(row);
                    }
                }
                Some(Write {
                    rows: WrittenRows::Held {
                        from: from.as_deref(),
                        targets,
                        current_of: *current_of,
                    },
                    top: top.as_ref(),
                })
            }
            RelPlan::Delete {
                using,
                target_row,
                deleted_sources,
                current_of,
                top,
                ..
            } => Some(Write {
                rows: WrittenRows::Held {
                    from: using.as_deref(),
                    targets: std::iter::once(*target_row)
                        .chain(deleted_sources.iter().map(|node| Some(*node)))
                        .collect(),
                    current_of: *current_of,
                },
                top: top.as_ref(),
            }),
            RelPlan::Insert {
                source,
                placement,
                top,
                ..
            } => Some(Write {
                rows: WrittenRows::OfItsSource {
                    placements: match source {
                        InsertSource::DefaultValues => Vec::new(),
                        // The statement names the columns the client sends.
                        InsertSource::FromClient => vec![InsertPlacement::Listed],
                        InsertSource::Values(_) | InsertSource::Query(_) => vec![*placement],
                    },
                },
                top: top.as_ref(),
            }),
            // Its branches say how each places its columns.
            RelPlan::Merge { top, .. } => Some(Write {
                rows: WrittenRows::OfItsSource {
                    placements: Vec::new(),
                },
                top: top.as_ref(),
            }),
            RelPlan::MultiInsert {
                unconditional_clauses,
                when_clauses,
                else_clauses,
                ..
            } => Some(Write {
                rows: WrittenRows::OfItsSource {
                    placements: unconditional_clauses
                        .iter()
                        .chain(when_clauses.iter().flat_map(|when| &when.targets))
                        .chain(else_clauses)
                        .map(|into| into.placement)
                        .collect(),
                },
                top: None,
            }),
            RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::DerivedTable { .. }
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
            | RelPlan::Opaque { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::Explain { .. } => None,
        }
    }

    /// The relation this node itself reads by name; `None` for a node that
    /// reads its inputs' rows, a function's or values written out.
    pub fn relation_read(&self) -> Option<RelationRead<'_>> {
        match self {
            RelPlan::Scan { table, .. } => Some(RelationRead::Table(table)),
            RelPlan::CteRef { name, .. } => Some(RelationRead::Cte(name)),
            RelPlan::ModelRef { model, .. } => Some(RelationRead::Model(model)),
            RelPlan::Values { .. }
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
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::DerivedTable { .. }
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
            | RelPlan::Opaque { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::Explain { .. } => None,
        }
    }

    /// The hints this node itself gives on a table; `None` for a node that
    /// can give none.
    pub(crate) fn hinted_table(&self) -> Option<HintedTable<'_>> {
        match self {
            RelPlan::Scan {
                table, modifier, ..
            } => Some(HintedTable {
                table,
                table_hints: &modifier.table_hints,
                index_hints: &modifier.index_hints,
            }),
            RelPlan::Insert {
                target,
                target_hints,
                ..
            }
            | RelPlan::Update {
                target,
                target_hints,
                ..
            }
            | RelPlan::Delete {
                target,
                target_hints,
                ..
            }
            | RelPlan::Merge {
                target,
                target_hints,
                ..
            } => Some(HintedTable {
                table: target,
                table_hints: &target_hints.table,
                index_hints: &target_hints.index,
            }),
            RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::DerivedTable { .. }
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
            | RelPlan::Opaque { .. }
            | RelPlan::WithScope { .. }
            | RelPlan::Explain { .. } => None,
        }
    }

    /// The hints on a table this plan gives, at any depth, in the order the
    /// plan is walked.
    pub(crate) fn hinted_tables(&self) -> Vec<HintedTable<'_>> {
        struct Hinted<'p>(Vec<HintedTable<'p>>);
        impl<'p> super::visitor::RelPlanVisitor<'p> for Hinted<'p> {
            fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
                self.0.extend(plan.hinted_table());
                super::visitor::walk_rel_plan(self, plan);
            }
        }
        let mut hinted = Hinted(Vec::new());
        super::visitor::RelPlanVisitor::visit_rel_plan(&mut hinted, self);
        hinted.0
    }

    /// The statement this plan states inside its `WITH`; this plan where it has
    /// none.
    pub(crate) fn inside_with(&self) -> &RelPlan {
        let mut statement = self;
        while let RelPlan::WithScope { body, .. } = statement {
            statement = body;
        }
        statement
    }

    /// The statement this plan states, inside its `WITH` and its `EXPLAIN`;
    /// this plan where it has neither.
    pub(crate) fn wrapped_statement(&self) -> &RelPlan {
        let mut statement = self;
        loop {
            statement = match statement {
                RelPlan::WithScope { body, .. } | RelPlan::Explain { body, .. } => body,
                RelPlan::Scan { .. }
                | RelPlan::Values { .. }
                | RelPlan::CteRef { .. }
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
                | RelPlan::CreateAsQuery { .. }
                | RelPlan::CreateTableForm { .. }
                | RelPlan::DerivedTable { .. }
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
                | RelPlan::Opaque { .. } => return statement,
            }
        }
    }

    /// The value of a query that reads nothing and gives one row of one
    /// column: `SELECT x` with no `FROM`.
    pub(crate) fn one_value(&self) -> Option<&ScalarExpr> {
        let RelPlan::Project { input, items, .. } = self else {
            return None;
        };
        let RelPlan::Values { rows, columns, .. } = input.as_ref() else {
            return None;
        };
        let reads_nothing =
            columns.is_empty() && matches!(rows.as_slice(), [row] if row.is_empty());
        match items.as_slice() {
            [super::plan::ProjectItem::Expr(item)] if reads_nothing => Some(&item.expr),
            [] | [_] | [_, _, ..] => None,
        }
    }

    /// Whether this query gives a row whatever its tables hold, by its
    /// shape: `SELECT 1`, an aggregate with no grouping and no `HAVING`.
    pub(crate) fn always_gives_a_row(&self, source: &str, bindings: &BindingTable) -> bool {
        self.row_yield(&LeftRows::unknown(bindings), source, bindings) == RowYield::AtLeastOne
    }

    /// Whether this query, the right side of a join read once for each row
    /// of `left`, yields a row for each, by its shape: a filter, a join
    /// condition or a cap drops a row to the left only where it reads that
    /// row and is not judged always true, by its shape alone, against
    /// `source` and `bindings`. One that reads no row to the left keeps
    /// every row to the left or none. Serves a lateral right side (`CROSS
    /// APPLY`, `LATERAL`), and a derived table that reads nothing to its
    /// left, alike.
    pub(crate) fn row_yield(
        &self,
        left: &LeftRows<'_>,
        source: &str,
        bindings: &BindingTable,
    ) -> RowYield {
        let filters = |predicate: &ScalarExpr| {
            !super::always_true::is_always_true(predicate, source, None, bindings, None)
        };
        // A predicate drops a row to the left where it reads it.
        let drops = |predicate: &ScalarExpr| filters(predicate) && left.read_by(predicate);
        match self {
            RelPlan::Values { rows, .. } => match rows.is_empty() {
                true => RowYield::MayBeNone,
                false => RowYield::AtLeastOne,
            },
            RelPlan::Project { input, .. }
            | RelPlan::Sort { input, .. }
            | RelPlan::Window { input, .. }
            | RelPlan::DerivedTable { input, .. } => input.row_yield(left, source, bindings),
            RelPlan::WithScope { body, .. } => body.row_yield(left, source, bindings),
            RelPlan::Filter {
                input, predicate, ..
            } => match drops(predicate) {
                true => RowYield::MayBeNone,
                false => input.row_yield(left, source, bindings),
            },
            RelPlan::Limit {
                input,
                limit,
                offset,
                ..
            } => {
                let input = input.row_yield(left, source, bindings);
                let skips = offset.as_ref().filter(|offset| !is_zero(offset));
                match (limit.as_ref(), skips) {
                    // A cap of no rows yields none for any row.
                    (Some(count), _) if is_zero(count) => RowYield::MayBeNone,
                    (count, skips)
                        if count
                            .into_iter()
                            .chain(skips)
                            .any(|bound| !is_literal(bound) && left.read_by(bound)) =>
                    {
                        RowYield::MayBeNone
                    }
                    (_, Some(_)) => input.or_none(),
                    (Some(count), None) if !is_literal(count) => input.or_none(),
                    (Some(_) | None, None) => input,
                }
            }
            RelPlan::Aggregate {
                input,
                grouping,
                having,
                ..
            } => {
                let input = input.row_yield(left, source, bindings);
                // A `HAVING` judges groups whose rows vary with the row to
                // the left where its input may be none for some.
                if let Some(having) = having.as_ref().filter(|having| filters(having)) {
                    if left.read_by(having) {
                        return RowYield::MayBeNone;
                    }
                    match input {
                        RowYield::MayBeNone | RowYield::Undecided => return input,
                        RowYield::AtLeastOne => {}
                    }
                }
                match grouping {
                    // A grand total is a row over no rows.
                    GroupingSpec::None | GroupingSpec::Rollup(_) | GroupingSpec::Cube(_) => {
                        RowYield::AtLeastOne
                    }
                    GroupingSpec::Standard(_) | GroupingSpec::All { .. } => input,
                    // A set of no keys yields a row over no rows.
                    GroupingSpec::GroupingSets(_) => match input {
                        RowYield::AtLeastOne => RowYield::AtLeastOne,
                        RowYield::MayBeNone | RowYield::Undecided => RowYield::Undecided,
                    },
                }
            }
            RelPlan::Join {
                left: first,
                right: second,
                kind,
                on,
                match_condition,
                ..
            } => {
                // `USING` and `NATURAL` compare two columns of the right
                // side itself: they read no row to its left.
                let dropping = on.as_ref().or(match_condition.as_ref()).is_some_and(drops);
                let (first, second) = (
                    first.row_yield(left, source, bindings),
                    second.row_yield(left, source, bindings),
                );
                match kind {
                    JoinKind::Inner
                    | JoinKind::LeftSemi
                    | JoinKind::RightSemi
                    | JoinKind::LeftAnti
                    | JoinKind::RightAnti
                        if dropping =>
                    {
                        RowYield::MayBeNone
                    }
                    JoinKind::Inner
                    | JoinKind::LeftSemi
                    | JoinKind::RightSemi
                    | JoinKind::Cross => first.product(second),
                    JoinKind::LeftAnti => first.or_none(),
                    JoinKind::RightAnti => second.or_none(),
                    JoinKind::LeftOuter | JoinKind::Asof => first,
                    JoinKind::RightOuter => second,
                    JoinKind::FullOuter => first.union(second),
                }
            }
            RelPlan::SetOp { op, inputs, .. } => match op {
                SetOpKind::UnionAll | SetOpKind::UnionDistinct => inputs
                    .iter()
                    .map(|input| input.row_yield(left, source, bindings))
                    .reduce(RowYield::union)
                    .unwrap_or(RowYield::MayBeNone),
                // The rows compared vary with the row to the left where a
                // branch reads it.
                SetOpKind::IntersectAll
                | SetOpKind::IntersectDistinct
                | SetOpKind::ExceptAll
                | SetOpKind::ExceptDistinct => match left.read_in(self) {
                    true => RowYield::MayBeNone,
                    false => inputs
                        .first()
                        .map_or(RowYield::MayBeNone, |first| {
                            first.row_yield(left, source, bindings)
                        })
                        .or_none(),
                },
            },
            RelPlan::Scan { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. }
            | RelPlan::TableSample { .. }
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
            | RelPlan::Opaque { .. } => RowYield::Undecided,
        }
    }

    /// The FROM items this plan joins; itself where it is no join.
    pub(crate) fn joined_items(&self) -> Vec<&RelPlan> {
        if let RelPlan::Join { left, right, .. } = self {
            let mut items = left.joined_items();
            items.extend(right.joined_items());
            return items;
        }
        vec![self]
    }

    /// The source `node` among the FROM sources this plan joins.
    pub(crate) fn joined_source(&self, node: NodeId) -> Option<&RelPlan> {
        // A comma join carries its right item's id: look below it first.
        if let RelPlan::Join { left, right, .. } = self {
            return left
                .joined_source(node)
                .or_else(|| right.joined_source(node));
        }
        (self.node_id() == node).then_some(self)
    }

    /// The steps from this query to the one table each row it returns is
    /// one row of: through a `Project` without `DISTINCT`, a `WHERE`, a
    /// `Sort`, a `Limit`, a `Window` and a derived table, ending at a
    /// `Scan` or a CTE reference. `None` for a query of any other shape (a
    /// join, a set operation, an aggregate, a `QUALIFY`, `VALUES`), whose
    /// rows are no one table's.
    pub(crate) fn one_table_steps(&self) -> Option<Vec<RowStep<'_>>> {
        let mut steps = Vec::new();
        let mut plan = self;
        loop {
            match plan {
                RelPlan::Project {
                    input, distinct, ..
                } => {
                    if *distinct {
                        return None;
                    }
                    plan = input;
                }
                RelPlan::Filter {
                    input,
                    predicate,
                    kind,
                    ..
                } => match kind {
                    FilterKind::Where => {
                        steps.push(RowStep::Where(predicate));
                        plan = input;
                    }
                    FilterKind::Qualify | FilterKind::Having => return None,
                },
                // A window function adds a column to each row it keeps.
                RelPlan::Sort { input, .. }
                | RelPlan::DerivedTable { input, .. }
                | RelPlan::Window { input, .. } => plan = input,
                RelPlan::Limit {
                    input, limit, kind, ..
                } => {
                    steps.push(RowStep::Limit {
                        count: limit.as_ref(),
                        percent: match kind {
                            LimitKind::Rows => false,
                            LimitKind::Percent => true,
                        },
                    });
                    plan = input;
                }
                RelPlan::Scan { table, .. } => {
                    steps.push(RowStep::Table(table));
                    return Some(steps);
                }
                RelPlan::CteRef { name, scope, .. } => {
                    steps.push(RowStep::Cte {
                        name,
                        scope: *scope,
                    });
                    return Some(steps);
                }
                RelPlan::Values { .. }
                | RelPlan::ModelRef { .. }
                | RelPlan::Aggregate { .. }
                | RelPlan::Join { .. }
                | RelPlan::SetOp { .. }
                | RelPlan::Insert { .. }
                | RelPlan::Update { .. }
                | RelPlan::Delete { .. }
                | RelPlan::Merge { .. }
                | RelPlan::MultiInsert { .. }
                | RelPlan::Explain { .. }
                | RelPlan::CreateAsQuery { .. }
                | RelPlan::CreateTableForm { .. }
                | RelPlan::WithScope { .. }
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
                | RelPlan::Opaque { .. } => return None,
            }
        }
    }
}

/// Whether `expr` is a numeric literal.
fn is_literal(expr: &ScalarExpr) -> bool {
    matches!(
        expr,
        ScalarExpr::Lit {
            value: Lit::Integer(_) | Lit::Float(_),
            ..
        }
    )
}

/// Whether `expr` is a numeric literal of zero.
fn is_zero(expr: &ScalarExpr) -> bool {
    let ScalarExpr::Lit {
        value: Lit::Integer(text) | Lit::Float(text),
        ..
    } = expr
    else {
        return false;
    };
    text.parse::<f64>().is_ok_and(|count| count == 0.0)
}

// ────────────────────────────────────────────────────────────────────────
// Walk helpers — built on RelPlanVisitor
// ────────────────────────────────────────────────────────────────────────

/// Visitor that observes every plan node anywhere in the tree.
/// Default trait behaviour walks all subtrees including subqueries
/// inside scalars (via `visit_subquery`) and CTE bindings inside
/// `WithScope.ctes` (via `walk_rel_plan`'s WithScope arm).
struct AnywhereObserver<F: FnMut(&RelPlan)> {
    observe: F,
}

impl<'a, F: FnMut(&RelPlan)> RelPlanVisitor<'a> for AnywhereObserver<F> {
    fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
        (self.observe)(plan);
        walk_rel_plan(self, plan);
    }
}

/// Visit every plan node anywhere in the tree.
fn for_each_anywhere<F: FnMut(&RelPlan)>(plan: &RelPlan, observe: F) {
    let mut v = AnywhereObserver { observe };
    v.visit_rel_plan(plan);
}

/// Short-circuit `for_each_anywhere`. Returns `true` as soon as
/// `pred(node)` is true on any visited node.
fn any_anywhere<F: FnMut(&RelPlan) -> bool>(plan: &RelPlan, mut pred: F) -> bool {
    let mut found = false;
    for_each_anywhere(plan, |p| {
        if !found && pred(p) {
            found = true;
        }
    });
    found
}

/// A block whose rows a query gives ([`RelPlan::reading_blocks`]).
pub struct ReadingBlock<'a> {
    /// Each `WHERE` its rows pass, with the node that holds it: its own, those
    /// around the set operation it is a branch of, and those they pass on
    /// their way in ([`RelPlan::feeding_filters`]).
    pub filters: Vec<(&'a ScalarExpr, &'a RelPlan)>,
    reads: bool,
}

/// Onto `out`, the blocks whose rows `plan` gives, `ctes` the CTEs in scope,
/// innermost last, and `around` the filters its rows pass after it.
fn collect_blocks<'a>(
    plan: &'a RelPlan,
    ctes: &[&'a [super::plan::CteBinding]],
    around: &[(&'a ScalarExpr, &'a RelPlan)],
    out: &mut Vec<ReadingBlock<'a>>,
) {
    let mut filters = around.to_vec();
    let mut branches = Vec::new();
    let mut scope = ImmediateObserver {
        ctes: ctes.to_vec(),
        observe: |node: &'a RelPlan, ctes: &[&'a [super::plan::CteBinding]]| {
            // Under the operators that filter, sort or limit its rows, too.
            if let RelPlan::SetOp { inputs, .. } = node {
                branches.extend(inputs.iter().map(|branch| (branch, ctes.to_vec())));
                Below::Skipped
            } else {
                filters.extend(node.where_stated().map(|predicate| (predicate, node)));
                Below::Observed
            }
        },
    };
    scope.visit_rel_plan(plan);
    if branches.is_empty() {
        block_inputs(plan, &mut ctes.to_vec(), &mut filters);
        out.push(ReadingBlock {
            filters,
            reads: any_immediate(plan, RelPlan::is_a_source),
        });
        return;
    }
    for (branch, ctes) in branches {
        collect_blocks(branch, &ctes, &filters, out);
    }
}

/// Collects the queries values hold, and none those hold.
struct HeldQueries<'a>(Vec<&'a RelPlan>);

impl<'a> RelPlanVisitor<'a> for HeldQueries<'a> {
    fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
        self.0.push(plan);
    }
}

/// Visitor that observes every plan node in the immediate scope only.
/// Skips scope boundaries:
/// - `visit_subquery` is overridden to no-op (don't enter subqueries).
/// - `visit_rel_plan` is overridden to special-case `WithScope`
///   (skip CTE binding bodies, walk only the outer body) and
///   `DerivedTable` (skip the inner body entirely).
///
/// Each node is observed with the CTEs in scope there, innermost last.
struct ImmediateObserver<'a, F: FnMut(&'a RelPlan, &[&'a [super::plan::CteBinding]]) -> Below> {
    ctes: Vec<&'a [super::plan::CteBinding]>,
    observe: F,
}

/// Whether the nodes below one observed are observed too.
enum Below {
    Observed,
    Skipped,
}

impl<'a, F> RelPlanVisitor<'a> for ImmediateObserver<'a, F>
where
    F: FnMut(&'a RelPlan, &[&'a [super::plan::CteBinding]]) -> Below,
{
    fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
        match (self.observe)(plan, &self.ctes) {
            Below::Observed => {}
            Below::Skipped => return,
        }
        match plan {
            RelPlan::WithScope { ctes, body, .. } => {
                // Skip CTE binding bodies; descend only into the
                // outer body (the immediate-scope query).
                self.ctes.push(ctes);
                self.visit_rel_plan(body);
                self.ctes.pop();
            }
            RelPlan::DerivedTable { .. } => {
                // Body is a separate scope — do not descend.
            }
            RelPlan::Project { .. }
            | RelPlan::Filter { .. }
            | RelPlan::Aggregate { .. }
            | RelPlan::Window { .. }
            | RelPlan::Join { .. }
            | RelPlan::SetOp { .. }
            | RelPlan::Sort { .. }
            | RelPlan::Limit { .. }
            | RelPlan::Explain { .. }
            | RelPlan::CreateAsQuery { .. }
            | RelPlan::CreateTableForm { .. }
            | RelPlan::Unnest { .. }
            | RelPlan::Pivot { .. }
            | RelPlan::Unpivot { .. }
            | RelPlan::TableSample { .. }
            | RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. }
            | RelPlan::Values { .. }
            | RelPlan::CteRef { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::TableFunction { .. }
            | RelPlan::Lockstep { .. }
            | RelPlan::Insert { .. }
            | RelPlan::Update { .. }
            | RelPlan::Delete { .. }
            | RelPlan::Merge { .. }
            | RelPlan::MultiInsert { .. }
            | RelPlan::Scan { .. }
            | RelPlan::MatchRecognize { .. }
            | RelPlan::ConnectBy { .. } => walk_rel_plan(self, plan),
        }
    }

    fn visit_subquery(
        &mut self,
        _plan: &'a RelPlan,
        _correlates_with: &'a [super::column::ColumnId],
    ) {
        // Subqueries inside scalars are separate scopes — do not
        // enter.
    }
}

/// Visit every plan node in the immediate scope only.
pub fn for_each_immediate<F: FnMut(&RelPlan)>(plan: &RelPlan, mut observe: F) {
    let mut v = ImmediateObserver {
        ctes: Vec::new(),
        observe: |node: &RelPlan, _: &[&[super::plan::CteBinding]]| {
            observe(node);
            Below::Observed
        },
    };
    v.visit_rel_plan(plan);
}

/// Short-circuit `for_each_immediate`.
fn any_immediate<F: FnMut(&RelPlan) -> bool>(plan: &RelPlan, mut pred: F) -> bool {
    let mut found = false;
    for_each_immediate(plan, |p| {
        if !found && pred(p) {
            found = true;
        }
    });
    found
}

// Suppress unused warnings for helpers that will be consumed by
// the next sub-step's collection methods.
// ────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::plan::{
        FilterKind, JoinKind, ProjectItem, ProjectStar, RelPlan, ScanModifier, StarQualifier,
    };
    use crate::ir::scalar::Lit;
    use crate::lexer::Span;

    fn nid(n: u32) -> crate::ast::NodeId {
        crate::ast::NodeId::new(n)
    }
    fn span() -> Span {
        Span { start: 0, end: 0 }
    }

    fn dummy_table(name: &str) -> crate::context::node_metadata::TableRef {
        crate::context::node_metadata::TableRef {
            server: None,
            db: None,
            schema: None,
            name: name.to_string(),
            span: Some(span()),
            unknown: None,
        }
    }

    fn scan(name: &str, id: u32) -> RelPlan {
        RelPlan::Scan {
            table: dummy_table(name),
            columns: Vec::new(),
            modifier: ScanModifier::default(),
            alias: None,
            hints: Vec::new(),
            node_id: nid(id),
            span: span(),
        }
    }

    fn lit_true() -> ScalarExpr {
        ScalarExpr::Lit {
            value: Lit::Bool(true),
            span: span(),
        }
    }

    /// The rows of a join grown from one side's are the rows read of the
    /// whole join, at every join of a chain, whichever side holds the row.
    #[test]
    fn rows_grown_side_by_side_are_the_rows_of_the_join() {
        use crate::ir::catalog::{CatalogDialect, FunctionCatalog};
        let _folding = crate::ir::normalize::default_folding();
        for src in [
            "SELECT 1 FROM a JOIN b ON b.k = a.k JOIN c USING (k) CROSS JOIN d",
            "SELECT 1 FROM a, (SELECT x FROM s WHERE s.y = 1) v JOIN e ON e.k = (SELECT MAX(z) FROM w)",
            "SELECT 1 FROM a LEFT JOIN (b JOIN c ON c.k = b.k) ON b.k = a.k NATURAL JOIN f",
        ] {
            let stmt = crate::parse_stmt_from_str(src).expect("parse");
            let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
            let session = crate::ir::SessionContext::default();
            let (plan, _, bindings, _) = crate::ir::lower::lower_query_full_with_bindings(
                &stmt,
                src,
                crate::ir::StrictMode::Permissive,
                &catalog,
                &session,
                None,
            )
            .expect("lower");
            let mut joins = Vec::new();
            let mut stack = vec![&plan];
            while let Some(node) = stack.pop() {
                if let RelPlan::Join { left, right, .. } = node {
                    joins.push((node, left, right));
                    stack.push(left);
                    stack.push(right);
                } else if let RelPlan::Project { input, .. }
                | RelPlan::Filter { input, .. }
                | RelPlan::DerivedTable { input, .. } = node
                {
                    stack.push(input);
                }
            }
            assert!(joins.len() > 1, "{src}");
            for (join, left, right) in joins {
                let whole = LeftRows::of(join, &bindings);
                for side in [left.as_ref(), right.as_ref()] {
                    let grown = LeftRows::of(side, &bindings).joined(join, side);
                    assert_eq!(grown.columns, whole.columns, "{src}");
                    assert_eq!(grown.sources, whole.sources, "{src}");
                }
            }
        }
    }

    /// `some_branch_has_where` finds Filter::Where in immediate scope.
    #[test]
    fn has_where_immediate() {
        let plan = RelPlan::Filter {
            computed: Vec::new(),
            input: Box::new(scan("t", 1)),
            predicate: lit_true(),
            kind: FilterKind::Where,
            hints: Vec::new(),
            node_id: nid(2),
            span: span(),
        };
        assert!(plan.some_branch_has_where());
        assert!(!plan.has_qualify());
    }

    /// `some_branch_has_where` holds when any branch of a set operation
    /// has a WHERE.
    #[test]
    fn some_branch_has_where_holds_when_one_branch_filters() {
        use crate::ir::catalog::{CatalogDialect, FunctionCatalog};
        let _folding = crate::ir::normalize::default_folding();
        let lowered = |src: &str| {
            let stmt = crate::parse_stmt_from_str(src).expect("parse");
            let catalog = FunctionCatalog::for_dialect(CatalogDialect::Default);
            let session = crate::ir::SessionContext::default();
            let (plan, _, _, _) = crate::ir::lower::lower_query_full_with_bindings(
                &stmt,
                src,
                crate::ir::StrictMode::Permissive,
                &catalog,
                &session,
                None,
            )
            .expect("lower");
            plan
        };
        for (src, some) in [
            (
                "SELECT a FROM t WHERE a > 1 UNION ALL SELECT a FROM u",
                true,
            ),
            ("SELECT a FROM t EXCEPT SELECT a FROM u WHERE a > 1", true),
            ("SELECT a FROM t UNION ALL SELECT a FROM u", false),
        ] {
            assert_eq!(lowered(src).some_branch_has_where(), some, "{src}");
        }
    }

    /// `some_branch_has_where` does NOT recurse into derived-table bodies.
    #[test]
    fn has_where_does_not_cross_derived_table() {
        let inner_filter = RelPlan::Filter {
            computed: Vec::new(),
            input: Box::new(scan("t", 1)),
            predicate: lit_true(),
            kind: FilterKind::Where,
            hints: Vec::new(),
            node_id: nid(2),
            span: span(),
        };
        let outer = RelPlan::DerivedTable {
            input: Box::new(inner_filter),
            alias: None,
            columns: Vec::new(),
            alias_columns: Vec::new(),
            body_columns: Vec::new(),
            lateral: false,
            hints: Vec::new(),
            node_id: nid(3),
            span: span(),
            piped: false,
        };
        assert!(!outer.some_branch_has_where());
    }

    /// `has_distinct` walks through Sort/Limit/Filter to find the top
    /// Project's distinct flag.
    #[test]
    fn has_distinct_through_sort_limit() {
        let project = RelPlan::Project {
            input: Box::new(scan("t", 1)),
            items: vec![ProjectItem::Star(ProjectStar {
                qualifier: StarQualifier::Unqualified,
                exclude: Vec::new(),
                replace: Vec::new(),
                rename: Vec::new(),
                ilike: None,
                top_level_pure: true,
                enumerated: Vec::new(),
                itemized: Vec::new(),
                complete: false,
                unordered: 0,
                unplaced: 0,
                produced: 0,
                listed: Vec::new(),
                span: span(),
            })],
            distinct: true,
            distinct_on: Vec::new(),
            hints: Vec::new(),
            node_id: nid(2),
            select_span: span(),
            span: span(),
            select_as: None,
            tail: None,
        };
        let sorted = RelPlan::Sort {
            input: Box::new(project),
            keys: Vec::new(),
            hints: Vec::new(),
            node_id: nid(3),
            span: span(),
        };
        assert!(sorted.has_distinct());
    }

    /// `has_implicit_cross_join` finds comma-join (Cross + implicit).
    #[test]
    fn has_implicit_cross_join_finds_comma_join() {
        let join = RelPlan::Join {
            left: Box::new(scan("a", 1)),
            right: Box::new(scan("b", 2)),
            kind: JoinKind::Cross,
            on: None,
            match_condition: None,
            using: Vec::new(),
            merges: crate::ir::JoinMerges::none(),
            natural: false,
            directed: false,
            lateral: false,
            origin: crate::ir::JoinOrigin::Comma,
            hints: Vec::new(),
            node_id: nid(3),
            span: span(),
            clause_span: span(),
            written: None,
        };
        assert!(join.has_implicit_cross_join());

        let explicit = RelPlan::Join {
            left: Box::new(scan("a", 1)),
            right: Box::new(scan("b", 2)),
            kind: JoinKind::Cross,
            on: None,
            match_condition: None,
            using: Vec::new(),
            merges: crate::ir::JoinMerges::none(),
            natural: false,
            directed: false,
            lateral: false,
            origin: crate::ir::JoinOrigin::Keyword,
            hints: Vec::new(),
            node_id: nid(3),
            span: span(),
            clause_span: span(),
            written: None,
        };
        assert!(!explicit.has_implicit_cross_join());
    }
}
