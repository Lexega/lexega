// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The walk of a query's plan that fills its facts ([`QueryWalker`]).

use super::*;
use crate::context::node_metadata as legacy_meta;
use crate::facts::catalog::{ColumnLineage, LineageHop, Nullability};
use crate::facts::expr::{
    BinaryOp, BinaryOpExpr, CaseBranch, CaseExpr, CastExpr, ComparisonOp as PublicComparisonOp,
    Expr, FieldAccessExpr, FuncCallExpr, InListExpr, NamedArgument, OpaqueExpr, OpaqueExprReason,
    OuterColumnRef, ParameterKind, ParameterRef, QuantifiedCmpExpr, QuantifiedRhsExpr, StarExpr,
    SubqueryExpr, SubqueryKind, UnaryOp, UnaryOpExpr, WindowExpr,
};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{
    ColumnRef, IdentName as PublicIdentName, ScopeIdentity, TableRef as PublicTableRef,
};
use crate::facts::identity::{IdentName, WrittenText};
use crate::facts::literal::LiteralValue;
use crate::facts::query::ClauseSite;
use crate::facts::query::{
    AggregateEvent, FunctionOrigin, JoinColumnPair, JoinEvent, JoinPredicateEvent, LimitEvent,
    NullsOrdering, OrderByEvent, OrderDirection, PredicateEvent, PredicateKind, PredicateNode,
    ProjectionEvent, ProjectionKind, QueryFacts, ScopeFacts, ScopeKind, SetOpEvent,
    StarProjectionEvent, SubqueryRef, TableAccessKind, TableEvent, TableFunctionEvent, WindowEvent,
    WindowFrame as PublicWindowFrame, WindowFrameBound, WindowFrameExclusion, WindowFrameKind,
};
use crate::facts::reasoning::{IdentityHop, ReadAt, ReadSite};
use crate::ir::column::{BindingTable, ColumnId, ColumnKey};
use crate::ir::correlation::collect_reads;
use crate::ir::derived_facts::{derive_facts_from_plan, DerivedFacts};
use crate::ir::made_from::{DrawnColumn, Origins};
use crate::ir::plan::{
    AggregateCall, CteBody, FilterKind, FrameBound, FrameExclusion, FrameMode, GroupingSpec,
    ProjectItem, RelPlan, ResolvedFunc, SortKey, StarQualifier, WindowCall,
    WindowFrame as IrWindowFrame,
};
use crate::ir::predicate_atom::{Claim, ColumnComparison, Constant, Parts};
use crate::ir::scalar::{ComparisonOp, Lit, LogicalOp, QuantifiedRhs, ScalarExpr};
use crate::lexer::token::Span;

/// Two columns an `ON` states equal, each with where it is read.
struct EquatedColumns {
    left: ColumnId,
    right: ColumnId,
    left_span: Span,
    right_span: Span,
    /// [`JoinColumnPair::matches_nulls`].
    matches_nulls: bool,
}

/// Walker state for [`project_query_facts`]. The `scopes` vec grows as
/// the walk descends through scope boundaries (CTE bodies, derived
/// tables, subqueries); the outer scope is pre-allocated at index 0.
/// `bindings` and `ctx` are threaded through expression projection so
/// `ColumnId`s resolve to display names and recursive subquery
/// projection can re-call `derive_facts_from_plan`.
pub(super) struct QueryWalker<'a, 'r> {
    scopes: Vec<ScopeFacts>,
    next_scope_id: u32,
    bindings: &'a BindingTable,
    ctx: &'a CatalogCtx<'a>,
    has_sample: bool,
    /// Where each condition of the subqueries projected so far is written.
    pub(super) nested_clauses: Vec<(Span, ClauseSite)>,
    /// The facts of each nested query of the statement, which a subquery
    /// names by their place.
    nested: &'r mut crate::facts::expr::NestedQueries,
    /// Semantic analyses for the root plan: nullability, lineage,
    /// uniqueness, taint, volatility, and the predicate / constraint
    /// / cardinality queries the walk consults.
    reasoning: &'r dyn crate::facts::reasoning::QueryReasoning,
    /// CTE bindings from every enclosing `WithScope` visible at the
    /// current walk position. Inner subqueries inherit this list
    /// when they call `project_query_facts` recursively, so a
    /// `CteRef` inside the subquery can be resolved by the null-guard
    /// proof even though the subquery's local `root_plan` does not
    /// carry the enclosing `WithScope`.
    cte_bindings_in_scope: Vec<&'a crate::ir::plan::CteBinding>,
    /// Structural-position context for the top-level scalar expression
    /// currently being projected. `build_subquery_expr` reads this when
    /// emitting a `SubqueryRef` so downstream consumers can filter on
    /// `position: projection`. Set via `project_scalar_expr_at` at each
    /// top-level call site; nested recursive calls inside
    /// `project_scalar_expr` inherit the value (a scalar subquery inside
    /// a `COALESCE(...)` in a SELECT list is still in `Projection`).
    current_subquery_position: crate::facts::SubqueryPosition,
    /// Where the expression currently being projected reads its columns.
    /// Set beside `current_subquery_position` at each top-level
    /// expression site; nested projection inherits it.
    current_site: ReadSite<'a>,
    /// Group key output → the projection of its expression, for each key
    /// a select item presented. The key's `group_by` entry reuses it, so
    /// the expression's subqueries are registered once.
    presented_keys: std::collections::HashMap<ColumnId, Expr>,
    /// Each read presented as what the query wrote there (a group key's
    /// output the query wrote as the key's expression, a column standing
    /// for a generator's call), and each table function's call by its
    /// node.
    written_keys: crate::ir::derived_facts::WrittenAgain<'a>,
    /// Each column a DML statement of the plan writes, with the
    /// statement's target.
    written_columns: Vec<(&'a legacy_meta::TableRef, ColumnId)>,
    /// Each column an `UPDATE` assignment, a `MERGE` branch or an upsert's
    /// update action of the plan writes to a catalogued table, with its
    /// tags and its value's.
    written_tags: Vec<crate::facts::query::WrittenColumnEvent>,
    /// The variables the statement's `SELECT … INTO` assigns.
    assigns_variables: Vec<IdentName>,
    /// The statement's `OPTION ( … )` hints.
    query_hints: Vec<crate::facts::query::QueryHintEvent>,
    /// The optimizer hints of its `/*+ … */` comments.
    optimizer_hints: Vec<crate::facts::query::OptimizerHintEvent>,
    /// The namespaces its `WITH XMLNAMESPACES` declares.
    xml_namespaces: Vec<crate::facts::query::XmlNamespaceEvent>,
    /// Each column a table function the walk has passed yields: no
    /// catalog is asked whether it is a key.
    function_columns: std::collections::BTreeSet<ColumnId>,
    /// Per select list, what it reads, gathered on the way down to its
    /// scope's sources.
    select_reads: std::collections::BTreeMap<SelectList, SelectReads>,
    /// Per select list, what its `HAVING` and `QUALIFY` read, gathered the
    /// same way: an aggregate or window call takes the position of the
    /// clause that reads its output.
    clause_reads: std::collections::BTreeMap<SelectList, ClauseReads>,
    /// The scopes whose select list the walk is below.
    under_select_list: std::collections::BTreeSet<ScopeIdentity>,
    /// The set-operation branch the walk is in, per scope; none outside
    /// one.
    branches: std::collections::BTreeMap<ScopeIdentity, u32>,
    /// The number of set-operation branches the walk has entered.
    branches_entered: u32,
    /// Per derived table's scope, the select list that reads its columns
    /// and the body columns those are.
    derived_reads: std::collections::BTreeMap<
        ScopeIdentity,
        (SelectList, std::collections::HashSet<ColumnId>),
    >,
    /// Each published table function, for `columns_selected`.
    pending_functions: Vec<PendingFunction<'a>>,
    /// How the root plan's computed columns take their names.
    names: ColumnNames,
}

/// A select list: its scope, and the set-operation branch it is the list
/// of (0 outside one).
pub(super) type SelectList = (ScopeIdentity, u32);

/// What a write says of a column it writes beyond what the value reads:
/// the part of the column it sets, the expression it writes, and whether
/// the column takes its default.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct WrittenShape<'p> {
    part: Option<&'p crate::ir::plan::WrittenPart>,
    value: Option<&'p ScalarExpr>,
    default: bool,
}

/// What a write's target says beyond its name: PostgreSQL `ONLY`, MySQL's
/// partitions, Databricks' partition values.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct TargetClauses<'p> {
    only: bool,
    partitions: &'p [Span],
    partition_values: &'p [crate::ir::plan::PartitionValue],
}

/// What says which column a source is: its table's name and its own.
fn source_key(column: &ColumnRef) -> (Option<&str>, &str) {
    let table = column.table.as_ref().map(|table| table.canonical.as_str());
    (table, &column.name.normalized)
}

fn source_keys(columns: &[ColumnRef]) -> std::collections::HashSet<(Option<&str>, &str)> {
    columns.iter().map(source_key).collect()
}

/// `columns`, each source once, where it is first.
pub(super) fn each_source_once(columns: Vec<ColumnRef>) -> Vec<ColumnRef> {
    let mut seen = std::collections::HashSet::new();
    let first: Vec<bool> = columns
        .iter()
        .map(|column| seen.insert(source_key(column)))
        .collect();
    let columns = columns.into_iter().zip(first);
    columns
        .filter_map(|(column, first)| first.then_some(column))
        .collect()
}

/// Whether the source of everything a written value reads is known.
#[derive(Debug, Clone, Copy)]
pub(super) enum ValueSource {
    Known,
    /// The value reads a column the plan places at no position of its
    /// source: which of the source's columns it holds is not known.
    PartlyUnknown,
}

/// The columns a written column's value reads, `position` its place in what
/// the statement writes.
fn read_at(position: crate::ir::schema::Position) -> (Vec<ColumnId>, ValueSource) {
    use crate::ir::schema::Position;
    match position {
        Position::Column(column) => (vec![column], ValueSource::Known),
        Position::Unknown => (Vec::new(), ValueSource::PartlyUnknown),
        Position::Absent | Position::Null => (Vec::new(), ValueSource::Known),
    }
}

/// A published table function whose `columns_selected` is settled after
/// the walk.
pub(super) struct PendingFunction<'a> {
    /// The select list of its query.
    list: SelectList,
    /// Its scope's.
    scope: ScopeIdentity,
    /// Its place in the scope's `table_functions`.
    index: usize,
    /// The node of the source it is.
    node: crate::ast::NodeId,
    /// Its columns, then its row number.
    columns: Vec<ColumnId>,
    alias: Option<&'a crate::context::node_metadata::IdentKey>,
    /// What its arguments read.
    argument_reads: std::collections::HashSet<ColumnId>,
}

impl<'a, 'r> QueryWalker<'a, 'r> {
    pub(super) fn new(
        bindings: &'a BindingTable,
        ctx: &'a CatalogCtx<'a>,
        root_plan: &'a RelPlan,
        reasoning: &'r dyn crate::facts::reasoning::QueryReasoning,
        cte_bindings_in_scope: Vec<&'a crate::ir::plan::CteBinding>,
        nested: &'r mut crate::facts::expr::NestedQueries,
    ) -> Self {
        let names = ColumnNames::of(root_plan, &cte_bindings_in_scope);
        Self {
            scopes: vec![empty_scope_facts(
                ScopeIdentity::OUTER,
                ScopeKind::Outer,
                Some(scope_span(root_plan)),
            )],
            next_scope_id: 1,
            bindings,
            ctx,
            has_sample: false,
            nested_clauses: Vec::new(),
            nested,
            reasoning,
            cte_bindings_in_scope,
            current_subquery_position: crate::facts::SubqueryPosition::Other,
            current_site: ReadSite {
                node: root_plan,
                at: ReadAt::Context,
            },
            presented_keys: std::collections::HashMap::new(),
            written_keys: crate::ir::derived_facts::written_again_keys(root_plan),
            written_columns: Vec::new(),
            written_tags: Vec::new(),
            assigns_variables: Vec::new(),
            query_hints: Vec::new(),
            optimizer_hints: Vec::new(),
            xml_namespaces: Vec::new(),
            function_columns: std::collections::BTreeSet::new(),
            select_reads: std::collections::BTreeMap::new(),
            clause_reads: std::collections::BTreeMap::new(),
            under_select_list: std::collections::BTreeSet::new(),
            branches: std::collections::BTreeMap::new(),
            branches_entered: 0,
            derived_reads: std::collections::BTreeMap::new(),
            pending_functions: Vec::new(),
            names,
        }
    }

    /// The select list of `scope` the walk is in.
    fn select_list(&self, scope: ScopeIdentity) -> SelectList {
        (scope, self.branches.get(&scope).copied().unwrap_or(0))
    }

    /// Settle each table function's `columns_selected`: the select list of
    /// its query reads one of its columns, or a column of a call whose
    /// arguments read one (`UNNEST(a.c) u1, UNNEST(u1.y) u2` selecting
    /// `u2` reads `u1`).
    fn settle_selected_functions(&mut self) {
        let pending = std::mem::take(&mut self.pending_functions);
        let mut selected = vec![false; pending.len()];
        let mut changed = true;
        while changed {
            changed = false;
            for (function, settled) in pending.iter().zip(selected.iter_mut()) {
                if *settled {
                    continue;
                }
                let Some(reads) = self.select_reads.get_mut(&function.list) else {
                    continue;
                };
                if reads.reads_function(&function.columns, function.alias, function.node) {
                    *settled = true;
                    changed = true;
                    reads
                        .columns
                        .extend(function.argument_reads.iter().copied());
                }
            }
        }
        for (function, settled) in pending.iter().zip(selected) {
            if let Some(event) = self
                .scope_mut(function.scope)
                .table_functions
                .get_mut(function.index)
            {
                event.columns_selected = settled;
            }
        }
    }

    /// What the query wrote where `expr` stands, where `expr` is a read
    /// of a group key the query wrote as the key's expression.
    fn written_again(&self, expr: &ScalarExpr) -> Option<&'a ScalarExpr> {
        match expr {
            ScalarExpr::Column { column, span } => {
                self.written_keys.reads.get(&(*column, *span)).copied()
            }
            ScalarExpr::OuterRef { .. }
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
            | ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => None,
        }
    }

    /// Run `project` with `site` as the walker's read site, restoring the
    /// previous site on return so sibling expressions are unaffected.
    fn at_site<T>(&mut self, site: ReadSite<'a>, project: impl FnOnce(&mut Self) -> T) -> T {
        let prev = std::mem::replace(&mut self.current_site, site);
        let result = project(self);
        self.current_site = prev;
        result
    }

    /// Project a scalar expression read at `site`, with `position` scoped
    /// on the walker for the duration of the call (and any nested calls).
    /// Inner recursive calls inside `project_scalar_expr` inherit both,
    /// so a scalar subquery embedded several layers deep in a projection
    /// expression still receives `position: projection`. Restores the
    /// previous position on return so sibling expressions are unaffected.
    fn project_scalar_expr_at(
        &mut self,
        expr: &ScalarExpr,
        site: ReadSite<'a>,
        position: crate::facts::SubqueryPosition,
    ) -> Expr {
        self.at_position(site, position, |w| w.project_scalar_expr(expr))
    }

    /// Run `project` with `site` as the walker's read site and `position`
    /// as its subquery position, restoring both on return.
    fn at_position<T>(
        &mut self,
        site: ReadSite<'a>,
        position: crate::facts::SubqueryPosition,
        project: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let prev = std::mem::replace(&mut self.current_subquery_position, position);
        let result = self.at_site(site, project);
        self.current_subquery_position = prev;
        result
    }

    /// The position of the clause of `scope`'s select list that reads
    /// `output`, an aggregate's or a window's call: the select list where
    /// it reads it, else `HAVING` or `QUALIFY` where that one alone of
    /// the two does, else none listed.
    fn call_position(
        &self,
        scope: ScopeIdentity,
        output: ColumnId,
    ) -> crate::facts::SubqueryPosition {
        let list = self.select_list(scope);
        let selected = self
            .select_reads
            .get(&list)
            .is_some_and(|reads| reads.columns.contains(&output));
        let clauses = self.clause_reads.get(&list);
        let having = clauses.is_some_and(|reads| reads.having.contains(&output));
        let qualify = clauses.is_some_and(|reads| reads.qualify.contains(&output));
        match (selected, having, qualify) {
            (true, _, _) => crate::facts::SubqueryPosition::Projection,
            (false, true, false) => crate::facts::SubqueryPosition::Having,
            (false, false, true) => crate::facts::SubqueryPosition::Qualify,
            (false, true, true) | (false, false, false) => crate::facts::SubqueryPosition::Other,
        }
    }

    /// Nullability of `col` read at `site`: reasoning's answer, or, where
    /// reasoning has none, the catalog's declaration for the id.
    fn nullability_at(&self, site: ReadSite<'_>, col: ColumnId) -> Nullability {
        nullability_at(self.reasoning, self.ctx.catalog, site, col)
    }

    fn alloc_scope(&mut self, kind: ScopeKind, source_span: Option<Span>) -> ScopeIdentity {
        let id = ScopeIdentity(self.next_scope_id);
        self.next_scope_id += 1;
        self.scopes.push(empty_scope_facts(id, kind, source_span));
        id
    }

    fn scope_mut(&mut self, id: ScopeIdentity) -> &mut ScopeFacts {
        // Scopes are append-only and indexed by `ScopeIdentity(u32)` in
        // allocation order. `OUTER` is `ScopeIdentity(0)` at index 0;
        // every subsequent allocation pushes at the back.
        let idx = id.0 as usize;
        &mut self.scopes[idx]
    }

    pub(super) fn walk(&mut self, plan: &'a RelPlan, current: ScopeIdentity) {
        // What this node's expressions read.
        let context = ReadSite {
            node: plan,
            at: ReadAt::Context,
        };
        match plan {
            RelPlan::Scan {
                table,
                modifier,
                span,
                ..
            } => self.walk_scan(current, table, modifier, span),

            // Sources that are not base tables: excluded from
            // `tables_read`, as in `derive_facts_from_plan`.
            RelPlan::Values { .. } | RelPlan::CteRef { .. } | RelPlan::ModelRef { .. } => {}

            RelPlan::TableFunction {
                call,
                alias,
                output_columns,
                ordinality,
                lateral,
                modifier,
                node_id,
                span,
                ..
            } => self.walk_table_function(
                current,
                context,
                call,
                alias.as_deref(),
                output_columns,
                (ordinality.as_deref(), modifier),
                lateral,
                node_id,
                span,
            ),

            // Functions in lockstep are paired by position, not joined:
            // each is published as a table function.
            RelPlan::Lockstep {
                functions,
                ordinality,
                ..
            } => {
                self.function_columns
                    .extend(ordinality.map(|ordinality| ordinality.output));
                let first = self.scope_mut(current).table_functions.len();
                for function in functions {
                    self.walk(function, current);
                }
                // `ROWS FROM ( … ) [WITH ORDINALITY]`: each function's rows
                // paired by position, numbered once.
                for event in &mut self.scope_mut(current).table_functions[first..] {
                    event.rows_from = true;
                    event.with_ordinality |= ordinality.is_some();
                }
            }

            // Project: emit ProjectionEvents (outer-only per scope) and
            // walk input.
            RelPlan::Project {
                input,
                items,
                distinct,
                distinct_on,
                select_as,
                tail,
                hints,
                ..
            } => {
                self.optimizer_hints.extend(hints.iter().map(|hint| {
                    crate::facts::query::OptimizerHintEvent {
                        name: hint.name.to_ascii_lowercase(),
                        arguments: hint.arguments.clone(),
                        source_span: Some(hint.span),
                    }
                }));
                self.record_block(current, *select_as, tail.as_deref());
                self.walk_project(current, context, input, items, distinct, distinct_on)
            }

            // Filter: classify by `kind` (Where / Qualify / Having) and
            // emit a PredicateEvent into the corresponding per-scope-set
            // (or set the outer-only `qualify` slot on first encounter).
            RelPlan::Filter {
                input,
                computed,
                predicate,
                kind,
                span,
                ..
            } => self.walk_filter(current, context, input, computed, predicate, kind, span),

            // Aggregate: emit AggregateEvents for each call (per-scope-set),
            // populate group_by (outer-only per scope), and surface
            // having into having_predicates.
            RelPlan::Aggregate {
                input,
                grouping,
                aggregates,
                having,
                computed,
                span,
                ..
            } => self.walk_aggregate(
                plan, current, context, input, grouping, aggregates, having, computed, span,
            ),

            // Window: emit WindowEvents per call (per-scope-set) and
            // walk input.
            RelPlan::Window {
                input,
                windows,
                computed,
                ..
            } => self.walk_window(current, context, input, windows, computed),

            // Sort: populate order_by (outer-only per scope) and walk
            // input.
            RelPlan::Sort { input, keys, .. } => {
                self.emit_order_by(current, context, keys);
                self.walk(input, current);
            }

            // Limit: populate limit (outer-only per scope) and walk
            // input.
            RelPlan::Limit {
                input,
                limit,
                offset,
                kind,
                with_ties,
                span,
                ..
            } => self.walk_limit(
                current,
                context,
                input,
                limit,
                offset,
                (*kind, *with_ties),
                span,
            ),

            RelPlan::TableSample { input, .. } => {
                self.has_sample = true;
                self.walk(input, current);
            }

            RelPlan::Pivot {
                input,
                aggregates,
                pivot_columns,
                pivot_values,
                default_on_null,
                span,
                ..
            } => {
                // PIVOT carries aggregate calls; project them so rules
                // that audit aggregates over PIVOT see the same shape.
                self.emit_aggregate_calls(current, context, aggregates);
                let event = self.project_pivot(
                    aggregates,
                    pivot_columns,
                    pivot_values,
                    default_on_null,
                    *span,
                );
                self.scope_mut(current).pivots.push(event);
                self.walk(input, current);
            }

            RelPlan::Unpivot {
                input,
                value_columns,
                name_column,
                unpivoted_columns,
                include_nulls,
                span,
                ..
            } => {
                let column = |w: &mut Self, column: ColumnId| {
                    w.project_scalar_expr(&ScalarExpr::Column {
                        column,
                        span: *span,
                    })
                };
                let event = crate::facts::query::UnpivotEvent {
                    value_column: column(
                        self,
                        value_columns.first().copied().unwrap_or(*name_column),
                    ),
                    value_columns: value_columns.iter().map(|c| column(self, *c)).collect(),
                    name_column: column(self, *name_column),
                    columns: unpivoted_columns
                        .iter()
                        .flat_map(|group| group.columns.iter())
                        .map(|c| column(self, *c))
                        .collect(),
                    include_nulls: *include_nulls,
                };
                self.scope_mut(current).unpivots.push(event);
                self.walk(input, current);
            }

            RelPlan::MatchRecognize { input, body, .. } => {
                let event = self.project_match_recognize(body);
                self.scope_mut(current).match_recognize.push(event);
                self.walk(input, current);
            }

            RelPlan::ConnectBy {
                input,
                start_with,
                connect,
                nocycle,
                ..
            } => {
                self.record_connect_by(current, start_with.as_ref(), connect, *nocycle);
                self.walk(input, current);
            }
            RelPlan::Unnest { input, .. } => {
                self.walk(input, current);
            }

            // The statement an `EXPLAIN` shows is not read here: with
            // `ANALYZE` it runs as a statement of its own, without it it
            // does not run.
            RelPlan::Explain { .. } => {}

            RelPlan::Join {
                left,
                right,
                kind,
                lateral,
                natural,
                origin,
                on,
                match_condition,
                span,
                clause_span,
                ..
            } => self.walk_join(
                plan,
                current,
                context,
                left,
                right,
                kind,
                lateral,
                natural,
                origin,
                on,
                match_condition,
                span,
                clause_span,
            ),

            RelPlan::SetOp {
                op,
                inputs,
                pairing,
                span,
                ..
            } => self.walk_set_op(current, op, *pairing, inputs, span),

            RelPlan::WithScope {
                ctes,
                body,
                xml_namespaces,
                ..
            } => {
                self.xml_namespaces
                    .extend(xml_namespaces.iter().map(|namespace| {
                        crate::facts::query::XmlNamespaceEvent {
                            prefix: namespace.prefix.as_ref().map(|(raw, span)| {
                                IdentName::written_as(
                                    raw.as_str(),
                                    *span,
                                    crate::dialect::NameKind::Column,
                                )
                            }),
                            uri: namespace.uri.0.clone(),
                        }
                    }));
                self.walk_with_scope(current, ctes, body)
            }

            RelPlan::DerivedTable {
                input,
                alias,
                columns,
                body_columns,
                lateral,
                ..
            } => self.walk_derived_table(
                current,
                input,
                alias.as_ref(),
                columns,
                body_columns,
                *lateral,
            ),

            RelPlan::Insert {
                target,
                target_columns,
                unplaced_columns,
                source,
                on_conflict,
                partitions,
                partition_values,
                output,
                span,
                ..
            } => {
                self.walk_insert(
                    current,
                    context,
                    target,
                    TargetClauses {
                        only: false,
                        partitions,
                        partition_values,
                    },
                    target_columns,
                    unplaced_columns,
                    source,
                    on_conflict,
                    span,
                );
                self.publish_output_into(output.as_ref());
            }

            RelPlan::Update {
                target,
                only,
                partitions,
                assignments,
                from,
                predicate,
                output,
                span,
                ..
            } => {
                self.walk_update(
                    current,
                    context,
                    target,
                    TargetClauses {
                        only: only.is_some(),
                        partitions,
                        partition_values: &[],
                    },
                    assignments,
                    from,
                    predicate,
                    span,
                );
                self.publish_output_into(output.as_ref());
            }

            RelPlan::Delete {
                target,
                only,
                partitions,
                using,
                predicate,
                output,
                span,
                ..
            } => {
                self.walk_delete(
                    current,
                    context,
                    target,
                    TargetClauses {
                        only: only.is_some(),
                        partitions,
                        partition_values: &[],
                    },
                    using,
                    predicate,
                    span,
                );
                self.publish_output_into(output.as_ref());
            }

            RelPlan::Merge {
                target,
                only,
                source,
                on,
                branches,
                output,
                span,
                ..
            } => {
                self.walk_merge(
                    current,
                    context,
                    target,
                    TargetClauses {
                        only: only.is_some(),
                        partitions: &[],
                        partition_values: &[],
                    },
                    source,
                    on,
                    branches,
                    span,
                );
                self.publish_output_into(output.as_ref());
            }

            RelPlan::MultiInsert {
                source,
                unconditional_clauses,
                when_clauses,
                else_clauses,
                ..
            } => {
                // Each column an `INTO` writes takes the value its `VALUES`
                // row writes at its position, else its source's column there.
                let whens = when_clauses.iter().flat_map(|when| &when.targets);
                for into in unconditional_clauses
                    .iter()
                    .chain(whens)
                    .chain(else_clauses)
                {
                    match into.values.as_slice() {
                        [] => {
                            let positions = source.positional_columns();
                            for (slot, written) in into.target_columns.iter().enumerate() {
                                let (read, value) = read_at(positions.at(slot));
                                self.publish_written_column(
                                    &into.target,
                                    *written,
                                    read,
                                    value,
                                    WrittenShape::default(),
                                );
                            }
                        }
                        rows => {
                            for row in rows {
                                for (written, value) in into.target_columns.iter().zip(row) {
                                    let read = self.referenced_columns(value);
                                    self.publish_written_column(
                                        &into.target,
                                        *written,
                                        read,
                                        ValueSource::Known,
                                        WrittenShape {
                                            part: None,
                                            value: Some(value),
                                            default: false,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                self.walk(source, current);
                // Each `WHEN` condition: the rows its branch writes.
                for when in when_clauses {
                    let projected =
                        self.at_site(context, |w| w.project_scalar_expr(&when.condition));
                    self.scope_mut(current).predicates.push(PredicateNode {
                        kind: PredicateKind::MultiInsertWhen,
                        root: projected,
                        scope_id: current,
                        source_span: Some(when.span),
                        extent: vec![when.condition.span()],
                        null_effects: Vec::new(),
                        cross_scope_effects: Vec::new(),
                    });
                }
            }

            RelPlan::CreateAsQuery {
                target, body, span, ..
            } => self.walk_create_as_query(current, target, body, span),

            RelPlan::CreateTableForm {
                target,
                kind,
                source,
                template,
                span,
                ..
            } => {
                self.walk_create_table_form(current, target, *kind, source.as_ref(), span);
                // A template query is read in the statement's scope, as a
                // `CREATE … AS` query is.
                if let Some(template) = template {
                    self.walk(template, current);
                }
            }

            // Terminal recovery / opaque arms. No structure to project.
            RelPlan::InvalidInput { .. }
            | RelPlan::ParseRecovery { .. }
            | RelPlan::Opaque { .. } => {}
        }
    }

    /// [`Self::walk`] of a `RelPlan::Scan`.
    #[inline(never)]
    fn walk_scan(
        &mut self,
        current: ScopeIdentity,
        table: &'a crate::context::node_metadata::TableRef,
        modifier: &'a crate::ir::plan::ScanModifier,
        span: &'a Span,
    ) {
        let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
            table_catalog_metadata(table, self.ctx.catalog);
        let event = TableEvent {
            alias: None,
            table: project_metadata_table_ref(table, Some(*span)),
            scope_id: current,
            source_span: Some(*span),
            catalog_tags,
            row_count,
            column_count,
            access_kind: TableAccessKind::Read,
            table_kind,
            in_catalog,
            searched_as,
            temporary: false,
            given_rows: modifier.given_rows,
            credential: modifier.credential.as_ref().map(|credential| {
                PublicIdentName::written_as(
                    credential.name.as_str(),
                    credential.span,
                    crate::dialect::NameKind::Relation,
                )
            }),
            time_travel: modifier.time_travel.as_ref().map(project_read_time_travel),
            changes: modifier.changes.as_ref().and_then(project_changes_read),
            semantic: modifier.semantic.as_deref().map(project_semantic_read),
            sample: modifier
                .sample
                .as_ref()
                .map(|sample| Box::new(self.project_sample_read(sample))),
            only: modifier.only.is_some(),
            resample: modifier.resample.as_deref().map(|resample| {
                let named = |(raw, at): &(String, Span)| {
                    PublicIdentName::written_as(raw.as_str(), *at, crate::dialect::NameKind::Column)
                };
                crate::facts::query::ResampleFact {
                    using: named(&resample.using),
                    increment: self.project_scalar_expr(&resample.increment),
                    partition_by: resample.partition_by.iter().map(named).collect(),
                }
            }),
            stage: modifier
                .stage_read
                .as_deref()
                .map(|read| crate::facts::query::StageReadFact {
                    path: read.path.as_ref().map(|(path, _)| path.clone()),
                    file_format: read.file_format.as_ref().map(|(name, at)| {
                        PublicIdentName::qualified_written(
                            name.as_str(),
                            *at,
                            crate::dialect::NameKind::Object,
                        )
                    }),
                    pattern: read.pattern.as_ref().map(|(pattern, _)| pattern.clone()),
                }),
            partitions: modifier
                .partitions
                .iter()
                // A partition is an object of its table: MySQL compares its
                // name as it does an index's.
                .map(|(text, at)| {
                    PublicIdentName::written_as(text, *at, crate::dialect::NameKind::Object)
                })
                .collect(),
            partition_values: Vec::new(),
            options: modifier
                .options
                .iter()
                .map(|option| crate::facts::query::ReadOptionFact {
                    key: option.key.0.to_lowercase(),
                    value_literal: option
                        .value_literal
                        .as_ref()
                        .map(|(text, at)| WrittenText::at(text.clone(), *at)),
                })
                .collect(),
            streaming: modifier.streaming.is_some(),
        };
        self.scope_mut(current).tables.push(event);
    }

    /// [`Self::walk`] of a `RelPlan::TableFunction`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)] // the variant's fields, as `walk` binds them
    fn walk_table_function(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        call: &'a ScalarExpr,
        alias: Option<&'a crate::ir::plan::RelationAlias>,
        output_columns: &'a [ColumnId],
        (ordinality, modifier): (
            Option<&'a crate::ir::plan::Ordinality>,
            &'a crate::ir::plan::ScanModifier,
        ),
        lateral: &'a bool,
        node_id: &'a crate::ast::NodeId,
        span: &'a Span,
    ) {
        // Its columns, then its row number.
        let columns: Vec<ColumnId> = output_columns
            .iter()
            .copied()
            .chain(ordinality.map(|ordinality| ordinality.output))
            .collect();
        self.function_columns.extend(columns.iter().copied());
        // A source that is a call publishes it; one that is a
        // variable or another value is no call.
        let projected = match self.at_site(context, |w| w.project_scalar_expr(call)) {
            Expr::FuncCall { func_call } => Some(func_call),
            Expr::Column { .. }
            | Expr::Literal { .. }
            | Expr::BinaryOp { .. }
            | Expr::LogicalChain { .. }
            | Expr::OperatorChain { .. }
            | Expr::UnaryOp { .. }
            | Expr::Case { .. }
            | Expr::Cast { .. }
            | Expr::Tuple { .. }
            | Expr::InList { .. }
            | Expr::Subquery { .. }
            | Expr::QuantifiedCmp { .. }
            | Expr::Star { .. }
            | Expr::Collection { .. }
            | Expr::OuterColumn { .. }
            | Expr::Parameter { .. }
            | Expr::Window { .. }
            | Expr::FieldAccess { .. }
            | Expr::IndexAccess { .. }
            | Expr::SliceAccess { .. }
            | Expr::FullTextSearch { .. }
            | Expr::Opaque { .. } => None,
        };
        if let Some(projected) = projected {
            let origin = match call.called_function() {
                Some(ResolvedFunc::Resolved { .. }) => FunctionOrigin::BuiltIn,
                Some(ResolvedFunc::Unresolved { .. }) | None => FunctionOrigin::User,
            };
            let mut argument_reads = std::collections::HashSet::new();
            collect_reads(call, &mut argument_reads);
            let partitioned = modifier.partitioned.as_deref();
            for key in partitioned.iter().flat_map(|over| over.keys()) {
                collect_reads(key, &mut argument_reads);
            }
            let over = partitioned.map(|over| {
                self.at_site(context, |w| crate::facts::query::TableFunctionOver {
                    partition_by: over
                        .partition_by
                        .iter()
                        .map(|key| w.project_scalar_expr(key))
                        .collect(),
                    order_by: over
                        .order_by
                        .iter()
                        .map(|key| w.project_order_by_event(key))
                        .collect(),
                })
            });
            let index = self.scope_mut(current).table_functions.len();
            self.pending_functions.push(PendingFunction {
                list: self.select_list(current),
                scope: current,
                index,
                node: *node_id,
                columns,
                alias: alias.map(|a| &a.name),
                argument_reads,
            });
            let alias = alias.map(|a| relation_name(self.ctx.source, &a.name, a.span));
            let columns = modifier
                .column_list
                .iter()
                .map(|(text, at)| {
                    PublicIdentName::written_as(text, *at, crate::dialect::NameKind::Column)
                })
                .collect();
            let with_offset = modifier.with_offset.as_ref().and_then(|offset| {
                let at = offset.alias_span?;
                Some(PublicIdentName::written_as(
                    slice_span_text(self.ctx.source, at),
                    at,
                    crate::dialect::NameKind::Column,
                ))
            });
            self.scope_mut(current)
                .table_functions
                .push(TableFunctionEvent {
                    call: projected,
                    origin,
                    // Settled once the walk has seen every select list.
                    columns_selected: false,
                    alias,
                    lateral: *lateral,
                    source_span: Some(*span),
                    with_ordinality: ordinality.is_some() || modifier.with_ordinality.is_some(),
                    columns,
                    with_offset,
                    rows_from: false,
                    over,
                });
        }
    }

    /// [`Self::walk`] of a `RelPlan::Project`.
    #[inline(never)]
    /// What a SELECT block writes besides its rows: its row shape, locks,
    /// result form and partitioning on its scope; the variables it assigns
    /// and its query hints on the statement.
    fn record_block(
        &mut self,
        current: ScopeIdentity,
        select_as: Option<crate::ir::plan::SelectAs>,
        tail: Option<&crate::ir::plan::BlockTail>,
    ) {
        use crate::facts::query::{
            LockStrength, LockWait, LockingEvent, PartitioningEvent, QueryHintEvent, ResultFormat,
            ResultFormatEvent, ResultMode, SelectAsKind,
        };
        use crate::ir::plan::{
            PartitionKind, ResultFormatKind, ResultMode as PlanMode, RowLockStrength, RowLockWait,
            SelectAs,
        };
        if let Some(shape) = select_as {
            self.scope_mut(current).select_as = Some(match shape {
                SelectAs::Struct => SelectAsKind::Struct,
                SelectAs::Value => SelectAsKind::Value,
            });
        }
        let Some(tail) = tail else {
            return;
        };
        for lock in &tail.locking {
            let (wait, wait_seconds) = match &lock.wait {
                RowLockWait::Wait => (LockWait::Wait, None),
                RowLockWait::Seconds(seconds) => {
                    (LockWait::Wait, Some(self.project_scalar_expr(seconds)))
                }
                RowLockWait::NoWait => (LockWait::Nowait, None),
                RowLockWait::SkipLocked => (LockWait::SkipLocked, None),
            };
            let event = LockingEvent {
                strength: match lock.strength {
                    RowLockStrength::Update => LockStrength::Update,
                    RowLockStrength::NoKeyUpdate => LockStrength::NoKeyUpdate,
                    RowLockStrength::Share => LockStrength::Share,
                    RowLockStrength::KeyShare => LockStrength::KeyShare,
                },
                of: lock
                    .of
                    .iter()
                    .map(|(raw, span)| {
                        IdentName::written_as(
                            raw.as_str(),
                            *span,
                            crate::dialect::NameKind::Relation,
                        )
                    })
                    .collect(),
                wait,
                wait_seconds,
                source_span: Some(lock.span),
            };
            self.scope_mut(current).locking.push(event);
        }
        if let Some(format) = &tail.result_format {
            self.scope_mut(current).result_format = Some(ResultFormatEvent {
                format: match format.format {
                    ResultFormatKind::Json => ResultFormat::Json,
                    ResultFormatKind::Xml => ResultFormat::Xml,
                    ResultFormatKind::Browse => ResultFormat::Browse,
                },
                mode: format.mode.map(|mode| match mode {
                    PlanMode::Raw => ResultMode::Raw,
                    PlanMode::Auto => ResultMode::Auto,
                    PlanMode::Explicit => ResultMode::Explicit,
                    PlanMode::Path => ResultMode::Path,
                }),
                source_span: Some(format.span),
            });
        }
        for (raw, span) in &tail.into_variables {
            // `:v` refers to the variable `v`.
            let (name, at) = match raw.strip_prefix(':') {
                Some(name) => (
                    name,
                    Span {
                        start: span.start + 1,
                        end: span.end,
                    },
                ),
                None => (raw.as_str(), *span),
            };
            self.assigns_variables.push(IdentName::written_as(
                name,
                at,
                crate::dialect::NameKind::Column,
            ));
        }
        self.query_hints
            .extend(tail.query_hints.iter().map(|hint| QueryHintEvent {
                kind: hint.name.clone(),
                value: hint.value,
                source_span: Some(hint.span),
            }));
        for option in &tail.options {
            use crate::facts::query::SelectModifier;
            use crate::ir::plan::SelectOption;
            self.scope_mut(current).modifiers.push(match option {
                SelectOption::HighPriority => SelectModifier::HighPriority,
                SelectOption::StraightJoin => SelectModifier::StraightJoin,
                SelectOption::SqlSmallResult => SelectModifier::SqlSmallResult,
                SelectOption::SqlBigResult => SelectModifier::SqlBigResult,
                SelectOption::SqlBufferResult => SelectModifier::SqlBufferResult,
                SelectOption::SqlNoCache => SelectModifier::SqlNoCache,
                SelectOption::SqlCalcFoundRows => SelectModifier::SqlCalcFoundRows,
            });
        }
        if let Some(privacy) = &tail.privacy {
            use crate::facts::query::{PrivacyEvent, PrivacyKind, PrivacyOption};
            let options: Vec<PrivacyOption> = privacy
                .options
                .iter()
                .map(|(key, value, _)| PrivacyOption {
                    key: key.clone(),
                    value: self.project_scalar_expr(value),
                })
                .collect();
            // The column a `privacy_unit_column` option names.
            let privacy_unit_column = options
                .iter()
                .filter(|option| option.key == "privacy_unit_column")
                .find_map(|option| column_named(&option.value));
            self.scope_mut(current).privacy = Some(PrivacyEvent {
                kind: match privacy.kind {
                    crate::ir::plan::PrivacyKind::DifferentialPrivacy => {
                        PrivacyKind::DifferentialPrivacy
                    }
                    crate::ir::plan::PrivacyKind::AggregationThreshold => {
                        PrivacyKind::AggregationThreshold
                    }
                },
                privacy_unit_column,
                options,
            });
        }
        if !tail.partitioning.is_empty() {
            let mut partitioning = PartitioningEvent::default();
            for clause in &tail.partitioning {
                let keys = clause
                    .keys
                    .iter()
                    .map(|key| self.project_order_by_event(key))
                    .collect::<Vec<_>>();
                match clause.kind {
                    PartitionKind::Distribute => partitioning.distribute_by.extend(keys),
                    PartitionKind::Sort => partitioning.sort_by.extend(keys),
                    PartitionKind::Cluster => partitioning.cluster_by.extend(keys),
                }
            }
            self.scope_mut(current).partitioning = Some(partitioning);
        }
    }

    /// The hierarchy a scope's `[START WITH …] CONNECT BY …` walks.
    fn record_connect_by(
        &mut self,
        current: ScopeIdentity,
        start_with: Option<&ScalarExpr>,
        connect: &ScalarExpr,
        nocycle: bool,
    ) {
        use crate::ir::visitor::{walk_scalar_expr_standalone, ScalarExprVisitor};
        // The operands written under `PRIOR`.
        struct Prior<'p>(Vec<&'p ScalarExpr>);
        impl<'p> ScalarExprVisitor<'p> for Prior<'p> {
            fn visit_scalar_expr(&mut self, expr: &'p ScalarExpr) {
                if let ScalarExpr::UnaryOp {
                    op: crate::ir::scalar::UnaryOpKind::Prior,
                    arg,
                    ..
                } = expr
                {
                    self.0.push(arg);
                }
                walk_scalar_expr_standalone(self, expr);
            }
        }
        let mut prior = Prior(Vec::new());
        prior.visit_scalar_expr(connect);
        let prior_columns = prior
            .0
            .iter()
            .filter_map(|operand| column_named(&self.project_scalar_expr(operand)))
            .collect();
        let event = crate::facts::query::ConnectByEvent {
            start_with: start_with.map(|e| self.project_scalar_expr(e)),
            connect: self.project_scalar_expr(connect),
            prior_columns,
            nocycle,
        };
        self.scope_mut(current).connect_by = Some(Box::new(event));
    }

    fn walk_project(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        input: &'a RelPlan,
        items: &'a [ProjectItem],
        distinct: &'a bool,
        distinct_on: &'a [ScalarExpr],
    ) {
        // `has_distinct` reflects the scope's outermost
        // `Project { distinct: true }` — the visit order is
        // outside-in so the first arm to see this scope wins.
        // `DISTINCT ON` is excluded (semantically GROUP BY,
        // surfaced via `group_by`).
        if *distinct && distinct_on.is_empty() && !self.scope_mut(current).has_distinct {
            self.scope_mut(current).has_distinct = true;
        }
        self.emit_project_items(current, context, input, items, distinct_on);
        // The first `Project` down a scope's walk is its select
        // list (one per set-operation branch); one below it
        // computes what the list reads.
        let select_list = self.under_select_list.insert(current);
        let list = self.select_list(current);
        let reads = self.select_reads.entry(list).or_default();
        for item in items {
            match item {
                // A column read in place of a generator's call reads what
                // the call reads.
                ProjectItem::Expr(p) if select_list => {
                    reads.add(&p.expr);
                    for call in p
                        .generated
                        .iter()
                        .filter_map(|generated| self.written_keys.generated_call(generated))
                    {
                        reads.add(call);
                    }
                }
                ProjectItem::Expr(p) => reads.add_for(p.output, &p.expr),
                ProjectItem::Star(star) if select_list => {
                    let qualifier = match &star.qualifier {
                        StarQualifier::Unqualified => Some(None),
                        StarQualifier::Named(parts) => {
                            parts.last().map(|last| Some(last.name.clone()))
                        }
                        StarQualifier::FromExpr(expr) => {
                            reads.add(expr);
                            None
                        }
                        // A generator's columns are read where its item is.
                        StarQualifier::Source(_) => {
                            if let Some(call) = self.written_keys.star_call(star) {
                                reads.add(call);
                            }
                            None
                        }
                    };
                    if let Some(qualifier) = qualifier {
                        reads.stars.push(StarCover {
                            qualifier,
                            enumerated: star.enumerated.clone(),
                        });
                    }
                    for replace in &star.replace {
                        reads.add(&replace.expr);
                    }
                }
                ProjectItem::Star(_) => {}
            }
        }
        // A derived table's select list: what its items read for the
        // enclosing list that reads their columns, it reads too.
        if select_list {
            if let Some((outer, body_columns)) = self.derived_reads.remove(&current) {
                let read: Vec<&ScalarExpr> = items
                    .iter()
                    .filter_map(|item| match item {
                        ProjectItem::Expr(p) if body_columns.contains(&p.output) => Some(&p.expr),
                        ProjectItem::Expr(_) | ProjectItem::Star(_) => None,
                    })
                    .collect();
                if let Some(outer_reads) = self.select_reads.get_mut(&outer) {
                    for expr in read {
                        outer_reads.add(expr);
                    }
                }
            }
        }
        self.walk(input, current);
        if select_list {
            self.under_select_list.remove(&current);
        }
    }

    /// [`Self::walk`] of a `RelPlan::Filter`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)] // the variant's fields, as `walk` binds them
    fn walk_filter(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        input: &'a RelPlan,
        computed: &'a [crate::ir::plan::ComputedItem],
        predicate: &'a ScalarExpr,
        kind: &'a crate::ir::plan::FilterKind,
        span: &'a Span,
    ) {
        let list = self.select_list(current);
        if let Some(reads) = self.select_reads.get_mut(&list) {
            reads.add_computed(computed);
        }
        let clause_reads = match kind {
            FilterKind::Where => None,
            FilterKind::Having => Some(&mut self.clause_reads.entry(list).or_default().having),
            FilterKind::Qualify => Some(&mut self.clause_reads.entry(list).or_default().qualify),
        };
        if let Some(reads) = clause_reads {
            collect_reads(predicate, reads);
            add_computed_reads(reads, computed);
        }
        let position = match kind {
            FilterKind::Where => crate::facts::SubqueryPosition::Where,
            FilterKind::Having => crate::facts::SubqueryPosition::Having,
            FilterKind::Qualify => crate::facts::SubqueryPosition::Qualify,
        };
        let projected = self.project_scalar_expr_at(predicate, context, position);
        let extent: Vec<Span> = std::iter::once(predicate.span())
            .chain(computed.iter().map(|item| item.expr.span()))
            .collect();
        match kind {
            FilterKind::Where => {
                let event = PredicateEvent {
                    root: projected.clone(),
                    scope_id: current,
                    null_effects: Vec::new(),
                    cross_scope_effects: Vec::new(),
                    source_span: Some(*span),
                };
                self.scope_mut(current).where_predicates.push(event);
                self.scope_mut(current).predicates.push(PredicateNode {
                    kind: PredicateKind::Where,
                    root: projected,
                    scope_id: current,
                    source_span: Some(*span),
                    extent,
                    null_effects: Vec::new(),
                    cross_scope_effects: Vec::new(),
                });
            }
            FilterKind::Qualify => {
                if self.scope_mut(current).qualify.is_none() {
                    self.scope_mut(current).qualify = Some(projected.clone());
                }
                self.scope_mut(current).predicates.push(PredicateNode {
                    kind: PredicateKind::Qualify,
                    root: projected,
                    scope_id: current,
                    source_span: Some(*span),
                    extent,
                    null_effects: Vec::new(),
                    cross_scope_effects: Vec::new(),
                });
            }
            FilterKind::Having => {
                let event = PredicateEvent {
                    root: projected.clone(),
                    null_effects: Vec::new(),
                    cross_scope_effects: Vec::new(),
                    scope_id: current,
                    source_span: Some(*span),
                };
                self.scope_mut(current).having_predicates.push(event);
                self.scope_mut(current).predicates.push(PredicateNode {
                    kind: PredicateKind::Having,
                    root: projected,
                    scope_id: current,
                    source_span: Some(*span),
                    extent,
                    null_effects: Vec::new(),
                    cross_scope_effects: Vec::new(),
                });
            }
        }
        self.walk(input, current);
    }

    /// [`Self::walk`] of a `RelPlan::Aggregate`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)] // the variant's fields, as `walk` binds them
    fn walk_aggregate(
        &mut self,
        plan: &'a RelPlan,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        input: &'a RelPlan,
        grouping: &'a GroupingSpec,
        aggregates: &'a [crate::ir::plan::AggregateCall],
        having: &'a Option<ScalarExpr>,
        computed: &'a [crate::ir::plan::ComputedItem],
        span: &'a Span,
    ) {
        let list = self.select_list(current);
        if let Some(reads) = self.select_reads.get_mut(&list) {
            for call in aggregates {
                if reads.columns.contains(&call.output) {
                    for arg in call
                        .args
                        .iter()
                        .chain(call.named_args.iter().map(|(_, v)| v))
                    {
                        reads.add(arg);
                    }
                    if let Some(filter) = &call.filter {
                        reads.add(filter);
                    }
                    for key in call.arg_order.iter().chain(&call.within_group_order) {
                        reads.add(&key.expr);
                    }
                }
            }
            let keys: &[crate::ir::plan::GroupKey] = match grouping {
                GroupingSpec::None => &[],
                GroupingSpec::Standard(keys)
                | GroupingSpec::Cube(keys)
                | GroupingSpec::Rollup(keys)
                | GroupingSpec::All { keys, .. } => keys,
                GroupingSpec::GroupingSets(sets) => &sets.keys,
            };
            for key in keys {
                reads.add_for(key.output, &key.expr);
            }
            reads.add_computed(computed);
        }
        if let Some(having_expr) = having {
            collect_reads(
                having_expr,
                &mut self.clause_reads.entry(list).or_default().having,
            );
        }
        self.emit_aggregate_calls(current, context, aggregates);
        self.emit_group_by(current, context, plan, grouping);
        if let RelPlan::Aggregate {
            written_grouping: Some(written),
            ..
        } = plan
        {
            use crate::facts::query::{GroupingEvent, GroupingKind};
            use crate::ir::plan::GroupingOperator;
            self.scope_mut(current).grouping_sets = Some(GroupingEvent {
                kind: written.operator.map(|operator| match operator {
                    GroupingOperator::Rollup => GroupingKind::Rollup,
                    GroupingOperator::Cube => GroupingKind::Cube,
                    GroupingOperator::Sets => GroupingKind::GroupingSets,
                }),
                set_count: written.set_count,
                distinct: written.distinct,
                all_groups: written.every_group,
            });
        }
        if let Some(having_expr) = having {
            // `HAVING` reads the grouped rows.
            let projected = self.project_scalar_expr_at(
                having_expr,
                ReadSite {
                    node: plan,
                    at: ReadAt::Defined,
                },
                crate::facts::SubqueryPosition::Having,
            );
            let event = PredicateEvent {
                root: projected.clone(),
                scope_id: current,
                source_span: Some(*span),
                null_effects: Vec::new(),
                cross_scope_effects: Vec::new(),
            };
            self.scope_mut(current).having_predicates.push(event);
            self.scope_mut(current).predicates.push(PredicateNode {
                kind: PredicateKind::Having,
                root: projected,
                scope_id: current,
                source_span: Some(*span),
                extent: vec![having_expr.span()],
                null_effects: Vec::new(),
                cross_scope_effects: Vec::new(),
            });
        }
        self.walk(input, current);
    }

    /// [`Self::walk`] of a `RelPlan::Window`.
    #[inline(never)]
    fn walk_window(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        input: &'a RelPlan,
        windows: &'a [crate::ir::plan::WindowCall],
        computed: &'a [crate::ir::plan::ComputedItem],
    ) {
        let list = self.select_list(current);
        if let Some(reads) = self.select_reads.get_mut(&list) {
            add_window_reads(&mut reads.columns, windows, computed);
        }
        if let Some(reads) = self.clause_reads.get_mut(&list) {
            add_window_reads(&mut reads.qualify, windows, computed);
        }
        self.emit_window_calls(current, context, windows);
        self.walk(input, current);
    }

    /// [`Self::walk`] of a `RelPlan::Limit`.
    #[inline(never)]
    fn walk_limit(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        input: &'a RelPlan,
        limit: &'a Option<ScalarExpr>,
        offset: &'a Option<ScalarExpr>,
        (kind, with_ties): (crate::ir::plan::LimitKind, bool),
        span: &'a Span,
    ) {
        if self.scope_mut(current).limit.is_none() {
            let (limit_expr, offset_expr) = self.at_site(context, |w| {
                (
                    limit.as_ref().map(|e| w.project_scalar_expr(e)),
                    offset.as_ref().map(|e| w.project_scalar_expr(e)),
                )
            });
            self.scope_mut(current).limit = Some(Box::new(LimitEvent {
                limit: limit_expr,
                offset: offset_expr,
                source_span: Some(*span),
                percent: match kind {
                    crate::ir::plan::LimitKind::Percent => true,
                    crate::ir::plan::LimitKind::Rows => false,
                },
                with_ties,
            }));
        }
        self.walk(input, current);
    }

    /// [`Self::walk`] of a `RelPlan::Join`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)] // the variant's fields, as `walk` binds them
    fn walk_join(
        &mut self,
        plan: &'a RelPlan,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        left: &'a RelPlan,
        right: &'a RelPlan,
        kind: &'a crate::ir::plan::JoinKind,
        lateral: &'a bool,
        natural: &'a bool,
        origin: &'a crate::ir::JoinOrigin,
        on: &'a Option<ScalarExpr>,
        match_condition: &'a Option<ScalarExpr>,
        span: &'a Span,
        clause_span: &'a Span,
    ) {
        self.walk(left, current);
        self.walk(right, current);
        // A join no query writes is no join of the facts: its inputs are
        // walked, and what it pairs them on is lowering's.
        match origin {
            crate::ir::JoinOrigin::Keyword | crate::ir::JoinOrigin::Comma => {}
            crate::ir::JoinOrigin::SelectListGenerator => {
                return;
            }
        }
        let on_predicate = on.as_ref().map(|e| {
            self.project_scalar_expr_at(e, context, crate::facts::SubqueryPosition::JoinOn)
        });
        let filters_join = on
            .as_ref()
            .is_some_and(|on| crate::ir::queries::conditions_one_table(on, left, right));
        if let (Some(predicate_expr), Some(projected)) = (on, on_predicate.clone()) {
            let public_kind = project_join_kind(*kind, *lateral, *natural);
            self.scope_mut(current)
                .join_predicates
                .push(JoinPredicateEvent {
                    root: projected.clone(),
                    scope_id: current,
                    source_span: Some(*span),
                });
            self.scope_mut(current).predicates.push(PredicateNode {
                kind: PredicateKind::JoinOn {
                    join_kind: public_kind,
                },
                root: projected,
                scope_id: current,
                source_span: Some(*span),
                extent: vec![predicate_expr.span()],
                null_effects: Vec::new(),
                cross_scope_effects: Vec::new(),
            });
        }
        if let Some(mc_expr) = match_condition.as_ref() {
            let mc_span = mc_expr.span();
            let projected = self.at_site(context, |w| w.project_scalar_expr(mc_expr));
            self.scope_mut(current).predicates.push(PredicateNode {
                kind: PredicateKind::AsofMatch,
                root: projected,
                scope_id: current,
                source_span: Some(mc_span),
                extent: vec![mc_span],
                null_effects: Vec::new(),
                cross_scope_effects: Vec::new(),
            });
        }
        let functions = self.ctx.function_catalog;
        if let (Some(l), Some(r)) = (
            principal_source(left, functions, self.ctx.source),
            principal_source(right, functions, self.ctx.source),
        ) {
            let right_source = join_right_source(&r, left, self.bindings);
            let join_key = ReadSite {
                node: plan,
                at: ReadAt::JoinKey,
            };
            let on_columns = on
                .as_ref()
                .map(|e| self.extract_join_column_pairs(e, join_key))
                .unwrap_or_default();
            // Catalog-aware row-count estimates for the
            // operands' principal base tables. Used by
            // Q-JOIN-CROSS-CENH to size the cartesian product in
            // its message; absent when no catalog is
            // attached or the table has no row_count estimate.
            let (left_row_count, right_row_count) = match self.ctx.catalog {
                Some(cat) => (
                    principal_scan_metadata_table_ref_with_ctes(left, &self.cte_bindings_in_scope)
                        .and_then(|t| cat.table_row_count(t)),
                    principal_scan_metadata_table_ref_with_ctes(right, &self.cte_bindings_in_scope)
                        .and_then(|t| cat.table_row_count(t)),
                ),
                None => (None, None),
            };
            let cartesian_estimate = match (left_row_count, right_row_count) {
                (Some(a), Some(b)) => Some(a.saturating_mul(b)),
                _ => None,
            };
            // A column the join names no reference to is anchored at its
            // clause.
            let dropped_padded_columns = self
                .reasoning
                .dropped_padded_columns(plan)
                .into_iter()
                .map(|dropped| {
                    let span = dropped.column_ref_span.or(Some(*clause_span));
                    let mut column = self.column_ref_at(context, dropped.column, span);
                    column.nullability = dropped.nullability;
                    column
                })
                .collect();
            let (directed, written) = if let RelPlan::Join {
                directed, written, ..
            } = plan
            {
                (*directed, written.as_deref())
            } else {
                (false, None)
            };
            let nearest = written.and_then(|w| w.nearest.as_ref()).map(|nearest| {
                crate::facts::query::NearestEvent {
                    approximate: nearest.approximate,
                    results: nearest
                        .count
                        .as_ref()
                        .map(|count| self.project_scalar_expr(count)),
                    by: if nearest.by_similarity {
                        crate::facts::query::NearestBy::Similarity
                    } else {
                        crate::facts::query::NearestBy::Distance
                    },
                    expr: self.project_scalar_expr(&nearest.expr),
                }
            });
            self.scope_mut(current).joins.push(JoinEvent {
                left: l.name,
                right: r.name,
                right_source,
                kind: project_join_kind(*kind, *lateral, *natural),
                on_columns,
                on_predicate,
                source_span: Some(*clause_span),
                filters_join,
                implicit: matches!(origin, crate::ir::JoinOrigin::Comma),
                keeps_unmatched_left: kind.pads_unmatched_left(),
                directed,
                read_first: written.and_then(|w| w.read_first).map(|side| match side {
                    crate::ir::plan::JoinSide::Left => crate::facts::query::JoinSideFact::Left,
                    crate::ir::plan::JoinSide::Right => crate::facts::query::JoinSideFact::Right,
                }),
                hint: written
                    .and_then(|w| w.strategy)
                    .map(|strategy| match strategy {
                        crate::ir::plan::JoinStrategy::Loop => {
                            crate::facts::query::JoinHintKind::Loop
                        }
                        crate::ir::plan::JoinStrategy::Hash => {
                            crate::facts::query::JoinHintKind::Hash
                        }
                        crate::ir::plan::JoinStrategy::Merge => {
                            crate::facts::query::JoinHintKind::Merge
                        }
                        crate::ir::plan::JoinStrategy::Remote => {
                            crate::facts::query::JoinHintKind::Remote
                        }
                    }),
                nearest,
                using_alias: written
                    .and_then(|w| w.using_alias.as_ref())
                    .map(|(text, at)| {
                        PublicIdentName::written_as(text, *at, crate::dialect::NameKind::TableAlias)
                    }),
                left_row_count,
                right_row_count,
                cartesian_estimate,
                dropped_padded_columns,
            });
        }
    }

    /// [`Self::walk`] of a `RelPlan::SetOp`.
    #[inline(never)]
    fn walk_set_op(
        &mut self,
        current: ScopeIdentity,
        op: &'a crate::ir::plan::SetOpKind,
        pairing: crate::ir::plan::SetPairingKind,
        inputs: &'a [Box<RelPlan>],
        span: &'a Span,
    ) {
        use crate::facts::query::SetColumnModeKind;
        use crate::ir::plan::{SetColumnMode, SetPairingKind};
        let (by_name, column_mode) = match pairing {
            SetPairingKind::Position => (false, None),
            SetPairingKind::Name { mode } => (
                true,
                mode.map(|mode| match mode {
                    SetColumnMode::Inner => SetColumnModeKind::Inner,
                    SetColumnMode::Full => SetColumnModeKind::Full,
                    SetColumnMode::Left => SetColumnModeKind::Left,
                }),
            ),
        };
        self.scope_mut(current).set_operations.push(SetOpEvent {
            kind: project_set_op_kind(*op),
            branch_count: inputs.len() as u32,
            source_span: Some(*span),
            by_name,
            column_mode,
        });
        // Each branch has a select list of its own.
        let enclosing = self.branches.get(&current).copied();
        for input in inputs {
            self.branches_entered += 1;
            self.branches.insert(current, self.branches_entered);
            self.walk(input, current);
        }
        match enclosing {
            Some(branch) => self.branches.insert(current, branch),
            None => self.branches.remove(&current),
        };
    }

    /// [`Self::walk`] of a `RelPlan::WithScope`.
    #[inline(never)]
    fn walk_with_scope(
        &mut self,
        current: ScopeIdentity,
        ctes: &'a [crate::ir::plan::CteBinding],
        body: &'a RelPlan,
    ) {
        // Push each CTE binding onto the scope's accumulated
        // outer-CTE list before walking its body, so a sibling
        // CTE (and the WithScope's body) can resolve CteRefs
        // to earlier-declared CTEs. Pop after walking the body
        // so sibling-level WithScopes don't leak.
        let pushed = ctes.len();
        for cte in ctes {
            self.cte_bindings_in_scope.push(cte);
            // A CTE recurses where its step reads it.
            let recursive = match &cte.body {
                CteBody::Recursive { step, .. } => reads_binding(step, cte.scope),
                CteBody::NonRecursive(_) => false,
            };
            let kind = self.cte_scope_kind(cte, recursive);
            let cte_scope = self.alloc_scope(kind, Some(cte.span));
            match &cte.body {
                CteBody::NonRecursive(body) => {
                    self.walk(body, cte_scope);
                }
                CteBody::Recursive { anchor, step, .. } => {
                    // An anchor's DISTINCT is over the anchor's rows only:
                    // it marks the scope where the anchor holds one of the
                    // scope's joins, never for a join of the step.
                    let joins_before = self.scope_mut(cte_scope).joins.len();
                    self.walk(anchor, cte_scope);
                    let scope = self.scope_mut(cte_scope);
                    if scope.joins.len() == joins_before {
                        scope.has_distinct = false;
                    }
                    self.walk(step, cte_scope);
                }
            }
        }
        self.walk(body, current);
        for _ in 0..pushed {
            self.cte_bindings_in_scope.pop();
        }
    }

    /// [`Self::walk`] of a `RelPlan::DerivedTable`.
    #[inline(never)]
    fn walk_derived_table(
        &mut self,
        current: ScopeIdentity,
        input: &'a RelPlan,
        alias: Option<&'a crate::ir::plan::RelationAlias>,
        columns: &'a [ColumnId],
        body_columns: &'a [crate::ir::plan::SlotColumn],
        lateral: bool,
    ) {
        // `ROWS FROM (f(…), g(…)) AS r`: functions in lockstep, which a
        // block of their own lists under the item's alias. The functions
        // are sources of the enclosing scope, as a table function is.
        if let RelPlan::Project { input: block, .. } = input {
            if let RelPlan::Lockstep { .. } = block.as_ref() {
                self.walk(block, current);
                return;
            }
        }
        let kind = if lateral {
            ScopeKind::LateralSubquery
        } else {
            let alias = alias
                .map(|a| relation_name(self.ctx.source, &a.name, a.span))
                .unwrap_or_else(|| {
                    PublicIdentName::plain_as("", crate::dialect::NameKind::TableAlias)
                });
            ScopeKind::DerivedTable { alias }
        };
        let dt_scope = self.alloc_scope(kind, Some(scope_span(input)));
        // The body columns the enclosing select list reads
        // (`LATERAL (SELECT f.value AS v) x` read as `x.v`).
        let list = self.select_list(current);
        if let Some(reads) = self.select_reads.get(&list) {
            let read: std::collections::HashSet<ColumnId> = columns
                .iter()
                .zip(body_columns)
                .filter(|(column, _)| reads.columns.contains(column))
                .filter_map(|(_, body)| body.column())
                .collect();
            if !read.is_empty() {
                self.derived_reads.insert(dt_scope, (list, read));
            }
        }
        self.walk(input, dt_scope);
    }

    /// [`Self::walk`] of a `RelPlan::Insert`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)] // the variant's fields, as `walk` binds them
    fn walk_insert(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        target: &'a crate::context::node_metadata::TableRef,
        clauses: TargetClauses<'a>,
        target_columns: &'a [ColumnId],
        unplaced_columns: &'a [ColumnId],
        source: &'a crate::ir::plan::InsertSource,
        on_conflict: &'a Option<crate::ir::plan::OnConflict>,
        span: &'a Span,
    ) {
        use crate::ir::plan::ConflictAction;
        let updated: &'a [crate::ir::plan::Assignment] =
            match on_conflict.as_ref().map(|conflict| &conflict.action) {
                Some(
                    ConflictAction::DoUpdate { assignments, .. }
                    | ConflictAction::MySqlDuplicateKeyUpdate { assignments },
                ) => assignments,
                Some(ConflictAction::DoNothing) | None => &[],
            };
        // Each column the insert places takes its source's column at the
        // same position; one the plan cannot place may take any of them.
        match insert_source_plan(source) {
            Some(plan) => {
                let positions = plan.positional_columns();
                // One `VALUES` row writes each column its item.
                let row = if let RelPlan::Values { rows, .. } = plan {
                    match rows.as_slice() {
                        [row] => Some(row),
                        [] | [_, _, ..] => None,
                    }
                } else {
                    None
                };
                for (slot, written) in target_columns.iter().enumerate() {
                    let (read, value) = read_at(positions.at(slot));
                    let shape = WrittenShape {
                        part: None,
                        value: row.and_then(|row| row.get(slot)),
                        default: false,
                    };
                    self.publish_written_column(target, *written, read, value, shape);
                }
            }
            // `DEFAULT VALUES`, each column its default, or rows a
            // bulk-load client sends: no part of the statement gives the
            // value.
            None => {
                let shape = WrittenShape {
                    part: None,
                    value: None,
                    default: matches!(source, crate::ir::plan::InsertSource::DefaultValues),
                };
                for written in target_columns {
                    self.publish_written_column(
                        target,
                        *written,
                        Vec::new(),
                        ValueSource::PartlyUnknown,
                        shape,
                    );
                }
            }
        }
        // Read by name, at no position of the source.
        for written in unplaced_columns {
            self.publish_written_column(
                target,
                *written,
                Vec::new(),
                ValueSource::PartlyUnknown,
                WrittenShape::default(),
            );
        }
        for assignment in updated {
            self.publish_assignment(target, assignment, unplaced_columns);
        }
        let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
            target_catalog_metadata(target, self.ctx.catalog);
        let target_partitions = self.target_partitions(clauses);
        let target_partition_values = self.target_partition_values(clauses);
        self.scope_mut(current).tables.push(TableEvent {
            alias: None,
            table: project_metadata_table_ref(target, Some(*span)),
            scope_id: current,
            source_span: Some(*span),
            catalog_tags,
            row_count,
            column_count,
            access_kind: TableAccessKind::InsertedInto,
            table_kind,
            in_catalog,
            searched_as,
            temporary: false,
            given_rows: false,
            credential: None,
            time_travel: None,
            changes: None,
            semantic: None,
            sample: None,
            only: clauses.only,
            partitions: target_partitions,
            partition_values: target_partition_values,
            options: Vec::new(),
            streaming: false,
            stage: None,
            resample: None,
        });
        if let Some(plan) = insert_source_plan(source) {
            self.walk(plan, current);
        }
        // The condition an existing conflicting row must meet to be updated.
        if let Some(ConflictAction::DoUpdate {
            where_clause: Some(condition),
            ..
        }) = on_conflict.as_ref().map(|conflict| &conflict.action)
        {
            let projected = self.at_site(context, |w| w.project_scalar_expr(condition));
            self.scope_mut(current).predicates.push(PredicateNode {
                kind: PredicateKind::ConflictUpdateWhere,
                root: projected,
                scope_id: current,
                source_span: Some(condition.span()),
                extent: vec![condition.span()],
                null_effects: Vec::new(),
                cross_scope_effects: Vec::new(),
            });
        }
    }

    /// [`Self::walk`] of a `RelPlan::Update`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)] // the variant's fields, as `walk` binds them
    fn walk_update(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        target: &'a crate::context::node_metadata::TableRef,
        clauses: TargetClauses<'a>,
        assignments: &'a [crate::ir::plan::Assignment],
        from: &'a Option<Box<RelPlan>>,
        predicate: &'a Option<ScalarExpr>,
        span: &'a Span,
    ) {
        // Each table an assignment writes: in a multi-table UPDATE, any
        // table listed before `SET`.
        let mut updated: Vec<&'a legacy_meta::TableRef> = Vec::new();
        for assignment in assignments {
            let table = match self.ctx.scan_index {
                Some(index) => index.written_table(assignment, target),
                None => target,
            };
            self.publish_assignment(table, assignment, &[]);
            if !updated.contains(&table) {
                updated.push(table);
            }
        }
        for table in updated {
            // The scan index gives the target as its own reference.
            let is_target = table == target;
            let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
                target_catalog_metadata(table, self.ctx.catalog);
            let (target_partitions, target_partition_values) = match is_target {
                true => (
                    self.target_partitions(clauses),
                    self.target_partition_values(clauses),
                ),
                false => (Vec::new(), Vec::new()),
            };
            self.scope_mut(current).tables.push(TableEvent {
                alias: None,
                table: project_metadata_table_ref(table, Some(*span)),
                scope_id: current,
                source_span: Some(*span),
                catalog_tags,
                row_count,
                column_count,
                access_kind: TableAccessKind::Updated,
                table_kind,
                in_catalog,
                searched_as,
                temporary: false,
                given_rows: false,
                credential: None,
                time_travel: None,
                changes: None,
                semantic: None,
                sample: None,
                only: is_target && clauses.only,
                partitions: target_partitions,
                partition_values: target_partition_values,
                options: Vec::new(),
                streaming: false,
                stage: None,
                resample: None,
            });
        }
        if let Some(from) = from {
            self.walk(from, current);
        }
        if let Some(pred) = predicate {
            let projected = self.at_site(context, |w| w.project_scalar_expr(pred));
            self.scope_mut(current)
                .where_predicates
                .push(PredicateEvent {
                    root: projected.clone(),
                    scope_id: current,
                    source_span: Some(*span),
                    null_effects: Vec::new(),
                    cross_scope_effects: Vec::new(),
                });
            self.scope_mut(current).predicates.push(PredicateNode {
                kind: PredicateKind::UpdateWhere,
                root: projected,
                scope_id: current,
                source_span: Some(*span),
                extent: vec![pred.span()],
                null_effects: Vec::new(),
                cross_scope_effects: Vec::new(),
            });
        }
    }

    /// [`Self::walk`] of a `RelPlan::Delete`.
    #[inline(never)]
    fn walk_delete(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        target: &'a crate::context::node_metadata::TableRef,
        clauses: TargetClauses<'a>,
        using: &'a Option<Box<RelPlan>>,
        predicate: &'a Option<ScalarExpr>,
        span: &'a Span,
    ) {
        let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
            target_catalog_metadata(target, self.ctx.catalog);
        let target_partitions = self.target_partitions(clauses);
        let target_partition_values = self.target_partition_values(clauses);
        self.scope_mut(current).tables.push(TableEvent {
            alias: None,
            table: project_metadata_table_ref(target, Some(*span)),
            scope_id: current,
            source_span: Some(*span),
            catalog_tags,
            row_count,
            column_count,
            access_kind: TableAccessKind::DeletedFrom,
            table_kind,
            in_catalog,
            searched_as,
            temporary: false,
            given_rows: false,
            credential: None,
            time_travel: None,
            changes: None,
            semantic: None,
            sample: None,
            only: clauses.only,
            partitions: target_partitions,
            partition_values: target_partition_values,
            options: Vec::new(),
            streaming: false,
            stage: None,
            resample: None,
        });
        if let Some(using) = using {
            self.walk(using, current);
        }
        if let Some(pred) = predicate {
            let projected = self.at_site(context, |w| w.project_scalar_expr(pred));
            self.scope_mut(current)
                .where_predicates
                .push(PredicateEvent {
                    root: projected.clone(),
                    scope_id: current,
                    source_span: Some(*span),
                    null_effects: Vec::new(),
                    cross_scope_effects: Vec::new(),
                });
            self.scope_mut(current).predicates.push(PredicateNode {
                kind: PredicateKind::DeleteWhere,
                root: projected,
                scope_id: current,
                source_span: Some(*span),
                extent: vec![pred.span()],
                null_effects: Vec::new(),
                cross_scope_effects: Vec::new(),
            });
        }
    }

    /// [`Self::walk`] of a `RelPlan::Merge`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)] // the variant's fields, as `walk` binds them
    fn walk_merge(
        &mut self,
        current: ScopeIdentity,
        context: ReadSite<'a>,
        target: &'a crate::context::node_metadata::TableRef,
        clauses: TargetClauses<'a>,
        source: &'a RelPlan,
        on: &'a ScalarExpr,
        branches: &'a [crate::ir::plan::MergeBranch],
        span: &'a Span,
    ) {
        for branch in branches {
            use crate::ir::plan::MergeAction;
            match &branch.action {
                MergeAction::Insert {
                    target_columns,
                    values,
                    ..
                } => {
                    for (position, written) in target_columns.iter().enumerate() {
                        let value = values.get(position);
                        let read = value
                            .map(|value| self.referenced_columns(value))
                            .unwrap_or_default();
                        let shape = WrittenShape {
                            part: None,
                            value,
                            default: false,
                        };
                        // Of a source row's column at a place not known.
                        let source = match value {
                            Some(_) => ValueSource::Known,
                            None => ValueSource::PartlyUnknown,
                        };
                        self.publish_written_column(target, *written, read, source, shape);
                    }
                }
                MergeAction::Update { assignments } => {
                    for assignment in assignments {
                        self.publish_assignment(target, assignment, &[]);
                    }
                }
                MergeAction::InsertStar { columns, .. }
                | MergeAction::InsertAllByName { columns }
                | MergeAction::UpdateSetStar { columns, .. }
                | MergeAction::UpdateAllByName { columns } => {
                    for column in columns {
                        self.publish_written_column(
                            target,
                            column.written,
                            column.source,
                            ValueSource::Known,
                            WrittenShape::default(),
                        );
                    }
                }
                MergeAction::Delete | MergeAction::DoNothing => {}
            }
        }
        let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
            target_catalog_metadata(target, self.ctx.catalog);
        let target_partitions = self.target_partitions(clauses);
        let target_partition_values = self.target_partition_values(clauses);
        self.scope_mut(current).tables.push(TableEvent {
            alias: None,
            table: project_metadata_table_ref(target, Some(*span)),
            scope_id: current,
            source_span: Some(*span),
            catalog_tags,
            row_count,
            column_count,
            access_kind: TableAccessKind::ReadAndWritten,
            table_kind,
            in_catalog,
            searched_as,
            temporary: false,
            given_rows: false,
            credential: None,
            time_travel: None,
            changes: None,
            semantic: None,
            sample: None,
            only: clauses.only,
            partitions: target_partitions,
            partition_values: target_partition_values,
            options: Vec::new(),
            streaming: false,
            stage: None,
            resample: None,
        });
        self.walk(source, current);
        let projected_on = self.at_site(context, |w| w.project_scalar_expr(on));
        self.scope_mut(current)
            .join_predicates
            .push(JoinPredicateEvent {
                root: projected_on.clone(),
                scope_id: current,
                source_span: Some(*span),
            });
        self.scope_mut(current).predicates.push(PredicateNode {
            kind: PredicateKind::MergeOn,
            root: projected_on,
            scope_id: current,
            source_span: Some(*span),
            extent: vec![on.span()],
            null_effects: Vec::new(),
            cross_scope_effects: Vec::new(),
        });
        for branch in branches {
            if let Some(branch_pred) = &branch.predicate {
                let projected = self.at_site(context, |w| w.project_scalar_expr(branch_pred));
                self.scope_mut(current).predicates.push(PredicateNode {
                    kind: PredicateKind::MergeWhen {
                        branch_kind: project_merge_branch_kind(branch.kind),
                    },
                    root: projected,
                    scope_id: current,
                    source_span: Some(branch.span),
                    extent: vec![branch_pred.span()],
                    null_effects: Vec::new(),
                    cross_scope_effects: Vec::new(),
                });
            }
        }
    }

    /// [`Self::walk`] of a `RelPlan::CreateAsQuery`.
    #[inline(never)]
    fn walk_create_as_query(
        &mut self,
        current: ScopeIdentity,
        target: &'a crate::context::node_metadata::TableRef,
        body: &'a Option<Box<RelPlan>>,
        span: &'a Span,
    ) {
        let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
            table_catalog_metadata(target, self.ctx.catalog);
        self.scope_mut(current).tables.push(TableEvent {
            alias: None,
            table: project_metadata_table_ref(target, Some(*span)),
            scope_id: current,
            source_span: Some(*span),
            catalog_tags,
            row_count,
            column_count,
            access_kind: TableAccessKind::Written,
            table_kind,
            in_catalog,
            searched_as,
            temporary: false,
            given_rows: false,
            credential: None,
            time_travel: None,
            changes: None,
            semantic: None,
            sample: None,
            only: false,
            partitions: Vec::new(),
            partition_values: Vec::new(),
            options: Vec::new(),
            streaming: false,
            stage: None,
            resample: None,
        });
        if let Some(body) = body {
            self.walk(body, current);
        }
    }

    /// [`Self::walk`] of a `RelPlan::CreateTableForm`: the table written,
    /// and the relation a change flow fills it from, read.
    #[inline(never)]
    fn walk_create_table_form(
        &mut self,
        current: ScopeIdentity,
        target: &'a crate::context::node_metadata::TableRef,
        kind: crate::ir::plan::CreateTableFormKind,
        source: Option<&'a crate::context::node_metadata::TableRef>,
        span: &'a Span,
    ) {
        use crate::ir::plan::CreateTableFormKind as K;
        let read = match kind {
            K::ChangeFlow => source,
            K::Plain
            | K::Like
            | K::Clone
            | K::UsingTemplate
            | K::FromArchive
            | K::FromSnapshotSet => None,
        };
        let written = std::iter::once((target, *span, TableAccessKind::Written));
        let read = read.map(|source| (source, source.span.unwrap_or(*span), TableAccessKind::Read));
        for (table, at, access_kind) in written.chain(read) {
            let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
                table_catalog_metadata(table, self.ctx.catalog);
            self.scope_mut(current).tables.push(TableEvent {
                alias: None,
                table: project_metadata_table_ref(table, Some(at)),
                scope_id: current,
                source_span: Some(at),
                catalog_tags,
                row_count,
                column_count,
                access_kind,
                table_kind,
                in_catalog,
                searched_as,
                temporary: false,
                given_rows: false,
                credential: None,
                time_travel: None,
                changes: None,
                semantic: None,
                sample: None,
                only: false,
                partitions: Vec::new(),
                partition_values: Vec::new(),
                options: Vec::new(),
                streaming: false,
                stage: None,
                resample: None,
            });
        }
    }

    // ── Per-node emit helpers ──────────────────────────────────────────────

    fn emit_project_items(
        &mut self,
        current: ScopeIdentity,
        site: ReadSite<'a>,
        input: &'a RelPlan,
        items: &'a [ProjectItem],
        distinct_on: &[ScalarExpr],
    ) {
        // The first item that is a bare read of a group key that took a
        // select item's expression is that item, and is presented as the
        // expression: its projection, kind and taint read what the query
        // wrote. A later bare read is an alias of it and stays a column
        // read.
        let synthesized = crate::ir::derived_facts::collect_outer_scope_synthesized_outputs(input);
        let key_exprs = &synthesized.key_exprs;
        // A projection's own nullability is its column at the
        // projecting node's output.
        let output = ReadSite {
            node: site.node,
            at: ReadAt::Output,
        };
        // Outer-only: only the outermost Project of a scope contributes
        // to `projections` / `star_projections` / `group_by`-via-DISTINCT-ON.
        // Per-scope-set accumulators (`scalar_subqueries`) must still
        // receive contributions from every
        // projection-item expression — notably, sibling SetOp arms walk
        // with a shared `current` scope and their projection expressions
        // are the only path that surfaces arm-local scalar subqueries.
        let outer_only_already_emitted = !self.scope_mut(current).projections.is_empty()
            || !self.scope_mut(current).star_projections.is_empty();
        for item in items {
            // A generator's star is presented as the call it is written as.
            let generated = match item {
                ProjectItem::Star(s) => self.written_keys.star_call(s),
                ProjectItem::Expr(_) => None,
            };
            match (item, generated) {
                (ProjectItem::Expr(p), _) => {
                    // An item its block computes before its calls is
                    // presented as what the query wrote for it, read where
                    // the block computes it: over the block's input rows.
                    let computing = match &p.expr {
                        ScalarExpr::Column { column, .. } => {
                            input.computed_before_calls_at(*column)
                        }
                        ScalarExpr::OuterRef { .. }
                        | ScalarExpr::PatternVarRef { .. }
                        | ScalarExpr::Lit { .. }
                        | ScalarExpr::Opaque { .. }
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
                        | ScalarExpr::Lambda { .. } => None,
                    };
                    let (own, own_site) = match computing {
                        Some((node, item)) => (
                            &item.expr,
                            ReadSite {
                                node,
                                at: ReadAt::Context,
                            },
                        ),
                        None => (&p.expr, site),
                    };
                    // An item the query wrote as a key's expression is
                    // that occurrence; the key presents its own.
                    let again = self.written_again(own);
                    let key = if again.is_some() {
                        None
                    } else if let ScalarExpr::Column { column, .. } = own {
                        key_exprs
                            .get(column)
                            .filter(|_| !self.presented_keys.contains_key(column))
                            .map(|&expr| (*column, expr))
                    } else {
                        None
                    };
                    let (written, read_at) = match (again, key) {
                        (Some(written), _) => (written, site),
                        (None, Some((_, expr))) => (expr, site),
                        (None, None) => (own, own_site),
                    };
                    let projected = self.project_scalar_expr_at(
                        written,
                        read_at,
                        crate::facts::SubqueryPosition::Projection,
                    );
                    if let Some((key_output, _)) = key {
                        self.presented_keys.insert(key_output, projected.clone());
                    }
                    if outer_only_already_emitted {
                        continue;
                    }
                    // An alias as written there, compared by its folded name.
                    let alias = p.alias.as_ref().map(|a| match p.alias_span {
                        Some(at) => {
                            let mut alias =
                                PublicIdentName::column(&a.clone().into(), TextOrigin::Name(at));
                            alias.raw = written_at(self.ctx.source, at, a.as_str()).into_owned();
                            alias
                        }
                        None => PublicIdentName::of_key(a, crate::dialect::NameKind::Column),
                    });
                    // Any other item with no alias is a column of its name.
                    let named = match (&alias, own) {
                        (Some(_), _) | (None, ScalarExpr::Column { .. }) => None,
                        (None, _) => self.bindings.get(p.output),
                    };
                    let implied_name = named
                        .filter(|column| column.name_text_at.is_none())
                        .filter(|column| !column.display_name.key().as_str().is_empty())
                        .map(|column| {
                            PublicIdentName::column(&column.display_name, TextOrigin::Plain)
                        });
                    let kind = classify_projection_expr(written, &synthesized);
                    // Where analysis has no answer, a column the query's own
                    // filter keeps only where it is not NULL is not NULL.
                    let nullability = match self.nullability_at(output, p.output) {
                        Nullability::Unknown if kept_not_null_below(output.node, written) => {
                            Nullability::FilteredNonNullable
                        }
                        known @ (Nullability::Unknown
                        | Nullability::CatalogNullable
                        | Nullability::CatalogNonNullable
                        | Nullability::FilteredNonNullable
                        | Nullability::DerivedNonNullable { .. }
                        | Nullability::DerivedNullable { .. }) => known,
                    };
                    let mut taint_labels = self.taint_labels_for_expr(written);
                    self.merge_ir_taint_for_output(p.output, &mut taint_labels);
                    let value_exposure = self.value_exposure_for_output(p.output);
                    // A set operation lists its first branch's items, each
                    // for the column every branch gives a value.
                    let result = self.reasoning.result_column(p.output);
                    let lineage = self.lineage_of(result);
                    let sources = self.sources_of(result);
                    let direct_sources = self.direct_sources_of(result, sources.as_deref());
                    let complete = self.sources_complete(result);
                    let nullability_from = self.nullability_from(&nullability, p.output);
                    self.scope_mut(current).projections.push(ProjectionEvent {
                        expr: projected,
                        alias,
                        implied_name,
                        kind,
                        nullability_from,
                        nullability,
                        taint_labels,
                        value_exposure,
                        lineage,
                        sources,
                        direct_sources,
                        complete,
                        source_span: Some(p.span),
                    });
                }
                (ProjectItem::Star(s), Some(call)) => {
                    if outer_only_already_emitted {
                        continue;
                    }
                    let projected = self.project_scalar_expr_at(
                        call,
                        site,
                        crate::facts::SubqueryPosition::Projection,
                    );
                    let taint_labels = self.taint_labels_for_expr(call);
                    self.scope_mut(current).projections.push(ProjectionEvent {
                        expr: projected,
                        alias: None,
                        implied_name: None,
                        kind: classify_projection_expr(call, &synthesized),
                        nullability: Nullability::Unknown,
                        nullability_from: None,
                        taint_labels,
                        value_exposure: crate::facts::catalog::ValueExposure::Value,
                        lineage: None,
                        sources: None,
                        direct_sources: None,
                        complete: true,
                        source_span: Some(s.span),
                    });
                }
                (ProjectItem::Star(s), None) => {
                    if outer_only_already_emitted {
                        continue;
                    }
                    let qualifier = match &s.qualifier {
                        StarQualifier::Unqualified => None,
                        StarQualifier::Named(parts) => parts.first().map(|p| {
                            PublicTableRef::new(
                                relation_name(self.ctx.source, &p.name, p.span),
                                None,
                                None,
                                crate::facts::identity::TextOrigin::Name(p.span),
                            )
                        }),
                        StarQualifier::FromExpr(_) | StarQualifier::Source(_) => None,
                    };
                    let proj_kind = match &s.qualifier {
                        StarQualifier::Unqualified => ProjectionKind::StarUnqualified,
                        StarQualifier::Named(parts) => ProjectionKind::StarQualified {
                            table_alias: parts
                                .first()
                                .map(|p| relation_name(self.ctx.source, &p.name, p.span))
                                .unwrap_or_else(|| {
                                    PublicIdentName::plain_as(
                                        "",
                                        crate::dialect::NameKind::TableAlias,
                                    )
                                }),
                        },
                        // `<expr>.*` doesn't have a single identifier
                        // alias to surface; fall to unqualified for the
                        // ProjectionKind discriminator.
                        StarQualifier::FromExpr(_) | StarQualifier::Source(_) => {
                            ProjectionKind::StarUnqualified
                        }
                    };
                    // Each name a modifier writes, as written.
                    let source = self.ctx.source;
                    let column_written = |name: &crate::IdentKey, at: Span| {
                        let mut ident = PublicIdentName::written_as(
                            name.as_str(),
                            at,
                            crate::dialect::NameKind::Column,
                        );
                        ident.raw = written_at(source, at, name.as_str()).into_owned();
                        ident
                    };
                    let excluded: Vec<PublicIdentName> = s
                        .exclude
                        .iter()
                        .map(|e| column_written(&e.name, e.span))
                        .collect();
                    let replacements: Vec<crate::facts::expr::StarReplacement> = s
                        .replace
                        .iter()
                        .map(|r| crate::facts::expr::StarReplacement {
                            column: column_written(&r.column, r.span),
                        })
                        .collect();
                    let renames: Vec<crate::facts::expr::StarRename> = s
                        .rename
                        .iter()
                        .map(|r| crate::facts::expr::StarRename {
                            from: column_written(&r.from, r.from_span),
                            to: column_written(&r.to, r.to_span),
                        })
                        .collect();
                    // A star with modifiers is of the kind of the first written.
                    let modified = [
                        s.exclude.first().map(|e| {
                            (
                                e.span.start,
                                ProjectionKind::StarExclude {
                                    excluded: excluded.clone(),
                                },
                            )
                        }),
                        s.replace.first().map(|r| {
                            (
                                r.span.start,
                                ProjectionKind::StarReplace {
                                    replacements: replacements.clone(),
                                },
                            )
                        }),
                        s.rename.first().map(|r| {
                            (
                                r.from_span.start,
                                ProjectionKind::StarRename {
                                    renames: renames.clone(),
                                },
                            )
                        }),
                    ]
                    .into_iter()
                    .flatten()
                    .min_by_key(|(at, _)| *at)
                    .map(|(_, kind)| kind);
                    let proj_kind = modified.unwrap_or(proj_kind);
                    self.scope_mut(current)
                        .star_projections
                        .push(StarProjectionEvent {
                            kind: proj_kind.clone(),
                            expanded_count: s
                                .complete
                                .then(|| u32::try_from(s.produced).ok())
                                .flatten(),
                            source_span: Some(s.span),
                            excluded: excluded.clone(),
                            replacements: replacements.clone(),
                            renames: renames.clone(),
                            ilike: s.ilike.clone(),
                        });
                    let star_expr = Expr::Star {
                        star: StarExpr {
                            qualifier,
                            exclude: excluded,
                            replace: replacements,
                            rename: renames,
                        },
                    };
                    self.scope_mut(current).projections.push(ProjectionEvent {
                        expr: star_expr,
                        alias: None,
                        implied_name: None,
                        kind: proj_kind,
                        nullability: Nullability::Unknown,
                        nullability_from: None,
                        taint_labels: Vec::new(),
                        value_exposure: crate::facts::catalog::ValueExposure::Value,
                        lineage: None,
                        sources: None,
                        direct_sources: None,
                        complete: true,
                        source_span: Some(s.span),
                    });
                }
            }
        }
        // PostgreSQL `DISTINCT ON (e1, e2, ...)` exprs surface as
        // additional group_by-shaped facts — the public schema has no
        // dedicated slot, so they ride along on the projection list as
        // additional projection facts is unreasonable. Carry them as
        // group_by entries for now; this is the closest semantic fit
        // (DISTINCT ON behaves like GROUP BY for de-duplication).
        // group_by is outer-only (same first-arm-wins semantics as
        // `projections`); the project_scalar_expr walk still runs so
        // any embedded subqueries surface on `scalar_subqueries`.
        for e in distinct_on {
            let projected = self.at_site(site, |w| w.project_scalar_expr(e));
            if outer_only_already_emitted {
                continue;
            }
            self.scope_mut(current).group_by.push(projected);
        }
    }

    fn emit_aggregate_calls(
        &mut self,
        current: ScopeIdentity,
        site: ReadSite<'a>,
        calls: &[AggregateCall],
    ) {
        for call in calls {
            let function = aggregate_function_for(
                &call.func,
                call.distinct,
                call.args.len(),
                self.ctx.function_catalog,
            );
            // A subquery in the call sits where the call's output is read.
            let position = self.call_position(current, call.output);
            let args = call
                .args
                .iter()
                .map(|a| self.project_scalar_expr_at(a, site, position))
                .collect::<Vec<_>>();
            // An aggregate runs on a nullable argument when either
            //   - an arg is a constant NULL, or
            //   - an arg is a column the catalog declares nullable, in
            //     whatever form its value is given.
            // The catalog-aware branch drives `Q-NULL-COUNT-CENH`
            // (`COUNT(nullable_col)` silently excludes NULL rows).
            let on_nullable_argument = call.args.iter().any(|a| {
                Constant::of(a, None) == Some(Constant::Null)
                    || a.null_with()
                        .is_some_and(|column| self.column_is_known_nullable(site, column))
            });
            // Aggregate is non-deterministic iff any IR-side scalar
            // argument (or the optional FILTER predicate) directly
            // reaches a volatile `ResolvedFunc`, OR references a column
            // the reasoning reports volatile; that set covers every
            // scope of the statement, so a correlated argument resolves
            // against its enclosing scope.
            // Subquery args are not descended into — volatility inside a
            // scalar subquery affects the subquery's own determinism.
            let deterministic = !call.args.iter().any(|a| {
                crate::ir::volatile_expr::expr_is_volatile(
                    a,
                    self.reasoning.volatile_columns(),
                    self.ctx.function_catalog,
                )
            }) && !call
                .filter
                .as_ref()
                .map(|f| {
                    crate::ir::volatile_expr::expr_is_volatile(
                        f,
                        self.reasoning.volatile_columns(),
                        self.ctx.function_catalog,
                    )
                })
                .unwrap_or(false);
            let filter = call
                .filter
                .as_ref()
                .map(|e| self.project_scalar_expr_at(e, site, position));
            let within_group = if call.within_group_order.is_empty() {
                None
            } else {
                Some(
                    call.within_group_order
                        .iter()
                        .map(|k| self.project_scalar_expr_at(&k.expr, site, position))
                        .collect(),
                )
            };
            let order_by = call
                .arg_order
                .iter()
                .map(|key| self.project_order_by_event(key))
                .collect();
            let limit = call
                .limit
                .as_ref()
                .map(|e| self.project_scalar_expr_at(e, site, position));
            let having = call
                .having
                .as_ref()
                .map(|h| (h.max, self.project_scalar_expr_at(&h.expr, site, position)));
            let (having_max, having_min) = match having {
                Some((true, expr)) => (Some(expr), None),
                Some((false, expr)) => (None, Some(expr)),
                None => (None, None),
            };
            self.scope_mut(current).aggregates.push(AggregateEvent {
                function,
                args,
                distinct: call.distinct,
                filter,
                within_group,
                scope_id: current,
                source_span: Some(call.span),
                on_nullable_argument,
                deterministic,
                order_by,
                limit,
                ignore_nulls: matches!(call.null_treatment, crate::ir::plan::NullTreatment::Ignore),
                having_max,
                having_min,
                approximate: call.approximate,
            });
        }
    }

    /// The keys of `grouping`, the grouping of `aggregate`, as the scope's
    /// `GROUP BY`, with the high-cardinality source columns their values
    /// are made from: a column the block computes before its calls is read
    /// as its definition, and every column as the source columns its value
    /// is made from.
    fn emit_group_by(
        &mut self,
        current: ScopeIdentity,
        site: ReadSite<'a>,
        aggregate: &RelPlan,
        grouping: &GroupingSpec,
    ) {
        if !self.scope_mut(current).group_by.is_empty() {
            return;
        }
        let keys: Vec<&crate::ir::plan::GroupKey> = match grouping {
            GroupingSpec::None => Vec::new(),
            GroupingSpec::Standard(k) | GroupingSpec::Cube(k) | GroupingSpec::Rollup(k) => {
                k.iter().collect()
            }
            GroupingSpec::GroupingSets(sets) => sets.keys.iter().collect(),
            GroupingSpec::All { keys: k, .. } => k.iter().collect(),
        };
        // Collect the distinct high-cardinality columns across every
        // grouping key, deduplicated by ColumnId (two same-named
        // columns from different tables are genuinely two keys). A key
        // column is high-cardinality by the first source column its value
        // is made from that is, never by the name an alias, a CTE or a
        // derived table gives it, and is listed by that source's name; one
        // made from several, as through a set operation's branches, counts
        // once, and so does a source two keys are made from. One entry is
        // the ordinary per-entity rollup; two or more multiply the group
        // count toward one group per row — the rule counts them in YAML.
        let mut hicard_cids: Vec<crate::ir::ColumnId> = Vec::new();
        let mut hicard_sources: Vec<crate::ir::ColumnId> = Vec::new();
        let mut hicard_names: Vec<IdentName> = Vec::new();
        for k in keys {
            let mut cols = Vec::new();
            self.collect_referenced_columns(&k.expr, &mut cols);
            // A definition reads only the columns before it, so this ends.
            let mut at = 0;
            while let Some(&cid) = cols.get(at) {
                match aggregate.computed_before_calls_at(cid) {
                    Some((_, item)) => {
                        cols.remove(at);
                        self.collect_referenced_columns(&item.expr, &mut cols);
                    }
                    None => at += 1,
                }
            }
            for cid in cols {
                if hicard_cids.contains(&cid) {
                    continue;
                }
                let source = self.reasoning.value_sources(cid).and_then(|sources| {
                    sources
                        .into_iter()
                        .find(|source| self.reasoning.is_high_cardinality_column(*source))
                });
                let Some(source) = source else {
                    continue;
                };
                hicard_cids.push(cid);
                if hicard_sources.contains(&source) {
                    continue;
                }
                hicard_sources.push(source);
                if self.bindings.get(source).is_some() {
                    hicard_names.push(self.names.written_name_of(
                        source,
                        self.bindings,
                        self.ctx.source,
                    ));
                }
            }
            let projected = match self.presented_keys.get(&k.output) {
                Some(presented) => presented.clone(),
                None => self.at_site(site, |w| w.project_scalar_expr(&k.expr)),
            };
            self.scope_mut(current).group_by.push(projected);
        }
        if !hicard_names.is_empty() {
            let scope = self.scope_mut(current);
            scope.has_high_cardinality_group_by = true;
            scope.high_cardinality_group_by_columns = hicard_names;
        }
    }

    fn emit_window_calls(
        &mut self,
        current: ScopeIdentity,
        site: ReadSite<'a>,
        calls: &[WindowCall],
    ) {
        for call in calls {
            let function =
                window_function_for(&call.func, call.args.len(), self.ctx.function_catalog);
            // A subquery in the call sits where the call's output is read.
            let position = self.call_position(current, call.output);
            let (args, partition_by, order_by, frame) = self.at_position(site, position, |w| {
                let args = call
                    .args
                    .iter()
                    .map(|a| w.project_scalar_expr(a))
                    .collect::<Vec<_>>();
                let partition_by = call
                    .partition_by
                    .iter()
                    .map(|e| w.project_scalar_expr(e))
                    .collect::<Vec<_>>();
                let order_by = call
                    .order_by
                    .iter()
                    .map(|k| w.project_order_by_event(k))
                    .collect::<Vec<_>>();
                let frame = call.frame.as_ref().map(|f| w.project_window_frame(f));
                (args, partition_by, order_by, frame)
            });
            // Window is non-deterministic iff its function resolves to
            // a volatile catalog entry, OR any of its IR-side scalar
            // args / partition keys / order keys reaches a volatile
            // catalog entry. Drives `Q-WIN-NONDET`.
            let fc = self.ctx.function_catalog;
            let volatile = self.reasoning.volatile_columns();
            let deterministic =
                !crate::ir::volatile_expr::resolved_func_is_volatile(&call.func, fc)
                    && !call
                        .args
                        .iter()
                        .any(|a| crate::ir::volatile_expr::expr_is_volatile(a, volatile, fc))
                    && !call
                        .partition_by
                        .iter()
                        .any(|p| crate::ir::volatile_expr::expr_is_volatile(p, volatile, fc))
                    && !call
                        .order_by
                        .iter()
                        .any(|k| crate::ir::volatile_expr::expr_is_volatile(&k.expr, volatile, fc));
            // High-cardinality PARTITION BY: at least one partition
            // key reaches a column the IR's `is_high_cardinality_column`
            // classifies as high-cardinality (name-pattern + catalog
            // row-count heuristic). Drives `Q-WIN-HICARD-CENH`.
            let partition_high_cardinality =
                self.partition_keys_high_cardinality(&call.partition_by);
            self.scope_mut(current).window_functions.push(WindowEvent {
                function,
                args,
                partition_by,
                order_by,
                frame,
                deterministic,
                partition_high_cardinality,
                source_span: Some(call.span),
            });
        }
        // Compute the per-scope "distinct non-empty PARTITION BY
        // signatures across all window calls" rollup that drives
        // `Q-WIN-MULTIPART`. Predicate-DSL has no `distinct-count`
        // quantifier, so the count is pre-computed here and recorded
        // as a single bool on the scope. The signature is built from
        // the IR-side `ScalarExpr` tree (not the projected public
        // `Expr`) so it uses stable `ColumnId`s rather than span-
        // sensitive Debug renderings — two windows partitioning on
        // the same source column hash to the same signature even
        // when their literal positions in the SQL differ.
        let mut signatures: std::collections::HashSet<String> = std::collections::HashSet::new();
        for call in calls {
            if call.partition_by.is_empty() {
                continue;
            }
            let sig = call
                .partition_by
                .iter()
                .map(ir_scalar_signature)
                .collect::<Vec<_>>()
                .join(",");
            signatures.insert(sig);
        }
        self.scope_mut(current).has_multiple_partition_schemes = signatures.len() >= 2;
    }

    fn emit_order_by(&mut self, current: ScopeIdentity, site: ReadSite<'a>, keys: &[SortKey]) {
        if !self.scope_mut(current).order_by.is_empty() {
            return;
        }
        let projected: Vec<OrderByEvent> = self.at_site(site, |w| {
            keys.iter().map(|k| w.project_order_by_event(k)).collect()
        });
        self.scope_mut(current).order_by = projected;
    }

    /// The scope kind of the CTE `cte`.
    fn cte_scope_kind(&mut self, cte: &crate::ir::plan::CteBinding, recursive: bool) -> ScopeKind {
        use crate::facts::query::{CteCycleEvent, CteSearchEvent, CteSearchOrder};
        let name = |(text, span): &(String, Span)| {
            PublicIdentName::written_as(text, *span, crate::dialect::NameKind::Column)
        };
        // The column list's names: the CTE's columns, named as written.
        let columns = match &cte.declared_columns {
            Some(_) => cte
                .output_columns
                .iter()
                .filter_map(|column| {
                    let expr = self.project_scalar_expr(&ScalarExpr::Column {
                        column: *column,
                        span: cte.name_span,
                    });
                    if let Expr::Column { column } = expr {
                        Some(column.name)
                    } else {
                        None
                    }
                })
                .collect(),
            None => Vec::new(),
        };
        let options = cte.options.as_deref();
        ScopeKind::Cte {
            name: relation_name(self.ctx.source, &cte.name, cte.name_span),
            recursive,
            columns,
            materialized: options.and_then(|options| options.materialized),
            search: options
                .and_then(|options| options.search.as_ref())
                .map(|search| CteSearchEvent {
                    order: if search.depth_first {
                        CteSearchOrder::Depth
                    } else {
                        CteSearchOrder::Breadth
                    },
                    by: search.by.iter().map(name).collect(),
                    set: name(&search.set),
                }),
            cycle: options
                .and_then(|options| options.cycle.as_ref())
                .map(|cycle| CteCycleEvent {
                    columns: cycle.columns.iter().map(name).collect(),
                    mark: name(&cycle.mark),
                    path: name(&cycle.path),
                }),
            max_recursion: options
                .and_then(|options| options.max_recursion.as_ref())
                .map(|level| self.project_scalar_expr(level)),
        }
    }

    /// A `PIVOT`'s event.
    fn project_pivot(
        &mut self,
        aggregates: &[AggregateCall],
        pivot_columns: &[ColumnId],
        values: &crate::ir::plan::PivotValues,
        default_on_null: &Option<ScalarExpr>,
        span: Span,
    ) -> crate::facts::query::PivotEvent {
        use crate::ir::plan::PivotValues;
        let aggregates = aggregates
            .iter()
            .map(|call| crate::facts::query::PivotAggregate {
                function: aggregate_function_for(
                    &call.func,
                    call.distinct,
                    call.args.len(),
                    self.ctx.function_catalog,
                ),
                args: call
                    .args
                    .iter()
                    .map(|a| self.project_scalar_expr(a))
                    .collect(),
            })
            .collect();
        let (listed, values_any, values_query) = match values {
            PivotValues::ValueList(listed) => (listed.as_slice(), false, false),
            PivotValues::Any { .. } => (&[][..], true, false),
            PivotValues::Subquery(_) => (&[][..], false, true),
            PivotValues::Opaque { .. } => (&[][..], false, false),
        };
        let column = |column: &ColumnId| ScalarExpr::Column {
            column: *column,
            span,
        };
        let taken = match pivot_columns {
            [only] => column(only),
            [] | [_, _, ..] => ScalarExpr::Row {
                elements: pivot_columns.iter().map(column).collect(),
                span,
            },
        };
        crate::facts::query::PivotEvent {
            aggregates,
            for_column: self.project_scalar_expr(&taken),
            values: listed.iter().map(|v| self.project_scalar_expr(v)).collect(),
            values_any,
            values_query,
            default_on_null: default_on_null
                .as_ref()
                .map(|v| self.project_scalar_expr(v)),
        }
    }

    /// A `MATCH_RECOGNIZE`'s event.
    fn project_match_recognize(
        &mut self,
        body: &crate::ir::plan::MatchRecognizeBody,
    ) -> crate::facts::query::MatchRecognizeEvent {
        use crate::facts::query::{AfterMatchSkipKind, MatchRecognizeEvent, RowsPerMatchKind};
        use crate::ir::plan::{AfterMatchSkip, RowsPerMatch};
        MatchRecognizeEvent {
            partition_by: body
                .partition_by
                .iter()
                .map(|key| self.project_scalar_expr(&key.expr))
                .collect(),
            order_by: body
                .order_by
                .iter()
                .map(|key| self.project_order_by_event(key))
                .collect(),
            measures: body
                .measures
                .iter()
                .map(|measure| {
                    self.project_scalar_expr(&ScalarExpr::Column {
                        column: measure.output,
                        span: measure.span,
                    })
                })
                .collect(),
            pattern: pattern_text(&body.pattern, &body.symbols),
            rows_per_match: match body.rows_per_match {
                RowsPerMatch::OneRow => RowsPerMatchKind::One,
                RowsPerMatch::AllRows(_) => RowsPerMatchKind::All,
            },
            after_match_skip: match body.after_match_skip {
                AfterMatchSkip::PastLastRow => AfterMatchSkipKind::PastLastRow,
                AfterMatchSkip::ToNextRow => AfterMatchSkipKind::ToNextRow,
                AfterMatchSkip::ToFirst(_) => AfterMatchSkipKind::ToFirst,
                AfterMatchSkip::ToLast(_) => AfterMatchSkipKind::ToLast,
            },
        }
    }

    /// How a read samples its table.
    fn project_sample_read(
        &mut self,
        sample: &crate::ir::plan::TableSample,
    ) -> crate::facts::query::SampleRead {
        use crate::facts::query::{SampleMethod, SampleRead, SampleUnit};
        use crate::ir::plan::{SampleKeyword, SampleSize};
        let (size, unit, buckets) = match &sample.size {
            SampleSize::Probability(size) => {
                (self.project_scalar_expr(size), SampleUnit::Percent, None)
            }
            SampleSize::Rows(size) => (self.project_scalar_expr(size), SampleUnit::Rows, None),
            SampleSize::Bucket { bucket, buckets } => (
                self.project_scalar_expr(bucket),
                SampleUnit::Bucket,
                Some(self.project_scalar_expr(buckets)),
            ),
        };
        let seed = sample
            .seed
            .as_ref()
            .or(sample.repeatable.as_ref())
            .map(|seed| self.project_scalar_expr(seed));
        SampleRead {
            method: sample.method_keyword.map(|method| match method {
                SampleKeyword::Bernoulli | SampleKeyword::Row => SampleMethod::Bernoulli,
                SampleKeyword::System | SampleKeyword::Block => SampleMethod::System,
            }),
            size,
            unit,
            buckets,
            seed,
        }
    }

    /// A SQL Server full-text predicate, the call `args` with the keyword
    /// argument among `non_values` that gives its shape.
    fn project_full_text_search(
        &mut self,
        args: &[ScalarExpr],
        non_values: &[crate::ir::scalar::NonValueArg],
    ) -> Expr {
        use crate::error::ExpectInvariant;
        use crate::facts::expr::{FullTextPredicate, FullTextSearchExpr};
        use crate::ir::scalar::NonValue;
        let shape = non_values.iter().find_map(|arg| match arg.value {
            NonValue::Keyword(crate::ast::ArgKeyword::FullText {
                kind,
                columns,
                language,
            }) => Some((kind, columns, language)),
            NonValue::Keyword(
                crate::ast::ArgKeyword::Trim(_)
                | crate::ast::ArgKeyword::NormalForm(_)
                | crate::ast::ArgKeyword::TextSearch(_),
            )
            | NonValue::Type(_)
            | NonValue::Unit(_)
            | NonValue::Name(_)
            | NonValue::Stage { .. } => None,
        });
        let (kind, columns, language) =
            shape.expect_invariant("a full-text call carries its shape");
        let listed = columns.map_or(0, |n| n as usize).min(args.len());
        let mut projected: Vec<Expr> = args.iter().map(|a| self.project_scalar_expr(a)).collect();
        let rest = projected.split_off(listed);
        let mut rest = rest.into_iter();
        let search = rest
            .next()
            .expect_invariant("a full-text call has its search");
        Expr::FullTextSearch {
            full_text_search: FullTextSearchExpr {
                predicate: match kind {
                    crate::ast::AstFullTextKind::Contains => FullTextPredicate::Contains,
                    crate::ast::AstFullTextKind::Freetext => FullTextPredicate::Freetext,
                },
                columns: projected,
                all_columns: columns.is_none(),
                search: Box::new(search),
                language: rest.next().filter(|_| language).map(Box::new),
            },
        }
    }

    fn project_order_by_event(&mut self, key: &SortKey) -> OrderByEvent {
        OrderByEvent {
            expr: self.project_scalar_expr(&key.expr),
            direction: if key.ascending {
                OrderDirection::Asc
            } else {
                OrderDirection::Desc
            },
            nulls: match key.nulls_first {
                Some(true) => NullsOrdering::First,
                Some(false) => NullsOrdering::Last,
                None => NullsOrdering::Default,
            },
            collation: key.collation.as_ref().map(|(written, span)| {
                WrittenText::at(
                    crate::ir::span_extract::literal_value_or_name(written),
                    *span,
                )
            }),
        }
    }

    fn project_window_frame(&mut self, frame: &IrWindowFrame) -> PublicWindowFrame {
        PublicWindowFrame {
            kind: match frame.mode {
                FrameMode::Rows => WindowFrameKind::Rows,
                FrameMode::Range => WindowFrameKind::Range,
                FrameMode::Groups => WindowFrameKind::Groups,
            },
            start: self.project_frame_bound(&frame.start),
            end: self.project_frame_bound(&frame.end),
            exclusion: match frame.exclusion {
                FrameExclusion::NoOthers => Some(WindowFrameExclusion::NoOthers),
                FrameExclusion::CurrentRow => Some(WindowFrameExclusion::CurrentRow),
                FrameExclusion::Group => Some(WindowFrameExclusion::Group),
                FrameExclusion::Ties => Some(WindowFrameExclusion::Ties),
            },
        }
    }

    fn project_frame_bound(&mut self, bound: &FrameBound) -> WindowFrameBound {
        match bound {
            FrameBound::UnboundedPreceding => WindowFrameBound::UnboundedPreceding,
            FrameBound::UnboundedFollowing => WindowFrameBound::UnboundedFollowing,
            FrameBound::CurrentRow => WindowFrameBound::CurrentRow,
            FrameBound::Preceding(e) => WindowFrameBound::Preceding {
                offset: self.project_scalar_expr(e),
            },
            FrameBound::Following(e) => WindowFrameBound::Following {
                offset: self.project_scalar_expr(e),
            },
        }
    }

    // ── Expression projection ─────────────────────────────────────────────

    /// `expr`, the value of a row that is in no query, as facts.
    pub(super) fn project_value(&mut self, expr: &ScalarExpr) -> Expr {
        self.project_scalar_expr(expr)
    }

    /// As [`Self::project_value`], `expr` a condition: `TRUE` where it, or a
    /// value a `CASE` or a call of a choosing function (`IFF`) gives in it,
    /// holds for every row whatever the values are.
    pub(super) fn project_condition(&mut self, expr: &ScalarExpr) -> Expr {
        let source = self.ctx.source;
        if crate::ir::always_true::is_always_true(expr, source, None, self.bindings, None) {
            // The engine's reading of the condition, which no literal writes.
            return Expr::Literal {
                literal: LiteralValue::Bool { value: true },
                origin: TextOrigin::Plain,
            };
        }
        match expr {
            ScalarExpr::Case {
                operand,
                branches,
                else_,
                ..
            } => Expr::Case {
                case: CaseExpr {
                    operand: operand
                        .as_ref()
                        .map(|operand| Box::new(self.project_condition(operand))),
                    branches: branches
                        .iter()
                        .map(|(condition, result)| CaseBranch {
                            condition: self.project_condition(condition),
                            result: self.project_condition(result),
                        })
                        .collect(),
                    else_branch: else_
                        .as_ref()
                        .map(|other| Box::new(self.project_condition(other))),
                },
            },
            ScalarExpr::FuncCall {
                func,
                args,
                named_args,
                non_values,
                span,
                ..
            } if self.ctx.function_catalog.evaluation_of(func).is_some() => {
                let args = args.iter().map(|a| self.project_condition(a)).collect();
                self.project_call(func, args, named_args, non_values, *span)
            }
            ScalarExpr::Cast {
                expr,
                target_type,
                kind,
                ..
            } => Expr::Cast {
                cast: CastExpr {
                    expr: Box::new(self.project_condition(expr)),
                    target_type: target_type.data_type.as_ref().clone(),
                    cast_kind: *kind,
                },
            },
            // A value of its own.
            ScalarExpr::Lit { .. }
            | ScalarExpr::Column { .. }
            | ScalarExpr::OuterRef { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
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
            | ScalarExpr::Opaque { .. } => self.project_scalar_expr(expr),
        }
    }

    /// The call of `func` at `span` with `args`, its arguments by position.
    fn project_call(
        &mut self,
        func: &ResolvedFunc,
        args: Vec<Expr>,
        named_args: &[(crate::context::node_metadata::IdentKey, ScalarExpr)],
        non_values: &[crate::ir::scalar::NonValueArg],
        span: Span,
    ) -> Expr {
        let (is_temporal, is_deterministic, is_aggregate, is_window) =
            classify_resolved_func(func, self.ctx.function_catalog);
        let (name, schema) =
            resolved_func_name_and_schema(func, self.ctx.function_catalog, self.ctx.source);
        Expr::FuncCall {
            func_call: FuncCallExpr {
                name,
                schema,
                args,
                named_args: named_args
                    .iter()
                    .map(|(name, value)| NamedArgument {
                        // A named argument's name is written as an identifier.
                        name: PublicIdentName::from_parts(
                            name.as_str(),
                            name.as_str(),
                            TextOrigin::Plain,
                        ),
                        value: self.project_scalar_expr(value),
                    })
                    .collect(),
                stages: stage_arguments(non_values),
                is_temporal,
                is_deterministic,
                is_aggregate,
                is_window,
                catalog_resolved: match func {
                    ResolvedFunc::Resolved { .. } => true,
                    ResolvedFunc::Unresolved { .. } => false,
                },
                source_span: Some(span),
            },
        }
    }

    /// The read at `span` of `column`, a parameter of the policy or function
    /// whose expression is read.
    fn parameter_read(&self, column: ColumnId, span: Span) -> Expr {
        let position = self.ctx.parameters.iter().position(|one| *one == column);
        Expr::Parameter {
            parameter: ParameterRef {
                name: Some(IdentName::written_as(
                    span_slice(span, self.ctx.source).trim(),
                    span,
                    crate::dialect::NameKind::Column,
                )),
                position: position.and_then(|position| u32::try_from(position).ok()),
                kind: ParameterKind::ProcArg,
            },
        }
    }

    fn project_scalar_expr(&mut self, expr: &ScalarExpr) -> Expr {
        match expr {
            ScalarExpr::Row { elements, .. } => Expr::Tuple {
                elements: elements
                    .iter()
                    .map(|e| self.project_scalar_expr(e))
                    .collect(),
            },
            ScalarExpr::Column { column, span } | ScalarExpr::OuterRef { column, span, .. }
                if self.ctx.parameters.contains(column) =>
            {
                self.parameter_read(*column, *span)
            }
            ScalarExpr::Column { column, span } => {
                match self.written_keys.reads.get(&(*column, *span)).copied() {
                    Some(written) => self.project_scalar_expr(written),
                    None => Expr::Column {
                        column: self.column_ref_from_id(*column, Some(*span)),
                    },
                }
            }
            ScalarExpr::OuterRef { column, span, .. } => Expr::OuterColumn {
                outer_column: OuterColumnRef {
                    column: self.column_ref_from_id(*column, Some(*span)),
                    depth: 1,
                },
            },
            ScalarExpr::Lit { value, span } => Expr::Literal {
                literal: literal_value(value),
                origin: TextOrigin::Value(*span),
            },
            ScalarExpr::BinOp {
                op, left, right, ..
            } => {
                let left = self.project_scalar_expr(left);
                let right = self.project_scalar_expr(right);
                match op.as_logical_op() {
                    Some(connective) => {
                        Expr::logical_chain(project_logical_op(connective), [left, right])
                    }
                    None => Expr::BinaryOp {
                        binary_op: BinaryOpExpr {
                            op: project_bin_op_kind(*op),
                            left: Box::new(left),
                            right: Box::new(right),
                            escape: None,
                        },
                    },
                }
            }
            // Projected flat: re-nesting the chain would make this walk
            // recurse once per operand.
            ScalarExpr::LogicalChain { op, operands, .. } => {
                let operands: Vec<Expr> = operands
                    .iter()
                    .map(|o| self.project_scalar_expr(o))
                    .collect();
                Expr::logical_chain(project_logical_op(*op), operands)
            }
            // Projected flat for the same reason; each operator as the
            // `BinOp` arm projects it.
            ScalarExpr::OperatorChain {
                operands,
                operators,
                ..
            } => Expr::OperatorChain {
                operator_chain: crate::facts::expr::OperatorChainExpr {
                    operands: operands
                        .iter()
                        .map(|o| self.project_scalar_expr(o))
                        .collect(),
                    operators: operators
                        .iter()
                        .map(|op| project_bin_op_kind(*op))
                        .collect(),
                },
            },
            // Project the typed pattern-match into this surface's native
            // binary-op form (`BinaryOp::Like` / `NotLike` / `Similar` /
            // …), with the escape it is written with.
            ScalarExpr::Like {
                kind,
                negated,
                quantifier: Some(quantifier),
                expr,
                pattern,
                escape,
                span,
            } => {
                use crate::ir::scalar::{LikeKind, Quantifier};
                // Each pattern, written as a list, or an array or query.
                let rhs = match pattern.as_ref() {
                    ScalarExpr::Row { elements, .. } => QuantifiedRhsExpr::List {
                        items: elements
                            .iter()
                            .map(|e| self.project_scalar_expr(e))
                            .collect(),
                    },
                    ScalarExpr::ScalarSubquery {
                        subquery,
                        correlates_with,
                        ..
                    } => QuantifiedRhsExpr::Subquery {
                        subquery: Box::new(self.build_subquery_expr(
                            subquery,
                            match quantifier {
                                Quantifier::Any => SubqueryKind::Any,
                                Quantifier::All => SubqueryKind::All,
                            },
                            !correlates_with.is_empty(),
                            *span,
                            Some(current_for_subquery_ref(self)),
                        )),
                    },
                    array => QuantifiedRhsExpr::Array {
                        array: Box::new(self.project_scalar_expr(array)),
                    },
                };
                Expr::QuantifiedCmp {
                    quantified_cmp: QuantifiedCmpExpr {
                        op: match kind {
                            LikeKind::Like => PublicComparisonOp::Like,
                            LikeKind::ILike => PublicComparisonOp::ILike,
                            LikeKind::RLike => PublicComparisonOp::MatchesRegex,
                            LikeKind::SimilarTo => PublicComparisonOp::Similar,
                        },
                        quantifier: project_quantifier(*quantifier),
                        negated: *negated,
                        lhs: Box::new(self.project_scalar_expr(expr)),
                        rhs,
                        escape: escape
                            .as_ref()
                            .map(|e| Box::new(self.project_scalar_expr(e))),
                        source_span: Some(*span),
                    },
                }
            }
            ScalarExpr::Like {
                kind,
                negated,
                quantifier: None,
                expr,
                pattern,
                escape,
                ..
            } => {
                use crate::ir::scalar::LikeKind;
                let op = match (*kind, *negated) {
                    (LikeKind::Like, false) => BinaryOp::Like,
                    (LikeKind::Like, true) => BinaryOp::NotLike,
                    (LikeKind::ILike, false) => BinaryOp::ILike,
                    (LikeKind::ILike, true) => BinaryOp::NotILike,
                    (LikeKind::SimilarTo, false) => BinaryOp::Similar,
                    (LikeKind::SimilarTo, true) => BinaryOp::NotSimilar,
                    (LikeKind::RLike, false) => BinaryOp::MatchesRegex,
                    (LikeKind::RLike, true) => BinaryOp::NotMatchesRegex,
                };
                Expr::BinaryOp {
                    binary_op: BinaryOpExpr {
                        op,
                        left: Box::new(self.project_scalar_expr(expr)),
                        right: Box::new(self.project_scalar_expr(pattern)),
                        escape: escape
                            .as_ref()
                            .map(|e| Box::new(self.project_scalar_expr(e))),
                    },
                }
            }
            ScalarExpr::UnaryOp { op, arg, span } => match project_unary_op_kind(*op) {
                Some(uo) => Expr::UnaryOp {
                    unary_op: UnaryOpExpr {
                        op: uo,
                        operand: Box::new(self.project_scalar_expr(arg)),
                    },
                },
                None => Expr::Opaque {
                    opaque: OpaqueExpr {
                        reason: OpaqueExprReason::DialectSpecificFunction,
                        rendered: span_slice(*span, self.ctx.source).to_string(),
                        origin: TextOrigin::Value(*span),
                    },
                },
            },
            ScalarExpr::FuncCall {
                args, non_values, ..
            } if non_values.iter().any(|arg| {
                matches!(
                    arg.value,
                    crate::ir::scalar::NonValue::Keyword(crate::ast::ArgKeyword::FullText { .. })
                )
            }) =>
            {
                self.project_full_text_search(args, non_values)
            }
            ScalarExpr::FuncCall {
                func,
                args,
                named_args,
                non_values,
                span,
                ..
            } => {
                let args = args.iter().map(|a| self.project_scalar_expr(a)).collect();
                self.project_call(func, args, named_args, non_values, *span)
            }
            ScalarExpr::Case {
                operand,
                branches,
                else_,
                ..
            } => Expr::Case {
                case: CaseExpr {
                    operand: operand
                        .as_ref()
                        .map(|o| Box::new(self.project_scalar_expr(o))),
                    branches: branches
                        .iter()
                        .map(|(c, r)| CaseBranch {
                            condition: self.project_scalar_expr(c),
                            result: self.project_scalar_expr(r),
                        })
                        .collect(),
                    else_branch: else_
                        .as_ref()
                        .map(|e| Box::new(self.project_scalar_expr(e))),
                },
            },
            ScalarExpr::Cast {
                expr,
                target_type,
                kind,
                ..
            } => Expr::Cast {
                cast: CastExpr {
                    expr: Box::new(self.project_scalar_expr(expr)),
                    target_type: target_type.data_type.as_ref().clone(),
                    cast_kind: *kind,
                },
            },
            ScalarExpr::InList {
                expr,
                list,
                negated,
                ..
            } => Expr::InList {
                in_list: InListExpr {
                    expr: Box::new(self.project_scalar_expr(expr)),
                    values: list.iter().map(|v| self.project_scalar_expr(v)).collect(),
                    negated: *negated,
                },
            },
            ScalarExpr::Between {
                expr,
                low,
                high,
                negated,
                ..
            } => {
                // Public surface has no dedicated `Between`. Lower to
                // `(expr >= low) AND (expr <= high)`, negating the
                // outer AND when `negated` is true.
                let projected = self.project_scalar_expr(expr);
                let low_projected = self.project_scalar_expr(low);
                let high_projected = self.project_scalar_expr(high);
                let lower_bound = Expr::BinaryOp {
                    binary_op: BinaryOpExpr {
                        op: BinaryOp::Gte,
                        left: Box::new(projected.clone()),
                        right: Box::new(low_projected),
                        escape: None,
                    },
                };
                let upper_bound = Expr::BinaryOp {
                    binary_op: BinaryOpExpr {
                        op: BinaryOp::Lte,
                        left: Box::new(projected),
                        right: Box::new(high_projected),
                        escape: None,
                    },
                };
                let chained = Expr::logical_chain(
                    crate::facts::expr::LogicalChainOp::And,
                    [lower_bound, upper_bound],
                );
                if *negated {
                    Expr::UnaryOp {
                        unary_op: UnaryOpExpr {
                            op: UnaryOp::Not,
                            operand: Box::new(chained),
                        },
                    }
                } else {
                    chained
                }
            }
            ScalarExpr::Exists {
                subquery,
                negated,
                correlates_with,
                span,
            } => self.project_subquery_expr(
                subquery,
                if *negated {
                    SubqueryKind::NotExists
                } else {
                    SubqueryKind::Exists
                },
                !correlates_with.is_empty(),
                *span,
                Some(current_for_subquery_ref(self)),
            ),
            ScalarExpr::ScalarSubquery {
                subquery,
                correlates_with,
                function_input,
                span,
            } => self.project_subquery_expr(
                subquery,
                if *function_input {
                    SubqueryKind::FunctionInput
                } else {
                    SubqueryKind::Scalar
                },
                !correlates_with.is_empty(),
                *span,
                Some(current_for_subquery_ref(self)),
            ),
            ScalarExpr::QuantifiedCmp {
                op,
                quantifier,
                negated,
                left,
                right,
                span,
            } => {
                let public_op = project_comparison_op(*op);
                let public_quantifier = project_quantifier(*quantifier);
                let lhs_projected = Box::new(self.project_scalar_expr(left));
                let rhs_projected = match right {
                    QuantifiedRhs::Subquery(subquery, correlates_with) => {
                        let subquery_expr = self.build_subquery_expr(
                            subquery,
                            quantified_subquery_kind(*op, *quantifier, *negated),
                            !correlates_with.is_empty(),
                            *span,
                            Some(current_for_subquery_ref(self)),
                        );
                        QuantifiedRhsExpr::Subquery {
                            subquery: Box::new(subquery_expr),
                        }
                    }
                    QuantifiedRhs::List(items) => QuantifiedRhsExpr::List {
                        items: items.iter().map(|e| self.project_scalar_expr(e)).collect(),
                    },
                    QuantifiedRhs::Array(array) => QuantifiedRhsExpr::Array {
                        array: Box::new(self.project_scalar_expr(array)),
                    },
                };
                Expr::QuantifiedCmp {
                    quantified_cmp: QuantifiedCmpExpr {
                        op: public_op,
                        quantifier: public_quantifier,
                        negated: *negated,
                        lhs: lhs_projected,
                        rhs: rhs_projected,
                        source_span: Some(*span),
                        escape: None,
                    },
                }
            }
            // The row is published as a tuple of its elements, the
            // comparison as the one over a scalar subquery or the
            // quantified one it states.
            ScalarExpr::RowCmp {
                op,
                quantifier,
                negated,
                left,
                left_span: _,
                subquery,
                correlates_with,
                subquery_span,
                span,
            } => {
                let row = Expr::Tuple {
                    elements: left.iter().map(|e| self.project_scalar_expr(e)).collect(),
                };
                let correlated = !correlates_with.is_empty();
                let scope = Some(current_for_subquery_ref(self));
                match quantifier {
                    None => Expr::BinaryOp {
                        binary_op: BinaryOpExpr {
                            op: project_bin_op_kind(crate::ir::scalar::BinOpKind::Cmp(*op)),
                            left: Box::new(row),
                            right: Box::new(self.project_subquery_expr(
                                subquery,
                                SubqueryKind::Scalar,
                                correlated,
                                *subquery_span,
                                scope,
                            )),
                            escape: None,
                        },
                    },
                    Some(quantifier) => {
                        let subquery = self.build_subquery_expr(
                            subquery,
                            quantified_subquery_kind(*op, *quantifier, *negated),
                            correlated,
                            *span,
                            scope,
                        );
                        Expr::QuantifiedCmp {
                            quantified_cmp: QuantifiedCmpExpr {
                                op: project_comparison_op(*op),
                                quantifier: project_quantifier(*quantifier),
                                negated: *negated,
                                lhs: Box::new(row),
                                rhs: QuantifiedRhsExpr::Subquery {
                                    subquery: Box::new(subquery),
                                },
                                source_span: Some(*span),
                                escape: None,
                            },
                        }
                    }
                }
            }
            ScalarExpr::WindowFn { call, .. } => Expr::Window {
                window: Box::new(WindowExpr {
                    function: window_function_for(
                        &call.func,
                        call.args.len(),
                        self.ctx.function_catalog,
                    ),
                    args: call
                        .args
                        .iter()
                        .map(|a| self.project_scalar_expr(a))
                        .collect(),
                    partition_by: call
                        .partition_by
                        .iter()
                        .map(|e| self.project_scalar_expr(e))
                        .collect(),
                    order_by: call
                        .order_by
                        .iter()
                        .map(|k| self.project_order_by_event(k))
                        .collect(),
                    frame: call.frame.as_ref().map(|f| self.project_window_frame(f)),
                }),
            },
            ScalarExpr::FieldAccess { base, path, .. } => {
                // Collapse path into a chain of FieldAccessExpr nodes;
                // each step becomes one outer `Expr::FieldAccess`. Index
                // steps map to `IndexAccess`.
                let mut acc = self.project_scalar_expr(base);
                for step in path {
                    use crate::ir::scalar::FieldStep;
                    acc = match step {
                        FieldStep::Field(name) => Expr::FieldAccess {
                            field_access: FieldAccessExpr {
                                object: Box::new(acc),
                                field: PublicIdentName::plain_as(
                                    name,
                                    crate::dialect::NameKind::Column,
                                ),
                            },
                        },
                        FieldStep::Index(i) => Expr::IndexAccess {
                            index_access: crate::facts::expr::IndexAccessExpr {
                                collection: Box::new(acc),
                                // An element's position in a path, not a value.
                                index: Box::new(Expr::Literal {
                                    literal: LiteralValue::Integer { value: *i },
                                    origin: TextOrigin::Plain,
                                }),
                            },
                        },
                        FieldStep::IndexExpr(e) => Expr::IndexAccess {
                            index_access: crate::facts::expr::IndexAccessExpr {
                                collection: Box::new(acc),
                                index: Box::new(self.project_scalar_expr(e)),
                            },
                        },
                        FieldStep::Slice { lower, upper } => Expr::SliceAccess {
                            slice_access: crate::facts::expr::SliceAccessExpr {
                                collection: Box::new(acc),
                                lower: lower
                                    .as_deref()
                                    .map(|bound| Box::new(self.project_scalar_expr(bound))),
                                upper: upper
                                    .as_deref()
                                    .map(|bound| Box::new(self.project_scalar_expr(bound))),
                            },
                        },
                    };
                }
                acc
            }
            ScalarExpr::Lambda { span, .. } => Expr::Opaque {
                opaque: OpaqueExpr {
                    reason: OpaqueExprReason::DialectSpecificFunction,
                    rendered: span_slice(*span, self.ctx.source).to_string(),
                    origin: TextOrigin::Value(*span),
                },
            },
            ScalarExpr::PatternVarRef { column, span, .. } => Expr::Column {
                column: self.column_ref_from_id(*column, Some(*span)),
            },
            ScalarExpr::Opaque { span, reason } => Expr::Opaque {
                opaque: OpaqueExpr {
                    reason: classify_ir_opaque_reason(reason),
                    rendered: span_slice(*span, self.ctx.source).to_string(),
                    origin: TextOrigin::Value(*span),
                },
            },
        }
    }

    fn project_subquery_expr(
        &mut self,
        subquery: &RelPlan,
        kind: SubqueryKind,
        correlated: bool,
        span: Span,
        scope_for_ref: Option<ScopeIdentity>,
    ) -> Expr {
        Expr::Subquery {
            subquery: self.build_subquery_expr(subquery, kind, correlated, span, scope_for_ref),
        }
    }

    /// Project the subquery's `QueryFacts`, register a `SubqueryRef`
    /// witness in the enclosing scope (when requested), and return the
    /// typed [`SubqueryExpr`]. Callers wrap as needed: `Expr::Subquery`
    /// for direct embedding, or carry into a structured parent like
    /// [`QuantifiedRhsExpr::Subquery`].
    fn build_subquery_expr(
        &mut self,
        subquery: &RelPlan,
        kind: SubqueryKind,
        correlated: bool,
        span: Span,
        scope_for_ref: Option<ScopeIdentity>,
    ) -> SubqueryExpr {
        // Recursively project the subquery's QueryFacts (its own outer
        // scope at index 0). Bindings are shared with the enclosing
        // statement; DerivedFacts is recomputed on the subtree because
        // the outer-only flags must reflect the subquery's own scope
        // boundaries, not the enclosing one's.
        let inner_derived = derive_facts_from_plan(
            self.ctx.source,
            subquery,
            self.bindings,
            self.ctx.function_catalog,
        );
        // The subquery's reasoning is a view of this one's statement.
        let inner_reasoning = self.reasoning.nested(subquery);
        let inner_facts = project_query_facts_with_outer_ctes(
            subquery,
            self.bindings,
            &inner_derived,
            self.ctx,
            &self.cte_bindings_in_scope,
            inner_reasoning.as_ref(),
            Some(&crate::ir::correlation::plan_referenced_columns(subquery)),
            self.nested,
        );
        self.nested_clauses
            .extend(inner_facts.clauses.iter().copied());
        self.assigns_variables
            .extend(inner_facts.assigns_variables.iter().cloned());
        self.query_hints
            .extend(inner_facts.query_hints.iter().cloned());
        self.optimizer_hints
            .extend(inner_facts.hints.iter().cloned());
        self.xml_namespaces
            .extend(inner_facts.xml_namespaces.iter().cloned());

        // Surface a SubqueryRef witness in the enclosing scope so rules
        // can audit subquery presence by quantifier without traversing
        // expression trees. The `position` field is stamped from the
        // walker's structural-position context (set by the
        // `project_scalar_expr_at` call sites in `walk`), so rules like
        // Q-SUBQ-SCALAR that only care about projection-list subqueries
        // can filter on `position: projection` even when the subquery
        // is nested inside a function call.
        if let Some(scope) = scope_for_ref {
            let position = self.current_subquery_position;
            // A correlated subquery nested in this one runs once per row
            // of its own block, at whatever depth: it is listed in this
            // scope too, as it stands in its own.
            let nested: Vec<SubqueryRef> = inner_facts
                .scopes
                .iter()
                .flat_map(|inner| &inner.scalar_subqueries)
                .filter(|nested| nested.correlated)
                .map(|nested| SubqueryRef {
                    scope_id: scope,
                    ..nested.clone()
                })
                .collect();
            let witnesses = &mut self.scope_mut(scope).scalar_subqueries;
            witnesses.push(SubqueryRef {
                kind,
                correlated,
                scope_id: scope,
                source_span: Some(span),
                position,
            });
            witnesses.extend(nested);
            // The subquery's scopes are scopes of this statement too, as
            // its own facts give them, numbered after this one's.
            let offset = self.next_scope_id;
            let top = match kind {
                SubqueryKind::Scalar => ScopeKind::ScalarSubquery,
                SubqueryKind::Exists | SubqueryKind::NotExists => ScopeKind::ExistsSubquery,
                SubqueryKind::InSubquery | SubqueryKind::NotInSubquery => ScopeKind::InSubquery,
                SubqueryKind::Lateral => ScopeKind::LateralSubquery,
                SubqueryKind::Any | SubqueryKind::All => ScopeKind::QuantifiedSubquery,
                SubqueryKind::FunctionInput => ScopeKind::FunctionInputSubquery,
            };
            for (at, inner) in inner_facts.scopes.iter().enumerate() {
                let mut moved = scope_moved(inner, offset);
                if at == 0 {
                    moved.kind = top.clone();
                }
                self.scopes.push(moved);
                self.next_scope_id += 1;
            }
        }

        let place = self
            .nested
            .hold(inner_facts, subquery.one_value().is_some());
        SubqueryExpr {
            kind,
            correlated,
            source_span: Some(span),
            inner_facts: place,
        }
    }

    /// True iff `col`, read at `site`, may be NULL because the catalog
    /// declares a column it reads nullable: `ColumnRef.nullability` there
    /// is `catalog_nullable`. A column NULL only where a join pads it or
    /// an operator makes it is not. Used by aggregate emission to
    /// populate [`AggregateEvent::on_nullable_argument`].
    fn column_is_known_nullable(&self, site: ReadSite<'_>, col: ColumnId) -> bool {
        self.nullability_at(site, col).declared_nullable()
    }

    /// True iff any partition-by key reaches a column the IR
    /// classifies as high-cardinality (name pattern + catalog
    /// row-count heuristic). Name-pattern check fires regardless
    /// of whether a catalog is attached; catalog refines.
    fn partition_keys_high_cardinality(&self, partition_by: &[ScalarExpr]) -> bool {
        let mut cols = Vec::new();
        for p in partition_by {
            self.collect_referenced_columns(p, &mut cols);
        }
        cols.iter()
            .any(|cid| self.reasoning.is_high_cardinality_column(*cid))
    }

    /// Union of taint labels reachable from any column reference
    /// inside `expr`. Walks the closed [`ScalarExpr`] enum, collects
    /// every referenced [`ColumnId`], looks up each one's catalog
    /// metadata, and projects the catalog `tags` slice through the
    /// public [`TaintLabel`] taxonomy. Subquery bodies (`Exists`,
    /// `ScalarSubquery`, `QuantifiedCmp` over a subquery RHS) are
    /// intentionally not descended into — they carry their own
    /// scope-local projections.
    fn taint_labels_for_expr(&self, expr: &ScalarExpr) -> Vec<crate::facts::catalog::TaintLabel> {
        let Some(catalog) = self.ctx.catalog else {
            return Vec::new();
        };
        use crate::ir::CatalogContext;
        let mut read: Vec<ColumnId> = Vec::new();
        self.collect_referenced_columns(expr, &mut read);
        let mut cols: Vec<ColumnId> = Vec::new();
        for column in read {
            self.collect_value_columns(column, &mut cols);
        }
        let mut labels: Vec<crate::facts::catalog::TaintLabel> = Vec::new();
        for cid in cols {
            if let Some(meta) = catalog.column_metadata(cid) {
                for projected in project_taint_labels(&meta.tags) {
                    if !labels.contains(&projected) {
                        labels.push(projected);
                    }
                }
            }
        }
        labels
    }

    /// The columns `column` may hold the value of: itself, or, where a
    /// join merges it, those of the columns the join keeps: both for an
    /// inner and a full join, the preserved side's for a join that keeps
    /// one side.
    fn collect_value_columns(&self, column: ColumnId, out: &mut Vec<ColumnId>) {
        use crate::ir::column::MergedValue;
        use crate::ir::ColumnOrigin;
        match self.bindings.get(column).map(|binding| &binding.origin) {
            Some(ColumnOrigin::Merged { value, .. }) => match value {
                MergedValue::Side { kept, .. } => self.collect_value_columns(*kept, out),
                MergedValue::Both { .. } | MergedValue::Either { .. } => {
                    for side in value.sides() {
                        self.collect_value_columns(side, out);
                    }
                }
            },
            Some(
                ColumnOrigin::Table { .. }
                | ColumnOrigin::Computed { .. }
                | ColumnOrigin::SetOp { .. }
                | ColumnOrigin::OuterRef { .. }
                | ColumnOrigin::RecursiveRef { .. }
                | ColumnOrigin::Unattributed { .. }
                | ColumnOrigin::Variable { .. },
            )
            | None => {
                if !out.contains(&column) {
                    out.push(column);
                }
            }
        }
    }

    /// Merge the taint flowing into the projection's output `ColumnId`
    /// into `labels`. Taint reasoning propagates labels through
    /// aggregates, computed expressions, set ops, and cross-model
    /// `ModelRef` boundaries — every shape the source-walk in
    /// [`Self::taint_labels_for_expr`] cannot see because the
    /// per-`ColumnId` `column_metadata` channel is only seeded for
    /// `Scan` and `ModelRef` columns.
    ///
    /// Asked of the output column itself, so two outputs of one name
    /// each carry their own; labels already present are not duplicated.
    fn merge_ir_taint_for_output(
        &self,
        output: ColumnId,
        labels: &mut Vec<crate::facts::catalog::TaintLabel>,
    ) {
        extend_absent(labels, self.reasoning.output_taint_labels(output));
    }

    /// The public value-exposure for a projection's output
    /// column — the most-exposing class among its taint labels
    /// (`Value` when untainted), asked of the column as
    /// [`Self::merge_ir_taint_for_output`] asks.
    fn value_exposure_for_output(&self, output: ColumnId) -> crate::facts::catalog::ValueExposure {
        self.reasoning.output_value_exposure(output)
    }

    /// The partitions a write's target names (MySQL `PARTITION (p1, …)`).
    fn target_partitions(&self, clauses: TargetClauses<'_>) -> Vec<PublicIdentName> {
        clauses
            .partitions
            .iter()
            // A partition is an object of its table: MySQL compares its
            // name as it does an index's.
            .map(|at| {
                PublicIdentName::written_as(
                    slice_span_text(self.ctx.source, *at),
                    *at,
                    crate::dialect::NameKind::Object,
                )
            })
            .collect()
    }

    /// The partition columns a write's target gives values (Databricks
    /// `PARTITION (k = v, …)`).
    fn target_partition_values(
        &mut self,
        clauses: TargetClauses<'_>,
    ) -> Vec<crate::facts::query::PartitionValueFact> {
        clauses
            .partition_values
            .iter()
            .map(|partition| crate::facts::query::PartitionValueFact {
                column: PublicIdentName::written_as(
                    slice_span_text(self.ctx.source, partition.column),
                    partition.column,
                    crate::dialect::NameKind::Column,
                ),
                value: partition
                    .value
                    .as_ref()
                    .map(|value| self.project_scalar_expr(value)),
            })
            .collect()
    }

    /// Record and publish each column `assignment` writes of `table`,
    /// column `i` taking position `i` of its value
    /// ([`Self::publish_written_column`]). What a query's position reads,
    /// and what a column an `INSERT` writes holds (an upsert's
    /// `EXCLUDED.c`), is answered by reasoning alone. `unplaced` are the
    /// columns an `INSERT` with no column list writes, placed at no
    /// position of its source: a value that reads one has a source that is
    /// not known.
    fn publish_assignment(
        &mut self,
        table: &'a legacy_meta::TableRef,
        assignment: &crate::ir::plan::Assignment,
        unplaced: &[ColumnId],
    ) {
        use crate::ir::plan::AssignedValue;
        for (position, written) in assignment.columns.iter().enumerate() {
            let value = match &assignment.value {
                AssignedValue::Row(values) => values.get(position),
                AssignedValue::Query { .. } => None,
            };
            let read = value
                .map(|value| self.referenced_columns(value))
                .unwrap_or_default();
            let source = if read.iter().any(|column| unplaced.contains(column)) {
                ValueSource::PartlyUnknown
            } else {
                ValueSource::Known
            };
            let shape = WrittenShape {
                part: assignment.parts.get(position),
                value,
                default: false,
            };
            self.publish_written_column(table, *written, read, source, shape);
        }
        for variable in &assignment.variables {
            self.assigns_variables.push(IdentName::written_as(
                slice_span_text(self.ctx.source, variable.name),
                variable.name,
                crate::dialect::NameKind::Column,
            ));
        }
    }

    /// The columns `expr` reads ([`Self::collect_referenced_columns`]).
    fn referenced_columns(&self, expr: &ScalarExpr) -> Vec<ColumnId> {
        let mut read = Vec::new();
        self.collect_referenced_columns(expr, &mut read);
        read
    }

    /// Publish each column of its `INTO` table the rows `output` returns go
    /// into, written from the item at its position.
    fn publish_output_into(&mut self, output: Option<&'a crate::ir::plan::DmlOutput>) {
        let Some((output, target)) =
            output.and_then(|output| Some((output, output.into_target.as_ref()?)))
        else {
            return;
        };
        let positions = output.positional_columns();
        for (slot, written) in output.into_columns.iter().enumerate() {
            let (read, value) = read_at(positions.at(slot));
            self.publish_written_column(target, *written, read, value, WrittenShape::default());
        }
    }

    /// Record and publish `written`, a column of `table` an `INSERT`'s
    /// source, an `OUTPUT … INTO`, an `UPDATE` assignment, a `MERGE` branch or an upsert's
    /// update action writes from a value that reads the columns `read`.
    /// Where a catalog is attached, the column carries the tags the catalog
    /// attaches to it and those of the columns its value is drawn from, and
    /// says how much of them the value exposes. A column the value reads is drawn from itself, the
    /// columns a join merges into it, or the table column the plan pairs a
    /// reference's column with; where its `source` is known, reasoning
    /// adds the tags it finds on the written column's value and says the
    /// exposure, which is otherwise `Value`.
    fn publish_written_column(
        &mut self,
        table: &'a legacy_meta::TableRef,
        written: ColumnId,
        read: impl IntoIterator<Item = ColumnId>,
        source: ValueSource,
        shape: WrittenShape<'_>,
    ) {
        use crate::facts::catalog::ValueExposure;
        use crate::facts::query::WrittenColumnEvent;
        use crate::ir::{CatalogContext, ColumnOrigin};
        self.written_columns.push((table, written));
        let Some(binding) = self.bindings.get(written) else {
            return;
        };
        let source_span = match &binding.origin {
            ColumnOrigin::Computed { expr_span, .. } => Some(*expr_span),
            ColumnOrigin::Table { .. }
            | ColumnOrigin::Merged { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            | ColumnOrigin::Unattributed { .. }
            | ColumnOrigin::Variable { .. } => None,
        };
        let mut column_taint_labels = Vec::new();
        let mut value_taint_labels = Vec::new();
        if let Some(catalog) = self.ctx.catalog {
            if let Some(tags) = catalog.written_column_tags(written) {
                extend_absent(&mut column_taint_labels, project_taint_labels(tags));
            }
            let mut drawn = Vec::new();
            for column in read {
                self.collect_value_columns(column, &mut drawn);
            }
            for column in drawn {
                let source = self
                    .ctx
                    .scan_index
                    .and_then(|index| index.source_column(column, self.bindings))
                    .unwrap_or(column);
                if let Some(meta) = catalog.column_metadata(source) {
                    extend_absent(&mut value_taint_labels, project_taint_labels(&meta.tags));
                }
            }
        }
        let value_exposure = match source {
            ValueSource::Known => {
                self.merge_ir_taint_for_output(written, &mut value_taint_labels);
                self.value_exposure_for_output(written)
            }
            // Reasoning counts every column an unknown source may be.
            ValueSource::PartlyUnknown => ValueExposure::Value,
        };
        // A column of the target, named by the target's name for it where
        // the statement writes it.
        let naming = match &binding.origin {
            ColumnOrigin::Computed { expr_span, .. } | ColumnOrigin::Merged { expr_span, .. } => {
                ColumnNaming::WrittenAt(*expr_span)
            }
            ColumnOrigin::Table { span, .. }
            | ColumnOrigin::Unattributed { span, .. }
            | ColumnOrigin::Variable { span, .. } => ColumnNaming::WrittenAt(*span),
            ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. } => ColumnNaming::Text,
        };
        let mut column = column_name(&binding.display_name, naming);
        column.raw = self
            .names
            .spelled(written, self.bindings, self.ctx.source)
            .spelling(self.ctx.source, binding.display_name.as_str())
            .into_owned();
        use crate::ir::plan::WrittenPart;
        let named = |text: &str| IdentName::plain_as(text, crate::dialect::NameKind::Column);
        let (fields, slice, method) = match shape.part {
            Some(WrittenPart::Field(path)) => {
                (path.iter().map(|field| named(field)).collect(), false, None)
            }
            Some(WrittenPart::Slice) => (Vec::new(), true, None),
            Some(WrittenPart::Method(method)) => (Vec::new(), false, Some(named(method))),
            Some(WrittenPart::Whole) | None => (Vec::new(), false, None),
        };
        let default = shape.default
            || matches!(
                shape.value,
                Some(ScalarExpr::Lit {
                    value: Lit::Default,
                    ..
                })
            );
        let value = match default {
            true => None,
            false => shape.value.map(|value| self.project_scalar_expr(value)),
        };
        let sources = self.sources_of(written);
        self.written_tags.push(WrittenColumnEvent {
            table: project_metadata_table_ref(table, None),
            column,
            column_taint_labels,
            value_taint_labels,
            value_exposure,
            direct_sources: self.direct_sources_of(written, sources.as_deref()),
            sources,
            complete: match source {
                ValueSource::Known => self.sources_complete(written),
                // What an unknown source gives is among them.
                ValueSource::PartlyUnknown => self.reasoning.column_sources(written).is_none(),
            },
            source_span,
            fields,
            slice,
            method,
            default,
            value,
        });
    }

    /// The columns `expr` reads. A read of a group key the query wrote as
    /// the key's expression reads what that expression reads.
    fn collect_referenced_columns(&self, expr: &ScalarExpr, out: &mut Vec<ColumnId>) {
        match expr {
            ScalarExpr::Column { column, span } => {
                match self.written_keys.reads.get(&(*column, *span)).copied() {
                    Some(written) => self.collect_referenced_columns(written, out),
                    None => {
                        if !out.contains(column) {
                            out.push(*column);
                        }
                    }
                }
            }
            ScalarExpr::OuterRef { column, .. } => {
                if !out.contains(column) {
                    out.push(*column);
                }
            }
            ScalarExpr::PatternVarRef { column, .. } => {
                if !out.contains(column) {
                    out.push(*column);
                }
            }
            ScalarExpr::BinOp { left, right, .. } => {
                self.collect_referenced_columns(left, out);
                self.collect_referenced_columns(right, out);
            }
            ScalarExpr::LogicalChain { operands, .. }
            | ScalarExpr::OperatorChain { operands, .. } => {
                for operand in operands {
                    self.collect_referenced_columns(operand, out);
                }
            }
            ScalarExpr::Like {
                expr,
                pattern,
                escape,
                ..
            } => {
                self.collect_referenced_columns(expr, out);
                self.collect_referenced_columns(pattern, out);
                if let Some(e) = escape {
                    self.collect_referenced_columns(e, out);
                }
            }
            ScalarExpr::UnaryOp { arg, .. } => self.collect_referenced_columns(arg, out),
            ScalarExpr::Row { elements, .. } => {
                for e in elements {
                    self.collect_referenced_columns(e, out);
                }
            }
            ScalarExpr::FuncCall {
                args, named_args, ..
            } => {
                for a in args {
                    self.collect_referenced_columns(a, out);
                }
                for (_, a) in named_args {
                    self.collect_referenced_columns(a, out);
                }
            }
            ScalarExpr::Case {
                operand,
                branches,
                else_,
                ..
            } => {
                if let Some(o) = operand.as_ref() {
                    self.collect_referenced_columns(o, out);
                }
                for (c, r) in branches {
                    self.collect_referenced_columns(c, out);
                    self.collect_referenced_columns(r, out);
                }
                if let Some(e) = else_.as_ref() {
                    self.collect_referenced_columns(e, out);
                }
            }
            ScalarExpr::Cast { expr, .. } => self.collect_referenced_columns(expr, out),
            ScalarExpr::InList { expr, list, .. } => {
                self.collect_referenced_columns(expr, out);
                for e in list {
                    self.collect_referenced_columns(e, out);
                }
            }
            ScalarExpr::Between {
                expr, low, high, ..
            } => {
                self.collect_referenced_columns(expr, out);
                self.collect_referenced_columns(low, out);
                self.collect_referenced_columns(high, out);
            }
            ScalarExpr::QuantifiedCmp { left, right, .. } => {
                self.collect_referenced_columns(left, out);
                match right {
                    QuantifiedRhs::List(items) => {
                        for e in items {
                            self.collect_referenced_columns(e, out);
                        }
                    }
                    QuantifiedRhs::Array(array) => self.collect_referenced_columns(array, out),
                    QuantifiedRhs::Subquery(_, _) => {}
                }
            }
            ScalarExpr::RowCmp { left, .. } => {
                for e in left {
                    self.collect_referenced_columns(e, out);
                }
            }
            ScalarExpr::WindowFn { call, .. } => {
                for a in &call.args {
                    self.collect_referenced_columns(a, out);
                }
                for p in &call.partition_by {
                    self.collect_referenced_columns(p, out);
                }
                for k in &call.order_by {
                    self.collect_referenced_columns(&k.expr, out);
                }
            }
            ScalarExpr::FieldAccess { base, .. } => self.collect_referenced_columns(base, out),
            ScalarExpr::Lambda { body, .. } => self.collect_referenced_columns(body, out),
            // Literals and subquery bodies do not contribute.
            ScalarExpr::Lit { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::Opaque { .. } => {}
        }
    }

    /// Walk a join ON predicate and surface every simple
    /// `Column = Column` equality as a typed [`JoinColumnPair`].
    /// Descends through `AND` chains (each AND branch is an
    /// independent join key); ignores other shapes
    /// (`a + 1 = b`, `OR`, function-wrapped comparisons) because
    /// they cannot be paired column-for-column. Drives
    /// `Q-JOIN-TYPEMIS-CENH` (type mismatch) and `Q-JOIN-NULL-CENH`
    /// (nullable join column) when catalog metadata is attached.
    ///
    /// Two-pass shape: pass 1 collects the raw `(lcol, rcol, lspan,
    /// rspan)` tuples without computing FK relationship; pass 2
    /// builds a per-join origins pool (lineage-resolved
    /// `(TableRef, column_name)` set across every column on either
    /// side of any pair) and then computes `fk_relationship` per
    /// pair with composite-completeness visibility against that
    /// pool. The pool drives the composite-FK sibling check inside
    /// `compare_fk_relationship`: a matched edge that belongs to a
    /// composite constraint only counts as `Matches` if every
    /// column of the source constraint is also covered by some pair
    /// in this join.
    fn extract_join_column_pairs(
        &self,
        expr: &ScalarExpr,
        site: ReadSite<'_>,
    ) -> Vec<JoinColumnPair> {
        let mut raw_pairs: Vec<EquatedColumns> = Vec::new();
        Self::collect_raw_join_pairs(Claim::of(expr), &mut raw_pairs);
        // A key holds its rows apart but for NULLs: where the pair joins
        // them, a column that may be NULL does not say which row is meant.
        let on: Vec<ColumnId> = raw_pairs
            .iter()
            .flat_map(|pair| [(pair.left, pair), (pair.right, pair)])
            .filter(|(column, pair)| {
                !(pair.matches_nulls && self.nullability_at(site, *column).known_nullable())
            })
            .map(|(column, _)| column)
            .collect();

        // Resolve lineage origins for each pair ONCE; the pool is
        // the union of those resolutions. Each resolution is then
        // handed to `compare_fk_relationship` so it doesn't re-trace
        // the same `ColumnId` through `BindingTable`.
        let catalog = self.ctx.catalog;
        let resolved: Vec<(ColumnOrigins, ColumnOrigins)> = raw_pairs
            .iter()
            .map(|pair| {
                let l = catalog
                    .map(|c| resolve_column_origins(pair.left, c, self.reasoning))
                    .unwrap_or_default();
                let r = catalog
                    .map(|c| resolve_column_origins(pair.right, c, self.reasoning))
                    .unwrap_or_default();
                (l, r)
            })
            .collect();

        let mut origins_pool: std::collections::HashSet<(legacy_meta::TableRef, ColumnKey)> =
            std::collections::HashSet::new();
        for (l, r) in &resolved {
            for (t, k) in l.iter().chain(r.iter()) {
                let key = fk_comparable(k).map_or_else(|| k.clone(), ColumnKey::Name);
                origins_pool.insert((t.clone(), key));
            }
        }

        raw_pairs
            .into_iter()
            .zip(resolved)
            .map(|(pair, (l_origins, r_origins))| {
                let (lcol, rcol) = (pair.left, pair.right);
                let left_ref = self.column_ref_at(site, lcol, Some(pair.left_span));
                let right_ref = self.column_ref_at(site, rcol, Some(pair.right_span));
                let type_compatibility =
                    compare_data_types(&left_ref.data_type, &right_ref.data_type);
                let fk_relationship = compare_fk_relationship(
                    lcol,
                    rcol,
                    self.ctx.catalog,
                    &l_origins,
                    &r_origins,
                    &origins_pool,
                );
                // Pairs are in operand order; the reasoning finds each
                // column's input of the join.
                let left_key = self.reasoning.key_backed(site.node, lcol, &on);
                let right_key = self.reasoning.key_backed(site.node, rcol, &on);
                let unique_key_backed = left_key == Some(true) || right_key == Some(true);
                // The catalog says a side has no key where it has each table
                // the side's column is of. A table function declares none, and
                // two calls joined name no table of the catalog's.
                let unique_key_backing_known = self.ctx.catalog.is_some_and(|catalog| {
                    let listed = |key: Option<bool>, origins: &ColumnOrigins| {
                        key.is_some()
                            && !origins.is_empty()
                            && origins
                                .iter()
                                .all(|(table, _)| catalog.table_in_catalog(table) == Some(true))
                    };
                    let of_call = |col: ColumnId| self.function_columns.contains(&col);
                    let left = !of_call(lcol) && listed(left_key, &l_origins);
                    let right = !of_call(rcol) && listed(right_key, &r_origins);
                    catalog.lists_keys()
                        && (unique_key_backed
                            || (left && (right || of_call(rcol)))
                            || (right && of_call(lcol)))
                });
                JoinColumnPair {
                    left: left_ref,
                    right: right_ref,
                    matches_nulls: pair.matches_nulls,
                    type_compatibility,
                    fk_relationship,
                    unique_key_backed,
                    unique_key_backing_known,
                }
            })
            .collect()
    }

    /// The column pairs the claim states equal: none of an `OR`, whose
    /// operands need not hold.
    fn collect_raw_join_pairs(claim: Claim<'_>, out: &mut Vec<EquatedColumns>) {
        match claim.parts() {
            Parts::Joined(LogicalOp::And, claims) => {
                for claim in claims {
                    Self::collect_raw_join_pairs(claim, out);
                }
            }
            Parts::Joined(LogicalOp::Or, _) => {}
            Parts::One(claim) => {
                let Some((left, by, right)) = claim.compared_columns() else {
                    return;
                };
                let matches_nulls = match by {
                    ColumnComparison::Operator(ComparisonOp::Eq) => false,
                    ColumnComparison::NullSafe { equal: true } => true,
                    ColumnComparison::NullSafe { equal: false }
                    | ColumnComparison::Operator(
                        ComparisonOp::NotEq
                        | ComparisonOp::Lt
                        | ComparisonOp::LtEq
                        | ComparisonOp::Gt
                        | ComparisonOp::GtEq,
                    ) => return,
                };
                out.push(EquatedColumns {
                    left: left.column,
                    right: right.column,
                    left_span: left.span,
                    right_span: right.span,
                    matches_nulls,
                });
            }
        }
    }

    /// A reference to `id` read at the walker's current site.
    fn column_ref_from_id(&self, id: ColumnId, span: Option<Span>) -> ColumnRef {
        self.column_ref_at(self.current_site, id, span)
    }

    fn column_ref_at(&self, site: ReadSite<'_>, id: ColumnId, span: Option<Span>) -> ColumnRef {
        // Nullability is the column's where `site` reads it.
        let (_, _, catalog_tags) = column_catalog_metadata(id, self.ctx.catalog);
        let (data_type, _, _) = column_catalog_metadata(id, self.ctx.tables());
        let nullability = self.nullability_at(site, id);
        ColumnRef {
            name: self
                .names
                .written_name_of(id, self.bindings, self.ctx.source),
            table: column_table(id, self.bindings, self.ctx),
            source_span: span,
            data_type_from: self.data_type_from(id),
            data_type,
            catalog_tags,
            nullability_from: self.nullability_from(&nullability, id),
            nullability,
            taint_labels: Vec::new(),
            lineage: self.lineage_of(id),
        }
    }

    /// What declares the type of `id`.
    fn data_type_from(&self, id: ColumnId) -> Option<crate::facts::catalog::DeclaredFrom> {
        use crate::ir::CatalogContext;
        self.ctx.tables()?.column_metadata(id)?.data_type_from
    }

    /// What declares `id` nullable or `NOT NULL`, where `nullability`, the
    /// column's, is a declared one or comes from inputs that may be NULL:
    /// what declares the column, or, for one made of others, those it is
    /// drawn from that say the same, where one source declares each.
    fn nullability_from(
        &self,
        nullability: &Nullability,
        id: ColumnId,
    ) -> Option<crate::facts::catalog::DeclaredFrom> {
        use crate::ir::CatalogContext;
        let nullable = match nullability {
            Nullability::CatalogNullable
            | Nullability::DerivedNullable {
                reason: crate::facts::catalog::NullableReason::DerivedFromNullableInputs,
            } => true,
            Nullability::CatalogNonNullable => false,
            Nullability::DerivedNonNullable { .. }
            | Nullability::DerivedNullable { .. }
            | Nullability::FilteredNonNullable
            | Nullability::Unknown => return None,
        };
        let catalog = self.ctx.tables()?;
        let says_it = |id: ColumnId| {
            catalog
                .column_metadata(id)
                .filter(|metadata| metadata.nullable == Some(nullable))
        };
        if let Some(own) = says_it(id) {
            return own.nullable_from;
        }
        let roots = self.reasoning.lineage_roots(id)?;
        let mut from = roots
            .iter()
            .filter_map(|root| says_it(*root))
            .map(|metadata| metadata.nullable_from);
        let first = from.next()?;
        from.all(|other| other == first).then_some(first).flatten()
    }

    /// Names the columns the statement reads, each an earlier statement made
    /// by what it was made from.
    fn origins(&self) -> Option<Origins<'_>> {
        origins(self.bindings, self.ctx)
    }

    /// The table column `id` is, unchanged, as reasoning follows it, through
    /// the views the script made. None where the column it leads to is of no
    /// table the statement names, or is one a view computes.
    fn lineage_of(&self, id: ColumnId) -> Option<ColumnLineage> {
        let identity = self.reasoning.column_identity(id)?;
        let own = |hop: IdentityHop| LineageHop {
            kind: hop.kind,
            name: hop
                .name
                .map(|(name, at)| relation_name(self.ctx.source, &name, at)),
        };
        let mut chain: Vec<LineageHop> = identity.hops.into_iter().map(own).collect();
        let same = self.origins()?.same(identity.end)?;
        let end = match same.hops.is_empty() {
            true => source_column_ref(identity.end, self.bindings, &self.names, self.ctx),
            false => drawn_ref(same.column),
        };
        chain.extend(same.hops.into_iter().map(|(kind, name)| LineageHop {
            kind,
            name:
                name.map(|name| {
                    PublicIdentName::plain_as(&name, crate::dialect::NameKind::Relation)
                }),
        }));
        Some(ColumnLineage {
            base_table: end.table?,
            base_column: end.name,
            transitive_chain: chain,
            fully_resolved: !self.is_a_views(identity.end),
        })
    }

    /// Whether the catalog says `column` is a view's.
    fn is_a_views(&self, column: ColumnId) -> bool {
        let index = self.ctx.scan_index;
        let table = index.and_then(|index| index.table_of(column, self.bindings));
        let catalog = self.ctx.catalog.zip(table);
        catalog
            .and_then(|(catalog, table)| catalog.table_kind(table))
            .is_some_and(|kind| kind.is_view())
    }

    /// The columns the value of `id` is drawn from, as reasoning follows it,
    /// each an earlier statement made by what it was made from. Two reads of
    /// one table are one column.
    fn sources_of(&self, id: ColumnId) -> Option<Vec<ColumnRef>> {
        let sources = self.reasoning.column_sources(id)?;
        Some(Self::drawn_refs(self.origins()?.drawn(sources)))
    }

    /// The columns the value of `id` is drawn from as the statement reads
    /// them, none followed into what made it; `None` where they are
    /// `sources`, what [`Self::sources_of`] gives, or that gives nothing.
    fn direct_sources_of(
        &self,
        id: ColumnId,
        sources: Option<&[ColumnRef]>,
    ) -> Option<Vec<ColumnRef>> {
        let sources = sources?;
        let read = self.reasoning.column_sources(id)?;
        let direct = Self::drawn_refs(self.origins()?.read(read));
        let same = source_keys(&direct) == source_keys(sources);
        (!same).then_some(direct)
    }

    /// `drawn` as the facts name columns, each once.
    fn drawn_refs(drawn: Vec<DrawnColumn>) -> Vec<ColumnRef> {
        each_source_once(drawn.into_iter().map(drawn_ref).collect())
    }

    /// Whether [`Self::sources_of`] gives every column the value of `id` is
    /// drawn from: no earlier statement left values not known in one, and
    /// the script shows each value it is made from. True where reasoning has
    /// no answer.
    fn sources_complete(&self, id: ColumnId) -> bool {
        !self.reasoning.made_from_value_not_shown(id)
            && self
                .reasoning
                .column_sources(id)
                .zip(self.origins())
                .is_none_or(|(sources, origins)| origins.complete(sources))
    }

    /// Temporal sub-expressions gating any predicate of `plan`: calls to
    /// temporal functions, and the column references reasoning accepts
    /// as temporal.
    fn project_temporal_gating(
        &self,
        plan: &RelPlan,
    ) -> Vec<crate::facts::query::TemporalGatingExpression> {
        use crate::facts::query::{TemporalGatingExpression, TemporalGatingKind};
        use crate::ir::temporal_gating::{
            collect_temporal_gating_expressions, IrTemporalGatingKind,
        };
        collect_temporal_gating_expressions(plan, self.ctx.function_catalog, &|col| {
            self.reasoning.is_temporal_gating_column(col)
        })
        .into_iter()
        .map(|e| {
            let kind = match e.kind {
                IrTemporalGatingKind::FunctionCall { display_name } => {
                    TemporalGatingKind::FunctionCall {
                        function: PublicIdentName::plain_as(
                            &display_name,
                            crate::dialect::NameKind::Routine,
                        ),
                    }
                }
                IrTemporalGatingKind::ColumnReference { column } => {
                    TemporalGatingKind::ColumnReference {
                        column: self.temporal_column_ref(column, e.source_span),
                    }
                }
            };
            TemporalGatingExpression {
                source_span: e.source_span,
                kind,
            }
        })
        .collect()
    }

    /// Minimal `ColumnRef` for a temporal column inside a gating
    /// expression: name, table, span, catalog metadata and lineage; no
    /// taint.
    fn temporal_column_ref(&self, id: ColumnId, span: Option<Span>) -> ColumnRef {
        let (_, _, catalog_tags) = column_catalog_metadata(id, self.ctx.catalog);
        let (data_type, nullability, _) = column_catalog_metadata(id, self.ctx.tables());
        ColumnRef {
            name: self
                .names
                .written_name_of(id, self.bindings, self.ctx.source),
            table: column_table(id, self.bindings, self.ctx),
            source_span: span,
            data_type_from: self.data_type_from(id),
            data_type,
            catalog_tags,
            nullability_from: self.nullability_from(&nullability, id),
            nullability,
            taint_labels: Vec::new(),
            lineage: self.lineage_of(id),
        }
    }

    /// The facts of `plan`; `reads` is as [`project_column_references`]
    /// takes it.
    pub(super) fn finalize(
        mut self,
        plan: &RelPlan,
        derived_facts: &DerivedFacts,
        reads: Option<&std::collections::HashSet<ColumnId>>,
    ) -> QueryFacts {
        self.settle_selected_functions();
        let has_sample = self.has_sample;

        // Per-column structural atoms + lattice anomalies. The IR pass
        // already aggregates atoms across OR-branches per (scope,
        // column) and attaches the typed anomaly arms; the projection
        // is a 1:1 type-translation at the facts boundary. Drives
        // `Q-PRED-CONTRA`, `Q-PRED-RANGE`, `Q-PRED-REDUNDANT` via the
        // `anomalies` arm; future rules can compose against the atom
        // fields without growing the anomaly enum.
        let column_constraints = self.reasoning.column_constraint_events();
        let or_tautologies = self.reasoning.or_tautology_events();

        // Per-(predicate, column) null-handling witnesses, one per
        // referenced column at each WHERE / QUALIFY filter site, indexed
        // by predicate span and attached to the matching
        // `PredicateEvent.null_effects`. Rules compose semantic
        // predicates (e.g. `Q-JOIN-LEFT-FILT`) from these typed
        // primitives — no facts-layer categorisation.
        let mut null_effects_by_span: std::collections::HashMap<
            Span,
            Vec<crate::facts::query::PredicateNullEffect>,
        > = std::collections::HashMap::new();
        for raw in self.reasoning.predicate_null_witnesses() {
            let span = raw.predicate_span;
            let mut column = self.column_ref_from_id(raw.column, raw.column_ref_span);
            // The witness carries the predicate-site nullability, every
            // proof applied; it overrides the projection-time value.
            column.nullability_from = self.nullability_from(&raw.nullability, raw.column);
            column.nullability = raw.nullability;
            // Per-witness emissions (Q-JOIN-LEFT-FILT, Q-NULL-NEQ)
            // anchor on the witness's top-level `source_span` —
            // prefer the column's reference span so the SARIF
            // diagnostic points at the actual column site in the
            // WHERE clause, not at the WHERE clause's start line.
            // Fall back to the enclosing predicate span only when
            // the column reference span is missing.
            let witness_span = column.source_span.or(Some(span));
            null_effects_by_span.entry(span).or_default().push(
                crate::facts::query::PredicateNullEffect {
                    column,
                    drops_null_row: raw.drops_null_row,
                    null_addressed: raw.null_addressed,
                    drops_padded_row: raw.drops_padded_row,
                    aggregate_derived: raw.aggregate_derived,
                    inequality_compared: raw.inequality_compared,
                    null_literal_compared: !raw.null_literal_operators.is_empty(),
                    null_literal_operators: raw
                        .null_literal_operators
                        .iter()
                        .copied()
                        .map(project_comparison_op)
                        .collect(),
                    inner_join_key_protected: raw.inner_join_key_protected,
                    source_span: witness_span,
                },
            );
        }
        for scope in self.scopes.iter_mut() {
            for ev in scope.where_predicates.iter_mut() {
                if let Some(span) = ev.source_span {
                    if let Some(effects) = null_effects_by_span.get(&span) {
                        ev.null_effects = effects.clone();
                    }
                }
            }
            for ev in scope.having_predicates.iter_mut() {
                if let Some(span) = ev.source_span {
                    if let Some(effects) = null_effects_by_span.get(&span) {
                        ev.null_effects = effects.clone();
                    }
                }
            }
        }

        // Q-PROP-CONTRA: attach per-predicate cross-scope-constraint
        // effects onto each `PredicateEvent.cross_scope_effects`.
        // Mirrors the null-effects projection pattern: the IR pass
        // returns typed primitives keyed by predicate span; we group
        // and attach. Rules compose freely against
        // `where_predicates.exists.cross_scope_effects.exists.relationship: disjoint`.
        project_cross_scope_effects_onto_scopes(
            self.reasoning.cross_scope_effects(),
            &mut self.scopes,
        );

        // Each scan, by what it is written over: a read's span is its
        // table's name, which the scan's holds (`t AS o`, `@s (…)`,
        // `SEMANTIC_VIEW( v … )`). The first table of a join is written over
        // the join, so the read's scan is the innermost. The read takes the
        // scan's credential, time travel, changes and semantic request.
        let scans: Vec<(Span, &TableEvent)> = self
            .scopes
            .iter()
            .flat_map(|scope| &scope.tables)
            .filter(|event| event.access_kind == TableAccessKind::Read)
            .filter_map(|event| Some((event.source_span?, event)))
            .collect();
        let reads_table: Vec<TableEvent> = derived_facts
            .tables_read
            .iter()
            .map(|t| {
                let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
                    table_catalog_metadata(t, self.ctx.catalog);
                let scan = t.span.and_then(|name| {
                    scans
                        .iter()
                        .filter(|(over, _)| over.start <= name.start && name.end <= over.end)
                        .min_by_key(|(over, _)| over.end - over.start)
                        .map(|(_, scan)| *scan)
                });
                TableEvent {
                    alias: None,
                    table: project_metadata_table_ref(t, t.span),
                    scope_id: ScopeIdentity::OUTER,
                    source_span: t.span,
                    catalog_tags,
                    row_count,
                    column_count,
                    access_kind: TableAccessKind::Read,
                    table_kind,
                    in_catalog,
                    searched_as,
                    temporary: false,
                    given_rows: scan.is_some_and(|scan| scan.given_rows),
                    credential: scan.and_then(|scan| scan.credential.clone()),
                    time_travel: scan.and_then(|scan| scan.time_travel.clone()),
                    changes: scan.and_then(|scan| scan.changes.clone()),
                    semantic: scan.and_then(|scan| scan.semantic.clone()),
                    sample: scan.and_then(|scan| scan.sample.clone()),
                    only: scan.is_some_and(|scan| scan.only),
                    partitions: scan.map(|scan| scan.partitions.clone()).unwrap_or_default(),
                    partition_values: Vec::new(),
                    options: scan.map(|scan| scan.options.clone()).unwrap_or_default(),
                    streaming: scan.is_some_and(|scan| scan.streaming),
                    stage: scan.and_then(|scan| scan.stage.clone()),
                    resample: scan.and_then(|scan| scan.resample.clone()),
                }
            })
            .collect();

        let write_kind = root_write_access_kind(plan);
        // A table created under a name the statement computes when it runs
        // is named as written, with no part a policy matches.
        let created_table = created_and_filled(plan).map(|target| {
            let written = target
                .span
                .and_then(|span| crate::ir::utils::slice_span(self.ctx.source, span))
                .filter(|written| crate::ir::utils::written_at_run_time(written));
            match (written, target.span) {
                (Some(written), Some(span)) => {
                    legacy_meta::TableRef::named_when_run(written.trim().to_string(), span)
                }
                (Some(_) | None, _) => {
                    let mut table = legacy_meta::TableRef::new(target.name.clone());
                    table.server = target.server.clone();
                    table.db = target.db.clone();
                    table.schema = target.schema.clone();
                    table.span = target.span;
                    table
                }
            }
        });
        let created_kind = created_table.as_ref().map(|_| TableAccessKind::Created);
        // The table the rows a DML statement returns go into (T-SQL `OUTPUT
        // … INTO`, `RECEIVE … INTO`), inserted into.
        let output_into = output_into(plan).map(|target| {
            let mut table = legacy_meta::TableRef::new(target.name.clone());
            table.server = target.server.clone();
            table.db = target.db.clone();
            table.schema = target.schema.clone();
            table.span = target.span;
            table
        });
        // The kind of write the walk saw each table take: a write nested in
        // the statement (T-SQL's composable DML) is of its own kind. What
        // the target's clauses say of it (`ONLY`, partitions) comes along.
        let walked: Vec<(String, &TableEvent)> = self
            .scopes
            .iter()
            .flat_map(|scope| scope.tables.iter())
            .filter(|event| event.access_kind.writes_rows())
            .map(|event| (event.table.canonical.to_string(), event))
            .collect();
        let writes_table: Vec<TableEvent> = derived_facts
            .tables_written
            .iter()
            .map(|t| {
                let canonical = project_metadata_table_ref(t, t.span).canonical.to_string();
                let walked = walked
                    .iter()
                    .find(|(name, _)| *name == canonical)
                    .map(|(_, event)| *event);
                let walked_kind = walked.map(|event| event.access_kind);
                (
                    t,
                    created_kind.or(walked_kind).unwrap_or(write_kind),
                    walked,
                )
            })
            .chain(
                created_table
                    .iter()
                    .map(|t| (t, TableAccessKind::Created, None)),
            )
            .chain(
                output_into
                    .iter()
                    .map(|t| (t, TableAccessKind::InsertedInto, None)),
            )
            .map(|(t, access_kind, walked)| {
                let (catalog_tags, row_count, column_count, table_kind, in_catalog, searched_as) =
                    target_catalog_metadata(t, self.ctx.catalog);
                TableEvent {
                    alias: None,
                    table: project_metadata_table_ref(t, t.span),
                    scope_id: ScopeIdentity::OUTER,
                    source_span: t.span,
                    catalog_tags,
                    row_count,
                    column_count,
                    access_kind,
                    table_kind,
                    in_catalog,
                    searched_as,
                    temporary: false,
                    given_rows: false,
                    credential: None,
                    time_travel: None,
                    changes: None,
                    semantic: None,
                    sample: None,
                    only: walked.is_some_and(|event| event.only),
                    partitions: walked
                        .map(|event| event.partitions.clone())
                        .unwrap_or_default(),
                    partition_values: walked
                        .map(|event| event.partition_values.clone())
                        .unwrap_or_default(),
                    options: Vec::new(),
                    streaming: false,
                    stage: None,
                    resample: None,
                }
            })
            .collect();

        // Q-JOIN-TEMPORAL-CENH / Q-MULTI-TEMPORAL-CENH: structural inputs.
        // The IR exposes (a) the set of reachable scans declaring
        // temporal columns and (b) the set of temporal sub-expressions
        // inside any predicate tree. Rules compose the verdict in YAML
        // (`temporal_join_tables: count gte 2` ∧
        // `temporal_gating_expressions: count eq 0`). Single projection
        // point: this block.
        let temporal_join_tables = self.reasoning.temporal_join_tables();
        let temporal_gating_expressions = self.project_temporal_gating(plan);

        // Q-SUBQ-REPEAT: name-keyed structural fingerprint over
        // every `ScalarSubquery` / `QuantifiedCmp(Subquery)` instance
        // in the lowered plan. EXISTS bodies are skipped per the
        // rule's intent. `Span` re-keyed onto the typed public
        // `RepeatedSubqueryEvent`.
        let repeated_subqueries = self.reasoning.repeated_subqueries();

        // Across `reads_table` ∪ `writes_table`: the tables read and written,
        // the table created, and the table `OUTPUT … INTO` fills.
        let schemas_touched = collect_schemas_touched(
            derived_facts
                .tables_read
                .iter()
                .chain(&derived_facts.tables_written)
                .chain(created_table.iter())
                .chain(output_into.iter()),
        );

        let merge = project_merge(plan, self.ctx.source);

        let table_hints = project_table_hints(plan, self.ctx.source);
        let mut target_rows = project_target_rows(plan, self.ctx.source, self.bindings);
        if let Some(rows) = target_rows.as_mut() {
            rows.order_by = write_cap_order(plan)
                .iter()
                .map(|key| self.project_order_by_event(key))
                .collect();
        }

        let references_column = project_column_references(
            self.bindings,
            reads,
            self.ctx.catalog,
            self.ctx.tables(),
            self.ctx.scan_index,
            &self.written_columns,
            self.ctx.source,
        );

        // Saturating product across every `reads_table` row_count when
        // the statement has an implicit cross join. `None` when any
        // participating table lacks a catalog estimate, so
        // Q-JOIN-CROSS-IMPL's `{product}` only renders when fully
        // determined.
        let implicit_cross_product_estimate: Option<u64> =
            if derived_facts.has_implicit_cross_join && !reads_table.is_empty() {
                let mut product: u64 = 1;
                let mut all_known = true;
                for t in &reads_table {
                    match t.row_count {
                        Some(rc) => product = product.saturating_mul(rc),
                        None => {
                            all_known = false;
                            break;
                        }
                    }
                }
                if all_known {
                    Some(product)
                } else {
                    None
                }
            } else {
                None
            };

        let reads_function = derived_facts
            .functions_read
            .iter()
            .map(|read| crate::facts::query::FunctionRead {
                name: PublicIdentName::plain_as(
                    read.name.as_str(),
                    crate::dialect::NameKind::Routine,
                ),
                origin: match read.in_catalog {
                    true => FunctionOrigin::BuiltIn,
                    false => FunctionOrigin::User,
                },
                function: read
                    .users
                    .as_ref()
                    .map(|function| routine_ref(function, self.ctx.source)),
                source_span: Some(read.span),
            })
            .collect();
        QueryFacts {
            tables_used: tables_used(&reads_table, &writes_table),
            reads_table,
            writes_table,
            reads_function,
            references_column,
            written_columns: self.written_tags,
            scopes: self.scopes,
            has_where: derived_facts.has_where,
            has_tautology_where: crate::ir::always_true::has_tautology_where(
                plan,
                self.ctx.source,
                self.bindings,
                Some(self.reasoning),
                crate::ir::always_true::RowsCounted::All,
            ),
            has_non_null_tautology_where: crate::ir::always_true::has_tautology_where(
                plan,
                self.ctx.source,
                self.bindings,
                Some(self.reasoning),
                crate::ir::always_true::RowsCounted::ExceptNullCompared,
            ),
            where_unparsed: crate::ir::always_true::has_unparsed_where(plan),
            has_limit: derived_facts.has_limit,
            has_qualify: derived_facts.has_qualify,
            has_having: derived_facts.having.is_some(),
            has_distinct: derived_facts.has_distinct,
            has_sample,
            has_implicit_cross_join: derived_facts.has_implicit_cross_join,
            implicit_cross_product_estimate,
            has_join_predicate_filters: derived_facts.has_join_predicate_filters,
            schemas_touched,
            column_constraints,
            or_tautologies,
            temporal_join_tables,
            temporal_gating_expressions,
            repeated_subqueries,
            // Populated by script-level reasoning after this
            // projection returns. Default empty.
            stale_table_refs: Vec::new(),
            stale_column_refs: Vec::new(),
            merge,
            target_rows,
            overwrite: project_overwrite(
                plan,
                crate::ir::always_true::replaces_every_row(plan, self.ctx.source, self.bindings),
            ),
            insert_columns: project_insert_columns(plan),
            overriding: project_insert_overriding(plan),
            insert_schema_evolution: project_insert_schema_evolution(plan),
            table_hints,
            index_hints: project_index_hints(plan),
            // Stated by `project_query_facts` for a statement compared with
            // another version of it.
            output_columns: Vec::new(),
            // Populated after this projection by the SELECT dispatch in
            // lib.rs (via `collect_openrowset_calls`). Default empty
            // here so non-SELECT paths and missing-walker paths still
            // construct correctly.
            openrowset_calls: Vec::new(),
            opendatasource_calls: Vec::new(),
            function_calls: Vec::new(),
            clauses: Vec::new(),
            // Populated by the caller from the statement-level
            // extraction. Default empty here.
            file_exports: Vec::new(),
            assigns_variables: self.assigns_variables,
            query_hints: self.query_hints,
            hints: self.optimizer_hints,
            xml_namespaces: self.xml_namespaces,
            conflict: None,
            returns_rows: returns_rows(plan),
            multi_insert: project_multi_insert(plan),
        }
    }
}

/// The stages among a call's arguments that are no values.
fn stage_arguments(
    non_values: &[crate::ir::scalar::NonValueArg],
) -> Vec<crate::facts::expr::StageArgument> {
    use crate::ir::scalar::NonValue;
    non_values
        .iter()
        .filter_map(|arg| match &arg.value {
            NonValue::Stage { stage, path, .. } => Some(crate::facts::expr::StageArgument {
                position: arg.position,
                stage: project_metadata_table_ref(stage, stage.span),
                path: path.clone(),
            }),
            NonValue::Type(_) | NonValue::Unit(_) | NonValue::Keyword(_) | NonValue::Name(_) => {
                None
            }
        })
        .collect()
}
