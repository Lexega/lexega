// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Lowering `AstStmt` → [`RelPlan`].
//!
//! Current scope:
//!
//! * **Base SELECT**: single bare FROM table,
//!   optional WHERE, expression/column projection list. Produces
//!   `Scan [→ Filter] → Project`.
//! * **Joins**: explicit joins (INNER / LEFT / RIGHT / FULL OUTER /
//!   CROSS, including the four `NATURAL` variants), comma-separated
//!   FROM lists lowered to left-deep `Cross` joins, `LATERAL` flag on
//!   joins and base FROM items, and `USING (…)` column lists.
//! * **Aggregates**: `GROUP BY` (standard / CUBE / ROLLUP / GROUPING SETS /
//!   GROUP BY ALL), `HAVING`, and aggregate function calls (`COUNT`,
//!   `SUM`, `AVG`, `LISTAGG`, etc.) including `DISTINCT`, `FILTER
//!   (WHERE …)`, and `WITHIN GROUP (ORDER BY …)` modifiers. Aggregates
//!   are lifted out of the projection / HAVING into `AggregateCall`s on
//!   a new [`RelPlan::Aggregate`] node; remaining scalar positions
//!   reference the aggregate output by [`ColumnId`]. `FunctionCall`
//!   also lowers for non-aggregate scalar calls so non-aggregate
//!   functions in SELECT work alongside aggregates.
//! * **Windows**: window-function calls (`AstExpr::WindowFn`) and
//!   `QUALIFY`. Window calls are collected into a dedicated
//!   [`RelPlan::Window`] node between aggregate/filter and projection.
//!   Scalar positions that contained window calls are rewritten to
//!   [`ScalarExpr::Column`] references to the corresponding
//!   `WindowCall.output`. `QUALIFY` desugars to a [`RelPlan::Filter`]
//!   that runs over window outputs (`Filter(Window(input))`) so the
//!   predicate can reference window aliases and direct window calls.
//! * **Ordering / limits**: `ORDER BY` (with per-key ASC/DESC and NULLS
//!   FIRST/LAST), `LIMIT` / `OFFSET`, ANSI `FETCH FIRST n ROWS ONLY`,
//!   and T-SQL `TOP n [WITH TIES]`. `ORDER BY` lowers to
//!   [`RelPlan::Sort`] wrapping the outermost `Project`; row-count
//!   clauses lower to [`RelPlan::Limit`] wrapping the sort (or the
//!   project directly). `TOP n PERCENT` lowers via
//!   [`crate::ir::plan::LimitKind::Percent`], and `TOP` composed with
//!   `LIMIT` / `OFFSET` / `FETCH` is preserved as nested typed
//!   [`RelPlan::Limit`] nodes.
//! * **Set operations**: `UNION` / `INTERSECT` / `EXCEPT` /
//!   `MINUS` (each with optional `ALL` / `DISTINCT` modifier) lower
//!   to [`RelPlan::SetOp`]. The parser produces a left-deep AST for
//!   operators of one precedence (`a UNION b UNION c` → nested
//!   `AstSetSelect`) and nests an `INTERSECT` chain on the right of
//!   the `UNION` / `EXCEPT` before it (`a UNION b INTERSECT c` →
//!   `a UNION (b INTERSECT c)`); lowering
//!   **N-ary-flattens** contiguous children with the same
//!   [`SetOpKind`](crate::ir::plan::SetOpKind) into one `SetOp.inputs` vector
//!   while leaving mixed-operator spines as nested `SetOp` nodes. Each
//!   `SetOp.output_columns` slot gets a fresh [`ColumnId`], one per
//!   position the branches place.
//!   `ValuesQuery` operands and any other
//!   non-`Select`/non-`SetSelect` operand produce
//!   [`OpaqueReason::NonSelectTopLevel`].
//! * **CTEs / `WITH` clause**: `lower_select_with_ctes`,
//!   `lower_cte`, and `lower_dml_with_ctes` produce
//!   [`RelPlan::WithScope`] wrapping recursive and non-recursive CTE
//!   bodies. Jinja-generated CTE blocks produce
//!   [`OpaqueReason::UnresolvedJinja`].
//! * **DML**: `lower_insert`, `lower_update`,
//!   `lower_delete`, `lower_merge`, and `lower_multi_insert` lower
//!   all five DML statement kinds to their corresponding typed
//!   `RelPlan` variants. `WITH`-prefixed DML routes through
//!   `lower_dml_with_ctes`.
//! * **CreateAsQuery**: `lower_create_view`,
//!   `lower_create_table`, and `lower_create_dynamic_table` produce
//!   the typed DDL `RelPlan` variants; the inner SELECT body is
//!   lowered by `lower_create_as_body`.
//! * **Opaque fallback**: the `_ =>` arm in `lower_stmt`
//!   returns [`OpaqueReason::NonSelectTopLevel`] for all statement
//!   kinds not explicitly handled above; the permissive-mode caller
//!   wraps this in [`RelPlan::Opaque`].
//!
//! Still out of scope and routed to [`RelPlan::Opaque`] under
//! [`StrictMode::Permissive`] (or a typed [`LowerError`] under strict
//! modes): `UNNEST` / `FLATTEN` / table-valued functions, T-SQL
//! `APPLY`, Snowflake `ASOF JOIN`, subqueries, sampling,
//! time-travel, pivot/unpivot, and within SELECT: named `WINDOW`
//! clauses, `DISTINCT ON`, `TOP … PERCENT`, `CONNECT BY`, `FOR
//! UPDATE`, `FOR JSON/XML`, `INTO` variable assignment, statement
//! fragments, and pre/post-locking extension clauses.
//!
//! # Strictness
//!
//! - [`StrictMode::Permissive`] returns `RelPlan::Opaque` whenever a
//!   feature outside the current scope is encountered.
//! - [`StrictMode::Strict`] / [`StrictMode::Pedantic`] propagate a
//!   typed [`LowerError`] carrying the specific [`OpaqueReason`] instead.
//!
//! # Closed-enum discipline
//!
//! Matches on `FromItemKind`, `AstJoinKind`, `AstJoinConstraint`,
//! `AstProjectionKind`, `ProjectionItemKind`, `AstLiteral`,
//! `AstGroupByVariant`, `AstFunctionArg`, and `BinaryOperator` are
//! exhaustive — the compiler, not a runtime default, enforces
//! completeness. `AstStmt` and `AstExpr` use `if let` for single-variant
//! selection and a typed error fallback; the current scope is narrow
//! enough that exhaustive matches would add noise without improving
//! drift protection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use super::{slice_span, SessionContext};
use crate::ast::{AstExpr, AstStmt, AstTableNameKind, AstTableRef};
use crate::catalog::{CatalogIndex, CatalogTable, RelationsAt};
use crate::context::node_metadata::{IdentKey, TableKey, TableRef};
use crate::dialect::SyntaxMeaning;
use crate::error::ExpectInvariant;
use crate::ir::normalize::NameKind;
use crate::lexer::Span;

use super::catalog::{CatalogDialect, FunctionCatalog};
use super::catalog_context::IndexedCatalogContext;
use super::column::{
    BindingTable, ColumnId, ColumnIdAllocator, ColumnKey, ColumnName, ColumnOrigin, WrittenColumn,
};
use super::column_registry::ColumnRegistry;
use super::dynamic_sql::{variable_key, SessionVariables};
use super::model_catalog::ModelCatalog;
use super::plan::{
    AggregateCall, FrameBound, MergedRead, ProjectItem, RelPlan, SetColumnMode, SlotColumn,
    SortKey, StarExclude, StarRename, StarReplace, WindowCall, WindowFrame,
};
use super::scalar::{Lit, NonValueArg, ScalarExpr, ScopeId, VariableColumn};
use super::schema::ColumnPositions;
use super::strict::{OpaqueReason, StrictMode};
use super::variable::{FlowVariable, VariableScope};

mod alloc;
mod column;
mod cte;
mod ddl;
mod demand;
mod dml;
mod dml_target;
mod expr;
mod from;
mod function;
mod group;
mod item_keys;
mod join;
mod nested;
mod pipe;
mod policy;
mod projection;
mod rebind;
mod scope;
mod select;
mod set_op;
mod star;
mod stmt;
mod target;
mod window;
mod wrap;

pub(crate) use self::cte::*;
use self::demand::*;
pub(in crate::ir) use self::dml::LoadParts;
use self::dml::*;
pub(crate) use self::expr::*;
pub(crate) use self::function::makes_array_of_rows;
use self::function::*;
pub use self::function::{item_name, ItemName};
use self::group::*;
pub(crate) use self::item_keys::*;
use self::join::*;
use self::pipe::*;
pub(crate) use self::rebind::*;
use self::select::*;
use self::set_op::*;
use self::star::*;
use self::wrap::*;

// ────────────────────────────────────────────────────────────────────────
// Public API
// ────────────────────────────────────────────────────────────────────────

/// Lowering failure. Surfaced as-is under strict modes; converted to
/// [`RelPlan::Opaque`] or [`RelPlan::InvalidInput`] at the top level
/// under [`StrictMode::Permissive`], depending on `kind`.
///
/// `kind` discriminates between:
/// - **Opaque** — the IR cannot model the construct (Jinja, parse
///   recovery, missing catalog, registry-incomplete function, etc.).
///   Strict modes (`Strict` / `Pedantic`) refuse opaque fallbacks.
/// - **InvalidInput** — the input survived parsing but is semantically
///   ill-formed. The lowerer captures this as a typed
///   terminal [`RelPlan::InvalidInput`] under all strict modes —
///   ill-formed input is the typed answer, not a coverage gap.
#[derive(Debug, Clone)]
pub struct LowerError {
    pub span: Span,
    pub kind: LowerErrorKind,
}

/// Closed enumeration of lowering failure shapes. See [`LowerError`].
#[derive(Debug, Clone)]
pub enum LowerErrorKind {
    /// IR cannot model this construct. Strict modes refuse this.
    Opaque(OpaqueReason),
    /// Input is semantically ill-formed. Always wrapped as a typed
    /// `RelPlan::InvalidInput` terminal regardless of strict mode.
    InvalidInput(super::invalid_input::InvalidInputKind),
    /// The parser recovered from an error but could not produce enough
    /// structure to lower this fragment. Strict modes surface this as an
    /// error; permissive mode wraps it as `RelPlan::ParseRecovery`.
    ParseUpstream,
}

impl LowerErrorKind {
    /// Stable snake_case label for harness histograms / nested
    /// `ScalarExpr::Opaque` reason strings. Format follows the
    /// underlying typed enum's `tag()` / `as_str()` accessor.
    pub fn label(&self) -> String {
        match self {
            LowerErrorKind::Opaque(r) => r.tag().to_string(),
            LowerErrorKind::InvalidInput(k) => k.as_str().to_string(),
            LowerErrorKind::ParseUpstream => "parse_upstream".to_string(),
        }
    }
}

impl LowerError {
    /// Construct an opaque-fallback lowering failure.
    pub fn opaque(span: Span, reason: OpaqueReason) -> Self {
        Self {
            span,
            kind: LowerErrorKind::Opaque(reason),
        }
    }

    /// Construct an ill-formed-input lowering failure.
    pub fn invalid(span: Span, kind: super::invalid_input::InvalidInputKind) -> Self {
        Self {
            span,
            kind: LowerErrorKind::InvalidInput(kind),
        }
    }

    /// Construct a parse-upstream failure (parser could not structure
    /// this fragment).
    pub fn parse_upstream(span: Span) -> Self {
        Self {
            span,
            kind: LowerErrorKind::ParseUpstream,
        }
    }

    /// Whether this failure is opacity (vs ill-formed input or parse failure).
    /// Opaque failures are refused under [`StrictMode::Strict`] and
    /// [`StrictMode::Pedantic`]; ill-formed-input and parse-upstream failures
    /// always flow through to a typed terminal.
    pub fn is_opaque(&self) -> bool {
        matches!(self.kind, LowerErrorKind::Opaque(_))
    }

    /// Convert this lowering failure into a typed terminal `RelPlan`
    /// node attached to the supplied statement `NodeId`. Opaque
    /// failures become [`RelPlan::Opaque`]; ill-formed-input failures
    /// become [`RelPlan::InvalidInput`]; parse-upstream failures become
    /// [`RelPlan::ParseRecovery`].
    pub fn into_terminal(self, stmt_node_id: crate::ast::NodeId) -> RelPlan {
        match self.kind {
            LowerErrorKind::Opaque(reason) => RelPlan::Opaque {
                stmt_node_id,
                reason,
                hints: Vec::new(),
                span: self.span,
            },
            LowerErrorKind::InvalidInput(kind) => RelPlan::InvalidInput {
                stmt_node_id,
                kind,
                hints: Vec::new(),
                span: self.span,
            },
            LowerErrorKind::ParseUpstream => RelPlan::ParseRecovery {
                stmt_node_id,
                hints: Vec::new(),
                span: self.span,
            },
        }
    }
}

impl std::fmt::Display for LowerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Intentionally generic user-visible text: internal phase / module
        // names must not leak through error messages.
        f.write_str("query could not be lowered to relational form")
    }
}

impl std::error::Error for LowerError {}

/// Lower a top-level query-bearing statement to a [`RelPlan`].
///
/// Handles the SELECT scope: single or
/// multiple FROM items (comma-joined to `Cross`), explicit joins with
/// `ON` / `USING` / `NATURAL` / `LATERAL`, `WHERE`, `GROUP BY`,
/// aggregate calls / `HAVING`, window calls, `QUALIFY`, and a
/// `SELECT [DISTINCT]` projection list. Everything else becomes
/// [`RelPlan::Opaque`] under permissive strictness or propagates as
/// [`LowerError`] under strict modes.
pub fn lower_query(
    stmt: &AstStmt,
    source: &str,
    strict: StrictMode,
) -> Result<RelPlan, LowerError> {
    lower_query_with_catalog(
        stmt,
        source,
        strict,
        // The caller states no dialect.
        &FunctionCatalog::for_dialect(CatalogDialect::Default),
    )
}

/// Lower a statement using an explicit [`FunctionCatalog`].
///
/// Exposed for callers that need a dialect-specific or
/// workspace-augmented catalog (e.g. a catalog pre-populated with
/// user-defined-function entries). The default entry point
/// [`lower_query`] constructs a cross-dialect default catalog.
pub fn lower_query_with_catalog(
    stmt: &AstStmt,
    source: &str,
    strict: StrictMode,
    catalog: &FunctionCatalog,
) -> Result<RelPlan, LowerError> {
    lower_query_with_catalog_and_session(stmt, source, strict, catalog, &SessionContext::default())
}

/// Lower a statement with both an explicit [`FunctionCatalog`] and
/// an explicit [`SessionContext`]. Full-control entry point; the
/// other `lower_query*` functions delegate here.
pub fn lower_query_with_catalog_and_session(
    stmt: &AstStmt,
    source: &str,
    strict: StrictMode,
    catalog: &FunctionCatalog,
    session: &SessionContext,
) -> Result<RelPlan, LowerError> {
    let mut ctx = LowerCtx::new(source, catalog, strict, session);
    match ctx.lower_stmt(stmt) {
        Ok(mut plan) => {
            ctx.list_registered_columns(&mut plan);
            Ok(plan)
        }
        Err(err) if !err.is_opaque() || !strict.forbids_opaque() => {
            Ok(err.into_terminal(stmt.node_id()))
        }
        Err(err) => Err(err),
    }
}

/// Lower a statement with a catalog-snapshot attached.
///
/// Returns the lowered [`RelPlan`] together with an
/// [`IndexedCatalogContext`] sidecar populated with catalog-resolved
/// column facts for every DML-target table the lowerer visited
/// (INSERT / UPDATE / DELETE / MERGE). The sidecar is consumed by
/// catalog-dependent analyses, e.g. lineage for MERGE star /
/// by-name pairing.
///
/// When `catalog_index` is `None` the sidecar is returned empty and
/// the plan is identical to [`lower_query_with_catalog_and_session`].
/// This keeps permissive-mode callers (no attached catalog) on the
/// empty-result code path.
pub fn lower_query_full(
    stmt: &AstStmt,
    source: &str,
    strict: StrictMode,
    catalog: &FunctionCatalog,
    session: &SessionContext,
    catalog_index: Option<&CatalogIndex>,
) -> Result<
    (
        RelPlan,
        IndexedCatalogContext,
        super::statement_facts::StatementFacts,
    ),
    LowerError,
> {
    let mut ctx = LowerCtx::new_with_catalog_index(source, catalog, strict, session, catalog_index);
    let mut plan_result = ctx.lower_stmt(stmt);
    if let Ok(plan) = plan_result.as_mut() {
        ctx.list_registered_columns(plan);
    }
    ctx.list_policy_body_columns();
    let catalog_ctx = std::mem::take(&mut ctx.catalog_ctx);
    let facts = ctx.take_statement_facts();
    match plan_result {
        Ok(plan) => Ok((plan, catalog_ctx, facts)),
        Err(err) if !err.is_opaque() || !strict.forbids_opaque() => {
            Ok((err.into_terminal(stmt.node_id()), catalog_ctx, facts))
        }
        Err(err) => Err(err),
    }
}

/// Lower a statement AST to a [`RelPlan`] and also return the
/// [`BindingTable`] mapping every allocated [`ColumnId`] to its
/// display name and [`ColumnOrigin`].
///
/// This is the entry point used by analyses that need to identify
/// columns by their source-level name.
///
/// On permissive error recovery (i.e. a [`LowerError`] surfacing when
/// `strict` does not forbid opaques), the returned binding table
/// reflects whatever columns were allocated up to the failure point.
pub fn lower_query_full_with_bindings(
    stmt: &AstStmt,
    source: &str,
    strict: StrictMode,
    catalog: &FunctionCatalog,
    session: &SessionContext,
    catalog_index: Option<&CatalogIndex>,
) -> Result<
    (
        RelPlan,
        IndexedCatalogContext,
        BindingTable,
        super::statement_facts::StatementFacts,
    ),
    LowerError,
> {
    lower_query_full_with_bindings_and_models(
        stmt,
        source,
        strict,
        catalog,
        session,
        catalog_index,
        None,
    )
}

/// Like [`lower_query_full_with_bindings`] but additionally accepts a
/// dbt model injection catalog.
///
/// When `model_catalog` is `Some` and contains an entry matching a
/// FROM-clause table ref's canonical form, the lowerer emits
/// [`RelPlan::ModelRef`] with the upstream
/// [`super::plan::ResolvedModel::base_tables`] populated, rather than
/// a plain [`RelPlan::Scan`]. This allows `derive_facts_from_plan` to
/// expand the upstream physical tables into `tables_read`.
///
/// Passing `model_catalog: None` produces identical output to
/// [`lower_query_full_with_bindings`].
pub fn lower_query_full_with_bindings_and_models(
    stmt: &AstStmt,
    source: &str,
    strict: StrictMode,
    catalog: &FunctionCatalog,
    session: &SessionContext,
    catalog_index: Option<&CatalogIndex>,
    model_catalog: Option<&ModelCatalog>,
) -> Result<
    (
        RelPlan,
        IndexedCatalogContext,
        BindingTable,
        super::statement_facts::StatementFacts,
    ),
    LowerError,
> {
    let mut ctx = LowerCtx::new_with_model_catalog(
        source,
        catalog,
        strict,
        session,
        catalog_index,
        model_catalog,
    );
    let mut plan_result = ctx.lower_stmt(stmt);
    // List every source's columns and seed the catalog sidecar from
    // them; nothing happens on an `Err` before any plan was built.
    if let Ok(plan) = plan_result.as_mut() {
        ctx.list_registered_columns(plan);
    }
    ctx.list_policy_body_columns();
    let catalog_ctx = std::mem::take(&mut ctx.catalog_ctx);
    let facts = ctx.take_statement_facts();
    let bindings = ctx.allocator.into_bindings();
    match plan_result {
        Ok(mut plan) => {
            // Post-lowering: rebind any column reference left stale
            // by an operator that consumed-and-renamed input ColumnIds
            // (Aggregate's grouping keys today; see the
            // `rebind_stale_column_refs` section comment
            // for the full discussion). Restores the schema
            // invariant that every node's expression column refs
            // resolve through its input's `output_schema()`.
            rebind_stale_column_refs(&mut plan);
            // Post-lowering: derive `correlates_with` on every
            // subquery node from the lowered body. The lowerer emits
            // `vec![]` stubs; correlation is a property of the body
            // (referenced ColumnIds minus produced ColumnIds in the
            // subtree). See `super::correlation` module doc.
            super::correlation::populate_subquery_correlates(&mut plan, &bindings);
            Ok((plan, catalog_ctx, bindings, facts))
        }
        Err(err) if !err.is_opaque() || !strict.forbids_opaque() => Ok((
            err.into_terminal(stmt.node_id()),
            catalog_ctx,
            bindings,
            facts,
        )),
        Err(err) => Err(err),
    }
}

/// Like [`lower_query_full_with_bindings_and_models`] but also returns
/// the optional [`super::policy_facts::PolicyStatementFacts`] sibling
/// produced by policy-DDL lowering.
/// `None` for query-bearing statements; `Some(...)` for
/// `CREATE/ALTER ROW ACCESS POLICY` / `CREATE/ALTER MASKING POLICY`
/// / `CREATE/ALTER POLICY ... ON <table>`.
///
/// The other return tuple elements (plan, catalog ctx, bindings,
/// statement facts) are identical to the four-tuple variant — this
/// is purely an additive surface so non-policy callers can stay on
/// the four-tuple API without churn.
pub fn lower_query_full_with_bindings_models_and_policy_facts(
    stmt: &AstStmt,
    source: &str,
    strict: StrictMode,
    catalog: &FunctionCatalog,
    session: &SessionContext,
    catalog_index: Option<&CatalogIndex>,
    model_catalog: Option<&ModelCatalog>,
) -> Result<
    (
        RelPlan,
        IndexedCatalogContext,
        BindingTable,
        super::statement_facts::StatementFacts,
        Option<super::policy_facts::PolicyStatementFacts>,
    ),
    LowerError,
> {
    lower_query_with_declared_names(
        stmt,
        source,
        strict,
        catalog,
        session,
        catalog_index,
        model_catalog,
        AroundStatement::under(SyntaxMeaning::NOT_STATED),
    )
}

/// The variables and routine parameters declared in the scopes around a
/// statement, each by its name as an identifier and where its innermost
/// declaration puts it, and how the statement's own scope and the dialect
/// settle any other.
#[derive(Debug)]
pub struct DeclaredNames {
    /// `None` where no name is declared.
    names: Option<std::sync::Arc<dyn Declarations>>,
    own: VariableScope,
    session: SessionVariables,
}

/// The declarations around a statement, asked for one name at a time: a
/// statement names few of those a long script declares.
pub trait Declarations: std::fmt::Debug + Send + Sync {
    /// Where the innermost declaration of `name` puts it.
    fn declared(&self, name: &IdentKey) -> Option<DeclaredName>;
}

impl Declarations for BTreeMap<IdentKey, DeclaredName> {
    fn declared(&self, name: &IdentKey) -> Option<DeclaredName> {
        self.get(name).copied()
    }
}

/// The declaration of a name around a statement.
#[derive(Debug, Clone, Copy)]
pub struct DeclaredName {
    pub scope: VariableScope,
    /// It is a function's parameter.
    pub of_function: bool,
}

/// No name declared.
static NO_DECLARED_NAMES: DeclaredNames = DeclaredNames {
    names: None,
    own: VariableScope::Batch(0),
    session: SessionVariables::Unmarked,
};

impl DeclaredNames {
    pub fn new(
        names: impl Declarations + 'static,
        own: VariableScope,
        session: SessionVariables,
    ) -> Self {
        Self {
            names: Some(std::sync::Arc::new(names)),
            own,
            session,
        }
    }

    fn declared(&self, name: &IdentKey) -> Option<DeclaredName> {
        self.names.as_ref()?.declared(name)
    }

    /// The variable the parameter marker of the key `marker` reads
    /// ([`super::variable::marker_key`]): one of the statement's own scope.
    fn marker(&self, marker: IdentKey) -> FlowVariable {
        (self.own, marker)
    }

    /// The variable a reference written `written` reads, `marked` where the
    /// syntax tree says it is a session variable (`$name`).
    #[doc(hidden)]
    pub fn variable(&self, written: &str, marked: bool) -> FlowVariable {
        let name = self.session.session_reference(written).unwrap_or(written);
        let key = variable_key(name);
        let declared = || self.declared(&key).map(|declared| declared.scope);
        let scope = self.session.scope(written, marked, self.own, declared);
        (scope, key)
    }
}

/// What the script and the dialect around a statement tell its lowering.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct AroundStatement<'a> {
    /// The names declared in the scopes around the statement: a bare name
    /// among them that no source in scope is known to hold is the variable.
    #[doc(hidden)]
    pub declared: &'a DeclaredNames,
    /// What the dialect states its syntax means.
    #[doc(hidden)]
    pub meaning: SyntaxMeaning,
    /// The relations the statements before it made.
    #[doc(hidden)]
    pub relations: RelationsAt<'a>,
    /// Where the render of the text wrote text the run cannot see: the
    /// stand-in of a macro call it could not resolve, a name there an
    /// unknown value; the name of a variable the run has no value for, a
    /// name there a variable.
    #[doc(hidden)]
    pub holes: crate::template::TemplateHoles<'a>,
}

impl AroundStatement<'static> {
    /// A statement read under `meaning`, with no name declared around it, no
    /// relation an earlier statement made, and no text a render wrote that
    /// the run cannot see.
    #[doc(hidden)]
    pub fn under(meaning: SyntaxMeaning) -> Self {
        AroundStatement {
            declared: &NO_DECLARED_NAMES,
            meaning,
            relations: RelationsAt::none(),
            holes: crate::template::TemplateHoles::default(),
        }
    }
}

/// A statement lowered as a query: its plan, what lowering learned of its
/// columns, their bindings, and its facts beside the plan.
pub type LoweredParts = (
    RelPlan,
    IndexedCatalogContext,
    BindingTable,
    super::statement_facts::StatementFacts,
    Option<super::policy_facts::PolicyStatementFacts>,
);

/// [`lower_query_full_with_bindings_models_and_policy_facts`], with what
/// the script and the dialect around `stmt` tell it.
#[doc(hidden)]
pub fn lower_query_with_declared_names(
    stmt: &AstStmt,
    source: &str,
    strict: StrictMode,
    catalog: &FunctionCatalog,
    session: &SessionContext,
    catalog_index: Option<&CatalogIndex>,
    model_catalog: Option<&ModelCatalog>,
    around: AroundStatement<'_>,
) -> Result<LoweredParts, LowerError> {
    let mut ctx = LowerCtx::new_with_model_catalog(
        source,
        catalog,
        strict,
        session,
        catalog_index,
        model_catalog,
    );
    ctx.stand_in(around);
    let plan = ctx.lower_stmt(stmt);
    ctx.lowered(plan, stmt.node_id())
}

/// The one row of `values`, each with a name, that the scripting statement
/// `node_id`, written at `span`, evaluates: a query of no source, lowered as
/// [`lower_query_with_declared_names`] lowers one.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)] // the inputs of a query's lowering
pub fn lower_values_with_declared_names(
    values: &[(&AstExpr, &str)],
    (node_id, span): (crate::ast::NodeId, Span),
    source: &str,
    catalog: &FunctionCatalog,
    session: &SessionContext,
    catalog_index: Option<&CatalogIndex>,
    model_catalog: Option<&ModelCatalog>,
    around: AroundStatement<'_>,
) -> Result<LoweredParts, LowerError> {
    let mut ctx = LowerCtx::new_with_model_catalog(
        source,
        catalog,
        StrictMode::Permissive,
        session,
        catalog_index,
        model_catalog,
    );
    ctx.stand_in(around);
    ctx.in_script_value = true;
    let plan = ctx.lower_expression_row(values, node_id, span);
    ctx.lowered(plan, node_id)
}

/// The one row of `expr`, an expression that defines an object and is in no
/// query (a policy's condition, a `CHECK`, a default, a function's value), of
/// the statement `node_id`: lowered as [`lower_values_with_declared_names`]
/// lowers one, and able to name what `names` gives. Beside it, the column
/// each parameter is.
#[allow(clippy::too_many_arguments)] // the inputs of a query's lowering
pub(crate) fn lower_object_expression(
    expr: &AstExpr,
    node_id: crate::ast::NodeId,
    names: ObjectNames<'_>,
    source: &str,
    catalog: &FunctionCatalog,
    session: &SessionContext,
    catalog_index: Option<&CatalogIndex>,
    model_catalog: Option<&ModelCatalog>,
    around: AroundStatement<'_>,
) -> Result<(LoweredParts, Vec<ColumnId>), LowerError> {
    let mut ctx = LowerCtx::new_with_model_catalog(
        source,
        catalog,
        StrictMode::Permissive,
        session,
        catalog_index,
        model_catalog,
    );
    ctx.stand_in(around);
    let (value, parameters) = ctx.lower_object_value(expr, node_id, names)?;
    let span = expr.span();
    let column = ctx.alloc_tuple_col(node_id, span, ColumnName::Written(String::new()));
    let row = RelPlan::Values {
        rows: vec![vec![value]],
        columns: vec![column],
        alias: None,
        node_id,
        span,
        hints: Vec::new(),
    };
    Ok((ctx.lowered(Ok(row), node_id)?, parameters))
}

impl<'src> LowerCtx<'src> {
    /// Lower with what `around` tells of the statement's surroundings.
    fn stand_in(&mut self, around: AroundStatement<'src>) {
        self.declared = around.declared;
        self.meaning = around.meaning;
        self.relations = around.relations;
        self.holes = around.holes;
    }

    /// The parts of `lowered`, the statement `node`'s plan.
    fn lowered(
        mut self,
        mut lowered: Result<RelPlan, LowerError>,
        node: crate::ast::NodeId,
    ) -> Result<LoweredParts, LowerError> {
        if let Ok(plan) = lowered.as_mut() {
            self.list_registered_columns(plan);
        }
        self.list_policy_body_columns();
        let catalog_ctx = std::mem::take(&mut self.catalog_ctx);
        let facts = self.take_statement_facts();
        let policy_facts = self.take_policy_facts();
        let strict = self.strict;
        let bindings = self.allocator.into_bindings();
        match lowered {
            Ok(mut plan) => {
                rebind_stale_column_refs(&mut plan);
                super::correlation::populate_subquery_correlates(&mut plan, &bindings);
                Ok((plan, catalog_ctx, bindings, facts, policy_facts))
            }
            Err(err) if !err.is_opaque() || !strict.forbids_opaque() => Ok((
                err.into_terminal(node),
                catalog_ctx,
                bindings,
                facts,
                policy_facts,
            )),
            Err(err) => Err(err),
        }
    }
}

/// `values`, values and conditions a scripting statement holds outside any
/// query, each lowered as a query's scalar is in a scope with no source,
/// with what the script and the dialect around the statement tell their
/// lowering: a name the scopes around declare is the variable. `None` for
/// a value too deep or too large to lower.
#[doc(hidden)]
pub fn lower_values_outside_query(
    values: &[&AstExpr],
    source: &str,
    catalog: &FunctionCatalog,
    session: &SessionContext,
    around: AroundStatement<'_>,
) -> (Vec<Option<ScalarExpr>>, BindingTable) {
    let mut ctx = LowerCtx::new_with_model_catalog(
        source,
        catalog,
        StrictMode::Permissive,
        session,
        None,
        None,
    );
    ctx.declared = around.declared;
    ctx.meaning = around.meaning;
    ctx.relations = around.relations;
    ctx.holes = around.holes;
    ctx.in_script_value = true;
    let lowered = values
        .iter()
        .map(|value| ctx.lower_expr(value, None).ok())
        .collect();
    (lowered, ctx.allocator.into_bindings())
}

/// Per-statement lowering state: allocator, scope bindings, strictness.
///
/// Not exposed as public API — the only supported entry point is
/// [`lower_query`]. Making it `pub(crate)` allows future lowering steps
/// (joins, CTE scopes) in the same module to reuse the context without
/// exposing it to library consumers.
/// AST-depth bound for [`LowerCtx::lower_expr`].
///
/// Caps the depth of the tree handed downstream. Sized against the
/// *consumers*, not against lowering: their frames are several times
/// fatter than `lower_expr`'s, so a byte budget measured here does not
/// bound them. The shallowest observed overflow is the facts walk at
/// roughly 3.5 KiB per frame in debug, which an 8 MiB stack exhausts
/// near 2300 levels — this leaves several times that in headroom, and
/// still sits far above the ~146 source nesting levels the parser's
/// own guard admits, so no legitimate expression reaches it.
///
/// [`NESTED_STACK_BUDGET`] remains the backstop for lowering's own
/// recursion when frames are unexpectedly fat.
const MAX_LOWER_EXPR_DEPTH: usize = 500;

/// Expression nodes that writing out SELECT-list aliases may add to one
/// statement: every node of a written-out alias.
///
/// Expansion copies the aliased expression, so a chain of aliases that
/// each read the one before more than once doubles per link while its
/// depth grows by one — [`MAX_LOWER_EXPR_DEPTH`] does not stop it. Nodes
/// the query writes itself are not counted, so no statement without such
/// a chain comes near the bound.
const MAX_ALIAS_EXPANSION_NODES: usize = 64 * 1024;

/// Stack bytes the guarded recursion of one thread ([`enter_nested`]) may
/// consume, from its outermost guarded frame, before degrading gracefully.
///
/// Measured against the real stack — like the parser's
/// `PARSE_STACK_BUDGET`, and sized identically (the
/// [`crate::parser::core::MIN_PARSE_STACK_BYTES`] thread contract less
/// 2 MiB of headroom) — so fat debug frames trip it early instead of
/// overflowing. For expressions this bounds lowering's own recursion;
/// consumer safety comes from [`MAX_LOWER_EXPR_DEPTH`] capping the depth
/// of what gets built.
///
/// Per-frame cost measured for expressions: 56 to 66 KiB debug, varying
/// with the compiler, and ~8 KiB release. A tighter budget rejects
/// legitimate nesting in debug builds — 50 levels of parenthesised
/// boolean nesting reaches 52 frames. A routine body nested in another
/// costs several hundred KiB a level in debug.
const NESTED_STACK_BUDGET: usize = crate::parser::core::MIN_PARSE_STACK_BYTES - 2 * 1024 * 1024;

std::thread_local! {
    /// Guarded frames in flight on this thread ([`enter_nested`]).
    static NESTED_FRAMES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Stack address of the outermost guarded frame (`0` when none is in
    /// flight). Thread-wide, so a walk entered from deep inside another
    /// measures the stack the outer one has already consumed.
    static NESTED_STACK_ANCHOR: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One guarded frame of a recursion over nested expressions or routine
/// bodies ([`enter_nested`]); released on drop, on every path.
pub struct NestedFrame(());

impl Drop for NestedFrame {
    fn drop(&mut self) {
        NESTED_FRAMES.with(|frames| {
            let left = frames.get().saturating_sub(1);
            frames.set(left);
            if left == 0 {
                NESTED_STACK_ANCHOR.with(|anchor| anchor.set(0));
            }
        });
    }
}

/// Enters one level of a recursion over nested expressions or routine
/// bodies, or `None` once the guarded recursion of this thread has
/// consumed its stack budget: the stack size the parser requires of a
/// thread, less 2 MiB, counted from the outermost frame held on the
/// thread, so a walk entered from inside another counts the stack the
/// outer one has used. Every walk of the analysis that recurses over
/// nested statements or expressions shares this one budget. Hold the
/// frame for the level's duration; a walk that gets `None` does not
/// descend.
pub fn enter_nested() -> Option<NestedFrame> {
    // Approximate stack position: the address of a fresh local. The
    // stack grows downward on every supported target, and saturating_sub
    // keeps the check inert if it ever does not.
    let probe = 0u8;
    let here = std::ptr::addr_of!(probe) as usize;
    NESTED_FRAMES.with(|frames| {
        let depth = frames.get();
        if depth == 0 {
            NESTED_STACK_ANCHOR.with(|anchor| anchor.set(here));
        } else if NESTED_STACK_ANCHOR
            .with(|anchor| anchor.get())
            .saturating_sub(here)
            > NESTED_STACK_BUDGET
        {
            return None;
        }
        frames.set(depth + 1);
        Some(NestedFrame(()))
    })
}

/// Guarded frames in flight on this thread.
pub(crate) fn nested_depth() -> usize {
    NESTED_FRAMES.with(|frames| frames.get())
}

/// `PARTITION BY`, `ORDER BY`, frame and base-window name of a window spec.
type NamedWindowParts = (
    Vec<ScalarExpr>,
    Vec<SortKey>,
    Option<WindowFrame>,
    Option<IdentKey>,
);

/// Lowered arguments, `PARTITION BY` and `ORDER BY` of an `OVER (...)` call.
type WindowOverParts = (Vec<ScalarExpr>, Vec<ScalarExpr>, Vec<SortKey>);

/// Positional and named arguments of a lowered function call, and the
/// arguments that are no values.
type LoweredArgs = (
    Vec<ScalarExpr>,
    Vec<(IdentKey, ScalarExpr)>,
    Vec<NonValueArg>,
);

pub(crate) struct LowerCtx<'src> {
    source: &'src str,
    /// Function catalog used to resolve call identities. Shared
    /// reference so the catalog is built once per session and threaded
    /// through every lowering call.
    catalog: &'src FunctionCatalog,
    /// Session-level database / schema defaults. Applied to table
    /// references during [`Self::lower_table_ref`] so that unqualified
    /// or partially-qualified names acquire db/schema
    /// qualification. A view's query is lowered under its own
    /// ([`SessionContext::in_view`]).
    session: std::borrow::Cow<'src, SessionContext>,
    /// Strictness level. Consulted by per-node lowering paths that
    /// have different permissive / strict behaviors (for example,
    /// unresolved function names: permissive keeps them as
    /// [`ResolvedFunc::Unresolved`]; strict rejects with
    /// [`OpaqueReason::UnknownFunction`]).
    strict: StrictMode,
    /// In-flight [`Self::lower_expr`] recursion depth. The
    /// parser's guard cannot cover this: it measures *parser*
    /// recursion, and the Pratt loop assembles operator chains
    /// iteratively, so a chain arrives here having consumed no parser
    /// depth at all.
    expr_depth: usize,
    /// Nodes writing out SELECT-list aliases has added to the statement,
    /// bounded by [`MAX_ALIAS_EXPANSION_NODES`].
    alias_expansion_nodes: usize,
    /// Spans of the lowered expressions that leave out part of what was
    /// written: a field, a precision, a modifier. Such an expression is
    /// never the same expression as another.
    partly_held: HashSet<Span>,
    /// Each column lowered with a `(+)` after it, and the `(+)`'s span:
    /// its table is an outer join's inner table.
    outer_join_marks: Vec<(ColumnId, Span)>,
    allocator: ColumnIdAllocator,
    /// What the currently-lowered block binds an unqualified name to in
    /// every clause: a lambda parameter, a join's merged column, a
    /// column of no source a clause read the name as. Keyed by
    /// normalized [`IdentKey`] so case folding is consistent with the
    /// rest of the analyzer. The body of a `PIVOT` or `MATCH_RECOGNIZE`
    /// has bindings of its own.
    bindings: HashMap<IdentKey, BoundName>,
    /// The name cache of the currently-lowered block: what a clause was
    /// answered for an unqualified name no source lists, with the scope
    /// it was answered in. Saved and restored with `bindings`.
    remembered: HashMap<IdentKey, Remembered>,
    /// While a `RETURNING` list is lowered, the columns its statement
    /// writes, by name; empty otherwise.
    returned_written: Vec<(IdentKey, ColumnId)>,
    /// The names of the lambda parameters in scope within the
    /// `RETURNING` list being lowered: each hides the written column of
    /// its name from a bare reference.
    returned_hidden: Vec<IdentKey>,
    /// The number of correlation frames around the `RETURNING` list
    /// being lowered; a query nested in the list adds one per boundary.
    returned_frames: usize,
    /// Whether a `RETURNING` list is being lowered.
    in_returning: bool,
    /// The versions the rows of the `RETURNING` list being lowered have.
    returned_versions: RowVersions,
    /// The names the `RETURNING` list being lowered reads `returned_versions` under.
    returned_version_names: VersionNames,
    /// Entries describing columns made visible by the current
    /// SELECT's fully-lowered FROM clause. Populated after
    /// [`Self::lower_from_item`] completes by walking the FROM plan
    /// with [`Self::collect_scope_entries`]; each entry records the
    /// source's alias (explicit `AS x` or the unqualified
    /// table/CTE name), the column's display name (normalized),
    /// and the ColumnId the source node already owns. Consulted by
    /// [`Self::lower_column_ref`] BEFORE the allocate-on-first-use
    /// fallback so references to in-scope columns resolve to the
    /// source-owned ColumnId, rather than leaking a fresh
    /// Table-origin orphan into the binding table. Save/restore on
    /// every SELECT-body entry so nested SELECTs (CTE bodies,
    /// subqueries) get their own frame.
    ///
    /// Resolution order per [`Self::lower_column_ref`]:
    ///   1. Qualified refs (`alias.col`): qualified scope lookup.
    ///   2. Unqualified refs: a lambda parameter or a `USING` join's
    ///      merged column in `self.bindings`, then the first-matching
    ///      scope entry by column name, then a name `self.bindings`
    ///      holds as unattributed.
    ///   3. Unresolved: allocate-on-first-use.
    from_scope: FromScope,
    /// Stack of enclosing FROM-scope entries captured at fresh-scope
    /// boundaries. Qualified correlated refs may resolve through these
    /// frames when local-scope lookup fails.
    outer_from_scope_frames: Vec<FromScope>,
    /// The one table-origin id of each (source node, column name) of the
    /// statement, every nested scope included. [`Self::alloc_table_col`]
    /// consults it before allocating, so every reference to a column of
    /// a source reads one id; [`Self::list_registered_columns`] appends
    /// each id to the source carrying its node id once the statement is
    /// lowered.
    columns: ColumnRegistry,
    /// Stack of aggregate-collection scopes. Each scope is a [`Vec`] of
    /// [`AggregateCall`]s harvested from that scope's projection /
    /// `HAVING`. When non-empty, [`lower_function_call`] promotes
    /// aggregate-shaped calls into the innermost scope and returns a
    /// [`ScalarExpr::Column`] referencing the synthesized output id.
    ///
    /// This is a stack, not a flat vec, because a scalar subquery
    /// inside an outer aggregate context opens a new
    /// collection scope — its aggregates must not leak into the outer
    /// `Aggregate` node. Sub-contexts like `FILTER (WHERE …)` and
    /// `WITHIN GROUP (ORDER BY …)` forbid aggregates entirely and use
    /// [`push_no_agg_frame`] to block collection within a nested
    /// scope without losing the outer frames.
    aggregate_sinks: Vec<Option<Vec<AggregateCall>>>,
    /// The ids of the plan nodes no AST node stands for.
    synthetic_nodes: SyntheticNodeIds,
    /// While a select list whose set-returning calls run in lockstep is
    /// lowered, the calls taken as its generators, each with the column
    /// the item reads in its place. A nested block sets the stack aside.
    generator_sinks: Vec<Vec<(SelectGenerator, ColumnId)>>,
    /// Stack of window-collection scopes. Mirrors aggregate collection:
    /// while a collection frame is on top, `AstExpr::WindowFn` lowers
    /// into `WindowCall`s appended to that frame and scalar positions
    /// receive `ScalarExpr::Column` referencing the synthesized output.
    ///
    /// `None` means "windows forbidden in this sub-context" (e.g.
    /// WHERE / HAVING / GROUP BY / window frame bounds). Nested
    /// sub-expressions may push forbid frames for the duration of a
    /// sub-expression while preserving the outer collecting frame.
    window_sinks: Vec<Option<Vec<WindowCall>>>,
    /// Stack of CTE-binding scopes — one frame per active `WithScope`.
    /// A FROM table-ref whose name (normalized) matches a binding
    /// visible from the innermost frame outward lowers to
    /// [`RelPlan::CteRef`] rather than [`RelPlan::Scan`].
    ///
    /// Kept as a `Vec` rather than a single map so nested `WITH`
    /// clauses shadow outer definitions with the usual lexical rule
    /// (inner wins). Frames are pushed on entry to a `WithScope` and
    /// popped on exit regardless of success, so a lowering failure
    /// partway through does not leak bindings upward.
    cte_scopes: Vec<HashMap<IdentKey, CteScopeEntry>>,
    /// Node ids of every `CteRef` and `DerivedTable` of the statement.
    /// A column read through one that no listed column answers is
    /// registered on the reference as a computed-origin id and demanded
    /// from its body once the statement is lowered.
    reference_nodes: BTreeSet<crate::ast::NodeId>,
    /// Node ids of the one-row sources FROM-less blocks read: the SQL
    /// names no source there, so none of them can have a named column.
    row_sources: BTreeSet<crate::ast::NodeId>,
    /// Node ids of the `Project`s whose projection holds a star that is
    /// not complete.
    unexpanded_star_blocks: BTreeSet<crate::ast::NodeId>,
    /// Scopes of the CTE bindings whose body's root holds such a star,
    /// and of a recursive binding while its step is lowered.
    open_bodies: BTreeSet<ScopeId>,
    /// Node ids of the references a star never enumerates: those whose
    /// body's root holds such a star, and a recursive binding's
    /// references to itself.
    open_references: BTreeSet<crate::ast::NodeId>,
    /// Node ids of the open references a projection's star ranges over,
    /// each with the span of the first such star: the star reads through
    /// the reference the columns its body is known to have.
    star_read_references: BTreeMap<crate::ast::NodeId, Span>,
    /// By a model reference's node id, the columns of the model's output
    /// its export names: those it holds constraints or lineage of. A star
    /// over the reference reads them and yields an item for each.
    model_known_columns: BTreeMap<crate::ast::NodeId, BTreeSet<IdentKey>>,
    /// Node ids of the references that list every column their body
    /// has: a name such a reference does not list is no column of it.
    listing_references: BTreeSet<crate::ast::NodeId>,
    /// Node ids of the `VALUES` lists in FROM: each lists every column it
    /// has.
    values_sources: BTreeSet<crate::ast::NodeId>,
    /// The scopes of the CTEs a FROM item has read by name.
    cte_reads: BTreeSet<ScopeId>,
    /// Node ids of the FROM items a `MATCH_RECOGNIZE` giving one row per
    /// match wraps: the item's columns are the match's partition keys and
    /// measures, each listed; a name it does not list is no column of it,
    /// nor of the source it wraps, whose node it shares.
    one_row_matches: BTreeSet<crate::ast::NodeId>,
    /// Node ids of the listing references whose body places only some of
    /// their columns: a star over one places its columns as far as
    /// `placed_columns` records them.
    unordered_references: BTreeSet<crate::ast::NodeId>,
    /// Columns demanded through references, in allocation order; each
    /// is resolved at its body's root by [`Self::resolve_demands`].
    pending_demands: Vec<Demand>,
    /// The demand slots appended to each binding, by scope.
    demand_slots: BTreeMap<ScopeId, DemandSlots>,
    /// What each column demanded through a derived table is in its body,
    /// by the derived table's node id and the column's key.
    derived_demands: BTreeMap<crate::ast::NodeId, BTreeMap<ColumnKey, SlotColumn>>,
    /// Each table name a derived table carries, by the name's node, which
    /// stands for it in `from_aliases`.
    carried_names: HashMap<crate::ast::NodeId, CarriedName>,
    /// The nodes of the names each derived table carries, by its node.
    carried_of: HashMap<crate::ast::NodeId, Vec<crate::ast::NodeId>>,
    /// The table name each column read under a carried name is read
    /// under.
    carried_columns: HashMap<ColumnId, IdentKey>,
    /// What a name read through a star of a `RETURNING` list is read
    /// against, by the statement's node id; kept for a list that holds
    /// a star that is not complete.
    returned_rows: BTreeMap<crate::ast::NodeId, ReturnedRow>,
    /// The returned items made for names demanded through such stars,
    /// by the statement's node id, in the order made.
    returned_demands: BTreeMap<crate::ast::NodeId, Vec<DemandedItem>>,
    /// Next [`ScopeId`] to hand out. Allocated for each CTE binding
    /// of a [`RelPlan::WithScope`]. ScopeId(0) stays
    /// unused so hand-constructed IR tests that want the default
    /// can keep using it.
    next_scope_id: u32,
    /// Optional catalog index consulted during DML-target lowering
    /// to populate `catalog_ctx`. `None` leaves the sidecar empty
    /// and catalog-dependent analyses fall back to their
    /// permissive behavior (same as using
    /// [`super::catalog_context::EmptyCatalogContext`]).
    catalog_index: Option<&'src CatalogIndex>,
    /// The relations earlier statements of the script made, which a name
    /// the catalog does not have may name.
    relations: RelationsAt<'src>,
    /// Catalog sidecar populated during lowering. Returned alongside
    /// the lowered [`RelPlan`] via [`lower_query_full`]. ColumnIds
    /// stored here for DML-target / TVF-output schemas are allocated
    /// via `self.allocator.fresh()` but are NOT bound into
    /// `self.bindings` and do not appear in the `RelPlan` itself;
    /// they exist solely to identify catalog-resolved columns for
    /// downstream analyses (lineage / nullability / constraints /
    /// taint).
    catalog_ctx: IndexedCatalogContext,
    /// The variables and routine parameters declared in the scopes around
    /// the statement.
    declared: &'src DeclaredNames,
    /// The column of each variable, or field of the row one holds, the
    /// statement reads, where what the script left in it is known.
    variables: BTreeMap<(FlowVariable, Option<ColumnKey>), ColumnId>,
    /// Where the render of the text wrote text the run cannot see.
    holes: crate::template::TemplateHoles<'src>,
    /// What the statement's dialect states its syntax means.
    meaning: SyntaxMeaning,
    /// Whether the expressions are values and conditions of a scripting
    /// statement, outside any query.
    in_script_value: bool,
    /// The parameters of the lambdas whose bodies are being lowered,
    /// innermost last.
    lambda_parameters: Vec<LambdaParameter>,
    /// The parameters of the policy or function whose expression is being
    /// lowered.
    object_parameters: Vec<LambdaParameter>,
    /// By each query being lowered in that expression, outermost first, what
    /// it reads by qualifier of the parameters' names.
    parameter_name_reads: Vec<QualifiedReads>,
    /// The `CONNECT BY` of the block being lowered, until its node is made.
    hierarchy: Option<Hierarchy>,
    /// Root `NodeId` of the currently-lowered statement. Set on
    /// entry to [`Self::lower_stmt`] and used by allocator helpers
    /// ([`Self::alloc_synthetic`]) as the default `producing_node`
    /// for columns whose fine-grained producer isn't individually
    /// tracked. [`crate::ast::NodeId::new(u32::MAX)`] is used as a
    /// sentinel meaning "no statement context yet"; the parser never
    /// issues an id that large, so collision is impossible. Any
    /// allocation reached before `lower_stmt` sets this is a bug and
    /// will produce a binding pointing at `NodeId(u32::MAX)`, which
    /// downstream tests can assert against.
    current_stmt_node: crate::ast::NodeId,
    /// The id of each column of the current block no source can be
    /// chosen for, by the segments of its qualifier, none for a bare
    /// name, and its key. Saved and restored with `bindings`.
    unattributed: BTreeMap<(Vec<IdentKey>, ColumnKey), ColumnId>,
    /// The targets of the DML statements being lowered, innermost last,
    /// each from where it can be named. A qualifier no source of a
    /// target's block answers to names the target, from that block and
    /// from every query nested in it. For an unqualified name the target
    /// is a source of its block in the clauses where a row of it exists
    /// ([`ClauseScope::target`]).
    dml_targets: Vec<DmlTarget>,
    /// The row the innermost `INSERT` with a conflict clause or a
    /// `RETURNING` list being lowered proposes; `None` outside one.
    proposed: Option<ProposedRow>,
    /// What the branches of the `MERGE` whose `RETURNING` list is being
    /// lowered write; `None` outside one.
    merging: Option<MergingRow>,
    /// The alias of each source of the statement read under one. An
    /// alias hides the name its source is also registered under.
    source_aliases: HashMap<crate::ast::NodeId, IdentKey>,
    /// The alias written after the `PIVOT`, `UNPIVOT` or
    /// `MATCH_RECOGNIZE` of each FROM item that has one, by the item's
    /// node: the name of the wrapper's output.
    result_aliases: HashMap<crate::ast::NodeId, IdentKey>,
    /// The column list after that alias, by the item's node: names for
    /// the wrapper's columns, by position.
    result_alias_columns: HashMap<crate::ast::NodeId, Vec<IdentKey>>,
    /// The columns a table function source is known to yield, by its node,
    /// for the sources any are known of.
    function_columns: HashMap<crate::ast::NodeId, FunctionColumns>,
    /// The columns of the rows a variable holds, by the node of the table
    /// function that reads them (`TABLE(rs)`): each by the name the
    /// statement reads it under.
    held_rows: HashMap<crate::ast::NodeId, Vec<(Option<IdentKey>, crate::catalog::MadeValue)>>,
    /// The right sides of the joins written with `LATERAL` before their
    /// right side's reference (`LATERAL VIEW explode(…)`), by node.
    lateral_join_rights: BTreeSet<crate::ast::NodeId>,
    /// The right sides of the joins written `CROSS APPLY` / `OUTER APPLY`,
    /// by node.
    apply_join_rights: BTreeSet<crate::ast::NodeId>,
    /// The FROM items whose `PIVOT` yields value columns the plan cannot
    /// name: its `IN` list is `ANY`, a subquery or templated.
    open_pivots: BTreeSet<crate::ast::NodeId>,
    /// The columns a FROM item lists whose names are not known: that of a
    /// tuple in a `PIVOT`'s `IN` list without an alias, a computed key of a
    /// `MATCH_RECOGNIZE`. A name the item does not list may be one's.
    unnamed_columns: BTreeMap<crate::ast::NodeId, Vec<ColumnId>>,
    /// What a name read of a `PIVOT` or `MATCH_RECOGNIZE` that lists several
    /// such columns, and none of the name, reads.
    unnamed_reads: BTreeMap<crate::ast::NodeId, Vec<(IdentKey, MergedRead)>>,
    /// How a position names a column of a FROM item, by the item's
    /// node. An item not recorded has no order the plan fixes: a
    /// position names its column `$n`.
    positional: HashMap<crate::ast::NodeId, Positions>,
    /// The star that ends a select list, by the list's `Project` node,
    /// where a position past the items before it reads its one source:
    /// see [`StarPassage`].
    star_passages: HashMap<crate::ast::NodeId, StarPassage>,
    /// The CTE bodies whose root lists its columns item by item, with no
    /// star: the plan fixes their order.
    itemized_bodies: BTreeSet<ScopeId>,
    /// The columns at the first positions of a FROM source that does not
    /// list every column, by its node, as far as it places them: a
    /// `CteRef`, a `DerivedTable`, a `VALUES` wider than its alias list,
    /// and a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` over a FROM item.
    placed_columns: HashMap<crate::ast::NodeId, Vec<ColumnId>>,
    /// The names an alias's column list gives a table or model reference
    /// (`FROM t AS s(a, b)`), by its node: the name at position `i` reads
    /// the column there ([`Self::column_at_position`]).
    alias_column_names: HashMap<crate::ast::NodeId, Vec<IdentKey>>,
    /// The names an alias's column list gives a `CteRef`, by its node,
    /// where the list is longer than the columns it renames
    /// ([`Self::renamed_slots`]): a name past those reads the reference's
    /// column at its position ([`Self::column_at_position`]).
    reference_alias_names: HashMap<crate::ast::NodeId, Vec<IdentKey>>,
    /// The joins that merge columns, by the first source of their left
    /// side, in the order lowered: a join nested in another's left side
    /// comes before it.
    using_merges: HashMap<crate::ast::NodeId, Vec<MergingJoin>>,
    /// The columns of a join's sides a `USING` column stands for: a bare
    /// star lists the merged column in their place.
    merged_away: BTreeSet<ColumnId>,
    /// The sources each join that merges columns ranges over, by merged
    /// column: where its two sides begin and end in `from_source_order`.
    /// A `USING` column its join does not merge has no entry.
    merge_extents: HashMap<ColumnId, (usize, usize)>,
    /// The first source of the left side of each join whose merged
    /// columns the plan does not know: a `NATURAL` join over a side
    /// whose columns it does not know, and a join over a side that lists
    /// more than once a name the join would merge.
    unknown_merges: BTreeSet<crate::ast::NodeId>,
    /// Per-SELECT mapping from a FROM item's resolution alias to the
    /// `NodeId` of the underlying source's `RelPlan` node (the same
    /// `node_id` carried by the `Scan` / `CteRef` / `DerivedTable` /
    /// `TableFunction` / `Values` variant).
    ///
    /// Registered at the moment each FROM item is constructed (before
    /// any of its sibling JOINs lower their ON clauses), so a
    /// reference to `t.col` allocated on first use can be born with
    /// the *correct* `ColumnOrigin::Table { table_node }` rather than
    /// left unattributed and reattached by alias-text heuristics
    /// afterwards.
    ///
    /// Both the explicit alias (`FROM t AS x` → `x`) and the bare
    /// table name fallback (`FROM schema.t` → `t`, last segment) are
    /// registered so qualified refs against either form resolve.
    /// First insertion wins, matching the standard SQL rule that an
    /// explicit alias hides the underlying table name.
    ///
    /// Cleared at SELECT-body entry and saved/restored by
    /// [`Self::lower_stmt_in_fresh_scope`] so subqueries / CTE bodies
    /// / set-op branches do not see the outer SELECT's aliases.
    from_aliases: HashMap<IdentKey, crate::ast::NodeId>,
    /// Stack of enclosing alias maps captured when entering a fresh
    /// scope. Used only as a fallback for qualified refs that fail
    /// local-scope resolution, so correlated `outer_alias.col`
    /// keeps the outer source `NodeId` provenance while local aliases
    /// still shadow outer ones.
    outer_alias_frames: Vec<HashMap<IdentKey, crate::ast::NodeId>>,
    /// The sources of each enclosing block, in registration order,
    /// pushed and popped with `outer_alias_frames`. An unqualified name
    /// no source of the current block can have is looked for in them.
    outer_source_frames: Vec<SourceFrame>,
    /// The sources of the current block in scope for an unqualified name
    /// in the clause being lowered: every FROM source and no DML target,
    /// except where a clause sets it for its own lowering.
    clause: ClauseScope,
    /// FROM-item registration order (leftmost first). Used as the
    /// fallback for unqualified column refs when neither
    /// [`Self::from_scope`] nor [`Self::bindings`] resolves the
    /// name — they accumulate against the leftmost FROM source's
    /// pending column list, preserving the "leftmost scan"
    /// convention without needing alias-text heuristics at attach
    /// time.
    from_source_order: Vec<crate::ast::NodeId>,
    /// When lowering expressions inside a `MATCH_RECOGNIZE` body
    /// (its `MEASURES` and `DEFINE` clauses), this holds the
    /// per-MR symbol table built from the parsed `PATTERN` plus
    /// every `DEFINE`d symbol. While set, [`Self::lower_column_ref`]
    /// intercepts qualified refs whose qualifier matches an
    /// interned symbol and emits [`ScalarExpr::PatternVarRef`]
    /// instead of a plain `Column`. `None` everywhere outside an
    /// MR body — interned symbols never leak across bodies
    /// (per-node `SymbolTable` discipline).
    match_recognize_symbols: Option<crate::ir::plan::SymbolTable>,
    /// Non-relational sibling-tier facts accumulated during
    /// lowering. Populated incrementally as
    /// each non-relational SELECT-shape feature is encountered
    /// (`FOR UPDATE`, `FOR JSON/XML`, `INTO @vars`, BigQuery
    /// `SELECT AS STRUCT/VALUE`, dialect extension clauses,
    /// embedded Jinja statement fragments). Drained into the
    /// returned `StatementFacts` by
    /// [`Self::take_statement_facts`].
    statement_facts: super::statement_facts::StatementFacts,
    /// Sibling-tier facts for non-query policy DDL.
    /// Populated by the policy
    /// DDL `lower_stmt` arms (`CREATE/ALTER ROW ACCESS POLICY`,
    /// `CREATE/ALTER MASKING POLICY`, `CREATE/ALTER POLICY`)
    /// when they lower the embedded predicates against a
    /// synthetic binding scope. Drained by
    /// [`Self::take_policy_facts`].
    policy_facts: Option<super::policy_facts::PolicyStatementFacts>,
    /// Stack of named-window definition scopes. Each entry is the
    /// `WINDOW w1 AS (...), w2 AS (...)` clause of the enclosing
    /// SELECT body, keyed by normalized identifier. Pushed on entry
    /// to a SELECT body that has a WINDOW clause; popped on exit
    /// (success or error). Looked up by `lower_window_fn` /
    /// `lower_window_expr` when `AstWindowSpec.existing_window_name`
    /// is set so `OVER w` and `OVER (w ORDER BY x)` can resolve the
    /// base spec and merge it with any inline additions.
    named_window_defs: Vec<HashMap<IdentKey, crate::ast::AstWindowSpec>>,
    /// Map from each freshly-constructed [`RelPlan::Scan`] `NodeId`
    /// to the table's [`TableRef`]. Populated in
    /// [`lower_base_table_ref`] at `Scan` construction time.
    ///
    /// Consulted by [`expand_star_items`] when from-scope resolution
    /// finds no candidates and a `catalog_index` is present, allowing
    /// `SELECT *` / `SELECT alias.*` against a base table to enumerate
    /// catalog-provided columns into concrete `ProjectItem::Expr` items
    /// (star catalog enumeration).
    ///
    /// Not saved/restored across [`lower_stmt_in_fresh_scope`]
    /// boundaries: `NodeId`s are parser-globally-unique per statement,
    /// so entries from inner scopes are valid at any enclosing-scope
    /// expansion site.
    scan_table_refs: HashMap<crate::ast::NodeId, TableRef>,
    /// The scans and DML targets the catalog is never asked for, by node
    /// id, with why: it has no presence of them to record.
    uncatalogued_sources: HashMap<crate::ast::NodeId, Uncatalogued>,
    /// The columns assignments write by a name of their DML target's
    /// own, by the target's node: each is checked against the target's
    /// catalog columns as a read of the target's column is.
    target_written: BTreeMap<crate::ast::NodeId, Vec<(ColumnId, IdentKey)>>,
    /// The columns `UPDATE` assignments, `MERGE` branches and upserts'
    /// update actions write by name, by the node of the source whose row
    /// each writes: the catalog's tags of each are recorded where that
    /// source is seeded.
    written_by_name: BTreeMap<crate::ast::NodeId, Vec<(ColumnId, IdentKey)>>,
    /// Optional dbt model injection catalog. When present, table refs
    /// in `lower_base_table_ref` whose canonical form matches an entry
    /// are emitted as [`RelPlan::ModelRef`] rather than
    /// [`RelPlan::Scan`], with `ResolvedModel.base_tables` populated
    /// from the upstream physical tables. `None` for all non-dbt
    /// analysis paths.
    model_catalog: Option<&'src ModelCatalog>,
}

/// One entry in [`LowerCtx::cte_scopes`]. Records the scope this CTE
/// was defined in, the number of output columns so a forward
/// [`RelPlan::CteRef`] can allocate a matching-arity column list, and
/// (when the CTE's `WITH cte(a, b)` form declared a column list) the
/// user-visible column names so each reference's fresh rebinding
/// carries the same display names into the binding side-table.
#[derive(Debug, Clone)]
struct CteScopeEntry {
    scope: ScopeId,
    arity: usize,
    /// How many of the binding's leading slots are the columns at the
    /// first positions of its rows.
    placed: usize,
    /// How many of those an alias list on a reference renames
    /// ([`LowerCtx::renamed_slots`]).
    renamed: usize,
    /// Whether the binding has a slot for every column of its body: a
    /// reference to it has no column but the ones it lists.
    lists_every_column: bool,
    /// Whether its body lists every column without placing them all
    /// ([`binding_leaves_columns_unplaced`]).
    unplaced_body: bool,
    /// Declared CTE column names, if the CTE used the explicit
    /// `WITH cte(a, b) AS (...)` form. Empty when the CTE's column
    /// names come from its body's projection instead.
    declared_column_names: Vec<ColumnName>,
    /// Column names derived from the CTE body's projection output,
    /// in positional order. Populated at registration time by
    /// reading each `CteBinding::output_columns` ColumnId's
    /// `display_name` from the binding side-table. Consulted when
    /// `declared_column_names` is empty (the common case) so each
    /// `CteRef`'s freshly-rebound columns can carry a meaningful
    /// identifier into the binding table — without this, CteRef
    /// columns are anonymous and `from_scope` cannot resolve
    /// `SELECT col FROM cte` references to the CteRef's own
    /// positional ColumnIds.
    body_column_names: Vec<ColumnName>,
    /// The one table each row of the body is a row of
    /// ([`RelPlan::one_table_steps`]); `None` where the body's rows are
    /// no one table's.
    rows_of: Option<TableRef>,
}

/// A column read through a reference that none of its listed columns
/// answered, registered on the reference under its own id and waiting
/// to be paired with the body's column it is.
#[derive(Debug, Clone)]
enum Demand {
    /// The column of a name, at the body's root.
    Name(NameDemand),
    /// The column at a position of the body, from 0, read at `span`
    /// ([`LowerCtx::column_at_body_position`]).
    Position {
        reference: crate::ast::NodeId,
        index: u32,
        span: Span,
    },
}

impl Demand {
    fn reference(&self) -> crate::ast::NodeId {
        match self {
            Demand::Name(demand) => demand.reference,
            Demand::Position { reference, .. } => *reference,
        }
    }

    fn key(&self) -> ColumnKey {
        match self {
            Demand::Name(demand) => ColumnKey::Name(demand.name.clone()),
            Demand::Position { index, .. } => ColumnKey::Position(*index),
        }
    }
}

/// A column demanded through a reference by a name.
#[derive(Debug, Clone)]
struct NameDemand {
    reference: crate::ast::NodeId,
    name: IdentKey,
    /// The name as written at the first reference, quotes included.
    written: String,
    span: Span,
    /// The table name the column is read under where it is read under a
    /// name the reference carries: the body's source of that name has it.
    qualifier: Option<IdentKey>,
}

/// The star that ends a select list over one source, with no modifier
/// that drops, rewrites or filters a column: a position of the list at
/// or past `before` (the items before the star's own) is the source's
/// position less `before`.
#[derive(Debug, Clone, Copy)]
struct StarPassage {
    source: crate::ast::NodeId,
    before: usize,
}

/// The node ids of the plan nodes lowering builds that no AST node stands
/// for: counted down from just below `u32::MAX`, which names no statement,
/// where a parse, counting up from 0, never comes. Each is unique within the
/// statement's plan.
#[derive(Debug)]
struct SyntheticNodeIds {
    next: u32,
}

impl SyntheticNodeIds {
    fn new() -> Self {
        SyntheticNodeIds { next: u32::MAX - 1 }
    }

    fn next(&mut self) -> crate::ast::NodeId {
        let id = self.next;
        self.next = id
            .checked_sub(1)
            .expect_invariant("lowering minted every node id below the parse's");
        crate::ast::NodeId::new(id)
    }
}

/// A table name a derived table over a pipe block carries.
#[derive(Debug, Clone)]
struct CarriedName {
    /// The derived table.
    derived: crate::ast::NodeId,
    qualifier: IdentKey,
    /// The source of the block the name names.
    source: crate::ast::NodeId,
}

/// What a table function source writes beside its call: its alias and
/// column list, what follows the call, the clauses on the source, whether
/// it is lateral, and the span it covers.
struct TableFunctionWritten<'a> {
    alias: Option<&'a crate::ast::AstIdentifier>,
    alias_columns: Option<&'a [crate::ast::AstIdentifier]>,
    tail: &'a crate::ast::AstTableFunctionTail,
    /// The call is written with its schema (`OPENJSON(…) WITH (…)`).
    schema_in_call: bool,
    time_travel: Option<&'a crate::ast::AstTimeTravelClause>,
    changes: Option<&'a crate::ast::AstChangesClause>,
    sample: Option<&'a crate::ast::AstSampleClause>,
    table_hints: Option<&'a crate::ast::AstTableHintClause>,
    /// The `OVER ( … )` written after the call, lowered.
    partitioned: Option<Box<crate::ir::plan::PartitionedInput>>,
    lateral: bool,
    span: Span,
}

/// A table name a block answers, for the derived table over the block to
/// carry: the name's node, the name, and the block's source it names.
struct NameToCarry {
    node: crate::ast::NodeId,
    qualifier: IdentKey,
    source: crate::ast::NodeId,
}

/// The columns of a FROM item in the order the plan fixes, as the run of
/// consecutive ids they were allocated in.
#[derive(Debug, Clone, Copy)]
struct ColumnRun {
    first: ColumnId,
    len: usize,
}

impl ColumnRun {
    /// `columns`, allocated one after another; `None` where an id is
    /// not the one after the id before it.
    fn of(columns: &[ColumnId]) -> Option<Self> {
        let Some(first) = columns.first() else {
            return Some(Self {
                first: ColumnId::new(0),
                len: 0,
            });
        };
        let consecutive = columns
            .windows(2)
            .all(|pair| pair[0].as_u32().checked_add(1) == Some(pair[1].as_u32()));
        consecutive.then_some(Self {
            first: *first,
            len: columns.len(),
        })
    }

    /// The column at `index`, from 0.
    fn get(self, index: usize) -> Option<ColumnId> {
        let offset = u32::try_from(index).ok().filter(|_| index < self.len)?;
        Some(ColumnId::new(self.first.as_u32().checked_add(offset)?))
    }
}

/// How a position (`$n`) names a column of a FROM item.
#[derive(Debug, Clone, Copy)]
enum Positions {
    /// The plan fixes the item's columns: a `VALUES` list, or a derived
    /// table or CTE reference whose body lists its columns item by item.
    /// A position names the column there, and none past the last.
    Fixed(ColumnRun),
    /// The output of a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE`: a
    /// position names no column of the wrapped source.
    Unknown,
}

/// The slots a binding gains for the columns demanded through its
/// references, after its explicit slots.
#[derive(Debug, Default)]
struct DemandSlots {
    /// The number of the first demand slot: the binding's explicit arity.
    first: usize,
    /// Each demand slot's output id and what it is in the body, in slot
    /// order.
    slots: Vec<(ColumnId, SlotColumn)>,
    by_key: BTreeMap<ColumnKey, usize>,
}

/// A reference body whose root scope [`LowerCtx::resolve_demands`]
/// keeps: a CTE binding's by its scope, a derived table's by its node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum BodyKey {
    Cte(ScopeId),
    Derived(crate::ast::NodeId),
}

/// The scope of a body's root block, built once from the plan: its
/// listed columns, its sources by the names a reference writes, and
/// the sources in order.
struct RootScope {
    entries: FromScope,
    aliases: HashMap<IdentKey, crate::ast::NodeId>,
    order: Vec<crate::ast::NodeId>,
}

/// Classification of an unqualified column reference's catalog-
/// driven resolution outcome. Returned by
/// [`LowerCtx::classify_unqualified_column_resolution`] and consumed
/// at the alloc-on-first-use branch of [`LowerCtx::lower_column_ref`]
/// to (a) route the binding to a unique source when one exists and
/// (b) record ambiguity for `CAT-COL-AMBIGUOUS` when two or more
/// sources are known to expose the same column name.
#[derive(Debug, Clone, Copy)]
enum UnqualifiedColumnResolution {
    /// No in-scope source is known to declare the column, and two or
    /// more could: tables the catalog does not know, or sources that
    /// are no base table.
    None,
    /// No in-scope source is known to have the column, and only this
    /// one could: every other is known not to.
    Only(crate::ast::NodeId),
    /// No in-scope source can have the column: there is none, or each
    /// is known not to (a table the catalog knows without it, a table
    /// function whose every column is known, a reference that lists
    /// every column it has, the one-row source of a FROM-less block).
    Absent,
    /// Exactly one in-scope source is known to have the column: a table
    /// the catalog declares it on, a model reference whose export names
    /// it, a table function known to yield it, a source whose alias's
    /// column list names it.
    Unique(crate::ast::NodeId),
    /// Two or more in-scope sources are known to have the column —
    /// the reference cannot be unambiguously routed.
    Ambiguous,
}

impl UnqualifiedColumnResolution {
    /// The one source known to have the column. One that only could have it
    /// ([`Self::Only`]) is none.
    fn known_source(self) -> Option<crate::ast::NodeId> {
        match self {
            Self::Unique(node) => Some(node),
            Self::None | Self::Only(_) | Self::Absent | Self::Ambiguous => None,
        }
    }
}

/// One entry in [`LowerCtx::from_scope`]: a column made visible by
/// the current SELECT's FROM clause. Populated by
/// [`LowerCtx::collect_scope_entries`] from the fully-lowered FROM
/// plan.
///
/// `source_alias` is the qualifier users may write before the column
/// name: explicit `FROM t AS x` sets it to `x`; bare `FROM t` sets
/// it to `t` (last segment of a qualified table name); a derived
/// table / values clause without an alias has `None` and can only
/// be reached by unqualified references. Multi-part qualifiers
/// (`schema.table.col`) are resolved by comparing the last segment
/// of the user's qualifier against `source_alias`, matching the
/// standard SQL single-name table-scope rule.
#[derive(Debug, Clone)]
struct FromScopeEntry {
    source_alias: Option<IdentKey>,
    /// `None` where the column's name is not known: a star lists it, no
    /// name finds it.
    column_name: Option<IdentKey>,
    column_id: ColumnId,
    /// The source that lists the column, for a star to enumerate; `None`
    /// for a column an operator over the sources defines, and for a
    /// listed column of a reference a star never enumerates.
    source: Option<crate::ast::NodeId>,
    /// The FROM source the column is read through, whether or not it
    /// lists every column; `None` for a column an operator over the
    /// sources defines.
    item: Option<crate::ast::NodeId>,
    /// Whether a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` over a FROM item
    /// lists the column: a star that makes an item of it records the
    /// column where no source it enumerates lists it.
    wrapped: bool,
}

/// The entries of a FROM scope, in order, with the index of each entry of
/// a column name, kept as entries are added and dropped: a name is looked
/// up among the entries that hold it.
#[derive(Debug, Clone, Default)]
struct FromScope {
    entries: Vec<FromScopeEntry>,
    /// By column name: the index of each entry of that name, ascending.
    by_name: HashMap<IdentKey, Vec<usize>>,
}

impl FromScope {
    fn push(&mut self, entry: FromScopeEntry) {
        if let Some(name) = &entry.column_name {
            self.by_name
                .entry(name.clone())
                .or_default()
                .push(self.entries.len());
        }
        self.entries.push(entry);
    }

    fn pop(&mut self) -> Option<FromScopeEntry> {
        let entry = self.entries.pop()?;
        if let Some(name) = &entry.column_name {
            if let Some(indexes) = self.by_name.get_mut(name) {
                indexes.pop();
                if indexes.is_empty() {
                    self.by_name.remove(name);
                }
            }
        }
        Some(entry)
    }

    fn truncate(&mut self, len: usize) {
        while self.entries.len() > len && self.pop().is_some() {}
    }

    /// The entries from index `at` on, taken out, in order.
    fn split_off(&mut self, at: usize) -> Vec<FromScopeEntry> {
        let mut tail = Vec::new();
        while self.entries.len() > at {
            match self.pop() {
                Some(entry) => tail.push(entry),
                None => break,
            }
        }
        tail.reverse();
        tail
    }

    /// Keeps, of the entries from index `start` on, those `keep` keeps.
    fn retain_from(&mut self, start: usize, keep: impl Fn(&FromScopeEntry) -> bool) {
        for entry in self.split_off(start) {
            if keep(&entry) {
                self.push(entry);
            }
        }
    }

    /// Renames, of the entries from index `start` on, each whose column
    /// `names` names.
    fn rename_from(&mut self, start: usize, names: &HashMap<ColumnId, IdentKey>) {
        for mut entry in self.split_off(start) {
            if let Some(name) = names.get(&entry.column_id) {
                entry.column_name = Some(name.clone());
            }
            self.push(entry);
        }
    }

    /// Marks the entries from index `start` on as a wrapper's.
    fn mark_wrapped_from(&mut self, start: usize) {
        for entry in self.entries.iter_mut().skip(start) {
            entry.wrapped = true;
        }
    }

    /// Records the FROM source `item` on the entries from index `start` on
    /// that carry none.
    fn read_through_from(&mut self, start: usize, item: crate::ast::NodeId) {
        for entry in self.entries.iter_mut().skip(start) {
            entry.item.get_or_insert(item);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.by_name.clear();
    }

    /// The entries in `range`; none where the range is not within them.
    fn part(&self, range: std::ops::Range<usize>) -> ScopePart<'_> {
        let (start, end) = match self.entries.get(range.clone()) {
            Some(_) => (range.start, range.end),
            None => (0, 0),
        };
        ScopePart {
            scope: self,
            start,
            end,
        }
    }

    /// Every entry.
    fn whole(&self) -> ScopePart<'_> {
        self.part(0..self.entries.len())
    }
}

impl std::ops::Deref for FromScope {
    type Target = [FromScopeEntry];

    fn deref(&self) -> &[FromScopeEntry] {
        &self.entries
    }
}

/// The entries of a [`FromScope`] from index `start` to `end`.
#[derive(Clone, Copy)]
struct ScopePart<'a> {
    scope: &'a FromScope,
    start: usize,
    end: usize,
}

impl<'a> ScopePart<'a> {
    /// The entries named `name` among these, in order.
    fn named(self, name: &IdentKey) -> impl Iterator<Item = &'a FromScopeEntry> + 'a {
        let indexes = self.scope.by_name.get(name).map_or(&[][..], Vec::as_slice);
        let first = indexes.partition_point(|index| *index < self.start);
        indexes[first..]
            .iter()
            .take_while(move |index| **index < self.end)
            .map(move |index| &self.scope.entries[*index])
    }
}

/// A column a star may make an item of.
struct StarCandidate {
    column: StarColumn,
    /// `None` where it is not known.
    name: Option<IdentKey>,
    display: ColumnName,
    /// The source that lists the column, where a star enumerates it.
    source: Option<crate::ast::NodeId>,
    place: StarPlace,
    /// A `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` over a FROM item lists it.
    wrapped: bool,
    /// A `USING` column stands for it in a bare star.
    hidden: bool,
    /// The plan knows its position among the star's columns.
    placed: bool,
    /// The plan knows its position among the star's columns where the
    /// star lists every column of its sources: as `placed`, but a source
    /// that lists only some of its columns does not end the count, as no
    /// such source is left in a star that lists every column.
    placed_whole: bool,
}

enum StarColumn {
    /// A column a source lists.
    Listed(ColumnId),
    /// A column the catalog declares for the table the scan `table`
    /// reads, registered on the scan when an item reads it.
    Declared {
        table: crate::ast::NodeId,
        name: String,
    },
}

/// What listing a star's columns reads of the star and records on it.
struct StarListing<'s> {
    exclude: &'s [StarExclude],
    replace: &'s mut [StarReplace],
    rename: &'s [StarRename],
    ilike: Option<&'s str>,
    /// The sources whose columns became items, each once.
    enumerated: &'s mut Vec<crate::ast::NodeId>,
    /// The wrapper columns that became items.
    itemized: &'s mut Vec<ColumnId>,
    /// The outputs of the items that read a column the star yields as it
    /// yields it.
    listed: &'s mut Vec<ColumnId>,
}

/// How a star reads a column of a source it ranges over.
#[derive(Clone, Copy)]
enum StarRows<'q> {
    /// A projection's star: the source's column.
    Sources,
    /// A star of a `RETURNING` list: a column of `target` is what
    /// `version` of the returned row holds under the name, read through
    /// the qualifier written `qualifier`; any other source's is that
    /// source's column.
    Returned {
        target: crate::ast::NodeId,
        version: RowVersion,
        qualifier: Option<&'q str>,
    },
}

/// The modifiers of a star in a `RETURNING` list, lowered.
struct ReturnedStarModifiers {
    exclude: Vec<StarExclude>,
    replace: Vec<StarReplace>,
    rename: Vec<StarRename>,
}

/// A star at the root of a body that exposes a demanded name.
struct ExposingStar {
    /// The star's index in its list.
    at: usize,
    /// The name its sources have the column under, and where it is read.
    name: IdentKey,
    span: Span,
    /// The qualifier the root's scope lists the star's columns under,
    /// `Some(None)` for every source's; `None` where it lists none.
    listed: Option<Option<IdentKey>>,
    /// The sources the star ranges over.
    sources: Vec<crate::ast::NodeId>,
}

/// What the stars at the root of a body expose a demanded name as.
enum Exposed {
    /// A column the root's scope lists, through the star at `star`.
    Listed { star: usize, column: ColumnId },
    /// A column of one of `sources`, each with the index of the first
    /// star that ranges over it, read as `name` at `span`.
    Among {
        sources: Vec<(crate::ast::NodeId, usize)>,
        name: IdentKey,
        span: Span,
    },
}

/// A join that merges columns: a `USING` join, or a `NATURAL` join whose
/// common columns the plan knows.
struct MergingJoin {
    node: crate::ast::NodeId,
    /// The merged columns, in the order a bare star lists them.
    columns: Vec<ColumnId>,
    /// Whether the plan knows that order.
    ordered: bool,
}

/// The columns a `NATURAL` join merges
/// ([`LowerCtx::natural_common_columns`]).
struct NaturalMerge {
    /// Each name both sides hold, with the column of each side, in the
    /// left side's order.
    columns: Vec<(IdentKey, ColumnId, ColumnId)>,
    /// They are every column the join merges.
    every: bool,
    /// The plan knows the left side's order of them.
    ordered: bool,
}

/// What the plan knows of the columns a bare star over some sources
/// lists for the joins among them that merge columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Merges {
    /// Which columns each join merges, and the order the star lists them
    /// in.
    Ordered,
    /// Which columns each join merges, but not the order the star lists
    /// those of some join in.
    Unordered,
    /// Not which columns some join merges.
    Unknown,
}

/// One side of a join: its plan, and where its scope entries and its
/// sources stand in `from_scope` and `from_source_order`.
struct JoinSide<'p> {
    plan: &'p RelPlan,
    entries: std::ops::Range<usize>,
    sources: std::ops::Range<usize>,
}

/// What an unqualified name reads among the sources of one side of a
/// join.
enum SideName {
    /// A column the side lists: a join's merged column, or a scope entry.
    Column(ColumnId),
    /// The column of this source of the side.
    Of(crate::ast::NodeId),
    /// The side has several columns of the name: a join over the side
    /// does not merge it.
    Several,
    /// No source of the side can be chosen for the name.
    Unlisted,
    /// No source of the side can have the name.
    Absent,
}

/// The columns the plan knows one side of a join to hold, each once.
struct SideColumns {
    columns: Vec<StarCandidate>,
    known: SideKnown,
}

/// Which columns of one side of a join [`SideColumns`] holds.
#[derive(Clone, Copy)]
enum SideKnown {
    /// Every column of the side, as a star over it lists them, with what
    /// the plan knows of the columns the side's joins merge.
    Every(Merges),
    /// A source of the side lists none or not all of its own: the
    /// columns the side's joins merge, and those a side that is one
    /// table declares.
    Merged,
}

/// What a name a join's `USING` clause names reads in one side of the
/// join.
struct SideColumn {
    column: ColumnId,
    /// The side has several columns of the name.
    several: bool,
}

/// Where a column stands among a star's.
#[derive(Clone, Copy)]
enum StarPlace {
    /// Among the columns of this FROM source.
    Of(crate::ast::NodeId),
    /// Before the columns of this FROM source, as a column a join merges;
    /// `ordered` says the plan knows its place among the join's merged
    /// columns.
    Merged {
        before: crate::ast::NodeId,
        ordered: bool,
    },
    /// At no place the plan records: an operator over the sources
    /// defines it.
    Unrecorded,
}

impl StarPlace {
    /// The FROM source the column is among the columns of.
    fn source(self) -> Option<crate::ast::NodeId> {
        match self {
            StarPlace::Of(source) => Some(source),
            StarPlace::Merged { .. } | StarPlace::Unrecorded => None,
        }
    }
}

/// An enclosing block as it stood in the clause the nested block is
/// written in, as a bare name of the nested block is looked for in it.
#[derive(Debug)]
struct SourceFrame {
    /// The nested block is the body of a FROM item of this block that is
    /// not lateral: a bare name in the body reads nothing of the block.
    siblings: bool,
    /// The block's scopes in that clause, the nearest first: one, or in a
    /// join's condition the join's two sides and then the sources written
    /// before them. None for siblings.
    scopes: Vec<FrameScope>,
    /// How the block's DML target stands in that clause, among the
    /// sources of the nearest scope.
    target: TargetRow,
    /// The block's select aliases readable there, by name.
    aliases: Option<Rc<HashMap<IdentKey, ColumnId>>>,
    /// The block's columns of no source, by qualifier and key: set
    /// aside while the nested block is lowered, which reads one of them
    /// where the block cannot choose a source for a bare name.
    unattributed: BTreeMap<(Vec<IdentKey>, ColumnKey), ColumnId>,
}

/// One scope of an enclosing block: sources a bare name is looked for
/// among together.
#[derive(Debug)]
struct FrameScope {
    sources: Vec<crate::ast::NodeId>,
    /// The block's scope entries its sources list.
    entries: std::ops::Range<usize>,
    /// The names the block's joins among the sources merge, each as the
    /// scope answers it: its merged column, or ambiguous.
    merged: BTreeMap<IdentKey, CachedName>,
}

/// One scope an unqualified name is looked for in: sources of one block
/// read together, with what the block lists and binds for them.
struct ScopeRead<'a> {
    sources: &'a [crate::ast::NodeId],
    /// The scope entries the sources list.
    entries: ScopePart<'a>,
    /// What a join among the sources makes of the name, where one
    /// merges it.
    merged: Option<CachedName>,
    /// Whether a select alias of the name is readable beside the
    /// sources.
    aliased: bool,
    /// Whether the name is written quoted ([`LowerCtx::may_be_a_pivoted_value`]).
    quoted: bool,
    /// The block's DML target, where it is a source beside them.
    target: Option<TargetSource<'a>>,
}

/// What the scopes around the sources a clause reads first answer to an
/// unqualified name none of those sources can have: the sources written
/// before a join, for its condition, then the enclosing blocks. A column
/// comes with the number of subquery boundaries out its block is, 0 for
/// the current block.
enum Enclosing {
    /// A column a scope lists: a merged column, or a source's.
    Listed(u32, ColumnId),
    /// The column of that name of this source of a scope.
    Of(u32, crate::ast::NodeId),
    /// A scope has several columns of the name.
    Ambiguous(u32),
    /// A scope has several sources that could have the name.
    Unchosen(u32),
    /// A select alias of a block out.
    Alias,
    /// No scope can have the name.
    Absent,
}

/// What holds an unqualified name among the sources in scope together.
#[derive(Debug, Clone, Copy)]
enum Holder {
    /// A column the FROM sources list: a join's merged column, or the
    /// first a source or a wrapper lists under the name.
    Listed(ColumnId),
    /// A select alias of the name, readable beside the sources: none of
    /// them lists the name.
    Alias,
    /// The column of this source: the one the catalog declares the name
    /// on, else the one the scope takes to have a name it could have.
    Of(crate::ast::NodeId),
    /// Several of the sources hold the name: tables the catalog
    /// declares it on, a column the FROM sources list, the target.
    Several,
    /// No source is known to have the name, and of the FROM sources read
    /// several could, one could only as a pivoted value, or one of several
    /// could and the name names a row in scope: none is chosen.
    Unknown,
    /// No source can have the name.
    Absent,
}

/// Which FROM sources in scope could hold a name none of them is known
/// to hold.
#[derive(Debug, Clone, Copy)]
enum CouldHold {
    /// None can.
    Nothing,
    /// This one alone: every other is known not to.
    Only(crate::ast::NodeId),
    /// Several can, one only as a value column of its pivot, or one of
    /// several can and the name names a row in scope.
    Unchosen,
}

/// How the DML target named in a block stands among the sources in scope
/// in a clause of the block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum TargetRow {
    /// No row of the target exists in the clause: the target is no source
    /// there.
    #[default]
    Absent,
    /// A row exists. A name the catalog declares on no source is a FROM
    /// source's, where one could have it, before it is the target's.
    AfterSources,
    /// The clause returns the target's rows: such a name is the target's.
    Returned,
    /// A star of the clause returns the target's rows: such a name is no
    /// source's. A star names no column, so no written name points to
    /// the target.
    ReturnedStar,
}

/// How the DML target named in a block stands among the sources of one
/// of its scopes.
#[derive(Debug, Clone, Copy)]
enum TargetIn<'a> {
    /// No row of it exists in the clause, or the block names none.
    Absent,
    /// It is a source of its own beside them.
    Beside(TargetSource<'a>),
    /// The statement names it by this FROM source, which is its row.
    Source(crate::ast::NodeId),
}

/// A block's DML target as a source of its own in a scope.
#[derive(Debug, Clone, Copy)]
struct TargetSource<'a> {
    target: &'a DmlTarget,
    /// How it stands in the clause.
    row: TargetRow,
    /// The table the catalog resolves its reference to, where it does.
    table: Option<&'a CatalogTable>,
}

impl<'a> TargetIn<'a> {
    /// The target, where it is a source of its own.
    fn beside(self) -> Option<TargetSource<'a>> {
        match self {
            TargetIn::Beside(beside) => Some(beside),
            TargetIn::Absent | TargetIn::Source(_) => None,
        }
    }

    fn nodes(self) -> ClauseTarget {
        match self {
            TargetIn::Absent => ClauseTarget::default(),
            TargetIn::Beside(TargetSource { target, .. }) => ClauseTarget {
                beside: Some(target.node),
                row: Some(target.node),
            },
            TargetIn::Source(source) => ClauseTarget {
                beside: None,
                row: Some(source),
            },
        }
    }
}

/// The nodes the DML target of the current block is read through in a
/// clause.
#[derive(Debug, Clone, Copy, Default)]
struct ClauseTarget {
    /// The target, where it is a source of its own beside the FROM
    /// sources.
    beside: Option<crate::ast::NodeId>,
    /// What holds its row: the target, or the FROM source the statement
    /// names it by. None where no row of it exists.
    row: Option<crate::ast::NodeId>,
}

/// The FROM sources of the current block a clause reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ClauseSources {
    /// Every source of the block.
    #[default]
    Block,
    /// A join's condition: the sources of the join's two sides, which
    /// begin at `first`, and after them, where `then_earlier`, the
    /// sources written before them.
    Join {
        first: ScopeMark,
        then_earlier: bool,
    },
    /// None: no row of a FROM source exists in the clause.
    NoSource,
}

/// The sources in scope for an unqualified name in the clause being
/// lowered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ClauseScope {
    sources: ClauseSources,
    target: TargetRow,
}

/// What the current block binds an unqualified name to in every clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundName {
    /// A lambda parameter, while the lambda's body is lowered.
    Parameter(ColumnId),
    /// The merged column of a join of the block.
    Merged(ColumnId),
    /// A column of no source a clause of the block has read the name
    /// as: the name is a column, which a select alias of the name does
    /// not hide. Every clause asks its own sources what the name reads.
    Unplaced(ColumnId),
}

/// The `CONNECT BY` of a block, with the columns the block reads of the
/// values its traversal makes, each by the name it is read under, in the
/// order first read.
#[derive(Debug)]
struct Hierarchy {
    node: crate::ast::NodeId,
    columns: Vec<(IdentKey, ColumnId)>,
}

/// A parameter of a lambda whose body is being lowered, or of the policy or
/// function whose expression is.
#[derive(Debug)]
struct LambdaParameter {
    name: IdentKey,
    column: ColumnId,
    /// The number of correlation frames around the block the lambda is
    /// written in.
    level: usize,
}

/// The columns a query, and those nested in it, read by qualifier.
#[derive(Debug)]
struct QualifiedReads {
    /// The number of correlation frames around the query's block.
    level: usize,
    /// Each qualifier and the column's name.
    reads: Vec<(IdentKey, IdentKey)>,
}

/// What an expression that defines an object, written in no query, can name
/// beside what the script declares.
#[derive(Debug, Clone, Copy, Default)]
pub struct ObjectNames<'a> {
    /// A policy's or a function's parameters, each by where it is written.
    pub parameters: &'a [(IdentKey, Span)],
    /// Where the table whose columns it reads is named: a PostgreSQL
    /// policy's.
    pub table: Option<Span>,
}

/// An answer to an unqualified name, kept for the next read of the name
/// in the same clause scope.
#[derive(Debug, Clone, Copy)]
struct Remembered {
    scope: ClauseScope,
    answer: RememberedAnswer,
}

#[derive(Debug, Clone, Copy)]
enum RememberedAnswer {
    /// The name reads the merged column the block binds it to: no table
    /// outside the join is known to declare the name among the first
    /// `clear` sources of the block.
    Clear(usize),
    /// A table outside the join that merges the name declares it.
    Ambiguous,
    /// No source could be chosen for the name: it is this column.
    Unattributed(ColumnId),
}

/// What an unqualified name of the current block is answered as before
/// its sources are asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CachedName {
    /// A lambda parameter, while the lambda's body is lowered.
    Parameter(ColumnId),
    /// The merged column of a join in scope, which the name reads.
    Merged(ColumnId),
    /// A name a join in scope merges and a table in scope outside that
    /// join declares: every read of it is the block's one column of no
    /// source, recorded as ambiguous.
    Ambiguous,
    /// A column no source could be chosen for when the name was read in
    /// this clause scope. A source lowered since may list the name.
    Unattributed(ColumnId),
}

impl CachedName {
    /// The column the name reads; none for an ambiguous one.
    fn column(self) -> Option<ColumnId> {
        match self {
            CachedName::Parameter(column)
            | CachedName::Merged(column)
            | CachedName::Unattributed(column) => Some(column),
            CachedName::Ambiguous => None,
        }
    }
}

/// A block's name-resolution state, set aside while a wrapper's body is
/// lowered.
struct BlockNames {
    from_scope: FromScope,
    bindings: HashMap<IdentKey, BoundName>,
    remembered: HashMap<IdentKey, Remembered>,
    from_aliases: HashMap<IdentKey, crate::ast::NodeId>,
    from_source_order: Vec<crate::ast::NodeId>,
}

/// A DML target, as the qualifier of a reference names it.
#[derive(Debug, Clone)]
struct DmlTarget {
    node: crate::ast::NodeId,
    /// The target's table, as the statement names it.
    table: TableRef,
    /// The target's alias, where the parser records one.
    alias: Option<IdentKey>,
    /// The last segment of the target table's name.
    name: IdentKey,
    /// The statement writes the target as one name, no part before it
    /// ([`written_as_one_name`]); `table` may hold the session's parts.
    one_name: bool,
    /// The number of correlation frames around the statement's block.
    level: usize,
    /// How the statement's FROM sources stand to the target.
    sources: TargetSources,
}

/// How the FROM sources of a DML statement stand to its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetSources {
    /// One of them may be the target's own row: an `UPDATE`'s or a
    /// `DELETE`'s source that the statement names its target by.
    MayNameTarget,
    /// Each is a row of its own beside the target's: a `MERGE`'s source,
    /// an `INSERT`'s.
    BesideTarget,
}

/// How the tables two references name compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TablePair {
    /// The catalog resolves both to one table, of one server.
    Same,
    /// The catalog resolves them to two tables, to one table of two
    /// servers, or only one of them.
    Different,
    /// The catalog resolves neither, or none is attached.
    Unresolved,
}

/// The row an `INSERT` proposes for insertion, while its conflict clause
/// and its `RETURNING` list are lowered.
#[derive(Debug)]
struct ProposedRow {
    /// The `INSERT`'s node: the columns it writes are its own.
    insert: crate::ast::NodeId,
    target: crate::ast::NodeId,
    /// The number of correlation frames around the `INSERT`'s block.
    level: usize,
    /// The name a conflict action reads the row under: `EXCLUDED`, or
    /// the row alias where one is written.
    name: Option<IdentKey>,
    /// Whether a conflict action reads the row's column `c` as
    /// `VALUES(c)`: under `ON DUPLICATE KEY UPDATE`.
    by_values_function: bool,
    /// Whether a conflict action is being lowered: the row is in scope
    /// nowhere else.
    readable: bool,
    /// The names a row alias's column list gives the declared columns,
    /// by position; empty where it has none.
    column_aliases: Vec<IdentKey>,
    /// The row alias as written, where one is.
    alias_span: Option<Span>,
    /// The columns the column list declares, by name; empty with no
    /// column list.
    declared: Vec<(IdentKey, ColumnId)>,
    /// The names the catalog declares for the target; `None` where it
    /// does not know the target or its columns.
    catalogued: Option<BTreeSet<IdentKey>>,
    /// The columns read so far that an `INSERT` with no column list
    /// writes, by name.
    unplaced: Vec<(IdentKey, ColumnId)>,
    /// The columns read so far that the `INSERT` does not write, each
    /// holding the target column's default, by name.
    defaulted: Vec<(IdentKey, ColumnId)>,
    /// The columns the conflict action writes, by name.
    updated: Vec<(IdentKey, ColumnId)>,
    /// Whether the conflict action updates the row it conflicts with.
    updating: bool,
    /// Whether the `RETURNING` list is being lowered.
    returning: bool,
    /// The merges the `RETURNING` list has read so far, by name.
    merges: Vec<(IdentKey, MergedRead)>,
}

/// What the `RETURNING` list of a `MERGE` reads under a name its branches
/// write: the row the statement leaves holds what the branch that ran
/// wrote under it, or the stored column where that branch wrote none.
#[derive(Debug)]
struct MergingRow {
    /// The `MERGE`, whose node a merged column is computed on.
    node: crate::ast::NodeId,
    /// The target.
    target: crate::ast::NodeId,
    /// The columns each branch writes, by name: none for a `DELETE`.
    branches: Vec<Vec<(IdentKey, ColumnId)>>,
    /// The merges the list has read so far, by name.
    merges: Vec<(IdentKey, MergedRead)>,
}

/// What a bare name reads as one of a row alias's column names.
enum AliasedColumn {
    /// The written column at the name's position, the given number of
    /// subquery boundaries out.
    Written(u32, ColumnId),
    /// The `INSERT` declares no column at the name's position: the
    /// column is one no source can be chosen for, as it is when read
    /// through the alias, written at this span.
    Unplaced(Span),
}

impl ProposedRow {
    /// The written column the row alias's column list names `name`: the
    /// declared column at the name's position in the list.
    fn aliased_column(&self, name: &IdentKey) -> Option<ColumnId> {
        let position = self.column_aliases.iter().position(|alias| alias == name)?;
        self.declared.get(position).map(|(_, column)| *column)
    }
}

/// The versions the rows a statement returns have: the one stored
/// before the statement, and the one the statement leaves.
#[derive(Debug, Clone, Copy, Default)]
struct RowVersions {
    stored: bool,
    written: bool,
}

/// The names a `RETURNING` list reads the returned row's versions under:
/// `old` and `new`, else what its `WITH (OLD AS …, NEW AS …)` names them.
#[derive(Debug, Clone)]
struct VersionNames {
    stored: IdentKey,
    written: IdentKey,
}

impl Default for VersionNames {
    fn default() -> Self {
        VersionNames {
            stored: IdentKey::new_as("old", crate::dialect::NameKind::TableAlias),
            written: IdentKey::new_as("new", crate::dialect::NameKind::TableAlias),
        }
    }
}

/// The version of a returned row a qualifier names.
#[derive(Debug, Clone, Copy)]
enum RowVersion {
    Stored,
    Written,
}

/// What a name read through a star of a `RETURNING` list is read
/// against, kept from the list's lowering until demands are resolved.
#[derive(Debug)]
struct ReturnedRow {
    /// The statement's target.
    target: DmlTarget,
    /// The columns the statement writes, by name.
    written: Vec<(IdentKey, ColumnId)>,
    versions: RowVersions,
    /// The row the statement proposes, where it is an `INSERT`.
    proposed: Option<ProposedRow>,
    /// What the branches write, where the statement is a `MERGE`.
    merging: Option<MergingRow>,
    /// The qualifier each star of the list is written with, by the
    /// star's index in the list.
    qualifiers: BTreeMap<usize, Option<Span>>,
}

/// A returned item made for a name demanded through a star.
#[derive(Debug)]
struct DemandedItem {
    /// The index of the star in the list as lowered.
    star: usize,
    name: IdentKey,
    output: ColumnId,
    /// The column the item reads.
    column: ColumnId,
    span: Span,
}

/// What a qualifier names in one block.
#[derive(Debug, Clone, Copy)]
enum QualifiedName {
    /// A source registered in the block.
    Source(crate::ast::NodeId),
    /// The DML target named in the block.
    Target(crate::ast::NodeId),
    /// The row the `INSERT` of the block proposes, inside its conflict
    /// action.
    Proposed,
}

/// What a MERGE's source says of its columns by name.
enum NamedSourceColumns {
    /// A scanned table the catalog knows: its node and the names the
    /// catalog declares for it, each as the catalog writes it.
    Table(crate::ast::NodeId, BTreeMap<IdentKey, String>),
    /// A source that lists every column it has.
    Listed(BTreeMap<IdentKey, ColumnId>),
    /// A source whose columns are not known by name.
    Unknown,
}

/// Whether the name `written` writes is quoted.
fn is_quoted(written: &str) -> bool {
    crate::catalog::provider::strip_quoting(written.trim()).1
}

/// `name` as a name of `kind` is written so that it is keyed as `name`:
/// bare where folding leaves it as it is, double-quoted otherwise; `None`
/// where neither is. A table column's origin and a demand hold this
/// spelling, which must read back as `name`.
#[doc(hidden)]
pub fn written_as(name: &IdentKey, kind: NameKind) -> Option<String> {
    let bare = name.as_str();
    if IdentKey::new_as(bare, kind) == *name {
        return Some(bare.to_string());
    }
    let quoted = format!("\"{}\"", bare.replace('"', "\"\""));
    (IdentKey::new_as(&quoted, kind) == *name).then_some(quoted)
}

/// Whether `plan` is a table's scan, sampled or not: a FROM item whose
/// columns are the table's.
fn is_table_source(plan: &RelPlan) -> bool {
    match plan {
        RelPlan::Scan { .. } => true,
        RelPlan::TableSample { input, .. } => is_table_source(input),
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
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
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
        | RelPlan::ConnectBy { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => false,
    }
}

/// The columns a table function source is known to yield.
#[derive(Debug)]
struct FunctionColumns {
    /// The names the statement gives the first of them (the alias's
    /// column list, or the alias of a function yielding one value column
    /// the catalog does not name) or, for such a function written with no
    /// alias, the function's name: each folded, and as written.
    named: Vec<(IdentKey, String)>,
    /// The names the function catalog gives the rest, compared as a
    /// catalogued table's column names are.
    catalogued: &'static [&'static str],
    /// The alias written after a function yielding one value column the
    /// catalog names: another name of that column.
    value_alias: Option<IdentKey>,
    /// The name of the row number `WITH ORDINALITY` adds after the rest,
    /// where the alias's column list does not name it: folded, and as
    /// written.
    ordinality: Option<(IdentKey, String)>,
    /// Whether `named`, `catalogued` and `ordinality` are every column it
    /// yields.
    complete: bool,
}

/// How a set operation pairs its branches' columns.
#[derive(Debug, Clone, PartialEq)]
enum SetPairing {
    Position,
    /// By name: `BY NAME` and `CORRESPONDING`, under a mode where one is
    /// written; `padded` where a branch's rows hold NULL for a kept name it
    /// lacks (`FULL`, `LEFT`).
    Names {
        kept: PairedNames,
        padded: bool,
        /// The mode written before the operator.
        mode: Option<SetColumnMode>,
    },
}

/// The names a set operation pairing by name keeps.
#[derive(Debug, Clone, PartialEq)]
enum PairedNames {
    /// `BY NAME`: every column.
    Every,
    /// `CORRESPONDING`, `INNER`: the columns every branch has.
    Common,
    /// `FULL`: every column of every branch.
    Union,
    /// `LEFT`: the first branch's.
    First,
    /// `BY NAME ON (…)`, `CORRESPONDING BY (…)`: those listed.
    Listed(Vec<IdentKey>),
}

/// The names a set operation over `branches`, each with the columns it
/// knows (`known`), keeps as `kept` says. `BY NAME` keeps every column: the
/// first branch's whose columns are all known, else every name a branch
/// knows, in the order the branches give them. `CORRESPONDING` keeps those
/// of them every branch whose columns are all known has, or, where none
/// is, those every branch knows; `FULL` every name of every branch, in
/// order; `LEFT` the first branch's; a list the list.
fn kept_names(
    branches: &[ColumnPositions],
    known: &[Vec<(IdentKey, ColumnId)>],
    kept: &PairedNames,
) -> Vec<IdentKey> {
    let mut names: Vec<IdentKey> = Vec::new();
    let mut add = |name: &IdentKey| {
        if !names.contains(name) {
            names.push(name.clone());
        }
    };
    let first_closed = branches
        .iter()
        .position(|branch| branch.lists_every_column());
    let has = |branch: &[(IdentKey, ColumnId)], name: &IdentKey| {
        branch.iter().any(|(own, _)| own == name)
    };
    match kept {
        PairedNames::Listed(listed) => return listed.clone(),
        PairedNames::First => known
            .first()
            .into_iter()
            .flatten()
            .for_each(|(name, _)| add(name)),
        PairedNames::Union => known.iter().flatten().for_each(|(name, _)| add(name)),
        PairedNames::Every | PairedNames::Common => match first_closed {
            Some(at) => known[at].iter().for_each(|(name, _)| add(name)),
            None => known.iter().flatten().for_each(|(name, _)| add(name)),
        },
    }
    if let PairedNames::Common = kept {
        // A branch whose columns are not all known may have any name.
        names.retain(|name| {
            branches
                .iter()
                .zip(known)
                .all(|(branch, own)| match first_closed {
                    Some(_) => !branch.lists_every_column() || has(own, name),
                    None => has(own, name),
                })
        });
    }
    names
}

/// The columns a select-list generator yields, as its statement or the
/// catalog names them.
enum GeneratorColumns {
    /// Every column: folded, as written, and where written.
    Named(Vec<(IdentKey, String, Option<Span>)>),
    /// Columns neither names.
    Unnamed,
}

/// A generator a select item calls: a lateral source of the block, joined
/// under its `Project`.
struct SelectGenerator {
    call: ScalarExpr,
    /// The node of its `TableFunction`: the select item's, or the call's.
    node: crate::ast::NodeId,
    span: Span,
    /// How many generators deep its call reads: 0 where it reads no
    /// generator's column, else one more than the deepest it reads.
    level: usize,
}

/// What a table function source's statement writes of its columns, each
/// name folded and as written.
struct WrittenNames {
    /// The alias's column list.
    listed: Option<Vec<(IdentKey, String)>>,
    /// The alias.
    alias: Option<(IdentKey, String)>,
    /// The columns the call declares (`OPENJSON(…) WITH (…)`,
    /// `JSON_TABLE(… COLUMNS (…))`, PostgreSQL's `AS t (a int)`), where
    /// they are read.
    declared: Option<Vec<(IdentKey, String)>>,
    /// Whether a schema clause declares the columns, read or not.
    schema_written: bool,
    /// Whether `WITH ORDINALITY` numbers the rows.
    ordinality: bool,
}

impl FunctionColumns {
    /// Whether the source yields a column `name`.
    fn has(&self, name: &IdentKey) -> bool {
        self.named.iter().any(|(named, _)| named == name)
            || self.value_alias.as_ref() == Some(name)
            || self
                .catalogued
                .iter()
                .any(|column| column.eq_ignore_ascii_case(name.as_str()))
            || self
                .ordinality
                .as_ref()
                .is_some_and(|(ordinality, _)| ordinality == name)
    }

    /// These columns and, where `numbered`, the row number `WITH
    /// ORDINALITY` adds after the `own` columns the function yields: named
    /// `ordinality` where the alias's column list, `listed` names long,
    /// does not reach past them, and by the list's name past them where it
    /// names one more. Where how many it yields is not known, the list may
    /// name the number, and no name is known.
    fn numbered(mut self, numbered: bool, listed: usize, own: Option<usize>) -> Self {
        let Some(own) = own.filter(|_| numbered) else {
            return self;
        };
        if listed <= own {
            let name = "ordinality";
            self.ordinality = Some((IdentKey::new_as(name, NameKind::Column), name.to_string()));
        } else if listed == own + 1 && self.named.len() == listed {
            self.ordinality = self.named.pop();
        }
        self
    }
}

/// What a table reference with its join chain is in a FROM clause.
#[derive(Debug, Clone, Copy)]
enum ChainSide {
    /// An item of the FROM list: a comma separates it from the items
    /// written before it.
    FromItem,
    /// The right side of a join.
    JoinRight,
}

/// Where a FROM item's join chain, or one side of a join, begins in
/// `from_scope` and `from_source_order`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ScopeMark {
    entries: usize,
    sources: usize,
}

/// The first entry of `entries` named `name`, under `qualifier` when one
/// is given.
fn scope_lookup(
    entries: ScopePart<'_>,
    qualifier: Option<&IdentKey>,
    name: &IdentKey,
) -> Option<ColumnId> {
    entries.named(name).find_map(|e| match qualifier {
        Some(q) => {
            if e.source_alias.as_ref() == Some(q) {
                Some(e.column_id)
            } else {
                None
            }
        }
        None => Some(e.column_id),
    })
}

/// The merged column named `name` of a join at `side` or, through nested
/// joins, below it; the outermost join first, then left before right.
/// `merges` holds the columns a join merges: a `USING` column its join
/// does not merge is passed over.
fn using_merged_in(
    side: &RelPlan,
    name: &IdentKey,
    bindings: &BindingTable,
    merges: &HashMap<ColumnId, (usize, usize)>,
) -> Option<ColumnId> {
    let RelPlan::Join {
        left, right, using, ..
    } = side
    else {
        return None;
    };
    using
        .iter()
        .map(|column| column.merged)
        .find(|merged| {
            merges.contains_key(merged)
                && bindings
                    .get(*merged)
                    .is_some_and(|binding| binding.display_name.key() == *name)
        })
        .or_else(|| using_merged_in(left, name, bindings, merges))
        .or_else(|| using_merged_in(right, name, bindings, merges))
}

/// A block's projection as lowered: its items, the ordinals its items
/// answer to, its generators, and the items each generator's columns are.
type LoweredProjection = (Vec<ProjectItem>, Ordinals, Vec<SelectGenerator>, Vec<usize>);

impl<'src> LowerCtx<'src> {
    pub(crate) fn new(
        source: &'src str,
        catalog: &'src FunctionCatalog,
        strict: StrictMode,
        session: &'src SessionContext,
    ) -> Self {
        Self::new_with_catalog_index(source, catalog, strict, session, None)
    }

    pub(crate) fn new_with_catalog_index(
        source: &'src str,
        catalog: &'src FunctionCatalog,
        strict: StrictMode,
        session: &'src SessionContext,
        catalog_index: Option<&'src CatalogIndex>,
    ) -> Self {
        let mut catalog_ctx = IndexedCatalogContext::new();
        if let Some(index) = catalog_index {
            catalog_ctx.record_keys_listed(index.lists_keys());
        }
        Self {
            source,
            catalog,
            session: std::borrow::Cow::Borrowed(session),
            strict,
            expr_depth: 0,
            alias_expansion_nodes: 0,
            partly_held: HashSet::new(),
            outer_join_marks: Vec::new(),
            allocator: ColumnIdAllocator::new(),
            bindings: HashMap::new(),
            remembered: HashMap::new(),
            returned_written: Vec::new(),
            returned_hidden: Vec::new(),
            returned_frames: 0,
            in_returning: false,
            returned_versions: RowVersions::default(),
            returned_version_names: VersionNames::default(),
            from_scope: FromScope::default(),
            outer_from_scope_frames: Vec::new(),
            columns: ColumnRegistry::default(),
            aggregate_sinks: Vec::new(),
            synthetic_nodes: SyntheticNodeIds::new(),
            generator_sinks: Vec::new(),
            window_sinks: Vec::new(),
            cte_scopes: Vec::new(),
            reference_nodes: BTreeSet::new(),
            row_sources: BTreeSet::new(),
            unexpanded_star_blocks: BTreeSet::new(),
            open_bodies: BTreeSet::new(),
            open_references: BTreeSet::new(),
            star_read_references: BTreeMap::new(),
            model_known_columns: BTreeMap::new(),
            listing_references: BTreeSet::new(),
            values_sources: BTreeSet::new(),
            cte_reads: BTreeSet::new(),
            one_row_matches: BTreeSet::new(),
            unordered_references: BTreeSet::new(),
            pending_demands: Vec::new(),
            demand_slots: BTreeMap::new(),
            derived_demands: BTreeMap::new(),
            carried_names: HashMap::new(),
            carried_of: HashMap::new(),
            carried_columns: HashMap::new(),
            returned_rows: BTreeMap::new(),
            returned_demands: BTreeMap::new(),
            next_scope_id: 1,
            catalog_index,
            relations: RelationsAt::none(),
            catalog_ctx,
            declared: &NO_DECLARED_NAMES,
            variables: BTreeMap::new(),
            holes: crate::template::TemplateHoles::default(),
            meaning: SyntaxMeaning::NOT_STATED,
            in_script_value: false,
            lambda_parameters: Vec::new(),
            object_parameters: Vec::new(),
            parameter_name_reads: Vec::new(),
            hierarchy: None,
            current_stmt_node: crate::ast::NodeId::new(u32::MAX),
            unattributed: BTreeMap::new(),
            dml_targets: Vec::new(),
            proposed: None,
            merging: None,
            source_aliases: HashMap::new(),
            result_aliases: HashMap::new(),
            result_alias_columns: HashMap::new(),
            function_columns: HashMap::new(),
            held_rows: HashMap::new(),
            lateral_join_rights: BTreeSet::new(),
            apply_join_rights: BTreeSet::new(),
            open_pivots: BTreeSet::new(),
            unnamed_columns: BTreeMap::new(),
            unnamed_reads: BTreeMap::new(),
            positional: HashMap::new(),
            star_passages: HashMap::new(),
            itemized_bodies: BTreeSet::new(),
            placed_columns: HashMap::new(),
            alias_column_names: HashMap::new(),
            reference_alias_names: HashMap::new(),
            using_merges: HashMap::new(),
            merged_away: BTreeSet::new(),
            merge_extents: HashMap::new(),
            unknown_merges: BTreeSet::new(),
            from_aliases: HashMap::new(),
            outer_alias_frames: Vec::new(),
            outer_source_frames: Vec::new(),
            clause: ClauseScope::default(),
            from_source_order: Vec::new(),
            match_recognize_symbols: None,
            statement_facts: super::statement_facts::StatementFacts::empty(),
            policy_facts: None,
            named_window_defs: Vec::new(),
            scan_table_refs: HashMap::new(),
            uncatalogued_sources: HashMap::new(),
            target_written: BTreeMap::new(),
            written_by_name: BTreeMap::new(),
            model_catalog: None,
        }
    }

    /// Like [`LowerCtx::new_with_catalog_index`] but with an additional
    /// dbt model injection catalog. When `model_catalog` is `Some` and
    /// non-empty, `lower_base_table_ref` emits
    /// [`RelPlan::ModelRef`] for table refs that match a catalog entry.
    pub(crate) fn new_with_model_catalog(
        source: &'src str,
        catalog: &'src FunctionCatalog,
        strict: StrictMode,
        session: &'src SessionContext,
        catalog_index: Option<&'src CatalogIndex>,
        model_catalog: Option<&'src ModelCatalog>,
    ) -> Self {
        let mut ctx = Self::new_with_catalog_index(source, catalog, strict, session, catalog_index);
        ctx.model_catalog = model_catalog;
        ctx
    }
}

/// Refuses the scan modifiers a derived table or `VALUES` has no reading
/// for (`CHANGES`, `ONLY`, table hints): a shape the parser reads only
/// permissively.
fn reject_scan_modifiers(tr: &AstTableRef) -> Result<(), LowerError> {
    match tr.changes.is_some() || tr.only_span.is_some() || tr.table_hints.is_some() {
        true => Err(LowerError::parse_upstream(tr.span)),
        false => Ok(()),
    }
}

/// The literal a value bound to a parameter marker is, as the same value
/// written in the text would be lowered.
fn bound_literal(value: super::statement_values::BoundValue) -> Lit {
    use super::statement_values::BoundValue;
    match value {
        BoundValue::Null => Lit::Null,
        BoundValue::Text(text) => Lit::Str(format!("'{}'", text.replace('\'', "''"))),
        BoundValue::Boolean(value) => Lit::Bool(value),
        BoundValue::Integer(written) => Lit::Integer(written),
        BoundValue::Number(written) => Lit::Float(written),
        BoundValue::Typed { type_name, value } => Lit::Typed {
            type_name,
            value: format!("'{}'", value.replace('\'', "''")),
        },
    }
}

/// The table a write's target written as `written` writes where it is the
/// row of the FROM item reading `read`: written under the item's name,
/// each part either reference writes (they write no part otherwise);
/// written as the item's alias, the item's.
fn table_of_named_item(written: &TableRef, read: &TableRef) -> TableRef {
    if TableKey::of(written).name() != TableKey::of(read).name() {
        return read.clone();
    }
    TableRef {
        server: written.server.clone().or_else(|| read.server.clone()),
        db: written.db.clone().or_else(|| read.db.clone()),
        schema: written.schema.clone().or_else(|| read.schema.clone()),
        name: written.name.clone(),
        span: written.span,
        // The parts the target leaves out are the item's.
        unknown: match &written.unknown {
            Some(
                crate::context::node_metadata::UnknownName::AtRunTime
                | crate::context::node_metadata::UnknownName::FilePath
                | crate::context::node_metadata::UnknownName::Stage
                | crate::context::node_metadata::UnknownName::TableStage
                | crate::context::node_metadata::UnknownName::UserStage
                | crate::context::node_metadata::UnknownName::Location
                | crate::context::node_metadata::UnknownName::StatementResult { .. }
                | crate::context::node_metadata::UnknownName::RemoteQuery,
            ) => written.unknown.clone(),
            Some(crate::context::node_metadata::UnknownName::SessionParts(_)) | None => {
                read.unknown.clone()
            }
        },
    }
}

/// `tr`, or the first reference of its join chain, at any depth, that
/// `matches`, with the node of the source it is lowered as: `node` for
/// `tr`, a join's own for the reference on its right.
fn item_in_chain<'a>(
    tr: &'a AstTableRef,
    node: crate::ast::NodeId,
    matches: &dyn Fn(&AstTableRef) -> bool,
) -> Option<(&'a AstTableRef, crate::ast::NodeId)> {
    if matches(tr) {
        return Some((tr, node));
    }
    tr.joins
        .iter()
        .find_map(|join| item_in_chain(&join.right, join.node_id, matches))
}

/// The table-scope alias a qualifier written `raw` names: its last part.
fn qualifier_alias_of(raw: &str) -> IdentKey {
    split_object_ref(raw)
        .last()
        .map(|s| IdentKey::new_as(s, crate::dialect::NameKind::TableAlias))
        .unwrap_or_else(|| IdentKey::new_as(raw, crate::dialect::NameKind::TableAlias))
}

/// Split a possibly-qualified identifier path (`db.schema.table`) on
/// unquoted dots (as `dotted_name_segments` reads them): quoted
/// parts are kept intact so identifiers with embedded dots
/// (`"schema.with.dots"."table"`) survive. `IDENTIFIER('…')` is split as
/// the name its string writes.
pub fn split_object_ref(raw: &str) -> Vec<String> {
    match crate::ir::utils::identifier_string_name(raw) {
        Some(written) => split_dotted_name(&written),
        None => split_dotted_name(raw),
    }
}

/// The parts of the routine name written `written`, each folded as the
/// thread's dialect compares a part of a procedure's or a function's name
/// ([`lexega_syntax::dialect::normalize_routine_name`]): its qualifier as a
/// relation's parts, its own name as a routine's ([`NameKind::Routine`]);
/// quoted, bracketed and bare parts compare alike where the dialect says
/// they do, and a quoted path names its parts where the dialect reads one
/// so. A part written empty (`db..p`) is kept, empty.
/// `IDENTIFIER('…')` is read as the name its string writes. The one reading
/// of the routine a call or a definition names.
pub fn routine_name(written: &str) -> Vec<IdentKey> {
    let written =
        crate::ir::utils::identifier_string_name(written).unwrap_or_else(|| written.to_string());
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut closing: Option<char> = None;
    for ch in written.trim().chars() {
        match closing {
            Some(close) => {
                part.push(ch);
                if ch == close {
                    closing = None;
                }
            }
            None => match ch {
                '"' | '`' => {
                    part.push(ch);
                    closing = Some(ch);
                }
                '[' => {
                    part.push(ch);
                    closing = Some(']');
                }
                '.' => parts.push(std::mem::take(&mut part)),
                ch if ch.is_whitespace() => {}
                ch => part.push(ch),
            },
        }
    }
    parts.push(part);
    let written: Vec<&str> = parts.iter().map(String::as_str).collect();
    lexega_syntax::dialect::normalize_routine_name(&written)
        .into_iter()
        .map(IdentKey::from_normalized)
        .collect()
}

/// Whether a call naming the parts `a` and one naming `b` ([`routine_name`])
/// name the same routine: the parts of the one written with fewer are the
/// last parts of the other (`p`, `dbo.p`, `db.dbo.p`), a part written empty
/// standing for any. One on another server ([`routine_server`]) is named
/// only with that server. The one rule for which routine a call names.
pub fn routine_names_agree(a: &[IdentKey], b: &[IdentKey]) -> bool {
    let (shorter, longer) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    !shorter.is_empty()
        && routine_server(a) == routine_server(b)
        && shorter
            .iter()
            .rev()
            .zip(longer.iter().rev())
            .enumerate()
            .all(|(at, (x, y))| {
                x == y || (at > 0 && (x.as_str().is_empty() || y.as_str().is_empty()))
            })
}

/// The linked server `name` ([`routine_name`]) names its routine on: the
/// first of T-SQL's four parts (`srv.db.dbo.p`).
pub fn routine_server(name: &[IdentKey]) -> Option<&IdentKey> {
    match name {
        [server, _, _, _] => Some(server).filter(|server| !server.as_str().is_empty()),
        _ => None,
    }
}

/// [`split_object_ref`] of a name written as text, never `IDENTIFIER(…)`:
/// each part as written ([`crate::ir::utils::dotted_name_segments`]).
pub(crate) fn split_dotted_name(raw: &str) -> Vec<String> {
    crate::ir::utils::dotted_name_segments(raw, 0)
        .into_iter()
        .map(|segment| slice_span(raw, segment).unwrap_or("").to_string())
        .collect()
}

/// What an unattributed column is compared under: each segment of its
/// qualifier as written, none for a bare name, and its key: its name,
/// normalized, or its position. Lowering gives the references of a block
/// with one such key one id.
pub fn unattributed_key(
    qualifier: Option<&str>,
    column: &WrittenColumn,
) -> (Vec<IdentKey>, ColumnKey) {
    let segments = qualifier
        .map(split_object_ref)
        .unwrap_or_default()
        .iter()
        .map(|segment| IdentKey::new_as(segment, crate::dialect::NameKind::TableAlias))
        .collect();
    (segments, column.key())
}

/// The id `block`, one block's columns of no source, holds for the
/// qualifier and the column, or a fresh one with origin
/// [`ColumnOrigin::Unattributed`] carrying how this reference reads it
/// and `span`, then held there.
fn unattributed_in(
    block: &mut BTreeMap<(Vec<IdentKey>, ColumnKey), ColumnId>,
    allocator: &mut ColumnIdAllocator,
    qualifier: Option<&str>,
    column: WrittenColumn,
    span: Span,
) -> ColumnId {
    let key = unattributed_key(qualifier, &column);
    if let Some(id) = block.get(&key) {
        return *id;
    }
    let id = allocator.fresh(
        ColumnOrigin::Unattributed {
            qualifier: qualifier.map(str::to_string),
            column,
            span,
        },
        key.1.display_name(),
    );
    block.insert(key, id);
    id
}

/// Whether a name of `kind` names an object the catalog lists: not a
/// session's own table (temporary, table variable), a stage nor another
/// server's rows.
/// Why the catalog is never asked for a source
/// ([`LowerCtx::uncatalogued_sources`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Uncatalogued {
    /// A name that is a session's own, as written: a temporary table or a
    /// table variable. The relation the script made under it is read.
    SessionOwn,
    /// Any other: a stage, a location, a rowset, a name a template writes
    /// part of, or one not known as written (computed when the statement
    /// runs, or with parts the session holds that the run does not know).
    /// Nothing is read for it.
    Unread,
    /// The name a trigger's body reads the rows of the trigger's table by
    /// (T-SQL's `inserted`): the table it is on has their columns.
    TriggerRows,
}

/// Why the catalog is never asked for a name of `kind`; `None` for a name
/// of the catalog. `unknown`: the name is not known as written.
fn uncatalogued_name(kind: AstTableNameKind, unknown: bool) -> Option<Uncatalogued> {
    match (kind, unknown) {
        (AstTableNameKind::Catalog, false) => None,
        (
            AstTableNameKind::LocalTemp
            | AstTableNameKind::GlobalTemp
            | AstTableNameKind::TableVariable,
            false,
        ) => Some(Uncatalogued::SessionOwn),
        (
            AstTableNameKind::Catalog
            | AstTableNameKind::LocalTemp
            | AstTableNameKind::GlobalTemp
            | AstTableNameKind::TableVariable,
            true,
        )
        | (
            AstTableNameKind::Stage
            | AstTableNameKind::TableStage
            | AstTableNameKind::UserStage
            | AstTableNameKind::Rowset
            | AstTableNameKind::Templated
            | AstTableNameKind::Location
            | AstTableNameKind::StatementResult,
            true | false,
        ) => Some(Uncatalogued::Unread),
    }
}

pub(crate) fn names_a_catalog_object(kind: AstTableNameKind) -> bool {
    match kind {
        AstTableNameKind::Catalog => true,
        AstTableNameKind::LocalTemp
        | AstTableNameKind::GlobalTemp
        | AstTableNameKind::TableVariable
        | AstTableNameKind::Stage
        | AstTableNameKind::TableStage
        | AstTableNameKind::UserStage
        | AstTableNameKind::Rowset
        | AstTableNameKind::Templated
        | AstTableNameKind::Location
        | AstTableNameKind::StatementResult => false,
    }
}

/// The columns an INSERT, a REPLACE or a multi-table `INTO` lists
/// ([`LowerCtx::declared_insert_columns`]).
enum DeclaredColumns<'e> {
    /// The entries of the column list, as parsed.
    Entries(&'e [AstExpr]),
    /// The column list as its text splits; empty where there is none.
    Text(Vec<String>),
    /// The columns a MySQL `SET` list assigns, by name.
    Assigned(&'e [(String, AstExpr)]),
}

/// Parse a parenthesized identifier list of the form `(c1, c2, "C 3")`
/// into its component names with outer whitespace trimmed. Outer
/// parentheses (if present) are stripped. Double-quoted segments are
/// preserved including their quotes (so quoted-identifier case
/// sensitivity survives the downstream [`IdentKey`] normalization).
fn split_parenthesized_ident_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(trimmed);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for ch in inner.chars() {
        match ch {
            '"' => {
                in_quote = !in_quote;
                cur.push(ch);
            }
            ',' if !in_quote => {
                let name = std::mem::take(&mut cur).trim().to_string();
                if !name.is_empty() {
                    out.push(name);
                }
            }
            _ => cur.push(ch),
        }
    }
    let name = cur.trim().to_string();
    if !name.is_empty() {
        out.push(name);
    }
    out
}

/// Whether a lowered [`ScalarExpr`] references any `ColumnId` in
/// `outputs`. Used by `GROUP BY ALL` to skip aggregate-producing
/// projection items: an item whose expression references an
/// aggregate's output column is itself aggregate-producing.
///
/// The walk is exhaustive over `ScalarExpr` variants so a new variant
/// fails compilation until this function is updated.
fn expr_refs_any_column(expr: &ScalarExpr, outputs: &HashMap<ColumnId, ()>) -> bool {
    match expr {
        ScalarExpr::Column { column, .. } => outputs.contains_key(column),
        ScalarExpr::PatternVarRef { column, .. } => outputs.contains_key(column),
        ScalarExpr::OuterRef { .. } | ScalarExpr::Lit { .. } | ScalarExpr::Opaque { .. } => false,
        ScalarExpr::BinOp { left, right, .. } => {
            expr_refs_any_column(left, outputs) || expr_refs_any_column(right, outputs)
        }
        ScalarExpr::LogicalChain { operands, .. } | ScalarExpr::OperatorChain { operands, .. } => {
            operands.iter().any(|o| expr_refs_any_column(o, outputs))
        }
        ScalarExpr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_refs_any_column(expr, outputs)
                || expr_refs_any_column(pattern, outputs)
                || escape
                    .as_deref()
                    .is_some_and(|e| expr_refs_any_column(e, outputs))
        }
        ScalarExpr::UnaryOp { arg, .. } => expr_refs_any_column(arg, outputs),
        ScalarExpr::Row { elements, .. } => {
            elements.iter().any(|e| expr_refs_any_column(e, outputs))
        }
        ScalarExpr::FuncCall {
            args, named_args, ..
        } => {
            args.iter().any(|a| expr_refs_any_column(a, outputs))
                || named_args
                    .iter()
                    .any(|(_, a)| expr_refs_any_column(a, outputs))
        }
        ScalarExpr::Case {
            operand,
            branches,
            else_,
            ..
        } => {
            operand
                .as_deref()
                .is_some_and(|e| expr_refs_any_column(e, outputs))
                || branches.iter().any(|(w, t)| {
                    expr_refs_any_column(w, outputs) || expr_refs_any_column(t, outputs)
                })
                || else_
                    .as_deref()
                    .is_some_and(|e| expr_refs_any_column(e, outputs))
        }
        ScalarExpr::Cast { expr, .. } => expr_refs_any_column(expr, outputs),
        ScalarExpr::InList { expr, list, .. } => {
            expr_refs_any_column(expr, outputs)
                || list.iter().any(|a| expr_refs_any_column(a, outputs))
        }
        ScalarExpr::Between {
            expr, low, high, ..
        } => {
            expr_refs_any_column(expr, outputs)
                || expr_refs_any_column(low, outputs)
                || expr_refs_any_column(high, outputs)
        }
        // Subqueries open a new scope: their correlation list is what
        // matters for "does this item reference an outer aggregate?"
        // `correlates_with` is populated post-lowering (see
        // `super::correlation`); an empty list means the subquery is not
        // correlated. We check the list to be forward-compatible.
        ScalarExpr::Exists {
            correlates_with, ..
        }
        | ScalarExpr::ScalarSubquery {
            correlates_with, ..
        } => correlates_with.iter().any(|c| outputs.contains_key(c)),
        ScalarExpr::QuantifiedCmp { left, right, .. } => {
            expr_refs_any_column(left, outputs)
                || match right {
                    super::scalar::QuantifiedRhs::List(list) => {
                        list.iter().any(|a| expr_refs_any_column(a, outputs))
                    }
                    super::scalar::QuantifiedRhs::Array(array) => {
                        expr_refs_any_column(array, outputs)
                    }
                    super::scalar::QuantifiedRhs::Subquery(_, correlates_with) => {
                        correlates_with.iter().any(|c| outputs.contains_key(c))
                    }
                }
        }
        ScalarExpr::RowCmp {
            left,
            correlates_with,
            ..
        } => {
            left.iter().any(|a| expr_refs_any_column(a, outputs))
                || correlates_with.iter().any(|c| outputs.contains_key(c))
        }
        // A window call in a projection item means the item is not
        // plain column-shaped; it is not aggregate-shaped either (a
        // window fn over aggregate outputs is a separate window-lowering
        // concern). For GROUP BY ALL, treat as referencing if any
        // partition/order/arg touches the aggregate outputs.
        ScalarExpr::WindowFn { call, .. } => {
            call.args.iter().any(|a| expr_refs_any_column(a, outputs))
                || call
                    .partition_by
                    .iter()
                    .any(|a| expr_refs_any_column(a, outputs))
                || call
                    .order_by
                    .iter()
                    .any(|k| expr_refs_any_column(&k.expr, outputs))
        }
        ScalarExpr::FieldAccess { base, .. } => expr_refs_any_column(base, outputs),
        // A lambda's body may reference outer columns (captures) but
        // its bound parameters shadow them by `ColumnId`. We
        // conservatively check the body — the lambda's own param
        // `ColumnId`s cannot collide with `outputs` because those are
        // allocated fresh at lowering time and outputs are aggregate
        // output ids.
        ScalarExpr::Lambda { body, .. } => expr_refs_any_column(body, outputs),
    }
}

/// Whether a window call reads any `ColumnId` in `outputs`: in its
/// arguments, `PARTITION BY`, `ORDER BY` or frame offsets.
fn window_reads_any_column(call: &WindowCall, outputs: &HashMap<ColumnId, ()>) -> bool {
    let bound_reads = |bound: &FrameBound| match bound {
        FrameBound::Preceding(e) | FrameBound::Following(e) => expr_refs_any_column(e, outputs),
        FrameBound::UnboundedPreceding
        | FrameBound::CurrentRow
        | FrameBound::UnboundedFollowing => false,
    };
    call.args.iter().any(|a| expr_refs_any_column(a, outputs))
        || call
            .partition_by
            .iter()
            .any(|a| expr_refs_any_column(a, outputs))
        || call
            .order_by
            .iter()
            .any(|k| expr_refs_any_column(&k.expr, outputs))
        || call
            .frame
            .as_ref()
            .is_some_and(|frame| bound_reads(&frame.start) || bound_reads(&frame.end))
}

/// Combine two spans into the minimal enclosing span.
fn merge_spans(a: Span, b: Span) -> Span {
    Span {
        start: a.start.min(b.start),
        end: a.end.max(b.end),
    }
}

// ────────────────────────────────────────────────────────────────────────
// Lateral-alias predicate classifier
// ────────────────────────────────────────────────────────────────────────

/// Walks `expr` exhaustively and returns `true` on the first
/// column reference whose `ColumnId` is in `alias_outputs`. Used
/// by the WHERE / HAVING / QUALIFY predicate classifier to decide
/// whether an atom must be lifted above `Project`.
///
/// Recursion boundary: subquery `RelPlan` bodies are not walked.
/// The lowerer populates `Exists` / `ScalarSubquery` /
/// `QuantifiedRhs::Subquery`'s `correlates_with` vector with the
/// outer-scope ColumnIds the subquery references; checking that
/// vector is the full surface of subquery-side alias references.
///
/// Closed-enum exhaustive on `ScalarExpr` and on every nested
/// closed enum it contains: adding a new variant
/// fails to compile until this walker decides what (if anything)
/// it contributes.
fn expr_references_alias(expr: &ScalarExpr, alias_outputs: &HashSet<ColumnId>) -> bool {
    match expr {
        ScalarExpr::Column { column, .. }
        | ScalarExpr::OuterRef { column, .. }
        | ScalarExpr::PatternVarRef { column, .. } => alias_outputs.contains(column),

        ScalarExpr::Lit { .. } | ScalarExpr::Opaque { .. } => false,

        ScalarExpr::BinOp { left, right, .. } => {
            expr_references_alias(left, alias_outputs)
                || expr_references_alias(right, alias_outputs)
        }
        ScalarExpr::LogicalChain { operands, .. } | ScalarExpr::OperatorChain { operands, .. } => {
            operands
                .iter()
                .any(|o| expr_references_alias(o, alias_outputs))
        }
        ScalarExpr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_references_alias(expr, alias_outputs)
                || expr_references_alias(pattern, alias_outputs)
                || escape
                    .as_deref()
                    .is_some_and(|e| expr_references_alias(e, alias_outputs))
        }
        ScalarExpr::UnaryOp { arg, .. } => expr_references_alias(arg, alias_outputs),

        ScalarExpr::Row { elements, .. } => elements
            .iter()
            .any(|e| expr_references_alias(e, alias_outputs)),
        ScalarExpr::FuncCall {
            args, named_args, ..
        } => {
            args.iter().any(|a| expr_references_alias(a, alias_outputs))
                || named_args
                    .iter()
                    .any(|(_, a)| expr_references_alias(a, alias_outputs))
        }

        ScalarExpr::Case {
            operand,
            branches,
            else_,
            ..
        } => {
            operand
                .as_deref()
                .map(|o| expr_references_alias(o, alias_outputs))
                .unwrap_or(false)
                || branches.iter().any(|(w, t)| {
                    expr_references_alias(w, alias_outputs)
                        || expr_references_alias(t, alias_outputs)
                })
                || else_
                    .as_deref()
                    .map(|e| expr_references_alias(e, alias_outputs))
                    .unwrap_or(false)
        }

        ScalarExpr::Cast { expr, .. } => expr_references_alias(expr, alias_outputs),

        ScalarExpr::InList { expr, list, .. } => {
            expr_references_alias(expr, alias_outputs)
                || list.iter().any(|e| expr_references_alias(e, alias_outputs))
        }

        ScalarExpr::Between {
            expr, low, high, ..
        } => {
            expr_references_alias(expr, alias_outputs)
                || expr_references_alias(low, alias_outputs)
                || expr_references_alias(high, alias_outputs)
        }

        ScalarExpr::Exists {
            correlates_with, ..
        }
        | ScalarExpr::ScalarSubquery {
            correlates_with, ..
        } => correlates_with.iter().any(|c| alias_outputs.contains(c)),

        ScalarExpr::QuantifiedCmp { left, right, .. } => {
            if expr_references_alias(left, alias_outputs) {
                return true;
            }
            match right {
                crate::ir::scalar::QuantifiedRhs::Subquery(_, correlates_with) => {
                    correlates_with.iter().any(|c| alias_outputs.contains(c))
                }
                crate::ir::scalar::QuantifiedRhs::List(items) => items
                    .iter()
                    .any(|e| expr_references_alias(e, alias_outputs)),
                crate::ir::scalar::QuantifiedRhs::Array(array) => {
                    expr_references_alias(array, alias_outputs)
                }
            }
        }

        ScalarExpr::RowCmp {
            left,
            correlates_with,
            ..
        } => {
            left.iter().any(|e| expr_references_alias(e, alias_outputs))
                || correlates_with.iter().any(|c| alias_outputs.contains(c))
        }

        ScalarExpr::WindowFn { call, .. } => {
            // Walk the call's scalar-bearing fields. Closed-enum
            // exhaustive on `FrameBound` so a new bound shape
            // surfaces here.
            if call
                .args
                .iter()
                .any(|a| expr_references_alias(a, alias_outputs))
            {
                return true;
            }
            if call
                .partition_by
                .iter()
                .any(|p| expr_references_alias(p, alias_outputs))
            {
                return true;
            }
            if call
                .order_by
                .iter()
                .any(|sk| expr_references_alias(&sk.expr, alias_outputs))
            {
                return true;
            }
            if let Some(frame) = call.frame.as_ref() {
                let bound_refs = |b: &crate::ir::plan::FrameBound| match b {
                    crate::ir::plan::FrameBound::UnboundedPreceding
                    | crate::ir::plan::FrameBound::CurrentRow
                    | crate::ir::plan::FrameBound::UnboundedFollowing => false,
                    crate::ir::plan::FrameBound::Preceding(e)
                    | crate::ir::plan::FrameBound::Following(e) => {
                        expr_references_alias(e, alias_outputs)
                    }
                };
                if bound_refs(&frame.start) || bound_refs(&frame.end) {
                    return true;
                }
            }
            false
        }

        ScalarExpr::FieldAccess { base, .. } => expr_references_alias(base, alias_outputs),

        ScalarExpr::Lambda { body, .. } => {
            // Lambda parameters are bound to fresh ColumnIds inside
            // the body and shadow nothing; only the body can carry
            // a reference to the enclosing-SELECT alias outputs.
            expr_references_alias(body, alias_outputs)
        }
    }
}

/// Splits `pred`'s top-level AND chain into `(in_place, lifted)`.
///
/// An atom is "lifted" iff it contains at least one column
/// reference whose `ColumnId` is in `alias_outputs` (per
/// [`expr_references_alias`]). Atoms with no alias references stay
/// in `in_place`. Either side may be `None` if no atom landed
/// there. Reconstruction preserves the user's atom order within
/// each side.
///
/// Non-AND root nodes are treated as a single atom — `OR` does
/// not decompose because its evaluation is non-conjunctive.
fn split_predicate_by_alias_refs(
    pred: ScalarExpr,
    alias_outputs: &HashSet<ColumnId>,
) -> (Option<ScalarExpr>, Option<ScalarExpr>) {
    let mut in_place: Vec<ScalarExpr> = Vec::new();
    let mut lifted: Vec<ScalarExpr> = Vec::new();
    collect_atoms(pred, alias_outputs, &mut in_place, &mut lifted);
    (and_chain(in_place), and_chain(lifted))
}

fn collect_atoms(
    pred: ScalarExpr,
    alias_outputs: &HashSet<ColumnId>,
    in_place: &mut Vec<ScalarExpr>,
    lifted: &mut Vec<ScalarExpr>,
) {
    // N-ary spelling of the `And` split below: each conjunct of a
    // chain is its own atom, so alias-lifting moves only the conjuncts
    // that reference an alias instead of the whole chain.
    if let ScalarExpr::LogicalChain {
        op: super::scalar::LogicalOp::And,
        operands,
        ..
    } = &pred
    {
        for operand in operands.clone() {
            collect_atoms(operand, alias_outputs, in_place, lifted);
        }
        return;
    }
    if let ScalarExpr::BinOp {
        op, left, right, ..
    } = &pred
    {
        if matches!(op, super::scalar::BinOpKind::And) {
            // Move children out via clone+take pattern: pattern
            // borrow above prevents an in-place destructure.
            let l = (**left).clone();
            let r = (**right).clone();
            collect_atoms(l, alias_outputs, in_place, lifted);
            collect_atoms(r, alias_outputs, in_place, lifted);
            return;
        }
    }
    if expr_references_alias(&pred, alias_outputs) {
        lifted.push(pred);
    } else {
        in_place.push(pred);
    }
}

/// How a derived table comes to be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DerivedOrigin {
    /// Written as a query in FROM, or a USING clause's.
    Written,
    /// Written `LATERAL`, or the right side of a `JOIN LATERAL` or an `APPLY`.
    Lateral,
    /// The rows of a pipe query's earlier operators.
    Piped,
}

fn and_chain(mut atoms: Vec<ScalarExpr>) -> Option<ScalarExpr> {
    match atoms.len() {
        0 => None,
        1 => Some(atoms.remove(0)),
        // Rebuilt flat. `collect_atoms` splits a conjunction
        // into one atom per conjunct, so folding those atoms back into a
        // `BinOp` spine here would re-create exactly the depth the N-ary
        // chain exists to avoid.
        _ => {
            let span = Span {
                start: atoms[0].span().start,
                end: atoms[atoms.len() - 1].span().end,
            };
            Some(ScalarExpr::LogicalChain {
                op: super::scalar::LogicalOp::And,
                operands: atoms,
                span,
            })
        }
    }
}

/// The output of the item among `items` that passes `column` unchanged.
fn item_passing(items: &[ProjectItem], column: ColumnId) -> Option<ColumnId> {
    items.iter().find_map(|item| match item {
        ProjectItem::Expr(e) => matches!(
            &e.expr,
            ScalarExpr::Column { column: read, .. } if *read == column
        )
        .then_some(e.output),
        ProjectItem::Star(_) => None,
    })
}

/// Match a SQL `ILIKE` pattern against a column name (case-insensitive).
/// Supports the two-metacharacter SQL subset: `%` (zero-or-more chars)
/// and `_` (exactly one char). Used by `expand_star_items` to filter
/// catalog-driven star enumeration under `SELECT * ILIKE '<pattern>'`.
///
/// No backslash-escape recognition — Snowflake / BigQuery `ILIKE` on
/// star modifiers accepts the bare two-metacharacter form; if users
/// need to match a literal `%` or `_`, they don't use `ILIKE` on the
/// star. Idiomatic patterns the tests exercise: `'ID%'`, `'PII_%'`,
/// `'%_AT'`.
fn sql_ilike_matches(pattern: &str, name: &str) -> bool {
    let pat: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let txt: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
    ilike_inner(&pat, 0, &txt, 0)
}

fn ilike_inner(pat: &[char], pi: usize, txt: &[char], ti: usize) -> bool {
    if pi == pat.len() {
        return ti == txt.len();
    }
    match pat[pi] {
        '%' => {
            // Try matching zero or more chars: skip the % greedily,
            // then for each tail position attempt the remainder.
            // Tail-recursive in shape; pattern strings are short
            // enough that the naive loop is fine.
            let mut k = ti;
            loop {
                if ilike_inner(pat, pi + 1, txt, k) {
                    return true;
                }
                if k == txt.len() {
                    return false;
                }
                k += 1;
            }
        }
        '_' => {
            if ti == txt.len() {
                false
            } else {
                ilike_inner(pat, pi + 1, txt, ti + 1)
            }
        }
        c => {
            if ti == txt.len() || txt[ti] != c {
                false
            } else {
                ilike_inner(pat, pi + 1, txt, ti + 1)
            }
        }
    }
}

/// Whether a name of `kind` names a table the session holds whatever its
/// database, user or schema: a T-SQL temporary table (`#t`, `##t`, which
/// live in `tempdb`) or table variable (`@t`, which takes no prefix).
pub(crate) fn names_a_session_table(kind: AstTableNameKind) -> bool {
    match kind {
        AstTableNameKind::LocalTemp
        | AstTableNameKind::GlobalTemp
        | AstTableNameKind::TableVariable => true,
        AstTableNameKind::Catalog
        | AstTableNameKind::Stage
        | AstTableNameKind::TableStage
        | AstTableNameKind::UserStage
        | AstTableNameKind::Rowset
        | AstTableNameKind::Templated
        | AstTableNameKind::Location
        | AstTableNameKind::StatementResult => false,
    }
}

#[cfg(test)]
mod tests;
