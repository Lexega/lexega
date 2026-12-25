// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of a query: its entry points, nullability, output and returned
//! columns, the names columns are written with, and function calls.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::catalog::CatalogTag;
use crate::facts::catalog::Nullability;
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{
    ColumnRef, IdentName as PublicIdentName, ScopeIdentity, TableRef as PublicTableRef,
};
use crate::facts::identity::{IdentName, WrittenText};
use crate::facts::query::ClauseSite;
use crate::facts::query::QueryFacts;
use crate::facts::reasoning::{ReadAt, ReadSite};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::ir::column::{BindingTable, ColumnId, ColumnName};
use crate::ir::derived_facts::DerivedFacts;
use crate::ir::made_from::{DrawnColumn, Origins};
use crate::ir::normalize::NameKind;
use crate::ir::plan::{GroupingSpec, ProjectItem, RelPlan, ResolvedFunc};
use crate::ir::scalar::ScalarExpr;
use crate::lexer::token::Span;

/// Build a public `StatementFacts` directly from a lowered relational
/// plan and its companion `BindingTable` + `DerivedFacts`.
///
/// `outer_span` defaults to `None`; pass `Some(stmt.span())` when the
/// originating AST statement's byte range is known (the analyzer ledger
/// indexes facts by `source_span.start`; a root `RelPlan::Limit` carries
/// the clause-only span and would otherwise mismatch).
pub fn derive_facts_from_query_plan(
    plan: &crate::ir::plan::RelPlan,
    bindings: &crate::ir::column::BindingTable,
    derived_facts: &crate::ir::derived_facts::DerivedFacts,
    source: &str,
    function_catalog: &crate::ir::FunctionCatalog,
    reasoning: &dyn crate::facts::reasoning::Reasoning,
) -> StatementFacts {
    derive_facts_from_query_plan_with_catalog(
        plan,
        bindings,
        derived_facts,
        source,
        function_catalog,
        None,
        None,
        reasoning,
    )
}

/// Catalog-aware variant. The optional `catalog` parameter is the
/// IR-derived `IndexedCatalogContext` produced by
/// `lower_query_full_with_bindings(..., Some(&CatalogIndex))`. When
/// provided, the projection populates:
///
/// - `TableEvent.row_count` from `IndexedCatalogContext::table_row_count`
/// - `TableEvent.column_count` from the resolved `TableColumns` arity
/// - `TableEvent.catalog_tags` from `resolve_table_tags`
/// - `ColumnRef.nullability` and `data_type` from `column_metadata`
/// - `JoinColumnPair.type_compatibility` and `fk_relationship` by
///   inspecting both sides' `ColumnMetadata`
/// - `WindowEvent.partition_high_cardinality` via the IR
///   `is_high_cardinality_column` query
/// - `ProjectionEvent.taint_labels` via the IR taint pipeline
///
/// Without a catalog (`None`), every field stays at its stub
/// (empty `Vec` / `None` / `Unknown`); catalog-gated rules silently
/// stay inert.
pub fn derive_facts_from_query_plan_with_catalog(
    plan: &crate::ir::plan::RelPlan,
    bindings: &crate::ir::column::BindingTable,
    derived_facts: &crate::ir::derived_facts::DerivedFacts,
    source: &str,
    function_catalog: &crate::ir::FunctionCatalog,
    catalog: Option<&crate::ir::IndexedCatalogContext>,
    outer_span: Option<crate::lexer::token::Span>,
    reasoning: &dyn crate::facts::reasoning::Reasoning,
) -> StatementFacts {
    derive_facts_from_query_plan_and_held_plans(
        plan,
        &crate::ir::expression_fact::build_scan_index(plan),
        bindings,
        derived_facts,
        source,
        function_catalog,
        catalog,
        catalog,
        outer_span,
        reasoning,
        &[],
        false,
        0,
    )
}

/// As [`derive_facts_from_query_plan_with_catalog`], read through
/// `scan_index`, the scan index of `plan` and of the plans its expressions
/// hold outside it ([`crate::ir::expression_fact::build_scan_index_over`]):
/// the bodies of a policy statement, for which lowering returns no plan. A
/// column of a source in one of them is published with that source's
/// table.
pub(crate) fn derive_facts_from_query_plan_and_held_plans(
    plan: &crate::ir::plan::RelPlan,
    scan_index: &crate::ir::expression_fact::ScanIndex,
    bindings: &crate::ir::column::BindingTable,
    derived_facts: &crate::ir::derived_facts::DerivedFacts,
    source: &str,
    function_catalog: &crate::ir::FunctionCatalog,
    catalog: Option<&crate::ir::IndexedCatalogContext>,
    known: Option<&crate::ir::IndexedCatalogContext>,
    outer_span: Option<crate::lexer::token::Span>,
    reasoning: &dyn crate::facts::reasoning::Reasoning,
    placeholders: &[crate::lexer::token::Span],
    output_columns: bool,
    nested_before: usize,
) -> StatementFacts {
    let ctx = CatalogCtx {
        catalog,
        known,
        function_catalog,
        source,
        scan_index: Some(scan_index),
        reasoning,
        placeholders,
        output_columns,
        parameters: &[],
        nested_before,
    };
    project_query_statement(plan, bindings, derived_facts, &ctx, outer_span)
}

/// Assemble a `StatementFacts` for a relational plan from its lowered
/// pieces.
pub fn project_query_statement(
    plan: &crate::ir::plan::RelPlan,
    bindings: &crate::ir::column::BindingTable,
    derived_facts: &crate::ir::derived_facts::DerivedFacts,
    ctx: &CatalogCtx<'_>,
    outer_span: Option<crate::lexer::token::Span>,
) -> StatementFacts {
    // `outer_span` overrides `plan.span()` when the caller knows the AST
    // statement's full byte range. Root `RelPlan::Limit` (TOP/LIMIT/FETCH)
    // carries the clause-only span, which mis-indexes the ledger keyed on
    // the AST stmt's start; passing the outer span lifts that.
    let statement = outer_span.unwrap_or_else(|| plan.span());
    let source_span = Some(statement);
    let mut nested_queries = crate::facts::expr::NestedQueries::after(ctx.nested_before);
    let query_facts = project_query_facts(
        plan,
        bindings,
        derived_facts,
        ctx,
        statement,
        &mut nested_queries,
    );
    StatementFacts {
        declare: None,
        call: None,
        kind: statement_kind_from_rel_plan(plan),
        source_span,
        query: Some(query_facts),
        ddl: None,
        privilege: None,
        policy: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        integration: None,
        policy_attachment: None,
        use_stmt: None,
        pg_copy: None,

        mssql_backup: None,

        mssql_restore: None,
        mssql_dbcc: None,
        mssql_key_management: None,
        mssql_security_policy: None,
        mssql_key_backup: None,
        mssql_assembly: None,
        mssql_add_signature: None,
        mssql_service_master_key: None,
        pg_default_privileges: None,
        comment: None,
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        locations: Vec::new(),
        nested_queries: nested_queries.into_queries(),
    }
}

/// Attach cross-scope per-predicate effects to
/// `PredicateEvent.cross_scope_effects`. `effects` is keyed by predicate
/// span; each `PredicateEvent` takes the entries whose span equals its
/// `source_span`.
pub(super) fn project_cross_scope_effects_onto_scopes(
    effects: Vec<(
        crate::lexer::token::Span,
        crate::facts::query::PredicateCrossScopeEffect,
    )>,
    scopes: &mut [crate::facts::query::ScopeFacts],
) {
    if effects.is_empty() {
        return;
    }
    let mut by_span: std::collections::HashMap<
        crate::lexer::token::Span,
        Vec<crate::facts::query::PredicateCrossScopeEffect>,
    > = std::collections::HashMap::new();
    for (span, effect) in effects {
        by_span.entry(span).or_default().push(effect);
    }
    for scope in scopes.iter_mut() {
        for ev in scope.where_predicates.iter_mut() {
            if let Some(span) = ev.source_span {
                if let Some(effects) = by_span.get(&span) {
                    ev.cross_scope_effects = effects.clone();
                }
            }
        }
        for ev in scope.having_predicates.iter_mut() {
            if let Some(span) = ev.source_span {
                if let Some(effects) = by_span.get(&span) {
                    ev.cross_scope_effects = effects.clone();
                }
            }
        }
        // Unified channel — covers WHERE / HAVING / QUALIFY / JOIN ON
        // uniformly. Same span-match rule as the per-site projections.
        for ev in scope.predicates.iter_mut() {
            if let Some(span) = ev.source_span {
                if let Some(effects) = by_span.get(&span) {
                    ev.cross_scope_effects = effects.clone();
                }
            }
        }
    }
}

/// Top-level [`StatementKind`] discriminator from a
/// root. DML variants map directly; `WithScope` recurses through its
/// body (CTEs are scope bindings, not the statement's identity);
/// `Explain` projects to `StatementKind::Explain`; create-as-query
/// shapes map to the appropriate `Create*` variant; everything else
/// (a relational tree rooted in `Project` / `Filter` / `Aggregate` /
/// etc.) is `Select`.
pub fn statement_kind_from_rel_plan(plan: &crate::ir::plan::RelPlan) -> StatementKind {
    use crate::ir::plan::{CreateAsKind, RelPlan};
    match plan {
        RelPlan::Insert { .. } => StatementKind::Insert,
        RelPlan::Update { .. } => StatementKind::Update,
        RelPlan::Delete { .. } => StatementKind::Delete,
        RelPlan::Merge { .. } => StatementKind::Merge,
        RelPlan::MultiInsert { .. } => StatementKind::MultiInsert,
        RelPlan::SetOp { .. } => StatementKind::SetSelect,
        // ORDER BY and LIMIT over a set operation order and cut its rows.
        RelPlan::Sort { input, .. } | RelPlan::Limit { input, .. }
            if matches!(
                statement_kind_from_rel_plan(input),
                StatementKind::SetSelect
            ) =>
        {
            StatementKind::SetSelect
        }
        RelPlan::WithScope { body, .. } => statement_kind_from_rel_plan(body),
        RelPlan::Explain { .. } => StatementKind::Explain,
        RelPlan::CreateAsQuery {
            kind, disposition, ..
        } => match kind {
            // `ALTER VIEW … AS` restates an existing view.
            CreateAsKind::View { .. } if *disposition == crate::ir::CreateDisposition::Alter => {
                StatementKind::AlterView
            }
            CreateAsKind::View {
                materialized: true, ..
            } => StatementKind::CreateMaterializedView,
            CreateAsKind::View { .. } => StatementKind::CreateView,
            CreateAsKind::Table {
                select_into: true, ..
            } => StatementKind::Select,
            CreateAsKind::Table { .. } => StatementKind::CreateTable,
            CreateAsKind::DynamicTable { .. } => StatementKind::CreateDynamicTable,
        },
        RelPlan::CreateTableForm { kind, .. } => match kind {
            crate::ir::plan::CreateTableFormKind::Clone => StatementKind::CloneTable,
            crate::ir::plan::CreateTableFormKind::Plain
            | crate::ir::plan::CreateTableFormKind::Like
            | crate::ir::plan::CreateTableFormKind::ChangeFlow
            | crate::ir::plan::CreateTableFormKind::UsingTemplate
            | crate::ir::plan::CreateTableFormKind::FromArchive
            | crate::ir::plan::CreateTableFormKind::FromSnapshotSet => StatementKind::CreateTable,
        },
        // Relational trees rooted in expression-shaping operators are
        // `SELECT` statements. Sources alone (`Scan` / `Values` / etc.)
        // appear as roots in degenerate fixtures and also map to Select.
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Join { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::InvalidInput { .. } => StatementKind::Select,
        // Parse failures (parser bailed → AstStmt::OpaqueContent →
        // RelPlan::Opaque, or parser recovered → RelPlan::ParseRecovery)
        // route to StatementKind::Opaque so the analyzer ledger's
        // UNKNOWN classification fires and `statements_skipped` counts
        // them. InvalidInput stays Select because the lowering succeeded
        // — we have a typed plan, the input just violates a semantic
        // invariant; downstream rules can still predicate on it.
        RelPlan::ParseRecovery { .. } | RelPlan::Opaque { .. } => StatementKind::Opaque,
    }
}

// ---------------------------------------------------------------------------
// Query projection.
// ---------------------------------------------------------------------------
//
// Maps a lowered `RelPlan` plus its companion `BindingTable` and IR-side
// `DerivedFacts` onto the public `QueryFacts` / `ScopeFacts` surface. The
// walk mirrors the scope-handling discipline of
// `crate::ir::derive_facts_from_plan` (`src/ir/derived_facts.rs`):
//
// - `WithScope` ctes, `DerivedTable`, scalar subqueries, and `EXISTS` /
//   `IN` / `LATERAL` subqueries allocate fresh `ScopeFacts` entries.
// - `Project` / `Filter` / `Aggregate` / `Window` / `Sort` / `Limit` /
//   `Pivot` / `Unpivot` / `Unnest` / `MatchRecognize` / `ConnectBy` /
//   `TableSample` / `Explain` / `WithScope.body` are scope-preserving
//   wrappers and inherit the enclosing scope's id.
// - `Join` and `SetOp` contribute events to the current scope and
//   recurse.
//
// Outer-only fields (`projections`, `group_by`, `order_by`, `limit`,
// `qualify`) populate on first encounter per scope — the walk descends
// top-down so the outermost owning node wins. Per-scope-set fields
// (`where_predicates`, `having_predicates`, `aggregates`,
// `window_functions`, `set_operations`, `scalar_subqueries`,
// `table_functions`, `star_projections`, `join_predicates`) accumulate
// across every encounter within the scope.
//
// Expression projection (`ScalarExpr` → `crate::facts::expr::Expr`) covers the
// closed-enum variant set: `Column`, `OuterRef`, `Lit`, `BinOp`,
// `UnaryOp`, `FuncCall`, `Case`, `Cast`, `InList`, `Between`, `Exists`,
// `ScalarSubquery`, `QuantifiedCmp`, `WindowFn`, `FieldAccess`, `Lambda`,
// `PatternVarRef`, `Opaque`. `Between` lowers to a public
// `BinaryOp(And, Gte, Lte)` chain because the public surface does not
// carry a dedicated `Between` variant. Subqueries inside expressions
// recursively invoke `project_query_facts` so every nested subquery
// carries its own `inner_facts: QueryFacts`.

/// Project a lowered query [`RelPlan`] (with its companion
/// [`BindingTable`] and the IR-side [`DerivedFacts`] cached on) into the public [`QueryFacts`] surface.
///
/// The projection populates every field rules can predicate on:
/// - Top-level convenience flags (`has_where`, `has_limit`, `has_qualify`,
///   `has_having`, `has_distinct`, `has_sample`, `has_implicit_cross_join`,
///   `has_join_predicate_filters`, `immediate_*` counts).
/// - `reads_table` / `writes_table` aggregates with `TableAccessKind`
///   discriminator derived from the root plan's DML shape.
/// - Per-scope `tables`, `joins`, `set_operations`, `where_predicates`,
///   `having_predicates`, `join_predicates`, `projections`, `group_by`,
///   `order_by`, `limit`, `qualify`, `aggregates`, `window_functions`,
///   `star_projections`, `scalar_subqueries`, `table_functions`.
/// - Expression trees as typed `crate::facts::expr::Expr` (closed-enum exhaustive
///   over `ScalarExpr`).
///
/// Subqueries embedded in expressions recursively project their own
/// [`QueryFacts`] into `nested`, once each, and name them by their place there
/// ([`crate::facts::expr::SubqueryExpr::inner_facts`]), so a rule can traverse
/// `where_predicates[].root.subquery.inner_facts.scopes…` to reach
/// inside-the-subquery facts.
pub fn project_query_facts<'a>(
    plan: &'a RelPlan,
    bindings: &'a BindingTable,
    derived_facts: &DerivedFacts,
    ctx: &'a CatalogCtx<'a>,
    statement: Span,
    nested: &mut crate::facts::expr::NestedQueries,
) -> QueryFacts {
    let reasoning = ctx
        .reasoning
        .for_query(crate::facts::reasoning::QueryInputs {
            plan,
            bindings,
            catalog: ctx.tables(),
            function_catalog: ctx.function_catalog,
            source: ctx.source,
        });
    let mut facts = project_query_facts_with_outer_ctes(
        plan,
        bindings,
        derived_facts,
        ctx,
        &[],
        reasoning.as_ref(),
        None,
        nested,
    );
    if ctx.output_columns {
        facts.output_columns =
            project_output_columns(plan, bindings, ctx, reasoning.as_ref(), statement);
    }
    facts
}

/// Whether `written`, a select item of `project`, is a column that a filter
/// directly below the projection keeps only where it is not NULL: a
/// top-level `col IS NOT NULL` conjunct of its predicate.
pub(super) fn kept_not_null_below(project: &RelPlan, written: &ScalarExpr) -> bool {
    let ScalarExpr::Column { column, .. } = written else {
        return false;
    };
    let RelPlan::Project { input, .. } = project else {
        return false;
    };
    let mut node = input.as_ref();
    while let RelPlan::Filter {
        input, predicate, ..
    } = node
    {
        if tests_not_null(predicate, *column) {
            return true;
        }
        node = input;
    }
    false
}

/// Whether `predicate` holds only where `column` is not NULL by a
/// `column IS NOT NULL` among its `AND`ed conjuncts.
pub(super) fn tests_not_null(predicate: &ScalarExpr, column: ColumnId) -> bool {
    if let ScalarExpr::UnaryOp {
        op: crate::ir::scalar::UnaryOpKind::IsNotNull,
        arg,
        ..
    } = predicate
    {
        return matches!(arg.as_ref(), ScalarExpr::Column { column: tested, .. } if *tested == column);
    }
    if let ScalarExpr::BinOp {
        op: crate::ir::scalar::BinOpKind::And,
        left,
        right,
        ..
    } = predicate
    {
        return tests_not_null(left, column) || tests_not_null(right, column);
    }
    if let ScalarExpr::LogicalChain {
        op: crate::ir::scalar::LogicalOp::And,
        operands,
        ..
    } = predicate
    {
        return operands
            .iter()
            .any(|operand| tests_not_null(operand, column));
    }
    false
}

/// Nullability of `col` read at `site`: reasoning's answer, or, where
/// reasoning has none, the catalog's declaration for the id.
pub(super) fn nullability_at(
    reasoning: &dyn crate::facts::reasoning::QueryReasoning,
    catalog: Option<&crate::ir::IndexedCatalogContext>,
    site: ReadSite<'_>,
    col: ColumnId,
) -> Nullability {
    match reasoning.nullability(site, col) {
        Nullability::Unknown => {
            let catalog_nullable = catalog.and_then(|cat| {
                let trait_obj: &dyn crate::ir::CatalogContext = cat;
                trait_obj.column_metadata(col).and_then(|m| m.nullable)
            });
            match catalog_nullable {
                Some(true) => Nullability::CatalogNullable,
                Some(false) => Nullability::CatalogNonNullable,
                None => Nullability::Unknown,
            }
        }
        known @ (Nullability::CatalogNullable
        | Nullability::CatalogNonNullable
        | Nullability::FilteredNonNullable
        | Nullability::DerivedNonNullable { .. }
        | Nullability::DerivedNullable { .. }) => known,
    }
}

/// Each column of the relation `plan` returns or makes
/// ([`returned_relation`]), in its order, named as the relation names it
/// and spelled as the statement writes that name, with what `reasoning`
/// shows of it there; `statement` is the span of the statement `plan` is
/// lowered from.
pub(super) fn project_output_columns(
    plan: &RelPlan,
    bindings: &BindingTable,
    ctx: &CatalogCtx<'_>,
    reasoning: &dyn crate::facts::reasoning::QueryReasoning,
    statement: Span,
) -> Vec<crate::facts::diff::OutputColumnFact> {
    use crate::facts::diff::OutputColumnFact;
    let Some((relation, columns)) = returned_columns(plan) else {
        return Vec::new();
    };
    // A declared name, spelled as the list writes it.
    let declared_name = |declared: &crate::ir::plan::DeclaredColumn| {
        let mut name = column_name(&declared.name.clone().into(), ColumnNaming::Name);
        name.raw = written_at(ctx.source, declared.span, declared.name.as_str()).into_owned();
        name
    };
    let site = ReadSite {
        node: relation,
        at: ReadAt::Output,
    };
    let names = ColumnNames::of(plan, &[]);
    columns
        .into_iter()
        .map(|returned| {
            let (column, name) = match returned {
                ReturnedColumn::Column(column) => {
                    (column, names.written_name_of(column, bindings, ctx.source))
                }
                ReturnedColumn::Declared(column, declared) => (column, declared_name(declared)),
                ReturnedColumn::Unknown(declared) => {
                    return OutputColumnFact {
                        column: ColumnRef::minimal(declared_name(declared), None),
                        nullable: None,
                        sources: None,
                        taint_tags: Vec::new(),
                        constraints: crate::facts::diff::ConstraintFactSet::default(),
                    }
                }
            };
            let nullable = match nullability_at(reasoning, ctx.catalog, site, column) {
                Nullability::CatalogNullable | Nullability::DerivedNullable { .. } => Some(true),
                Nullability::CatalogNonNullable
                | Nullability::DerivedNonNullable { .. }
                | Nullability::FilteredNonNullable => Some(false),
                Nullability::Unknown => None,
            };
            let sources = reasoning.lineage_roots(column).map(|roots| {
                let mut sources: Vec<ColumnRef> = Vec::new();
                for root in roots {
                    let held = origins(bindings, ctx).and_then(|of| of.read_of_variable(*root));
                    match held {
                        Some(read) => sources.extend(read.into_iter().map(drawn_ref)),
                        None => sources.push(source_column_ref(*root, bindings, &names, ctx)),
                    }
                }
                each_source_once(sources)
            });
            let taint_tags = reasoning
                .output_catalog_tags(column)
                .into_iter()
                .map(|tag| CatalogTag {
                    key: PublicIdentName::plain_as(
                        &tag.qualified_name,
                        crate::dialect::NameKind::Relation,
                    ),
                    value: tag.value.map(WrittenText::plain),
                })
                .collect();
            // The analysis reads a column's values from anywhere in the
            // statement, and keeps no place for each: they are made of its
            // text.
            let constraints = project_constraint_set(
                &reasoning.output_constraints(relation, column),
                reasoning.output_unique(relation, column),
                TextOrigin::Value(statement),
            );
            OutputColumnFact {
                column: ColumnRef::minimal(name, None),
                nullable,
                sources,
                taint_tags,
                constraints,
            }
        })
        .collect()
}

/// A column of the relation a plan returns or makes, as its output column
/// facts state it ([`returned_columns`]).
pub(super) enum ReturnedColumn<'p> {
    /// A column of the relation, named as the relation names it.
    Column(ColumnId),
    /// A column of the relation, named by the name a column list declares
    /// at its position.
    Declared(ColumnId, &'p crate::ir::plan::DeclaredColumn),
    /// A name a column list declares at a position nothing is known of.
    Unknown(&'p crate::ir::plan::DeclaredColumn),
}

/// The relation `plan` returns or makes ([`returned_relation`]), with the
/// columns its output column facts state of it, in their order: each
/// column of the relation, then each name its column list declares at a
/// position nothing is known of. A `CREATE … (names) AS` names the column
/// at each position. Where the names cover every column the query lists, a
/// column it lists without placing is one of them, and keeps no name of
/// its own; each name at a position it does not place is a column nothing
/// is known of.
pub(super) fn returned_columns(plan: &RelPlan) -> Option<(&RelPlan, Vec<ReturnedColumn<'_>>)> {
    use crate::ir::schema::Position;
    let (relation, declared) = returned_relation(plan)?;
    let positions = relation.positional_columns();
    let mut named: std::collections::HashMap<ColumnId, &crate::ir::plan::DeclaredColumn> =
        std::collections::HashMap::new();
    let mut unknown: Vec<&crate::ir::plan::DeclaredColumn> = Vec::new();
    let covered = declared.is_some_and(|declared| {
        positions
            .count()
            .is_some_and(|count| declared.len() >= count)
    });
    if let Some(declared) = declared {
        for (index, name) in declared.iter().enumerate() {
            match positions.at(index) {
                Position::Column(column) => {
                    named.insert(column, name);
                }
                Position::Unknown if covered => unknown.push(name),
                Position::Unknown | Position::Absent | Position::Null => {}
            }
        }
    }
    let unplaced: std::collections::HashSet<ColumnId> = match covered {
        true => positions
            .columns()
            .filter(|column| !positions.known.contains(column))
            .collect(),
        false => std::collections::HashSet::new(),
    };
    let columns = relation
        .output_schema()
        .into_iter()
        .filter(|column| !unplaced.contains(column))
        .map(|column| match named.get(&column) {
            Some(declared) => ReturnedColumn::Declared(column, declared),
            None => ReturnedColumn::Column(column),
        })
        .chain(unknown.into_iter().map(ReturnedColumn::Unknown))
        .collect();
    Some((relation, columns))
}

/// What a column's name is made of, as a report decides whether to print
/// it.
#[derive(Debug, Clone, Copy)]
pub(super) enum ColumnNaming {
    /// A name the statement writes at this span: a column reference's
    /// identifier or position, an alias, a name a `USING` merges. Printed
    /// as a name written there is.
    WrittenAt(Span),
    /// A name the plan holds with no span of its own: one a column list
    /// declares, a table function's alias. Printed.
    Name,
    /// The text of what makes the column (an expression's, a value a pivot
    /// reads), or a name whose source the plan does not show.
    Text,
}

/// Whether a column's name `name` can hold text a literal writes: it
/// spells no bare identifier, or it holds a quote or a template.
pub(super) fn holds_text(name: &str) -> bool {
    let spells_an_identifier = name
        .chars()
        .next()
        .is_some_and(|first| !first.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '#' | '@'));
    !spells_an_identifier
        || name.contains('\'')
        || ["$$", "{{", "{%"].iter().any(|open| name.contains(open))
}

/// A relation's name or alias, `name` as a lookup compares it, written at
/// `span` of `sql`: printed as written, compared folded.
pub(super) fn relation_name(
    sql: &str,
    name: &crate::context::node_metadata::IdentKey,
    span: Span,
) -> PublicIdentName {
    PublicIdentName::from_parts(
        written_at(sql, span, name.as_str()),
        name.as_str(),
        TextOrigin::Plain,
    )
}

/// The text at `span` of `sql`, else `named`.
pub(super) fn written_at<'s>(
    sql: &'s str,
    span: Span,
    named: &'s str,
) -> std::borrow::Cow<'s, str> {
    std::borrow::Cow::Borrowed(crate::ir::utils::slice_span(sql, span).unwrap_or(named))
}

/// The text at `span` of `sql` where it is an identifier of the column
/// name `named` (folded); else `named`.
pub(super) fn identifier_at<'s>(
    sql: &'s str,
    span: Span,
    named: &'s str,
) -> std::borrow::Cow<'s, str> {
    let written = crate::ir::utils::slice_span(sql, span).filter(|text| {
        crate::context::node_metadata::IdentKey::new_as(text, NameKind::Column).as_str() == named
    });
    std::borrow::Cow::Borrowed(written.unwrap_or(named))
}

/// How the statement writes a column's name ([`WrittenColumnNames::written`]).
#[derive(Debug, Clone)]
pub enum WrittenName<'a> {
    /// A name as the statement writes it: an identifier, quotes kept, a
    /// position, a name a list declares; or a name the plan holds with no
    /// place in the text.
    Name(std::borrow::Cow<'a, str>),
    /// The text of what makes a column with no name of its own, at this span
    /// of the statement's text ([`crate::ir::column::ColumnBinding::name_text_at`]):
    /// a value, not a name.
    Text(Span),
}

impl<'a> WrittenName<'a> {
    /// The name as written, `sql` the statement's text: a text's span
    /// quoted from it, else `named`.
    pub(super) fn spelling(self, sql: &'a str, named: &'a str) -> std::borrow::Cow<'a, str> {
        match self {
            WrittenName::Name(name) => name,
            WrittenName::Text(span) => written_at(sql, span, named),
        }
    }
}

/// The names of the columns of a statement's plan as the statement writes
/// them: an identifier as written, quotes kept, where the name a column is
/// compared by is folded. A change prints a column by it.
pub struct WrittenColumnNames<'a> {
    names: ColumnNames,
    bindings: &'a BindingTable,
    sql: &'a str,
}

impl<'a> WrittenColumnNames<'a> {
    /// The names of the columns of `plan`, bound in `bindings`, lowered
    /// from `sql`; with no plan, those a column's binding alone spells.
    pub fn of(plan: Option<&RelPlan>, bindings: &'a BindingTable, sql: &'a str) -> Self {
        Self {
            names: plan.map_or_else(ColumnNames::default, |plan| ColumnNames::of(plan, &[])),
            bindings,
            sql,
        }
    }

    /// `column`'s name as the statement writes it: a column a source lists
    /// by the identifier the statement first reads it by, or by its
    /// position (`$2`); an alias, and a name a list or a clause gives, as
    /// written there; a select item with no alias by its own text. Any
    /// other column keeps its name
    /// ([`crate::ir::column::ColumnBinding::display_name`]).
    pub fn name(&self, column: ColumnId) -> std::borrow::Cow<'a, str> {
        let named = self
            .bindings
            .get(column)
            .map_or("", |binding| binding.display_name.as_str());
        self.written(column).spelling(self.sql, named)
    }

    /// Where `column`'s name ([`Self::name`]) comes from: a name, or the
    /// text of what makes a column with no name of its own.
    pub fn written(&self, column: ColumnId) -> WrittenName<'a> {
        self.names.spelled(column, self.bindings, self.sql)
    }

    /// Where the statement writes `column`'s name: its alias, the name a
    /// `USING` merges, or, for a column passed on unrenamed (a select item
    /// written as a column, a `*`, a reference to a CTE or a derived
    /// table), where the column it passes is named. `None` for a name the
    /// text does not hold.
    pub fn written_at(&self, column: ColumnId) -> Option<Span> {
        match self.names.naming(column, self.bindings) {
            ColumnNaming::WrittenAt(span) => Some(span),
            ColumnNaming::Name | ColumnNaming::Text => None,
        }
    }

    /// The name of each column the output column facts of `plan`, the plan
    /// these names are of, state of the relation it returns or makes, in
    /// their order (`returned_columns`).
    pub fn returned(&self, plan: &RelPlan) -> Vec<WrittenName<'a>> {
        returned_columns(plan).map_or_else(Vec::new, |(_, columns)| {
            columns
                .into_iter()
                .map(|column| match column {
                    ReturnedColumn::Column(id) => self.written(id),
                    ReturnedColumn::Declared(_, declared) | ReturnedColumn::Unknown(declared) => {
                        WrittenName::Name(std::borrow::Cow::Owned(
                            written_at(self.sql, declared.span, declared.name.as_str())
                                .into_owned(),
                        ))
                    }
                })
                .collect()
        })
    }
}

/// A column's name `name`, made of what `naming` says. A name that holds no
/// text prints as it is. A name written at a span, holding text, is masked
/// only where the text there holds a literal that is not shown or template
/// code ([`TextOrigin::Name`]). The text of what makes a column, holding
/// text, is made of what the source writes somewhere the relations that
/// pass the name on do not record: a report masks it wherever the source
/// holds a literal it does not show.
pub(super) fn column_name(name: &ColumnName, naming: ColumnNaming) -> PublicIdentName {
    let origin = match (naming, holds_text(name)) {
        (ColumnNaming::WrittenAt(_) | ColumnNaming::Name | ColumnNaming::Text, false)
        | (ColumnNaming::Name, true) => TextOrigin::Plain,
        (ColumnNaming::WrittenAt(span), true) => TextOrigin::Name(span),
        (ColumnNaming::Text, true) => TextOrigin::Value(Span {
            start: 0,
            end: u32::MAX,
        }),
    };
    PublicIdentName::column(name, origin)
}

/// How a computed column of a plan takes its name.
#[derive(Debug, Clone, Copy)]
pub(super) enum NameStep {
    Naming(ColumnNaming),
    /// By the name or position a reference to a CTE or a derived table reads
    /// it by, written where its binding's span is.
    Read,
    /// As the column it passes on is named: the column a select item
    /// written as a column reads, a group key written as a column groups
    /// on, a reference to a CTE or a derived table lists from its body.
    Carries(ColumnId),
}

/// How the computed columns of a plan take their names, found in one walk
/// of it, nested plans included. A computed column with no step is named
/// by the text of what makes it.
#[derive(Debug, Default)]
pub(super) struct ColumnNames {
    steps: std::collections::HashMap<ColumnId, NameStep>,
}

impl ColumnNames {
    /// The steps of `plan`; `outer_ctes` are the CTE bindings visible at
    /// its root.
    pub(super) fn of(plan: &RelPlan, outer_ctes: &[&crate::ir::plan::CteBinding]) -> Self {
        let mut walk = NamesWalk {
            names: Self::default(),
            ctes: outer_ctes.iter().map(|b| (b.scope, *b)).collect(),
        };
        crate::ir::visitor::RelPlanVisitor::visit_rel_plan(&mut walk, plan);
        walk.names
    }

    /// How `column` is named: a column a source lists or a `USING` merges
    /// is named where the statement first writes it, one a list or a
    /// clause names where it writes the name; any other computed one by
    /// its step, followed through the columns passed on.
    fn naming(&self, column: ColumnId, bindings: &BindingTable) -> ColumnNaming {
        use crate::ir::column::ColumnOrigin;
        let mut seen = std::collections::HashSet::new();
        let mut current = column;
        while seen.insert(current) {
            let Some(binding) = bindings.get(current) else {
                return ColumnNaming::Text;
            };
            if let Some(written) = bindings.written_name(current) {
                return ColumnNaming::WrittenAt(written);
            }
            let next = match &binding.origin {
                ColumnOrigin::Table { span, .. }
                | ColumnOrigin::Unattributed { span, .. }
                | ColumnOrigin::Variable { span, .. } => return ColumnNaming::WrittenAt(*span),
                ColumnOrigin::Merged { expr_span, .. } => {
                    return ColumnNaming::WrittenAt(*expr_span)
                }
                ColumnOrigin::SetOp { inputs } => match self.steps.get(&current) {
                    Some(NameStep::Naming(naming)) => return *naming,
                    Some(NameStep::Carries(carried)) => Some(*carried),
                    // Named as the first branch's column.
                    Some(NameStep::Read) | None => inputs.first().copied(),
                },
                ColumnOrigin::OuterRef { outer_column, .. } => Some(*outer_column),
                ColumnOrigin::RecursiveRef { .. } => None,
                ColumnOrigin::Computed { expr_span, .. } => match self.steps.get(&current) {
                    Some(NameStep::Naming(naming)) => return *naming,
                    Some(NameStep::Read) => return ColumnNaming::WrittenAt(*expr_span),
                    Some(NameStep::Carries(carried)) => Some(*carried),
                    None => None,
                },
            };
            match next {
                Some(next) => current = next,
                None => return ColumnNaming::Text,
            }
        }
        ColumnNaming::Text
    }

    /// The name of `column`, named as [`Self::naming`] says.
    fn name_of(&self, column: ColumnId, bindings: &BindingTable) -> PublicIdentName {
        let name = bindings
            .get(column)
            .map(|binding| binding.display_name.clone())
            .unwrap_or_default();
        column_name(&name, self.naming(column, bindings))
    }

    /// [`Self::name_of`], its `raw` the name as the statement writes it
    /// ([`Self::spelled`]); `sql` is the text the plan is lowered from.
    pub(super) fn written_name_of(
        &self,
        column: ColumnId,
        bindings: &BindingTable,
        sql: &str,
    ) -> PublicIdentName {
        let mut name = self.name_of(column, bindings);
        let named = bindings.get(column).map_or("", |b| b.display_name.as_str());
        name.raw = self
            .spelled(column, bindings, sql)
            .spelling(sql, named)
            .into_owned();
        name
    }

    /// `column`'s name as the statement writes it, `sql` the text the plan
    /// is lowered from, found as [`Self::naming`] finds where the name is
    /// written: a column a source lists by the identifier the statement
    /// first reads it by, quotes kept, or by its position; an alias, and a
    /// name a list or a clause gives, as written there; a column with no
    /// name of its own by the text lowering names it by; a select item with
    /// no alias that reads a column by its own name; a column read through
    /// a reference by the identifier it is read by. Any other column, and a
    /// place that writes no identifier of the name, keeps its name
    /// ([`crate::ir::column::ColumnBinding::display_name`]).
    pub(super) fn spelled<'s>(
        &self,
        column: ColumnId,
        bindings: &'s BindingTable,
        sql: &'s str,
    ) -> WrittenName<'s> {
        use crate::ir::column::ColumnOrigin;
        use std::borrow::Cow;
        let mut seen = std::collections::HashSet::new();
        let mut current = column;
        let mut named = "";
        while seen.insert(current) {
            let Some(binding) = bindings.get(current) else {
                break;
            };
            named = binding.display_name.as_str();
            if let Some(span) = bindings.written_name(current) {
                return WrittenName::Name(written_at(sql, span, named));
            }
            if let Some(span) = bindings.name_text(current) {
                return WrittenName::Text(span);
            }
            let next = match &binding.origin {
                ColumnOrigin::Table { column, .. } | ColumnOrigin::Unattributed { column, .. } => {
                    return WrittenName::Name(column.text())
                }
                ColumnOrigin::Merged { expr_span, .. } => {
                    return WrittenName::Name(identifier_at(sql, *expr_span, named))
                }
                ColumnOrigin::Variable { span, .. } => {
                    return WrittenName::Name(identifier_at(sql, *span, named))
                }
                ColumnOrigin::SetOp { inputs } => match self.steps.get(&current) {
                    Some(NameStep::Naming(ColumnNaming::WrittenAt(span))) => {
                        return WrittenName::Name(written_at(sql, *span, named))
                    }
                    Some(NameStep::Naming(ColumnNaming::Name | ColumnNaming::Text)) => {
                        return WrittenName::Name(Cow::Borrowed(named))
                    }
                    Some(NameStep::Carries(carried)) => Some(*carried),
                    Some(NameStep::Read) | None => inputs.first().copied(),
                },
                ColumnOrigin::OuterRef { outer_column, .. } => Some(*outer_column),
                ColumnOrigin::RecursiveRef { .. } => None,
                ColumnOrigin::Computed { expr_span, .. } => match self.steps.get(&current) {
                    Some(NameStep::Naming(ColumnNaming::WrittenAt(span))) => {
                        return WrittenName::Name(written_at(sql, *span, named))
                    }
                    Some(NameStep::Naming(ColumnNaming::Name | ColumnNaming::Text)) => {
                        return WrittenName::Name(Cow::Borrowed(named))
                    }
                    Some(NameStep::Read) => {
                        return WrittenName::Name(identifier_at(sql, *expr_span, named))
                    }
                    // A select item with no alias that reads a column by a
                    // name is named by that name as it writes it, where the
                    // column it reads is named otherwise.
                    Some(NameStep::Carries(carried)) => match bindings.get(*carried) {
                        Some(read) if !named.is_empty() && read.display_name.as_str() != named => {
                            return WrittenName::Name(Cow::Borrowed(named))
                        }
                        Some(_) | None => Some(*carried),
                    },
                    None => None,
                },
            };
            match next {
                Some(next) => current = next,
                None => break,
            }
        }
        WrittenName::Name(Cow::Borrowed(named))
    }

    fn record(&mut self, column: ColumnId, step: NameStep) {
        self.steps.entry(column).or_insert(step);
    }
}

/// Builds [`ColumnNames`] in one walk, with the CTE bindings met so far by
/// scope.
pub(super) struct NamesWalk<'p> {
    names: ColumnNames,
    ctes: std::collections::HashMap<crate::ir::scalar::ScopeId, &'p crate::ir::plan::CteBinding>,
}

impl<'p> NamesWalk<'p> {
    /// How `binding` names its slot `slot`: by the name its column list
    /// declares there, or as the body column there.
    fn slot_step(binding: &crate::ir::plan::CteBinding, slot: usize) -> Option<NameStep> {
        if binding
            .declared_columns
            .as_ref()
            .is_some_and(|declared| slot < declared.len())
        {
            return Some(NameStep::Naming(ColumnNaming::Name));
        }
        binding
            .slot_columns
            .get(slot)
            .and_then(|body| body.column())
            .map(NameStep::Carries)
    }

    fn record(&mut self, plan: &'p RelPlan) {
        match plan {
            RelPlan::Project { input, items, .. } => {
                for item in items {
                    let item = match item {
                        ProjectItem::Expr(item) => item,
                        ProjectItem::Star(_) => continue,
                    };
                    match (&item.alias, item.alias_span) {
                        (Some(_), Some(at)) => self
                            .names
                            .record(item.output, NameStep::Naming(ColumnNaming::WrittenAt(at))),
                        (Some(_), None) => {}
                        (None, _) => {
                            if let ScalarExpr::Column { column, .. } = item.as_written(input) {
                                self.names.record(item.output, NameStep::Carries(*column));
                            }
                        }
                    }
                }
            }
            RelPlan::DerivedTable {
                columns,
                alias_columns,
                body_columns,
                ..
            } => {
                // Its listed columns, then those read through it.
                for (position, column) in columns.iter().enumerate() {
                    let step = if position < alias_columns.len() {
                        Some(NameStep::Naming(ColumnNaming::Name))
                    } else {
                        match body_columns.get(position) {
                            Some(body) => body.column().map(NameStep::Carries),
                            None => Some(NameStep::Read),
                        }
                    };
                    if let Some(step) = step {
                        self.names.record(*column, step);
                    }
                }
            }
            RelPlan::CteRef {
                scope,
                columns,
                demanded,
                ..
            } => {
                if let Some(binding) = self.ctes.get(scope).copied() {
                    for (slot, column) in columns.iter().enumerate() {
                        if let Some(step) = Self::slot_step(binding, slot) {
                            self.names.record(*column, step);
                        }
                    }
                }
                for demanded in demanded {
                    self.names.record(demanded.column, NameStep::Read);
                }
            }
            RelPlan::WithScope { ctes, .. } => {
                for binding in ctes {
                    self.ctes.entry(binding.scope).or_insert(binding);
                    for (slot, column) in binding.output_columns.iter().enumerate() {
                        if let Some(step) = Self::slot_step(binding, slot) {
                            self.names.record(*column, step);
                        }
                    }
                }
            }
            RelPlan::Aggregate { grouping, .. } => {
                let keys: Vec<&crate::ir::plan::GroupKey> = match grouping {
                    GroupingSpec::None => Vec::new(),
                    GroupingSpec::Standard(keys)
                    | GroupingSpec::Cube(keys)
                    | GroupingSpec::Rollup(keys) => keys.iter().collect(),
                    GroupingSpec::GroupingSets(sets) => sets.keys.iter().collect(),
                    GroupingSpec::All { keys, .. } => keys.iter().collect(),
                };
                for key in keys {
                    if let ScalarExpr::Column { column, .. } = &key.expr {
                        if *column != key.output {
                            self.names.record(key.output, NameStep::Carries(*column));
                        }
                    }
                }
            }
            RelPlan::Scan { .. }
            | RelPlan::Values { .. }
            | RelPlan::ModelRef { .. }
            | RelPlan::Filter { .. }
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
    }
}

impl<'p> crate::ir::visitor::RelPlanVisitor<'p> for NamesWalk<'p> {
    fn visit_rel_plan(&mut self, plan: &'p RelPlan) {
        self.record(plan);
        crate::ir::visitor::walk_rel_plan(self, plan);
    }
}

/// A column a value is drawn from, named as the statement writes it, with
/// the table it is read from where the plan names one ([`column_table`]);
/// `names` are the plan's.
pub(super) fn source_column_ref(
    id: ColumnId,
    bindings: &BindingTable,
    names: &ColumnNames,
    ctx: &CatalogCtx<'_>,
) -> ColumnRef {
    if bindings.get(id).is_none() {
        return ColumnRef::minimal(
            PublicIdentName::plain_as("", crate::dialect::NameKind::Column),
            None,
        );
    }
    ColumnRef::minimal(
        names.written_name_of(id, bindings, ctx.source),
        column_table(id, bindings, ctx),
    )
}

/// Names the columns a statement of `bindings` reads, each an earlier statement
/// made by what it was made from.
pub(super) fn origins<'a>(bindings: &'a BindingTable, ctx: &CatalogCtx<'a>) -> Option<Origins<'a>> {
    Some(Origins {
        tables: ctx.scan_index?,
        bindings,
        known: ctx.tables(),
    })
}

/// `drawn` as the facts name a column.
pub(super) fn drawn_ref(drawn: DrawnColumn) -> ColumnRef {
    let table = drawn.table().cloned().map(|mut table| {
        // Its place is the statement's that read it.
        table.span = None;
        match drawn.is_of_function() {
            true => source_function_ref(&table),
            false => project_metadata_table_ref(&table, None),
        }
    });
    let name = PublicIdentName::column(drawn.name(), TextOrigin::Plain);
    ColumnRef::minimal(name, table)
}

/// The table, model, DML target or user's table function `id` is a column
/// of, where the plan names one: none for a column a query computes, merges
/// or lists, or that no source holds.
pub(super) fn column_table(
    id: ColumnId,
    bindings: &BindingTable,
    ctx: &CatalogCtx<'_>,
) -> Option<PublicTableRef> {
    use crate::ir::column::ColumnOrigin;
    match &bindings.get(id)?.origin {
        ColumnOrigin::Table { table_node, .. } => {
            let index = ctx.scan_index?;
            let table = index.get(table_node);
            let table = table.map(|table| project_metadata_table_ref(table, None));
            table.or_else(|| index.function(table_node).map(source_function_ref))
        }
        ColumnOrigin::Computed { .. }
        | ColumnOrigin::Merged { .. }
        | ColumnOrigin::SetOp { .. }
        | ColumnOrigin::OuterRef { .. }
        | ColumnOrigin::RecursiveRef { .. }
        | ColumnOrigin::Unattributed { .. }
        | ColumnOrigin::Variable { .. } => None,
    }
}

/// Variant of [`project_query_facts`] for a scope nested in a statement:
/// `outer_ctes` are the CTE bindings visible at the scope's root, so a
/// `CteRef` inside it resolves to its binding even though `plan` does not
/// carry the enclosing `WithScope`, and `reasoning` is the scope's
/// reasoning. A statement root passes `&[]` and the statement's reasoning.
pub fn project_query_facts_with_outer_ctes<'a>(
    plan: &'a RelPlan,
    bindings: &'a BindingTable,
    derived_facts: &DerivedFacts,
    ctx: &'a CatalogCtx<'a>,
    outer_ctes: &[&'a crate::ir::plan::CteBinding],
    reasoning: &dyn crate::facts::reasoning::QueryReasoning,
    reads: Option<&std::collections::HashSet<crate::ir::ColumnId>>,
    nested: &mut crate::facts::expr::NestedQueries,
) -> QueryFacts {
    let mut walker = QueryWalker::new(bindings, ctx, plan, reasoning, outer_ctes.to_vec(), nested);
    walker.walk(plan, ScopeIdentity::OUTER);
    let nested_clauses = std::mem::take(&mut walker.nested_clauses);
    let mut facts = walker.finalize(plan, derived_facts, reads);
    facts.clauses = facts
        .scopes
        .iter()
        .flat_map(|scope| &scope.predicates)
        .flat_map(|predicate| {
            let site = ClauseSite::from(&predicate.kind);
            predicate.extent.iter().map(move |&span| (span, site))
        })
        .chain(nested_clauses)
        .collect();
    // T-SQL OPENROWSET(...) call sites: walk the IR plan for
    // `OPENROWSET` TVF calls and project each one's literal string
    // arguments. Powers MSSQL-OPENROWSET-INLINE-CRED.
    for args in crate::ir::dynamic_sql::collect_openrowset_calls(plan) {
        let string_args = args
            .into_iter()
            .filter_map(|arg| project_remote_source_arg(arg, ctx))
            .collect();
        facts
            .openrowset_calls
            .push(crate::facts::query::OpenrowsetCallFacts { string_args });
    }
    // T-SQL OPENDATASOURCE(...) ad-hoc remote-source call sites. Same
    // shape as OPENROWSET; powers MSSQL-OPENDATASOURCE-INLINE-CRED.
    for args in crate::ir::dynamic_sql::collect_opendatasource_calls(plan) {
        let string_args = args
            .into_iter()
            .filter_map(|arg| project_remote_source_arg(arg, ctx))
            .collect();
        facts
            .opendatasource_calls
            .push(crate::facts::query::OpenrowsetCallFacts { string_args });
    }
    facts.function_calls = project_function_calls(plan, ctx, &facts.clauses);
    facts
}

/// A remote-source call's argument as facts: a string literal, with the
/// entries it writes read as a connection string, or a `'data source';
/// 'user';'password'` run, with its strings as those entries. `None` for
/// an argument that is neither.
pub(super) fn project_remote_source_arg(
    arg: crate::ir::dynamic_sql::RemoteSourceArg,
    ctx: &CatalogCtx<'_>,
) -> Option<crate::facts::query::OpenrowsetArgFacts> {
    use crate::ir::dynamic_sql::RemoteSourceArg;
    use crate::ir::span_extract::{connection_string_entries, login_run_entries};
    let (value, entries, arg_span) = match arg {
        RemoteSourceArg::String { written, span } => (
            written,
            connection_string_entries(span, ctx.source, ctx.placeholders),
            span,
        ),
        RemoteSourceArg::Text { span } => {
            let entries = login_run_entries(span, ctx.source, ctx.placeholders);
            if entries.is_empty() {
                return None;
            }
            (slice_span_text(ctx.source, span).to_string(), entries, span)
        }
    };
    let connection_string = entries
        .into_iter()
        .map(|entry| {
            let normalized = entry.key.to_ascii_uppercase();
            crate::facts::query::ConnectionStringEntry {
                // A key is read out of the argument's text.
                key: IdentName::from_parts(entry.key, normalized, TextOrigin::NameIn(arg_span)),
                value_literal: entry.value.map(|value| WrittenText::at(value, arg_span)),
            }
        })
        .collect();
    Some(crate::facts::query::OpenrowsetArgFacts {
        value: WrittenText::at(value, arg_span),
        connection_string,
    })
}

/// The user's function `function` as the facts name it, compared as its
/// definition is, `source` the statement's text.
pub(super) fn routine_ref(
    function: &crate::context::node_metadata::TableRef,
    source: &str,
) -> PublicTableRef {
    project_metadata_table_ref(function, function.span)
        .named_as(crate::dialect::NameKind::Routine)
        .with_written_in(source)
}

/// Every function call in `plan`, nested plans included, named as a call
/// in an expression is published.
pub(super) fn project_function_calls(
    plan: &RelPlan,
    ctx: &CatalogCtx<'_>,
    clauses: &[(Span, ClauseSite)],
) -> Vec<crate::facts::query::FunctionCallEvent> {
    use crate::ir::visitor::{walk_rel_plan, walk_scalar_expr, RelPlanVisitor};

    struct Calls<'c> {
        ctx: &'c CatalogCtx<'c>,
        found: Vec<crate::facts::query::FunctionCallEvent>,
    }

    impl Calls<'_> {
        /// Record the call of `func` at `span`.
        fn call(&mut self, func: &ResolvedFunc, span: Span) {
            // A call the catalog does not hold keeps its name as
            // written, qualified or not: `pg_catalog.lo_export` is
            // `lo_export` in schema `pg_catalog`.
            let (name, schema) = match func {
                ResolvedFunc::Unresolved {
                    raw_name,
                    namespace,
                    ..
                } => {
                    let mut parts = crate::ir::lower_ddl::split_qualified(raw_name);
                    let name = parts.pop().unwrap_or_else(|| raw_name.clone());
                    let schema = namespace.clone().or_else(|| parts.pop());
                    (
                        PublicIdentName::plain_as(name, crate::dialect::NameKind::Routine),
                        schema.map(|s| {
                            PublicIdentName::plain_as(s, crate::dialect::NameKind::Relation)
                        }),
                    )
                }
                ResolvedFunc::Resolved { .. } => (
                    called_function_name(func, self.ctx.function_catalog, self.ctx.source),
                    None,
                ),
            };
            self.found.push(crate::facts::query::FunctionCallEvent {
                name,
                schema,
                function: func
                    .users()
                    .map(|function| routine_ref(function, self.ctx.source)),
                source_span: Some(span),
                site: None,
            });
        }

        /// Record the call of `func` over a window or a group at `span`,
        /// where it is a user's: a built-in one is among the statement's
        /// window functions or aggregates.
        fn users_call(&mut self, func: &ResolvedFunc, span: Span) {
            if func.users().is_some() {
                self.call(func, span);
            }
        }
    }

    impl<'a> RelPlanVisitor<'a> for Calls<'_> {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            if let RelPlan::Window { windows, .. } = plan {
                for call in windows {
                    self.users_call(&call.func, call.span);
                }
            }
            if let RelPlan::Aggregate { aggregates, .. } = plan {
                for call in aggregates {
                    self.users_call(&call.func, call.span);
                }
            }
            walk_rel_plan(self, plan);
        }

        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::FuncCall { func, span, .. } = expr {
                self.call(func, *span);
            }
            if let ScalarExpr::WindowFn { call, span } = expr {
                self.users_call(&call.func, *span);
            }
            walk_scalar_expr(self, expr);
        }
    }

    let mut calls = Calls {
        ctx,
        found: Vec::new(),
    };
    calls.visit_rel_plan(plan);
    calls
        .found
        .into_iter()
        .map(|mut call| {
            call.site = call.source_span.and_then(|span| {
                clauses
                    .iter()
                    .filter(|(held, _)| held.start <= span.start && span.end <= held.end)
                    .min_by_key(|(held, _)| held.end - held.start)
                    .map(|(_, site)| *site)
            });
            call
        })
        .collect()
}
