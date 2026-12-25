// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the query walk reads of a plan's parts: column metadata, data types,
//! foreign keys, joins, reads, literals and operators, function signatures,
//! time travel, and table and index hints.

use super::*;
use crate::context::node_metadata as legacy_meta;
use crate::facts::catalog::CatalogTag;
use crate::facts::catalog::Nullability;
use crate::facts::expr::{
    BinaryOp, ComparisonOp as PublicComparisonOp, Expr, OpaqueExprReason,
    Quantifier as PublicQuantifier, SubqueryKind, UnaryOp, WindowFunctionName,
};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{
    ColumnRef, IdentName as PublicIdentName, ScopeIdentity, TableRef as PublicTableRef,
};
use crate::facts::identity::{IdentName, WrittenText};
use crate::facts::literal::LiteralValue;
use crate::facts::query::{
    AggregateFunction, JoinKind as PublicJoinKind, JoinSource as PublicJoinSource, ProjectionKind,
    ScopeFacts, ScopeKind, SetOpKind as PublicSetOpKind, TableAccessKind, TableEvent,
};
use crate::ir::column::{BindingTable, ColumnId, ColumnKey, ColumnName};
use crate::ir::fingerprint::Fingerprint;
use crate::ir::normalize::NameKind;
use crate::ir::plan::{
    JoinKind as IrJoinKind, RelPlan, ResolvedFunc, SetOpKind as IrSetOpKind, WindowCall,
};
use crate::ir::scalar::{FieldStep, Lit, QuantifiedRhs, ScalarExpr};
use crate::lexer::token::Span;

/// [`project_time_travel`] of a read's clause.
pub(super) fn project_read_time_travel(
    time_travel: &crate::ir::plan::TimeTravel,
) -> crate::facts::ddl::TimeTravelClause {
    let literals: Vec<_> = time_travel
        .values
        .iter()
        .map(|value| value.literal.clone())
        .collect();
    project_time_travel(
        time_travel.position,
        time_travel.point,
        time_travel.range,
        &literals,
    )
}

/// What a read of a semantic view asks of it.
pub(super) fn project_semantic_read(
    request: &crate::ir::plan::SemanticRequest,
) -> crate::facts::query::SemanticRead {
    use crate::facts::query::{SemanticMember, SemanticRead};
    let name = |(text, span): &(String, Span)| {
        PublicIdentName::written_as(text, *span, crate::dialect::NameKind::Column)
    };
    let members = |items: &[crate::ir::plan::SemanticItem]| {
        items
            .iter()
            .map(|item| SemanticMember {
                name: item.name.as_ref().map(name),
                written: WrittenText::at(item.written.0.clone(), item.written.1),
                alias: item.alias.as_ref().map(name),
            })
            .collect()
    };
    SemanticRead {
        metrics: members(&request.metrics),
        facts: members(&request.facts),
        dimensions: members(&request.dimensions),
        filtered: request.filtered,
        variables: request.variables.iter().map(name).collect(),
    }
}

/// A read's `CHANGES ( … )`, where its start is written.
pub(super) fn project_changes_read(
    changes: &crate::ir::plan::ChangesClause,
) -> Option<crate::facts::query::ChangesRead> {
    use crate::facts::query::{ChangesInformation, ChangesRead};
    Some(ChangesRead {
        information: match changes.information {
            crate::ir::plan::ChangesInformation::Default => ChangesInformation::Default,
            crate::ir::plan::ChangesInformation::AppendOnly => ChangesInformation::AppendOnly,
        },
        at: project_read_time_travel(changes.at.as_ref()?),
        end: changes.end.as_ref().map(project_read_time_travel),
    })
}

/// The name of the column `expr` is, where it is one.
pub(super) fn column_named(expr: &Expr) -> Option<IdentName> {
    match expr {
        Expr::Column { column } => Some(column.name.clone()),
        Expr::Literal { .. }
        | Expr::FuncCall { .. }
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
    }
}

/// The relation `plan` returns, or the one its `CREATE … AS` makes, with
/// the names a `CREATE … (names) AS` gives its columns by position. `None`
/// for a plan that returns no rows.
pub fn returned_relation(
    plan: &RelPlan,
) -> Option<(&RelPlan, Option<&[crate::ir::plan::DeclaredColumn]>)> {
    match plan {
        RelPlan::CreateAsQuery { body, columns, .. } => {
            let (relation, _) = returned_relation(body.as_deref()?)?;
            Some((relation, columns.as_deref()))
        }
        RelPlan::WithScope { body, .. } => returned_relation(body),
        RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Join { .. }
        | RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. } => Some((plan, None)),
        RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::Explain { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::Opaque { .. } => None,
    }
}

/// The public constraint arms of `constraints`, and `Unique` where the
/// column is `unique`.
pub(super) fn project_constraint_set(
    constraints: &crate::ir::constraint_types::IrColumnConstraints,
    unique: bool,
    origin: TextOrigin,
) -> crate::facts::diff::ConstraintFactSet {
    use crate::facts::diff::{ConstraintFactArm, ConstraintFactSet};
    let literal = |text: &String| written_literal_value(text);
    let mut arms: Vec<ConstraintFactArm> = Vec::new();
    if let Some(value) = &constraints.eq_value {
        arms.push(ConstraintFactArm::Eq {
            literal: literal(value),
        });
    }
    if let Some(values) = &constraints.in_values {
        arms.push(ConstraintFactArm::InSet {
            values: values.iter().map(literal).collect(),
        });
    }
    if constraints.is_not_null {
        arms.push(ConstraintFactArm::IsNotNull);
    }
    if constraints.lower_bound.is_some() || constraints.upper_bound.is_some() {
        arms.push(ConstraintFactArm::Range {
            low: constraints.lower_bound.as_ref().map(literal),
            high: constraints.upper_bound.as_ref().map(literal),
        });
    }
    if unique {
        arms.push(ConstraintFactArm::Unique);
    }
    ConstraintFactSet::new(arms, origin)
}

/// The schemas `tables` are in, deduplicated on `IdentName.normalized` in
/// first-seen order. A table named without a schema or database is in
/// none. A table with a database and no schema (`d1..t`, or a bare name
/// under `USE DATABASE d1`) is in that database's default schema, written
/// `d1..`: the statement does not say which, so it never equals a named
/// one. A temporary table kept apart from the schemas is in none.
pub fn collect_schemas_touched<'t>(
    tables: impl IntoIterator<Item = &'t crate::context::node_metadata::TableRef>,
) -> Vec<IdentName> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out: Vec<IdentName> = Vec::new();
    for t in tables {
        if t.is_kept_apart() {
            continue;
        }
        let ident = match (t.schema.as_ref(), t.db.as_ref()) {
            (Some(schema), _) => {
                IdentName::plain_as(schema.clone(), crate::dialect::NameKind::Relation)
            }
            (None, Some(db)) => {
                let db = IdentName::plain_as(db.clone(), crate::dialect::NameKind::Relation);
                IdentName::from_parts(
                    format!("{}..", db.raw),
                    format!("{}..", db.normalized),
                    TextOrigin::Plain,
                )
            }
            (None, None) => continue,
        };
        let ident = match t.span {
            Some(span) => ident.written_at(span),
            None => ident,
        };
        if seen.insert(ident.normalized.clone()) {
            out.push(ident);
        }
    }
    out
}

// `current_for_subquery_ref` is a thin helper to satisfy the
// ScopeIdentity "current scope" needed when emitting a SubqueryRef from
// within `project_scalar_expr`. The walker doesn't carry "current"
// through expression projection (expressions are scope-local within a
// `walk` call), so the SubqueryRef is recorded as residing in the
// enclosing scope at the time of expression projection. We grab the
// most recently allocated outer-style scope (or the OUTER scope as the
// only one when no inner scopes exist).
pub(super) fn current_for_subquery_ref<'a>(_walker: &QueryWalker<'a, '_>) -> ScopeIdentity {
    // The walker emits expression-bearing events (predicates, projections,
    // …) only from a node whose scope id is known at the call site. The
    // emit helpers consult `scope_mut(current)` directly. For nested
    // ScalarExpr subqueries discovered while projecting an Expr, the
    // SubqueryRef is associated with the same enclosing scope. Because
    // expression projection is purely structural it doesn't change the
    // scope, and we record subquery refs against the OUTER scope as the
    // canonical "the subquery is owned by some enclosing scope" anchor.
    ScopeIdentity::OUTER
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Where the scope of `query` begins: its opening select block, else the
/// query's own span (`VALUES`, `UPDATE`, `DELETE`, `MERGE`, …).
pub(super) fn scope_span(query: &RelPlan) -> Span {
    query.opening_select().unwrap_or_else(|| query.span())
}

pub(super) fn empty_scope_facts(
    scope_id: ScopeIdentity,
    kind: ScopeKind,
    source_span: Option<Span>,
) -> ScopeFacts {
    ScopeFacts {
        scope_id,
        kind,
        tables: Vec::new(),
        joins: Vec::new(),
        where_predicates: Vec::new(),
        join_predicates: Vec::new(),
        having_predicates: Vec::new(),
        predicates: Vec::new(),
        projections: Vec::new(),
        group_by: Vec::new(),
        grouping_sets: None,
        pivots: Vec::new(),
        unpivots: Vec::new(),
        match_recognize: Vec::new(),
        select_as: None,
        locking: Vec::new(),
        result_format: None,
        partitioning: None,
        modifiers: Vec::new(),
        privacy: None,
        connect_by: None,
        order_by: Vec::new(),
        limit: None,
        qualify: None,
        aggregates: Vec::new(),
        window_functions: Vec::new(),
        set_operations: Vec::new(),
        star_projections: Vec::new(),
        scalar_subqueries: Vec::new(),
        table_functions: Vec::new(),
        has_distinct: false,
        has_multiple_partition_schemes: false,
        has_high_cardinality_group_by: false,
        high_cardinality_group_by_columns: Vec::new(),
        source_span,
    }
}

/// Project one IR `MergeBranch` onto the public branch facts. Kind
/// reuses the existing [`crate::facts::query::MergeBranchKind`]
/// projection (shared with per-branch predicate facts); every
/// `INSERT` / `UPDATE` spelling folds to one action; `guarded`
/// records whether the branch carries an additional `AND <condition>`.
pub(super) fn project_merge_branch(
    b: &crate::ir::plan::MergeBranch,
    source: &str,
) -> crate::facts::query::MergeBranchFacts {
    use crate::facts::query::{MergeActionFacts, MergeBranchColumns};
    use crate::ir::plan::{MergeAction, MergeInsertFrom};
    let names = |spans: &[Span]| {
        spans
            .iter()
            .map(|at| {
                PublicIdentName::written_as(
                    slice_span_text(source, *at),
                    *at,
                    crate::dialect::NameKind::Column,
                )
            })
            .collect()
    };
    let (columns, except, overriding) = match &b.action {
        MergeAction::Insert {
            target_columns,
            from,
            overriding,
            ..
        } => {
            let columns = match (from, target_columns.is_empty()) {
                (MergeInsertFrom::Values | MergeInsertFrom::Defaults, false) => {
                    MergeBranchColumns::Listed
                }
                (MergeInsertFrom::Values | MergeInsertFrom::SourceRow, true)
                | (MergeInsertFrom::SourceRow, false) => MergeBranchColumns::AllByPosition,
                (MergeInsertFrom::Defaults, true) => MergeBranchColumns::AllDefaults,
            };
            (
                Some(columns),
                Vec::new(),
                overriding.map(project_overriding),
            )
        }
        MergeAction::Update { .. } => (Some(MergeBranchColumns::Listed), Vec::new(), None),
        MergeAction::InsertStar { except, .. } | MergeAction::UpdateSetStar { except, .. } => {
            (Some(MergeBranchColumns::AllByName), names(except), None)
        }
        MergeAction::InsertAllByName { .. } | MergeAction::UpdateAllByName { .. } => {
            (Some(MergeBranchColumns::AllByName), Vec::new(), None)
        }
        MergeAction::Delete | MergeAction::DoNothing => (None, Vec::new(), None),
    };
    crate::facts::query::MergeBranchFacts {
        columns,
        except,
        overriding,
        kind: project_merge_branch_kind(b.kind),
        action: match b.action {
            MergeAction::Insert { .. }
            | MergeAction::InsertStar { .. }
            | MergeAction::InsertAllByName { .. } => MergeActionFacts::Insert,
            MergeAction::Update { .. }
            | MergeAction::UpdateSetStar { .. }
            | MergeAction::UpdateAllByName { .. } => MergeActionFacts::Update,
            MergeAction::Delete => MergeActionFacts::Delete,
            MergeAction::DoNothing => MergeActionFacts::DoNothing,
        },
        guarded: b.predicate.is_some(),
    }
}

pub fn column_catalog_metadata(
    id: ColumnId,
    catalog: Option<&crate::ir::IndexedCatalogContext>,
) -> (
    Option<crate::facts::literal::DataType>,
    Nullability,
    Vec<CatalogTag>,
) {
    let Some(catalog) = catalog else {
        return (None, Nullability::Unknown, Vec::new());
    };
    use crate::ir::CatalogContext;
    let Some(meta) = catalog.column_metadata(id) else {
        return (None, Nullability::Unknown, Vec::new());
    };
    let data_type = meta
        .data_type
        .as_ref()
        .map(|s| classify_catalog_data_type(s));
    let nullability = match meta.nullable {
        Some(true) => Nullability::CatalogNullable,
        Some(false) => Nullability::CatalogNonNullable,
        None => Nullability::Unknown,
    };
    let catalog_tags = meta.tags.iter().map(project_catalog_tag).collect();
    (data_type, nullability, catalog_tags)
}

/// Compare two catalog-projected column data types and classify the
/// pairing for join-quality reporting. Both sides catalog-known and
/// the same kind → `Compatible`; both catalog-known but numerically
/// adjacent (e.g. `INT` vs `BIGINT`) → `ImplicitCast`; both
/// catalog-known but otherwise mismatched → `Mismatch`; either side
/// absent → `Unknown`.
pub(super) fn compare_data_types(
    a: &Option<crate::facts::literal::DataType>,
    b: &Option<crate::facts::literal::DataType>,
) -> crate::facts::query::TypeCompatibility {
    use crate::facts::literal::DataTypeKind;
    use crate::facts::query::TypeCompatibility;
    let (Some(a), Some(b)) = (a.as_ref(), b.as_ref()) else {
        return TypeCompatibility::Unknown;
    };
    if a.kind == b.kind {
        return TypeCompatibility::Compatible;
    }
    // A type of no listed kind, such as a domain, may stand for the other.
    if matches!(a.kind, DataTypeKind::Other(_)) || matches!(b.kind, DataTypeKind::Other(_)) {
        return TypeCompatibility::Unknown;
    }
    let numeric = |k: &DataTypeKind| {
        matches!(
            k,
            DataTypeKind::TinyInt
                | DataTypeKind::SmallInt
                | DataTypeKind::Integer
                | DataTypeKind::BigInt
                | DataTypeKind::Real
                | DataTypeKind::Double
                | DataTypeKind::Numeric
                | DataTypeKind::Decimal
        )
    };
    let stringy = |k: &DataTypeKind| {
        matches!(
            k,
            DataTypeKind::Char
                | DataTypeKind::Varchar
                | DataTypeKind::Text
                | DataTypeKind::NChar
                | DataTypeKind::NVarchar
                | DataTypeKind::Clob
        )
    };
    let temporal = |k: &DataTypeKind| {
        matches!(
            k,
            DataTypeKind::Date
                | DataTypeKind::Time
                | DataTypeKind::Timestamp
                | DataTypeKind::TimestampTz
                | DataTypeKind::TimestampLtz
                | DataTypeKind::TimestampNtz
        )
    };
    let binary = |k: &DataTypeKind| {
        matches!(
            k,
            DataTypeKind::Binary
                | DataTypeKind::Varbinary
                | DataTypeKind::Blob
                | DataTypeKind::Bytes
        )
    };
    if (numeric(&a.kind) && numeric(&b.kind))
        || (binary(&a.kind) && binary(&b.kind))
        || (stringy(&a.kind) && stringy(&b.kind))
        || (temporal(&a.kind) && temporal(&b.kind))
    {
        TypeCompatibility::ImplicitCast
    } else {
        TypeCompatibility::Mismatch
    }
}

/// Resolve `cid` to the set of `(TableRef, column_key)` origins
/// by chain-tracing through its lineage roots to base-source `ColumnId`s,
/// then querying `column_origin` on each base. Falls back to a
/// direct lookup on `cid` itself for the no-CTE case where the
/// pair is on raw-table columns and no lineage roots are known.
///
/// Shared by `compare_fk_relationship` (which uses it for the
/// per-pair l/r origin lookup) and the per-join origins-pool
/// builder in `QueryWalker::extract_join_column_pairs` (which
/// unions origins across every column of every raw pair to
/// power the composite-FK sibling check).
pub(super) fn resolve_column_origins(
    cid: ColumnId,
    catalog: &crate::ir::IndexedCatalogContext,
    reasoning: &dyn crate::facts::reasoning::QueryReasoning,
) -> ColumnOrigins {
    let mut out: ColumnOrigins = Vec::new();
    let mut seen: std::collections::HashSet<(legacy_meta::TableRef, ColumnKey)> =
        std::collections::HashSet::new();
    let push_origin = |origin: Option<(legacy_meta::TableRef, ColumnKey)>,
                       out: &mut ColumnOrigins,
                       seen: &mut std::collections::HashSet<_>| {
        if let Some(o) = origin {
            if seen.insert(o.clone()) {
                out.push(o);
            }
        }
    };
    match reasoning.lineage_roots(cid) {
        Some(sources) if !sources.is_empty() => {
            for src in sources {
                push_origin(catalog.column_origin(*src).cloned(), &mut out, &mut seen);
            }
        }
        _ => push_origin(catalog.column_origin(cid).cloned(), &mut out, &mut seen),
    }
    out
}

/// The key `origin`, a column origin's, is compared with a foreign key's
/// columns under: its folded name; `None` for a position, which names no
/// column of the catalog.
pub(super) fn fk_comparable(origin: &ColumnKey) -> Option<crate::context::node_metadata::IdentKey> {
    origin.name().cloned()
}

/// Classify the FK relationship between two equi-join columns.
///
/// Consults the IR-side `IndexedCatalogContext::table_fks` to
/// decide whether the join `(left = right)` follows a declared
/// foreign-key edge on EITHER table:
///
/// - `Matches` — at least one side's table declares an FK whose
///   `(local_col, ref_table, ref_col)` matches the joined pair
///   AND every column of the source constraint is covered by some
///   pair in the same join (the composite-completeness check).
/// - `Diverges` — at least one side's table has FKs declared but
///   no edge match qualifies (either no per-pair endpoint match,
///   or the matched edge belongs to a composite constraint whose
///   sibling columns aren't all covered by the join's other
///   pairs — a partial composite match is a logic error in the
///   same way a non-FK join is).
/// - `NoFkDefined` — neither table has FKs declared and at least
///   one side has catalog metadata (so we can vouch for the
///   absence of FKs rather than report `Unknown`).
/// - `Unknown` — catalog absent or no metadata for either side.
///
/// `l_origins` / `r_origins` are each side's `ColumnId` chain-traced
/// through `BindingTable` pass-through projections (CTE bodies,
/// derived tables, set-op inputs) to the underlying base-table
/// columns. Without that, a `ColumnId` bound at a CTE projection has
/// no direct `column_origin` entry and the function would collapse to
/// `Unknown` even when the catalog clearly declares the FK on the
/// underlying base tables.
///
/// `origins_pool` is the union of every pair's lineage-resolved
/// `(TableRef, column_key)` origins across the full join — used
/// solely to verify composite-FK sibling coverage. Built once per
/// join by the caller (`extract_join_column_pairs`).
///
/// A position origin names no column of the catalog and may be any of
/// its table's: where either side's table declares a foreign key, a pair
/// with one is `Unknown`, and so is a matched edge a position of its
/// table may complete.
pub(super) fn compare_fk_relationship(
    left: ColumnId,
    right: ColumnId,
    catalog: Option<&crate::ir::IndexedCatalogContext>,
    l_origins: &[(legacy_meta::TableRef, ColumnKey)],
    r_origins: &[(legacy_meta::TableRef, ColumnKey)],
    origins_pool: &std::collections::HashSet<(legacy_meta::TableRef, ColumnKey)>,
) -> crate::facts::query::FkRelationshipStatus {
    use crate::facts::query::FkRelationshipStatus;
    let Some(catalog) = catalog else {
        return FkRelationshipStatus::Unknown;
    };
    use crate::ir::CatalogContext;

    let any_side_has_fks = l_origins
        .iter()
        .chain(r_origins)
        .any(|(t, _)| !catalog.table_fks(t).is_empty());
    let positioned = l_origins
        .iter()
        .chain(r_origins)
        .any(|(_, key)| fk_comparable(key).is_none());
    if positioned && any_side_has_fks {
        return FkRelationshipStatus::Unknown;
    }

    // A `Matches` claim survives only if the matched edge's
    // composite-column tuple is fully covered by `origins_pool`. For
    // a single-column FK `composite_columns` has length 1 (the
    // edge's own local column, which IS in `origins_pool` since the
    // pool was built from the pairs that include this one), so the
    // check is trivially true. For a composite FK the check
    // requires that every sibling column of the source constraint
    // also appears in some other pair on the same local-table side
    // of the join. Where one does not and a position of that table is
    // in the pool, which may be the sibling, coverage is not known.
    let coverage = |edge: &crate::ir::FkEdge, local_table: &legacy_meta::TableRef| {
        let covered = edge
            .composite_columns
            .iter()
            .all(|sc| origins_pool.contains(&(local_table.clone(), ColumnKey::Name(sc.clone()))));
        let by_position = origins_pool
            .iter()
            .any(|(table, key)| table == local_table && fk_comparable(key).is_none());
        match (covered, by_position) {
            (true, _) => Some(true),
            (false, true) => None,
            (false, false) => Some(false),
        }
    };

    let edge_matches = |edge: &crate::ir::FkEdge,
                        local_col: &crate::context::node_metadata::IdentKey,
                        remote_table: &legacy_meta::TableRef,
                        remote_col: &crate::context::node_metadata::IdentKey|
     -> bool {
        edge.local_column_name == *local_col
            && edge.ref_table == *remote_table
            && edge.ref_column_name == *remote_col
    };

    // For each (left_origin, right_origin) pair, check whether
    // either side carries an FK edge whose endpoints match the
    // joined columns AND whose composite tuple is fully covered.
    // A `Matches` on any cross-product entry wins.
    let named = |origins: &'_ [(legacy_meta::TableRef, ColumnKey)]| {
        origins
            .iter()
            .filter_map(|(table, key)| Some((table.clone(), fk_comparable(key)?)))
            .collect::<Vec<_>>()
    };
    let (l_named, r_named) = (named(l_origins), named(r_origins));
    let mut not_known = false;
    for (l_tref, l_col) in &l_named {
        for (r_tref, r_col) in &r_named {
            let from_left = catalog
                .table_fks(l_tref)
                .iter()
                .filter(|edge| edge_matches(edge, l_col, r_tref, r_col))
                .map(|edge| coverage(edge, l_tref));
            let from_right = catalog
                .table_fks(r_tref)
                .iter()
                .filter(|edge| edge_matches(edge, r_col, l_tref, l_col))
                .map(|edge| coverage(edge, r_tref));
            for covered in from_left.chain(from_right) {
                match covered {
                    Some(true) => return FkRelationshipStatus::Matches,
                    Some(false) => {}
                    None => not_known = true,
                }
            }
        }
    }
    if not_known {
        return FkRelationshipStatus::Unknown;
    }
    if any_side_has_fks {
        return FkRelationshipStatus::Diverges;
    }

    // Has-catalog-metadata fallback for `NoFkDefined`. Uses the
    // resolved base origins when lineage is available, otherwise
    // direct metadata on `cid` (handles plan-less / no-lineage
    // contexts identically to the pre-lineage version).
    let any_origin_has_table = !l_origins.is_empty() || !r_origins.is_empty();
    let any_direct_meta =
        catalog.column_metadata(left).is_some() || catalog.column_metadata(right).is_some();
    if any_origin_has_table || any_direct_meta {
        FkRelationshipStatus::NoFkDefined
    } else {
        FkRelationshipStatus::Unknown
    }
}

/// Append each of `items` that `list` does not already hold, in order.
pub(super) fn extend_absent<T: PartialEq>(list: &mut Vec<T>, items: impl IntoIterator<Item = T>) {
    for item in items {
        if !list.contains(&item) {
            list.push(item);
        }
    }
}

/// Project a catalog tag list onto the typed public `TaintLabel`
/// taxonomy. Recognised governance classifications (PII, PHI,
/// Confidential, Restricted, Internal, Public — matched
/// case-insensitively against the tag's value) project to their
/// dedicated variant; everything else surfaces under
/// `TaintLabel::Other(qualified_name)` so customer predicates can
/// glob-match on dialect-specific labels.
pub(super) fn project_taint_labels(
    tags: &[crate::ir::TagRef],
) -> Vec<crate::facts::catalog::TaintLabel> {
    use crate::facts::catalog::TaintLabel;
    tags.iter()
        .map(|t| {
            let value_upper = t.value.as_deref().unwrap_or("").to_ascii_uppercase();
            match value_upper.as_str() {
                "PII" => TaintLabel::Pii,
                "PHI" => TaintLabel::Phi,
                "CONFIDENTIAL" => TaintLabel::Confidential,
                "RESTRICTED" => TaintLabel::Restricted,
                "INTERNAL" => TaintLabel::Internal,
                "PUBLIC" => TaintLabel::Public,
                _ => TaintLabel::Other(t.qualified_name.clone()),
            }
        })
        .collect()
}

/// Best-effort projection of a catalog-reported type string into the
/// typed. Recognised kind heads
/// project to dedicated variants; anything else falls into
/// `DataTypeKind::Other(raw_uppercase)`. The original spelling is
/// preserved on the `raw` field so customer predicates can match on
/// dialect-specific shapes via `data_type.raw: { matches: ... }`.
pub fn classify_catalog_data_type(raw: &str) -> crate::facts::literal::DataType {
    use crate::facts::literal::{DataType, DataTypeKind};
    let upper = plain_upper(raw);
    let kind = kind_of_plain(&upper).unwrap_or_else(|| {
        DataTypeKind::Other(PublicIdentName::plain_as(
            &upper,
            crate::dialect::NameKind::Column,
        ))
    });
    DataType {
        kind,
        precision: None,
        scale: None,
        length: None,
        element_type: None,
        key_type: None,
        fields: Vec::new(),
        timezone: None,
        xml_schema: None,
        raw: raw.to_string(),
    }
}

/// The type `written`, upper-cased, its name bare where the dialect in force
/// reads it so ([`crate::routines::plain_type`]).
fn plain_upper(written: &str) -> String {
    let dialect = crate::ir::normalize::dialect_in_force();
    crate::routines::plain_type(written, dialect.as_ref()).to_ascii_uppercase()
}

/// The kind of the type `written`, as a statement or a catalog writes it;
/// `None` for one of no listed kind.
pub fn written_type_kind(written: &str) -> Option<crate::facts::literal::DataTypeKind> {
    kind_of_plain(&plain_upper(written))
}

/// The kind of the type `upper` ([`plain_upper`]): that of the longest
/// leading words that name one (`CHARACTER VARYING`), before any
/// parentheses.
fn kind_of_plain(upper: &str) -> Option<crate::facts::literal::DataTypeKind> {
    if upper.trim_end().ends_with("[]") {
        return Some(crate::facts::literal::DataTypeKind::Array);
    }
    let named = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && !c.is_whitespace())
        .next()
        .unwrap_or("");
    let words: Vec<&str> = named.split_whitespace().collect();
    (1..=words.len())
        .rev()
        .find_map(|len| data_type_kind_of(&words[..len].join(" ")))
}

/// The kind of the type the dialect in force names `name`, upper-cased: one
/// word (`NUMBER`, `STRING`), the words of a standard name (`DOUBLE
/// PRECISION`, `CHARACTER VARYING`), or a name the dialect documents for one
/// of them ([`crate::dialect::Dialect::type_synonyms`]). `None` for a name of
/// no listed kind.
pub(crate) fn data_type_kind_of(name: &str) -> Option<crate::facts::literal::DataTypeKind> {
    let dialect = crate::ir::normalize::dialect_in_force();
    let lower = name.to_ascii_lowercase();
    if dialect.row_version_types().contains(&lower.as_str()) {
        return None;
    }
    listed_kind(name).or_else(|| listed_kind(&dialect.type_name(&lower)?.to_ascii_uppercase()))
}

/// The kind a type name of any dialect, upper-cased, is listed under.
fn listed_kind(name: &str) -> Option<crate::facts::literal::DataTypeKind> {
    use crate::facts::literal::DataTypeKind;
    Some(match name {
        "BOOLEAN" | "BOOL" => DataTypeKind::Boolean,
        "TINYINT" | "INT1" | "BYTEINT" => DataTypeKind::TinyInt,
        "SMALLINT" | "INT2" => DataTypeKind::SmallInt,
        "INT" | "INTEGER" | "INT4" | "MEDIUMINT" => DataTypeKind::Integer,
        "BIGINT" | "INT8" | "INT64" | "LONG" => DataTypeKind::BigInt,
        "REAL" | "FLOAT4" => DataTypeKind::Real,
        "DOUBLE" | "FLOAT" | "FLOAT8" | "FLOAT64" => DataTypeKind::Double,
        "NUMERIC" | "BIGNUMERIC" | "BIGDECIMAL" => DataTypeKind::Numeric,
        "DECIMAL" | "NUMBER" => DataTypeKind::Decimal,
        "CHAR" | "CHARACTER" => DataTypeKind::Char,
        "VARCHAR" | "STRING" | "VARCHAR2" => DataTypeKind::Varchar,
        "TEXT" | "CLOB" | "NTEXT" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" => DataTypeKind::Text,
        "NCHAR" => DataTypeKind::NChar,
        "NVARCHAR" | "NVARCHAR2" => DataTypeKind::NVarchar,
        "BINARY" | "BYTES" => DataTypeKind::Binary,
        "VARBINARY" | "VARBYTE" | "BYTEA" => DataTypeKind::Varbinary,
        "BLOB" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" => DataTypeKind::Blob,
        "DATE" => DataTypeKind::Date,
        "TIME" | "TIMETZ" => DataTypeKind::Time,
        "DATETIME" | "DATETIME2" | "SMALLDATETIME" | "TIMESTAMP" => DataTypeKind::Timestamp,
        "DATETIMEOFFSET" => DataTypeKind::TimestampTz,
        "TIMESTAMP_TZ" | "TIMESTAMPTZ" => DataTypeKind::TimestampTz,
        "TIMESTAMP_LTZ" | "TIMESTAMPLTZ" => DataTypeKind::TimestampLtz,
        "TIMESTAMP_NTZ" | "TIMESTAMPNTZ" => DataTypeKind::TimestampNtz,
        "INTERVAL" => DataTypeKind::Interval,
        "ARRAY" => DataTypeKind::Array,
        "MAP" => DataTypeKind::Map,
        "OBJECT" => DataTypeKind::Object,
        "STRUCT" => DataTypeKind::Struct,
        "VARIANT" => DataTypeKind::Variant,
        "JSON" => DataTypeKind::Json,
        "JSONB" => DataTypeKind::Jsonb,
        "UUID" | "UNIQUEIDENTIFIER" => DataTypeKind::Uuid,
        "GEOGRAPHY" => DataTypeKind::Geography,
        "GEOMETRY" => DataTypeKind::Geometry,
        "VECTOR" => DataTypeKind::Vector,
        "INET" => DataTypeKind::Inet,
        "CIDR" => DataTypeKind::Cidr,
        "MACADDR" | "MACADDR8" => DataTypeKind::MacAddr,
        "XML" => DataTypeKind::Xml,
        "DOUBLE PRECISION" => DataTypeKind::Double,
        "CHARACTER VARYING" | "CHAR VARYING" => DataTypeKind::Varchar,
        "NATIONAL CHARACTER" | "NATIONAL CHAR" => DataTypeKind::NChar,
        "NATIONAL CHARACTER VARYING"
        | "NATIONAL CHAR VARYING"
        | "NCHAR VARYING"
        | "NATIONAL VARCHAR" => DataTypeKind::NVarchar,
        "BINARY VARYING" => DataTypeKind::Varbinary,
        _ => return serial_kind_of(name),
    })
}

/// The integer type of a column declared of the serial type `name`, which is
/// also `NOT NULL`; `None` for any other type.
pub(crate) fn serial_kind_of(name: &str) -> Option<crate::facts::literal::DataTypeKind> {
    use crate::facts::literal::DataTypeKind;
    let is = |names: &[&str]| names.iter().any(|one| one.eq_ignore_ascii_case(name));
    if is(&["SERIAL", "SERIAL4"]) {
        Some(DataTypeKind::Integer)
    } else if is(&["BIGSERIAL", "SERIAL8"]) {
        Some(DataTypeKind::BigInt)
    } else if is(&["SMALLSERIAL", "SERIAL2"]) {
        Some(DataTypeKind::SmallInt)
    } else {
        None
    }
}

/// The type `data_type` names, read from its parts as `source` writes
/// them: its kind by name ([`data_type_kind_of`]; a `TIMESTAMP WITH
/// [LOCAL] TIME ZONE` is one with a zone), the length of a character or
/// binary type, the precision and scale of any other, and the element of
/// an array its bounds make. `raw` is the type as written.
pub(crate) fn data_type_of(
    data_type: &crate::ast::AstDataType,
    source: &str,
) -> crate::facts::literal::DataType {
    use crate::ast::AstDataType as T;
    use crate::facts::literal::{DataType, DataTypeKind};
    let text = |span: Span| slice_span_text(source, span).trim();
    let number = |span: Span| text(span).parse::<u32>().ok();
    let named = |name: &str, raw: &str| {
        let upper = plain_upper(name);
        let head = upper.split_whitespace().next().unwrap_or("");
        DataType {
            kind: data_type_kind_of(&upper)
                .or_else(|| data_type_kind_of(head))
                .unwrap_or_else(|| {
                    DataTypeKind::Other(PublicIdentName::plain_as(
                        &upper,
                        crate::dialect::NameKind::Column,
                    ))
                }),
            precision: None,
            scale: None,
            length: None,
            element_type: None,
            key_type: None,
            fields: Vec::new(),
            timezone: None,
            xml_schema: None,
            raw: raw.to_string(),
        }
    };
    // A character or binary type's one number is its length.
    let sized = |mut read: DataType, first: Option<u32>, second: Option<u32>| {
        let sized_by_length = matches!(
            read.kind,
            DataTypeKind::Char
                | DataTypeKind::Varchar
                | DataTypeKind::Text
                | DataTypeKind::NChar
                | DataTypeKind::NVarchar
                | DataTypeKind::Clob
                | DataTypeKind::Binary
                | DataTypeKind::Varbinary
                | DataTypeKind::Blob
                | DataTypeKind::Bytes
        );
        match (sized_by_length, second) {
            (true, None) => read.length = first,
            (true, Some(_)) | (false, _) => {
                read.precision = first;
                read.scale = second;
            }
        }
        read
    };
    match data_type {
        T::Simple { name_span } => named(text(*name_span), text(*name_span)),
        T::WithPrecision {
            name_span,
            precision_span,
            span,
            ..
        } => sized(
            named(text(*name_span), text(*span)),
            number(*precision_span),
            None,
        ),
        T::WithPrecisionScale {
            name_span,
            precision_span,
            scale_span,
            span,
            ..
        } => sized(
            named(text(*name_span), text(*span)),
            number(*precision_span),
            number(*scale_span),
        ),
        T::CompoundInterval { span, .. } => DataType {
            kind: DataTypeKind::Interval,
            ..named("INTERVAL", text(*span))
        },
        // The kind its name gives (`ARRAY`, `STRUCT`, `MAP`, `XML`), with
        // the types its angle brackets hold; parentheses are in `raw`.
        T::Parameterized { span, params, .. } => {
            use crate::ast::AstTypeParams as P;
            let written = text(*span);
            let name_end = written
                .find(|c: char| c == '<' || c == '(' || c.is_whitespace())
                .unwrap_or(written.len());
            let mut read = named(&written[..name_end], written);
            match params {
                P::Written => {}
                P::Element(element) => {
                    read.element_type = Some(Box::new(data_type_of(element, source)));
                }
                P::KeyValue(key, value) => {
                    read.key_type = Some(Box::new(data_type_of(key, source)));
                    read.element_type = Some(Box::new(data_type_of(value, source)));
                }
                P::SchemaCollection {
                    document,
                    collection,
                } => {
                    read.xml_schema = Some(crate::facts::literal::XmlSchemaFacts {
                        collection: table_target_to_ref(&crate::ir::table_plan::target_from_name(
                            source, collection,
                        )),
                        content: match document {
                            true => crate::facts::literal::XmlContent::Document,
                            false => crate::facts::literal::XmlContent::Content,
                        },
                    });
                }
                P::Fields(fields) => {
                    read.fields = fields
                        .iter()
                        .map(|field| crate::facts::literal::DataTypeField {
                            name: field.name.map(|span| {
                                IdentName::written_as(
                                    text(span),
                                    span,
                                    crate::dialect::NameKind::Column,
                                )
                            }),
                            data_type: data_type_of(&field.data_type, source),
                            nullable: field.not_null.is_none(),
                        })
                        .collect();
                }
            }
            read
        }
        T::Compound {
            words,
            params_span,
            bounds,
            span,
            // A column's collation is the column's fact, not its type's.
            collation: _,
        } => {
            // The name: the words before the parentheses, or with none the
            // longest leading words that name a kind; after it, a time zone
            // or a character set.
            let upper: Vec<String> = words
                .iter()
                .map(|w| text(*w).to_ascii_uppercase())
                .collect();
            let name_len = match params_span {
                Some(params) => words.iter().take_while(|w| w.end <= params.start).count(),
                None => (1..=upper.len())
                    .rev()
                    .find(|&len| data_type_kind_of(&upper[..len].join(" ")).is_some())
                    .unwrap_or(1),
            };
            let name: Vec<&str> = words.iter().take(name_len).map(|w| text(*w)).collect();
            let after = upper.get(name_len..).unwrap_or_default();
            let base_end = params_span
                .map(|params| params.end)
                .or_else(|| words.get(name_len.saturating_sub(1)).map(|w| w.end))
                .unwrap_or(span.end);
            let base_raw = slice_span_text(
                source,
                Span {
                    start: span.start,
                    end: base_end,
                },
            )
            .trim();
            let numbers: Option<Vec<u32>> = params_span.map(|params| {
                text(params)
                    .trim_start_matches('(')
                    .trim_end_matches(')')
                    .split(',')
                    .map_while(|n| n.trim().parse::<u32>().ok())
                    .collect()
            });
            let (first, second) = match numbers.as_deref() {
                Some([first]) => (Some(*first), None),
                Some([first, second]) => (Some(*first), Some(*second)),
                Some(_) | None => (None, None),
            };
            let mut base = sized(named(&name.join(" "), base_raw), first, second);
            if matches!(base.kind, DataTypeKind::Timestamp) {
                base.kind = match after.join(" ").as_str() {
                    "WITH TIME ZONE" => DataTypeKind::TimestampTz,
                    "WITH LOCAL TIME ZONE" => DataTypeKind::TimestampLtz,
                    _ => DataTypeKind::Timestamp,
                };
            }
            match bounds.is_empty() {
                true => DataType {
                    raw: text(*span).to_string(),
                    ..base
                },
                false => DataType {
                    kind: DataTypeKind::Array,
                    element_type: Some(Box::new(base)),
                    ..named("ARRAY", text(*span))
                },
            }
        }
    }
}

/// The base-table columns a plan column traces back to, each by its
/// table and its key: a name, or a position.
pub(super) type ColumnOrigins = Vec<(legacy_meta::TableRef, ColumnKey)>;

/// `(catalog_tags, row_count, column_count, table_kind, in_catalog,
/// searched_as)` for a base table.
pub(super) type TableCatalogMetadata = (
    Vec<CatalogTag>,
    Option<u64>,
    Option<u32>,
    Option<crate::facts::query::TableKind>,
    Option<bool>,
    Option<String>,
);

/// Look up catalog-derived metadata for a base table. Each element is
/// empty/None when no catalog is attached or the catalog has no entry for
/// the table.
pub(super) fn table_catalog_metadata(
    table: &legacy_meta::TableRef,
    catalog: Option<&crate::ir::IndexedCatalogContext>,
) -> TableCatalogMetadata {
    // A name the check does not know is no catalog's.
    let Some(catalog) = catalog.filter(|_| !table.is_unknown()) else {
        return (Vec::new(), None, None, None, None, None);
    };
    use crate::ir::CatalogContext;
    let tags = catalog
        .resolve_table_tags(table)
        .iter()
        .map(project_catalog_tag)
        .collect();
    let row_count = catalog.table_row_count(table);
    let column_count = catalog.resolve_table_columns(table).map(|c| c.len() as u32);
    let table_kind = catalog.table_kind(table).map(project_table_kind);
    let in_catalog = catalog.table_in_catalog(table);
    let searched_as = catalog.table_searched(table).map(|names| {
        names
            .iter()
            .map(|name| {
                [
                    name.db.as_deref(),
                    name.schema.as_deref(),
                    Some(name.name.as_str()),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(".")
            })
            .collect::<Vec<_>>()
            .join(", ")
    });
    (
        tags,
        row_count,
        column_count,
        table_kind,
        in_catalog,
        searched_as,
    )
}

/// The tables `reads` and `writes` hold, once each, a table in both as
/// `writes` holds it, each at its first reference, in the order of those
/// references ([`crate::facts::query::QueryFacts::tables_used`]).
pub(super) fn tables_used(reads: &[TableEvent], writes: &[TableEvent]) -> Vec<TableEvent> {
    let mut used: Vec<TableEvent> = Vec::with_capacity(reads.len() + writes.len());
    for event in writes.iter().chain(reads) {
        match used
            .iter_mut()
            .find(|held| held.table.canonical == event.table.canonical)
        {
            Some(held) => {
                let earlier = match (held.source_span, event.source_span) {
                    (Some(first), Some(at)) => at.start < first.start,
                    (None, Some(_)) => true,
                    (Some(_), None) | (None, None) => false,
                };
                if earlier {
                    held.source_span = event.source_span;
                    held.table.source_span = event.source_span;
                }
            }
            None => used.push(event.clone()),
        }
    }
    used.sort_by_key(|event| event.source_span.map_or(u32::MAX, |at| at.start));
    used
}

/// As [`table_catalog_metadata`], for a table a statement writes. The
/// column count of a DML target the catalog resolves is the number of
/// columns the catalog declares for it, whatever the statement reads.
pub(super) fn target_catalog_metadata(
    table: &legacy_meta::TableRef,
    catalog: Option<&crate::ir::IndexedCatalogContext>,
) -> TableCatalogMetadata {
    let (tags, row_count, column_count, table_kind, in_catalog, searched_as) =
        table_catalog_metadata(table, catalog);
    let declared = catalog
        .filter(|_| !table.is_unknown())
        .and_then(|catalog| catalog.target_declared_columns(table))
        .map(|names| names.len() as u32);
    (
        tags,
        row_count,
        declared.or(column_count),
        table_kind,
        in_catalog,
        searched_as,
    )
}

/// Project the IR-side onto the public taxonomy.
pub(super) fn project_table_kind(k: crate::ir::IrTableKind) -> crate::facts::query::TableKind {
    use crate::facts::query::TableKind;
    use crate::ir::IrTableKind;
    match k {
        IrTableKind::Table => TableKind::Table,
        IrTableKind::View => TableKind::View,
        IrTableKind::MaterializedView => TableKind::MaterializedView,
        IrTableKind::ExternalTable => TableKind::ExternalTable,
        IrTableKind::Temporary => TableKind::Temporary,
        IrTableKind::Unknown => TableKind::Unknown,
    }
}

/// Project an IR-side into a public
/// [`CatalogTag`]. The IR carries the qualified tag name and an
/// optional value; the public surface keeps the same pair.
pub(super) fn project_catalog_tag(t: &crate::ir::TagRef) -> CatalogTag {
    CatalogTag {
        key: PublicIdentName::plain_as(&t.qualified_name, crate::dialect::NameKind::Relation),
        value: t.value.clone().map(WrittenText::plain),
    }
}

/// Project every `ColumnOrigin::Table` binding in the statement to a
/// public [`ColumnReferenceEvent`], paired with the catalog-presence
/// outcome the lowerer recorded at `seed_catalog_ctx_from_scan` time.
/// A `ColumnOrigin::Unattributed` binding gives an event that names no
/// table.
///
/// Deduplicated by `(table, column_name)`, and for an unattributed
/// column by its qualifier too, which the event does not carry: a bare
/// name and the same name behind a qualifier are two events. A column read through a
/// CTE or derived-table reference is the reference's own computed
/// column, paired with the table column it is; that table column's
/// binding contributes the one event, however many references read
/// it.
///
/// `in_catalog` is a tri-state: present (`Some(true)` when the column
/// was found, `Some(false)` when it was absent) only when (a) a catalog
/// is attached, (b) the column resolved to a scan source, and (c) the
/// table itself was present in the catalog; or `Some(false)` for a
/// column of no source that no source in scope can have, with a table
/// the catalog knows among them. Otherwise `None`.
///
/// `is_ambiguous` is what lowering recorded in `lowered`, the
/// statement's context, whether or not a catalog is attached.
///
/// A computed column whose presence the catalog context records, other
/// than a written one, is a name read through a CTE or derived-table
/// reference that no column of its body is, where the body lists every
/// column and the catalog, or a statement of the script, lists every
/// column of each table it reads. It gives an event too: named as written
/// where `source` first reads it through the reference, naming no table,
/// with the presence recorded (`Some(false)`).
///
/// `written` holds each column a DML statement writes, with its target.
/// Such a column is a computed column of the statement, not a table
/// binding, so the loop over the bindings does not see it: where the
/// catalog declares the column for the target and no binding of the
/// target's column already gave the event, it is published here as a
/// column of the target that is in the catalog.
///
/// `reads` holds the columns a subquery reads, whose own facts these are;
/// `None` for the statement's, which are of every column.
pub(crate) fn project_column_references(
    bindings: &crate::ir::column::BindingTable,
    reads: Option<&std::collections::HashSet<ColumnId>>,
    catalog: Option<&crate::ir::catalog_context::IndexedCatalogContext>,
    lowered: Option<&crate::ir::catalog_context::IndexedCatalogContext>,
    scan_index: Option<&crate::ir::expression_fact::ScanIndex>,
    written: &[(&legacy_meta::TableRef, ColumnId)],
    source: &str,
) -> Vec<crate::facts::query::ColumnReferenceEvent> {
    use crate::ir::column::ColumnOrigin;
    let mut out: Vec<crate::facts::query::ColumnReferenceEvent> = Vec::new();
    // The names, as written, read through a reference no body column is.
    let mut absent_from_body: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let written_ids: std::collections::HashSet<ColumnId> =
        written.iter().map(|&(_, column)| column).collect();
    // (table, qualifier of an unattributed column, the column as names of
    // columns compare).
    let mut seen: std::collections::HashSet<(
        Option<legacy_meta::TableRef>,
        Option<&str>,
        crate::ir::column::ColumnKey,
    )> = std::collections::HashSet::new();
    // The written columns, each with whether the catalog has it: where the
    // catalog knows the target, those it declares and those an assignment
    // writes by a name of the target's own that the target lacks; where no
    // catalog knows the target, every one, its presence not known.
    let declared_written: Vec<(
        &legacy_meta::TableRef,
        ColumnId,
        legacy_meta::IdentKey,
        Option<bool>,
    )> = written
        .iter()
        .filter_map(|&(target, cid)| {
            let name = bindings.get(cid)?.display_name.key();
            let Some(cat) = catalog else {
                return Some((target, cid, name, None));
            };
            if cat.column_in_catalog(cid) == Some(false) {
                return Some((target, cid, name, Some(false)));
            }
            match cat.target_declared_columns(target) {
                Some(declared) => {
                    declared
                        .contains(&name)
                        .then_some((target, cid, name, Some(true)))
                }
                None => Some((target, cid, name, None)),
            }
        })
        .collect();
    // (table, column) of every event given, kept only where a written
    // column could repeat one.
    let mut referenced: std::collections::HashSet<(legacy_meta::TableRef, legacy_meta::IdentKey)> =
        std::collections::HashSet::new();

    // By id, the order they were read in.
    let read: Vec<(ColumnId, &crate::ir::column::ColumnBinding)> = match reads {
        None => bindings.iter().map(|(id, read)| (*id, read)).collect(),
        Some(ids) => {
            let mut ids: Vec<ColumnId> = ids.iter().copied().collect();
            ids.sort_unstable_by_key(|id| id.as_u32());
            ids.into_iter()
                .filter_map(|id| Some((id, bindings.get(id)?)))
                .collect()
        }
    };
    for (cid, binding) in &read {
        let (written, span, table_node, qualifier) = match &binding.origin {
            ColumnOrigin::Table {
                column,
                span,
                table_node,
            } => (column, span, Some(table_node), None),
            ColumnOrigin::Unattributed {
                qualifier,
                column,
                span,
            } => (column, span, None, qualifier.as_deref()),
            ColumnOrigin::Computed { expr_span, .. } => {
                let presence = catalog
                    .filter(|_| !written_ids.contains(cid))
                    .and_then(|cat| cat.column_in_catalog(*cid));
                if let Some(in_catalog) = presence {
                    let written = span_slice(*expr_span, source);
                    if absent_from_body.insert(written) {
                        out.push(crate::facts::query::ColumnReferenceEvent {
                            column: ColumnRef::minimal(
                                column_name(
                                    &ColumnName::Written(written.to_string()),
                                    ColumnNaming::WrittenAt(*expr_span),
                                ),
                                None,
                            ),
                            in_catalog: Some(in_catalog),
                            is_ambiguous: false,
                            source_span: Some(*expr_span),
                        });
                    }
                }
                continue;
            }
            ColumnOrigin::Merged { .. }
            | ColumnOrigin::SetOp { .. }
            | ColumnOrigin::OuterRef { .. }
            | ColumnOrigin::RecursiveRef { .. }
            // A variable is no column of a table.
            | ColumnOrigin::Variable { .. } => continue,
        };

        // IR-derived table identity: the `table_node` carried on every
        // scan-bound `ColumnOrigin::Table` points at the AST `NodeId`
        // of the source `Scan` / `CteRef` / `ModelRef`. The
        // `ScanIndex` is built directly from the lowered `RelPlan`
        // (no catalog dependency); this resolves the column's owning
        // table even in catalog-less analysis.
        let scan_table = table_node
            .and_then(|node| scan_index.and_then(|idx| idx.get(node)))
            .cloned();

        // `in_catalog` is populated only when an external catalog was
        // attached; the catalog's `column_origin` cache is keyed on the
        // same scan identity so we cross-reference for the presence
        // outcome. Ambiguity is what lowering recorded, catalog or not.
        let is_ambiguous = lowered.is_some_and(|ctx| ctx.column_is_ambiguous(*cid));
        let (catalog_table, in_catalog) = match catalog {
            Some(cat) => {
                let cat_origin = cat.column_origin(*cid).cloned();
                let cat_table = cat_origin.as_ref().map(|(t, _)| t.clone());
                let presence = match &cat_table {
                    Some(t) => match cat.table_in_catalog(t) {
                        Some(true) => cat.column_in_catalog(*cid),
                        _ => None,
                    },
                    // A column of no table: absent where every table in
                    // scope the catalog knows lacks it.
                    None => cat.column_in_catalog(*cid),
                };
                (cat_table, presence)
            }
            None => (None, None),
        };

        // Prefer the IR-derived scan identity; the catalog cache
        // mirrors it when present but stays None when no catalog is
        // attached. Falling back to `catalog_table` covers the
        // (rare) path where a caller has a catalog but no scan
        // index.
        let table_ref = scan_table.or(catalog_table);

        // A column of a user's table function is the function's.
        let function = table_node
            .filter(|_| table_ref.is_none())
            .and_then(|node| scan_index?.function(node));
        let public_table = table_ref
            .as_ref()
            .map(|t| project_metadata_table_ref(t, None))
            .or_else(|| function.map(source_function_ref));
        // A position repeats no written column: those are named.
        if let (false, Some(table), Some(name)) = (
            declared_written.is_empty(),
            table_ref.as_ref(),
            written.name(),
        ) {
            referenced.insert((
                table.clone(),
                legacy_meta::IdentKey::new_as(name, NameKind::Column),
            ));
        }
        let dedup_key = (
            table_ref.or_else(|| function.cloned()),
            qualifier,
            written.key(),
        );
        if !seen.insert(dedup_key) {
            continue;
        }

        let column = ColumnRef::minimal(
            column_name(
                &ColumnName::Written(written.text().into_owned()),
                ColumnNaming::WrittenAt(*span),
            ),
            public_table,
        );
        out.push(crate::facts::query::ColumnReferenceEvent {
            column,
            in_catalog,
            is_ambiguous,
            source_span: Some(*span),
        });
    }

    for (target, cid, name, in_catalog) in declared_written {
        let Some(binding) = bindings.get(cid) else {
            continue;
        };
        let (ColumnOrigin::Computed { expr_span, .. } | ColumnOrigin::Merged { expr_span, .. }) =
            &binding.origin
        else {
            continue;
        };
        if !referenced.insert((target.clone(), name)) {
            continue;
        }
        let column = ColumnRef::minimal(
            column_name(&binding.display_name, ColumnNaming::WrittenAt(*expr_span)),
            Some(project_metadata_table_ref(target, None)),
        );
        out.push(crate::facts::query::ColumnReferenceEvent {
            column,
            in_catalog,
            is_ambiguous: false,
            source_span: Some(*expr_span),
        });
    }

    out
}

/// A row pattern written canonically: symbols as written, one space
/// between concatenated parts, `|` between alternatives in parentheses.
pub(super) fn pattern_text(
    pattern: &crate::ir::plan::PatternExpr,
    symbols: &crate::ir::plan::SymbolTable,
) -> String {
    use crate::ir::plan::{PatternAnchor, PatternExpr, PatternQuantKind};
    let joined = |parts: &[PatternExpr], separator: &str| {
        parts
            .iter()
            .map(|part| pattern_text(part, symbols))
            .collect::<Vec<_>>()
            .join(separator)
    };
    match pattern {
        PatternExpr::Symbol(id) => usize::try_from(id.0)
            .ok()
            .and_then(|at| symbols.entries.get(at))
            .map_or_else(String::new, |symbol| symbol.display.clone()),
        PatternExpr::Anchor(PatternAnchor::Start) => "^".to_string(),
        PatternExpr::Anchor(PatternAnchor::End) => "$".to_string(),
        PatternExpr::Concat(parts) => joined(parts, " "),
        PatternExpr::Alternation(arms) => format!("({})", joined(arms, " | ")),
        PatternExpr::Quantified {
            inner,
            kind,
            greedy,
        } => {
            let inner_text = match inner.as_ref() {
                PatternExpr::Concat(_) => format!("({})", pattern_text(inner, symbols)),
                PatternExpr::Symbol(_)
                | PatternExpr::Anchor(_)
                | PatternExpr::Alternation(_)
                | PatternExpr::Quantified { .. }
                | PatternExpr::Permute(_)
                | PatternExpr::Exclude(_)
                | PatternExpr::Empty => pattern_text(inner, symbols),
            };
            let quantifier = match kind {
                PatternQuantKind::ZeroOrOne => "?".to_string(),
                PatternQuantKind::ZeroOrMore => "*".to_string(),
                PatternQuantKind::OneOrMore => "+".to_string(),
                PatternQuantKind::Exact(n) => format!("{{{n}}}"),
                PatternQuantKind::AtLeast(n) => format!("{{{n},}}"),
                PatternQuantKind::AtMost(m) => format!("{{,{m}}}"),
                PatternQuantKind::Range(n, m) => format!("{{{n},{m}}}"),
            };
            let reluctant = if *greedy { "" } else { "?" };
            format!("{inner_text}{quantifier}{reluctant}")
        }
        PatternExpr::Permute(parts) => format!("PERMUTE({})", joined(parts, ", ")),
        PatternExpr::Exclude(inner) => format!("{{- {} -}}", pattern_text(inner, symbols)),
        PatternExpr::Empty => String::new(),
    }
}

/// The user's function `function`, as the source of a column.
pub(super) fn source_function_ref(function: &legacy_meta::TableRef) -> PublicTableRef {
    project_metadata_table_ref(function, None).named_as(NameKind::Routine)
}

pub fn project_metadata_table_ref(t: &legacy_meta::TableRef, span: Option<Span>) -> PublicTableRef {
    // A location written as a string is a value: a report masks each
    // secret it holds.
    let written = match t.unknown {
        Some(legacy_meta::UnknownName::Location) => crate::facts::identity::TextOrigin::Value,
        Some(
            legacy_meta::UnknownName::AtRunTime
            | legacy_meta::UnknownName::SessionParts(_)
            | legacy_meta::UnknownName::FilePath
            | legacy_meta::UnknownName::Stage
            | legacy_meta::UnknownName::TableStage
            | legacy_meta::UnknownName::UserStage
            | legacy_meta::UnknownName::StatementResult { .. }
            | legacy_meta::UnknownName::RemoteQuery,
        )
        | None => crate::facts::identity::TextOrigin::Name,
    };
    let origin = span
        .or(t.span)
        .map_or(crate::facts::identity::TextOrigin::Plain, written);
    match &t.unknown {
        Some(legacy_meta::UnknownName::AtRunTime) => PublicTableRef::named_when_run(
            PublicIdentName::plain_as(&t.name, crate::dialect::NameKind::Relation),
            origin,
        ),
        Some(
            legacy_meta::UnknownName::SessionParts(_)
            | legacy_meta::UnknownName::FilePath
            | legacy_meta::UnknownName::Stage
            | legacy_meta::UnknownName::TableStage
            | legacy_meta::UnknownName::UserStage
            | legacy_meta::UnknownName::Location
            | legacy_meta::UnknownName::StatementResult { .. }
            | legacy_meta::UnknownName::RemoteQuery,
        )
        | None => {
            let mut table = PublicTableRef::new(
                PublicIdentName::plain_as(&t.name, crate::dialect::NameKind::Relation),
                t.schema
                    .as_ref()
                    .map(|s| PublicIdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                t.db.as_ref()
                    .map(|s| PublicIdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                origin,
            )
            .with_server(
                t.server
                    .as_ref()
                    .map(|s| PublicIdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            );
            table.unknown = t
                .unknown
                .as_ref()
                .map(crate::facts::identity::UnknownTable::of);
            table
        }
    }
}

pub(super) fn project_join_kind(ir: IrJoinKind, lateral: bool, natural: bool) -> PublicJoinKind {
    if lateral {
        return PublicJoinKind::Lateral;
    }
    if natural {
        return match ir {
            IrJoinKind::Inner => PublicJoinKind::NaturalInner,
            IrJoinKind::LeftOuter => PublicJoinKind::NaturalLeft,
            IrJoinKind::RightOuter => PublicJoinKind::NaturalRight,
            IrJoinKind::FullOuter => PublicJoinKind::NaturalFullOuter,
            // `NATURAL` does not pair with `CROSS` / `ASOF` / `SEMI` /
            // `ANTI` in any dialect; if the parser somehow surfaces it,
            // fall back to the non-natural projection rather than
            // inventing a public variant.
            IrJoinKind::Cross => PublicJoinKind::Cross,
            IrJoinKind::Asof => PublicJoinKind::AsOf,
            IrJoinKind::LeftSemi | IrJoinKind::RightSemi => PublicJoinKind::Semi,
            IrJoinKind::LeftAnti | IrJoinKind::RightAnti => PublicJoinKind::Anti,
        };
    }
    match ir {
        IrJoinKind::Inner => PublicJoinKind::Inner,
        IrJoinKind::LeftOuter => PublicJoinKind::Left,
        IrJoinKind::RightOuter => PublicJoinKind::Right,
        IrJoinKind::FullOuter => PublicJoinKind::FullOuter,
        IrJoinKind::Cross => PublicJoinKind::Cross,
        IrJoinKind::Asof => PublicJoinKind::AsOf,
        // The IR distinguishes left/right semi-anti for taint/lineage
        // direction. The public surface collapses to a single Semi/Anti
        // because rule predicates care about the join family, not the
        // projection side.
        IrJoinKind::LeftSemi | IrJoinKind::RightSemi => PublicJoinKind::Semi,
        IrJoinKind::LeftAnti | IrJoinKind::RightAnti => PublicJoinKind::Anti,
    }
}

/// The public kind of a `MERGE` branch of the plan.
pub fn project_merge_branch_kind(
    ir: crate::ir::plan::MergeBranchKind,
) -> crate::facts::query::MergeBranchKind {
    use crate::facts::query::MergeBranchKind as Pub;
    use crate::ir::plan::MergeBranchKind as Ir;
    match ir {
        Ir::WhenMatched => Pub::WhenMatched,
        Ir::WhenNotMatched => Pub::WhenNotMatched,
        Ir::WhenNotMatchedBySource => Pub::WhenNotMatchedBySource,
    }
}

pub(super) fn project_set_op_kind(ir: IrSetOpKind) -> PublicSetOpKind {
    match ir {
        IrSetOpKind::UnionAll => PublicSetOpKind::UnionAll,
        IrSetOpKind::UnionDistinct => PublicSetOpKind::Union,
        IrSetOpKind::IntersectAll => PublicSetOpKind::IntersectAll,
        IrSetOpKind::IntersectDistinct => PublicSetOpKind::Intersect,
        IrSetOpKind::ExceptAll => PublicSetOpKind::ExceptAll,
        IrSetOpKind::ExceptDistinct => PublicSetOpKind::Except,
    }
    // `PublicSetOpKind::Minus` is reachable via dialect-specific MINUS
    // syntax; the IR folds it into `Except*` at lowering time, so the
    // public projection inherits that folding.
}

/// Public-typed variant of `crate::ir::derived_facts::principal_table` —
/// resolves a relational subtree to its single principal source
/// reference (right-recursive on joins for the `principal` heuristic): a
/// base table, a CTE, or a table function named by its function.
/// Returns `None` when no single source is identifiable (a function
/// source that is no call, set-ops with no first-input table, DML,
/// opaque fragments, …).
pub(super) fn principal_source<'a>(
    plan: &'a RelPlan,
    functions: &crate::ir::FunctionCatalog,
    sql: &str,
) -> Option<PrincipalSource<'a>> {
    match plan {
        RelPlan::Scan { table, span, .. } => Some(PrincipalSource {
            name: project_metadata_table_ref(table, Some(*span)),
            call: None,
            values: false,
        }),
        RelPlan::CteRef {
            name,
            name_span,
            span,
            ..
        } => Some(PrincipalSource {
            name: PublicTableRef::new(
                relation_name(sql, name, *name_span),
                None,
                None,
                crate::facts::identity::TextOrigin::Name(*span),
            ),
            call: None,
            values: false,
        }),
        RelPlan::ModelRef { model, span, .. } => {
            model.base_tables.first().map(|t| PrincipalSource {
                name: project_metadata_table_ref(t, Some(*span)),
                call: None,
                values: false,
            })
        }
        RelPlan::TableFunction { call, span, .. } => {
            call.called_function().map(|func| PrincipalSource {
                name: resolved_func_table_ref(func, functions, *span),
                call: Some(call),
                values: false,
            })
        }
        RelPlan::Join { right, .. } => principal_source(right, functions, sql),
        RelPlan::SetOp { inputs, .. } => inputs
            .first()
            .and_then(|p| principal_source(p, functions, sql)),
        RelPlan::Lockstep {
            functions: paired, ..
        } => paired
            .first()
            .and_then(|p| principal_source(p, functions, sql)),
        RelPlan::Project { input, .. }
        | RelPlan::Filter { input, .. }
        | RelPlan::Aggregate { input, .. }
        | RelPlan::Window { input, .. }
        | RelPlan::Sort { input, .. }
        | RelPlan::Limit { input, .. }
        | RelPlan::TableSample { input, .. }
        | RelPlan::Pivot { input, .. }
        | RelPlan::Unpivot { input, .. }
        | RelPlan::MatchRecognize { input, .. }
        | RelPlan::ConnectBy { input, .. }
        | RelPlan::Unnest { input, .. } => principal_source(input, functions, sql),
        // A `VALUES` list under an alias is named by it.
        RelPlan::DerivedTable {
            input,
            alias: Some(alias),
            ..
        } if matches!(input.as_ref(), RelPlan::Values { .. }) => Some(PrincipalSource {
            name: PublicTableRef::new(
                relation_name(sql, &alias.name, alias.span),
                None,
                None,
                crate::facts::identity::TextOrigin::Name(alias.span),
            ),
            call: None,
            values: true,
        }),
        RelPlan::DerivedTable { input, .. } => principal_source(input, functions, sql),
        // The one row a FROM-less SELECT reads writes no list.
        RelPlan::Values { columns, .. } if columns.is_empty() => None,
        RelPlan::Values { alias, span, .. } => Some(PrincipalSource {
            name: PublicTableRef::new(
                PublicIdentName::plain_as(
                    alias.as_ref().map_or("", |alias| alias.as_str()),
                    crate::dialect::NameKind::TableAlias,
                ),
                None,
                None,
                crate::facts::identity::TextOrigin::Name(*span),
            ),
            call: None,
            values: true,
        }),
        RelPlan::Explain { .. } => None,
        RelPlan::WithScope { body, .. } => principal_source(body, functions, sql),
        RelPlan::CreateAsQuery { body, .. } => body
            .as_deref()
            .and_then(|b| principal_source(b, functions, sql)),
        RelPlan::CreateTableForm { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::Opaque { .. } => None,
    }
}

/// A join operand's principal source: its published name, and the call
/// when the source is a table function.
pub(super) struct PrincipalSource<'a> {
    pub(super) name: PublicTableRef,
    call: Option<&'a ScalarExpr>,
    /// Rows a `VALUES` list writes.
    values: bool,
}

/// What a join's right operand reads its rows from: a call is
/// correlated when an argument (or an argument's subquery) reads a
/// column the left operand yields.
pub(super) fn join_right_source(
    right: &PrincipalSource<'_>,
    left: &RelPlan,
    bindings: &BindingTable,
) -> PublicJoinSource {
    if right.values {
        return PublicJoinSource::Values;
    }
    let Some(call) = right.call else {
        return PublicJoinSource::Table;
    };
    let mut reads = std::collections::HashSet::new();
    collect_reads(call, &mut reads);
    if reads.is_empty() {
        return PublicJoinSource::TableFunction;
    }
    let left_columns: std::collections::HashSet<ColumnId> =
        left.output_schema().into_iter().collect();
    let left_sources = crate::ir::correlation::source_nodes(left);
    let reads_left = reads.iter().any(|column| {
        left_columns.contains(column)
            || bindings
                .get(*column)
                .is_some_and(|binding| match &binding.origin {
                    crate::ir::column::ColumnOrigin::Table { table_node, .. } => {
                        left_sources.contains(table_node)
                    }
                    crate::ir::column::ColumnOrigin::Computed { producing_node, .. } => {
                        left_sources.contains(producing_node)
                    }
                    crate::ir::column::ColumnOrigin::Merged { .. }
                    | crate::ir::column::ColumnOrigin::SetOp { .. }
                    | crate::ir::column::ColumnOrigin::OuterRef { .. }
                    | crate::ir::column::ColumnOrigin::RecursiveRef { .. }
                    | crate::ir::column::ColumnOrigin::Unattributed { .. }
                    | crate::ir::column::ColumnOrigin::Variable { .. } => false,
                })
    });
    match reads_left {
        true => PublicJoinSource::CorrelatedTableFunction,
        false => PublicJoinSource::TableFunction,
    }
}

/// Add each column `expr` reads to `into`, with each column its subqueries
/// read of an enclosing query.
pub(super) fn collect_reads(expr: &ScalarExpr, into: &mut std::collections::HashSet<ColumnId>) {
    struct Reads<'s>(&'s mut std::collections::HashSet<ColumnId>);
    impl<'a> crate::ir::visitor::ScalarExprVisitor<'a> for Reads<'_> {
        fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
            if let ScalarExpr::Column { column, .. }
            | ScalarExpr::OuterRef { column, .. }
            | ScalarExpr::PatternVarRef { column, .. } = expr
            {
                self.0.insert(*column);
            }
            crate::ir::visitor::walk_scalar_expr_standalone(self, expr);
        }
        fn visit_scalar_subquery(&mut self, _plan: &'a RelPlan, correlates_with: &'a [ColumnId]) {
            self.0.extend(correlates_with.iter().copied());
        }
    }
    crate::ir::visitor::ScalarExprVisitor::visit_scalar_expr(&mut Reads(into), expr);
}

/// Add to `reads`, the columns a clause reads, what each of `computed`
/// whose output it reads reads, the later first, as an entry reads only
/// those before it.
pub(super) fn add_computed_reads(
    reads: &mut std::collections::HashSet<ColumnId>,
    computed: &[crate::ir::plan::ComputedItem],
) {
    for item in computed.iter().rev() {
        if reads.contains(&item.output) {
            collect_reads(&item.expr, reads);
        }
    }
}

/// Add to `reads`, the columns a clause reads, what each of `windows`, a
/// `Window`'s calls, and of `computed`, its computed items, whose output
/// it reads reads.
pub(super) fn add_window_reads(
    reads: &mut std::collections::HashSet<ColumnId>,
    windows: &[WindowCall],
    computed: &[crate::ir::plan::ComputedItem],
) {
    for call in windows {
        if reads.contains(&call.output) {
            for expr in call.args.iter().chain(&call.partition_by) {
                collect_reads(expr, reads);
            }
            for key in &call.order_by {
                collect_reads(&key.expr, reads);
            }
        }
    }
    add_computed_reads(reads, computed);
}

/// What a select list's `HAVING` and `QUALIFY` read, each with what the
/// windows and computed items it reads read for it.
#[derive(Default)]
pub(super) struct ClauseReads {
    pub(super) having: std::collections::HashSet<ColumnId>,
    pub(super) qualify: std::collections::HashSet<ColumnId>,
}

/// What a scope's select list reads.
#[derive(Default)]
pub(super) struct SelectReads {
    /// Each column it reads, and each its windows, aggregates and computed
    /// items read for it.
    pub(super) columns: std::collections::HashSet<ColumnId>,
    /// Its stars.
    pub(super) stars: Vec<StarCover>,
}

/// What a star of a select list ranges over.
pub(super) struct StarCover {
    /// The name that qualifies it (`f.*`); none for a bare star, which
    /// ranges over every source.
    pub(super) qualifier: Option<crate::context::node_metadata::IdentKey>,
    /// The sources whose columns it was expanded into items for: what it
    /// reads of them, the items read.
    pub(super) enumerated: Vec<crate::ast::NodeId>,
}

impl SelectReads {
    /// Add what `expr`, read for the list, reads.
    pub(super) fn add(&mut self, expr: &ScalarExpr) {
        collect_reads(expr, &mut self.columns);
    }

    /// Add what `expr` reads where the list reads `output`.
    pub(super) fn add_for(&mut self, output: ColumnId, expr: &ScalarExpr) {
        if self.columns.contains(&output) {
            self.add(expr);
        }
    }

    /// Add what each of `computed` that the list reads reads, the later
    /// first, as an entry reads only those before it.
    pub(super) fn add_computed(&mut self, computed: &[crate::ir::plan::ComputedItem]) {
        add_computed_reads(&mut self.columns, computed);
    }

    /// Whether the list reads a column of the table function source
    /// `node`, whose columns `columns` lists, aliased `alias`: one of them,
    /// or a star over the source that is not expanded into its columns.
    pub(super) fn reads_function(
        &self,
        columns: &[ColumnId],
        alias: Option<&crate::context::node_metadata::IdentKey>,
        node: crate::ast::NodeId,
    ) -> bool {
        let covers = |star: &StarCover| match &star.qualifier {
            None => true,
            Some(qualifier) => alias == Some(qualifier),
        };
        self.stars
            .iter()
            .any(|star| covers(star) && !star.enumerated.contains(&node))
            || columns.iter().any(|column| self.columns.contains(column))
    }
}

/// Walk a subtree to its principal base-table reference as a
/// [`crate::context::node_metadata::TableRef`], descending through
/// `RelPlan::CteRef` into the named binding's body via `cte_bindings`.
/// Used at JoinEvent construction to resolve `left_row_count` /
/// `right_row_count` for CTE-wrapped operands (the realistic dbt
/// shape — `WITH stg AS (...) ... CROSS JOIN stg`). Without this
/// descent the CteRef arm returned `None` and catalog-gated rules
/// (Q-JOIN-CROSS-CENH) silently FN'd on every realistic SQL composition.
pub(super) fn principal_scan_metadata_table_ref_with_ctes<'a>(
    plan: &'a RelPlan,
    cte_bindings: &[&'a crate::ir::plan::CteBinding],
) -> Option<&'a legacy_meta::TableRef> {
    match plan {
        RelPlan::Scan { table, .. } => Some(table),
        RelPlan::Join { right, .. } => {
            principal_scan_metadata_table_ref_with_ctes(right, cte_bindings)
        }
        RelPlan::SetOp { inputs, .. } => inputs
            .first()
            .and_then(|p| principal_scan_metadata_table_ref_with_ctes(p, cte_bindings)),
        RelPlan::Project { input, .. }
        | RelPlan::Filter { input, .. }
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
        | RelPlan::DerivedTable { input, .. } => {
            principal_scan_metadata_table_ref_with_ctes(input, cte_bindings)
        }
        RelPlan::Explain { .. } => None,
        RelPlan::WithScope { ctes, body, .. } => {
            // The body reaches this scope's CTEs beside those around it;
            // a reference resolves by its scope, so a CTE of an outer
            // name stays apart from the outer one.
            let in_scope: Vec<&'a crate::ir::plan::CteBinding> =
                cte_bindings.iter().copied().chain(ctes.iter()).collect();
            principal_scan_metadata_table_ref_with_ctes(body, &in_scope)
        }
        RelPlan::CreateAsQuery { body, .. } => body
            .as_deref()
            .and_then(|b| principal_scan_metadata_table_ref_with_ctes(b, cte_bindings)),
        RelPlan::ModelRef { model, .. } => model.base_tables.first(),
        RelPlan::CteRef { scope, .. } => {
            // Descend through the CTE's body so realistic
            // `WITH stg AS (...) ... CROSS JOIN stg` shapes can
            // resolve to the underlying base-table for catalog
            // row-count lookup. For recursive CTEs, use the anchor.
            // The binding is the one the reference was resolved to, by
            // its scope: a CTE of the same name in another scope is
            // another relation, and one whose body reads it would loop.
            let binding = cte_bindings.iter().find(|b| b.scope == *scope)?;
            let body = match &binding.body {
                crate::ir::plan::CteBody::NonRecursive(b) => b.as_ref(),
                crate::ir::plan::CteBody::Recursive { anchor, .. } => anchor.as_ref(),
            };
            principal_scan_metadata_table_ref_with_ctes(body, cte_bindings)
        }
        RelPlan::Values { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::Opaque { .. } => None,
    }
}

/// The table the statement `plan` makes and fills with rows: a `CREATE
/// TABLE … AS` query's, a dynamic table's (its query's rows), a streaming
/// table a change flow fills. `None` for every other statement, a view's
/// among them, whose query writes nothing.
pub(super) fn created_and_filled(
    plan: &RelPlan,
) -> Option<&crate::context::node_metadata::TableRef> {
    use crate::ir::plan::{CreateAsKind, CreateTableFormKind};
    match plan {
        RelPlan::CreateAsQuery { target, kind, .. } => match kind {
            CreateAsKind::Table { .. } | CreateAsKind::DynamicTable { .. } => Some(target),
            CreateAsKind::View { .. } => None,
        },
        RelPlan::CreateTableForm { target, kind, .. } => match kind {
            CreateTableFormKind::ChangeFlow => Some(target),
            CreateTableFormKind::Plain
            | CreateTableFormKind::Like
            | CreateTableFormKind::Clone
            | CreateTableFormKind::UsingTemplate
            | CreateTableFormKind::FromArchive
            | CreateTableFormKind::FromSnapshotSet => None,
        },
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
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
        | RelPlan::SetOp { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Delete { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::WithScope { .. }
        | RelPlan::Explain { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::Opaque { .. } => None,
    }
}

/// The table the rows the root DML statement of `plan` returns go into:
/// its `OUTPUT … INTO` target.
pub(super) fn output_into(plan: &RelPlan) -> Option<&crate::context::node_metadata::TableRef> {
    match plan {
        RelPlan::Insert { output, .. }
        | RelPlan::Update { output, .. }
        | RelPlan::Delete { output, .. }
        | RelPlan::Merge { output, .. } => output.as_ref()?.into_target.as_ref(),
        RelPlan::WithScope { body, .. } => output_into(body),
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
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
        | RelPlan::SetOp { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::Explain { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::Opaque { .. } => None,
    }
}

/// Determine the `TableAccessKind` for entries in
/// `QueryFacts.writes_table`, based on the root plan's DML shape.
/// `derived_facts.tables_written` is a flat set; the access kind is
/// uniform across entries because lowering attaches at most one
/// write-bearing root per statement.
pub(super) fn root_write_access_kind(plan: &RelPlan) -> TableAccessKind {
    match plan {
        RelPlan::Insert { .. } | RelPlan::MultiInsert { .. } => TableAccessKind::InsertedInto,
        RelPlan::Update { .. } => TableAccessKind::Updated,
        RelPlan::Delete { .. } => TableAccessKind::DeletedFrom,
        RelPlan::Merge { .. } => TableAccessKind::ReadAndWritten,
        RelPlan::WithScope { body, .. } => root_write_access_kind(body),
        RelPlan::CreateAsQuery { .. } | RelPlan::CreateTableForm { .. } => TableAccessKind::Written,
        // Non-DML root shapes: `tables_written` is empty for these per
        // the IR contract, so this fallback is unreachable in practice.
        // Falling to `Written` is a defensive choice if a future plan
        // shape introduces writes without one of the discriminated arms.
        // An `EXPLAIN` writes nothing itself.
        RelPlan::Explain { .. }
        | RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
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
        | RelPlan::SetOp { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::Opaque { .. } => TableAccessKind::Written,
    }
}

/// Extract the inner relational source from an `INSERT INTO t <source>`
/// shape. `Values` carries a `RelPlan::Values` that contributes nothing
/// to `tables_read` but is walked uniformly for shape-completeness.
/// `DefaultValues` and `FromClient` have no relational input.
pub(super) fn insert_source_plan(source: &crate::ir::plan::InsertSource) -> Option<&RelPlan> {
    use crate::ir::plan::InsertSource as I;
    match source {
        I::Query(plan) | I::Values(plan) => Some(plan),
        I::DefaultValues | I::FromClient => None,
    }
}

// ── Expression-projection helpers ──────────────────────────────────────────

/// The value of the literal `lit`.
pub fn literal_value(lit: &Lit) -> LiteralValue {
    match lit {
        Lit::Null => LiteralValue::Null,
        Lit::Default => LiteralValue::Default,
        Lit::Bool(b) => LiteralValue::Bool { value: *b },
        Lit::Integer(s) => match s.parse::<i64>() {
            Ok(n) => LiteralValue::Integer { value: n },
            Err(_) => LiteralValue::Other { repr: s.clone() },
        },
        Lit::Float(s) => match s.parse::<f64>() {
            Ok(n) => LiteralValue::Float { value: n },
            Err(_) => LiteralValue::Other { repr: s.clone() },
        },
        Lit::Str(s) => LiteralValue::String {
            value: crate::ir::span_extract::literal_value_or_text(s),
        },
        Lit::Interval { written, length } => match length {
            Some(length) => LiteralValue::Interval(*length),
            None => LiteralValue::Other {
                repr: written.trim().to_string(),
            },
        },
        Lit::Bytes { tag, value } => LiteralValue::Other {
            repr: format!("{}'{}'", tag, value),
        },
        Lit::Typed { type_name, value } => typed_literal_value(type_name, value),
        Lit::Variant(s) | Lit::Variable { written: s, .. } => {
            LiteralValue::Other { repr: s.clone() }
        }
    }
}

/// The value of the string `value` under the name of a type (`DATE '…'`): a
/// date, a time, or a timestamp whose offset is written; any other as
/// written.
fn typed_literal_value(type_name: &str, value: &str) -> LiteralValue {
    use crate::facts::literal::DataTypeKind;
    let text = crate::ir::span_extract::literal_value_or_text(value);
    let kind = written_type_kind(type_name);
    let read = if kind == Some(DataTypeKind::Date) {
        text.parse().ok().map(|value| LiteralValue::Date { value })
    } else if kind == Some(DataTypeKind::Time) {
        text.parse().ok().map(|value| LiteralValue::Time { value })
    } else if matches!(
        kind,
        Some(DataTypeKind::Timestamp | DataTypeKind::TimestampTz)
    ) {
        text.parse()
            .ok()
            .map(|value| LiteralValue::Timestamp { value })
    } else {
        None
    };
    read.unwrap_or_else(|| LiteralValue::Other {
        repr: format!("{type_name} {value}"),
    })
}

/// The value of the literal written `text`, as a predicate's constraint holds
/// it: a string, a number, a truth value, or any other as written.
pub fn written_literal_value(text: &str) -> LiteralValue {
    if let Some(value) = crate::ir::span_extract::string_literal_value(text) {
        return LiteralValue::String { value };
    }
    let text = text.trim();
    if let Ok(value) = text.parse::<i64>() {
        LiteralValue::Integer { value }
    } else if let Some(value) = crate::ir::constraint_types::decimal_value(text) {
        LiteralValue::Float { value }
    } else if text.eq_ignore_ascii_case("true") {
        LiteralValue::Bool { value: true }
    } else if text.eq_ignore_ascii_case("false") {
        LiteralValue::Bool { value: false }
    } else {
        LiteralValue::Other {
            repr: text.to_string(),
        }
    }
}

/// The public connective of an IR [`crate::ir::scalar::LogicalOp`].
pub(super) fn project_logical_op(
    op: crate::ir::scalar::LogicalOp,
) -> crate::facts::expr::LogicalChainOp {
    match op {
        crate::ir::scalar::LogicalOp::And => crate::facts::expr::LogicalChainOp::And,
        crate::ir::scalar::LogicalOp::Or => crate::facts::expr::LogicalChainOp::Or,
    }
}

/// The public [`BinaryOp`] of an IR binary operator. An operator with no
/// public variant is `Other`, by its spelling.
pub(super) fn project_bin_op_kind(op: crate::ir::scalar::BinOpKind) -> BinaryOp {
    use crate::ir::scalar::{BinOpKind, ComparisonOp};
    match op {
        BinOpKind::Add => BinaryOp::Add,
        BinOpKind::Sub => BinaryOp::Sub,
        BinOpKind::Mul => BinaryOp::Mul,
        BinOpKind::Div => BinaryOp::Div,
        BinOpKind::Mod => BinaryOp::Mod,
        BinOpKind::Cmp(ComparisonOp::Eq) => BinaryOp::Eq,
        BinOpKind::Cmp(ComparisonOp::NotEq) => BinaryOp::Neq,
        BinOpKind::Cmp(ComparisonOp::Lt) => BinaryOp::Lt,
        BinOpKind::Cmp(ComparisonOp::LtEq) => BinaryOp::Lte,
        BinOpKind::Cmp(ComparisonOp::Gt) => BinaryOp::Gt,
        BinOpKind::Cmp(ComparisonOp::GtEq) => BinaryOp::Gte,
        BinOpKind::IsDistinctFrom => BinaryOp::IsDistinctFrom,
        BinOpKind::IsNotDistinctFrom => BinaryOp::IsNotDistinctFrom,
        BinOpKind::And => BinaryOp::And,
        BinOpKind::Or | BinOpKind::LogicalOr => BinaryOp::Or,
        BinOpKind::Concat => BinaryOp::Concat,
        BinOpKind::ArrayContains => BinaryOp::ArrayContains,
        BinOpKind::ArrayOverlap => BinaryOp::ArrayOverlap,
        BinOpKind::JsonField => BinaryOp::JsonGet,
        BinOpKind::JsonFieldText => BinaryOp::JsonGetText,
        BinOpKind::Shl => BinaryOp::ShiftLeft,
        BinOpKind::Shr => BinaryOp::ShiftRight,
        BinOpKind::BitXor | BinOpKind::BitXorPg => BinaryOp::BitXor,
        BinOpKind::BitAnd => BinaryOp::BitAnd,
        BinOpKind::BitOr => BinaryOp::BitOr,
        BinOpKind::Exponent => BinaryOp::Pow,
        BinOpKind::RegexMatch => BinaryOp::MatchesRegex,
        BinOpKind::RegexMatchI => BinaryOp::MatchesRegexInsensitive,
        BinOpKind::RegexNotMatch => BinaryOp::NotMatchesRegex,
        BinOpKind::RegexNotMatchI => BinaryOp::NotMatchesRegexInsensitive,
        BinOpKind::IntDiv
        | BinOpKind::Xor
        | BinOpKind::AtTimeZone
        | BinOpKind::Distance
        | BinOpKind::ArrayContainedBy
        | BinOpKind::JsonPath
        | BinOpKind::JsonPathText
        | BinOpKind::JsonContains
        | BinOpKind::JsonExists
        | BinOpKind::QueryMatch
        | BinOpKind::JsonExistsAny
        | BinOpKind::JsonExistsAll
        | BinOpKind::StartsWith
        | BinOpKind::Overlaps
        | BinOpKind::SoundsLike
        | BinOpKind::MemberOf => BinaryOp::Other(PublicIdentName::plain_as(
            op.as_sql_str(),
            crate::dialect::NameKind::Column,
        )),
    }
}

/// Map an IR to the public
/// closed-enum [`UnaryOp`]. Closed-enum exhaustive; dialect-specific
/// unary operators with no public equivalent (`AT LOCAL`, `COLLATE`,
/// `PRIOR`, `**`, `~`, `|/`, `@`, `IS NOT TRUE`, `IS JSON`, …) return
/// `None` — caller falls back to `Expr::Opaque`.
pub(super) fn project_unary_op_kind(op: crate::ir::scalar::UnaryOpKind) -> Option<UnaryOp> {
    use crate::ir::scalar::{IsPredicate, UnaryOpKind};
    match op {
        UnaryOpKind::Not => Some(UnaryOp::Not),
        UnaryOpKind::Neg => Some(UnaryOp::Negate),
        UnaryOpKind::Plus => Some(UnaryOp::Plus),
        UnaryOpKind::IsNull => Some(UnaryOp::IsNull),
        UnaryOpKind::IsNotNull => Some(UnaryOp::IsNotNull),
        UnaryOpKind::Prior => Some(UnaryOp::Prior),
        UnaryOpKind::Is(IsPredicate::True) => Some(UnaryOp::IsTrue),
        UnaryOpKind::Is(IsPredicate::False) => Some(UnaryOp::IsFalse),
        UnaryOpKind::AtLocal
        | UnaryOpKind::Collate
        | UnaryOpKind::Spread
        | UnaryOpKind::BitwiseNot
        | UnaryOpKind::SquareRoot
        | UnaryOpKind::AbsoluteValue
        | UnaryOpKind::Is(
            IsPredicate::JsonValue
            | IsPredicate::JsonArray
            | IsPredicate::JsonObject
            | IsPredicate::JsonScalar
            | IsPredicate::NfcNormalized
            | IsPredicate::NfdNormalized
            | IsPredicate::NfkcNormalized
            | IsPredicate::NfkdNormalized,
        )
        | UnaryOpKind::IsNot(
            IsPredicate::True
            | IsPredicate::False
            | IsPredicate::JsonValue
            | IsPredicate::JsonArray
            | IsPredicate::JsonObject
            | IsPredicate::JsonScalar
            | IsPredicate::NfcNormalized
            | IsPredicate::NfdNormalized
            | IsPredicate::NfkcNormalized
            | IsPredicate::NfkdNormalized,
        ) => None,
    }
}

/// Project an IR to the public
/// [`PublicComparisonOp`]. Closed-enum, total: every IR variant has a
/// public counterpart by design — these two enums are kept in lock-step.
pub(super) fn project_comparison_op(op: crate::ir::scalar::ComparisonOp) -> PublicComparisonOp {
    use crate::ir::scalar::ComparisonOp;
    match op {
        ComparisonOp::Eq => PublicComparisonOp::Eq,
        ComparisonOp::NotEq => PublicComparisonOp::NotEq,
        ComparisonOp::Lt => PublicComparisonOp::Lt,
        ComparisonOp::LtEq => PublicComparisonOp::LtEq,
        ComparisonOp::Gt => PublicComparisonOp::Gt,
        ComparisonOp::GtEq => PublicComparisonOp::GtEq,
    }
}

/// The public [`SubqueryKind`] of a quantified comparison's subquery: the
/// in-subquery vs not-in-subquery distinction where the comparison is one
/// (`= ANY`, `NOT IN`, `<> ALL`), else a scalar subquery. The comparison's
/// published shape carries the full typed structure regardless.
pub(super) fn quantified_subquery_kind(
    op: crate::ir::scalar::ComparisonOp,
    quantifier: crate::ir::scalar::Quantifier,
    negated: bool,
) -> SubqueryKind {
    use crate::ir::scalar::{ComparisonOp, Quantifier};
    match (op, quantifier, negated) {
        (ComparisonOp::Eq, Quantifier::Any, false) => SubqueryKind::InSubquery,
        (ComparisonOp::Eq, Quantifier::Any, true)
        | (ComparisonOp::NotEq, Quantifier::All, false) => SubqueryKind::NotInSubquery,
        (
            ComparisonOp::NotEq
            | ComparisonOp::Lt
            | ComparisonOp::LtEq
            | ComparisonOp::Gt
            | ComparisonOp::GtEq,
            Quantifier::Any,
            false | true,
        ) => SubqueryKind::Any,
        (
            ComparisonOp::Eq
            | ComparisonOp::NotEq
            | ComparisonOp::Lt
            | ComparisonOp::LtEq
            | ComparisonOp::Gt
            | ComparisonOp::GtEq,
            Quantifier::All,
            false | true,
        ) => SubqueryKind::All,
    }
}

/// Project an IR to the public
/// [`PublicQuantifier`]. Closed-enum, total.
pub(super) fn project_quantifier(q: crate::ir::scalar::Quantifier) -> PublicQuantifier {
    use crate::ir::scalar::Quantifier;
    match q {
        Quantifier::Any => PublicQuantifier::Any,
        Quantifier::All => PublicQuantifier::All,
    }
}

/// Canonical name string for a [`ResolvedFunc`]. Resolved calls
/// consult the function catalog for the registered display name;
/// unresolved calls surface the raw source spelling verbatim.
pub(crate) fn resolved_func_canonical_name(
    func: &ResolvedFunc,
    catalog: &crate::ir::FunctionCatalog,
) -> String {
    match func {
        ResolvedFunc::Resolved { id, .. } => catalog
            .signature(*id)
            .map(|s| s.display_name.clone())
            .unwrap_or_else(|| func.display_hint()),
        ResolvedFunc::Unresolved { raw_name, .. } => raw_name.clone(),
    }
}

/// Stable structural signature for a [`ScalarExpr`]. Renders the IR
/// expression tree as a deterministic ASCII string that ignores
/// [`Span`] information and uses raw
/// values for column references — two expressions that bind to the
/// same source column produce the same signature regardless of
/// their position in the SQL text. Closed-enum exhaustive.
///
/// `Q-WIN-MULTIPART`.
pub(super) fn ir_scalar_signature(expr: &ScalarExpr) -> String {
    match expr {
        ScalarExpr::Column { column, .. } => format!("c{}", column.as_u32()),
        ScalarExpr::OuterRef { scope, column, .. } => {
            format!("o{}.{}", scope.0, column.as_u32())
        }
        ScalarExpr::Lit { value, .. } => {
            let mut s = String::from("l(");
            value.fingerprint_into(&mut s);
            s.push(')');
            s
        }
        ScalarExpr::BinOp {
            op, left, right, ..
        } => format!(
            "b({},{},{})",
            op,
            ir_scalar_signature(left),
            ir_scalar_signature(right)
        ),
        ScalarExpr::LogicalChain { op, operands, .. } => format!(
            "lc({},{})",
            op,
            operands
                .iter()
                .map(ir_scalar_signature)
                .collect::<Vec<_>>()
                .join(",")
        ),
        ScalarExpr::OperatorChain {
            operands,
            operators,
            ..
        } => {
            let mut s = String::from("oc(");
            for (k, operand) in operands.iter().enumerate() {
                if let Some(op) = k.checked_sub(1).and_then(|k| operators.get(k)) {
                    s.push_str(&format!(",{op},"));
                }
                s.push_str(&ir_scalar_signature(operand));
            }
            s.push(')');
            s
        }
        ScalarExpr::Like {
            kind,
            negated,
            expr,
            pattern,
            escape,
            ..
        } => format!(
            "like({},{},{},{},{})",
            kind,
            negated,
            ir_scalar_signature(expr),
            ir_scalar_signature(pattern),
            escape
                .as_deref()
                .map(ir_scalar_signature)
                .unwrap_or_default()
        ),
        ScalarExpr::UnaryOp { op, arg, .. } => {
            let mut s = String::from("u(");
            op.fingerprint_into(&mut s);
            s.push(',');
            s.push_str(&ir_scalar_signature(arg));
            s.push(')');
            s
        }
        ScalarExpr::Row { elements, .. } => format!(
            "row({})",
            elements
                .iter()
                .map(ir_scalar_signature)
                .collect::<Vec<_>>()
                .join(",")
        ),
        ScalarExpr::FuncCall {
            func,
            args,
            named_args,
            distinct,
            non_values,
            span: _,
        } => {
            let func_name = match func {
                ResolvedFunc::Resolved { id, .. } => format!("r{}", id),
                ResolvedFunc::Unresolved { raw_name, .. } => format!("u({})", raw_name),
            };
            let args_sig = args
                .iter()
                .map(ir_scalar_signature)
                .collect::<Vec<_>>()
                .join(",");
            let named_sig = named_args
                .iter()
                .map(|(k, v)| format!("{}={}", k.as_str(), ir_scalar_signature(v)))
                .collect::<Vec<_>>()
                .join(",");
            let mut non_values_sig = String::new();
            for value in non_values {
                non_values_sig.push(';');
                value.fingerprint_into(&mut non_values_sig);
            }
            format!(
                "f({},{},{},{},{})",
                func_name, distinct, args_sig, named_sig, non_values_sig
            )
        }
        ScalarExpr::Case {
            operand,
            branches,
            else_,
            ..
        } => {
            let op_sig = operand
                .as_ref()
                .map(|o| ir_scalar_signature(o))
                .unwrap_or_default();
            let br_sig = branches
                .iter()
                .map(|(c, r)| format!("{}=>{}", ir_scalar_signature(c), ir_scalar_signature(r)))
                .collect::<Vec<_>>()
                .join(";");
            let else_sig = else_
                .as_ref()
                .map(|e| ir_scalar_signature(e))
                .unwrap_or_default();
            format!("ca({},{},{})", op_sig, br_sig, else_sig)
        }
        ScalarExpr::Cast {
            expr,
            target_type,
            kind,
            span: _,
        } => {
            let mut s = String::from("cs(");
            s.push_str(&ir_scalar_signature(expr));
            s.push(',');
            target_type.fingerprint_into(&mut s);
            s.push(',');
            s.push(if kind.null_on_failure() { '1' } else { '0' });
            s.push(')');
            s
        }
        ScalarExpr::InList {
            expr,
            list,
            negated,
            ..
        } => format!(
            "il({},{},{})",
            ir_scalar_signature(expr),
            negated,
            list.iter()
                .map(ir_scalar_signature)
                .collect::<Vec<_>>()
                .join(",")
        ),
        ScalarExpr::Between {
            expr,
            low,
            high,
            negated,
            ..
        } => format!(
            "bt({},{},{},{})",
            ir_scalar_signature(expr),
            negated,
            ir_scalar_signature(low),
            ir_scalar_signature(high)
        ),
        ScalarExpr::Exists {
            correlates_with,
            negated,
            ..
        } => format!(
            "ex({},{:?})",
            negated,
            correlates_with
                .iter()
                .map(|c| c.as_u32())
                .collect::<Vec<_>>()
        ),
        ScalarExpr::ScalarSubquery {
            correlates_with, ..
        } => format!(
            "ss({:?})",
            correlates_with
                .iter()
                .map(|c| c.as_u32())
                .collect::<Vec<_>>()
        ),
        ScalarExpr::QuantifiedCmp {
            op,
            quantifier,
            negated,
            left,
            right,
            ..
        } => {
            let right_sig = match right {
                QuantifiedRhs::List(items) => format!(
                    "L({})",
                    items
                        .iter()
                        .map(ir_scalar_signature)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                QuantifiedRhs::Array(array) => format!("A({})", ir_scalar_signature(array)),
                QuantifiedRhs::Subquery(_, correlates_with) => format!(
                    "S({:?})",
                    correlates_with
                        .iter()
                        .map(|c| c.as_u32())
                        .collect::<Vec<_>>()
                ),
            };
            let mut s = String::from("q(");
            op.fingerprint_into(&mut s);
            s.push(',');
            quantifier.fingerprint_into(&mut s);
            s.push(',');
            s.push(if *negated { '1' } else { '0' });
            s.push(',');
            s.push_str(&ir_scalar_signature(left));
            s.push(',');
            s.push_str(&right_sig);
            s.push(')');
            s
        }
        ScalarExpr::RowCmp {
            op,
            quantifier,
            negated,
            left,
            correlates_with,
            ..
        } => {
            let mut s = String::from("rc(");
            op.fingerprint_into(&mut s);
            s.push(',');
            match quantifier {
                Some(quantifier) => quantifier.fingerprint_into(&mut s),
                None => s.push('-'),
            }
            s.push(',');
            s.push(if *negated { '1' } else { '0' });
            s.push_str(",[");
            for (i, element) in left.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&ir_scalar_signature(element));
            }
            s.push_str("],");
            s.push_str(&format!(
                "S({:?})",
                correlates_with
                    .iter()
                    .map(|c| c.as_u32())
                    .collect::<Vec<_>>()
            ));
            s.push(')');
            s
        }
        ScalarExpr::WindowFn { call, .. } => {
            let func_name = match &call.func {
                ResolvedFunc::Resolved { id, .. } => format!("r{}", id),
                ResolvedFunc::Unresolved { raw_name, .. } => format!("u({})", raw_name),
            };
            format!("wf({})", func_name)
        }
        ScalarExpr::FieldAccess { base, path, .. } => {
            let mut s = String::from("fa(");
            s.push_str(&ir_scalar_signature(base));
            s.push_str(",[");
            for (i, step) in path.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                field_step_signature_into(step, &mut s);
            }
            s.push_str("])");
            s
        }
        ScalarExpr::Lambda { params, body, .. } => format!(
            "la({:?},{})",
            params.iter().map(|p| p.id.as_u32()).collect::<Vec<_>>(),
            ir_scalar_signature(body)
        ),
        ScalarExpr::PatternVarRef { symbol, column, .. } => {
            let mut s = String::from("pv(");
            symbol.fingerprint_into(&mut s);
            s.push(',');
            s.push_str(&column.as_u32().to_string());
            s.push(')');
            s
        }
        ScalarExpr::Opaque { reason, .. } => format!("op({})", reason.tag()),
    }
}

/// Stable signature for one [`FieldStep`]. `IndexExpr` recurses
/// through [`ir_scalar_signature`] so distinct dynamic-index
/// expressions stay distinguishable.
pub(super) fn field_step_signature_into(step: &FieldStep, out: &mut String) {
    match step {
        FieldStep::Field(name) => {
            out.push_str("f:");
            out.push_str(name);
        }
        FieldStep::Index(i) => {
            out.push_str("i:");
            out.push_str(&i.to_string());
        }
        FieldStep::IndexExpr(expr) => {
            out.push_str("x:");
            out.push_str(&ir_scalar_signature(expr));
        }
        FieldStep::Slice { lower, upper } => {
            out.push_str("s:");
            for bound in [lower, upper] {
                if let Some(bound) = bound {
                    out.push_str(&ir_scalar_signature(bound));
                }
                out.push(':');
            }
        }
    }
}

/// The name of the function `func` calls, as the call writes it in `source`.
/// It is compared by the function catalog's name for it, which it also shows
/// where the call writes another (`{fn UCASE(x)}` calls `UPPER`).
pub fn called_function_name(
    func: &ResolvedFunc,
    catalog: &crate::ir::FunctionCatalog,
    source: &str,
) -> PublicIdentName {
    let named = PublicIdentName::plain_as(
        resolved_func_canonical_name(func, catalog),
        crate::dialect::NameKind::Routine,
    );
    let written = span_slice(func.span(), source).trim();
    match func {
        ResolvedFunc::Resolved { id, .. } if catalog.lookup(written) == Some(*id) => {
            PublicIdentName::from_parts(written, named.normalized, TextOrigin::Plain)
        }
        ResolvedFunc::Resolved { .. } | ResolvedFunc::Unresolved { .. } => named,
    }
}

/// The name `func` is called by ([`called_function_name`]), and the schema it
/// is qualified by (`sales.fn` is schema `sales`, name `fn`).
pub(super) fn resolved_func_name_and_schema(
    func: &ResolvedFunc,
    catalog: &crate::ir::FunctionCatalog,
    source: &str,
) -> (PublicIdentName, Option<PublicIdentName>) {
    let called = called_function_name(func, catalog, source);
    let parts = crate::ir::lower_ddl::split_qualified(&called.raw);
    let routine = |part: &str| PublicIdentName::plain_as(part, crate::dialect::NameKind::Routine);
    match parts.as_slice() {
        [.., schema, name] => (routine(name.as_str()), Some(routine(schema.as_str()))),
        [_] | [] => (called, None),
    }
}

/// The function `func` calls as a relation is named: each dotted part of
/// its name a part of the reference (`dbo.fn` is schema `dbo`, name `fn`).
pub(super) fn resolved_func_table_ref(
    func: &ResolvedFunc,
    catalog: &crate::ir::FunctionCatalog,
    span: Span,
) -> PublicTableRef {
    let written = resolved_func_canonical_name(func, catalog);
    let parts = crate::ir::lower_ddl::split_qualified(&written);
    let mut qualifiers = parts.iter().rev();
    let name = qualifiers.next().map_or_else(
        || PublicIdentName::plain_as(written.as_str(), crate::dialect::NameKind::Relation),
        |part| PublicIdentName::plain_as(part.as_str(), crate::dialect::NameKind::Relation),
    );
    let schema = qualifiers
        .next()
        .map(|part| PublicIdentName::plain_as(part.as_str(), crate::dialect::NameKind::Relation));
    let database = qualifiers
        .next()
        .map(|part| PublicIdentName::plain_as(part.as_str(), crate::dialect::NameKind::Relation));
    let server = qualifiers
        .next()
        .map(|part| PublicIdentName::plain_as(part.as_str(), crate::dialect::NameKind::Relation));
    PublicTableRef::new(
        name,
        schema,
        database,
        crate::facts::identity::TextOrigin::Name(span),
    )
    .with_server(server)
}

/// Catalog-derived classification of a function call: `(is_temporal,
/// is_deterministic, is_aggregate, is_window)`. All `false` for an
/// unresolved call — there is no catalog entry to flag — matching the
/// `catalog_resolved = false` companion. Custom rules predicating on
/// these flags should pair them with `catalog_resolved: true`.
pub(super) fn classify_resolved_func(
    func: &ResolvedFunc,
    catalog: &crate::ir::FunctionCatalog,
) -> (bool, bool, bool, bool) {
    match func {
        ResolvedFunc::Resolved { id, .. } => {
            let sig = catalog.signature(*id);
            let is_temporal = sig.map(|s| s.is_temporal).unwrap_or(false);
            let is_deterministic = sig
                .map(|s| {
                    matches!(
                        s.determinism,
                        crate::ir::catalog::Determinism::Deterministic
                    )
                })
                .unwrap_or(false);
            (
                is_temporal,
                is_deterministic,
                catalog.is_aggregate_shape(*id),
                catalog.is_window_shape(*id),
            )
        }
        ResolvedFunc::Unresolved { .. } => (false, false, false, false),
    }
}

/// The public reason an opaque expression is shown with.
pub(super) fn classify_ir_opaque_reason(
    reason: &crate::ir::scalar::OpaqueScalarReason,
) -> OpaqueExprReason {
    use crate::ir::scalar::OpaqueScalarReason;
    use crate::ir::LowerErrorKind;
    match reason {
        OpaqueScalarReason::GroupByPosition | OpaqueScalarReason::NameAtRunTime => {
            OpaqueExprReason::UnresolvedReference
        }
        OpaqueScalarReason::GraphPath => OpaqueExprReason::DialectSpecificFunction,
        OpaqueScalarReason::CursorPosition => OpaqueExprReason::ProceduralReference,
        OpaqueScalarReason::Lowering(LowerErrorKind::Opaque(reason)) => match reason {
            crate::ir::strict::OpaqueReason::UnresolvedJinja { .. } => {
                OpaqueExprReason::JinjaTemplate
            }
            crate::ir::strict::OpaqueReason::UnknownFunction { .. }
            | crate::ir::strict::OpaqueReason::NonSelectTopLevel
            | crate::ir::strict::OpaqueReason::CatalogMissing { .. }
            | crate::ir::strict::OpaqueReason::ExpressionTooDeep { .. }
            | crate::ir::strict::OpaqueReason::ExpressionTooLarge { .. }
            | crate::ir::strict::OpaqueReason::NestingTooDeep { .. } => {
                OpaqueExprReason::UnparsedFragment
            }
        },
        OpaqueScalarReason::ParseError
        | OpaqueScalarReason::UnparsedArgument
        | OpaqueScalarReason::StarInScalarPosition
        | OpaqueScalarReason::MultiInsertWhen
        | OpaqueScalarReason::QuantifierWithoutComparison
        | OpaqueScalarReason::NotCarried
        | OpaqueScalarReason::Lowering(LowerErrorKind::InvalidInput(_))
        | OpaqueScalarReason::Lowering(LowerErrorKind::ParseUpstream) => {
            OpaqueExprReason::UnparsedFragment
        }
    }
}

/// `scope`, a scope of a subquery's own facts, as a scope of the statement
/// holding the subquery: each scope id it holds moved up by `offset`.
pub(super) fn scope_moved(scope: &ScopeFacts, offset: u32) -> ScopeFacts {
    let ScopeFacts {
        scope_id,
        kind,
        mut tables,
        joins,
        mut where_predicates,
        mut join_predicates,
        mut having_predicates,
        mut predicates,
        projections,
        group_by,
        grouping_sets,
        pivots,
        unpivots,
        match_recognize,
        select_as,
        locking,
        result_format,
        partitioning,
        modifiers,
        privacy,
        connect_by,
        order_by,
        limit,
        qualify,
        mut aggregates,
        window_functions,
        set_operations,
        star_projections,
        mut scalar_subqueries,
        table_functions,
        has_distinct,
        has_multiple_partition_schemes,
        has_high_cardinality_group_by,
        high_cardinality_group_by_columns,
        source_span,
    } = scope.clone();
    let moved = |id: ScopeIdentity| ScopeIdentity(id.0 + offset);
    for event in &mut tables {
        event.scope_id = moved(event.scope_id);
    }
    for event in where_predicates.iter_mut().chain(&mut having_predicates) {
        event.scope_id = moved(event.scope_id);
    }
    for event in &mut join_predicates {
        event.scope_id = moved(event.scope_id);
    }
    for event in &mut predicates {
        event.scope_id = moved(event.scope_id);
    }
    for event in &mut aggregates {
        event.scope_id = moved(event.scope_id);
    }
    for event in &mut scalar_subqueries {
        event.scope_id = moved(event.scope_id);
    }
    ScopeFacts {
        scope_id: moved(scope_id),
        kind,
        tables,
        joins,
        where_predicates,
        join_predicates,
        having_predicates,
        predicates,
        projections,
        group_by,
        grouping_sets,
        pivots,
        unpivots,
        match_recognize,
        select_as,
        locking,
        result_format,
        partitioning,
        modifiers,
        privacy,
        connect_by,
        order_by,
        limit,
        qualify,
        aggregates,
        window_functions,
        set_operations,
        star_projections,
        scalar_subqueries,
        table_functions,
        has_distinct,
        has_multiple_partition_schemes,
        has_high_cardinality_group_by,
        high_cardinality_group_by_columns,
        source_span,
    }
}

/// Whether `plan`, at any depth, reads the CTE bound at `scope`.
pub(super) fn reads_binding(plan: &RelPlan, scope: crate::ir::ScopeId) -> bool {
    struct Reads {
        scope: crate::ir::ScopeId,
        found: bool,
    }
    impl<'a> crate::ir::visitor::RelPlanVisitor<'a> for Reads {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            if let RelPlan::CteRef { scope, .. } = plan {
                self.found |= *scope == self.scope;
            }
            if !self.found {
                crate::ir::visitor::walk_rel_plan(self, plan);
            }
        }
    }
    let mut reads = Reads {
        scope,
        found: false,
    };
    crate::ir::visitor::RelPlanVisitor::visit_rel_plan(&mut reads, plan);
    reads.found
}

/// Classify a top-level projection-item expression to a public
/// `ProjectionKind`. A read of an aggregate or window call's output, the
/// block's calls `synthesized` lists, is that call; another bare column
/// read is `Column`; everything else is `Expression`.
pub(super) fn classify_projection_expr(
    expr: &ScalarExpr,
    synthesized: &crate::ir::derived_facts::Synthesized<'_>,
) -> ProjectionKind {
    match expr {
        ScalarExpr::Column { column, .. } if synthesized.aggregate_outputs.contains(column) => {
            ProjectionKind::Aggregate
        }
        ScalarExpr::Column { column, .. } if synthesized.window_outputs.contains(column) => {
            ProjectionKind::Window
        }
        ScalarExpr::Column { .. } | ScalarExpr::OuterRef { .. } => ProjectionKind::Column,
        ScalarExpr::WindowFn { .. } => ProjectionKind::Window,
        ScalarExpr::FuncCall { .. } => {
            // Without a catalog query we cannot reliably classify a
            // FuncCall as aggregate vs. scalar; default to Expression
            // and let downstream rules use the funcCall.is_aggregate
            // flag (deferred to catalog wiring) for finer matching.
            ProjectionKind::Expression
        }
        _ => ProjectionKind::Expression,
    }
}

/// Map a resolved function to its public `AggregateFunction` discriminator.
/// Catalog-aware classification (count, sum, avg, etc.) requires the
/// function catalog; without it we route through the raw name.
///
/// The `arg_count` argument lets the projection distinguish
/// `COUNT(*)` (lowers to zero positional args in the IR) from
/// `COUNT(expr)` (one arg). The public `AggregateFunction` enum has
/// dedicated `CountStar` and `Count` variants for exactly that
/// reason; without this discriminator the rule corpus cannot
/// predicate against pure-row-count shapes.
pub(super) fn aggregate_function_for(
    func: &ResolvedFunc,
    distinct: bool,
    arg_count: usize,
    catalog: &crate::ir::FunctionCatalog,
) -> AggregateFunction {
    let name = resolved_func_canonical_name(func, catalog).to_ascii_uppercase();
    match (name.as_str(), distinct, arg_count) {
        ("COUNT", true, _) => AggregateFunction::CountDistinct,
        ("COUNT", false, 0) => AggregateFunction::CountStar,
        ("COUNT", false, _) => AggregateFunction::Count,
        ("SUM", _, _) => AggregateFunction::Sum,
        ("AVG", _, _) => AggregateFunction::Avg,
        ("MIN", _, _) => AggregateFunction::Min,
        ("MAX", _, _) => AggregateFunction::Max,
        ("STDDEV_POP" | "STDDEV", _, _) => AggregateFunction::StddevPop,
        ("STDDEV_SAMP", _, _) => AggregateFunction::StddevSamp,
        ("VAR_POP", _, _) => AggregateFunction::VarPop,
        ("VAR_SAMP" | "VARIANCE", _, _) => AggregateFunction::VarSamp,
        ("ARRAY_AGG", _, _) => AggregateFunction::ArrayAgg,
        ("STRING_AGG", _, _) => AggregateFunction::StringAgg,
        ("LISTAGG", _, _) => AggregateFunction::ListAgg,
        ("BOOL_AND" | "BOOLAND_AGG", _, _) => AggregateFunction::BoolAnd,
        ("BOOL_OR" | "BOOLOR_AGG", _, _) => AggregateFunction::BoolOr,
        ("JSON_AGG" | "JSON_ARRAYAGG", _, _) => AggregateFunction::JsonAgg,
        ("JSON_OBJECTAGG" | "JSON_OBJECT_AGG", _, _) => AggregateFunction::JsonObjectAgg,
        ("PERCENTILE_CONT", _, _) => AggregateFunction::PercentileCont,
        ("PERCENTILE_DISC", _, _) => AggregateFunction::PercentileDisc,
        ("MEDIAN", _, _) => AggregateFunction::Median,
        ("MODE", _, _) => AggregateFunction::Mode,
        ("BIT_AND" | "BITAND_AGG", _, _) => AggregateFunction::BitAnd,
        ("BIT_OR" | "BITOR_AGG", _, _) => AggregateFunction::BitOr,
        ("BIT_XOR" | "BITXOR_AGG", _, _) => AggregateFunction::BitXor,
        _ => AggregateFunction::Other(PublicIdentName::plain_as(
            &name,
            crate::dialect::NameKind::Routine,
        )),
    }
}

/// Map a resolved function to its public `WindowFunctionName`. Windowed
/// aggregates collapse into `Aggregate(...)`; named window functions
/// (ROW_NUMBER, RANK, …) get their dedicated variants.
pub(super) fn window_function_for(
    func: &ResolvedFunc,
    arg_count: usize,
    catalog: &crate::ir::FunctionCatalog,
) -> WindowFunctionName {
    let name = resolved_func_canonical_name(func, catalog).to_ascii_uppercase();
    match name.as_str() {
        "ROW_NUMBER" => WindowFunctionName::RowNumber,
        "RANK" => WindowFunctionName::Rank,
        "DENSE_RANK" => WindowFunctionName::DenseRank,
        "PERCENT_RANK" => WindowFunctionName::PercentRank,
        "CUME_DIST" => WindowFunctionName::CumeDist,
        "NTILE" => WindowFunctionName::Ntile,
        "LAG" => WindowFunctionName::Lag,
        "LEAD" => WindowFunctionName::Lead,
        "FIRST_VALUE" => WindowFunctionName::FirstValue,
        "LAST_VALUE" => WindowFunctionName::LastValue,
        "NTH_VALUE" => WindowFunctionName::NthValue,
        // Aggregate-as-window: route through the aggregate
        // classification for COUNT / SUM / etc. to preserve typed
        // matching on the inner discriminator (including the
        // `CountStar` vs `Count` discriminator via `arg_count`).
        "COUNT" | "SUM" | "AVG" | "MIN" | "MAX" | "STDDEV_POP" | "STDDEV" | "STDDEV_SAMP"
        | "VAR_POP" | "VAR_SAMP" | "VARIANCE" | "ARRAY_AGG" | "STRING_AGG" | "LISTAGG"
        | "BOOL_AND" | "BOOLAND_AGG" | "BOOL_OR" | "BOOLOR_AGG" | "JSON_AGG" | "JSON_ARRAYAGG"
        | "JSON_OBJECTAGG" | "JSON_OBJECT_AGG" | "PERCENTILE_CONT" | "PERCENTILE_DISC"
        | "MEDIAN" | "MODE" | "BIT_AND" | "BIT_OR" | "BIT_XOR" | "BITAND_AGG" | "BITOR_AGG"
        | "BITXOR_AGG" => {
            WindowFunctionName::Aggregate(aggregate_function_for(func, false, arg_count, catalog))
        }
        _ => WindowFunctionName::Other(PublicIdentName::plain_as(
            &name,
            crate::dialect::NameKind::Routine,
        )),
    }
}

/// Heuristic: does an `ON` predicate contain a column-vs-literal
/// comparison (a "filter predicate" rather than a "table tie")?
pub(super) fn predicate_filters_join(expr: &ScalarExpr) -> bool {
    match expr {
        ScalarExpr::BinOp {
            op, left, right, ..
        } => {
            let op_upper = op.as_sql_str();
            // AND-chains: descend; OR is not.
            if op_upper == "AND" {
                return predicate_filters_join(left) || predicate_filters_join(right);
            }
            // Comparison set: =, <>, <, <=, >, >=.
            let is_cmp = matches!(op_upper, "=" | "<>" | "<" | "<=" | ">" | ">=");
            if !is_cmp {
                return false;
            }
            let is_col = |e: &ScalarExpr| matches!(e, ScalarExpr::Column { .. });
            let is_lit = |e: &ScalarExpr| matches!(e, ScalarExpr::Lit { .. });
            (is_col(left) && is_lit(right)) || (is_lit(left) && is_col(right))
        }
        _ => false,
    }
}

// ── T-SQL table hints — public projection ──

/// Fold the IR `RelPlan` tree, collecting every T-SQL table hint
/// (`RelPlan::Scan.modifier.table_hints` and the `target_hints` of
/// `Insert`, `Update`, `Delete` and `Merge`)
/// into a flat list of public [`crate::facts::query::TableHintFact`].
///
/// Single projection point at the facts boundary. The IR-internal
/// [`crate::ir::plan::ScanTableHintKind`] (22 variants) collapses to the
/// curated public [`crate::facts::query::MssqlTableHintKind`] (6 arms) here.
/// Every MySQL index hint on a table `plan` reads, at any depth.
pub(super) fn project_index_hints(plan: &RelPlan) -> Vec<crate::facts::query::IndexHintFact> {
    use crate::facts::query::{IndexHintFact, IndexHintKind, IndexHintScope};
    use crate::ir::visitor::{walk_rel_plan, RelPlanVisitor};
    struct Collector {
        hits: Vec<IndexHintFact>,
    }
    impl<'a> RelPlanVisitor<'a> for Collector {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            if let RelPlan::Scan {
                table, modifier, ..
            } = plan
            {
                for hint in &modifier.index_hints {
                    self.hits.push(IndexHintFact {
                        kind: match hint.kind {
                            crate::ir::plan::IndexHintKind::Use => IndexHintKind::Use,
                            crate::ir::plan::IndexHintKind::Force => IndexHintKind::Force,
                            crate::ir::plan::IndexHintKind::Ignore => IndexHintKind::Ignore,
                        },
                        scope: hint.scope.map(|scope| match scope {
                            crate::ir::plan::IndexHintScope::Join => IndexHintScope::Join,
                            crate::ir::plan::IndexHintScope::OrderBy => IndexHintScope::OrderBy,
                            crate::ir::plan::IndexHintScope::GroupBy => IndexHintScope::GroupBy,
                        }),
                        indexes: hint
                            .indexes
                            .iter()
                            .map(|(raw, at)| {
                                PublicIdentName::written_as(
                                    raw.as_str(),
                                    *at,
                                    crate::dialect::NameKind::Object,
                                )
                            })
                            .collect(),
                        table: project_metadata_table_ref(
                            table,
                            Some(table.span.unwrap_or(hint.span)),
                        ),
                        source_span: hint.span,
                    });
                }
            }
            walk_rel_plan(self, plan);
        }
    }
    let mut collector = Collector { hits: Vec::new() };
    collector.visit_rel_plan(plan);
    collector.hits
}

pub(super) fn project_table_hints(
    plan: &RelPlan,
    source: &str,
) -> Vec<crate::facts::query::TableHintFact> {
    use crate::ir::plan::{ScanTableHint, ScanTableHintKind};
    use crate::ir::visitor::{walk_rel_plan, RelPlanVisitor};

    struct Collector<'a> {
        hits: Vec<crate::facts::query::TableHintFact>,
        source: &'a str,
    }

    impl<'a> RelPlanVisitor<'a> for Collector<'a> {
        fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
            // Selective on Scan / Insert. Recursion to children is
            // delegated to `walk_rel_plan` which handles every closed
            // RelPlan variant.
            if let RelPlan::Scan {
                table, modifier, ..
            } = plan
            {
                for hint in &modifier.table_hints {
                    self.hits.push(make_hint_fact(table, hint, self.source));
                }
            }
            if let RelPlan::Insert {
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
            } = plan
            {
                for hint in target_hints {
                    self.hits.push(make_hint_fact(target, hint, self.source));
                }
            }
            walk_rel_plan(self, plan);
        }
    }

    fn make_hint_fact(
        table: &crate::context::node_metadata::TableRef,
        hint: &ScanTableHint,
        source: &str,
    ) -> crate::facts::query::TableHintFact {
        crate::facts::query::TableHintFact {
            kind: project_table_hint_kind(&hint.kind),
            table: project_metadata_table_ref(table, Some(table.span.unwrap_or(hint.span))),
            source_span: hint.span,
            keyword: hint_keyword(hint, source),
        }
    }

    /// The keyword of `hint`: its kind's, or the word it writes where the
    /// kind names none.
    fn hint_keyword(hint: &ScanTableHint, source: &str) -> String {
        let written = |span: Span| {
            span_slice(span, source)
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .find(|word| !word.is_empty())
                .unwrap_or("")
                .to_ascii_uppercase()
        };
        let keyword = match &hint.kind {
            ScanTableHintKind::NoLock => "NOLOCK",
            ScanTableHintKind::ReadUncommitted => "READUNCOMMITTED",
            ScanTableHintKind::ReadCommitted => "READCOMMITTED",
            ScanTableHintKind::ReadCommittedLock => "READCOMMITTEDLOCK",
            ScanTableHintKind::RepeatableRead => "REPEATABLEREAD",
            ScanTableHintKind::Serializable => "SERIALIZABLE",
            ScanTableHintKind::Snapshot => "SNAPSHOT",
            ScanTableHintKind::UpdLock => "UPDLOCK",
            ScanTableHintKind::HoldLock => "HOLDLOCK",
            ScanTableHintKind::RowLock => "ROWLOCK",
            ScanTableHintKind::PagLock => "PAGLOCK",
            ScanTableHintKind::TabLock => "TABLOCK",
            ScanTableHintKind::TabLockX => "TABLOCKX",
            ScanTableHintKind::XLock => "XLOCK",
            ScanTableHintKind::ReadPast => "READPAST",
            ScanTableHintKind::NoWait => "NOWAIT",
            ScanTableHintKind::NoExpand => "NOEXPAND",
            ScanTableHintKind::ForceScan => "FORCESCAN",
            ScanTableHintKind::KeepIdentity => "KEEPIDENTITY",
            ScanTableHintKind::KeepDefaults => "KEEPDEFAULTS",
            ScanTableHintKind::IgnoreConstraints => "IGNORE_CONSTRAINTS",
            ScanTableHintKind::IgnoreTriggers => "IGNORE_TRIGGERS",
            ScanTableHintKind::Index { .. } => "INDEX",
            ScanTableHintKind::ForceSeek { .. } => "FORCESEEK",
            ScanTableHintKind::OtherSimple => return written(hint.span),
            ScanTableHintKind::KeyValue { key_span, .. } => return written(*key_span),
        };
        keyword.to_string()
    }

    /// Map the IR's 22-variant closed enum onto the public curated
    /// enum. Rule-relevant SQL keywords project 1:1 (preserving the
    /// keyword name so YAML can distinguish `NOLOCK` from
    /// `READUNCOMMITTED` if a future rule needs to); the remaining
    /// hints fold into the catch-all public `Other` arm so the
    /// substrate doesn't grow per non-rule-relevant keyword.
    /// Exhaustive `match` — every IR variant is enumerated so adding
    /// one to the IR breaks the build until the projection classifies
    /// it deliberately.
    fn project_table_hint_kind(
        kind: &ScanTableHintKind,
    ) -> crate::facts::query::MssqlTableHintKind {
        use crate::facts::query::MssqlTableHintKind as P;
        match kind {
            ScanTableHintKind::NoLock => P::NoLock,
            ScanTableHintKind::ReadUncommitted => P::ReadUncommitted,
            ScanTableHintKind::TabLock => P::TabLock,
            ScanTableHintKind::TabLockX => P::TabLockX,
            ScanTableHintKind::XLock => P::XLock,
            ScanTableHintKind::ForceScan => P::ForceScan,
            ScanTableHintKind::ForceSeek { .. } => P::ForceSeek,
            ScanTableHintKind::Index { .. } => P::Index,
            ScanTableHintKind::ReadCommitted
            | ScanTableHintKind::ReadCommittedLock
            | ScanTableHintKind::RepeatableRead
            | ScanTableHintKind::Serializable
            | ScanTableHintKind::Snapshot
            | ScanTableHintKind::UpdLock
            | ScanTableHintKind::HoldLock
            | ScanTableHintKind::RowLock
            | ScanTableHintKind::PagLock
            | ScanTableHintKind::ReadPast
            | ScanTableHintKind::NoWait
            | ScanTableHintKind::NoExpand
            | ScanTableHintKind::KeepIdentity
            | ScanTableHintKind::KeepDefaults
            | ScanTableHintKind::IgnoreConstraints
            | ScanTableHintKind::IgnoreTriggers
            | ScanTableHintKind::OtherSimple
            | ScanTableHintKind::KeyValue { .. } => P::Other,
        }
    }

    let mut collector = Collector {
        hits: Vec::new(),
        source,
    };
    collector.visit_rel_plan(plan);
    collector.hits
}
