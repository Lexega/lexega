// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Query-bearing statement facts: tables read/written, scopes, joins,
//! predicates, projections, aggregates, windows, set operations.
//!
//! `QueryFacts` is populated for query-bearing statements (DML and
//! composite DDL like CTAS / CVAS / CMVAS).
//!
//! The `*_predicates` collections carry typed `PredicateEvent` records.
//! Predicates can match `WHERE func(col) = literal` patterns by
//! traversing into `root.binary_op.left.func_call.name`.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::lexer::token::Span;

use super::catalog::{CatalogTag, ColumnLineage, Nullability, TaintLabel};
use super::expr::{ComparisonOp, Expr, FuncCallExpr};
use super::identity::{ColumnRef, IdentName, ScopeIdentity, TableRef, WrittenText};

/// A literal string argument passed to an `OPENROWSET(...)` call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct OpenrowsetArgFacts {
    /// The literal string value as written in the SQL source, including
    /// the surrounding single quotes.
    pub value: WrittenText,
    /// The `key=value` entries the string writes read as a connection
    /// string (`Server=s;UID=u;PWD=…;`), in order. For `OPENROWSET`'s
    /// `'data source';'user';'password'` run, its strings under the keys
    /// `Data Source`, `User ID` and `Password`. Empty when it writes none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connection_string: Vec<ConnectionStringEntry>,
}

/// One `key=value` entry of a connection string.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ConnectionStringEntry {
    /// The key as written (`raw`) and upper-cased (`normalized`): a
    /// connection string's keys ignore case. Match with `key.normalized`
    /// (`PWD`, `PASSWORD`, `UID`).
    pub key: IdentName,
    /// The value, without the `"…"` or `{…}` that may delimit it. Absent
    /// when the engine rendered it from a template or substituted it for a
    /// deploy variable. The value of a key that names a password or a
    /// secret is masked in every report; a custom rule message that
    /// interpolates it shows it unmasked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_literal: Option<WrittenText>,
}

/// A T-SQL `OPENROWSET(...)` table-valued function call observed in a
/// query's FROM clause. `OPENROWSET` is a T-SQL mechanism for reading
/// from an external data source (typically by inline connection string),
/// and is commonly reviewed for embedded credentials and cross-server
/// data movement.
/// A function call a query makes ([`QueryFacts::function_calls`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FunctionCallEvent {
    /// The function's name, as a call in an expression publishes it.
    pub name: IdentName,
    /// The schema written before the name, when one is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<IdentName>,
    pub source_span: Option<Span>,
    /// The clause the call is written in, the innermost where several hold
    /// it; absent for a call anywhere else (a select list, a value set or
    /// inserted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<ClauseSite>,
}

/// The clause a function call is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ClauseSite {
    /// A `SELECT`'s `WHERE`.
    Where,
    Having,
    Qualify,
    /// A join's `ON`.
    JoinOn,
    /// An `UPDATE`'s `WHERE`.
    UpdateWhere,
    /// A `DELETE`'s `WHERE`.
    DeleteWhere,
    /// A `MERGE`'s `ON`: which target rows match which source rows.
    MergeOn,
    /// A `MERGE` branch's `WHEN … AND` condition.
    MergeWhen,
    /// An `ASOF` join's `MATCH_CONDITION`.
    AsofMatch,
}

impl From<&PredicateKind> for ClauseSite {
    fn from(kind: &PredicateKind) -> Self {
        match kind {
            PredicateKind::Where => Self::Where,
            PredicateKind::Having => Self::Having,
            PredicateKind::Qualify => Self::Qualify,
            PredicateKind::JoinOn { .. } => Self::JoinOn,
            PredicateKind::UpdateWhere => Self::UpdateWhere,
            PredicateKind::DeleteWhere => Self::DeleteWhere,
            PredicateKind::MergeOn => Self::MergeOn,
            PredicateKind::MergeWhen { .. } => Self::MergeWhen,
            PredicateKind::AsofMatch => Self::AsofMatch,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct OpenrowsetCallFacts {
    /// Literal string arguments of the call, and an `OPENROWSET`
    /// `'data source';'user';'password'` run (one entry, `value` the run as
    /// written), in source order. Arguments that are not string literals
    /// (variables, expressions, subqueries) are omitted from this list.
    pub string_args: Vec<OpenrowsetArgFacts>,
}

/// A `SELECT ... INTO OUTFILE` / `INTO DUMPFILE` file-export target
/// (MySQL). The statement writes its result set to a file on the
/// database server's filesystem — a data-movement channel commonly
/// reviewed alongside external-stage and external-table access.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FileExportFacts {
    /// Which export form was used.
    pub kind: FileExportTargetKind,
    /// The file-path string literal as written in the SQL source,
    /// including the surrounding quotes.
    pub file_path: WrittenText,
}

/// File-export form of a `SELECT ... INTO` file target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FileExportTargetKind {
    /// `INTO OUTFILE` — formatted text export (supports CHARACTER SET
    /// and FIELDS/LINES options).
    Outfile,
    /// `INTO DUMPFILE` — single-row raw binary export.
    Dumpfile,
}

/// Facts about a query-bearing statement.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct QueryFacts {
    pub reads_table: Vec<TableEvent>,
    pub writes_table: Vec<TableEvent>,
    /// Every base table the statement reads or writes, at any depth, once
    /// per table: each of `reads_table` and `writes_table`, a table it both
    /// reads and writes listed once, as it writes it. Each is anchored at
    /// the statement's first reference to it (a table a model or another
    /// script's relation reads, at the reference to that relation), and
    /// they are listed in the order of those references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables_used: Vec<TableEvent>,
    /// Each table function the statement reads rows from, at any depth: in
    /// any scope, a CTE, a derived table or a subquery in an expression
    /// (`WHERE id IN (SELECT id FROM read_files('/raw'))`), in the order
    /// written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads_function: Vec<FunctionRead>,
    pub scopes: Vec<ScopeFacts>,
    /// T-SQL `OPENROWSET(...)` calls observed in this query's FROM
    /// clause. Empty for queries that do not reference `OPENROWSET`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub openrowset_calls: Vec<OpenrowsetCallFacts>,
    /// T-SQL `OPENDATASOURCE(...)` ad-hoc remote-source calls observed in
    /// this query's FROM clause (`OPENDATASOURCE('provider', 'connstr')
    /// .db.schema.table`). Same literal-string-arg shape as
    /// [`Self::openrowset_calls`]; the connection string carries inline
    /// credentials. Empty when the query does not reference `OPENDATASOURCE`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub opendatasource_calls: Vec<OpenrowsetCallFacts>,
    /// Every function the query calls, wherever it is written (a select
    /// item, a predicate, another call's argument, a subquery), each once
    /// per call, in the order the calls are reached. Empty when it calls
    /// none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_calls: Vec<FunctionCallEvent>,

    /// MySQL `SELECT ... INTO OUTFILE 'file'` / `INTO DUMPFILE 'file'`
    /// targets: the statement writes its result set to a file on the
    /// database server's filesystem. Empty for queries without a file
    /// export target (the grammar allows at most one).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_exports: Vec<FileExportFacts>,

    /// The statement's outer query has a `WHERE`: an `UPDATE` or `DELETE`
    /// its own, an `INSERT … SELECT` or `CREATE … AS SELECT` its query's.
    /// A `MERGE` always has one, its `ON`. A set operation (`UNION`,
    /// `INTERSECT`, `EXCEPT`, `MINUS`) has one only when every branch has
    /// one: a branch without one reads its tables whole. The `WHERE` of a
    /// CTE or derived table counts where the outer query's rows come
    /// through it unchanged: one read on a side no outer join pads, whose
    /// body only filters, projects or sorts its rows (`WITH done AS
    /// (SELECT … WHERE status = 'done') SELECT … FROM done`). A `WHERE` in
    /// a subquery does not count.
    pub has_where: bool,
    /// The predicate that bounds the statement (an `UPDATE` / `DELETE`
    /// `WHERE`, a `MERGE … ON`, the outer scope's `WHERE`) holds on every
    /// row: `1 = 1`, `TRUE`, `x IS NULL OR x IS NOT NULL`, or `x = x` and
    /// `x IS NOT NULL` where the catalog declares `x` NOT NULL. For a set
    /// operation, the `WHERE` of some branch does. Where the outer query's
    /// rows also pass the `WHERE` of a CTE or derived table (`has_where`),
    /// every one of those predicates and the outer query's does.
    #[serde(default)]
    pub has_tautology_where: bool,
    /// The predicate that bounds the statement holds on every row except,
    /// at most, rows in which a column it compares with itself (`x = x`),
    /// or whose every value its disjuncts cover (`x = 1 OR x <> 1`), is
    /// NULL; for a set operation, that of some branch. True whenever
    /// `has_tautology_where` is.
    #[serde(default)]
    pub has_non_null_tautology_where: bool,
    /// The predicate that bounds the statement, the one
    /// `has_tautology_where` judges, holds text the parser did not read,
    /// at any depth (`WHERE coalesce(id, 1 +) = 5`); for a set operation,
    /// that of some branch.
    #[serde(default, skip_serializing_if = "is_false")]
    pub where_unparsed: bool,
    pub has_limit: bool,
    pub has_qualify: bool,
    pub has_having: bool,
    pub has_distinct: bool,
    pub has_sample: bool,
    pub has_implicit_cross_join: bool,
    /// Cartesian-product row-count estimate when
    /// `has_implicit_cross_join` is true: the saturating product of
    /// each `reads_table[*].row_count`. Omitted when there is no
    /// implicit cross join or any participating table lacks a catalog
    /// row count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implicit_cross_product_estimate: Option<u64>,
    pub has_join_predicate_filters: bool,

    /// Deduplicated schema identifiers across `reads_table` ∪
    /// `writes_table`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schemas_touched: Vec<IdentName>,

    /// Per-column structural constraint facts: every atomic predicate on a
    /// column (equality, inequality, range bound, IS NULL, IS NOT NULL)
    /// within any predicate scope, plus set-theoretic anomalies detected
    /// over their AND-conjunction. One entry per (scope, column) pair,
    /// aggregated across all scopes (outer query, CTEs, derived tables,
    /// subqueries).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub column_constraints: Vec<ColumnConstraintEvent>,

    /// Predicates true for every non-NULL value of a column, each one
    /// filtering at most the rows where it is NULL: an OR-disjunction
    /// whose branches cover the entire value space (`x = 1 OR x <> 1`,
    /// `x IS NULL OR x IS NOT NULL`), or a column compared with itself
    /// (`x = x`, `x >= x`, `NOT (x <> x)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub or_tautologies: Vec<OrTautologyEvent>,

    /// Source tables referenced by this statement that declare at least
    /// one temporal-typed (DATE / TIME / TIMESTAMP) column in the catalog.
    /// Empty when no catalog is attached. Pairs with
    /// `temporal_gating_expressions` to identify join patterns involving
    /// temporal columns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub temporal_join_tables: Vec<TemporalJoinTable>,

    /// Predicates in WHERE / JOIN-ON / QUALIFY / MERGE / UPDATE /
    /// DELETE that reference a temporal function or a temporal column
    /// from one of the `temporal_join_tables`. Column-reference entries
    /// require a catalog; function-call entries (e.g. `CURRENT_DATE`)
    /// fire without one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub temporal_gating_expressions: Vec<TemporalGatingExpression>,

    /// Repeated subquery patterns: two or more scalar or quantified
    /// subqueries sharing a structural fingerprint. EXISTS subqueries
    /// are excluded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repeated_subqueries: Vec<RepeatedSubqueryEvent>,

    /// Table references in this statement whose target was dropped or renamed
    /// by an earlier statement in the same script, or in a script run
    /// before it (`--cross-script`). One entry per
    /// (statement-reference, mutation) pair.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_table_refs: Vec<StaleTableReference>,

    /// Column references in this statement that were removed by an
    /// earlier `ALTER TABLE ... DROP COLUMN` in the same script, or in a
    /// script run before it (`--cross-script`). Includes column references
    /// in projections, predicates, GROUP BY, ORDER BY, and UPDATE-SET
    /// assignment targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_column_refs: Vec<StaleColumnReference>,

    /// Per-statement deduplicated list of base-table column references.
    /// One entry per distinct `(table, column_name)` pair. Derived-table,
    /// CTE, VALUES, and TVF column references are excluded. The
    /// `in_catalog` field reports the catalog-lookup outcome:
    /// `true` — the catalog declared the column on the table;
    /// `false` — the catalog declared the table but not this column;
    /// omitted — no catalog attached or the table was absent from the
    /// catalog.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references_column: Vec<ColumnReferenceEvent>,

    /// Each column an `UPDATE … SET` assignment, a `MERGE` branch or the
    /// update action of an upsert (`ON CONFLICT … DO UPDATE`, `ON
    /// DUPLICATE KEY UPDATE`) writes to a table the attached catalog
    /// knows, with the classification tags the column carries and those
    /// of the value written. A column the catalog lists the table without
    /// is not listed. Empty when no catalog is attached.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written_columns: Vec<WrittenColumnEvent>,

    /// MERGE statement structural facts. Present only for MERGE statements.
    /// Carries `with_schema_evolution: true` when the `WITH SCHEMA EVOLUTION`
    /// clause is present (Databricks/Delta).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge: Option<MergeFacts>,

    /// How an `UPDATE` or a `DELETE` reaches the rows of the tables it
    /// writes, beside its own `WHERE`: how its `FROM` / `USING` list joins
    /// each, the query it writes one through, and a cap on the rows it
    /// writes. Absent for any other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_rows: Option<TargetRowsFacts>,

    /// What an insert replaces. An `INSERT OVERWRITE` (Snowflake,
    /// Databricks) replaces every row of its target (`table`), or the rows
    /// of the partitions its `PARTITION (…)` clause names (`partitions`).
    /// A Databricks `INSERT INTO … REPLACE WHERE <condition>` replaces the
    /// rows the condition matches (`matching_rows`), or every row
    /// (`table`) where the condition holds for every row, such as
    /// `REPLACE WHERE true`. Absent for an insert
    /// that keeps the rows its target holds, and for any other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overwrite: Option<OverwriteFacts>,

    /// How an insert matches the columns its source returns to its
    /// target's columns: `by_position` where it names no column (the
    /// source's first column is written to the target's first, and so on),
    /// `listed` where it names the columns it writes (a column list, a
    /// MySQL `SET` list), `by_name` for Databricks' `INSERT INTO t BY NAME
    /// <query>` (each column the query returns is written to the target's
    /// column of the same name). Absent for `DEFAULT VALUES`, a multi-table
    /// insert and any other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert_columns: Option<InsertColumnsFacts>,

    /// T-SQL table hints applied to a table reference or INSERT target
    /// in this statement. One entry per `WITH (...)` hint occurrence.
    /// Empty when no hint was present or when the statement is not
    /// T-SQL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_hints: Vec<TableHintFact>,

    /// The columns of the relation the statement returns, or that its
    /// view, materialized view, dynamic table or `CREATE TABLE … AS`
    /// makes, in order, each with what analysis shows of it. Stated where
    /// the statement is compared with another version of it; empty
    /// elsewhere, and for a statement that returns no rows (an `INSERT`,
    /// `UPDATE`, `DELETE`, `MERGE`). A `*` the query does not expand adds
    /// none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_columns: Vec<super::diff::OutputColumnFact>,
    /// Where each condition of the query and of its subqueries is written.
    #[serde(skip)]
    pub(crate) clauses: Vec<(Span, ClauseSite)>,
}

impl QueryFacts {
    /// True when these facts hold nothing of a query: no table, expression,
    /// call or event in the statement or in any of its scopes.
    pub(crate) fn holds_nothing(&self) -> bool {
        let QueryFacts {
            reads_table,
            writes_table,
            tables_used,
            reads_function,
            scopes,
            openrowset_calls,
            opendatasource_calls,
            function_calls,
            file_exports,
            has_where,
            has_tautology_where,
            has_non_null_tautology_where,
            where_unparsed,
            has_limit,
            has_qualify,
            has_having,
            has_distinct,
            has_sample,
            has_implicit_cross_join,
            implicit_cross_product_estimate,
            has_join_predicate_filters,
            schemas_touched,
            column_constraints,
            or_tautologies,
            temporal_join_tables,
            temporal_gating_expressions,
            repeated_subqueries,
            stale_table_refs,
            stale_column_refs,
            references_column,
            written_columns,
            merge,
            target_rows,
            overwrite,
            insert_columns,
            table_hints,
            output_columns,
            clauses: _,
        } = self;
        scopes.iter().all(ScopeFacts::holds_nothing)
            && reads_table.is_empty()
            && writes_table.is_empty()
            && tables_used.is_empty()
            && reads_function.is_empty()
            && openrowset_calls.is_empty()
            && opendatasource_calls.is_empty()
            && function_calls.is_empty()
            && file_exports.is_empty()
            && !(*has_where
                || *has_tautology_where
                || *has_non_null_tautology_where
                || *where_unparsed
                || *has_limit
                || *has_qualify
                || *has_having
                || *has_distinct
                || *has_sample
                || *has_implicit_cross_join
                || *has_join_predicate_filters)
            && implicit_cross_product_estimate.is_none()
            && schemas_touched.is_empty()
            && column_constraints.is_empty()
            && or_tautologies.is_empty()
            && temporal_join_tables.is_empty()
            && temporal_gating_expressions.is_empty()
            && repeated_subqueries.is_empty()
            && stale_table_refs.is_empty()
            && stale_column_refs.is_empty()
            && references_column.is_empty()
            && written_columns.is_empty()
            && merge.is_none()
            && target_rows.is_none()
            && overwrite.is_none()
            && insert_columns.is_none()
            && table_hints.is_empty()
            && output_columns.is_empty()
    }
}

impl ScopeFacts {
    /// True when the scope holds nothing but its identity, kind and span.
    fn holds_nothing(&self) -> bool {
        let ScopeFacts {
            scope_id: _,
            kind: _,
            source_span: _,
            tables,
            joins,
            where_predicates,
            join_predicates,
            having_predicates,
            predicates,
            projections,
            group_by,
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
        } = self;
        tables.is_empty()
            && joins.is_empty()
            && where_predicates.is_empty()
            && join_predicates.is_empty()
            && having_predicates.is_empty()
            && predicates.is_empty()
            && projections.is_empty()
            && group_by.is_empty()
            && order_by.is_empty()
            && limit.is_none()
            && qualify.is_none()
            && aggregates.is_empty()
            && window_functions.is_empty()
            && set_operations.is_empty()
            && star_projections.is_empty()
            && scalar_subqueries.is_empty()
            && table_functions.is_empty()
            && !(*has_distinct || *has_multiple_partition_schemes || *has_high_cardinality_group_by)
            && high_cardinality_group_by_columns.is_empty()
    }
}

/// One T-SQL table hint occurrence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "TableHint"))]
pub struct TableHintFact {
    /// The SQL keyword identifying the hint (e.g. `nolock`, `forceseek`).
    pub kind: MssqlTableHintKind,
    /// Table the hint was attached to (a `FROM`-clause table or an
    /// `INSERT` target).
    pub table: TableRef,
    /// Source span of this individual hint (e.g. `NOLOCK` or
    /// `INDEX(idx1)`).
    pub source_span: Span,
}

/// SQL keyword of a T-SQL table hint. Common hint keywords have a
/// dedicated kind; less-common hints classify as `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "MsSqlTableHintType"))]
pub enum MssqlTableHintKind {
    /// `NOLOCK` — reads uncommitted data.
    #[serde(rename = "nolock")]
    NoLock,
    /// `READUNCOMMITTED` — reads uncommitted data.
    #[serde(rename = "read_uncommitted")]
    ReadUncommitted,
    /// `TABLOCKX` — exclusive table-level lock.
    #[serde(rename = "tablockx")]
    TabLockX,
    /// `XLOCK` — exclusive row-level lock held to end of transaction.
    #[serde(rename = "xlock")]
    XLock,
    /// `FORCESCAN`.
    #[serde(rename = "forcescan")]
    ForceScan,
    /// `FORCESEEK [(index(...))]`.
    #[serde(rename = "forceseek")]
    ForceSeek,
    /// `INDEX(...)` / `INDEX = (...)` — optimizer index override.
    #[serde(rename = "index")]
    Index,
    /// Any other T-SQL hint not listed above.
    #[serde(rename = "other")]
    Other,
}

/// How an `UPDATE` or a `DELETE` reaches the rows of the tables it writes,
/// beside its own `WHERE` ([`QueryFacts::target_rows`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TargetRowsFacts {
    /// One entry per table the statement writes: its target's, and in a
    /// multi-table write each other table it writes (MySQL `UPDATE a JOIN b
    /// … SET b.x = …`, `DELETE a, b FROM …`).
    pub written: Vec<WrittenRowsFacts>,
    /// The cap the statement puts on the rows it writes: T-SQL `UPDATE TOP
    /// (n) [PERCENT]` / `DELETE TOP (n) [PERCENT]`, MySQL `UPDATE … LIMIT
    /// n` / `DELETE … LIMIT n`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap: Option<RowCapFacts>,
}

/// How an insert matches its source's columns to its target's
/// ([`QueryFacts::insert_columns`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum InsertColumnsFacts {
    /// No column is named: by position.
    ByPosition,
    /// The statement names the columns it writes.
    Listed,
    /// `BY NAME`: each source column to the target column of its name.
    ByName,
}

/// What an insert replaces ([`QueryFacts::overwrite`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OverwriteFacts {
    /// Every row of the target.
    Table,
    /// The rows of the partitions its `PARTITION (…)` clause names.
    Partitions,
    /// The rows its `REPLACE WHERE` condition matches, or the rows that
    /// match a row of the source by `REPLACE USING` or `REPLACE ON`.
    MatchingRows,
}

/// How a write reaches the rows of one table it writes
/// ([`TargetRowsFacts::written`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct WrittenRowsFacts {
    /// How the statement's `FROM` / `USING` list joins the table's rows.
    pub join: TargetJoin,
    /// The query the statement writes the table through, where its target
    /// names a derived table or a CTE (T-SQL `UPDATE x … FROM (SELECT …)
    /// x`, `WITH c AS (…) UPDATE c …`): each row it writes is a row the
    /// query returns. Absent where the statement writes the table itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through_query: Option<TargetQueryFacts>,
}

/// A cap on a number of rows: `TOP (n) [PERCENT]`, `LIMIT n`, `FETCH FIRST
/// n ROWS`, `OFFSET n`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct RowCapFacts {
    /// The count is a percentage of the rows (`TOP (n) PERCENT`), not a
    /// number of them.
    #[serde(default, skip_serializing_if = "is_false")]
    pub percent: bool,
    /// The count, where it is written as a number (`TOP (10)`, `LIMIT
    /// 10`). Absent where it is an expression or a variable (`TOP (@n)`),
    /// and where no count is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<f64>,
    /// Only an `OFFSET` is written: it skips that many rows and keeps every
    /// other one.
    #[serde(default, skip_serializing_if = "is_false")]
    pub offset_only: bool,
}

/// How a write's `FROM` / `USING` list joins the rows of a table it writes
/// ([`WrittenRowsFacts::join`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TargetJoin {
    /// The table is none of the list's sources: there is no list, or the
    /// table is read beside it (`UPDATE t … FROM s` pairs each row of `t`
    /// with every row of `s`; in PostgreSQL, Snowflake, BigQuery,
    /// Redshift and Databricks a source of the target's table, `UPDATE t …
    /// FROM t t2`, is another instance of it).
    NotASource,
    /// Every join over the table's source keeps all of its rows: a cross
    /// or comma join, a join with no condition or one that is always true,
    /// the preserved side of an outer join.
    AllRows,
    /// Some join over the table's source keeps only the rows of it that
    /// its condition matches: an inner or semi join with a condition, the
    /// padded side of an outer join, a lateral join (`CROSS APPLY`) whose
    /// right side reads the rows to its left (for an anti join, those it
    /// does not match).
    MatchedRows,
}

/// What the query a write goes through does to the rows of the table it
/// writes ([`WrittenRowsFacts::through_query`]): the query, or a CTE or
/// derived table it reads the table through.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TargetQueryFacts {
    /// It keeps only the rows a `WHERE` passes that is not always true
    /// (`WHERE 1 = 1` does not count).
    #[serde(default, skip_serializing_if = "is_false")]
    pub where_filters: bool,
    /// Its `WHERE` holds text the parser did not read, at any depth.
    #[serde(default, skip_serializing_if = "is_false")]
    pub where_unparsed: bool,
    /// Each row cap it puts on the rows (`TOP`, `LIMIT`, `FETCH`,
    /// `OFFSET`), outermost first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caps: Vec<RowCapFacts>,
}

/// Structural facts about a `MERGE` statement.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MergeFacts {
    /// `MERGE … WITH SCHEMA EVOLUTION` clause present. Databricks/Delta:
    /// target table schema may be automatically altered to match source
    /// columns.
    #[serde(default)]
    pub with_schema_evolution: bool,
    /// The statement's `WHEN …` branches, in source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<MergeBranchFacts>,
}

/// A column an `UPDATE … SET` assignment, a `MERGE` branch or an
/// upsert's update action writes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "WrittenColumn"))]
pub struct WrittenColumnEvent {
    /// The table written.
    pub table: TableRef,
    /// The column written.
    pub column: IdentName,
    /// Classification tags the catalog attaches to the column, or to its
    /// table.
    pub column_taint_labels: Vec<TaintLabel>,
    /// Classification tags of the columns the written value is drawn
    /// from, each once. Empty when the value reads no tagged column or
    /// what it reads is not known.
    pub value_taint_labels: Vec<TaintLabel>,
    /// How much of a classified source the written value exposes, as a
    /// projection's `value_exposure` says: whether it can surface the
    /// value or only a digest, a count or a derived scalar of it. `Value`
    /// when untainted or value-preserving.
    #[serde(default)]
    pub value_exposure: super::catalog::ValueExposure,
    /// The assignment, the `INSERT` column or the `MERGE` action that
    /// writes the column.
    pub source_span: Option<Span>,
}

/// One `WHEN …` branch of a `MERGE` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "MergeStatementBranch"))]
pub struct MergeBranchFacts {
    /// Which match state the branch applies to.
    pub kind: MergeBranchKind,
    /// What the branch does to the affected rows.
    pub action: MergeActionFacts,
    /// An additional `AND <condition>` guard is present on the branch.
    /// When `false`, the action applies to every row in the branch's
    /// match state.
    #[serde(default)]
    pub guarded: bool,
}

/// The action a `MERGE` branch performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "MergeBranchAction"))]
pub enum MergeActionFacts {
    /// Any `INSERT` form (explicit columns, `INSERT *`, or by-name).
    Insert,
    /// Any `UPDATE` form (explicit assignments, `SET *`, or by-name).
    Update,
    /// `DELETE` — the branch removes the affected rows.
    Delete,
    /// `DO NOTHING`.
    DoNothing,
}

/// One group of two or more subqueries of one kind (scalar, or
/// quantified: `IN`, `= ANY`, …) that share a structure: the same
/// tables, joins, filters, grouping and select items, compared by the
/// relations and columns they read. A column of a table, view, CTE or
/// model is read as that relation's column, whatever alias the query
/// gives the relation, and so is a correlated column of the enclosing
/// query: `(SELECT COUNT(*) FROM payments x WHERE x.id = p.id)` and the
/// same subquery over `p2.id` share a structure where `p` and `p2` both
/// read `payments`, and do not where `p2` reads `orders`. A column of a
/// derived table, a table function or `VALUES` is read by its name.
/// `occurrences` lists the source span of each repeated instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "RepeatedSubquery"))]
pub struct RepeatedSubqueryEvent {
    pub kind: RepeatedSubqueryKind,
    /// Source spans of each repeated occurrence, in plan-walk order.
    pub occurrences: Vec<Span>,
}

/// A table reference in the current statement whose target was mutated
/// (dropped or renamed) by an earlier statement in the same script, or in
/// a script run before it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "UnresolvedTableReference"))]
pub struct StaleTableReference {
    /// The offending table reference in the current statement.
    pub table: TableRef,
    /// What state the referenced table is in.
    pub state: StaleTableState,
    /// 0-indexed position, among the script's top-level statements, of the
    /// statement that mutated the schema or holds the block, branch or loop
    /// that did.
    pub mutated_at_index: u32,
    /// The statement that mutated the schema is in a script run before
    /// this one (`--cross-script`); `mutated_at_index` is its position in
    /// that script.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mutated_in_earlier_script: bool,
    /// The file of that script, where it is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutated_in_file: Option<String>,
    /// Source span of the reference site in this statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<Span>,
}

/// The kind of schema mutation that made a table reference stale.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StaleTableState {
    /// `DROP TABLE` or `DROP VIEW` by an earlier statement, with no
    /// subsequent `CREATE` cancelling the drop.
    Dropped { object_kind: DroppedObjectKind },
    /// `ALTER TABLE x RENAME TO y` by an earlier statement; this
    /// reference uses the OLD name `x`. `new_name` carries the new
    /// name the customer should switch to.
    Renamed { new_name: IdentName },
}

/// The kind of object that was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "DroppedObjectType"))]
pub enum DroppedObjectKind {
    Table,
    View,
}

/// A column reference in the current statement that was removed by an
/// earlier `ALTER TABLE ... DROP COLUMN` in the same script, or in a
/// script run before it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "UnresolvedColumnReference"))]
pub struct StaleColumnReference {
    /// Optional table qualifier as it appears in the reference (when
    /// the column was resolved or qualified at the call site).
    pub table: Option<TableRef>,
    /// The column name as referenced in this statement.
    pub column: IdentName,
    /// 0-indexed position, among the script's top-level statements, of the
    /// `ALTER TABLE ... DROP COLUMN` or of the statement holding it.
    pub mutated_at_index: u32,
    /// The `DROP COLUMN` is in a script run before this one
    /// (`--cross-script`); `mutated_at_index` is its position in that
    /// script.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mutated_in_earlier_script: bool,
    /// The file of that script, where it is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutated_in_file: Option<String>,
    pub source_span: Option<Span>,
}

/// A base-table column reference in the statement, paired with the
/// catalog-lookup outcome. One event per distinct `(table, column_name)`
/// pair. Derived-table, CTE, VALUES, and TVF references are excluded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ColumnUsage"))]
pub struct ColumnReferenceEvent {
    /// The referenced column. `table` is the catalog-resolved table
    /// the column actually came from (not the syntactic qualifier —
    /// `t.x` and unqualified `x` resolving to the same source table
    /// share the same event); omitted when the column could not be
    /// tied to a catalog-known table.
    pub column: ColumnRef,
    /// Catalog-presence outcome.
    ///
    /// - `true`: the catalog declared this column on its resolved table.
    /// - `false`: the catalog declared the table but not this column; for
    ///   a column tied to no table, the tables in scope the catalog
    ///   declares lack it and no other source can have it.
    /// - omitted: no catalog attached, the table was absent, or the
    ///   column resolved to a derived source (CTE, derived table,
    ///   VALUES, TVF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_catalog: Option<bool>,
    /// `true` when the reference is unqualified and two or more in-scope
    /// sources are known to have a column of that name: a table the
    /// attached catalog declares it on, a model reference whose model's
    /// export names it, a table function known to yield it, a source
    /// whose alias's column list names it, or a `VALUES` list, CTE or
    /// derived table that lists it. For example `SELECT id FROM users
    /// JOIN orders ON …` when the catalog declares `id` on both, a join of
    /// two model references whose exports both name `id`, or `SELECT id
    /// FROM (VALUES (1)) a (id), (VALUES (2)) b (id)`. A column a `USING`
    /// or `NATURAL` join merges counts once, unless a source outside the
    /// join is known to have the name too. Set with or without an
    /// attached catalog; always `false` for qualified references.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_ambiguous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<Span>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "RepeatedSubqueryType"))]
pub enum RepeatedSubqueryKind {
    /// Scalar subquery in value position: `SELECT (SELECT …)`.
    Scalar,
    /// `IN (SELECT …)`, `= ANY (SELECT …)`, `< ALL (SELECT …)`, etc.
    Quantified,
}

/// A source table that declares at least one temporal-typed column
/// in the attached catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TemporalJoinTable {
    pub table: TableRef,
    /// Names of columns on `table` whose catalog `data_type` resolves
    /// to a temporal kind (DATE / TIME / TIMESTAMP / TIMESTAMP_NTZ /
    /// TIMESTAMP_TZ / TIMESTAMP_LTZ, or the dialect's equivalent).
    pub temporal_column_names: Vec<IdentName>,
}

/// A temporal sub-expression inside a predicate (WHERE / JOIN-ON /
/// QUALIFY / MERGE / UPDATE / DELETE) — either a temporal function
/// call or a reference to a temporal column. One entry per temporal
/// sub-expression in any predicate tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TemporalGatingExpression {
    pub source_span: Option<Span>,
    pub kind: TemporalGatingKind,
}

/// The kind of temporal expression gating a predicate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TemporalGatingKind {
    /// Predicate invokes a function classified `is_temporal` by the
    /// function catalog (CURRENT_DATE, DATE_TRUNC, DATEADD, …).
    FunctionCall { function: IdentName },
    /// Predicate references a temporal column on a table in
    /// [`QueryFacts::temporal_join_tables`].
    ColumnReference { column: ColumnRef },
}

/// One scope (outer SELECT, CTE body, derived table, subquery, etc.).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Scope"))]
pub struct ScopeFacts {
    pub scope_id: ScopeIdentity,
    pub kind: ScopeKind,

    pub tables: Vec<TableEvent>,
    pub joins: Vec<JoinEvent>,

    pub where_predicates: Vec<PredicateEvent>,
    pub join_predicates: Vec<JoinPredicateEvent>,
    pub having_predicates: Vec<PredicateEvent>,

    /// Unified list of every predicate-bearing clause in this scope
    /// (WHERE / HAVING / QUALIFY / JOIN ON), each tagged with the
    /// originating clause via `kind:`. Carries the same
    /// `cross_scope_effects` / `null_effects` shape across all sites
    /// so rules compose orthogonally with `kind:` filters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub predicates: Vec<PredicateNode>,

    pub projections: Vec<ProjectionEvent>,
    pub group_by: Vec<Expr>,
    pub order_by: Vec<OrderByEvent>,
    pub limit: Option<LimitEvent>,
    pub qualify: Option<Expr>,

    pub aggregates: Vec<AggregateEvent>,
    pub window_functions: Vec<WindowEvent>,
    pub set_operations: Vec<SetOpEvent>,
    pub star_projections: Vec<StarProjectionEvent>,
    pub scalar_subqueries: Vec<SubqueryRef>,
    /// Each table-valued function this scope reads from, in source order
    /// (`FROM dbo.fn(1)`, `CROSS APPLY dbo.fn(t.id)`, `LATERAL
    /// FLATTEN(…)`, `TABLE(fn(…))`, `UNNEST(…)`): a function's rows, never
    /// a table of the catalog.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_functions: Vec<TableFunctionEvent>,

    /// `true` when this scope's output is `SELECT DISTINCT`. Per-scope
    /// analog of `query.has_distinct` (which only reflects the
    /// outermost scope). PostgreSQL `DISTINCT ON` is excluded — it
    /// surfaces as a `group_by` event instead.
    #[serde(default)]
    pub has_distinct: bool,

    /// `true` when this scope contains two or more window functions
    /// whose non-empty PARTITION BY signatures differ.
    #[serde(default)]
    pub has_multiple_partition_schemes: bool,

    /// `true` when at least one GROUP BY key's value is made from a
    /// high-cardinality column (see `high_cardinality_group_by_columns`).
    #[serde(default)]
    pub has_high_cardinality_group_by: bool,

    /// The distinct high-cardinality columns the values of this scope's
    /// GROUP BY keys are made from, in source order, each by its name as
    /// the statement writes it (`raw`; `normalized` is the name folded). A
    /// key is high-cardinality by the columns its value
    /// is made from, never by its alias: an alias is the query's label,
    /// not its data. A key is followed through select items, CTEs,
    /// derived tables and set operations to the columns of the tables,
    /// models and table functions it is made from, and each of those is
    /// classified by its own name. A window call's value is made from its
    /// arguments, not its `PARTITION BY`, `ORDER BY` or frame offsets; an
    /// aggregate's from its arguments, not its `FILTER`, `WITHIN GROUP` or
    /// argument ordering. A key made from several such columns, as through
    /// the branches of a set operation, counts once, by the first; a
    /// column two keys are made from counts once. A single entry is the
    /// ordinary per-entity rollup (`GROUP BY customer_id`); two or more
    /// distinct near-unique keys multiply the group count toward one group
    /// per row. Empty when no GROUP BY key is made from such a column.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub high_cardinality_group_by_columns: Vec<IdentName>,

    /// Source span identifying where this scope begins — the outer
    /// SELECT keyword for an outer scope, the CTE name for a CTE
    /// scope, the derived-table SELECT for a derived-table scope,
    /// etc. Per-witness emissions use it to anchor findings at the
    /// scope rather than the statement root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScopeKind {
    /// Top-level SELECT or DML scope.
    Outer,
    /// `WITH name AS (...)` CTE body.
    Cte { name: IdentName, recursive: bool },
    /// Derived-table subquery in FROM (`FROM (SELECT ...) alias`).
    DerivedTable { alias: IdentName },
    /// Scalar subquery in projection / WHERE / HAVING.
    ScalarSubquery,
    /// `IN (SELECT ...)` subquery.
    InSubquery,
    /// `EXISTS (SELECT ...)` subquery.
    ExistsSubquery,
    /// `LATERAL (SELECT ...)` subquery.
    LateralSubquery,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "TableUsage"))]
pub struct TableEvent {
    pub table: TableRef,
    pub scope_id: ScopeIdentity,
    pub source_span: Option<Span>,
    pub catalog_tags: Vec<CatalogTag>,
    pub row_count: Option<u64>,
    /// How many of the table's columns the statement uses. For a table
    /// it reads: the distinct columns it names (a name the catalog does
    /// not list counts too), and under `SELECT *` every column the
    /// catalog lists that the star keeps. For a table it writes (an
    /// `INSERT`, `UPDATE`, `DELETE` or `MERGE` target): the number of
    /// columns the catalog declares for it. `null` when no catalog is
    /// attached, the catalog has no entry for the table, or the statement
    /// names none of its columns (`SELECT COUNT(*)`).
    pub column_count: Option<u32>,
    pub access_kind: TableAccessKind,
    /// Catalog-declared object kind. Omitted when no catalog is
    /// attached, the catalog had no entry for the table, or the catalog
    /// names only some of its columns (one built from dbt source tags),
    /// which does not say what kind of object the table is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_kind: Option<TableKind>,
    /// Catalog-presence outcome. Omitted when no catalog was attached;
    /// `true` when the catalog had an entry for the resolved
    /// `(db, schema, name)` triple; `false` when the catalog was
    /// consulted and the table was not found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_catalog: Option<bool>,
    /// Where the catalog was consulted and the table was not found: each
    /// name it was looked for under, the parts the session gives a name
    /// that omits them included (`dbo.Orders`; under a search path of two
    /// schemas, `app.invoice, public.invoice`). Omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub searched_as: Option<String>,
    /// The table is one the session holds: named as a temporary table or a
    /// table variable (T-SQL `#t`, `##t`, `@t`), or one an earlier
    /// statement of the script created temporary and that is still there.
    /// Omitted when `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporary: bool,
    /// The storage credential the read names: Databricks `FROM
    /// delta.`s3://…` WITH (CREDENTIAL my_cred)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<IdentName>,
}

/// The catalog-declared kind of a database object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TableKind {
    Table,
    View,
    MaterializedView,
    ExternalTable,
    /// Session-scoped temporary table.
    Temporary,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TableAccessKind {
    Read,
    Written,
    /// MERGE source-and-target case.
    ReadAndWritten,
    DeletedFrom,
    Updated,
    Truncated,
    InsertedInto,
    /// The table a `CREATE TABLE … AS <query>` makes and fills with the
    /// query's rows.
    Created,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Join"))]
pub struct JoinEvent {
    pub left: TableRef,
    pub right: TableRef,
    /// What the right operand reads its rows from.
    #[serde(default)]
    pub right_source: JoinSource,
    pub kind: JoinKind,
    pub on_columns: Vec<JoinColumnPair>,
    pub on_predicate: Option<Expr>,
    pub source_span: Option<Span>,
    /// `true` when ON has a non-equality filter (e.g. `AND active = TRUE`).
    pub filters_join: bool,
    /// `true` when this join was synthesized from a comma-joined FROM
    /// list (`SELECT … FROM a, b`); `false` for every explicit
    /// `JOIN`-keyword path including `CROSS JOIN`. Customer rules
    /// distinguishing explicit-vs-implicit cross-products predicate
    /// against `kind: cross` AND `implicit: <bool>` together.
    #[serde(default)]
    pub implicit: bool,

    /// Catalog row-count estimate for the left operand's principal
    /// base table. Omitted when no catalog is attached or the catalog
    /// has no estimate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_row_count: Option<u64>,
    /// Catalog row-count estimate for the right operand's principal
    /// base table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_row_count: Option<u64>,
    /// `left_row_count * right_row_count` (saturating). Present only
    /// when both operand estimates are known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cartesian_estimate: Option<u64>,
    /// The columns of an earlier outer join's padded row that this join
    /// drops or is not shown to keep. A column is listed where this join
    /// keeps only the matching rows of the operand holding the row, reads
    /// the column in its condition (or, for a lateral right operand, in
    /// that operand), and is not shown to pass the row with every column
    /// the outer join pads NULL. Each carries its nullability where the
    /// join reads it, with the pad's reason. Empty where nullability is
    /// not analysed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_padded_columns: Vec<ColumnRef>,
}

/// What a join operand reads its rows from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum JoinSource {
    /// A table, view or CTE (or a derived table over one).
    #[default]
    Table,
    /// A table function whose arguments read no column of the other
    /// operand (`dbo.fn(1)`, `range(10)`, `TABLE(my_tvf(1))`).
    TableFunction,
    /// A table function whose arguments read a column of the left
    /// operand, so it is called once per left row (`LATERAL
    /// FLATTEN(input => t.c)`, `CROSS APPLY OPENJSON(t.c)`, `,
    /// UNNEST(t.c)`).
    CorrelatedTableFunction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum JoinKind {
    Inner,
    Left,
    Right,
    FullOuter,
    Cross,
    Lateral,
    Semi,
    Anti,
    /// Snowflake `AS OF JOIN`.
    AsOf,
    NaturalInner,
    NaturalLeft,
    NaturalRight,
    NaturalFullOuter,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct JoinColumnPair {
    pub left: ColumnRef,
    pub right: ColumnRef,
    pub type_compatibility: TypeCompatibility,
    pub fk_relationship: FkRelationshipStatus,
    /// `true` when, on one side of the pair, the columns the join's `ON`
    /// equates hold a key of that side's rows: every column of a primary
    /// or unique key the catalog declares, the columns a `DISTINCT` or
    /// `GROUP BY` of that side makes unique, or any column of a side that
    /// yields at most one row. That side then matches each row of the
    /// other at most once. `false` where no such key is known, and
    /// wherever uniqueness is not analysed.
    #[serde(default)]
    pub unique_key_backed: bool,
    /// `true` when a catalog that lists its tables' keys is attached and
    /// a key was looked for on a side whose column is not one a table
    /// function yields. `false` when no catalog is attached, the catalog
    /// lists no keys (one built from dbt source tags names only some
    /// columns), or uniqueness is not analysed: a `false`
    /// `unique_key_backed` then does not say the schema declares no key,
    /// while a `true` one still holds.
    #[serde(default)]
    pub unique_key_backing_known: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TypeCompatibility {
    Compatible,
    /// Implicit cast inferred between the two types.
    ImplicitCast,
    /// Mismatch likely to require explicit cast or cause coercion error.
    Mismatch,
    /// Catalog absent; cannot decide.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ForeignKeyRelationshipStatus"))]
pub enum FkRelationshipStatus {
    NoFkDefined,
    /// Join columns match a defined FK constraint.
    Matches,
    /// FK exists but join uses different columns.
    Diverges,
    /// Catalog absent; cannot decide.
    Unknown,
}

/// Which `WHEN` clause of a `MERGE` statement a [`PredicateKind::MergeWhen`]
/// originated from. Rules can target a specific branch
/// (e.g. `WHEN NOT MATCHED BY SOURCE` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MergeBranchKind {
    WhenMatched,
    WhenNotMatched,
    /// BigQuery `WHEN NOT MATCHED BY SOURCE`.
    WhenNotMatchedBySource,
}

/// Identifies which SQL clause a predicate originated from. The
/// `join_kind` on `JoinOn` carries the host join's kind so rules can
/// distinguish `INNER JOIN ON p` (constrains both sides) from
/// `LEFT JOIN ON p` (constrains only the right side; null-padded rows
/// still appear).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "site", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "PredicateSite"))]
pub enum PredicateKind {
    /// `WHERE` clause of a `SELECT`.
    Where,
    /// `HAVING` clause.
    Having,
    /// `QUALIFY` clause (Snowflake / BigQuery).
    Qualify,
    /// `JOIN … ON` clause. `join_kind` is the kind of the host join.
    JoinOn { join_kind: JoinKind },
    /// `WHERE` clause of an `UPDATE`. Distinct from
    /// [`PredicateKind::Where`] so rules can target DML-mutating
    /// predicates separately from query filters.
    UpdateWhere,
    /// `WHERE` clause of a `DELETE`.
    DeleteWhere,
    /// `MERGE … ON p` join condition.
    MergeOn,
    /// `WHEN [NOT] MATCHED [BY SOURCE] AND p THEN …` per-branch
    /// predicate of a `MERGE`. `branch_kind` identifies which branch.
    MergeWhen { branch_kind: MergeBranchKind },
    /// `MATCH_CONDITION` clause of a Snowflake `ASOF JOIN`. Distinct
    /// from the join's `ON` clause (which surfaces as `JoinOn { join_kind:
    /// AsOf }`); MATCH_CONDITION is the temporal-ordering predicate.
    AsofMatch,
}

/// One predicate, tagged by its originating clause (`kind:`). Every
/// predicate-bearing clause (WHERE / HAVING / QUALIFY / JOIN ON)
/// appears in the scope's `predicates` list with the same
/// `cross_scope_effects` / `null_effects` shape, so rules compose
/// orthogonally with `kind:` filters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ScopePredicate"))]
pub struct PredicateNode {
    pub kind: PredicateKind,
    pub root: Expr,
    pub scope_id: ScopeIdentity,
    pub source_span: Option<Span>,
    /// Where the condition itself is written, an item it names by alias
    /// included.
    #[serde(skip)]
    pub(crate) extent: Vec<Span>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub null_effects: Vec<PredicateNullEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cross_scope_effects: Vec<PredicateCrossScopeEffect>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "QueryPredicate"))]
pub struct PredicateEvent {
    pub root: Expr,
    pub scope_id: ScopeIdentity,
    pub source_span: Option<Span>,
    /// Per-referenced-column null-handling effects for this predicate.
    /// One entry per column the predicate references, describing how
    /// NULL values interact with the predicate expression.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub null_effects: Vec<PredicateNullEffect>,
    /// Per-referenced-column cross-scope constraint effects for this
    /// predicate. Present when a column resolves through a CTE or
    /// derived table that carries an upstream constraint, enabling
    /// comparison between the upstream constraint and this predicate's
    /// own constraint on the same column.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cross_scope_effects: Vec<PredicateCrossScopeEffect>,
}

/// Cross-scope constraint effect for one (predicate, column) pair.
/// Describes how a predicate's constraint on a column relates to an
/// upstream constraint at a CTE or derived-table boundary.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "UpstreamPredicateEffect"))]
pub struct PredicateCrossScopeEffect {
    pub column: ColumnRef,
    /// The upstream CTE, derived table, or model the column resolves through.
    pub upstream: super::algebra::UpstreamFactsRef,
    /// The upstream constraint that holds on `column` at the CTE /
    /// derived-table boundary.
    pub upstream_constraint: super::algebra::UpstreamConstraint,
    /// The consumer-side constraint that this predicate reduces to.
    /// Omitted when the predicate is not a recognized constraint
    /// shape (function call, arbitrary expression); `relationship` is
    /// `consumer_opaque` in that case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_constraint: Option<super::algebra::UpstreamConstraint>,
    /// Structural relationship between `consumer_constraint` and
    /// `upstream_constraint`. See [`CrossScopeConstraintRelationship`].
    pub relationship: CrossScopeConstraintRelationship,
    /// Where the source writes the literals `upstream_constraint` holds.
    #[serde(skip)]
    pub(crate) upstream_origin: super::algebra::ConstraintOrigin,
    /// Where the source writes the predicate `consumer_constraint` is
    /// read from.
    #[serde(skip, default = "super::identity::TextOrigin::printed")]
    pub(crate) consumer_origin: super::identity::TextOrigin,
}

impl PredicateCrossScopeEffect {
    /// The effect on `column` of the upstream constraint
    /// `upstream_constraint` the boundary `upstream` holds, the consumer's
    /// own constraint `consumer_constraint` relating to it as
    /// `relationship`. The upstream constraint is written at `upstream_at` (`None` for text
    /// outside the statement) and the consumer's predicate at
    /// `consumer_at`: a report masks each where it prints it and that text
    /// is masked.
    pub fn new(
        column: ColumnRef,
        upstream: super::algebra::UpstreamFactsRef,
        upstream_constraint: super::algebra::UpstreamConstraint,
        consumer_constraint: Option<super::algebra::UpstreamConstraint>,
        relationship: CrossScopeConstraintRelationship,
        upstream_at: Option<Span>,
        consumer_at: Span,
    ) -> Self {
        Self {
            column,
            upstream,
            upstream_constraint,
            consumer_constraint,
            relationship,
            upstream_origin: super::algebra::ConstraintOrigin::of(upstream_at),
            consumer_origin: super::identity::TextOrigin::Value(consumer_at),
        }
    }
}

/// An effect as it serializes: each secret a constraint's values hold
/// masked where a report prints it
/// (`super::algebra::ConstraintOrigin::printed`).
impl Serialize for PredicateCrossScopeEffect {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out = serializer.serialize_struct("PredicateCrossScopeEffect", 5)?;
        out.serialize_field("column", &self.column)?;
        out.serialize_field("upstream", &self.upstream)?;
        out.serialize_field(
            "upstream_constraint",
            &self
                .upstream_constraint
                .printed(&|text| self.upstream_origin.printed(text)),
        )?;
        match &self.consumer_constraint {
            Some(consumer) => out.serialize_field(
                "consumer_constraint",
                &consumer.printed(&|text| self.consumer_origin.printed_text(text)),
            )?,
            None => out.skip_field("consumer_constraint")?,
        }
        out.serialize_field("relationship", &self.relationship)?;
        out.end()
    }
}

/// Relationship between a predicate's constraint and the upstream constraint
/// on the same column at a CTE or derived-table boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "schema",
    schemars(rename = "UpstreamConstraintRelationship")
)]
pub enum CrossScopeConstraintRelationship {
    /// The consumer-side predicate could not be reduced to a
    /// recognized constraint shape (function call, arbitrary
    /// expression). No comparison against the upstream constraint was
    /// performed.
    ConsumerOpaque,
    /// The predicate's constraint and the upstream constraint are mutually
    /// exclusive — no row admitted by the upstream satisfies the predicate.
    /// A query reading from this upstream will return zero rows.
    Disjoint,
    /// The predicate's constraint and the upstream constraint are compatible
    /// — they share at least one satisfying value.
    NonDisjoint,
}

/// Per-column null-handling properties of a single predicate. Describes
/// how the predicate interacts with NULL values for the referenced column:
/// whether the column can be NULL at the predicate site, whether the
/// predicate silently drops NULL rows, and whether an explicit null guard
/// is present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "PredicateNullHandling"))]
pub struct PredicateNullEffect {
    pub column: ColumnRef,
    pub drops_null_row: bool,
    pub null_addressed: bool,
    /// `true` when the column is NULL in a row an outer join pads and the
    /// predicate is not shown to pass that row, every column of the padded
    /// row it reads NULL together: it is shown to reject it, or what it
    /// does with it is not decided.
    #[serde(default)]
    pub drops_padded_row: bool,
    pub aggregate_derived: bool,
    /// `true` when the predicate compares the column itself (not wrapped
    /// in a function) with `<>`, `!=`, `<> ANY (…)`, `<> ALL (…)` or
    /// `NOT IN`, over a list or a subquery.
    #[serde(default)]
    pub inequality_compared: bool,
    /// `true` when the column is compared directly to a literal `NULL`
    /// (for example `col = NULL`, `col > NULL`) with a comparison
    /// operator. Such comparisons are always UNKNOWN and match no rows;
    /// `IS NULL` / `IS NOT NULL` is almost always intended. The
    /// null-safe operators (`IS DISTINCT FROM`, `<=>`) do not set this.
    /// `null_literal_operators` says which operators compared it.
    #[serde(default)]
    pub null_literal_compared: bool,
    /// The operator of each comparison of the column itself (not wrapped
    /// in a function) with a literal `NULL`, each once, in the order the
    /// predicate writes them: `col = NULL` gives `eq`, `col <> NULL` and
    /// `col != NULL` give `not_eq`, `NULL < col` gives `lt`. Every other
    /// comparison of the column in the predicate leaves it as it is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub null_literal_operators: Vec<ComparisonOp>,
    /// `true` when an inner join's condition below the predicate rejects
    /// NULL for the column and no outer join pads it after: the join
    /// drops the rows where it is NULL, so the rows the predicate reads
    /// hold a value whatever the catalog declares.
    #[serde(default)]
    pub inner_join_key_protected: bool,
    /// Source span of the enclosing predicate (same as the parent
    /// predicate's `source_span`). Lets per-witness emissions walking
    /// `null_effects` anchor the finding at the WHERE / QUALIFY clause
    /// rather than at the statement root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "JoinCondition"))]
pub struct JoinPredicateEvent {
    pub root: Expr,
    pub scope_id: ScopeIdentity,
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Projection"))]
pub struct ProjectionEvent {
    pub expr: Expr,
    pub alias: Option<IdentName>,
    pub kind: ProjectionKind,
    pub nullability: Nullability,
    pub taint_labels: Vec<TaintLabel>,
    /// How this column relates to its classified source value (when
    /// tainted): whether it can surface the value or only a collapsed
    /// statistic. `Value` when untainted or value-preserving.
    #[serde(default)]
    pub value_exposure: super::catalog::ValueExposure,
    pub lineage: Option<ColumnLineage>,
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProjectionKind {
    Column,
    Expression,
    Aggregate,
    Window,
    StarUnqualified,
    StarQualified {
        table_alias: IdentName,
    },
    StarReplace {
        replacements: Vec<super::expr::StarRename>,
    },
    StarExclude {
        excluded: Vec<IdentName>,
    },
    StarRename {
        renames: Vec<super::expr::StarRename>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Aggregation"))]
pub struct AggregateEvent {
    pub function: AggregateFunction,
    pub args: Vec<Expr>,
    pub distinct: bool,
    pub filter: Option<Expr>,
    pub within_group: Option<Vec<Expr>>,
    pub scope_id: ScopeIdentity,
    pub source_span: Option<Span>,
    pub on_nullable_argument: bool,
    pub deterministic: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AggregateFunction {
    Count,
    CountDistinct,
    CountStar,
    Sum,
    Avg,
    Min,
    Max,
    StddevPop,
    StddevSamp,
    VarPop,
    VarSamp,
    ArrayAgg,
    StringAgg,
    ListAgg,
    BoolAnd,
    BoolOr,
    JsonAgg,
    JsonObjectAgg,
    PercentileCont,
    PercentileDisc,
    Median,
    Mode,
    BitAnd,
    BitOr,
    BitXor,
    /// Dialect-specific aggregate. Predicate match against
    /// `function.kind: other` + `function.other.raw: { matches: ... }`.
    Other(IdentName),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "WindowFunctionCall"))]
pub struct WindowEvent {
    pub function: super::expr::WindowFunctionName,
    pub args: Vec<Expr>,
    pub partition_by: Vec<Expr>,
    pub order_by: Vec<OrderByEvent>,
    pub frame: Option<WindowFrame>,
    pub deterministic: bool,
    pub partition_high_cardinality: bool,
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct WindowFrame {
    pub kind: WindowFrameKind,
    pub start: WindowFrameBound,
    pub end: WindowFrameBound,
    pub exclusion: Option<WindowFrameExclusion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "WindowFrameType"))]
pub enum WindowFrameKind {
    Rows,
    Range,
    Groups,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WindowFrameBound {
    UnboundedPreceding,
    UnboundedFollowing,
    CurrentRow,
    Preceding { offset: Expr },
    Following { offset: Expr },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WindowFrameExclusion {
    CurrentRow,
    Group,
    Ties,
    NoOthers,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "OrderByClause"))]
pub struct OrderByEvent {
    pub expr: Expr,
    pub direction: OrderDirection,
    pub nulls: NullsOrdering,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OrderDirection {
    Asc,
    Desc,
    /// Engine-defined default for the dialect.
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NullsOrdering {
    First,
    Last,
    /// Engine-defined default for the dialect.
    Default,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct LimitEvent {
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "StarProjection"))]
pub struct StarProjectionEvent {
    pub kind: ProjectionKind,
    pub expanded_count: Option<u32>,
    pub source_span: Option<Span>,
}

/// Reference to a subquery in a scope. The full subquery facts live on
/// `Expr::Subquery` when the subquery is part of an expression; this
/// type is the referent on `ScopeFacts.scalar_subqueries`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Subquery"))]
pub struct SubqueryRef {
    pub kind: super::expr::SubqueryKind,
    pub correlated: bool,
    pub scope_id: ScopeIdentity,
    pub source_span: Option<Span>,
    /// Where the subquery sits in the enclosing scope's clause tree.
    /// Rules that target projection-only idioms can match
    /// `position: projection`; rules indifferent to position can omit
    /// the field.
    #[serde(default)]
    pub position: SubqueryPosition,
}

/// Where a subquery sits in the enclosing scope's clause tree.
/// `Other` covers less common positions (LIMIT / OFFSET, ORDER BY,
/// GROUP BY keys, defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SubqueryPosition {
    /// SELECT-list expression (direct or nested inside a function call
    /// / CASE / etc.).
    Projection,
    /// WHERE-clause expression.
    Where,
    /// HAVING-clause expression.
    Having,
    /// QUALIFY-clause expression (Snowflake / Databricks).
    Qualify,
    /// JOIN ON-clause expression.
    JoinOn,
    /// Any position not listed above.
    #[default]
    Other,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "TableFunctionCall"))]
pub struct TableFunctionEvent {
    /// The call, as a call in an expression is published: the function's
    /// name and each argument (one written in a grammar no expression has
    /// is opaque).
    pub call: FuncCallExpr,
    /// Whether the function is one the engine's function catalog holds,
    /// which holds the same names for every dialect.
    #[serde(default)]
    pub origin: FunctionOrigin,
    /// Whether the select list of the call's query reads a column the
    /// call yields: directly, through a window or aggregate the list
    /// reads that reads one, through the arguments of another call whose
    /// columns it reads (`UNNEST(a.c) AS u1, UNNEST(u1.y) AS u2` selecting
    /// `u2` reads `u1`), or by a star that covers the call (`*`, `f.*`).
    #[serde(default)]
    pub columns_selected: bool,
    pub alias: Option<IdentName>,
    /// Written after `LATERAL`.
    pub lateral: bool,
    pub source_span: Option<Span>,
}

/// A table function a statement reads rows from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FunctionRead {
    /// The function's name: as written, or the function catalog's name
    /// for a function it holds.
    pub name: IdentName,
    #[serde(default)]
    pub origin: FunctionOrigin,
    pub source_span: Option<Span>,
}

/// Where a called function is defined.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FunctionOrigin {
    /// A function the engine's function catalog holds (`FLATTEN`, `UNNEST`,
    /// `OPENJSON`, `STRING_SPLIT`, `jsonb_array_elements`). The catalog
    /// holds the same names for every dialect, so a user's function named
    /// like another dialect's built-in is one too.
    BuiltIn,
    /// Any other function: a user-defined or catalog function
    /// (`dbo.orders_for`, `my_tvf`), or a built-in the function catalog
    /// does not hold.
    #[default]
    User,
}

/// Per-column constraint facts. Carries the individual comparisons
/// observed on the column (equality, inequality, range bounds, null
/// checks) and inconsistencies detected when all of those comparisons
/// are taken together. Comparison values are stored as strings.
/// Multiple inconsistencies can co-occur on the same column.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ColumnConstraintChange"))]
pub struct ColumnConstraintEvent {
    pub column: IdentName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<Span>,

    /// `col = lit` comparisons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub eq_values: Vec<WrittenText>,

    /// `col <> lit` / `col != lit` comparisons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_eq_values: Vec<WrittenText>,

    /// `col > lit` / `col >= lit` comparisons. Plural because the same
    /// column can carry multiple lower bounds (e.g., `x > 3 AND x > 5`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lower_bounds: Vec<RangeBoundFact>,

    /// `col < lit` / `col <= lit` comparisons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upper_bounds: Vec<RangeBoundFact>,

    /// `true` when the column has an `IS NULL` check.
    #[serde(default)]
    pub is_null_asserted: bool,

    /// `true` when the column has an `IS NOT NULL` check.
    #[serde(default)]
    pub is_not_null_asserted: bool,

    /// Inconsistencies detected when all comparisons on this column
    /// are taken together.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomalies: Vec<ColumnConstraintAnomaly>,
}

/// One bound from a column's range list (`lower_bounds` or
/// `upper_bounds`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "RangeBound"))]
pub struct RangeBoundFact {
    /// The literal value as a string (compared numerically when
    /// possible by the predicate engine).
    pub value: WrittenText,
    /// `true` for `>=` / `<=`; `false` for `>` / `<`.
    pub inclusive: bool,
}

/// An inconsistency detected when all comparisons on a column are
/// taken together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ColumnConstraintIssue"))]
pub enum ColumnConstraintAnomaly {
    /// Equality or null comparisons on this column have no common
    /// satisfying value (e.g., `x = 1 AND x = 2`, `x = 1 AND x IS
    /// NULL`).
    EqualityDisjoint,
    /// Range bounds describe an empty interval (e.g., `x > 10 AND
    /// x < 5`, `x >= 10 AND x < 10`).
    RangeEmpty,
    /// One comparison on this column is implied by another (e.g.,
    /// `x > 3` is implied by `x > 5`).
    AtomSubsumed,
}

/// One predicate true for every non-NULL value of `column`: an
/// OR-disjunction whose branches together cover the entire value space,
/// or the column compared with itself. It filters at most the rows where
/// the column is NULL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "RedundantOrClause"))]
pub struct OrTautologyEvent {
    pub column: IdentName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "SetOperation"))]
pub struct SetOpEvent {
    pub kind: SetOpKind,
    pub branch_count: u32,
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "SetOperationType"))]
pub enum SetOpKind {
    Union,
    UnionAll,
    Intersect,
    IntersectAll,
    Except,
    ExceptAll,
    Minus,
}
