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
    /// The function, by every part of its name, those the call leaves out as
    /// the session gives them: as a `CREATE FUNCTION` names it. Omitted for a
    /// function the dialect builds in, and for syntax written as a call
    /// (`EXTRACT(YEAR FROM d)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<TableRef>,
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
    /// A multi-table insert's `WHEN` condition.
    MultiInsertWhen,
    /// An insert's `ON CONFLICT … DO UPDATE … WHERE`.
    ConflictUpdateWhere,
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
            PredicateKind::MultiInsertWhen => Self::MultiInsertWhen,
            PredicateKind::ConflictUpdateWhere => Self::ConflictUpdateWhere,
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
#[cfg_attr(feature = "schema", schemars(rename = "NestedQuery"))]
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
    /// The variables `SELECT … INTO` assigns the row to, in written order,
    /// each by its name without a `:` reference mark (`INTO :v` assigns
    /// `v`; MySQL's `INTO @v` assigns the user variable `@v`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assigns_variables: Vec<IdentName>,
    /// T-SQL `OPTION ( … )`: each hint the statement gives the optimizer,
    /// in written order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_hints: Vec<QueryHintEvent>,
    /// The optimizer hints a `/*+ … */` after a `SELECT` gives (MySQL
    /// `/*+ MAX_EXECUTION_TIME(1000) */`, Databricks `/*+ BROADCAST(c) */`),
    /// in written order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<OptimizerHintEvent>,
    /// The XML namespaces a T-SQL `WITH XMLNAMESPACES ( … )` declares.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xml_namespaces: Vec<XmlNamespaceEvent>,

    /// The statement's outer query has a `WHERE`: an `UPDATE` or `DELETE`
    /// its own, an `INSERT … SELECT` or `CREATE … AS SELECT` its query's.
    /// A `MERGE` always has one, its `ON`. A set operation (`UNION`,
    /// `INTERSECT`, `EXCEPT`, `MINUS`) has one only when every branch has
    /// one: a branch without one reads its tables whole. The `WHERE` of a
    /// CTE or derived table counts where the outer query's rows come
    /// through it unchanged: one read on a side no outer join pads, whose
    /// body only filters, projects or sorts its rows (`WITH done AS
    /// (SELECT … WHERE status = 'done') SELECT … FROM done`). A `WHERE` in
    /// a subquery does not count, except in a condition or a value a
    /// statement has no query around (`IF EXISTS (SELECT …)`, `CALL p((SELECT
    /// …))`), which has one where each query in it does.
    pub has_where: bool,
    /// The predicate that bounds the statement (an `UPDATE` / `DELETE`
    /// `WHERE`, a `MERGE … ON`, the outer scope's `WHERE`) holds on every
    /// row: `1 = 1`, `TRUE`, `x IS NULL OR x IS NOT NULL`, or `x = x` and
    /// `x IS NOT NULL` where the catalog declares `x` NOT NULL. For a set
    /// operation, the `WHERE` of some branch that reads a table does. Where
    /// the rows of the outer query, or of the branch, also pass the `WHERE`
    /// of a CTE or derived table (`has_where`), every one of those
    /// predicates and its own does.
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
    /// `writes_table`. A SQL Server `#` table and a PostgreSQL temporary table
    /// are in none.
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
    /// one temporal-typed (DATE / TIME / TIMESTAMP) column, in the catalog
    /// or in a `CREATE TABLE` or `ADD COLUMN` of the files checked. Pairs
    /// with `temporal_gating_expressions` to identify join patterns
    /// involving temporal columns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub temporal_join_tables: Vec<TemporalJoinTable>,

    /// Predicates in WHERE / JOIN-ON / QUALIFY / MERGE / UPDATE /
    /// DELETE that reference a temporal function or a temporal column
    /// from one of the `temporal_join_tables`. Column-reference entries
    /// need the column's type to be known; function-call entries (e.g.
    /// `CURRENT_DATE`) do not.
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
    /// One entry per distinct `(table, column_name)` pair. A subquery's own
    /// facts list those the subquery reads, its nested subqueries' included. Derived-table,
    /// CTE, VALUES, and TVF column references are excluded. The
    /// `in_catalog` field reports the catalog-lookup outcome:
    /// `true` — the catalog declared the column on the table;
    /// `false` — the catalog declared the table but not this column;
    /// omitted — no catalog attached or the table was absent from the
    /// catalog.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references_column: Vec<ColumnReferenceEvent>,

    /// Each column an `INSERT` (its column list, a multi-table `INTO` too),
    /// an `UPDATE … SET` assignment, a `MERGE` branch or the update action
    /// of an upsert (`ON CONFLICT … DO UPDATE`, `ON DUPLICATE KEY UPDATE`)
    /// writes, catalog or not. An `INSERT` that lists no columns writes
    /// every column of its table: those the attached catalog gives the
    /// table, else those the statement names (an upsert's `EXCLUDED.c`).
    /// Where a catalog is attached, each carries the classification tags
    /// of the column and those of the value written.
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

    /// PostgreSQL `INSERT … OVERRIDING { SYSTEM | USER } VALUE`: whether
    /// the values written replace an identity column's generated ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overriding: Option<OverridingValueFacts>,

    /// Whether an insert may add the columns its source returns that its
    /// target lacks: Databricks `INSERT WITH SCHEMA EVOLUTION INTO t …`, or
    /// a `COPY INTO` whose copy options set `'mergeSchema' = 'true'`. False
    /// for any other statement.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insert_schema_evolution: bool,

    /// T-SQL table hints applied to a table reference or to the target of
    /// an INSERT, UPDATE, DELETE or MERGE in this statement. One entry per
    /// hint.
    /// Empty when no hint was present or when the statement is not
    /// T-SQL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_hints: Vec<TableHintFact>,
    /// Each MySQL index hint (`USE INDEX (…)`, `FORCE KEY FOR JOIN (…)`,
    /// `IGNORE INDEX FOR ORDER BY (…)`) on a table the statement reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub index_hints: Vec<IndexHintFact>,

    /// The columns of the relation the statement returns, or that its
    /// view, materialized view, dynamic table or `CREATE TABLE … AS`
    /// makes, in order, each with what analysis shows of it. Stated where
    /// the statement is compared with another version of it; empty
    /// elsewhere, and for a statement that returns no rows (an `INSERT`,
    /// `UPDATE`, `DELETE`, `MERGE`). A `*` the query does not expand adds
    /// none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_columns: Vec<super::diff::OutputColumnFact>,

    /// What a write does with a row that duplicates an existing row's
    /// unique key, or whose write raises an error the statement ignores:
    /// MySQL `INSERT` / `UPDATE` / `DELETE IGNORE` and `CREATE TABLE …
    /// IGNORE AS`, PostgreSQL `ON CONFLICT … DO NOTHING` skip the row;
    /// `ON CONFLICT … DO UPDATE` and MySQL `ON DUPLICATE KEY UPDATE`
    /// update the existing row; MySQL `REPLACE` and `CREATE TABLE …
    /// REPLACE AS` replace it. Absent where the statement says none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<ConflictFacts>,

    /// The statement returns the rows it writes to its caller: PostgreSQL
    /// `RETURNING`, T-SQL `OUTPUT` with no `INTO`, or the `OUTPUT` after
    /// one. False for any other statement.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub returns_rows: bool,

    /// A multi-table insert's branches (Snowflake `INSERT ALL` / `INSERT
    /// FIRST`). Absent for any other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_insert: Option<MultiInsertFacts>,
    /// Where each condition of the query and of its subqueries is written.
    #[serde(skip)]
    pub(crate) clauses: Vec<(Span, ClauseSite)>,
}

/// A multi-table insert ([`QueryFacts::multi_insert`]): which of its
/// branches write a row of its source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MultiInsertFacts {
    /// `all`: every branch whose condition a row meets writes it; `first`:
    /// only the first such branch does.
    pub mode: MultiInsertMode,
    /// The branches, in order.
    pub branches: Vec<MultiInsertBranchFacts>,
}

/// Which branches of a multi-table insert write a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MultiInsertMode {
    All,
    First,
}

/// One branch of a multi-table insert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MultiInsertBranchFacts {
    pub kind: MultiInsertBranchKind,
    /// The tables its `INTO` clauses write, in order.
    pub targets: Vec<TableRef>,
}

/// What decides whether a branch of a multi-table insert writes a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MultiInsertBranchKind {
    /// `WHEN condition THEN INTO …`: the rows that meet its condition
    /// (a predicate at site `multi_insert_when`).
    When,
    /// `ELSE INTO …`: the rows no `WHEN` condition holds for.
    Else,
    /// The `INTO` clauses of an `INSERT ALL` with no `WHEN`: every row.
    Unconditional,
}

/// What a write does with a row that duplicates an existing row's unique
/// key ([`QueryFacts::conflict`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ConflictFacts {
    pub action: ConflictHandling,
    /// The name MySQL's `INSERT … AS new` gives the row the statement
    /// proposes, which `ON DUPLICATE KEY UPDATE` reads (`new.amount`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_alias: Option<super::identity::IdentName>,
    /// The constraint PostgreSQL's `ON CONFLICT ON CONSTRAINT name` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_constraint: Option<super::identity::IdentName>,
    /// The columns PostgreSQL's `ON CONFLICT (…)` names: the unique key
    /// that decides a conflict. Empty where none is named.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_columns: Vec<super::identity::IdentName>,
}

/// What happens to a conflicting row (`query.conflict.action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConflictHandling {
    /// The row is not written.
    SkipRow,
    /// The existing row is updated.
    UpdateRow,
    /// The existing row is deleted and the new one written.
    ReplaceRow,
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
            assigns_variables,
            query_hints,
            hints,
            xml_namespaces,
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
            overriding,
            insert_schema_evolution,
            table_hints,
            index_hints,
            output_columns,
            conflict,
            returns_rows,
            multi_insert,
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
            && assigns_variables.is_empty()
            && query_hints.is_empty()
            && hints.is_empty()
            && xml_namespaces.is_empty()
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
            && conflict.is_none()
            && !*returns_rows
            && multi_insert.is_none()
            && references_column.is_empty()
            && written_columns.is_empty()
            && merge.is_none()
            && target_rows.is_none()
            && overwrite.is_none()
            && insert_columns.is_none()
            && overriding.is_none()
            && !insert_schema_evolution
            && table_hints.is_empty()
            && index_hints.is_empty()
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
        } = self;
        tables.is_empty()
            && joins.is_empty()
            && where_predicates.is_empty()
            && join_predicates.is_empty()
            && having_predicates.is_empty()
            && predicates.is_empty()
            && projections.is_empty()
            && group_by.is_empty()
            && grouping_sets.is_none()
            && pivots.is_empty()
            && unpivots.is_empty()
            && match_recognize.is_empty()
            && select_as.is_none()
            && locking.is_empty()
            && result_format.is_none()
            && partitioning.is_none()
            && modifiers.is_empty()
            && privacy.is_none()
            && connect_by.is_none()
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

/// A MySQL select option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SelectModifier {
    HighPriority,
    /// The tables are joined in the order written.
    StraightJoin,
    SqlSmallResult,
    SqlBigResult,
    SqlBufferResult,
    SqlNoCache,
    SqlCalcFoundRows,
}

/// A BigQuery privacy clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Privacy"))]
pub struct PrivacyEvent {
    pub kind: PrivacyKind,
    /// The column that names who each row is about, where an option gives
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_unit_column: Option<IdentName>,
    /// Each `key = value` of its `OPTIONS ( … )`, the key lowercase
    /// (`epsilon`, `delta`, `threshold`, `max_groups_contributed`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<PrivacyOption>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PrivacyKind {
    /// Noise is added to each aggregate.
    DifferentialPrivacy,
    /// Groups of fewer privacy units than the threshold are dropped.
    AggregationThreshold,
}

/// One option of a privacy clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct PrivacyOption {
    pub key: String,
    pub value: Expr,
}

/// `[START WITH …] CONNECT BY [NOCYCLE] …`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ConnectBy"))]
pub struct ConnectByEvent {
    /// Which rows the walk starts from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_with: Option<Expr>,
    /// How a row is joined to its parent: `PRIOR` marks the parent's value.
    pub connect: Expr,
    /// The columns read of the parent row, under `PRIOR`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_columns: Vec<IdentName>,
    /// `NOCYCLE`: a cycle ends the walk instead of failing it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nocycle: bool,
}

/// Snowflake `RESAMPLE ( … )` on a read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Resample"))]
pub struct ResampleFact {
    /// The time-series column rows are spaced along.
    pub using: IdentName,
    /// The step between rows.
    pub increment: Expr,
    /// The columns each series is kept apart by.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partition_by: Vec<IdentName>,
}

/// BigQuery `SELECT AS STRUCT | AS VALUE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SelectAsKind {
    /// Each row is one value of a struct of the select list.
    Struct,
    /// Each row is the one value the select list gives.
    Value,
}

/// One row-locking clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Locking"))]
pub struct LockingEvent {
    pub strength: LockStrength,
    /// The tables `OF` names, as written; empty where it names none (every
    /// table of the query is locked).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub of: Vec<IdentName>,
    /// What the lock does when a row is locked already.
    pub wait: LockWait,
    /// Oracle-style `WAIT n`: how long the lock waits, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_seconds: Option<Expr>,
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LockStrength {
    /// `FOR UPDATE`.
    Update,
    /// `FOR NO KEY UPDATE`.
    NoKeyUpdate,
    /// `FOR SHARE`, `LOCK IN SHARE MODE`.
    Share,
    /// `FOR KEY SHARE`.
    KeyShare,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LockWait {
    /// The lock waits for the row: no wait clause, or `WAIT n`.
    Wait,
    /// `NOWAIT`: the statement fails.
    Nowait,
    /// `SKIP LOCKED`: the row is left out.
    SkipLocked,
}

/// T-SQL `FOR JSON | XML | BROWSE`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ResultFormat"))]
pub struct ResultFormatEvent {
    pub format: ResultFormat,
    /// The mode written after `JSON` or `XML`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ResultMode>,
    pub source_span: Option<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ResultFormat {
    Json,
    Xml,
    /// `FOR BROWSE`: rows are returned with the keys to update them by.
    Browse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ResultMode {
    Raw,
    Auto,
    Explicit,
    Path,
}

/// Databricks `DISTRIBUTE BY | SORT BY | CLUSTER BY` keys, each in written
/// order.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Partitioning"))]
pub struct PartitioningEvent {
    /// Rows of one key value go to one partition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub distribute_by: Vec<OrderByEvent>,
    /// Rows are sorted within each partition, not across them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sort_by: Vec<OrderByEvent>,
    /// `DISTRIBUTE BY` and `SORT BY` the same keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cluster_by: Vec<OrderByEvent>,
}

/// One T-SQL query hint (`OPTION (RECOMPILE, MAXDOP 1)`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "QueryHint"))]
pub struct QueryHintEvent {
    /// The hint's words, lowercased and joined by `_` (`recompile`,
    /// `maxdop`, `hash_join`, `optimize_for`).
    pub kind: String,
    /// The number the hint writes (`MAXDOP 1`, `MAXRECURSION 10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    pub source_span: Option<Span>,
}

/// One optimizer hint of a `/*+ … */`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "OptimizerHint"))]
pub struct OptimizerHintEvent {
    /// The hint's name, lowercase (`broadcast`, `max_execution_time`).
    pub name: String,
    /// Each argument between its parentheses, as written (`c`, `1000`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    pub source_span: Option<Span>,
}

/// One namespace `WITH XMLNAMESPACES` declares.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "XmlNamespace"))]
pub struct XmlNamespaceEvent {
    /// The prefix; absent for the `DEFAULT` namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<IdentName>,
    pub uri: String,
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
    /// The hint's keyword, uppercase (`READPAST`, `UPDLOCK`, `INDEX`):
    /// `kind` names the common ones, this every one.
    pub keyword: String,
}

/// One MySQL index hint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "IndexHint"))]
pub struct IndexHintFact {
    pub kind: IndexHintKind,
    /// `FOR JOIN | ORDER BY | GROUP BY`; absent where the hint applies to
    /// every part of the query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<IndexHintScope>,
    /// The indexes named; empty for `USE INDEX ()`, which uses none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indexes: Vec<IdentName>,
    /// The table the hint is written on.
    pub table: TableRef,
    pub source_span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum IndexHintKind {
    /// Only these indexes are considered.
    Use,
    /// One of these is used; a table scan only where none can be.
    Force,
    /// These are not used.
    Ignore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum IndexHintScope {
    Join,
    OrderBy,
    GroupBy,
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
    /// `TABLOCK` — table-level lock (shared; exclusive on an `INSERT`'s
    /// target under some conditions, which the keyword alone does not state).
    #[serde(rename = "tablock")]
    TabLock,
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
    /// (n) [PERCENT]` / `DELETE TOP (n) [PERCENT]` / `INSERT TOP (n)` /
    /// `MERGE TOP (n)`, MySQL `UPDATE … LIMIT n` / `DELETE … LIMIT n`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap: Option<RowCapFacts>,
    /// MySQL `UPDATE / DELETE … ORDER BY k LIMIT n`: the order that decides
    /// which rows the cap keeps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order_by: Vec<OrderByEvent>,
    /// `WHERE CURRENT OF [GLOBAL] c`: the statement writes only the row
    /// the cursor is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_of: Option<CurrentOfFacts>,
}

/// The cursor a positioned `UPDATE` or `DELETE` writes the current row of.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CurrentOfFacts {
    /// The cursor's name (a T-SQL cursor variable included).
    pub cursor: IdentName,
    /// T-SQL `GLOBAL`: the connection's cursor, not the batch's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub global: bool,
}

/// A partition column of Databricks' `INSERT … PARTITION (k = v, …)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct PartitionValueFact {
    pub column: IdentName,
    /// The value the inserted rows take in the column; absent for a column
    /// whose value each row gives (a dynamic partition).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Expr>,
}

/// PostgreSQL `OVERRIDING { SYSTEM | USER } VALUE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OverridingValueFacts {
    /// The values written replace the identity column's generated ones.
    System,
    /// The values written for an identity column are discarded for
    /// generated ones.
    User,
}

/// Which target columns a `MERGE` branch's `UPDATE` or `INSERT` writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MergeBranchColumns {
    /// Those it lists: `UPDATE SET a = …`, `INSERT (a, b) VALUES (…)`.
    Listed,
    /// Every column, from the source's column of its name: `UPDATE SET *`,
    /// `INSERT *`, `UPDATE ALL BY NAME`, `INSERT ALL BY NAME`.
    AllByName,
    /// Every column, from the source value at its position: BigQuery
    /// `INSERT ROW`, `INSERT VALUES (…)` with no column list.
    AllByPosition,
    /// Every column takes its default: PostgreSQL `INSERT DEFAULT VALUES`.
    AllDefaults,
}

/// How an insert matches its source's columns to its target's
/// (`query.insert_columns`).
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

/// What an insert replaces (`query.overwrite`).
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
/// (`query.target_rows.written[].join`).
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
    /// Redshift `REMOVE DUPLICATES`, written in place of the branches:
    /// matched target rows are updated from the source, unmatched source
    /// rows inserted, and duplicate matched target rows deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remove_duplicates: bool,
    /// The statement's `WHEN …` branches, in source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<MergeBranchFacts>,
}

/// A written column or a select item whose sources are all given.
fn every_source() -> bool {
    true
}

/// A column an `INSERT`, an `UPDATE … SET` assignment, a `MERGE` branch or
/// an upsert's update action writes.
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
    /// The table columns the written value is drawn from, as a projection's
    /// `sources`: `INSERT INTO report (contact) SELECT email FROM customers`
    /// draws `report.contact` from `customers.email`. A `MERGE` that writes
    /// the column in several branches lists what all of them draw on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<ColumnRef>>,
    /// The table columns the value is drawn from as the statement itself
    /// reads them, through its own CTEs and derived tables and no further:
    /// `e` of a view `v` over `customers.email` is `v.e`, where `sources`
    /// gives `customers.email`. A value a variable holds is drawn from what
    /// the statement that set it read. Absent where the same as `sources`,
    /// and where `sources` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_sources: Option<Vec<ColumnRef>>,
    /// `false` where `sources` and the value's classification may lack some:
    /// the value is made from one the script does not show, such as a
    /// procedure's parameter, or from what a user's own function returns, or
    /// an earlier statement left values in a source that Lexega can't trace,
    /// such as rows loaded from a file. A parameter
    /// that only picks rows (`WHERE id = @id`) does not count. Absent where
    /// they lack none.
    #[serde(default = "every_source", skip_serializing_if = "Clone::clone")]
    pub complete: bool,
    /// The assignment, the `INSERT` column or the `MERGE` action that
    /// writes the column.
    pub source_span: Option<Span>,
    /// The field or property path the write sets inside the column
    /// (`SET shipping.city = …`, T-SQL `SET Location.STSrid = …`). Empty
    /// where it sets the whole column.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<IdentName>,
    /// T-SQL `SET col .WRITE (expr, @offset, @length)`: only part of the
    /// column's value is replaced.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub slice: bool,
    /// T-SQL `SET col.Method(…)`: the method of the column's user-defined
    /// type that changes its value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<IdentName>,
    /// The column takes its default: `DEFAULT` in `VALUES`, `SET c =
    /// DEFAULT`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
    /// The expression written, where the statement writes one: an
    /// assignment's value, a `VALUES` item. Absent for a column written
    /// from a query's position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Expr>,
}

/// One `WHEN …` branch of a `MERGE` statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Which target columns an `UPDATE` or `INSERT` branch writes. Absent
    /// on a `DELETE` or `DO NOTHING` branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<MergeBranchColumns>,
    /// Databricks `SET * EXCEPT (a, b)`, `INSERT * EXCEPT (a)`: the columns
    /// left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<IdentName>,
    /// PostgreSQL `INSERT … OVERRIDING { SYSTEM | USER } VALUE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overriding: Option<OverridingValueFacts>,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "DroppedObjectType"))]
pub enum DroppedObjectKind {
    Table,
    View,
    Stream,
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

/// A source table that declares at least one temporal-typed column, in
/// the catalog or in the files checked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TemporalJoinTable {
    pub table: TableRef,
    /// Names of columns on `table` whose declared data type is of a
    /// temporal kind (DATE / TIME / TIMESTAMP / TIMESTAMP_NTZ /
    /// TIMESTAMP_TZ / TIMESTAMP_LTZ, or the dialect's equivalent).
    pub temporal_column_names: Vec<IdentName>,
    /// The table is one the session holds: named as a temporary table
    /// (T-SQL `#t`, `##t`), or one an earlier statement of the script
    /// created temporary and that is still there. Omitted when `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporary: bool,
    /// Whether the statement joins it to another table of the list. Tables
    /// that only the branches of a `UNION` read, one each, are not joined.
    /// Omitted when `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub joined: bool,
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
    /// What the `GROUP BY` says beyond its keys: `ROLLUP`, `CUBE`,
    /// `GROUPING SETS`, `DISTINCT`, T-SQL's `ALL`. Omitted for keys alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grouping_sets: Option<GroupingEvent>,
    /// Each `PIVOT` over a FROM item of the scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pivots: Vec<PivotEvent>,
    /// Each `UNPIVOT` over a FROM item of the scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unpivots: Vec<UnpivotEvent>,
    /// Each `MATCH_RECOGNIZE` over a FROM item of the scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_recognize: Vec<MatchRecognizeEvent>,
    /// BigQuery `SELECT AS STRUCT | AS VALUE`: the shape of each row the
    /// scope returns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select_as: Option<SelectAsKind>,
    /// Each row lock the scope's query takes (`FOR UPDATE`, `FOR SHARE OF o
    /// SKIP LOCKED`, MySQL `LOCK IN SHARE MODE`), in written order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locking: Vec<LockingEvent>,
    /// The form a T-SQL `FOR JSON | XML | BROWSE` returns the scope's rows
    /// in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_format: Option<ResultFormatEvent>,
    /// Databricks `DISTRIBUTE BY`, `SORT BY` and `CLUSTER BY`: how the
    /// scope's rows are spread over partitions and sorted in each.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partitioning: Option<PartitioningEvent>,
    /// MySQL's select options (`HIGH_PRIORITY`, `STRAIGHT_JOIN`, …), in
    /// written order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modifiers: Vec<SelectModifier>,
    /// BigQuery `WITH DIFFERENTIAL_PRIVACY | AGGREGATION_THRESHOLD OPTIONS (
    /// … )`: how the scope's aggregates protect who the rows are about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy: Option<PrivacyEvent>,
    /// `START WITH … CONNECT BY …`: the scope's rows walked as a hierarchy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_by: Option<Box<ConnectByEvent>>,
    pub order_by: Vec<OrderByEvent>,
    pub limit: Option<Box<LimitEvent>>,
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
    Cte {
        name: IdentName,
        recursive: bool,
        /// The column list's names, as written.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        columns: Vec<IdentName>,
        /// `AS MATERIALIZED` (`true`) or `AS NOT MATERIALIZED` (`false`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        materialized: Option<bool>,
        /// `SEARCH { DEPTH | BREADTH } FIRST BY … SET …`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        search: Option<CteSearchEvent>,
        /// `CYCLE … SET … USING …`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cycle: Option<CteCycleEvent>,
        /// `MAX RECURSION LEVEL <n>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_recursion: Option<Expr>,
    },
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
    /// The subquery of a comparison with `ANY`, `SOME` or `ALL` (`x > ALL
    /// (SELECT …)`).
    QuantifiedSubquery,
    /// A query a function takes as its argument (`ARRAY(SELECT …)`).
    FunctionInputSubquery,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "TableUsage"))]
pub struct TableEvent {
    pub table: TableRef,
    /// The alias the statement gives the table where it names it
    /// (`FROM orders AS o`, `UPDATE orders o`, `MERGE INTO orders AS t`),
    /// compared as the dialect compares a name a query gives a table.
    /// Omitted where none is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<super::identity::IdentName>,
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
    /// The name is no table: it stands for rows the statement's body is
    /// given. A trigger's are the rows that fired it (T-SQL's `inserted` and
    /// `deleted`, a transition table); a Snowflake data metric function's
    /// argument is the table it is called on. Omitted when `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub given_rows: bool,
    /// The storage credential the read names: Databricks `FROM
    /// delta.`s3://…` WITH (CREDENTIAL my_cred)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<IdentName>,
    /// The point or period of the table's history the read reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_travel: Option<super::ddl::TimeTravelClause>,
    /// Snowflake `CHANGES ( … )`: the read gives the changes made to the
    /// table over an interval instead of its rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<ChangesRead>,
    /// Snowflake `SEMANTIC_VIEW( … )`: what the read asks of the semantic
    /// view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic: Option<SemanticRead>,
    /// `SAMPLE | TABLESAMPLE …`: the read takes a sample of the table's
    /// rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<Box<SampleRead>>,
    /// PostgreSQL `ONLY`: the table's descendant tables are not read, or,
    /// on a table written (`UPDATE ONLY t`, `DELETE FROM ONLY t`, `MERGE
    /// INTO ONLY t`), not written.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub only: bool,
    /// MySQL `PARTITION ( … )`: the partitions read, or written (`INSERT
    /// INTO t PARTITION (p1)`, `UPDATE t PARTITION (p1) …`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partitions: Vec<IdentName>,
    /// Databricks `INSERT … PARTITION (k = v, k2)`: each partition column,
    /// with the value the inserted rows take there where one is written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partition_values: Vec<PartitionValueFact>,
    /// The options the read passes its data source (Databricks `WITH ( … )`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<ReadOptionFact>,
    /// Databricks `STREAM`: the table is read as a stream.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub streaming: bool,
    /// What a Snowflake stage read writes against the stage: `@stage/path
    /// (FILE_FORMAT => …, PATTERN => …)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<StageReadFact>,
    /// Snowflake `RESAMPLE ( … )`: rows added for the time points the table
    /// has none for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resample: Option<ResampleFact>,
}

/// The path and options of a stage read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "StageRead"))]
pub struct StageReadFact {
    /// The path within the stage, as written after its `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The named file format the files are read with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_format: Option<IdentName>,
    /// The regular expression the names of the files read match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
}

/// An option a read passes its data source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ReadOptionFact {
    /// The key, lowercased: option keys are compared without case.
    pub key: String,
    /// The value where written as one literal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_literal: Option<WrittenText>,
}

/// A `PIVOT`: the values of one column turned into columns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct PivotEvent {
    /// The aggregate each new column holds.
    pub aggregates: Vec<PivotAggregate>,
    /// The column whose values become columns (`FOR <column>`).
    pub for_column: Expr,
    /// The values listed in `IN ( … )`; empty for `ANY` and a query.
    pub values: Vec<Expr>,
    /// `IN (ANY …)`: every value the column holds.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub values_any: bool,
    /// `IN ( <query> )`: the values a query returns.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub values_query: bool,
    /// `DEFAULT ON NULL ( <value> )`: what a new column holds where no row
    /// has the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_on_null: Option<Expr>,
}

/// An aggregate a `PIVOT` computes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct PivotAggregate {
    pub function: AggregateFunction,
    pub args: Vec<Expr>,
}

/// An `UNPIVOT`: columns turned into rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct UnpivotEvent {
    /// The column that holds each folded column's value; the first where
    /// several are written.
    pub value_column: Expr,
    /// Every value column, in order.
    pub value_columns: Vec<Expr>,
    /// The column that holds each folded column's name.
    pub name_column: Expr,
    /// The columns folded into rows, in order.
    pub columns: Vec<Expr>,
    /// `INCLUDE NULLS`: a row is kept where the value is NULL.
    pub include_nulls: bool,
}

/// A `MATCH_RECOGNIZE`: rows matched against a pattern.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MatchRecognizeEvent {
    pub partition_by: Vec<Expr>,
    pub order_by: Vec<OrderByEvent>,
    /// Each `MEASURES` entry's output column.
    pub measures: Vec<Expr>,
    /// The pattern, written canonically (`up+`, `a b* (c | d)`).
    pub pattern: String,
    pub rows_per_match: RowsPerMatchKind,
    pub after_match_skip: AfterMatchSkipKind,
}

/// `ONE ROW PER MATCH` or `ALL ROWS PER MATCH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RowsPerMatchKind {
    One,
    All,
}

/// Where matching starts again after a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AfterMatchSkipKind {
    PastLastRow,
    ToNextRow,
    ToFirst,
    ToLast,
}

/// The order a recursive CTE's rows are produced in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CteSearchEvent {
    pub order: CteSearchOrder,
    /// The columns the order goes by.
    pub by: Vec<IdentName>,
    /// The column the order is kept in.
    pub set: IdentName,
}

/// `DEPTH FIRST` or `BREADTH FIRST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CteSearchOrder {
    Depth,
    Breadth,
}

/// How a recursive CTE stops at a cycle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CteCycleEvent {
    /// The columns whose repeat ends the recursion.
    pub columns: Vec<IdentName>,
    /// The column marking a row that closes a cycle.
    pub mark: IdentName,
    /// The column holding the path to a row.
    pub path: IdentName,
}

/// A side of a join.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum JoinSideFact {
    Left,
    Right,
}

/// How a join hint asks the server to run a join.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum JoinHintKind {
    Loop,
    Hash,
    Merge,
    Remote,
}

/// A NEAREST join's search.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct NearestEvent {
    /// `APPROX` (the default): the nearest rows may be approximate.
    pub approximate: bool,
    /// How many right rows each left row is joined with; one where none is
    /// written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub results: Option<Expr>,
    pub by: NearestBy,
    /// The distance or similarity compared.
    pub expr: Expr,
}

/// What a NEAREST join compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NearestBy {
    /// The smallest values are nearest.
    Distance,
    /// The largest values are nearest.
    Similarity,
}

/// What a `GROUP BY` says beyond its keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct GroupingEvent {
    /// The first `ROLLUP`, `CUBE` or `GROUPING SETS` written (`WITH
    /// ROLLUP` and `WITH CUBE` included). Omitted for keys alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<GroupingKind>,
    /// How many grouping sets the clause denotes, a duplicate counted each
    /// time it is written. Omitted where too many to count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_count: Option<u64>,
    /// `GROUP BY DISTINCT`: duplicate grouping sets are dropped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub distinct: bool,
    /// T-SQL `GROUP BY ALL`: every group is kept, those no row of the
    /// WHERE reaches included.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_groups: bool,
}

/// A grouping operator a `GROUP BY` writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GroupingKind {
    Rollup,
    Cube,
    GroupingSets,
}

/// How a read samples a table's rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SampleRead {
    /// How rows are picked; omitted where no method is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<SampleMethod>,
    /// How much is taken, as written: a percentage, a row count, or the
    /// bucket taken.
    pub size: Expr,
    pub unit: SampleUnit,
    /// `BUCKET x OUT OF y`: how many buckets the rows are hashed into.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buckets: Option<Expr>,
    /// `SEED ( … )` / `REPEATABLE ( … )`: the same sample each time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<Expr>,
}

/// How a sample picks rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SampleMethod {
    /// Each row on its own (`BERNOULLI`, `ROW`).
    Bernoulli,
    /// Blocks of rows (`SYSTEM`, `BLOCK`).
    System,
}

/// What a sample's size counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SampleUnit {
    Percent,
    Rows,
    Bucket,
}

/// What a query of a semantic view asks of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SemanticRead {
    /// `METRICS …`, in order.
    pub metrics: Vec<SemanticMember>,
    /// `FACTS …`, in order.
    pub facts: Vec<SemanticMember>,
    /// `DIMENSIONS …`, in order.
    pub dimensions: Vec<SemanticMember>,
    /// `WHERE …` written: the view's rows are filtered.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub filtered: bool,
    /// The variables `VARIABLES …` gives values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variables: Vec<IdentName>,
}

/// A metric, fact or dimension a query of a semantic view asks for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SemanticMember {
    /// Its own name, where the item names one: `total_amount` in
    /// `order_sv.total_amount`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<IdentName>,
    /// The item as written.
    pub written: WrittenText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<IdentName>,
}

/// A read of the changes made to a table: Snowflake `CHANGES (INFORMATION
/// => …) AT | BEFORE ( … ) [ END ( … ) ]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ChangesRead {
    /// Which changes the read gives.
    pub information: ChangesInformation,
    /// Where the interval starts.
    pub at: super::ddl::TimeTravelClause,
    /// Where the interval ends; omitted where it runs to now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<super::ddl::TimeTravelClause>,
}

/// Which changes a `CHANGES` read gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ChangesInformation {
    /// `DEFAULT`: inserts, updates and deletes.
    Default,
    /// `APPEND_ONLY`: inserted rows only.
    AppendOnly,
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

impl TableAccessKind {
    /// Whether the statement writes rows into the table, changes or deletes
    /// some: it neither only reads it, nor makes or empties it.
    pub(crate) fn writes_rows(self) -> bool {
        match self {
            Self::InsertedInto
            | Self::Updated
            | Self::DeletedFrom
            | Self::ReadAndWritten
            | Self::Written => true,
            Self::Read | Self::Truncated | Self::Created => false,
        }
    }

    /// Whether the statement takes rows of the table.
    pub fn reads(self) -> bool {
        match self {
            Self::Read | Self::ReadAndWritten => true,
            Self::Written
            | Self::DeletedFrom
            | Self::Updated
            | Self::Truncated
            | Self::InsertedInto
            | Self::Created => false,
        }
    }

    /// Whether the statement makes the table: any other names one that is
    /// there.
    pub fn makes(self) -> bool {
        match self {
            Self::Created => true,
            Self::Read
            | Self::Written
            | Self::ReadAndWritten
            | Self::DeletedFrom
            | Self::Updated
            | Self::Truncated
            | Self::InsertedInto => false,
        }
    }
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
    /// `true` when the `ON` holds a condition on one table alone (`AND a.active
    /// = TRUE`, `AND b.kind IN (1, 2)`), beside those that compare two.
    pub filters_join: bool,
    /// `true` when this join was synthesized from a comma-joined FROM
    /// list (`SELECT … FROM a, b`); `false` for every explicit
    /// `JOIN`-keyword path including `CROSS JOIN`. Customer rules
    /// distinguishing explicit-vs-implicit cross-products predicate
    /// against `kind: cross` AND `implicit: <bool>` together.
    #[serde(default)]
    pub implicit: bool,
    /// The join keeps the left rows the right side matches none of (a left
    /// or full outer join, `OUTER APPLY`, `LATERAL VIEW OUTER`).
    pub keeps_unmatched_left: bool,
    /// Snowflake `DIRECTED`: the join order is the one written.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub directed: bool,
    /// `FIRST | LAST ( alias )`: the side read first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_first: Option<JoinSideFact>,
    /// T-SQL `LOOP | HASH | MERGE | REMOTE`: how the server runs the join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<JoinHintKind>,
    /// Databricks `NEAREST … BY …`: each left row joined with the right rows
    /// nearest it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nearest: Option<NearestEvent>,
    /// `USING ( … ) AS <alias>`: the name the merged columns take.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub using_alias: Option<IdentName>,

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
    /// Rows a `VALUES` list writes (`JOIN (VALUES (7, 'vip')) AS v (id, tier)`).
    Values,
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
    /// `true` where the pair is equated with NULL equal to NULL (`<=>`, `IS
    /// NOT DISTINCT FROM`): rows where both columns are NULL join.
    #[serde(default)]
    pub matches_nulls: bool,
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
    /// says of this pair: a key was found, or the catalog has the tables
    /// both columns come from and neither side has one. A table function
    /// declares no key: joined to one, a table of the catalog's is enough.
    /// `false` when no catalog is attached, it lists no keys (one built
    /// from dbt source tags names only some columns), it lacks a table of
    /// either side, or uniqueness is not analysed: a `false`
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

/// Which `WHEN` clause of a `MERGE` statement a predicate comes from. Rules can target a specific branch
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
    /// `WHEN p THEN INTO …` condition of a multi-table insert: the rows
    /// the branch writes.
    MultiInsertWhen,
    /// `ON CONFLICT … DO UPDATE … WHERE p` of an insert: the condition an
    /// existing conflicting row must meet to be updated.
    ConflictUpdateWhere,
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
    /// The name of the result's column where the item writes no alias and is
    /// no plain column: `email` for PostgreSQL's `email::text`, `count` for
    /// its `count(*)`. Absent where the database names it by the item's
    /// text, or not at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implied_name: Option<IdentName>,
    pub kind: ProjectionKind,
    pub nullability: Nullability,
    /// What declares the column, or those the item is drawn from, nullable or
    /// `NOT NULL`; absent as a column reference's is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullability_from: Option<super::catalog::DeclaredFrom>,
    pub taint_labels: Vec<TaintLabel>,
    /// How this column relates to its classified source value (when
    /// tainted): whether it can surface the value or only a collapsed
    /// statistic. `Value` when untainted or value-preserving.
    #[serde(default)]
    pub value_exposure: super::catalog::ValueExposure,
    /// The table column the item is, unchanged. Absent for a computed item,
    /// and for a set operation's whose branches give different columns.
    pub lineage: Option<ColumnLineage>,
    /// The table columns the item's value is drawn from, each once, through
    /// every CTE and derived table: `LOWER(c.email)` is drawn from
    /// `customers.email`. What a window call partitions or orders by, and
    /// what a scalar subquery filters by, are counted. Empty for a value
    /// drawn from none. A set operation's items are its first branch's, each
    /// with what every branch draws on. The value of a table function is drawn from the columns it
    /// is called with: `f.value` of `FLATTEN(t.payload) f` from `t.payload`.
    /// A column whose table is not known has no `table`, nor has the column
    /// of a table function that is called with none.
    /// Absent where lineage is not analysed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<ColumnRef>>,
    /// The table columns the value is drawn from as the statement itself
    /// reads them, through its own CTEs and derived tables and no further:
    /// `e` of a view `v` over `customers.email` is `v.e`, where `sources`
    /// gives `customers.email`. A value a variable holds is drawn from what
    /// the statement that set it read. Absent where the same as `sources`,
    /// and where `sources` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_sources: Option<Vec<ColumnRef>>,
    /// `false` where `sources` and the value's classification may lack some:
    /// the value is made from one the script does not show, such as a
    /// procedure's parameter, or from what a user's own function returns, or
    /// an earlier statement left values in a source that Lexega can't trace,
    /// such as rows loaded from a file. A parameter
    /// that only picks rows (`WHERE id = @id`) does not count. Absent where
    /// they lack none.
    #[serde(default = "every_source", skip_serializing_if = "Clone::clone")]
    pub complete: bool,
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
        replacements: Vec<super::expr::StarReplacement>,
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
    /// The order the call reads its input rows in: `string_agg(x, ',' ORDER
    /// BY y)`, `GROUP_CONCAT(x ORDER BY y)`. `within_group` is an
    /// ordered-set aggregate's ordering instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order_by: Vec<OrderByEvent>,
    /// BigQuery `LIMIT n` inside the call: at most `n` input rows, in
    /// `order_by`'s order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<Expr>,
    /// `IGNORE NULLS`: the call skips NULL inputs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_nulls: bool,
    /// BigQuery `HAVING MAX expr`: only the input rows where `expr` is the
    /// group's maximum are read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub having_max: Option<Expr>,
    /// BigQuery `HAVING MIN expr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub having_min: Option<Expr>,
    /// Redshift `APPROXIMATE`: the result is an estimate.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub approximate: bool,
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
    /// The collation the rows sort under, where a `COLLATE` is written over
    /// the key (`ORDER BY s COLLATE Latin1_General_CS_AS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collation: Option<WrittenText>,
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
    /// The count is a percentage of the rows (`TOP (10) PERCENT`, `FETCH
    /// FIRST 10 PERCENT ROWS ONLY`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub percent: bool,
    /// Rows tied with the last one kept are kept too (`WITH TIES`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub with_ties: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "StarProjection"))]
pub struct StarProjectionEvent {
    /// Where the star has modifiers, the first one written.
    pub kind: ProjectionKind,
    /// How many columns the star yields, where the plan knows them all.
    pub expanded_count: Option<u32>,
    pub source_span: Option<Span>,
    /// `* EXCLUDE (…)` / `* EXCEPT (…)`: the columns the star leaves out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<IdentName>,
    /// `* REPLACE (… AS <column>)`: the columns it gives another value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replacements: Vec<super::expr::StarReplacement>,
    /// `* RENAME (<from> AS <to>)`: the columns it yields under another name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub renames: Vec<super::expr::StarRename>,
    /// `* ILIKE '<pattern>'`: the pattern the names of the columns it
    /// yields match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ilike: Option<String>,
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
    /// `WITH ORDINALITY`: a row number is added to the function's rows.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub with_ordinality: bool,
    /// The names its column list writes (`AS r (id, tier)`, `AS r (id INT,
    /// tier TEXT)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<IdentName>,
    /// BigQuery `WITH OFFSET [AS] name`: the column numbering the rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with_offset: Option<IdentName>,
    /// One of the functions of a `ROWS FROM ( … )`, whose rows are paired
    /// by position.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rows_from: bool,
    /// Snowflake `TABLE(f(…) OVER ( … ))`: which of the rows read before it
    /// the function is given together. Empty for `OVER ()`, which gives it
    /// every row at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over: Option<TableFunctionOver>,
}

/// The rows a table function is given together, and their order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TableFunctionOver {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partition_by: Vec<Expr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order_by: Vec<OrderByEvent>,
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
    /// The function, by every part of its name, as a call's `function`
    /// (`query.function_calls[].function`). Omitted for one the dialect
    /// builds in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<TableRef>,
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
    /// The branches' columns are paired by name (`BY NAME`,
    /// `CORRESPONDING`), not by position.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_name: bool,
    /// BigQuery `INNER | FULL [OUTER] | LEFT [OUTER]` before the operator:
    /// which columns it keeps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_mode: Option<SetColumnModeKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SetColumnModeKind {
    /// The columns every branch has.
    Inner,
    /// Every branch's columns, NULL where a branch lacks one.
    Full,
    /// The first branch's columns, NULL where another lacks one.
    Left,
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
