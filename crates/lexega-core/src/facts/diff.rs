// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Diff facts — the public surface a semantic diff of two versions of
//! a script is reported on.
//!
//! Two-tier shape:
//!
//! 1. [`DiffEvent`] — taxonomy of structural changes between baseline
//!    and head. Rules predicate against `diff.events:` and a `kind:`
//!    discriminator; this is the primary contract.
//! 2. [`DiffContext`] — per-side snapshot of each statement: read-set,
//!    predicates, joins, aggregates, output-column state, clause presence.
//!    Use `diff.context.baseline.*` / `diff.context.head.*` when an
//!    event kind alone is too coarse.
//!
//! Each [`DiffEvent`] is self-contained: it carries enough payload to
//! identify what changed without consulting [`DiffContext`].
//! [`DiffContext`] reports per-side snapshots (`baseline` and `head`),
//! not deltas. The four output-column semantic-delta variants
//! (`NullabilityChanged`, `LineageChanged`, `TaintChanged`,
//! `ConstraintChanged`) emit one event per affected column.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::lexer::token::Span;

use super::catalog::CatalogTag;
use super::ddl::DdlAction;
use super::expr::{FuncCallExpr, WindowFunctionName};
use super::identity::{ColumnRef, IdentName, ObjectRef, PrincipalRef, TableRef, TextOrigin};
use super::literal::{DataType, LiteralValue};
use super::policy::PolicyBodySemantics;
use super::privilege::Privilege;
use super::query::{
    AggregateEvent, AggregateFunction, JoinEvent, JoinKind, MergeBranchKind, PredicateEvent,
    SetOpKind, WindowEvent,
};
use super::statement::StatementKind;

// ─────────────────────────────────────────────────────────────────────
// Top-level facts carrier
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DiffFacts {
    /// Discrete structural changes between baseline and head.
    pub events: Vec<DiffEvent>,
    /// Per-side snapshot of each statement for rules that need to drill
    /// into baseline or head state beyond the event kind.
    pub context: DiffContext,
    pub baseline_kind: Option<StatementKind>,
    pub head_kind: Option<StatementKind>,
}

// ─────────────────────────────────────────────────────────────────────
// DiffEvent — curated taxonomy
// ─────────────────────────────────────────────────────────────────────

/// One structural change between the baseline and head statements.
/// Variant names follow the pattern `<Subject><Direction|Action>` —
/// e.g. `WhereAdded`, `JoinTypeChanged`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Change"))]
pub enum DiffEvent {
    // ───────────── Statement-level ─────────────
    StatementKindChanged {
        baseline: StatementKind,
        head: StatementKind,
    },
    StatementAdded {
        statement_kind: StatementKind,
        head_index: usize,
    },
    StatementRemoved {
        statement_kind: StatementKind,
        baseline_index: usize,
    },

    // ───────────── Read-set ─────────────
    TableAdded {
        table: TableRef,
    },
    TableRemoved {
        table: TableRef,
    },
    /// The head reads tables of two or more schemas, one of which the
    /// baseline reads no table of. `schemas` are the head's schemas, in
    /// the order it first reads them. A table named without a schema or
    /// database is in none; one named with a database and no schema is in
    /// that database's default schema, written `db..`.
    CrossSchemaIntroduced {
        schemas: Vec<IdentName>,
    },

    // ───────────── Table functions ─────────────
    /// A table-valued function the head reads from that the baseline
    /// does not. Calls of one function pair in the order they are
    /// written.
    TableFunctionAdded {
        call: FuncCallExpr,
    },
    /// A table-valued function the baseline reads from that the head
    /// does not.
    TableFunctionRemoved {
        call: FuncCallExpr,
    },
    /// A table-valued function both sides read from, called with
    /// changed arguments. `node_deltas` locates each change in the call
    /// (`func_call_arg` paths); it is empty where only an argument
    /// written in a grammar no expression has changed (BigQuery's `MODEL
    /// d.m`).
    TableFunctionArgumentChanged {
        function: IdentName,
        node_deltas: Vec<ExpressionDelta>,
    },

    // ───────────── WHERE clause ─────────────
    WhereAdded {
        table: TableRef,
        added_columns: Vec<ColumnRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    WhereRemoved {
        table: TableRef,
        removed_columns: Vec<ColumnRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    WhereConditionChanged {
        table: TableRef,
        column: ColumnRef,
        baseline_op: Option<super::expr::BinaryOp>,
        head_op: Option<super::expr::BinaryOp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    /// Write-statement boundedness flipped (UPDATE/DELETE gained or
    /// lost a WHERE clause).
    WriteBoundednessChanged {
        direction: WriteBoundedness,
        tables: Vec<TableRef>,
    },
    // ───────────── MERGE ─────────────
    /// A `MERGE`'s `ON` condition changed: which target rows match which
    /// source rows.
    MergeConditionChanged {
        table: TableRef,
    },
    /// A `MERGE` branch the head has and the baseline did not.
    MergeBranchAdded {
        table: TableRef,
        when: super::query::MergeBranchKind,
        action: super::query::MergeActionFacts,
    },
    /// A `MERGE` branch the baseline had and the head does not.
    MergeBranchRemoved {
        table: TableRef,
        when: super::query::MergeBranchKind,
        action: super::query::MergeActionFacts,
    },

    // ───────────── JOIN ─────────────
    /// A join between two relations (tables, views, CTEs, models) the
    /// head has and the baseline does not. A table function in the FROM
    /// (`LATERAL FLATTEN(…)`) joins no relation: it is
    /// `TableFunctionAdded`, and a join written past it is between the
    /// relations on either side.
    JoinAdded {
        left: TableRef,
        right: TableRef,
        join_kind: JoinKind,
        /// Where the head writes it; absent for what only the baseline has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },
    /// A join between two relations the baseline has and the head does
    /// not. A table function removed from the FROM is
    /// `TableFunctionRemoved`.
    JoinRemoved {
        left: TableRef,
        right: TableRef,
        join_kind: JoinKind,
    },
    JoinTypeChanged {
        left: TableRef,
        right: TableRef,
        baseline_kind: JoinKind,
        head_kind: JoinKind,
        /// Where the head writes it; absent for what only the baseline has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },
    JoinConditionChanged {
        left: TableRef,
        right: TableRef,
        /// Where the head writes it; absent for what only the baseline has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },

    // ───────────── Projection ─────────────
    /// A column the head's result has that the baseline's has under no
    /// name and with no equal value, or one the head's `CREATE TABLE` lists
    /// and the baseline's does not. `table` is the relation the statement
    /// makes, empty for a query.
    ColumnProjected {
        table: TableRef,
        column: ColumnRef,
    },
    /// A column the baseline's result has that the head's has under no
    /// name and with no equal value, or one the baseline's `CREATE TABLE`
    /// lists and the head's does not.
    ColumnUnprojected {
        table: TableRef,
        column: ColumnRef,
    },
    /// A column both sides' `CREATE TABLE` lists, by name, with another
    /// type; two names the dialect gives one type (Snowflake's `INT` and
    /// `NUMBER(38, 0)`) are no change. `column` is the head's.
    ColumnTypeChanged {
        table: TableRef,
        column: ColumnRef,
        baseline: DataType,
        head: DataType,
        /// The head's type holds every value the baseline's does
        /// (`VARCHAR(20)` to `VARCHAR(50)`, `INT` to `BIGINT`).
        widens: bool,
    },
    /// A result column the head gives another name, its value unchanged.
    ColumnRenamed {
        table: TableRef,
        baseline: ColumnRef,
        head: ColumnRef,
    },
    StarProjectionAdded {
        table: Option<TableRef>,
    },
    StarProjectionRemoved {
        table: Option<TableRef>,
    },
    /// A result column both sides have by name whose value is computed
    /// differently (e.g. `SELECT 1 → SELECT 2`, `SELECT a → SELECT a + 1`,
    /// `SELECT UPPER(x) → SELECT LOWER(x)`), however deep in the
    /// statement the change is. Reading the same computation from another
    /// source is `lineage_changed`. `output` is the head's column.
    ProjectionItemChanged {
        output: Option<ColumnRef>,
        baseline_kind: ProjectionItemKindTag,
        head_kind: ProjectionItemKindTag,
        /// The `MERGE` branch writing the value, where a branch does.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },

    // ───────────── Clause presence — split per (clause × direction) ─────────────
    DistinctAdded {
        scope: SelectScope,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    DistinctRemoved {
        scope: SelectScope,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    QualifyAdded {
        window_functions: Vec<WindowFunctionName>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    QualifyRemoved {
        window_functions: Vec<WindowFunctionName>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    QualifyChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    CteAdded {
        name: IdentName,
    },
    CteRemoved {
        name: IdentName,
    },
    SampleAdded {
        tables: Vec<TableRef>,
    },
    SampleRemoved {
        tables: Vec<TableRef>,
    },
    HavingAdded {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    HavingRemoved {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    HavingChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    /// `GROUP BY` keys the head groups by and the baseline does not (all
    /// of them where the baseline has no `GROUP BY`): one column per key,
    /// a key that is an expression named by its text as written.
    GroupByAdded {
        columns: Vec<ColumnRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    /// `GROUP BY` keys the baseline groups by and the head does not.
    GroupByRemoved {
        columns: Vec<ColumnRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    /// `ORDER BY` keys the head sorts by and the baseline does not: one
    /// column per key, a key no column is named by its text as written.
    /// Where the same keys are written in another order, every key of
    /// each side is removed and added.
    OrderByAdded {
        columns: Vec<ColumnRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    /// `ORDER BY` keys the baseline sorts by and the head does not.
    OrderByRemoved {
        columns: Vec<ColumnRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    /// An `ORDER BY` key both sides sort by, in the other direction.
    OrderByDirectionChanged {
        column: ColumnRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },

    // ───────────── Set operations ─────────────
    SetOperationAdded {
        operation: SetOpKind,
    },
    SetOperationRemoved {
        operation: SetOpKind,
    },
    SetOperationChanged {
        baseline: SetOpKind,
        head: SetOpKind,
    },

    // ───────────── Aggregate ─────────────
    AggregateAdded {
        function: AggregateFunction,
        on: Option<ColumnRef>,
        /// Where the head writes the call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },
    AggregateRemoved {
        function: AggregateFunction,
        on: Option<ColumnRef>,
    },
    AggregateFunctionChanged {
        baseline: AggregateFunction,
        head: AggregateFunction,
        on: Option<ColumnRef>,
        /// Where the head writes the call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },
    AggregateDistinctChanged {
        function: AggregateFunction,
        direction: DistinctChange,
        on: Option<ColumnRef>,
        /// Where the head writes the call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },
    /// Aggregate input expression changed. `argument_containment`
    /// is the structural relationship between baseline and head
    /// argument trees; `node_deltas` lists per-node deltas at typed
    /// paths inside the argument expression (empty when containment
    /// is `equivalent` or `opaque`).
    AggregateArgumentChanged {
        function: AggregateFunction,
        on: Option<ColumnRef>,
        /// Where the head writes the call's arguments.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
        argument_containment: ExpressionContainment,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        node_deltas: Vec<ExpressionDelta>,
    },

    // ───────────── Window ─────────────
    WindowFunctionAdded {
        function: WindowFunctionName,
        /// Where the head writes it; absent for what only the baseline has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },
    WindowFunctionRemoved {
        function: WindowFunctionName,
    },
    WindowPartitionChanged {
        function: WindowFunctionName,
        baseline_partition: Vec<ColumnRef>,
        head_partition: Vec<ColumnRef>,
        /// Where the head writes it; absent for what only the baseline has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },
    WindowPartitionRemoved {
        function: WindowFunctionName,
        removed_partition: Vec<ColumnRef>,
        /// Where the head writes it; absent for what only the baseline has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },
    WindowFrameChanged {
        function: WindowFunctionName,
        /// Where the head writes it; absent for what only the baseline has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_span: Option<Span>,
    },

    // ───────────── Subquery ─────────────
    SubqueryPredicateChanged {
        scope: SubqueryShape,
        primary_table: Option<TableRef>,
    },
    SubqueryScopeChanged {
        baseline: SubqueryShape,
        head: SubqueryShape,
        primary_table: Option<TableRef>,
    },

    // ───────────── LIMIT ─────────────
    LimitAdded {
        limit: Option<LiteralValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    LimitRemoved {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },
    /// LIMIT value changed (both sides have a LIMIT, magnitude moved).
    LimitValueChanged {
        baseline: Option<LiteralValue>,
        head: Option<LiteralValue>,
        direction: LimitDirection,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within: Option<QueryBlock>,
    },

    // ───────────── DDL ─────────────
    DdlActionChanged {
        target: ObjectRef,
        baseline: DdlAction,
        head: DdlAction,
    },
    TableDdlAdded {
        target: ObjectRef,
        action: DdlAction,
    },
    TableDdlRemoved {
        target: ObjectRef,
        action: DdlAction,
    },
    DdlColumnAdded {
        table: TableRef,
        column: ColumnRef,
        data_type: DataType,
    },
    DdlColumnRemoved {
        table: TableRef,
        column: ColumnRef,
    },

    // ───────────── Privilege ─────────────
    /// A privilege on an object the head's `GRANT` gives a grantee and the
    /// baseline's does not: one event per privilege, object and grantee,
    /// each object compared by its kind and name, each grantee by its kind
    /// and name, as the dialect folds names. A grant moved from one
    /// grantee to another is the new grantee's `privilege_granted` and the
    /// old one's `privilege_revoked`.
    PrivilegeGranted {
        privilege: Privilege,
        target: ObjectRef,
        grantee: PrincipalRef,
    },
    /// A privilege on an object the baseline's `GRANT` gives a grantee and
    /// the head does not grant: the head's `GRANT` leaves it out, or the
    /// head is no `GRANT` (a `REVOKE`, a `DENY`).
    PrivilegeRevoked {
        privilege: Privilege,
        target: ObjectRef,
        grantee: PrincipalRef,
    },

    // ───────────── Policy ─────────────
    PolicyAttached {
        policy: ObjectRef,
        target: ObjectRef,
        columns: Vec<IdentName>,
    },
    PolicyDetached {
        policy: ObjectRef,
        target: ObjectRef,
        columns: Vec<IdentName>,
    },
    PolicyBodyChanged {
        policy: ObjectRef,
        baseline: PolicyBodySemantics,
        head: PolicyBodySemantics,
    },

    // ───────────── Catalog tags ─────────────
    CatalogTagAdded {
        target: ObjectRef,
        tag: CatalogTag,
    },
    CatalogTagRemoved {
        target: ObjectRef,
        tag: CatalogTag,
    },

    // ───────────── Output-column semantic deltas ─────────────
    /// An output column whose nullability differs between the sides: each
    /// side's `nullable` as its output column states it, absent where the
    /// side does not show whether the column may be NULL.
    NullabilityChanged {
        output: ColumnRef,
        baseline_nullable: Option<bool>,
        head_nullable: Option<bool>,
    },
    LineageChanged {
        output: ColumnRef,
        added_sources: Vec<ColumnRef>,
        removed_sources: Vec<ColumnRef>,
    },
    TaintChanged {
        output: ColumnRef,
        added_tags: Vec<CatalogTag>,
        removed_tags: Vec<CatalogTag>,
    },
    ConstraintChanged {
        target: ColumnRef,
        baseline: ConstraintFactSet,
        head: ConstraintFactSet,
    },

    // ───────────── Pipeline expectations ─────────────
    /// A pipeline expectation both sides declare that acts less on a row
    /// failing it at the head: `FAIL UPDATE` became `DROP ROW` or no action
    /// (the row is kept), or `DROP ROW` became no action.
    ExpectationRelaxed {
        name: IdentName,
        baseline: super::ddl::ExpectationAction,
        head: super::ddl::ExpectationAction,
        /// The head's expectation, from `CONSTRAINT` to its last word.
        source_span: Option<Span>,
    },
    /// A pipeline expectation the baseline declares and the head does not.
    ExpectationRemoved {
        name: IdentName,
        /// What the baseline did with a row that failed it.
        on_violation: super::ddl::ExpectationAction,
    },

    // ───────────── Pipeline flows ─────────────
    /// A pipeline flow both sides define that reads another source at the
    /// head: the relation its change flow's `FROM` names (`ddl.flow.source`),
    /// absent on a side whose flow reads a table function or a snapshot
    /// query. A flow writing another table is `write_target_changed`.
    FlowSourceChanged {
        /// The flow's name; absent for a streaming table's `FLOW` clause.
        name: Option<TableRef>,
        /// The table the head's flow writes.
        target: Option<TableRef>,
        baseline: Option<TableRef>,
        head: Option<TableRef>,
    },
    /// A statement both sides hold whose flow the head no longer defines:
    /// a streaming table's `FLOW` clause removed. A `CREATE FLOW` the head
    /// no longer holds is the baseline's `statement_removed`.
    FlowRemoved {
        /// The table the baseline's flow wrote.
        target: Option<TableRef>,
    },

    // ───────────── Model configuration ─────────────
    /// A configuration value of the model a file defines (a dbt model's
    /// `materialized`, `incremental_strategy`, `unique_key`, …) that
    /// differs between the sides; absent on the side that does not set it.
    ModelConfigChanged {
        key: String,
        baseline: Option<String>,
        head: Option<String>,
    },

    /// The relation the model a file defines builds as, which differs
    /// between the sides (its schema, database or alias moved), each as a
    /// `ref` of it renders.
    ModelRelationChanged {
        baseline: String,
        head: String,
    },

    /// A source table the model reads (`source`, its source and table
    /// joined by a dot) that the sides declare in different relations,
    /// each as `source()` renders it: the model reads other rows.
    SourceRelationChanged {
        source: String,
        baseline: String,
        head: String,
    },

    /// The object a write, a load, a pipeline flow or a `CREATE … AS`
    /// writes or defines is another one.
    WriteTargetChanged {
        baseline: TableRef,
        head: TableRef,
        /// What the head's target is: a table, a view, a materialized view
        /// or a dynamic table.
        object: super::identity::ObjectKind,
        /// `object` as a reader names it: "table", "view", "materialized
        /// view", "dynamic table".
        object_noun: String,
    },

    // ───────────── Clauses ─────────────
    /// A clause of a query or a write is added, removed or says another
    /// thing, where no other event tells so.
    ClauseChanged {
        clause: StatementClause,
        /// `clause` as a reader names it: "`START WITH`", "the time a table
        /// is read at (`AT`, `BEFORE`, `AS OF`)".
        clause_noun: String,
        edit: ClauseEdit,
        /// Where the head writes the clause; absent for one only the
        /// baseline has.
        source_span: Option<Span>,
    },

    /// A statement that is no query (a definition, a `DROP`, an `IF`, a
    /// `SET`), or what a statement says beside its query, is edited in what
    /// no other event tells of.
    StatementEdited {
        /// What is another in its facts, as a reader names it: "target",
        /// "url", "column email: default value". "its text" where its facts
        /// are the same and its words are not.
        parts: Vec<String>,
    },

    // ───────────── Opaque ─────────────
    Opaque {
        reason: OpaqueDiffReason,
        baseline_span: Option<Span>,
        head_span: Option<Span>,
    },
}

/// A clause of a query or a write that [`DiffEvent::ClauseChanged`] tells
/// of: one no other event does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StatementClause {
    /// Snowflake `AT`, `BEFORE`; `FOR SYSTEM_TIME`; `VERSION AS OF`, `TIMESTAMP AS OF`.
    TimeTravel,
    /// Snowflake `CHANGES (INFORMATION => …)`.
    Changes,
    /// PostgreSQL `ONLY`: the table without the tables that inherit from it.
    Only,
    /// Databricks `STREAM`.
    Streaming,
    /// The partitions read or written.
    Partitions,
    /// A read's own options: Databricks `WITH (…)`, a Snowflake stage's path, file format and pattern.
    ReadOptions,
    /// T-SQL `OPENJSON (…) WITH (…)`.
    RowSchema,
    /// Databricks `WITH (CREDENTIAL …)`.
    Credential,
    /// What a Snowflake `SEMANTIC_VIEW (…)` asks for.
    SemanticRequest,
    /// Snowflake `RESAMPLE`.
    Resample,
    /// The rows a Snowflake table function is given together.
    InputPartitions,
    /// The size, method or seed of a sample.
    Sample,
    /// A `*` whose columns no catalog and no statement before it list.
    Star,
    /// `EXCLUDE`, `EXCEPT`, `REPLACE`, `RENAME`, `ILIKE` on a `*`.
    StarColumns,
    /// PostgreSQL `DISTINCT ON (…)`.
    DistinctOn,
    /// BigQuery `SELECT AS STRUCT`, `SELECT AS VALUE`.
    SelectAs,
    /// `FOR UPDATE`, `FOR SHARE` and their waits.
    RowLocks,
    /// T-SQL `FOR JSON`, `FOR XML`, `FOR BROWSE`.
    ResultFormat,
    /// The variables a `SELECT … INTO` fills.
    IntoVariables,
    /// Databricks `DISTRIBUTE BY`, `SORT BY`, `CLUSTER BY`.
    Distribution,
    /// MySQL `SQL_CALC_FOUND_ROWS`, `STRAIGHT_JOIN`, ….
    SelectOptions,
    /// BigQuery `WITH DIFFERENTIAL_PRIVACY`, `WITH AGGREGATION_THRESHOLD`.
    Privacy,
    /// `ROLLUP`, `CUBE`, `GROUPING SETS`.
    GroupingSets,
    /// Databricks `NEAREST`.
    Nearest,
    /// A set operation that pairs its columns by name.
    SetPairing,
    /// Where a sort puts NULLs.
    NullsOrder,
    /// A sort key's `COLLATE`.
    Collation,
    /// `PERCENT`, `WITH TIES`, a count that is no number.
    LimitForm,
    /// The rows skipped.
    Offset,
    /// A write to what a function names (`INSERT INTO TABLE f(…)`, `OPENQUERY`).
    TargetFunction,
    /// Which columns a write gives a value.
    WrittenColumns,
    /// Databricks `INSERT … BY NAME`.
    InsertByName,
    /// `DEFAULT VALUES`, or rows the client sends.
    InsertSource,
    /// `ON CONFLICT`, `ON DUPLICATE KEY UPDATE`, `REPLACE INTO`, `IGNORE`.
    OnConflict,
    /// `INSERT OVERWRITE`, `REPLACE WHERE`, `REPLACE USING`.
    Overwrite,
    /// PostgreSQL `OVERRIDING { SYSTEM | USER } VALUE`.
    OverridingIdentity,
    /// Databricks `WITH SCHEMA EVOLUTION`.
    SchemaEvolution,
    /// `TOP` or `LIMIT` on a write.
    RowCap,
    /// What a write returns.
    Returned,
    /// The cursor a write follows.
    CurrentOf,
    /// MySQL `DELETE a, b FROM …`.
    DeletedTables,
    /// Whether a `MERGE` removes duplicate source rows.
    MergeDuplicates,
    /// A branch of Snowflake's `INSERT ALL`: its condition, table, columns and values.
    InsertBranches,
    /// Snowflake `INSERT FIRST`: a row goes to the first branch it matches alone.
    InsertFirst,
    /// `EXPLAIN ANALYZE`, which runs the statement.
    ExplainAnalyze,
    /// T-SQL `WITH XMLNAMESPACES`.
    XmlNamespaces,
    /// `UNION` or `UNION ALL` between a recursive CTE's first rows and its next.
    RecursiveUnion,
    /// `MATERIALIZED`, `SEARCH`, `CYCLE`, a recursion limit.
    CteOptions,
    /// The array an `UNNEST` or `EXPLODE` reads.
    Unnested,
    /// `PIVOT (…)`.
    Pivot,
    /// `UNPIVOT (…)`.
    Unpivot,
    /// `MATCH_RECOGNIZE (…)`.
    MatchRecognize,
    /// The rows a hierarchy starts from.
    StartWith,
    /// How a hierarchy goes from a row to the next.
    ConnectBy,
    /// An optimizer, table, index, join or query hint.
    Hints,
}

impl StatementClause {
    /// The clause as a reader names it.
    pub fn noun(self) -> &'static str {
        match self {
            Self::TimeTravel => "the time a table is read at (`AT`, `BEFORE`, `AS OF`)",
            Self::Changes => "`CHANGES`",
            Self::Only => "`ONLY`",
            Self::Streaming => "`STREAM`",
            Self::Partitions => "`PARTITION`",
            Self::ReadOptions => "the options of a read",
            Self::RowSchema => "the columns a function is told to return (`WITH (…)`)",
            Self::Credential => "`WITH (CREDENTIAL …)`",
            Self::SemanticRequest => "`SEMANTIC_VIEW`",
            Self::Resample => "`RESAMPLE`",
            Self::InputPartitions => "`OVER` of a table function",
            Self::Sample => "the sample",
            Self::Star => "`*`",
            Self::StarColumns => "the columns `*` leaves out or replaces",
            Self::DistinctOn => "`DISTINCT ON`",
            Self::SelectAs => "`SELECT AS`",
            Self::RowLocks => "row locking (`FOR UPDATE`, `FOR SHARE`)",
            Self::ResultFormat => "`FOR JSON` or `FOR XML`",
            Self::IntoVariables => "the variables `INTO` fills",
            Self::Distribution => "`DISTRIBUTE BY`, `SORT BY` or `CLUSTER BY`",
            Self::SelectOptions => "the options after `SELECT`",
            Self::Privacy => "the privacy options",
            Self::GroupingSets => "`ROLLUP`, `CUBE` or `GROUPING SETS`",
            Self::Nearest => "the nearest-row match of a join",
            Self::SetPairing => "`BY NAME` of a set operation",
            Self::NullsOrder => "`NULLS FIRST` or `NULLS LAST`",
            Self::Collation => "the collation of a sort",
            Self::LimitForm => {
                "the form of the row limit (`PERCENT`, `WITH TIES`, a computed count)"
            }
            Self::Offset => "`OFFSET`",
            Self::TargetFunction => "the function written to",
            Self::WrittenColumns => "the list of columns written",
            Self::InsertByName => "`BY NAME` of an insert",
            Self::InsertSource => "where the inserted rows come from",
            Self::OnConflict => {
                "what a duplicate key does (`ON CONFLICT`, `ON DUPLICATE KEY`, `REPLACE`, `IGNORE`)"
            }
            Self::Overwrite => "which rows are overwritten",
            Self::OverridingIdentity => "`OVERRIDING … VALUE`",
            Self::SchemaEvolution => "`WITH SCHEMA EVOLUTION`",
            Self::RowCap => "the number of rows written at most (`TOP`, `LIMIT`)",
            Self::Returned => "`RETURNING` or `OUTPUT`",
            Self::CurrentOf => "`WHERE CURRENT OF`",
            Self::DeletedTables => "the tables rows are deleted from",
            Self::MergeDuplicates => "the merge's duplicate removal",
            Self::InsertBranches => "a branch of the multi-table insert",
            Self::InsertFirst => "`INSERT FIRST`",
            Self::ExplainAnalyze => "`ANALYZE` of `EXPLAIN`",
            Self::XmlNamespaces => "`WITH XMLNAMESPACES`",
            Self::RecursiveUnion => "`UNION` of a recursive CTE",
            Self::CteOptions => "the options of a CTE (`MATERIALIZED`, `SEARCH`, `CYCLE`)",
            Self::Unnested => "the array whose elements are read",
            Self::Pivot => "`PIVOT`",
            Self::Unpivot => "`UNPIVOT`",
            Self::MatchRecognize => "`MATCH_RECOGNIZE`",
            Self::StartWith => "`START WITH`",
            Self::ConnectBy => "`CONNECT BY`",
            Self::Hints => "a hint",
        }
    }
}

/// What the change does to a clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ClauseEdit {
    Added,
    Removed,
    Changed,
}

impl DiffEvent {
    /// The nested query block a clause change is in; `None` for a change
    /// to the statement's outermost block and for any other change.
    pub fn within(&self) -> Option<&QueryBlock> {
        match self {
            DiffEvent::WhereAdded { within, .. }
            | DiffEvent::WhereRemoved { within, .. }
            | DiffEvent::WhereConditionChanged { within, .. }
            | DiffEvent::DistinctAdded { within, .. }
            | DiffEvent::DistinctRemoved { within, .. }
            | DiffEvent::QualifyAdded { within, .. }
            | DiffEvent::QualifyRemoved { within, .. }
            | DiffEvent::QualifyChanged { within }
            | DiffEvent::HavingAdded { within }
            | DiffEvent::HavingRemoved { within }
            | DiffEvent::HavingChanged { within }
            | DiffEvent::GroupByAdded { within, .. }
            | DiffEvent::GroupByRemoved { within, .. }
            | DiffEvent::OrderByAdded { within, .. }
            | DiffEvent::OrderByRemoved { within, .. }
            | DiffEvent::OrderByDirectionChanged { within, .. }
            | DiffEvent::LimitAdded { within, .. }
            | DiffEvent::LimitRemoved { within }
            | DiffEvent::LimitValueChanged { within, .. }
            | DiffEvent::ProjectionItemChanged { within, .. } => within.as_ref(),
            DiffEvent::StatementKindChanged { .. }
            | DiffEvent::StatementAdded { .. }
            | DiffEvent::StatementRemoved { .. }
            | DiffEvent::TableAdded { .. }
            | DiffEvent::TableRemoved { .. }
            | DiffEvent::CrossSchemaIntroduced { .. }
            | DiffEvent::TableFunctionAdded { .. }
            | DiffEvent::TableFunctionRemoved { .. }
            | DiffEvent::TableFunctionArgumentChanged { .. }
            | DiffEvent::MergeConditionChanged { .. }
            | DiffEvent::MergeBranchAdded { .. }
            | DiffEvent::MergeBranchRemoved { .. }
            | DiffEvent::WriteBoundednessChanged { .. }
            | DiffEvent::JoinAdded { .. }
            | DiffEvent::JoinRemoved { .. }
            | DiffEvent::JoinTypeChanged { .. }
            | DiffEvent::JoinConditionChanged { .. }
            | DiffEvent::ColumnProjected { .. }
            | DiffEvent::ColumnUnprojected { .. }
            | DiffEvent::ColumnTypeChanged { .. }
            | DiffEvent::ColumnRenamed { .. }
            | DiffEvent::StarProjectionAdded { .. }
            | DiffEvent::StarProjectionRemoved { .. }
            | DiffEvent::CteAdded { .. }
            | DiffEvent::CteRemoved { .. }
            | DiffEvent::SampleAdded { .. }
            | DiffEvent::SampleRemoved { .. }
            | DiffEvent::SetOperationAdded { .. }
            | DiffEvent::SetOperationRemoved { .. }
            | DiffEvent::SetOperationChanged { .. }
            | DiffEvent::AggregateAdded { .. }
            | DiffEvent::AggregateRemoved { .. }
            | DiffEvent::AggregateFunctionChanged { .. }
            | DiffEvent::AggregateDistinctChanged { .. }
            | DiffEvent::AggregateArgumentChanged { .. }
            | DiffEvent::WindowFunctionAdded { .. }
            | DiffEvent::WindowFunctionRemoved { .. }
            | DiffEvent::WindowPartitionChanged { .. }
            | DiffEvent::WindowPartitionRemoved { .. }
            | DiffEvent::WindowFrameChanged { .. }
            | DiffEvent::SubqueryPredicateChanged { .. }
            | DiffEvent::SubqueryScopeChanged { .. }
            | DiffEvent::DdlActionChanged { .. }
            | DiffEvent::TableDdlAdded { .. }
            | DiffEvent::TableDdlRemoved { .. }
            | DiffEvent::DdlColumnAdded { .. }
            | DiffEvent::DdlColumnRemoved { .. }
            | DiffEvent::PrivilegeGranted { .. }
            | DiffEvent::PrivilegeRevoked { .. }
            | DiffEvent::PolicyAttached { .. }
            | DiffEvent::PolicyDetached { .. }
            | DiffEvent::PolicyBodyChanged { .. }
            | DiffEvent::CatalogTagAdded { .. }
            | DiffEvent::CatalogTagRemoved { .. }
            | DiffEvent::NullabilityChanged { .. }
            | DiffEvent::LineageChanged { .. }
            | DiffEvent::TaintChanged { .. }
            | DiffEvent::ConstraintChanged { .. }
            | DiffEvent::ExpectationRelaxed { .. }
            | DiffEvent::ExpectationRemoved { .. }
            | DiffEvent::FlowSourceChanged { .. }
            | DiffEvent::FlowRemoved { .. }
            | DiffEvent::ModelConfigChanged { .. }
            | DiffEvent::ModelRelationChanged { .. }
            | DiffEvent::SourceRelationChanged { .. }
            | DiffEvent::WriteTargetChanged { .. }
            | DiffEvent::ClauseChanged { .. }
            | DiffEvent::StatementEdited { .. }
            | DiffEvent::Opaque { .. } => None,
        }
    }

    /// Where the head writes what the change names: the column, the join,
    /// the table, the window or aggregate call, the nested block a clause
    /// change is in. `None` where the head has no text of its own for it
    /// (what only the baseline has, a change to the outermost block's
    /// clauses): such a change is placed at its statement.
    pub fn head_place(&self) -> Option<Span> {
        if let Some(block) = self.within() {
            return block.source_span;
        }
        match self {
            DiffEvent::ColumnProjected { column, .. }
            | DiffEvent::ColumnTypeChanged { column, .. } => column.source_span,
            DiffEvent::ColumnRenamed { head, .. } => head.source_span,
            DiffEvent::ProjectionItemChanged { output, .. } => {
                output.as_ref().and_then(|output| output.source_span)
            }
            DiffEvent::NullabilityChanged { output, .. }
            | DiffEvent::LineageChanged { output, .. }
            | DiffEvent::TaintChanged { output, .. } => output.source_span,
            DiffEvent::ConstraintChanged { target, .. } => target.source_span,
            DiffEvent::JoinAdded {
                right, source_span, ..
            }
            | DiffEvent::JoinTypeChanged {
                right, source_span, ..
            }
            | DiffEvent::JoinConditionChanged {
                right, source_span, ..
            } => right.source_span.or(*source_span),
            DiffEvent::TableAdded { table } => table.source_span,
            DiffEvent::PrivilegeGranted { grantee, .. } => grantee.source_span,
            DiffEvent::ExpectationRelaxed { source_span, .. } => *source_span,
            DiffEvent::WriteTargetChanged { head, .. } => head.source_span,
            DiffEvent::WindowFunctionAdded { source_span, .. }
            | DiffEvent::ClauseChanged { source_span, .. }
            | DiffEvent::WindowPartitionChanged { source_span, .. }
            | DiffEvent::WindowPartitionRemoved { source_span, .. }
            | DiffEvent::WindowFrameChanged { source_span, .. } => *source_span,
            DiffEvent::AggregateAdded {
                on, source_span, ..
            }
            | DiffEvent::AggregateFunctionChanged {
                on, source_span, ..
            }
            | DiffEvent::AggregateDistinctChanged {
                on, source_span, ..
            }
            | DiffEvent::AggregateArgumentChanged {
                on, source_span, ..
            } => source_span.or_else(|| on.as_ref().and_then(|on| on.source_span)),
            DiffEvent::StatementKindChanged { .. }
            | DiffEvent::StatementEdited { .. }
            | DiffEvent::StatementAdded { .. }
            | DiffEvent::StatementRemoved { .. }
            | DiffEvent::TableRemoved { .. }
            | DiffEvent::CrossSchemaIntroduced { .. }
            | DiffEvent::TableFunctionAdded { .. }
            | DiffEvent::TableFunctionRemoved { .. }
            | DiffEvent::TableFunctionArgumentChanged { .. }
            | DiffEvent::WhereAdded { .. }
            | DiffEvent::WhereRemoved { .. }
            | DiffEvent::WhereConditionChanged { .. }
            | DiffEvent::MergeConditionChanged { .. }
            | DiffEvent::MergeBranchAdded { .. }
            | DiffEvent::MergeBranchRemoved { .. }
            | DiffEvent::WriteBoundednessChanged { .. }
            | DiffEvent::JoinRemoved { .. }
            | DiffEvent::ColumnUnprojected { .. }
            | DiffEvent::StarProjectionAdded { .. }
            | DiffEvent::StarProjectionRemoved { .. }
            | DiffEvent::DistinctAdded { .. }
            | DiffEvent::DistinctRemoved { .. }
            | DiffEvent::QualifyAdded { .. }
            | DiffEvent::QualifyRemoved { .. }
            | DiffEvent::QualifyChanged { .. }
            | DiffEvent::CteAdded { .. }
            | DiffEvent::CteRemoved { .. }
            | DiffEvent::SampleAdded { .. }
            | DiffEvent::SampleRemoved { .. }
            | DiffEvent::HavingAdded { .. }
            | DiffEvent::HavingRemoved { .. }
            | DiffEvent::HavingChanged { .. }
            | DiffEvent::GroupByAdded { .. }
            | DiffEvent::GroupByRemoved { .. }
            | DiffEvent::OrderByAdded { .. }
            | DiffEvent::OrderByRemoved { .. }
            | DiffEvent::OrderByDirectionChanged { .. }
            | DiffEvent::SetOperationAdded { .. }
            | DiffEvent::SetOperationRemoved { .. }
            | DiffEvent::SetOperationChanged { .. }
            | DiffEvent::AggregateRemoved { .. }
            | DiffEvent::WindowFunctionRemoved { .. }
            | DiffEvent::SubqueryPredicateChanged { .. }
            | DiffEvent::SubqueryScopeChanged { .. }
            | DiffEvent::LimitAdded { .. }
            | DiffEvent::LimitRemoved { .. }
            | DiffEvent::LimitValueChanged { .. }
            | DiffEvent::DdlActionChanged { .. }
            | DiffEvent::TableDdlAdded { .. }
            | DiffEvent::TableDdlRemoved { .. }
            | DiffEvent::DdlColumnAdded { .. }
            | DiffEvent::DdlColumnRemoved { .. }
            | DiffEvent::PrivilegeRevoked { .. }
            | DiffEvent::PolicyAttached { .. }
            | DiffEvent::PolicyDetached { .. }
            | DiffEvent::PolicyBodyChanged { .. }
            | DiffEvent::CatalogTagAdded { .. }
            | DiffEvent::CatalogTagRemoved { .. }
            | DiffEvent::ModelConfigChanged { .. }
            | DiffEvent::ModelRelationChanged { .. }
            | DiffEvent::SourceRelationChanged { .. }
            | DiffEvent::ExpectationRemoved { .. }
            | DiffEvent::FlowRemoved { .. }
            | DiffEvent::Opaque { .. } => None,
            DiffEvent::FlowSourceChanged { head, .. } => {
                head.as_ref().and_then(|head| head.source_span)
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// DiffContext — per-side IR projection
// ─────────────────────────────────────────────────────────────────────

/// Per-side snapshots of both statements in the diff. Match against
/// `diff.context.baseline.*` or `diff.context.head.*` for conditions
/// on either side that the `events` list alone cannot express.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DiffContext {
    pub baseline: DiffStatementSnapshot,
    pub head: DiffStatementSnapshot,
    /// Cross-statement facts for the baseline script.
    pub script_baseline: ScriptShape,
    /// Cross-statement facts for the head script.
    pub script_head: ScriptShape,
}

/// Cross-statement properties of a script (the multi-statement
/// surrounding context, not the per-statement IR).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ScriptShape {
    pub statement_count: usize,
    pub statement_kinds: Vec<StatementKind>,
}

/// Per-side snapshot of one statement's structural properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DiffStatementSnapshot {
    pub statement_kind: Option<StatementKind>,

    /// Tables the statement reads from.
    pub reads_tables: Vec<TableRef>,
    /// Distinct schemas covered by `reads_tables`.
    pub reads_schemas: Vec<IdentName>,

    /// Clauses present on this side of the diff.
    pub clauses_present: Vec<ClauseKind>,

    /// Joins active in this side's plan.
    pub joins: Vec<JoinEvent>,

    /// Filter and grouping predicates (WHERE / HAVING / QUALIFY /
    /// JOIN-ON), each tagged with its source clause.
    pub predicates: Vec<PredicateEvent>,

    /// Aggregate calls.
    pub aggregates: Vec<AggregateEvent>,

    /// Window function calls.
    pub window_functions: Vec<WindowEvent>,

    /// Set operations (UNION/INTERSECT/EXCEPT) and their kinds in
    /// statement order.
    pub set_operations: Vec<SetOpKind>,

    /// CTEs defined at this statement (by alias name).
    pub ctes: Vec<CteFact>,

    /// Nested SELECT scopes — one entry per subquery or inner
    /// SELECT. Useful when a rule cares about clause presence at a
    /// specific nesting depth.
    pub scopes: Vec<SelectScope>,

    /// Projected output items (alias, expression, nullability, taint)
    /// after SELECT resolution.
    pub projections: Vec<super::query::ProjectionEvent>,

    /// Per-output-column state on this side (nullability, lineage,
    /// taint, structural constraints). Compose deltas by comparing
    /// `baseline.output_columns` against `head.output_columns`.
    pub output_columns: Vec<OutputColumnFact>,

    /// LIMIT literal value if present and statically known.
    pub limit_value: Option<u64>,

    /// The facts of each query nested in an expression of this side, each
    /// once. A subquery's `inner_facts` holds its query's place here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_queries: Vec<super::query::QueryFacts>,
}

/// Clauses that may be present in a SELECT scope; used by
/// `diff.context.{baseline,head}.clauses_present`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ClauseType"))]
pub enum ClauseKind {
    Where,
    Having,
    Qualify,
    Distinct,
    Sample,
    Limit,
    GroupBy,
    OrderBy,
}

/// A CTE defined in the statement, projected for predicate use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "Cte"))]
pub struct CteFact {
    pub name: IdentName,
    /// `true` iff the CTE was declared `WITH RECURSIVE`.
    pub recursive: bool,
}

/// One column of the relation a query returns, or a view, materialized
/// view or `CREATE TABLE … AS` makes, with what analysis shows of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "OutputColumn"))]
pub struct OutputColumnFact {
    /// The column, by the name the relation gives it.
    pub column: ColumnRef,
    /// `true` when the column may hold NULL, `false` when it never does;
    /// absent where analysis does not show which (a column read from a
    /// table whose nullability no catalog states).
    pub nullable: Option<bool>,
    /// The table columns the column's value is drawn from (lineage), each
    /// once; empty for a value drawn from none (a literal). Absent where
    /// lineage is not analysed.
    pub sources: Option<Vec<ColumnRef>>,
    /// The catalog tags whose values reach the column.
    pub taint_tags: Vec<CatalogTag>,
    /// The constraints the query shows the column's values meet: a value
    /// or set a filter fixes, a range, `IS NOT NULL`, uniqueness.
    pub constraints: ConstraintFactSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OpaqueDiffReason {
    DialectSpecificDelta,
    StructuralMismatch,
    /// Baseline and head statements could not be paired with
    /// sufficient confidence.
    UnpairableStatements,
    /// A diff check needed analysis state that wasn't available —
    /// for example, when one of the statements couldn't be fully
    /// parsed.
    UnsupportedAnalysis,
    Unknown,
}

// ─────────────────────────────────────────────────────────────────────
// Supporting closed enums and structs
// ─────────────────────────────────────────────────────────────────────

/// Direction a `LIMIT` value moved between baseline and head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LimitDirection {
    Increased,
    Decreased,
    Equal,
}

/// Direction a write statement's boundedness changed.
///
/// `Bounded` means a WHERE clause was added between baseline and
/// head; `Unbounded` means one was removed. Structural fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "WriteScope"))]
pub enum WriteBoundedness {
    Bounded,
    Unbounded,
}

/// Coarse shape tag for a projection item. Used by
/// `projection_item_changed` so rules can match on what kind of
/// projection content changed (literal swap, column → expression,
/// etc.) without inspecting the full expression tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProjectionItemKindTag {
    /// Projection item is a column reference (`SELECT a`, `SELECT t.col`).
    Column,
    /// Projection item is a literal (`SELECT 1`, `SELECT 'x'`).
    Literal,
    /// Projection item is a composite expression — function call,
    /// CASE, binary/unary op, IN-list, subquery, etc.
    Expression,
    /// Projection item is `* | <qual>.*`.
    Star,
}

/// Direction an aggregate-call's DISTINCT modifier moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DistinctChange {
    Added,
    Removed,
}

/// Subquery comparison shape in a diff context. `Lateral` is excluded
/// as it is not a comparison subquery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SubqueryShape {
    Exists,
    NotExists,
    In,
    NotIn,
    Scalar,
    Any,
    All,
}

/// The query block nested in a statement that a clause change is in: a
/// CTE body, a derived table or a `MERGE` branch. A change to the
/// statement's outermost query block names none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct QueryBlock {
    pub kind: QueryBlockKind,
    /// The CTE's name, or the derived table's alias where it has one.
    pub name: Option<IdentName>,
    /// Where the head writes the block.
    pub source_span: Option<Span>,
}

/// What a nested query block is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum QueryBlockKind {
    Cte,
    DerivedTable,
    /// A `WHEN` branch of a `MERGE`, the `ordinal`th (from 1) of its kind.
    MergeBranch {
        when: MergeBranchKind,
        ordinal: u32,
    },
}

/// Scope-path descriptor for clauses (`DISTINCT`, `QUALIFY`) whose
/// effect varies by which SELECT they live on (outer vs. specific
/// nested scope). `primary_table` identifies the dominant table the
/// SELECT projects from, when one can be resolved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SelectScope {
    pub scope_path: Vec<SubqueryShape>,
    pub primary_table: Option<TableRef>,
}

/// Structural relationship between a baseline and head expression.
///
/// - `Equivalent`: trees match after normalization.
/// - `SubtreeOfBaseline`: head is a sub-tree of baseline (column extracted
///   from a larger expression).
/// - `SubtreeOfHead`: baseline is a sub-tree of head (column wrapped in
///   additional computation).
/// - `Disjoint`: trees share no sub-tree; column-set deltas carried in
///   the payload.
/// - `Opaque`: at least one side could not be fully analyzed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExpressionContainment {
    Equivalent,
    SubtreeOfBaseline {
        dropped_columns: Vec<ColumnRef>,
    },
    SubtreeOfHead {
        added_columns: Vec<ColumnRef>,
    },
    Disjoint {
        baseline_only_columns: Vec<ColumnRef>,
        head_only_columns: Vec<ColumnRef>,
        common_columns: Vec<ColumnRef>,
    },
    Opaque,
}

// ─────────────────────────────────────────────────────────────────────
// Per-node expression deltas
// ─────────────────────────────────────────────────────────────────────

/// One step in a path that locates a node inside an expression
/// tree. Used by `node_deltas[*].path` to point at exactly where
/// inside an expression the change happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum ExpressionPathStep {
    BinOpLeft,
    BinOpRight,
    /// Position of an operand within an `AND` / `OR` chain.
    LogicalChainOperand {
        index: usize,
    },
    /// Position of an operand within a run of arithmetic, concatenation
    /// or bitwise operators (`a + b - c`).
    OperatorChainOperand {
        index: usize,
    },
    UnaryOperand,
    FuncCallArg {
        index: usize,
    },
    CaseOperand,
    CaseWhenCondition {
        index: usize,
    },
    CaseWhenResult {
        index: usize,
    },
    CaseElse,
    CastOperand,
    InListExpr,
    InListItem {
        index: usize,
    },
    BetweenExpr,
    BetweenLow,
    BetweenHigh,
    LikeExpr,
    LikePattern,
    LikeEscape,
    QuantifiedCmpLeft,
    QuantifiedCmpRight,
    FieldAccessBase,
    LambdaBody,
}

/// Classification of a single node-level expression change. Match on
/// `kind:` to target a specific kind of leaf or single-node
/// difference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExpressionDeltaKind {
    /// Column reference changed (a column reference replaced by a
    /// different column reference at the same path).
    ColumnChanged {
        baseline: ColumnRef,
        head: ColumnRef,
    },
    /// Literal value changed (same literal kind, different value).
    LiteralChanged {
        baseline: LiteralValue,
        head: LiteralValue,
    },
    /// Function-call name changed (same `FuncCall`, different
    /// resolved function identity).
    FunctionNameChanged {
        baseline: IdentName,
        head: IdentName,
    },
    /// Function-call positional arity changed.
    FunctionArityChanged { baseline: usize, head: usize },
    /// Binary operator changed (left/right operands compared
    /// separately by recursion).
    BinaryOperatorChanged {
        baseline: super::expr::BinaryOp,
        head: super::expr::BinaryOp,
    },
    /// Unary operator changed (operand compared separately by recursion).
    UnaryOperatorChanged {
        baseline: UnaryOperator,
        head: UnaryOperator,
    },
    /// Cast target type changed.
    CastTypeChanged { baseline: DataType, head: DataType },
    /// CASE expression branch count changed. Per-branch
    /// condition/result deltas at lower paths are emitted separately
    /// for shared-index branches.
    CaseBranchCountChanged { baseline: usize, head: usize },
    /// CASE ELSE clause added (baseline had no ELSE, head has one).
    CaseElseAdded,
    /// CASE ELSE clause removed (baseline had one, head does not).
    CaseElseRemoved,
    /// `FieldAccess` (semi-structured `:foo.bar[2]`) path changed.
    FieldAccessPathChanged {
        baseline: Vec<FieldAccessStep>,
        head: Vec<FieldAccessStep>,
    },
    /// Subquery-bearing node (`Exists`, `ScalarSubquery`,
    /// `QuantifiedCmp` with subquery rhs) read-set changed.
    SubqueryReadSetChanged {
        baseline_tables: Vec<TableRef>,
        head_tables: Vec<TableRef>,
    },
    /// Variant tag changed at this path (e.g. `Column` → `FuncCall`).
    /// No deeper deltas are emitted under this path — structural
    /// mismatch is the terminating witness.
    StructureChanged {
        baseline_variant: ExpressionVariant,
        head_variant: ExpressionVariant,
    },
}

/// Tag identifying the kind of expression node. Used by
/// `structure_changed` to record that the shape at a path changed
/// (e.g. a binary op was replaced by a function call).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ExpressionVariant {
    Column,
    OuterRef,
    Literal,
    BinaryOp,
    /// An `AND` / `OR` chain over two or more operands.
    LogicalChain,
    /// A run of arithmetic, concatenation or bitwise operators over three
    /// or more operands.
    OperatorChain,
    UnaryOp,
    FunctionCall,
    Case,
    Cast,
    InList,
    Between,
    Like,
    Exists,
    ScalarSubquery,
    QuantifiedCmp,
    WindowFunction,
    FieldAccess,
    Lambda,
    PatternVarRef,
    Opaque,
}

/// Unary operator kinds reported by `unary_operator_changed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UnaryOperator {
    Not,
    Neg,
    Plus,
    IsNull,
    IsNotNull,
    AtLocal,
    Collate,
    Prior,
    Spread,
}

/// One segment of a semi-structured field-access path (e.g.
/// `:foo.bar[2]`). Used by `field_access_path_changed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldAccessStep {
    /// Static field selector (`payload:foo`).
    Field { name: IdentName },
    /// Static array index (`payload[2]`).
    Index { value: i64 },
    /// Dynamic index (`payload[expr]`). The inner expression is not
    /// projected; consumers treat this as opaque.
    Dynamic,
}

/// A single node-level change inside an expression. `path` locates
/// the node; `kind` classifies the change at that node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ExpressionDelta {
    pub path: Vec<ExpressionPathStep>,
    pub kind: ExpressionDeltaKind,
}

/// A structural constraint on a single column. Dialect-specific
/// constraints that cannot be represented collapse to `Opaque`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ConstraintCase"))]
pub enum ConstraintFactArm {
    Eq {
        literal: LiteralValue,
    },
    Range {
        low: Option<LiteralValue>,
        high: Option<LiteralValue>,
    },
    InSet {
        values: Vec<LiteralValue>,
    },
    IsNotNull,
    /// No two rows of the relation hold the same value in the column: a
    /// `DISTINCT`, a `GROUP BY` key, a key the catalog declares.
    Unique,
    Opaque,
}

impl ConstraintFactArm {
    /// This arm as a report prints it, `print` giving how a text of a
    /// value prints ([`LiteralValue::printed`]).
    fn printed(&self, print: &dyn Fn(&str) -> Option<String>) -> ConstraintFactArm {
        let one = |value: &LiteralValue| value.printed(print).unwrap_or_else(|| value.clone());
        match self {
            ConstraintFactArm::Eq { literal } => ConstraintFactArm::Eq {
                literal: one(literal),
            },
            ConstraintFactArm::Range { low, high } => ConstraintFactArm::Range {
                low: low.as_ref().map(one),
                high: high.as_ref().map(one),
            },
            ConstraintFactArm::InSet { values } => ConstraintFactArm::InSet {
                values: values.iter().map(one).collect(),
            },
            ConstraintFactArm::IsNotNull => ConstraintFactArm::IsNotNull,
            ConstraintFactArm::Unique => ConstraintFactArm::Unique,
            ConstraintFactArm::Opaque => ConstraintFactArm::Opaque,
        }
    }
}

/// Set of typed constraint arms for one column. Empty `arms` means
/// no structural constraint was derived for the column.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ConstraintFactSet {
    pub arms: Vec<ConstraintFactArm>,
    /// The text the arms' values are read from ([`TextOrigin`]).
    #[serde(skip, default = "TextOrigin::printed")]
    pub(crate) origin: TextOrigin,
}

impl Default for ConstraintFactSet {
    /// No arms, made of no text.
    fn default() -> Self {
        Self {
            arms: Vec::new(),
            origin: TextOrigin::Plain,
        }
    }
}

/// A constraint set as it serializes: each secret its values hold masked
/// where a report prints it (`TextOrigin::printed_text`).
impl Serialize for ConstraintFactSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Printed<'a> {
            arms: std::borrow::Cow<'a, [ConstraintFactArm]>,
        }
        let print = |text: &str| self.origin.printed_text(text);
        let arms: std::borrow::Cow<'_, [ConstraintFactArm]> =
            std::borrow::Cow::Owned(self.arms.iter().map(|arm| arm.printed(&print)).collect());
        Printed { arms }.serialize(serializer)
    }
}

impl ConstraintFactSet {
    /// `arms`, their values read from `origin`.
    pub(crate) fn new(arms: Vec<ConstraintFactArm>, origin: TextOrigin) -> Self {
        Self { arms, origin }
    }

    /// True iff this set contributes no structural arms.
    pub fn is_empty(&self) -> bool {
        self.arms.is_empty()
    }
}
