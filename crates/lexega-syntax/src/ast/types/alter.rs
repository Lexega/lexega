// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `ALTER TABLE`, `ALTER VIEW`, `ALTER MATERIALIZED VIEW`, `ALTER DYNAMIC
//! TABLE`, `ALTER FUNCTION` and `ALTER PROCEDURE`.

use super::*;
use crate::lexer::Span;

/// ALTER TABLE statement.
///
/// This is a semantics-oriented AST node intended for policy/risk extraction.
/// The parser implementation can progressively populate more structured fields
/// while remaining span-safe (unknown sub-clauses should be preserved via spans).
#[derive(Debug, Clone)]
pub struct AstAlterTable {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER TABLE statement.
    pub span: Span,
    /// Optional typed-syntax node id for this statement.
    pub syntax_id: Option<crate::syntax::SyntaxAlterTableStmtId>,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the TABLE keyword, with Databricks' `STREAMING` or
    /// Snowflake's `EXTERNAL` or `ICEBERG` where written before it.
    pub table_span: Span,
    /// The kind of table the statement names, by the word before `TABLE`.
    pub table_kind: AstAlteredTable,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// The table's name. Where the tokens before the actions are not one
    /// name, a reference with no parts whose span covers them all.
    pub name: AstObjectRef,
    /// The name as written, PostgreSQL's `ONLY` before it and `*` after it
    /// included.
    pub written_name_span: Span,
    /// Span covering the action list (everything after the table name).
    pub actions_span: Span,
    /// Parsed actions. When parsing is incomplete, this may be empty even if
    /// actions_span is non-empty; callers should treat that as partial coverage.
    pub actions: Vec<AstAlterTableAction>,
}

/// What an `ALTER TABLE` action does with the table's name
/// ([`AstAlterTableActionKind::table_move`]).
#[derive(Debug, Clone, Copy)]
pub enum AstTableMove {
    /// `RENAME TO <name>`.
    To(Span),
    /// PostgreSQL `SET SCHEMA <schema>`.
    IntoSchema(Span),
    /// Snowflake `SWAP WITH <table>`: the two change names.
    With(Span),
}

impl AstAlterTableActionKind {
    /// The name it gives the table, where it gives it another.
    pub fn table_move(&self) -> Option<AstTableMove> {
        match self {
            Self::RenameTo { new_name_span, .. } => Some(AstTableMove::To(*new_name_span)),
            Self::SetSchema { schema } => Some(AstTableMove::IntoSchema(*schema)),
            Self::SwapWith {
                other_table_span, ..
            } => Some(AstTableMove::With(*other_table_span)),
            Self::RenameColumn { .. }
            | Self::ChangeColumn { .. }
            | Self::AddColumn { .. }
            | Self::DropColumn { .. }
            | Self::AlterColumn { .. }
            | Self::AlterColumnList { .. }
            | Self::AddConstraint { .. }
            | Self::DropConstraint { .. }
            | Self::ClusterBy { .. }
            | Self::DropClusteringKey { .. }
            | Self::SuspendRecluster { .. }
            | Self::ResumeRecluster { .. }
            | Self::Set { .. }
            | Self::Unset { .. }
            | Self::AddRowAccessPolicy(_)
            | Self::DropRowAccessPolicy { .. }
            | Self::DropAllRowAccessPolicies { .. }
            | Self::SetRowFilter { .. }
            | Self::DropRowFilter { .. }
            | Self::SetAggregationPolicy { .. }
            | Self::UnsetAggregationPolicy { .. }
            | Self::SetJoinPolicy { .. }
            | Self::UnsetJoinPolicy { .. }
            | Self::SetColumnMaskingPolicy(_)
            | Self::UnsetColumnMaskingPolicy { .. }
            | Self::SetColumnMask { .. }
            | Self::AddColumnMasked { .. }
            | Self::DropColumnMask { .. }
            | Self::SetColumnProjectionPolicy(_)
            | Self::UnsetColumnProjectionPolicy { .. }
            | Self::SetTag { .. }
            | Self::UnsetTag { .. }
            | Self::SetColumnTag { .. }
            | Self::UnsetColumnTag { .. }
            | Self::AddSearchOptimization { .. }
            | Self::DropSearchOptimization { .. }
            | Self::SetDataMetricSchedule { .. }
            | Self::UnsetDataMetricSchedule { .. }
            | Self::AddDataMetricFunction { .. }
            | Self::DropDataMetricFunction { .. }
            | Self::AddStorageLifecyclePolicy { .. }
            | Self::DropStorageLifecyclePolicy { .. }
            | Self::SetOptions { .. }
            | Self::SetDefaultCollate { .. }
            | Self::DropPrimaryKey { .. }
            | Self::AlterColumnSetOptions { .. }
            | Self::AlterColumnDropNotNull { .. }
            | Self::AlterColumnSetDataType { .. }
            | Self::AlterColumnSetDefault { .. }
            | Self::AlterColumnDropDefault { .. }
            | Self::SetTblProperties { .. }
            | Self::UnsetTblProperties { .. }
            | Self::RowLevelSecurity { .. }
            | Self::OwnerTo { .. }
            | Self::AttachPartition { .. }
            | Self::DetachPartition { .. }
            | Self::SwitchTo { .. }
            | Self::GovernanceSpan { .. }
            | Self::Unknown { .. }
            | Self::TriggerState { .. }
            | Self::NamedAction { .. } => None,
        }
    }
}

impl AstAlterTable {
    /// Each `ENABLE` or `DISABLE TRIGGER` among the actions, with the triggers
    /// it takes.
    pub fn trigger_states(
        &self,
    ) -> impl Iterator<
        Item = (
            crate::ast::PgAlterTableTriggerStateAction,
            &crate::ast::PgAlterTableTriggerStateTarget,
        ),
    > {
        self.actions.iter().filter_map(|action| {
            let AstAlterTableActionKind::TriggerState { action, target, .. } = &action.kind else {
                return None;
            };
            Some((*action, target))
        })
    }
}

/// The kind of table an `ALTER … TABLE` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstAlteredTable {
    /// `ALTER TABLE`.
    Table,
    /// Databricks `ALTER STREAMING TABLE`.
    Streaming,
    /// Snowflake `ALTER EXTERNAL TABLE`.
    External,
    /// Snowflake `ALTER ICEBERG TABLE`.
    Iceberg,
    /// Snowflake `ALTER INTERACTIVE TABLE`.
    Interactive,
}

/// One ALTER TABLE action.
#[derive(Debug, Clone)]
pub struct AstAlterTableAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action.
    pub span: Span,
    /// Optional typed-syntax node id for this action.
    pub syntax_id: Option<crate::syntax::SyntaxAlterTableActionId>,
    pub kind: AstAlterTableActionKind,
}

// ============================================================================
// Boxed structs for large ALTER TABLE action variants
// ============================================================================

/// ADD ROW ACCESS POLICY action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct AddRowAccessPolicyAction {
    pub add_span: Option<Span>,
    pub row_span: Option<Span>,
    pub access_span: Option<Span>,
    pub policy_span: Option<Span>,
    pub policy_name_span: Span,
    pub on_span: Option<Span>,
    pub columns_span: Span,
    /// Column names as spans
    pub columns: Vec<Span>,
}

/// ALTER COLUMN SET MASKING POLICY action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetColumnMaskingPolicyAction {
    pub alter_span: Option<Span>,
    pub column_span: Option<Span>,
    pub column_name_span: Span,
    pub set_span: Option<Span>,
    pub masking_span: Option<Span>,
    pub policy_span: Option<Span>,
    pub policy_name_span: Span,
    /// `USING (…)`, through its closing parenthesis.
    pub using_span: Option<Span>,
    pub force_span: Option<Span>,
}

/// ALTER COLUMN SET PROJECTION POLICY action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetColumnProjectionPolicyAction {
    pub alter_span: Option<Span>,
    pub column_span: Option<Span>,
    pub column_name_span: Span,
    pub set_span: Option<Span>,
    pub projection_span: Option<Span>,
    pub policy_span: Option<Span>,
    pub policy_name_span: Span,
    pub force_span: Option<Span>,
}

/// What an altered column's operation does to its NULL-ability
/// ([`AstAlterTableActionKind::AlterColumn`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstAlteredNullability {
    /// The operation is the column's definition, a type first (T-SQL
    /// `ALTER COLUMN v BIGINT [NOT] NULL`, MySQL `MODIFY v INT`): the
    /// column is `NOT NULL` only where it writes `NOT NULL`. What it writes
    /// of NULL: `Some(false)` for `NOT NULL`, `Some(true)` for `NULL`,
    /// `None` where it writes neither.
    Redefined { null_written: Option<bool> },
    /// `DROP NOT NULL`: the column may now hold NULL.
    NotNullDropped,
    /// `SET NOT NULL`.
    NotNullSet,
    /// The operation changes the part of the column its first word names
    /// (`TYPE`, `SET DEFAULT`, `DROP DEFAULT`, `COMMENT`, …), not its
    /// NULL-ability.
    Kept,
}

/// What an `ALTER COLUMN` operation does to the column's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstAlteredType {
    /// Leaves it: the operation changes another part of the column.
    Kept,
    /// Gives it the type written at `type_span` (`TYPE varchar(200)`, `SET
    /// DATA TYPE VARCHAR`, T-SQL `ALTER COLUMN v NVARCHAR(200)`); `None`
    /// where the type is not read.
    Changed { type_span: Option<Span> },
}

/// ALTER TABLE action kinds.
///
/// Most variants are intentionally span-first to avoid information loss and
/// to make it safe to introduce parsing incrementally.
#[derive(Debug, Clone)]
pub enum AstAlterTableActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },
    /// `RENAME [COLUMN] <old> TO <new>`; `column_span` is `None` where
    /// `COLUMN` is not written.
    RenameColumn {
        rename_span: Option<Span>,
        column_span: Option<Span>,
        old_name_span: Span,
        to_span: Option<Span>,
        new_name_span: Span,
    },
    /// `CHANGE [COLUMN] <old> <new> <definition>`: redefines a column,
    /// renaming it where the two names differ. `definition_span` covers
    /// what follows the new name. `CHANGE [COLUMN] <name>` followed by an
    /// alter-column clause (`COMMENT '…'`, `FIRST`, `AFTER col`, `TYPE t`,
    /// `{SET | DROP} {NOT NULL | DEFAULT | MASK}`, `SYNC IDENTITY`) is an
    /// [`Self::AlterColumn`].
    ChangeColumn {
        change_span: Span,
        column_span: Option<Span>,
        old_name_span: Span,
        new_name_span: Span,
        definition_span: Span,
        /// What the definition writes of NULL: `Some(false)` for `NOT
        /// NULL`, `Some(true)` for `NULL`, `None` where it writes neither.
        null_written: Option<bool>,
        /// Where the definition places the column, where it says.
        placement: Option<AstColumnPlacement>,
    },
    /// SWAP WITH <other_table>
    SwapWith {
        swap_span: Option<Span>,
        with_span: Option<Span>,
        other_table_span: Span,
    },

    /// `ADD [COLUMN | COLUMNS] [IF NOT EXISTS] <definition> [, …]` or
    /// `ADD COLUMNS (<definition>, …)`.
    AddColumn {
        add_span: Option<Span>,
        column_span: Option<Span>,
        /// `IF NOT EXISTS`, where written.
        if_not_exists_span: Option<Span>,
        /// The definitions; with their parentheses where `parenthesized`.
        columns_span: Span,
        /// Whether the definitions are written in parentheses.
        parenthesized: bool,
        columns: Vec<AstAlterTableColumnDef>,
    },
    /// `DROP COLUMN [IF EXISTS] <name> [, <name>]*` or `DROP COLUMNS (<name>, …)`
    DropColumn {
        drop_span: Option<Span>,
        column_span: Option<Span>,
        /// Whether `IF EXISTS` is written: a column not there drops nothing.
        if_exists: bool,
        columns_span: Span,
        /// Each dropped column's name; empty where the first is not a name.
        columns: Vec<Span>,
    },
    /// `{ALTER | MODIFY | CHANGE} [COLUMN] <name> <operation>`, or a later
    /// `[COLUMN] <name> <operation>` item of a list of them, whose
    /// `alter_span` is `None`. `operation_span` covers what follows the name.
    AlterColumn {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        operation_span: Span,
        /// What the operation does to the column's NULL-ability.
        nullability: AstAlteredNullability,
        /// What the operation does to the column's type.
        altered_type: AstAlteredType,
        /// The default a `SET DEFAULT <expr>` operation gives the column.
        default_span: Option<Span>,
        /// Where the operation places the column (`FIRST`, `AFTER col`),
        /// where it says.
        placement: Option<AstColumnPlacement>,
    },
    /// `{ALTER | MODIFY} ( [COLUMN] <name> <operation>, … )`. `list_span`
    /// covers the parentheses and what they hold.
    AlterColumnList {
        alter_span: Span,
        list_span: Span,
        /// Each item, in order.
        columns: Vec<AstListedColumnAlteration>,
    },

    /// `ADD [CONSTRAINT [name]] ...` (constraint text preserved span-first);
    /// `ADD FOREIGN KEY …` has no `constraint_span`.
    AddConstraint {
        add_span: Option<Span>,
        constraint_span: Option<Span>,
        details_span: Span,
        /// The constraint read, where it is a primary key, unique or foreign
        /// key constraint.
        details: Option<AstConstraintDetails>,
        /// Every expression the constraint holds, where each is read
        /// ([`AstCreateTableConstraint::expressions`]).
        expressions: Option<Vec<AstExpr>>,
        /// The value a T-SQL `DEFAULT <value> FOR <column>` constraint gives
        /// its column.
        default_span: Option<Span>,
        /// The constraint's text, where it is not written as a constraint's
        /// syntax is.
        unread: Option<UnreadText>,
    },
    /// `DROP CONSTRAINT <name>`
    DropConstraint {
        drop_span: Option<Span>,
        constraint_span: Option<Span>,
        name_span: Span,
    },

    /// `CLUSTER BY (<exprs>)` or `CLUSTER BY NONE` or `CLUSTER BY AUTO`
    ClusterBy {
        cluster_span: Option<Span>,
        by_span: Option<Span>,
        exprs_span: Span,
        exprs: Option<Vec<AstExpr>>,
        /// True when `CLUSTER BY NONE` (removes clustering)
        is_none: bool,
    },
    /// DROP CLUSTERING KEY
    DropClusteringKey {
        drop_span: Option<Span>,
        clustering_span: Option<Span>,
        key_span: Option<Span>,
    },
    /// SUSPEND RECLUSTER
    SuspendRecluster {
        suspend_span: Option<Span>,
        recluster_span: Option<Span>,
    },
    /// RESUME RECLUSTER
    ResumeRecluster {
        resume_span: Option<Span>,
        recluster_span: Option<Span>,
    },

    /// SET <parameters...>
    Set {
        set_span: Option<Span>,
        parameters_span: Span,
    },
    /// UNSET <parameters...>
    Unset {
        unset_span: Option<Span>,
        parameters_span: Span,
    },

    // ========================================================================
    // Governance & Policy Actions (Critical for risk/policy analysis)
    // Note: Large variants are boxed to reduce enum size
    // ========================================================================
    /// `ADD ROW ACCESS POLICY <policy_name> ON (<columns>)`
    /// Boxed due to size (8 fields)
    AddRowAccessPolicy(Box<AddRowAccessPolicyAction>),
    /// DROP ROW ACCESS POLICY <policy_name>
    DropRowAccessPolicy {
        drop_span: Option<Span>,
        row_span: Option<Span>,
        access_span: Option<Span>,
        policy_span: Option<Span>,
        policy_name_span: Span,
        if_exists_span: Option<Span>,
    },
    /// DROP ALL ROW ACCESS POLICIES
    DropAllRowAccessPolicies {
        drop_span: Option<Span>,
        all_span: Option<Span>,
        row_span: Option<Span>,
        access_span: Option<Span>,
        policies_span: Option<Span>,
    },

    /// Databricks: `SET ROW FILTER <function_name> ON (<columns>)`
    SetRowFilter {
        set_span: Option<Span>,
        row_span: Option<Span>,
        filter_span: Option<Span>,
        function_name_span: Span,
        on_span: Option<Span>,
        columns_span: Span,
    },

    /// Databricks: DROP ROW FILTER
    DropRowFilter {
        drop_span: Option<Span>,
        row_span: Option<Span>,
        filter_span: Option<Span>,
    },

    /// `SET AGGREGATION POLICY <policy_name> [ENTITY KEY (...)] [FORCE]`
    SetAggregationPolicy {
        set_span: Option<Span>,
        aggregation_span: Option<Span>,
        policy_span: Option<Span>,
        policy_name_span: Span,
        entity_key_span: Option<Span>,
        entity_key_columns: Vec<Span>,
        force_span: Option<Span>,
    },
    /// UNSET AGGREGATION POLICY
    UnsetAggregationPolicy {
        unset_span: Option<Span>,
        aggregation_span: Option<Span>,
        policy_span: Option<Span>,
    },

    /// `SET JOIN POLICY <policy_name> [FORCE]`
    SetJoinPolicy {
        set_span: Option<Span>,
        join_span: Option<Span>,
        policy_span: Option<Span>,
        policy_name_span: Span,
        force_span: Option<Span>,
    },
    /// UNSET JOIN POLICY
    UnsetJoinPolicy {
        unset_span: Option<Span>,
        join_span: Option<Span>,
        policy_span: Option<Span>,
    },

    /// `ALTER COLUMN <col> SET MASKING POLICY <policy> [USING (...)] [FORCE]`
    /// Boxed due to size (9 fields)
    SetColumnMaskingPolicy(Box<SetColumnMaskingPolicyAction>),
    /// ALTER COLUMN <col> UNSET MASKING POLICY
    UnsetColumnMaskingPolicy {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        unset_span: Option<Span>,
        masking_span: Option<Span>,
        policy_span: Option<Span>,
    },

    /// Databricks: ALTER COLUMN <col> SET MASK <function_name>
    SetColumnMask {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        set_span: Option<Span>,
        mask_span: Option<Span>,
        function_name_span: Span,
        /// `USING COLUMNS (other_column | literal, …)`: what the mask
        /// function reads besides the masked column.
        using_columns_span: Option<Span>,
        using_columns: Vec<AstExpr>,
    },

    /// SQL Server `ALTER COLUMN <col> ADD MASKED WITH (FUNCTION = '…')`:
    /// dynamic data masking is put on the column.
    AddColumnMasked {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        add_span: Span,
        mask: AstDynamicMask,
    },

    /// Databricks `ALTER COLUMN <col> DROP MASK`, SQL Server `ALTER COLUMN
    /// <col> DROP MASKED`: the column's mask is removed.
    DropColumnMask {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        drop_span: Option<Span>,
        mask_span: Option<Span>,
    },

    /// `ALTER COLUMN <col> SET PROJECTION POLICY <policy> [FORCE]`
    /// Boxed due to size (8 fields)
    SetColumnProjectionPolicy(Box<SetColumnProjectionPolicyAction>),
    /// ALTER COLUMN <col> UNSET PROJECTION POLICY
    UnsetColumnProjectionPolicy {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        unset_span: Option<Span>,
        projection_span: Option<Span>,
        policy_span: Option<Span>,
    },

    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag assignments as spans (covers "tag = 'value'" pairs)
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// `ALTER COLUMN <col> SET TAG <tag> = '<value>' [, ...]`, or `ADD TAG
    /// <tag>('<value>') ON COLUMN <col>`.
    SetColumnTag {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        set_span: Option<Span>,
        tag_span: Option<Span>,
        /// The tags with their values; the whole action where `added`.
        assignments_span: Span,
        /// Written as `ADD TAG … ON COLUMN …`.
        added: bool,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// `ALTER COLUMN <col> UNSET TAG <tag> [, ...]`
    UnsetColumnTag {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    // ========================================================================
    // Search Optimization & Advanced Features
    // ========================================================================
    /// ADD SEARCH OPTIMIZATION [ON ...]
    AddSearchOptimization {
        add_span: Option<Span>,
        search_span: Option<Span>,
        optimization_span: Option<Span>,
        on_clause_span: Option<Span>,
    },
    /// DROP SEARCH OPTIMIZATION [ON ...]
    DropSearchOptimization {
        drop_span: Option<Span>,
        search_span: Option<Span>,
        optimization_span: Option<Span>,
        on_clause_span: Option<Span>,
    },

    // ========================================================================
    // Data Quality & Metrics
    // ========================================================================
    /// SET DATA_METRIC_SCHEDULE = '...'
    SetDataMetricSchedule {
        set_span: Option<Span>,
        schedule_span: Span,
    },
    /// UNSET DATA_METRIC_SCHEDULE
    UnsetDataMetricSchedule {
        unset_span: Option<Span>,
        schedule_span: Option<Span>,
    },
    /// `ADD DATA METRIC FUNCTION <name> ON (<cols>)`
    AddDataMetricFunction {
        add_span: Option<Span>,
        data_span: Option<Span>,
        metric_span: Option<Span>,
        function_span: Option<Span>,
        function_name_span: Span,
        on_span: Option<Span>,
        columns_span: Span,
    },
    /// `DROP DATA METRIC FUNCTION <name> ON (<cols>)`
    DropDataMetricFunction {
        drop_span: Option<Span>,
        data_span: Option<Span>,
        metric_span: Option<Span>,
        function_span: Option<Span>,
        function_name_span: Span,
        on_span: Option<Span>,
        columns_span: Span,
    },

    // ========================================================================
    // Storage Lifecycle
    // ========================================================================
    /// `ADD STORAGE LIFECYCLE POLICY <policy> ON (<cols>)`
    AddStorageLifecyclePolicy {
        add_span: Option<Span>,
        storage_span: Option<Span>,
        lifecycle_span: Option<Span>,
        policy_span: Option<Span>,
        policy_name_span: Span,
        on_span: Option<Span>,
        columns_span: Span,
    },
    /// DROP STORAGE LIFECYCLE POLICY
    DropStorageLifecyclePolicy {
        drop_span: Option<Span>,
        storage_span: Option<Span>,
        lifecycle_span: Option<Span>,
        policy_span: Option<Span>,
    },

    // ========================================================================
    // BigQuery-specific Actions
    // ========================================================================
    /// SET OPTIONS (key=value, ...) — BigQuery table-level options
    SetOptions {
        set_span: Option<Span>,
        options_span: Option<Span>,
        /// Span covering the entire parenthesized options list including parens
        options_list_span: Span,
    },

    /// SET DEFAULT COLLATE 'collation_spec' — BigQuery default collation
    SetDefaultCollate {
        set_span: Option<Span>,
        default_span: Option<Span>,
        collate_span: Option<Span>,
        /// Span covering the collation spec string literal
        collation_span: Span,
    },

    /// DROP PRIMARY KEY [IF EXISTS] — BigQuery primary key removal
    DropPrimaryKey {
        drop_span: Option<Span>,
        primary_span: Option<Span>,
        key_span: Option<Span>,
        if_exists_span: Option<Span>,
        /// Databricks `RESTRICT` or `CASCADE` (which drops the foreign keys
        /// that reference the key).
        behavior_span: Option<Span>,
    },

    /// ALTER COLUMN <col> SET OPTIONS (key=value, ...) — BigQuery column options
    AlterColumnSetOptions {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        set_span: Option<Span>,
        options_span: Option<Span>,
        options_list_span: Span,
    },

    /// ALTER COLUMN <col> DROP NOT NULL — BigQuery drop column nullability constraint
    AlterColumnDropNotNull {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        drop_span: Option<Span>,
        not_span: Option<Span>,
        null_span: Option<Span>,
    },

    /// `ALTER COLUMN <col> SET DATA TYPE <type>` — BigQuery column type change
    AlterColumnSetDataType {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        set_span: Option<Span>,
        data_span: Option<Span>,
        type_span: Option<Span>,
        /// Span covering the full data type expression (e.g., NUMERIC, STRUCT<...>)
        data_type_span: Span,
    },

    /// `ALTER COLUMN <col> SET [WRITE] DEFAULT <expr>`: the value a row
    /// written without one gets. `WRITE` is Snowflake's for an Iceberg table.
    AlterColumnSetDefault {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        set_span: Option<Span>,
        /// `DEFAULT`, with `WRITE` where written before it.
        default_span: Option<Span>,
        /// Span covering the default expression
        expr_span: Span,
        /// The default, where its text is one expression.
        expr: Option<Box<AstExpr>>,
    },

    /// `ALTER COLUMN <col> DROP [WRITE] DEFAULT`
    AlterColumnDropDefault {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
        drop_span: Option<Span>,
        /// `DEFAULT`, with `WRITE` where written before it.
        default_span: Option<Span>,
    },

    // ========================================================================
    // Databricks-specific Actions
    // ========================================================================
    /// SET TBLPROPERTIES ('key' = 'value', ...) — Databricks Delta table properties
    SetTblProperties {
        set_span: Option<Span>,
        tblproperties_span: Option<Span>,
        /// Span covering the entire parenthesized properties list including parens
        properties_span: Span,
        /// The list's entries, in order.
        properties: Vec<AstTableProperty>,
    },

    /// UNSET TBLPROPERTIES [IF EXISTS] ('key', ...) — Databricks Delta table properties removal
    UnsetTblProperties {
        unset_span: Option<Span>,
        tblproperties_span: Option<Span>,
        if_exists_span: Option<Span>,
        /// Span covering the entire parenthesized keys list including parens
        keys_span: Span,
        /// Each key of the list, as written.
        keys: Vec<Span>,
    },

    /// PG `[ENABLE | DISABLE | FORCE | NO FORCE] ROW LEVEL SECURITY` —
    /// toggles / forces row-level security on the table.
    RowLevelSecurity {
        mode: AstRowLevelSecurityMode,
        /// Span covering the mode keyword(s) through `SECURITY`.
        keyword_span: Span,
    },

    /// `OWNER TO <principal>`
    OwnerTo { owner: Span },
    /// PG `SET SCHEMA <schema>`
    SetSchema { schema: Span },
    /// PG `ATTACH PARTITION <partition> { FOR VALUES … | DEFAULT }`
    AttachPartition {
        partition: AstObjectRef,
        /// The bound written after the partition's name.
        bound: Span,
    },
    /// PG `DETACH PARTITION <partition> [CONCURRENTLY | FINALIZE]`
    DetachPartition {
        partition: AstObjectRef,
        /// The words written after the partition's name.
        mode: Option<Span>,
    },
    /// T-SQL `SWITCH [PARTITION n] TO <target> [PARTITION n] [WITH (…)]`
    SwitchTo { target: AstObjectRef },

    /// An action whose leading words name no action the parser reads (a
    /// governance or metadata clause), kept as written.
    GovernanceSpan { text: UnreadText },

    /// An action the parser does not read, kept as written.
    Unknown { text: UnreadText },

    /// `{ENABLE [ALWAYS | REPLICA] | DISABLE} TRIGGER {name | ALL | USER}`
    /// among other actions, or T-SQL's list of names.
    TriggerState {
        action: crate::ast::PgAlterTableTriggerStateAction,
        target: crate::ast::PgAlterTableTriggerStateTarget,
        span: Span,
    },

    /// An action whose leading words say what it is; `span` covers the
    /// whole action as written.
    NamedAction {
        kind: AstNamedTableAction,
        span: Span,
        /// The name a `DROP` of a constraint, index or key gives the object
        /// it drops (`IF EXISTS` skipped), the privacy policy added or
        /// dropped, or the parent table `[NO] INHERIT` names; `None` for any
        /// other action.
        name_span: Option<Span>,
        /// The string each `LOCATION` of the action writes, quotes
        /// included: the path `SET LOCATION '…'` moves the table's or a
        /// partition's files to, or each `ADD PARTITION … LOCATION '…'`
        /// adds. Empty for any other action.
        location_spans: Vec<Span>,
        /// The action's text, where what follows its leading words is not
        /// written as the action's syntax is.
        unread: Option<UnreadText>,
    },
}

impl AstAlterTableActionKind {
    /// The text of an action kept whole as written, whose leading words are
    /// still to say what it is; `None` for an action read, in part too.
    pub(crate) fn as_written(&self) -> Option<Span> {
        match self {
            Self::GovernanceSpan { text } | Self::Unknown { text } => Some(text.span),
            Self::NamedAction { .. }
            | Self::AddConstraint { .. }
            | Self::AddColumn { .. }
            | Self::RenameTo { .. }
            | Self::RenameColumn { .. }
            | Self::ChangeColumn { .. }
            | Self::SwapWith { .. }
            | Self::DropColumn { .. }
            | Self::AlterColumn { .. }
            | Self::AlterColumnList { .. }
            | Self::DropConstraint { .. }
            | Self::ClusterBy { .. }
            | Self::DropClusteringKey { .. }
            | Self::SuspendRecluster { .. }
            | Self::ResumeRecluster { .. }
            | Self::Set { .. }
            | Self::Unset { .. }
            | Self::AddRowAccessPolicy { .. }
            | Self::DropRowAccessPolicy { .. }
            | Self::DropAllRowAccessPolicies { .. }
            | Self::SetRowFilter { .. }
            | Self::DropRowFilter { .. }
            | Self::SetAggregationPolicy { .. }
            | Self::UnsetAggregationPolicy { .. }
            | Self::SetJoinPolicy { .. }
            | Self::UnsetJoinPolicy { .. }
            | Self::SetColumnMaskingPolicy { .. }
            | Self::UnsetColumnMaskingPolicy { .. }
            | Self::SetColumnMask { .. }
            | Self::AddColumnMasked { .. }
            | Self::DropColumnMask { .. }
            | Self::SetColumnProjectionPolicy { .. }
            | Self::UnsetColumnProjectionPolicy { .. }
            | Self::SetTag { .. }
            | Self::UnsetTag { .. }
            | Self::SetColumnTag { .. }
            | Self::UnsetColumnTag { .. }
            | Self::AddSearchOptimization { .. }
            | Self::DropSearchOptimization { .. }
            | Self::SetDataMetricSchedule { .. }
            | Self::UnsetDataMetricSchedule { .. }
            | Self::AddDataMetricFunction { .. }
            | Self::DropDataMetricFunction { .. }
            | Self::AddStorageLifecyclePolicy { .. }
            | Self::DropStorageLifecyclePolicy { .. }
            | Self::SetOptions { .. }
            | Self::SetDefaultCollate { .. }
            | Self::DropPrimaryKey { .. }
            | Self::AlterColumnSetOptions { .. }
            | Self::AlterColumnDropNotNull { .. }
            | Self::AlterColumnSetDataType { .. }
            | Self::AlterColumnSetDefault { .. }
            | Self::AlterColumnDropDefault { .. }
            | Self::SetTblProperties { .. }
            | Self::UnsetTblProperties { .. }
            | Self::RowLevelSecurity { .. }
            | Self::OwnerTo { .. }
            | Self::SetSchema { .. }
            | Self::AttachPartition { .. }
            | Self::DetachPartition { .. }
            | Self::TriggerState { .. }
            | Self::SwitchTo { .. } => None,
        }
    }
}

/// What a [`AstAlterTableActionKind::NamedAction`] is, by its leading words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstNamedTableAction {
    /// `DROP CONSTRAINT [IF EXISTS] name …`, or a later `CONSTRAINT name`
    /// item of a T-SQL `DROP` list.
    DropConstraint,
    /// `DROP {INDEX | KEY} name`
    DropIndex,
    /// `DROP FOREIGN KEY name`
    DropForeignKey,
    /// `DROP CHECK name`
    DropCheck,
    /// `DROP [IF EXISTS] PARTITION …`
    DropPartition,
    /// `DROP PERIOD FOR SYSTEM_TIME`
    DropPeriod,
    /// MariaDB `DROP SYSTEM VERSIONING`.
    DropSystemVersioning,
    /// Snowflake `ADD PRIVACY POLICY name [ENTITY KEY (columns)]`.
    AddPrivacyPolicy,
    /// Snowflake `DROP PRIVACY POLICY name`.
    DropPrivacyPolicy,
    /// `ADD PRIMARY KEY …`
    AddPrimaryKey,
    /// `ADD UNIQUE …`
    AddUnique,
    /// `ADD CHECK (…)`
    AddCheck,
    /// `ADD {INDEX | KEY | FULLTEXT | SPATIAL} …`
    AddIndex,
    /// `ADD [IF NOT EXISTS] PARTITION …`
    AddPartition,
    /// `ADD PERIOD FOR SYSTEM_TIME (…)`
    AddPeriod,
    /// T-SQL `ADD DEFAULT value FOR column`
    AddDefault,
    /// `[WITH {CHECK | NOCHECK}] CHECK CONSTRAINT {name, … | ALL}`
    CheckConstraint,
    /// `[WITH {CHECK | NOCHECK}] NOCHECK CONSTRAINT {name, … | ALL}`
    NocheckConstraint,
    /// `ENABLE TRIGGER {name, … | ALL}`
    EnableTrigger,
    /// `DISABLE TRIGGER {name, … | ALL}`
    DisableTrigger,
    /// `{ENABLE | DISABLE} CHANGE_TRACKING …`
    ChangeTracking,
    /// `{ENABLE | DISABLE} FILETABLE_NAMESPACE`
    FiletableNamespace,
    /// `REBUILD [PARTITION = …] [WITH (…)]`
    Rebuild,
    /// `RENAME {INDEX | KEY} a TO b`
    RenameIndex,
    /// `RENAME CONSTRAINT a TO b`
    RenameConstraint,
    /// `ALTER INDEX name …`
    AlterIndex,
    /// `ALTER {CONSTRAINT | CHECK} name …`
    AlterConstraint,
    /// `VALIDATE CONSTRAINT name`
    ValidateConstraint,
    /// A table option set without `SET`: `ENGINE`, `AUTO_INCREMENT`,
    /// `ROW_FORMAT`, `ALGORITHM`, `LOCK`, `[DEFAULT] CHARSET`,
    /// `[DEFAULT] CHARACTER SET`, `[DEFAULT] COLLATE`, `COMMENT`,
    /// `CONVERT TO CHARACTER SET`, `FORCE`, `ORDER BY`, a storage option
    /// (`KEY_BLOCK_SIZE`, `CHECKSUM`, `COMPRESSION`, `ENCRYPTION`,
    /// `STATS_PERSISTENT`, `PACK_KEYS`, `MAX_ROWS`, `MIN_ROWS`,
    /// `AVG_ROW_LENGTH`, `DELAY_KEY_WRITE`, `INSERT_METHOD`) or `TABLESPACE`;
    /// PostgreSQL `CLUSTER ON index`, `OF type` and `NOT OF`.
    TableOption,
    /// `INHERIT parent`
    Inherit,
    /// `NO INHERIT parent`
    NoInherit,
    /// `REPLICA IDENTITY …`
    ReplicaIdentity,
    /// `ALTER {DISTKEY | DISTSTYLE | [COMPOUND | INTERLEAVED] SORTKEY |
    /// ENCODE} …`
    Distribution,
    /// A partition kept or moved: `{TRUNCATE | COALESCE | REORGANIZE |
    /// ANALYZE | CHECK | OPTIMIZE | REPAIR | EXCHANGE | DISCARD | IMPORT |
    /// ARCHIVE | UNARCHIVE} PARTITION …`, `{DISCARD | IMPORT} TABLESPACE`,
    /// `REMOVE PARTITIONING`, `PARTITION BY …`, `RECOVER PARTITIONS`, `TOUCH`,
    /// and Databricks' `PARTITION (…) SET LOCATION …` / `RENAME TO PARTITION
    /// (…)`.
    PartitionMaintenance,
    /// `{ENABLE [ALWAYS | REPLICA] | DISABLE} RULE name`
    RuleState,
    /// `{ADD | DROP} SEARCH OPTIMIZATION [ON …]`
    SearchOptimization,
    /// `DROP UNIQUE (columns)`
    DropUnique,
    /// `RESET (storage_parameter, …)`
    ResetOptions,
    /// `ROW LEVEL SECURITY {ON | OFF} …`
    RowLevelSecurity,
    /// `{ENABLE | DISABLE} KEYS`
    KeysState,
    /// `DROP FEATURE name [TRUNCATE HISTORY]`
    DropFeature {
        /// `TRUNCATE HISTORY` is written: the statement truncates the
        /// table's history.
        truncates_history: bool,
    },
    /// `{ENABLE | DISABLE | INHERIT} PREDICTIVE OPTIMIZATION`, or
    /// `PREDICTIVE OPTIMIZATION …`
    PredictiveOptimization,
    /// Databricks `{ADD | ALTER} SCHEDULE …`, `{ADD | ALTER} TRIGGER ON
    /// UPDATE …` or `DROP SCHEDULE`: when a streaming table refreshes.
    RefreshSchedule,
    /// Databricks / Hive `REPLACE COLUMNS (…)`: every column replaced by the
    /// list.
    ReplaceColumns,
    /// Databricks / Hive `SET LOCATION '…'`: where the table's files are.
    SetLocation,
    /// Redshift `APPEND FROM source [IGNOREEXTRA | FILLTARGET]`: the
    /// source's rows are moved into the table, leaving the source empty.
    AppendFrom,
    /// Snowflake external table `REFRESH ['<relative-path>']`: the table's
    /// metadata is read again from the files its stage holds.
    RefreshFiles,
    /// Snowflake interactive table `REFRESH`: its query fills it again now.
    Refresh,
    /// Snowflake interactive table `SUSPEND`: its query fills it no more.
    SuspendRefresh,
    /// Snowflake interactive table `RESUME`.
    ResumeRefresh,
    /// Snowflake external table `ADD FILES ( '<path>' [, …] )`.
    AddFiles,
    /// Snowflake external table `REMOVE FILES ( '<path>' [, …] )`.
    RemoveFiles,
    /// Iceberg `{SET | DROP} IDENTIFIER FIELDS column, …`: which columns
    /// identify a row; the columns stay.
    IdentifierFields,
    /// Iceberg `DROP {BRANCH | TAG} [IF EXISTS] name`: a name of a snapshot
    /// of the table is dropped.
    DropSnapshotName,
}

impl AstNamedTableAction {
    /// Whether an `ALTER [MATERIALIZED] VIEW` takes the action too: Redshift's
    /// `ALTER {DISTKEY | DISTSTYLE | SORTKEY}` and `ROW LEVEL SECURITY {ON |
    /// OFF}`, and Databricks' refresh schedule.
    pub(crate) fn is_a_views_too(self) -> bool {
        match self {
            Self::Distribution | Self::RowLevelSecurity | Self::RefreshSchedule => true,
            // A view has no keys, constraints, indexes, partitions, columns
            // or files of its own, and no storage to change.
            Self::DropConstraint
            | Self::DropIndex
            | Self::DropForeignKey
            | Self::DropCheck
            | Self::DropPartition
            | Self::DropPeriod
            | Self::DropSystemVersioning
            | Self::AddPrimaryKey
            | Self::AddUnique
            | Self::AddCheck
            | Self::AddIndex
            | Self::AddPartition
            | Self::AddPeriod
            | Self::AddDefault
            | Self::CheckConstraint
            | Self::NocheckConstraint
            | Self::ChangeTracking
            | Self::FiletableNamespace
            | Self::Rebuild
            | Self::RenameIndex
            | Self::RenameConstraint
            | Self::AlterIndex
            | Self::AlterConstraint
            | Self::ValidateConstraint
            | Self::TableOption
            | Self::Inherit
            | Self::NoInherit
            | Self::ReplicaIdentity
            | Self::PartitionMaintenance
            | Self::SearchOptimization
            | Self::DropUnique
            | Self::KeysState
            | Self::DropFeature { .. }
            | Self::PredictiveOptimization
            | Self::ReplaceColumns
            | Self::SetLocation
            | Self::AppendFrom
            | Self::RefreshFiles
            | Self::AddFiles
            | Self::RemoveFiles
            | Self::IdentifierFields
            | Self::DropSnapshotName => false,
            // Snowflake's privacy policy stands on tables only, and its
            // interactive tables are tables.
            Self::AddPrivacyPolicy
            | Self::DropPrivacyPolicy
            | Self::Refresh
            | Self::SuspendRefresh
            | Self::ResumeRefresh => false,
            // The view's own reader reads its `RESET (…)`; triggers and
            // rules are enabled on tables.
            Self::ResetOptions | Self::EnableTrigger | Self::DisableTrigger | Self::RuleState => {
                false
            }
        }
    }
}

/// PG `ROW LEVEL SECURITY` toggle on `ALTER TABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstRowLevelSecurityMode {
    /// `ENABLE ROW LEVEL SECURITY`
    Enable,
    /// `DISABLE ROW LEVEL SECURITY`
    Disable,
    /// `FORCE ROW LEVEL SECURITY`
    Force,
    /// `NO FORCE ROW LEVEL SECURITY`
    NoForce,
}

/// A best-effort parsed column definition inside ALTER TABLE ... ADD COLUMN.
///
/// This mirrors CREATE TABLE column span tracking but is intentionally minimal
/// until ALTER TABLE parsing is implemented.
#[derive(Debug, Clone)]
pub struct AstAlterTableColumnDef {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire column definition.
    pub full_span: Span,
    /// Optional span covering the column name.
    pub name_span: Option<Span>,
    /// Optional span covering the column type.
    pub type_span: Option<Span>,
    /// `GENERATED ALWAYS` / `GENERATED BY DEFAULT` prefix; includes the
    /// trailing `AS` when followed by `IDENTITY`.
    pub generated_always_span: Option<Span>,
    /// Generated/virtual/computed column expression: `AS ( expr )` or
    /// MSSQL `AS expr` — span includes the `AS` keyword.
    pub virtual_expr_span: Option<Span>,
    /// Storage keyword after the expression: `VIRTUAL` | `STORED` | `PERSISTED`.
    pub storage_keyword_span: Option<Span>,
    /// The policy a `[WITH] MASKING POLICY name` clause names.
    pub masking_policy: Option<AstObjectRef>,
    /// The columns of the masking policy's `USING (…)`.
    pub masking_policy_using: Vec<Span>,
    /// The tags of the column's `[WITH] TAG (…)` clause, each name read as an
    /// object name.
    pub tags: Vec<AstTagRef>,
    /// The definition read as a `CREATE TABLE` column is, for the
    /// expressions it holds.
    pub definition: Option<Box<AstCreateTableColumn>>,
    /// Where the definition places the column, where it says.
    pub placement: Option<AstColumnPlacement>,
}

/// An item of a list of column alterations, `[COLUMN] <name> <operation>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstListedColumnAlteration {
    /// The column's name.
    pub name_span: Span,
    /// Where the operation places the column, where it says.
    pub placement: Option<AstColumnPlacement>,
}

/// Where a column definition or alteration places the column among the
/// table's columns: the last `FIRST`, or `AFTER` and a name, written outside
/// parentheses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstColumnPlacement {
    /// `FIRST`: before every other column.
    First { span: Span },
    /// `AFTER <column>`: directly after that column.
    After { span: Span, column_span: Span },
}

// ============================================================================
// ALTER DYNAMIC TABLE
// ============================================================================

// ============================================================================
// ALTER VIEW (BigQuery / Snowflake / PostgreSQL — permissive parser)
// ============================================================================

/// ALTER VIEW statement.
///
/// Cross-dialect support for modifying view properties.
///
/// BigQuery syntax:
/// - `ALTER VIEW [IF EXISTS] <name> SET OPTIONS (...)`
/// - `ALTER VIEW [IF EXISTS] <name> ALTER COLUMN [IF EXISTS] <col> SET OPTIONS (...)`
///
/// Snowflake / PostgreSQL: currently falls through to opaque remainder.
#[derive(Debug, Clone)]
pub struct AstAlterView {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER VIEW statement.
    pub span: Span,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// MySQL `ALGORITHM = …` before `VIEW`, as [`AstCreateView`] holds it.
    pub algorithm_span: Option<Span>,
    /// MySQL `DEFINER = …` before `VIEW`.
    pub definer: Option<AstDefiner>,
    /// MySQL `SQL SECURITY { DEFINER | INVOKER }` before `VIEW`.
    pub sql_security: Option<AstViewSqlSecurity>,
    /// Span covering the VIEW keyword.
    pub view_span: Span,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// Span covering the view name / object reference.
    pub name_span: Span,
    /// Parsed action for this ALTER VIEW.
    pub action: AstAlterViewAction,
    /// The action's text, where it is not written as an action's syntax.
    pub unread: Option<UnreadText>,
}

/// One ALTER VIEW action.
#[derive(Debug, Clone)]
pub struct AstAlterViewAction {
    pub span: Span,
    pub kind: AstAlterViewActionKind,
}

/// The column policy an `UNSET … POLICY` action detaches.
#[derive(Debug, Clone, Copy)]
pub enum AstColumnPolicyUnset {
    /// `UNSET MASKING POLICY`, or Databricks' `DROP MASK`; `span` covers
    /// those words.
    Masking { span: Span },
    /// `UNSET PROJECTION POLICY`; `span` covers those words.
    Projection { span: Span },
}

/// Kinds of ALTER VIEW actions.
#[derive(Debug, Clone)]
pub enum AstAlterViewActionKind {
    // ── BigQuery ─────────────────────────────────────────────────────
    /// SET OPTIONS (key=value, ...) — BigQuery view options; PostgreSQL's
    /// `SET ( option [= value], … )`, with no `OPTIONS`.
    SetOptions {
        set_span: Option<Span>,
        options_span: Option<Span>,
        options_list_span: Span,
        /// The list's entries, each a name and its value as written.
        options: Vec<AstObjectProperty>,
    },

    /// ALTER COLUMN [IF EXISTS] <col> SET OPTIONS (...) — BigQuery column options
    AlterColumnSetOptions {
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_if_exists_span: Option<Span>,
        column_name_span: Span,
        set_span: Option<Span>,
        options_span: Option<Span>,
        options_list_span: Span,
    },

    // ── Snowflake ────────────────────────────────────────────────────
    /// RENAME TO <new_name>
    RenameTo {
        /// Span covering the entire action (RENAME TO new_name).
        action_span: Span,
        /// The new name.
        new_name_span: Span,
    },

    /// PostgreSQL `RENAME [COLUMN] <old> TO <new>`
    RenameColumn {
        action_span: Span,
        /// The column renamed.
        old_name_span: Span,
        /// Its new name.
        new_name_span: Span,
    },

    /// SET SECURE
    SetSecure { action_span: Span },

    /// UNSET SECURE
    UnsetSecure { action_span: Span },

    /// `SET COMMENT = '<string>'`
    SetComment { action_span: Span },

    /// UNSET COMMENT
    UnsetComment { action_span: Span },

    /// SET CHANGE_TRACKING = TRUE|FALSE
    SetChangeTracking { action_span: Span },

    /// SET TAG tag_name = 'tag_value' [, ...]
    SetTag {
        action_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET TAG tag_name [, ...]
    UnsetTag {
        action_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// `ADD ROW ACCESS POLICY <name> ON (col, ...)`
    AddRowAccessPolicy {
        action_span: Span,
        /// The policy it names.
        policy: Option<AstObjectRef>,
        /// The columns of its `ON (…)`.
        columns: Vec<Span>,
    },

    /// `DROP ROW ACCESS POLICY <name>`
    DropRowAccessPolicy {
        action_span: Span,
        /// The policy it names.
        policy: Option<AstObjectRef>,
    },

    /// DROP ALL ROW ACCESS POLICIES
    DropAllRowAccessPolicies { action_span: Span },

    /// `SET AGGREGATION POLICY <name> [ENTITY KEY (...)] [FORCE]`
    SetAggregationPolicy { action_span: Span },

    /// UNSET AGGREGATION POLICY
    UnsetAggregationPolicy { action_span: Span },

    /// `SET JOIN POLICY <name> [FORCE]`
    SetJoinPolicy { action_span: Span },

    /// UNSET JOIN POLICY
    UnsetJoinPolicy { action_span: Span },

    /// `{ ALTER | MODIFY } [COLUMN] <col> SET MASKING POLICY ... / UNSET MASKING POLICY`
    /// Also covers SET/UNSET PROJECTION POLICY, SET/UNSET TAG on columns.
    AlterColumn {
        action_span: Span,
        /// The column an `ALTER COLUMN <col> SET …` action names; `None` for
        /// the actions that name none (`DROP COLUMN`, a policy on the view).
        column: Option<Span>,
        /// The policy a `SET MASKING POLICY <name>` action names.
        masking_policy: Option<AstObjectRef>,
        /// The columns of that policy's `USING (…)`.
        masking_policy_using: Vec<Span>,
        /// The policy a `SET PROJECTION POLICY <name>` action names.
        projection_policy: Option<AstObjectRef>,
        /// The tags of a `SET TAG` / `UNSET TAG` action, each name read as an
        /// object name.
        tags: Vec<AstTagRef>,
        /// The policy an `UNSET MASKING POLICY` / `UNSET PROJECTION POLICY`
        /// action detaches.
        policy_unset: Option<AstColumnPolicyUnset>,
    },

    /// `ADD [COLUMN] [IF NOT EXISTS] <col> <type> [WITH MASKING POLICY ...] ...`
    AddColumn { action_span: Span },

    /// SET DATA_METRIC_SCHEDULE / UNSET DATA_METRIC_SCHEDULE / ADD|DROP DATA METRIC FUNCTION ...
    DataMetricFunction { action_span: Span },

    /// `[SET] OWNER TO principal`.
    OwnerTo { principal: Span },

    /// `[(columns)] [WITH attribute [, …]] AS query [WITH [CASCADED |
    /// LOCAL] CHECK OPTION]`: the view's new definition.
    Definition(Box<AstViewDefinition>),

    /// Databricks `SET TBLPROPERTIES (…)`: the view's properties set.
    SetTblProperties {
        set_span: Option<Span>,
        tblproperties_span: Option<Span>,
        /// The parenthesized list, its parens included.
        properties_span: Span,
        /// The list's entries, in order.
        properties: Vec<AstTableProperty>,
    },

    /// Databricks `UNSET TBLPROPERTIES [IF EXISTS] (…)`: the view's
    /// properties removed.
    UnsetTblProperties {
        unset_span: Option<Span>,
        tblproperties_span: Option<Span>,
        if_exists_span: Option<Span>,
        /// The parenthesized list, its parens included.
        keys_span: Span,
        /// Each key of the list, as written.
        keys: Vec<Span>,
    },

    /// Opaque remainder — for actions not yet parsed.
    OpaqueRemainder { remainder_span: Span },
}

impl AstAlterView {
    /// The definition an `AS` restates; `None` for any other action.
    pub fn definition(&self) -> Option<&AstViewDefinition> {
        if let AstAlterViewActionKind::Definition(definition) = &self.action.kind {
            Some(definition)
        } else {
            None
        }
    }

    /// The definition an `AS` restates and its query, where the query
    /// parsed; `None` for any other action.
    pub fn parsed_definition(&self) -> Option<(&AstViewDefinition, &AstStmt)> {
        let definition = self.definition()?;
        let query = definition.query.as_deref().ok()?;
        Some((definition, query))
    }
}

/// A view's definition an `ALTER VIEW … AS` restates.
#[derive(Debug, Clone)]
pub struct AstViewDefinition {
    /// The column list, its parentheses included.
    pub columns_span: Option<Span>,
    /// Each column of the list, as [`AstCreateView::columns`] holds it.
    pub columns: Vec<AstCreateViewColumn>,
    /// T-SQL's `WITH { ENCRYPTION | SCHEMABINDING | VIEW_METADATA } [, …]`
    /// before `AS`.
    pub attributes_span: Option<Span>,
    /// The query, or its text where it does not parse.
    pub query: Result<Box<AstStmt>, UnreadText>,
    /// `WITH [CASCADED | LOCAL] CHECK OPTION`.
    pub with_check_option_span: Option<Span>,
}

// ============================================================================
// ALTER MATERIALIZED VIEW (BigQuery)
// ============================================================================

/// ALTER MATERIALIZED VIEW statement.
///
/// - BigQuery: `ALTER MATERIALIZED VIEW [IF EXISTS] <name> SET OPTIONS (...)`
/// - Snowflake: `RENAME TO`, `{ SET | UNSET } SECURE`, `COMMENT`, `TAG`,
///   and the policy actions `ALTER VIEW` has
#[derive(Debug, Clone)]
pub struct AstAlterMaterializedView {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER MATERIALIZED VIEW statement.
    pub span: Span,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the MATERIALIZED identifier.
    pub materialized_span: Span,
    /// Span covering the VIEW keyword.
    pub view_span: Span,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// Span covering the materialized view name / object reference.
    pub name_span: Span,
    /// Parsed action for this ALTER MATERIALIZED VIEW.
    pub action: AstAlterMaterializedViewAction,
    /// The action's text, where it is not written as an action's syntax.
    pub unread: Option<UnreadText>,
}

/// One ALTER MATERIALIZED VIEW action.
#[derive(Debug, Clone)]
pub struct AstAlterMaterializedViewAction {
    pub span: Span,
    pub kind: AstAlterMaterializedViewActionKind,
}

/// Kinds of ALTER MATERIALIZED VIEW actions.
#[derive(Debug, Clone)]
pub enum AstAlterMaterializedViewActionKind {
    /// SET OPTIONS (key=value, ...) — BigQuery MV options
    SetOptions {
        set_span: Option<Span>,
        options_span: Option<Span>,
        options_list_span: Span,
    },

    /// Snowflake `ADD ROW ACCESS POLICY <name> ON (col, ...)`
    AddRowAccessPolicy {
        action_span: Span,
        /// The policy it names.
        policy: Option<AstObjectRef>,
        /// The columns of its `ON (…)`.
        columns: Vec<Span>,
    },

    /// Snowflake `DROP ROW ACCESS POLICY <name>`
    DropRowAccessPolicy {
        action_span: Span,
        /// The policy it names.
        policy: Option<AstObjectRef>,
    },

    /// Snowflake `DROP ALL ROW ACCESS POLICIES`
    DropAllRowAccessPolicies { action_span: Span },

    /// Snowflake `{ ALTER | MODIFY } [COLUMN] <col> SET MASKING POLICY ... /
    /// UNSET MASKING POLICY` (also the projection forms).
    AlterColumn {
        action_span: Span,
        /// The column the action names.
        column: Option<Span>,
        /// The policy a `SET MASKING POLICY <name>` action names.
        masking_policy: Option<AstObjectRef>,
        /// The policy a `SET PROJECTION POLICY <name>` action names.
        projection_policy: Option<AstObjectRef>,
        /// The policy an `UNSET … POLICY` action detaches.
        policy_unset: Option<AstColumnPolicyUnset>,
    },

    /// PostgreSQL `RENAME [COLUMN] <old> TO <new>`
    RenameColumn {
        action_span: Span,
        /// The column renamed.
        old_name_span: Span,
        /// Its new name.
        new_name_span: Span,
    },

    /// `RENAME TO <new_name>`
    RenameTo {
        action_span: Span,
        /// The new name.
        new_name_span: Span,
    },

    /// Snowflake `SET SECURE`
    SetSecure { action_span: Span },

    /// Snowflake `UNSET SECURE`
    UnsetSecure { action_span: Span },

    /// Snowflake `SET COMMENT = '<string>'`
    SetComment { action_span: Span },

    /// Snowflake `UNSET COMMENT`
    UnsetComment { action_span: Span },

    /// Snowflake `SET TAG tag_name = 'tag_value' [, ...]`
    SetTag {
        action_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// Snowflake `UNSET TAG tag_name [, ...]`
    UnsetTag {
        action_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// `[SET] OWNER TO principal`: Databricks, for a materialized view
    /// a standalone Databricks SQL pipeline backs.
    OwnerTo { principal: Span },

    /// Databricks `SET TBLPROPERTIES (…)`: the view's properties set.
    SetTblProperties {
        set_span: Option<Span>,
        tblproperties_span: Option<Span>,
        /// The parenthesized list, its parens included.
        properties_span: Span,
        /// The list's entries, in order.
        properties: Vec<AstTableProperty>,
    },

    /// Databricks `UNSET TBLPROPERTIES [IF EXISTS] (…)`: the view's
    /// properties removed.
    UnsetTblProperties {
        unset_span: Option<Span>,
        tblproperties_span: Option<Span>,
        if_exists_span: Option<Span>,
        /// The parenthesized list, its parens included.
        keys_span: Span,
        /// Each key of the list, as written.
        keys: Vec<Span>,
    },

    /// Opaque remainder — for actions not yet parsed.
    OpaqueRemainder { remainder_span: Span },
}

// ============================================================================

/// ALTER DYNAMIC TABLE statement.
///
/// Modifies properties of an existing dynamic table.
/// Includes governance-critical operations like TARGET_LAG changes, refresh operations,
/// clustering, and policy management.
///
/// Syntax variants:
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> { SUSPEND | RESUME }`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> RENAME TO <new_name>`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> SWAP WITH <other_table>`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> REFRESH [COPY SESSION]`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> SET ...`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> UNSET ...`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> { clusteringAction }`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> { dataGovnPolicyTagAction }`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> { searchOptimizationAction }`
/// - `ALTER DYNAMIC TABLE [IF EXISTS] <name> { tableColumnCommentAction }`
#[derive(Debug, Clone)]
pub struct AstAlterDynamicTable {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER DYNAMIC TABLE statement.
    pub span: Span,
    /// Optional typed-syntax node id for this statement.
    pub syntax_id: Option<crate::syntax::SyntaxAlterDynamicTableStmtId>,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the DYNAMIC keyword (actually an identifier).
    pub dynamic_span: Span,
    /// Span covering the TABLE keyword.
    pub table_span: Span,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// Span covering the table name / object reference.
    pub name_span: Span,
    /// Span covering the action (everything after the table name).
    pub action_span: Span,
    /// The parsed action.
    pub action: AstAlterDynamicTableAction,
    /// Unknown clauses captured for defensive parsing (future Snowflake features).
    pub extras: Vec<AstUnknownClause>,
}

/// One ALTER DYNAMIC TABLE action.
#[derive(Debug, Clone)]
pub struct AstAlterDynamicTableAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action.
    pub span: Span,
    pub kind: AstAlterDynamicTableActionKind,
}

/// ALTER DYNAMIC TABLE action kinds.
///
/// Most variants are intentionally span-first to avoid information loss and
/// to make it safe to introduce parsing incrementally.
#[derive(Debug, Clone)]
pub enum AstAlterDynamicTableActionKind {
    // ========================================================================
    // State Control
    // ========================================================================
    /// SUSPEND
    Suspend { suspend_span: Span },
    /// RESUME
    Resume { resume_span: Span },

    // ========================================================================
    // Rename/Swap Operations
    // ========================================================================
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// SWAP WITH <other_table>
    SwapWith {
        swap_span: Span,
        with_span: Span,
        other_table_span: Span,
    },

    // ========================================================================
    // Refresh Operations
    // ========================================================================
    /// REFRESH [COPY SESSION]
    Refresh {
        refresh_span: Span,
        copy_session_span: Option<Span>,
    },

    // ========================================================================
    // SET/UNSET Properties
    // ========================================================================
    /// SET <properties...>
    Set {
        set_span: Span,
        properties_span: Span,
    },
    /// UNSET <properties...>
    Unset {
        unset_span: Span,
        properties_span: Span,
    },

    /// SET COMMENT = '...'
    SetComment {
        set_span: Span,
        comment_span: Span,
        value_span: Span,
    },
    /// UNSET COMMENT
    UnsetComment {
        unset_span: Span,
        comment_span: Span,
    },

    // ========================================================================
    // Clustering Operations
    // ========================================================================
    /// `CLUSTER BY (<exprs>)`
    ClusterBy {
        cluster_span: Span,
        by_span: Span,
        exprs_span: Span,
        /// Each key, as written.
        keys: Vec<Span>,
    },
    /// DROP CLUSTERING KEY
    DropClusteringKey {
        drop_span: Span,
        clustering_span: Span,
        key_span: Option<Span>,
    },
    /// SUSPEND RECLUSTER
    SuspendRecluster {
        suspend_span: Span,
        recluster_span: Span,
    },
    /// RESUME RECLUSTER
    ResumeRecluster {
        resume_span: Span,
        recluster_span: Span,
    },

    // ========================================================================
    // Column Comment Operations
    // ========================================================================
    /// `ALTER | MODIFY [COLUMN] <col> COMMENT '<string>'`
    SetColumnComment {
        alter_span: Span,
        column_keyword_span: Option<Span>,
        column_name_span: Span,
        comment_span: Span,
        value_span: Span,
    },
    /// `ALTER | MODIFY [COLUMN] <col> UNSET COMMENT`
    UnsetColumnComment {
        alter_span: Span,
        column_keyword_span: Option<Span>,
        column_name_span: Span,
        unset_span: Span,
        comment_span: Span,
    },

    // ========================================================================
    // Row Access Policy Operations
    // ========================================================================
    /// `ADD ROW ACCESS POLICY <policy_name> ON (<columns>)`
    AddRowAccessPolicy {
        add_span: Span,
        row_span: Span,
        access_span: Span,
        policy_span: Span,
        policy_name_span: Span,
        on_span: Span,
        columns_span: Span,
    },
    /// DROP ROW ACCESS POLICY <policy_name>
    DropRowAccessPolicy {
        drop_span: Span,
        row_span: Span,
        access_span: Span,
        policy_span: Span,
        policy_name_span: Span,
    },
    /// DROP ALL ROW ACCESS POLICIES
    DropAllRowAccessPolicies {
        drop_span: Span,
        all_span: Span,
        row_span: Span,
        access_span: Span,
        policies_span: Span,
    },

    // ========================================================================
    // Aggregation Policy Operations
    // ========================================================================
    /// `SET AGGREGATION POLICY <policy_name> [ENTITY KEY (...)] [FORCE]`
    SetAggregationPolicy {
        set_span: Span,
        aggregation_span: Span,
        policy_span: Span,
        policy_name_span: Span,
        entity_key_span: Option<Span>,
        force_span: Option<Span>,
    },
    /// UNSET AGGREGATION POLICY
    UnsetAggregationPolicy {
        unset_span: Span,
        aggregation_span: Span,
        policy_span: Span,
    },

    // ========================================================================
    // Column Masking Policy Operations
    // ========================================================================
    /// `ALTER | MODIFY [COLUMN] <col> SET MASKING POLICY <policy> [USING (...)] [FORCE]`
    SetColumnMaskingPolicy {
        alter_span: Span,
        column_keyword_span: Option<Span>,
        column_name_span: Span,
        set_span: Span,
        masking_span: Span,
        policy_span: Span,
        policy_name_span: Span,
        using_span: Option<Span>,
        force_span: Option<Span>,
    },
    /// `ALTER | MODIFY [COLUMN] <col> UNSET MASKING POLICY`
    UnsetColumnMaskingPolicy {
        alter_span: Span,
        column_keyword_span: Option<Span>,
        column_name_span: Span,
        unset_span: Span,
        masking_span: Span,
        policy_span: Span,
    },

    // ========================================================================
    // Column Projection Policy Operations
    // ========================================================================
    /// `ALTER | MODIFY [COLUMN] <col> SET PROJECTION POLICY <policy> [FORCE]`
    SetColumnProjectionPolicy {
        alter_span: Span,
        column_keyword_span: Option<Span>,
        column_name_span: Span,
        set_span: Span,
        projection_span: Span,
        policy_span: Span,
        policy_name_span: Span,
        force_span: Option<Span>,
    },
    /// `ALTER | MODIFY [COLUMN] <col> UNSET PROJECTION POLICY`
    UnsetColumnProjectionPolicy {
        alter_span: Span,
        column_keyword_span: Option<Span>,
        column_name_span: Span,
        unset_span: Span,
        projection_span: Span,
        policy_span: Span,
    },

    // ========================================================================
    // Tag Operations
    // ========================================================================
    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Span,
        tag_span: Span,
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// `ALTER | MODIFY [COLUMN] <col> SET TAG <tag> = '<value>' [, ...]`
    SetColumnTag {
        alter_span: Span,
        column_keyword_span: Option<Span>,
        column_name_span: Span,
        set_span: Span,
        tag_span: Span,
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// `ALTER | MODIFY [COLUMN] <col> UNSET TAG <tag> [, ...]`
    UnsetColumnTag {
        alter_span: Span,
        column_keyword_span: Option<Span>,
        column_name_span: Span,
        unset_span: Span,
        tag_span: Span,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    // ========================================================================
    // Search Optimization Operations
    // ========================================================================
    /// ADD SEARCH OPTIMIZATION [ON ...]
    AddSearchOptimization {
        add_span: Span,
        search_span: Span,
        optimization_span: Span,
        on_clause_span: Option<Span>,
    },
    /// DROP SEARCH OPTIMIZATION [ON ...]
    DropSearchOptimization {
        drop_span: Span,
        search_span: Span,
        optimization_span: Span,
        on_clause_span: Option<Span>,
    },
    /// SUSPEND SEARCH OPTIMIZATION [ON ...]
    SuspendSearchOptimization {
        suspend_span: Span,
        search_span: Span,
        optimization_span: Span,
        on_clause_span: Option<Span>,
    },
    /// RESUME SEARCH OPTIMIZATION [ON ...]
    ResumeSearchOptimization {
        resume_span: Span,
        search_span: Span,
        optimization_span: Span,
        on_clause_span: Option<Span>,
    },

    // ========================================================================
    // Unknown / Fallback
    // ========================================================================
    /// Unknown / unclassified action (span-safe fallback).
    Unknown { text: UnreadText },
}

// ============================================================================
// ALTER FUNCTION
// ============================================================================

/// ALTER FUNCTION statement.
///
/// Modifies properties of an existing user-defined or external function.
/// Includes security-sensitive operations like SECURE setting, tag management,
/// external access configuration, and function renaming.
///
/// Syntax variants:
/// - `ALTER FUNCTION [IF EXISTS] <name>(<arg_types>) RENAME TO <new_name>`
/// - `ALTER FUNCTION [IF EXISTS] <name>(<arg_types>) SET SECURE`
/// - `ALTER FUNCTION [IF EXISTS] <name>(<arg_types>) UNSET SECURE`
/// - `ALTER FUNCTION [IF EXISTS] <name>(<arg_types>) SET <properties...>`
/// - `ALTER FUNCTION [IF EXISTS] <name>(<arg_types>) UNSET <properties...>`
/// - `ALTER FUNCTION [IF EXISTS] <name>(<arg_types>) SET TAG <tag> = '<value>' [, ...]`
/// - `ALTER FUNCTION [IF EXISTS] <name>(<arg_types>) UNSET TAG <tag> [, ...]`
/// - External function: SET API_INTEGRATION, HEADERS, CONTEXT_HEADERS, etc.
#[derive(Debug, Clone)]
pub struct AstAlterFunction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER FUNCTION statement.
    pub span: Span,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the FUNCTION or ROUTINE keyword.
    pub function_span: Span,
    /// What the keyword names: a function, or PostgreSQL's routine, which
    /// may be a function, a procedure or an aggregate.
    pub object: AstAlteredRoutine,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// Span covering the function name (qualified or simple).
    pub name_span: Span,
    /// Span covering the argument type list including parentheses; `None`
    /// where the name is written alone (Databricks).
    pub signature_span: Option<Span>,
    /// Each argument of the list, read as a routine's parameter; `None`
    /// where no list is written or its arguments are not read.
    pub params: Option<Vec<AstProcedureParam>>,
    /// Span covering the action (everything after the signature).
    pub action_span: Span,
    /// The parsed action.
    pub action: AstAlterFunctionAction,
    /// Unknown clauses captured for defensive parsing (future Snowflake features).
    pub extras: Vec<AstUnknownClause>,
}

/// What an [`AstAlterFunction`]'s keyword names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstAlteredRoutine {
    /// `ALTER FUNCTION`.
    Function,
    /// PostgreSQL's `ALTER ROUTINE`: a function, a procedure or an
    /// aggregate.
    Routine,
}

/// One ALTER FUNCTION action.
#[derive(Debug, Clone)]
pub struct AstAlterFunctionAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action.
    pub span: Span,
    pub kind: AstAlterFunctionActionKind,
}

/// ALTER FUNCTION action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterFunctionActionKind {
    // ========================================================================
    // Rename
    // ========================================================================
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },

    // ========================================================================
    // Secure Setting
    // ========================================================================
    /// SET SECURE
    SetSecure { set_span: Span, secure_span: Span },
    /// UNSET SECURE
    UnsetSecure { unset_span: Span, secure_span: Span },

    // ========================================================================
    // SET/UNSET Properties
    // ========================================================================
    /// SET <properties...> (LOG_LEVEL, TRACE_LEVEL, COMMENT, EXTERNAL_ACCESS_INTEGRATIONS, SECRETS)
    SetProperties {
        set_span: Span,
        properties_span: Span,
    },
    /// UNSET <properties...>
    UnsetProperties {
        unset_span: Span,
        properties_span: Span,
    },

    // ========================================================================
    // Tag Operations
    // ========================================================================
    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Span,
        tag_span: Span,
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    // ========================================================================
    // External Function Specific
    // ========================================================================
    /// `SET API_INTEGRATION = <name>`
    SetApiIntegration {
        set_span: Span,
        api_integration_span: Span,
        value_span: Span,
    },
    /// SET HEADERS = (...)
    SetHeaders {
        set_span: Span,
        headers_span: Span,
        value_span: Span,
    },
    /// SET CONTEXT_HEADERS = (...)
    SetContextHeaders {
        set_span: Span,
        context_headers_span: Span,
        value_span: Span,
    },
    /// `SET MAX_BATCH_ROWS = <integer>`
    SetMaxBatchRows {
        set_span: Span,
        max_batch_rows_span: Span,
        value_span: Span,
    },
    /// `SET COMPRESSION = <type>`
    SetCompression {
        set_span: Span,
        compression_span: Span,
        value_span: Span,
    },
    /// SET REQUEST_TRANSLATOR = <udf_name>
    SetRequestTranslator {
        set_span: Span,
        request_translator_span: Span,
        udf_span: Span,
    },
    /// SET RESPONSE_TRANSLATOR = <udf_name>
    SetResponseTranslator {
        set_span: Span,
        response_translator_span: Span,
        udf_span: Span,
    },

    /// `[SET] OWNER TO principal` (Databricks, PostgreSQL).
    OwnerTo { principal: Span },

    /// PostgreSQL's options or MySQL's characteristics.
    Characteristics(AstRoutineAlteration),
    /// PostgreSQL's `SET SCHEMA <schema>`.
    SetSchema {
        set_span: Span,
        schema_span: Span,
        name_span: Span,
    },
    /// PostgreSQL's `[NO] DEPENDS ON EXTENSION <extension>`.
    DependsOnExtension {
        no_span: Option<Span>,
        extension_span: Span,
    },

    // ========================================================================
    // Unknown / Fallback
    // ========================================================================
    /// Unknown / unclassified action (span-safe fallback).
    Unknown { text: UnreadText },
}

// ============================================================================
// ALTER PROCEDURE
// ============================================================================

/// ALTER PROCEDURE statement.
///
/// Modifies properties of an existing stored procedure.
/// Includes security-sensitive operations like EXECUTE AS mode changes,
/// tag management, external access configuration, and procedure renaming.
///
/// Syntax variants:
/// - `ALTER PROCEDURE [IF EXISTS] <name>(<arg_types>) RENAME TO <new_name>`
/// - `ALTER PROCEDURE [IF EXISTS] <name>(<arg_types>) SET <properties...>`
/// - `ALTER PROCEDURE [IF EXISTS] <name>(<arg_types>) UNSET COMMENT`
/// - `ALTER PROCEDURE [IF EXISTS] <name>(<arg_types>) SET TAG <tag> = '<value>' [, ...]`
/// - `ALTER PROCEDURE [IF EXISTS] <name>(<arg_types>) UNSET TAG <tag> [, ...]`
/// - `ALTER PROCEDURE [IF EXISTS] <name>(<arg_types>) EXECUTE AS { OWNER | CALLER | RESTRICTED CALLER }`
#[derive(Debug, Clone)]
pub struct AstAlterProcedure {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER PROCEDURE statement.
    pub span: Span,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the PROCEDURE keyword.
    pub procedure_span: Span,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// Span covering the procedure name (qualified or simple).
    pub name_span: Span,
    /// Span covering the argument type list including parentheses; `None`
    /// where the name is written alone (MySQL, PostgreSQL).
    pub signature_span: Option<Span>,
    /// Each argument of the list, read as a routine's parameter; `None`
    /// where no list is written or its arguments are not read.
    pub params: Option<Vec<AstProcedureParam>>,
    /// Span covering the action (everything after the signature).
    pub action_span: Span,
    /// The parsed action.
    pub action: AstAlterProcedureAction,
    /// Unknown clauses captured for defensive parsing (future Snowflake features).
    pub extras: Vec<AstUnknownClause>,
}

/// One ALTER PROCEDURE action.
#[derive(Debug, Clone)]
pub struct AstAlterProcedureAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action.
    pub span: Span,
    pub kind: AstAlterProcedureActionKind,
}

/// Execution mode for stored procedures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecuteAsMode {
    /// EXECUTE AS OWNER - procedure runs with owner's privileges
    Owner,
    /// EXECUTE AS CALLER - procedure runs with caller's privileges
    Caller,
    /// EXECUTE AS RESTRICTED CALLER - caller's rights with restrictions
    RestrictedCaller,
    /// T-SQL `EXECUTE AS SELF` - the module runs as the user who creates
    /// or alters it.
    Creator,
    /// T-SQL `EXECUTE AS '<user>'` - the module runs as that database user.
    User {
        /// The string literal naming the user.
        name_span: Span,
    },
}

/// ALTER PROCEDURE action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterProcedureActionKind {
    // ========================================================================
    // Rename
    // ========================================================================
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },

    // ========================================================================
    // SET/UNSET Properties
    // ========================================================================
    /// SET SECURE
    SetSecure { set_span: Span, secure_span: Span },
    /// UNSET SECURE
    UnsetSecure { unset_span: Span, secure_span: Span },
    /// SET <properties...> (LOG_LEVEL, TRACE_LEVEL, COMMENT, EXTERNAL_ACCESS_INTEGRATIONS, SECRETS, AUTO_EVENT_LOGGING)
    SetProperties {
        set_span: Span,
        properties_span: Span,
    },
    /// UNSET COMMENT
    UnsetComment {
        unset_span: Span,
        comment_span: Span,
    },

    // ========================================================================
    // Tag Operations
    // ========================================================================
    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Span,
        tag_span: Span,
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    // ========================================================================
    // Execution Mode
    // ========================================================================
    /// EXECUTE AS { OWNER | CALLER | RESTRICTED CALLER }
    ExecuteAs {
        execute_span: Span,
        as_span: Span,
        mode: ExecuteAsMode,
        mode_span: Span,
    },

    /// PostgreSQL's `OWNER TO principal`.
    OwnerTo { principal: Span },
    /// PostgreSQL's options or MySQL's characteristics.
    Characteristics(AstRoutineAlteration),
    /// PostgreSQL's `SET SCHEMA <schema>`.
    SetSchema {
        set_span: Span,
        schema_span: Span,
        name_span: Span,
    },
    /// PostgreSQL's `[NO] DEPENDS ON EXTENSION <extension>`.
    DependsOnExtension {
        no_span: Option<Span>,
        extension_span: Span,
    },

    // ========================================================================
    // Unknown / Fallback
    // ========================================================================
    /// Unknown / unclassified action (span-safe fallback).
    Unknown { text: UnreadText },
}
