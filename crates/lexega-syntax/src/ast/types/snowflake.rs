// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Snowflake tasks, warehouses, pipes, streams, stages and loads.

use super::*;
use crate::lexer::Span;

// ============================================================================
// END CREATE DYNAMIC TABLE
// ============================================================================

// ============================================================================
// CREATE TASK
// ============================================================================

/// CREATE TASK statement for scheduled SQL execution
/// Snowflake tasks can run SQL statements on a schedule or after other tasks.
///
/// Syntax:
/// ```text
/// CREATE [ OR REPLACE ] [ OR ALTER ] TASK [ IF NOT EXISTS ] <name>
///   [ WAREHOUSE = <string> ]
///   [ SCHEDULE = '...' ]
///   [ CONFIG = '...' ]
///   [ ALLOW_OVERLAPPING_EXECUTION = TRUE|FALSE ]
///   [ USER_TASK_TIMEOUT_MS = <num> ]
///   [ SUSPEND_TASK_AFTER_NUM_FAILURES = <num> ]
///   [ ERROR_INTEGRATION = <string> ]
///   [ SUCCESS_INTEGRATION = <string> ]
///   [ LOG_LEVEL = ... ]
///   [ FINALIZE = <string> ]
///   [ TASK_AUTO_RETRY_ATTEMPTS = <num> ]
///   [ USER_TASK_MINIMUM_TRIGGER_INTERVAL_IN_SECONDS = <num> ]
///   [ TARGET_COMPLETION_INTERVAL = <num> ]
///   [ SERVERLESS_TASK_MIN_STATEMENT_SIZE = ... ]
///   [ SERVERLESS_TASK_MAX_STATEMENT_SIZE = ... ]
///   [ USER_TASK_MANAGED_INITIAL_WAREHOUSE_SIZE = ... ]
///   [ <session_parameter> = <value> [...] ]
///   [ COMMENT = '...' ]
///   [ WITH TAG (...) ]
///   [ AFTER <task_name> [, ...] ]
///   [ WHEN <condition> ]
///   [ EXECUTE AS { OWNER | CALLER | USER <user_name> } ]
/// AS
///   <sql>
/// ```
///
/// Or CLONE variant:
/// CREATE TASK ... CLONE <source_task_name>
#[derive(Debug, Clone)]
pub struct AstCreateTask {
    pub node_id: crate::ast::NodeId,
    /// Overall span covering the entire CREATE TASK statement
    pub span: Span,
    /// Span covering the CREATE keyword
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Span covering TASK keyword (note: TASK is Identifier, not Keyword)
    pub task_span: Span,
    /// Optional span covering IF NOT EXISTS clause
    pub if_not_exists_span: Option<Span>,
    /// Span covering the task name
    pub name_span: Span,

    // --------------------------------
    // Task Properties (all are Identifiers in lexer, not Keywords)
    // --------------------------------
    /// Optional span covering `WAREHOUSE = <string>`
    pub warehouse_span: Option<Span>,
    /// The warehouse `WAREHOUSE = name` names.
    pub warehouse: Option<Span>,
    /// Optional span covering SCHEDULE = '...' (interval or CRON)
    pub schedule_span: Option<Span>,
    /// Optional span covering CONFIG = $$...$$
    pub config_span: Option<Span>,
    /// Optional span covering ALLOW_OVERLAPPING_EXECUTION = TRUE|FALSE (deprecated)
    pub allow_overlapping_execution_span: Option<Span>,
    /// Optional span covering OVERLAP_POLICY = NO_OVERLAP|ALLOW_CHILD_OVERLAP|ALLOW_ALL_OVERLAP
    pub overlap_policy_span: Option<Span>,
    /// Optional span covering `USER_TASK_TIMEOUT_MS = <num>`
    pub user_task_timeout_ms_span: Option<Span>,
    /// Optional span covering `SUSPEND_TASK_AFTER_NUM_FAILURES = <num>`
    pub suspend_task_after_num_failures_span: Option<Span>,
    /// Optional span covering `ERROR_INTEGRATION = <string>`
    pub error_integration_span: Option<Span>,
    /// Optional span covering `SUCCESS_INTEGRATION = <string>`
    pub success_integration_span: Option<Span>,
    /// Optional span covering LOG_LEVEL = ...
    pub log_level_span: Option<Span>,
    /// Optional span covering `FINALIZE = <string>`
    pub finalize_span: Option<Span>,
    /// Optional span covering `TASK_AUTO_RETRY_ATTEMPTS = <num>`
    pub task_auto_retry_attempts_span: Option<Span>,
    /// Optional span covering `USER_TASK_MINIMUM_TRIGGER_INTERVAL_IN_SECONDS = <num>`
    pub user_task_minimum_trigger_interval_span: Option<Span>,
    /// Optional span covering TARGET_COMPLETION_INTERVAL = ...
    pub target_completion_interval_span: Option<Span>,
    /// Optional span covering SERVERLESS_TASK_MIN_STATEMENT_SIZE = ...
    pub serverless_task_min_span: Option<Span>,
    /// Optional span covering SERVERLESS_TASK_MAX_STATEMENT_SIZE = ...
    pub serverless_task_max_span: Option<Span>,
    /// Optional span covering USER_TASK_MANAGED_INITIAL_WAREHOUSE_SIZE = ...
    pub user_task_managed_initial_warehouse_size_span: Option<Span>,
    /// Optional span covering COMMENT = '...'
    pub comment_span: Option<Span>,

    // --------------------------------
    // Session Parameters (arbitrary key=value pairs)
    // --------------------------------
    /// Spans for session parameters (e.g., TIMEZONE = 'UTC')
    pub session_parameters_spans: Vec<Span>,

    // --------------------------------
    // Task Dependencies and Execution
    // --------------------------------
    /// Optional span covering WITH TAG (...)
    pub with_tag_span: Option<Span>,
    /// The tags of the clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    /// Optional span covering AFTER task1 [, task2, ...]
    pub after_span: Option<Span>,
    /// The tasks `AFTER` names, each read as an object name.
    pub after: Vec<AstObjectRef>,
    /// Optional span covering `WHEN <condition>`
    pub when_span: Option<Span>,
    /// The condition after `WHEN`, or its text, unread, where it did not
    /// parse.
    pub when: Option<Result<Box<AstExpr>, UnreadText>>,
    /// Optional span covering `EXECUTE AS OWNER|CALLER|USER <name>`
    pub execute_as_span: Option<Span>,
    /// The user `EXECUTE AS USER name` names.
    pub execute_as_user: Option<Span>,

    // --------------------------------
    // Body or Clone
    // --------------------------------
    /// Span covering the AS keyword (if not a CLONE)
    pub as_span: Option<Span>,
    /// The SQL statement body (stored procedure call, EXECUTE IMMEDIATE, or SQL statement)
    /// Stored as Result: Ok(parsed) or Err(span) for unparseable content
    pub body: Option<Result<Box<AstStmt>, UnreadText>>,
    /// Optional span covering CLONE <source_task_name>
    pub clone_span: Option<Span>,
    /// The task `CLONE` copies, read as an object name.
    pub clone_source: Option<AstObjectRef>,

    // --------------------------------
    // Defensive Design
    // --------------------------------
    /// Unknown properties/clauses not recognized by parser.
    /// When Snowflake adds new TASK properties, they are preserved here
    /// instead of causing parse errors.
    pub extras: Vec<crate::ast::AstUnknownClause>,
}

// ============================================================================
// END CREATE TASK
// ============================================================================

// ============================================================================
// DROP TASK
// ============================================================================

/// `DROP TASK [IF EXISTS] <name>`
///
/// Removes a task from the current/specified schema.
#[derive(Debug, Clone)]
pub struct AstDropTask {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP TASK statement
    pub span: Span,
    /// Span covering the DROP keyword
    pub drop_span: Span,
    /// Span covering the TASK keyword (note: TASK is Identifier, not Keyword)
    pub task_span: Span,
    /// Optional span covering IF EXISTS clause
    pub if_exists_span: Option<Span>,
    /// Span covering the task name (may be qualified: db.schema.task)
    pub name_span: Span,
}

// ============================================================================
// END DROP TASK
// ============================================================================

// ============================================================================
// ALTER TASK
// ============================================================================

/// `ALTER TASK [IF EXISTS] <name> <action>`
///
/// Modifies the properties for an existing task.
/// Supports multiple action types: RESUME, SUSPEND, SET, UNSET, MODIFY, etc.
#[derive(Debug, Clone)]
pub struct AstAlterTask {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER TASK statement
    pub span: Span,
    /// Span covering the ALTER keyword
    pub alter_span: Span,
    /// Span covering the TASK keyword (note: TASK is Identifier, not Keyword)
    pub task_span: Span,
    /// Optional span covering IF EXISTS clause
    pub if_exists_span: Option<Span>,
    /// Span covering the task name (may be qualified: db.schema.task)
    pub name_span: Span,
    /// Span covering the action (everything after the task name)
    pub action_span: Span,
    /// Parsed action
    pub action: AstAlterTaskAction,
    /// Unknown actions/properties not recognized by parser (defensive design)
    pub extras: Vec<crate::ast::AstUnknownClause>,
}

/// One ALTER TASK action
#[derive(Debug, Clone)]
pub struct AstAlterTaskAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action
    pub span: Span,
    /// The action kind
    pub kind: AstAlterTaskActionKind,
}

/// ALTER TASK action variants
#[derive(Debug, Clone)]
pub enum AstAlterTaskActionKind {
    /// RESUME - brings a suspended task to 'Started' state
    Resume { resume_span: Span },
    /// SUSPEND - puts the task into 'Suspended' state
    Suspend { suspend_span: Span },
    /// ADD AFTER <task_name> [, <task_name>, ...] - add predecessor tasks
    AddAfter {
        add_span: Span,
        after_span: Span,
        /// Spans covering the predecessor task names
        task_names_span: Span,
    },
    /// REMOVE AFTER <task_name> [, <task_name>, ...] - remove predecessor tasks
    RemoveAfter {
        remove_span: Span,
        after_span: Span,
        /// Spans covering the predecessor task names
        task_names_span: Span,
    },
    /// `SET <property> = <value> [...]` - set one or more properties
    Set {
        set_span: Span,
        /// Span covering all property assignments
        properties_span: Span,
    },
    /// `SET TAG <tag_name> = '<value>' [, ...]` - set tags
    SetTag {
        set_span: Span,
        tag_span: Span,
        /// Span covering tag assignments
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// SET FINALIZE = <root_task> - set finalizer task
    SetFinalize {
        set_span: Span,
        finalize_span: Span,
        /// Span covering the root task name
        value_span: Span,
    },
    /// `UNSET <property> [, <property>, ...]` - unset properties
    Unset {
        unset_span: Span,
        /// Span covering property names to unset
        properties_span: Span,
    },
    /// UNSET TAG <tag_name> [, ...] - unset tags
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        /// Span covering tag names
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET FINALIZE - remove finalizer
    UnsetFinalize {
        unset_span: Span,
        finalize_span: Span,
    },
    /// `MODIFY AS <sql>` - change the SQL statement body
    ModifyAs {
        modify_span: Span,
        as_span: Span,
        /// The SQL statement body (parsed or unparseable span)
        body: Result<Box<AstStmt>, UnreadText>,
    },
    /// MODIFY WHEN <boolean_expr> - change the WHEN condition
    ModifyWhen {
        modify_span: Span,
        when_span: Span,
        /// Span covering the condition expression
        condition_span: Span,
        /// The condition, or its text, unread, where it did not parse.
        condition: Result<Box<AstExpr>, UnreadText>,
    },
    /// REMOVE WHEN - remove the WHEN condition
    RemoveWhen { remove_span: Span, when_span: Span },
    /// An action the parser does not read, kept as written.
    Unknown { text: UnreadText },
}

impl AstAlterTaskActionKind {
    /// The condition it gives, where that is read.
    pub fn condition(&self) -> Option<&AstExpr> {
        match self {
            Self::ModifyWhen { condition, .. } => condition.as_deref().ok(),
            Self::Resume { .. }
            | Self::Suspend { .. }
            | Self::AddAfter { .. }
            | Self::RemoveAfter { .. }
            | Self::Set { .. }
            | Self::SetTag { .. }
            | Self::SetFinalize { .. }
            | Self::Unset { .. }
            | Self::UnsetTag { .. }
            | Self::UnsetFinalize { .. }
            | Self::ModifyAs { .. }
            | Self::RemoveWhen { .. }
            | Self::Unknown { .. } => None,
        }
    }
}

// ============================================================================
// END ALTER TASK
// ============================================================================

// ============================================================================
// WAREHOUSE STATEMENTS (Snowflake)
// ============================================================================

/// CREATE [OR REPLACE] WAREHOUSE [IF NOT EXISTS] name [properties...]
///
/// Properties include WAREHOUSE_SIZE, AUTO_SUSPEND, AUTO_RESUME,
/// INITIALLY_SUSPENDED, RESOURCE_MONITOR, COMMENT, ENABLE_QUERY_ACCELERATION,
/// MAX_CONCURRENCY_LEVEL, WAREHOUSE_TYPE, MIN_CLUSTER_COUNT, MAX_CLUSTER_COUNT,
/// SCALING_POLICY, TAG, etc.
///
/// The parser captures known properties as individual spans and uses the
/// extras pattern for unrecognized properties (defensive design).
#[derive(Debug, Clone)]
pub struct AstCreateWarehouse {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE WAREHOUSE statement
    pub span: Span,
    /// Span covering the CREATE keyword
    pub create_span: Span,
    /// `INTERACTIVE`: a warehouse that serves interactive tables.
    pub interactive_span: Option<Span>,
    /// Span covering WAREHOUSE keyword (note: Identifier, not Keyword)
    pub warehouse_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Optional span covering IF NOT EXISTS
    pub if_not_exists_span: Option<Span>,
    /// Span covering the warehouse name (may be qualified)
    pub name_span: Span,

    // Properties (all Identifiers in lexer)
    /// Optional span covering WAREHOUSE_SIZE = '...'
    pub warehouse_size_span: Option<Span>,
    /// Optional span covering `AUTO_SUSPEND = <num>`
    pub auto_suspend_span: Option<Span>,
    /// Optional span covering AUTO_RESUME = TRUE|FALSE
    pub auto_resume_span: Option<Span>,
    /// Optional span covering INITIALLY_SUSPENDED = TRUE|FALSE
    pub initially_suspended_span: Option<Span>,
    /// Optional span covering `RESOURCE_MONITOR = <name>`
    pub resource_monitor_span: Option<Span>,
    /// Optional span covering COMMENT = '...'
    pub comment_span: Option<Span>,
    /// Optional span covering ENABLE_QUERY_ACCELERATION = TRUE|FALSE
    pub enable_query_acceleration_span: Option<Span>,
    /// Optional span covering `QUERY_ACCELERATION_MAX_SCALE_FACTOR = <num>`
    pub query_acceleration_max_scale_factor_span: Option<Span>,
    /// Optional span covering `MAX_CONCURRENCY_LEVEL = <num>`
    pub max_concurrency_level_span: Option<Span>,
    /// Optional span covering `STATEMENT_QUEUED_TIMEOUT_IN_SECONDS = <num>`
    pub statement_queued_timeout_span: Option<Span>,
    /// Optional span covering `STATEMENT_TIMEOUT_IN_SECONDS = <num>`
    pub statement_timeout_span: Option<Span>,
    /// Optional span covering WAREHOUSE_TYPE = 'STANDARD'|'SNOWPARK-OPTIMIZED'
    pub warehouse_type_span: Option<Span>,
    /// Optional span covering `MIN_CLUSTER_COUNT = <num>`
    pub min_cluster_count_span: Option<Span>,
    /// Optional span covering `MAX_CLUSTER_COUNT = <num>`
    pub max_cluster_count_span: Option<Span>,
    /// Optional span covering SCALING_POLICY = 'STANDARD'|'ECONOMY'
    pub scaling_policy_span: Option<Span>,
    /// Optional span covering `TABLES (<name> [, …])` of an interactive warehouse
    pub tables_span: Option<Span>,
    /// The tables of that list.
    pub tables: Vec<AstObjectRef>,
    /// Optional span covering `FALLBACK_WAREHOUSE = <name>`
    pub fallback_warehouse_span: Option<Span>,
    /// The warehouse it names.
    pub fallback_warehouse: Option<Span>,
    /// Optional span covering TAG (key = 'value', ...)
    pub tag_span: Option<Span>,
    /// The tags of the clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,
    /// Unknown properties — defensive design for future Snowflake additions
    pub extras: Vec<crate::ast::AstUnknownClause>,
}

/// ALTER WAREHOUSE [IF EXISTS] name { action }
///
/// Actions include SUSPEND, RESUME, ABORT ALL QUERIES, RENAME TO,
/// SET properties, UNSET properties, SET/UNSET TAG.
#[derive(Debug, Clone)]
pub struct AstAlterWarehouse {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER WAREHOUSE statement
    pub span: Span,
    /// Span covering the ALTER keyword
    pub alter_span: Span,
    /// Span covering WAREHOUSE keyword (Identifier)
    pub warehouse_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the warehouse name (may be qualified)
    pub name_span: Span,
    /// Span covering the action portion (everything after name)
    pub action_span: Span,
    /// Parsed action kind
    pub action: AstAlterWarehouseAction,
}

/// One ALTER WAREHOUSE action
#[derive(Debug, Clone)]
pub struct AstAlterWarehouseAction {
    pub span: Span,
    pub kind: AstAlterWarehouseActionKind,
}

/// ALTER WAREHOUSE action variants
#[derive(Debug, Clone)]
pub enum AstAlterWarehouseActionKind {
    /// SUSPEND
    Suspend { suspend_span: Span },
    /// RESUME [IF SUSPENDED]
    Resume { resume_span: Span },
    /// ABORT ALL QUERIES
    AbortAllQueries { abort_span: Span },
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// SET property = value [property = value ...]
    Set {
        set_span: Span,
        properties_span: Span,
    },
    /// UNSET property [, property ...]
    Unset {
        unset_span: Span,
        properties_span: Span,
    },
    /// SET TAG (key = 'value', ...)
    SetTag {
        set_span: Span,
        tag_span: Span,
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG (key, ...)
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        names_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// `ADD TABLES (<name> [, …])`: the interactive warehouse serves them.
    AddTables {
        tables_span: Span,
        tables: Vec<AstObjectRef>,
    },
    /// `DROP TABLES (<name> [, …])`: it no longer does. No table is dropped.
    DropTables {
        tables_span: Span,
        tables: Vec<AstObjectRef>,
    },
    /// An action the parser does not read, kept as written.
    Unknown { text: UnreadText },
}

/// DROP WAREHOUSE [IF EXISTS] name
#[derive(Debug, Clone)]
pub struct AstDropWarehouse {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP WAREHOUSE statement
    pub span: Span,
    /// Span covering the DROP keyword
    pub drop_span: Span,
    /// Span covering WAREHOUSE keyword (Identifier)
    pub warehouse_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the warehouse name
    pub name_span: Span,
}

// ============================================================================
// END WAREHOUSE STATEMENTS
// ============================================================================

// ============================================================================
// PIPE STATEMENTS (Snowflake)
// ============================================================================

/// CREATE [OR REPLACE] PIPE [IF NOT EXISTS] name [properties...] AS COPY INTO ...
///
/// Properties include AUTO_INGEST, ERROR_INTEGRATION, AWS_SNS_TOPIC,
/// INTEGRATION, COMMENT. The AS COPY INTO body is preserved as a span.
#[derive(Debug, Clone)]
pub struct AstCreatePipe {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE PIPE statement
    pub span: Span,
    /// Span covering the CREATE keyword
    pub create_span: Span,
    /// Span covering PIPE keyword (Identifier, not Keyword)
    pub pipe_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Optional span covering IF NOT EXISTS
    pub if_not_exists_span: Option<Span>,
    /// Span covering the pipe name (may be qualified)
    pub name_span: Span,

    // Properties
    /// Optional span covering AUTO_INGEST = TRUE|FALSE
    pub auto_ingest_span: Option<Span>,
    /// Optional span covering AWS_SNS_TOPIC = '...'
    pub aws_sns_topic_span: Option<Span>,
    /// Optional span covering INTEGRATION = '...'
    pub integration_span: Option<Span>,
    /// Optional span covering ERROR_INTEGRATION = '...'
    pub error_integration_span: Option<Span>,
    /// Optional span covering COMMENT = '...'
    pub comment_span: Option<Span>,

    /// Optional span covering the AS keyword
    pub as_span: Option<Span>,
    /// The `COPY INTO` statement the pipe loads with (everything after
    /// `AS`), or its text, unread, where it is not one statement.
    pub copy: Option<Result<Box<AstStmt>, UnreadText>>,

    /// Unknown properties — defensive design
    pub extras: Vec<crate::ast::AstUnknownClause>,
}

/// ALTER PIPE [IF EXISTS] name { SET properties | SET/UNSET TAG | REFRESH }
#[derive(Debug, Clone)]
pub struct AstAlterPipe {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER PIPE statement
    pub span: Span,
    /// Span covering the ALTER keyword
    pub alter_span: Span,
    /// Span covering PIPE keyword (Identifier)
    pub pipe_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the pipe name (may be qualified)
    pub name_span: Span,
    /// Span covering the action portion
    pub action_span: Span,
    /// Parsed action kind
    pub action: AstAlterPipeAction,
}

/// One ALTER PIPE action
#[derive(Debug, Clone)]
pub struct AstAlterPipeAction {
    pub span: Span,
    pub kind: AstAlterPipeActionKind,
}

/// ALTER PIPE action variants
#[derive(Debug, Clone)]
pub enum AstAlterPipeActionKind {
    /// SET property = value [...]
    Set {
        set_span: Span,
        properties_span: Span,
    },
    /// SET TAG (key = 'value', ...)
    SetTag {
        set_span: Span,
        tag_span: Span,
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG (key, ...)
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        names_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// `REFRESH [PREFIX = '<path>'] [MODIFIED_BEFORE = '<timestamp>']`
    Refresh {
        refresh_span: Span,
        options_span: Option<Span>,
    },
    /// An action the parser does not read, kept as written.
    Unknown { text: UnreadText },
}

/// DROP PIPE [IF EXISTS] name
#[derive(Debug, Clone)]
pub struct AstDropPipe {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP PIPE statement
    pub span: Span,
    /// Span covering the DROP keyword
    pub drop_span: Span,
    /// Span covering PIPE keyword (Identifier)
    pub pipe_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the pipe name
    pub name_span: Span,
}

// ============================================================================
// END PIPE STATEMENTS
// ============================================================================

// ============================================================================
// CREATE STREAM
// ============================================================================

/// Source type for a stream (what the stream is tracking changes on)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamSourceType {
    /// `ON TABLE <name>`
    Table,
    /// `ON EVENT TABLE <name>`
    EventTable,
    /// `ON EXTERNAL TABLE <name>`
    ExternalTable,
    /// `ON STAGE <name>` (for directory tables)
    Stage,
    /// `ON DYNAMIC TABLE <name>`
    DynamicTable,
    /// `ON VIEW <name>`
    View,
}

/// Time travel specifier for CREATE STREAM (AT or BEFORE clause)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeTravelKind {
    /// AT (inclusive of changes at the specified point)
    At,
    /// BEFORE (exclusive, before the specified point)
    Before,
}

/// Time travel option (what parameter is used to specify the point in time)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeTravelOption {
    /// TIMESTAMP => <timestamp_expr>
    Timestamp,
    /// OFFSET => <time_difference>
    Offset,
    /// STATEMENT => '<statement_id>'
    Statement,
    /// STREAM => '<stream_name>' (copy offset from another stream)
    Stream,
}

/// CREATE STREAM statement
///
/// Creates a stream to track DML changes on a source object (table, view, stage, etc.)
///
/// ## Grammar (from Snowflake docs)
///
/// ```text
/// CREATE [ OR REPLACE ] STREAM [ IF NOT EXISTS ] <name>
///   [ [ WITH ] TAG ( <tag_name> = '<value>' [ , ... ] ) ]
///   [ COPY GRANTS ]
///   ON { TABLE | VIEW | STAGE | EXTERNAL TABLE | EVENT TABLE | DYNAMIC TABLE } <source_name>
///   [ { AT | BEFORE } ( { TIMESTAMP => <ts> | OFFSET => <diff> | STATEMENT => <id> | STREAM => '<name>' } ) ]
///   [ APPEND_ONLY = TRUE | FALSE ]
///   [ SHOW_INITIAL_ROWS = TRUE | FALSE ]
///   [ INSERT_ONLY = TRUE ]
///   [ COMMENT = '<string>' ]
///
/// Or CLONE variant:
/// CREATE [ OR REPLACE ] STREAM <name> CLONE <source_stream> [ COPY GRANTS ]
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateStream {
    pub node_id: crate::ast::NodeId,
    /// Syntax layer ID for CST access
    pub syntax_id: Option<crate::syntax::SyntaxCreateStreamId>,
    /// Span covering the entire CREATE STREAM statement
    pub span: Span,
    /// Span covering the CREATE keyword
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Span covering STREAM identifier (note: STREAM is Identifier, not Keyword)
    pub stream_span: Span,
    /// Optional span covering IF NOT EXISTS clause
    pub if_not_exists_span: Option<Span>,
    /// Span covering the stream name
    pub name_span: Span,

    /// Optional span covering `[ WITH ] TAG ( ... )`
    pub tag_clause_span: Option<Span>,
    /// Optional span covering COPY GRANTS
    pub copy_grants_span: Option<Span>,

    /// Span covering ON <source_type> (includes ON keyword and type specifier)
    pub on_clause_span: Option<Span>,
    /// Source type (Table, View, Stage, etc.) - None for CLONE variant
    pub source_type: Option<StreamSourceType>,
    /// Span covering the source object name - None for CLONE variant
    pub source_name_span: Option<Span>,

    /// Optional span covering AT/BEFORE ( ... ) time travel clause
    pub time_travel_span: Option<Span>,
    /// Time travel kind (At or Before) - if time_travel_span is Some
    pub time_travel_kind: Option<TimeTravelKind>,
    /// Time travel option (Timestamp, Offset, Statement, Stream)
    pub time_travel_option: Option<TimeTravelOption>,

    /// Optional span covering APPEND_ONLY = TRUE|FALSE
    pub append_only_span: Option<Span>,
    /// Optional span covering SHOW_INITIAL_ROWS = TRUE|FALSE
    pub show_initial_rows_span: Option<Span>,
    /// Optional span covering INSERT_ONLY = TRUE|FALSE
    pub insert_only_span: Option<Span>,
    /// Optional span covering COMMENT = '...'
    pub comment_span: Option<Span>,

    /// Optional span covering CLONE <source_stream> (for clone variant)
    pub clone_span: Option<Span>,
    /// The name of the stream cloned (for clone variant)
    pub clone_source_span: Option<Span>,
}

// ============================================================================
// END CREATE STREAM
// ============================================================================

// ============================================================================
// DROP STREAM
// ============================================================================

/// `DROP STREAM [ IF EXISTS ] <name>`
///
/// Removes a stream from the current/specified schema.
#[derive(Debug, Clone)]
pub struct AstDropStream {
    pub node_id: crate::ast::NodeId,
    /// Syntax layer ID for CST access
    pub syntax_id: Option<crate::syntax::SyntaxDropStreamId>,
    /// Span covering the entire DROP STREAM statement
    pub span: Span,
    /// Span covering the DROP keyword
    pub drop_span: Span,
    /// Span covering the STREAM identifier (note: STREAM is Identifier, not Keyword)
    pub stream_span: Span,
    /// Optional span covering IF EXISTS clause
    pub if_exists_span: Option<Span>,
    /// Span covering the stream name (may be qualified: db.schema.stream)
    pub name_span: Span,
}

// ============================================================================
// END DROP STREAM
// ============================================================================

// ============================================================================
// ALTER STREAM
// ============================================================================

/// `ALTER STREAM [ IF EXISTS ] <name> <action>`
///
/// Modifies the properties for an existing stream.
/// Supports: SET COMMENT, UNSET COMMENT, SET TAG, UNSET TAG
#[derive(Debug, Clone)]
pub struct AstAlterStream {
    pub node_id: crate::ast::NodeId,
    /// Syntax layer ID for CST access
    pub syntax_id: Option<crate::syntax::SyntaxAlterStreamStmtId>,
    /// Span covering the entire ALTER STREAM statement
    pub span: Span,
    /// Span covering the ALTER keyword
    pub alter_span: Span,
    /// Span covering the STREAM identifier (note: STREAM is Identifier, not Keyword)
    pub stream_span: Span,
    /// Optional span covering IF EXISTS clause
    pub if_exists_span: Option<Span>,
    /// Span covering the stream name (may be qualified: db.schema.stream)
    pub name_span: Span,
    /// Span covering the action (everything after the stream name)
    pub action_span: Span,
    /// Parsed action
    pub action: AstAlterStreamAction,
}

/// One ALTER STREAM action
#[derive(Debug, Clone)]
pub struct AstAlterStreamAction {
    /// Span covering the entire action
    pub span: Span,
    /// The action kind
    pub kind: AstAlterStreamActionKind,
}

/// ALTER STREAM action variants
#[derive(Debug, Clone)]
pub enum AstAlterStreamActionKind {
    /// `SET COMMENT = '<string>'`
    SetComment {
        set_span: Span,
        comment_span: Span,
        /// Span covering the string literal value
        value_span: Span,
    },
    /// UNSET COMMENT
    UnsetComment {
        unset_span: Span,
        comment_span: Span,
    },
    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Span,
        tag_span: Span,
        /// Span covering all tag assignments
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        /// Span covering all tag names
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
}

// ============================================================================
// END ALTER STREAM
// ============================================================================

/// CREATE STAGE statement for internal or external stages
/// Snowflake stages are used for loading/unloading data
#[derive(Debug, Clone)]
pub struct AstCreateStage {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE STAGE statement
    pub span: Span,
    /// Span covering CREATE keyword
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Optional TEMPORARY/TEMP span
    pub temporary_span: Option<Span>,
    /// Span covering STAGE keyword
    pub stage_keyword_span: Span,
    /// Optional IF NOT EXISTS span
    pub if_not_exists_span: Option<Span>,
    /// Span covering the stage name
    pub name_span: Span,
    /// Stage type (Internal or External based on presence of URL)
    pub stage_type: AstStageType,
    /// Optional URL clause for external stages (URL = '...')
    pub url_clause: Option<AstStageUrlClause>,
    /// Optional STORAGE_INTEGRATION or CREDENTIALS clause
    pub credentials_clause: Option<AstStageCredentialsClause>,
    /// Optional ENCRYPTION clause
    pub encryption_clause: Option<Span>,
    /// Optional ENDPOINT clause for S3-compatible storage
    pub endpoint_clause: Option<Span>,
    /// Optional DIRECTORY clause for directory tables
    pub directory_clause: Option<Span>,
    /// Optional FILE_FORMAT clause
    pub file_format_clause: Option<AstStageFileFormatClause>,
    /// Optional COMMENT clause
    pub comment_span: Option<Span>,
    /// Optional TAG clause (span-based, not parsed into details)
    pub tag_clause: Option<Span>,
    /// Optional CLONE clause
    pub clone_clause: Option<Span>,
    /// The stage the CLONE clause names.
    pub clone_source: Option<AstObjectRef>,

    /// Unknown properties/clauses not recognized by parser (defensive design).
    ///
    /// When Snowflake adds new CREATE STAGE properties, they are preserved here
    /// instead of causing parse errors. The formatter emits them unchanged,
    /// ensuring semantic preservation even when syntax is unrecognized.
    ///
    /// This field should remain empty under normal circumstances - presence of
    /// entries indicates either:
    /// 1. A new Snowflake feature added after this parser was written
    /// 2. Non-standard/custom syntax in the source
    ///
    /// Diagnostics should warn when this is non-empty.
    pub extras: Vec<AstUnknownClause>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstStageType {
    /// Internal stage (no URL specified)
    Internal,
    /// External stage (URL specified)
    External,
}

/// URL clause for external stages: URL = 'protocol://bucket/path'
#[derive(Debug, Clone)]
pub struct AstStageUrlClause {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire URL = '...' clause
    pub span: Span,
    /// Span covering the URL keyword
    pub url_keyword_span: Span,
    /// Span covering the URL string literal value
    pub url_value_span: Span,
    /// Parsed URL string content (quotes stripped, `''` escapes folded).
    /// Empty when the value side is not a string literal (parameter,
    /// identifier) — downstream content predicates simply won't match.
    pub url_text: String,
}

/// Credentials clause (STORAGE_INTEGRATION or CREDENTIALS)
#[derive(Debug, Clone)]
pub struct AstStageCredentialsClause {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire clause
    pub span: Span,
    /// Type of credentials (storage integration vs direct credentials)
    pub kind: AstStageCredentialsKind,
    /// Decomposed `KEY = VALUE` options from `CREDENTIALS=(...)`. Empty
    /// when `kind == StorageIntegration` (the integration name flows
    /// through `integration_name_span`) or when the parser could not
    /// decompose the clause body (defensive zero-loss fallback).
    pub options: Vec<AstStageCredentialOption>,
    /// Span of the integration name when `kind == StorageIntegration`;
    /// `None` for the inline `CREDENTIALS=(...)` arm.
    pub integration_name_span: Option<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstStageCredentialsKind {
    /// STORAGE_INTEGRATION = integration_name
    StorageIntegration,
    /// CREDENTIALS = ( AWS_KEY_ID = '...' ... )
    Credentials,
}

/// One `KEY = VALUE` pair parsed from a `CREDENTIALS=(...)` clause.
#[derive(Debug, Clone)]
pub struct AstStageCredentialOption {
    pub node_id: crate::ast::NodeId,
    /// Span covering the full `KEY = VALUE` triple.
    pub span: Span,
    /// Span covering just the option name (e.g. `AWS_KEY_ID`).
    pub name_span: Span,
    /// Parsed value side of the option.
    pub value: AstStageCredentialOptionValue,
}

/// One `NAME = VALUE` copy option parsed from a COPY INTO statement
/// (e.g. `ON_ERROR = CONTINUE`, `PURGE = TRUE`, `FILE_FORMAT = (...)`).
/// Captured loss-free as recognition spans; whether a given option/value
/// is risky is the consumer's decision, never made here.
#[derive(Debug, Clone)]
pub struct AstCopyOption {
    pub node_id: crate::ast::NodeId,
    /// Span covering the full `NAME = VALUE` option.
    pub span: Span,
    /// Span covering just the option name (e.g. `ON_ERROR`).
    pub name_span: Span,
    /// Span covering the value side — a scalar token, or the full `(...)`
    /// block for parenthesized values such as `FILE_FORMAT = (...)`.
    pub value_span: Span,
    /// The kind of the value: its one token's, or `List`.
    pub value_kind: AstSettingValueKind,
}

/// The source side of a `COPY INTO <location> FROM <source>` (unload): a
/// table reference or a parenthesized subquery; and the query a Redshift
/// `UNLOAD ('query')` holds. Captured structurally so the egress point can
/// analyze the classification of the columns leaving the warehouse.
#[derive(Debug, Clone)]
pub enum AstUnloadSource {
    /// `FROM <db.schema.table>` — the whole table is unloaded.
    Table {
        /// Span covering the (possibly qualified) table name.
        name_span: Span,
        /// The `SELECT * FROM <table>` the unload reads, its spans the
        /// table name's: the columns it unloads are that query's.
        query: Box<AstStmt>,
    },
    /// `FROM (<query>)` or `UNLOAD ('<query>')` — the query's projected
    /// columns are unloaded.
    Subquery(Box<AstStmt>),
}

impl AstUnloadSource {
    /// The query whose rows are unloaded.
    pub fn query(&self) -> &AstStmt {
        match self {
            Self::Table { query, .. } | Self::Subquery(query) => query,
        }
    }
}

/// The columns a `COPY INTO <table>` writes and what it reads.
#[derive(Debug, Clone)]
pub struct AstLoad {
    /// The columns listed after the target (`COPY INTO t (a, b)`), as an
    /// INSERT's are; empty where none is listed or an entry did not parse.
    pub columns: Vec<AstExpr>,
    /// The column list, parentheses included.
    pub columns_span: Option<Span>,
    /// How the load matches the columns it reads to the target's.
    pub column_match: AstLoadColumnMatch,
    /// What the load reads; the source's text where it did not parse, or
    /// where it is no source a load reads.
    pub source: Result<AstLoadSource, UnreadText>,
    /// The clause that makes the load check its files and write nothing
    /// (Snowflake `VALIDATION_MODE = …`, Databricks `VALIDATE …`).
    pub validate_span: Option<Span>,
    /// The copy option that lets the load add the columns its files hold
    /// and the target lacks (Databricks `'mergeSchema' = 'true'`).
    pub schema_evolution_span: Option<Span>,
    /// The external location the load reads, written as a string after
    /// `FROM` or as its source query's one source (`'s3://bucket/path/'`),
    /// decoded. `None` for a stage or any other source. Content predicates
    /// (CRED-CONNSTR-LEAK) match the URL value.
    pub location_url: Option<String>,
    /// The span of the string literal `location_url` is read from, quotes
    /// included.
    pub location_url_span: Option<Span>,
}

/// What a `COPY INTO <table>` reads.
#[derive(Debug, Clone)]
pub enum AstLoadSource {
    /// `FROM (<query>)`: the rows the query returns.
    Query(Box<AstStmt>),
    /// `FROM @stage[/path]`, `FROM @~`, `FROM @%t` or a quoted location:
    /// the `SELECT * FROM <source>` the load reads, its spans the source's.
    Files(Box<AstStmt>),
    /// No `FROM`: the `SELECT * FROM` the target's own stage, its spans
    /// the target name's.
    TableStage(Box<AstStmt>),
}

/// How a `COPY INTO <table>` matches the columns it reads to the target's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstLoadColumnMatch {
    /// Nothing written: the dialect's default.
    Unstated,
    /// By position: Databricks `BY POSITION`, Snowflake
    /// `MATCH_BY_COLUMN_NAME = NONE`. The span is the clause's.
    Position(Span),
    /// By name: Snowflake `MATCH_BY_COLUMN_NAME = CASE_SENSITIVE |
    /// CASE_INSENSITIVE`. The span is the option's.
    Name(Span),
}

/// Value side of a credential option. `StringLiteral` carries the
/// content with surrounding quotes stripped and `''` escapes folded;
/// `Other` is the opaque escape for parameters / identifiers / numerics
/// that downstream content predicates do not inspect.
#[derive(Debug, Clone)]
pub enum AstStageCredentialOptionValue {
    StringLiteral { span: Span, text: String },
    Other { span: Span },
}

/// FILE_FORMAT clause for stages
#[derive(Debug, Clone)]
pub struct AstStageFileFormatClause {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire FILE_FORMAT clause
    pub span: Span,
    /// Span covering FILE_FORMAT keyword
    pub keyword_span: Span,
    /// Format specification (FORMAT_NAME or TYPE with options)
    pub format_spec: AstStageFileFormatSpec,
    /// The file format `FORMAT_NAME = name` names; for a name written as a
    /// string, a reference whose span is the string.
    pub file_format_name: Option<AstObjectRef>,
}

// ============================================================================
// ALTER STAGE
// ============================================================================

/// ALTER STAGE statement.
///
/// Modifies properties of an existing named internal or external stage.
/// Includes governance-critical operations like tag management, encryption,
/// credentials, and directory table configuration.
#[derive(Debug, Clone)]
pub struct AstAlterStage {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER STAGE statement.
    pub span: Span,
    /// Optional typed-syntax node id for this statement.
    pub syntax_id: Option<crate::syntax::SyntaxAlterStageStmtId>,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the STAGE keyword.
    pub stage_span: Span,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// Span covering the stage name.
    pub name_span: Span,
    /// Span covering the action (everything after the stage name).
    pub action_span: Span,
    /// Parsed action.
    pub action: AstAlterStageAction,
    /// Additional parsed actions for multi-property SET statements.
    ///
    /// Snowflake allows ALTER STAGE ... SET to include multiple properties in
    /// one statement (e.g. URL + ENCRYPTION + STORAGE_INTEGRATION). The first
    /// property is stored in `action`; subsequent known properties are stored
    /// here so governance analysis can evaluate all changes.
    pub additional_actions: Vec<AstAlterStageAction>,

    /// Unknown actions/properties not recognized by parser (defensive design).
    ///
    /// When Snowflake adds new ALTER STAGE actions, they are preserved here
    /// instead of causing parse errors. The formatter emits them unchanged,
    /// ensuring semantic preservation even when syntax is unrecognized.
    ///
    /// This field should remain empty under normal circumstances - presence of
    /// entries indicates either:
    /// 1. A new Snowflake feature added after this parser was written
    /// 2. Non-standard/custom syntax in the source
    ///
    /// Diagnostics should warn when this is non-empty.
    pub extras: Vec<AstUnknownClause>,
}

/// One ALTER STAGE action.
#[derive(Debug, Clone)]
pub struct AstAlterStageAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action.
    pub span: Span,
    /// Optional typed-syntax node id for this action.
    pub syntax_id: Option<crate::syntax::SyntaxAlterStageActionId>,
    pub kind: AstAlterStageActionKind,
}

// ============================================================================
// Boxed structs for ALTER STAGE action variants
// ============================================================================

/// SET TAG action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetStageTagAction {
    pub set_span: Option<Span>,
    pub tag_span: Option<Span>,
    /// Tag assignments as spans (covers "tag = 'value'" pairs)
    pub assignments_span: Span,
    /// The tags, each name read as an object name.
    pub tags: Vec<AstTagRef>,
}

/// UNSET TAG action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct UnsetStageTagAction {
    pub unset_span: Option<Span>,
    pub tag_span: Option<Span>,
    /// Tag names to unset (comma-separated spans)
    pub tags_span: Span,
    /// The tags, each name read as an object name.
    pub tags: Vec<AstTagRef>,
}

/// SET ENCRYPTION action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetEncryptionAction {
    pub set_span: Option<Span>,
    pub encryption_span: Option<Span>,
    /// Span covering the entire parenthesized encryption spec `( TYPE = ... )`
    pub encryption_spec_span: Option<Span>,
    /// Span covering the encryption type specification (TYPE = ...)
    pub type_spec_span: Option<Span>,
    /// Encryption type string (AWS_CSE, AWS_SSE_S3, AWS_SSE_KMS, GCS_SSE_KMS, AZURE_CSE, NONE)
    pub encryption_type_span: Option<Span>,
    /// `MASTER_KEY = '<key>'`, the client-side key the files are encrypted
    /// with: a credential setting, read as a `CREDENTIALS` entry is
    pub master_key: Option<AstStageCredentialOption>,
    /// Optional KMS_KEY_ID specification span
    pub kms_key_id_span: Option<Span>,
    /// TokenId for the opening paren of the encryption spec
    pub lparen_token: Option<crate::cst::TokenId>,
    /// TokenId for the closing paren of the encryption spec
    pub rparen_token: Option<crate::cst::TokenId>,
}

/// SET URL action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetUrlAction {
    pub set_span: Option<Span>,
    pub url_span: Option<Span>,
    /// URL value span (the string literal)
    pub url_value_span: Span,
    /// Parsed URL string content (quotes stripped, `''` escapes folded).
    /// Empty when the value side is not a string literal — downstream
    /// content predicates simply won't match.
    pub url_text: String,
}

/// SET CREDENTIALS action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetCredentialsAction {
    pub set_span: Option<Span>,
    pub credentials_span: Option<Span>,
    /// Span covering the credentials specification in parentheses
    pub credentials_spec_span: Span,
    /// TokenId for the opening paren of the credentials spec
    pub lparen_token: Option<crate::cst::TokenId>,
    /// TokenId for the closing paren of the credentials spec
    pub rparen_token: Option<crate::cst::TokenId>,
    /// Decomposed `KEY = VALUE` options inside the parens. Empty when
    /// the parser could not decompose the body (defensive zero-loss
    /// fallback — formatter still emits via spans).
    pub options: Vec<AstStageCredentialOption>,
}

/// SET STORAGE_INTEGRATION action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetStorageIntegrationAction {
    pub set_span: Option<Span>,
    pub storage_integration_span: Option<Span>,
    /// Integration name span
    pub integration_name_span: Span,
}

/// SET FILE_FORMAT action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetFileFormatAction {
    pub set_span: Option<Span>,
    pub file_format_span: Option<Span>,
    /// Span covering the file format specification (FORMAT_NAME or TYPE)
    pub format_spec_span: Span,
    /// TokenId for the opening paren of the file format spec
    pub lparen_token: Option<crate::cst::TokenId>,
    /// TokenId for the closing paren of the file format spec
    pub rparen_token: Option<crate::cst::TokenId>,
}

/// SET DIRECTORY action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct SetDirectoryAction {
    pub set_span: Option<Span>,
    pub directory_span: Option<Span>,
    /// ENABLE = TRUE/FALSE span
    pub enable_spec_span: Span,
    /// TokenId for the opening paren of the directory spec
    pub lparen_token: Option<crate::cst::TokenId>,
    /// TokenId for the closing paren of the directory spec
    pub rparen_token: Option<crate::cst::TokenId>,
}

/// REFRESH action data (boxed in enum)
#[derive(Debug, Clone)]
pub struct RefreshDirectoryAction {
    pub refresh_span: Span,
    /// Optional SUBPATH specification span
    pub subpath_span: Option<Span>,
}

/// ALTER STAGE action kinds.
///
/// Variants are intentionally span-first to avoid information loss and
/// to make it safe to introduce parsing incrementally.
#[derive(Debug, Clone)]
pub enum AstAlterStageActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    // ========================================================================
    // Governance & Policy Actions (Critical for risk/policy analysis)
    // Note: Large variants are boxed to reduce enum size
    // ========================================================================
    /// `SET TAG <tag_name> = '<value>' [, ...]`
    /// Boxed due to size (3 fields)
    SetTag(Box<SetStageTagAction>),

    /// UNSET TAG <tag_name> [, ...]
    /// Boxed due to size (3 fields)
    UnsetTag(Box<UnsetStageTagAction>),

    // ========================================================================
    // Security & Encryption (Critical for security governance)
    // ========================================================================
    /// SET ENCRYPTION = ( TYPE = '...' [MASTER_KEY = '...'] [KMS_KEY_ID = '...'] | TYPE = 'NONE' )
    /// Boxed due to size (6 fields)
    SetEncryption(Box<SetEncryptionAction>),

    // ========================================================================
    // Access Control & Integration
    // ========================================================================
    /// SET URL = '...'
    /// Boxed due to size (3 fields)
    SetUrl(Box<SetUrlAction>),

    /// SET CREDENTIALS = ( AWS_KEY_ID = '...' AWS_SECRET_KEY = '...' ... )
    /// Boxed due to size (3 fields)
    SetCredentials(Box<SetCredentialsAction>),

    /// SET STORAGE_INTEGRATION = <integration_name>
    /// Boxed due to size (3 fields)
    SetStorageIntegration(Box<SetStorageIntegrationAction>),

    // ========================================================================
    // File Format & Options
    // ========================================================================
    /// SET FILE_FORMAT = ( FORMAT_NAME = '...' | TYPE = CSV | ... )
    /// Boxed due to size (3 fields)
    SetFileFormat(Box<SetFileFormatAction>),

    /// SET COMMENT = '...'
    SetComment {
        set_span: Option<Span>,
        comment_span: Option<Span>,
        comment_value_span: Span,
    },

    /// SET USE_PRIVATELINK_ENDPOINT = TRUE | FALSE
    SetUsePrivatelink {
        set_span: Option<Span>,
        use_privatelink_span: Option<Span>,
        value_span: Span,
    },

    // ========================================================================
    // Directory Table (Data Discovery/Compliance)
    // ========================================================================
    /// SET DIRECTORY = ( ENABLE = TRUE | FALSE )
    /// Boxed due to size (3 fields)
    SetDirectory(Box<SetDirectoryAction>),

    /// REFRESH [SUBPATH = '...']
    /// Boxed due to size (2 fields)
    RefreshDirectory(Box<RefreshDirectoryAction>),

    // ========================================================================
    // Generic/Unknown
    // ========================================================================
    /// Generic SET with unparsed parameters
    Set {
        set_span: Option<Span>,
        parameters_span: Span,
    },

    /// Unknown / unclassified action.
    Unknown { text: UnreadText },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstStageFileFormatSpec {
    /// FORMAT_NAME = 'format_name'
    FormatName,
    /// `TYPE = CSV | JSON | AVRO | ORC | PARQUET | XML | CUSTOM [ formatTypeOptions ]`
    Type,
}
