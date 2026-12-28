// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! BigQuery and Databricks statements: exports and loads, Databricks commands,
//! ABAC policies, flows, snapshots, search and vector indexes, models,
//! `OPTIMIZE`, `RESTORE`, caching and table repair.

use super::*;
use crate::lexer::Span;

/// BigQuery EXPORT DATA statement with structured AST fields.
///
/// ```sql
/// EXPORT DATA
///   [WITH CONNECTION project.dataset.connection_name]
///   OPTIONS(uri='gs://bucket/path/*', format='CSV', ...)
///   AS query_statement
/// ```
#[derive(Debug, Clone)]
pub struct AstBqExportData {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'EXPORT DATA' keywords
    pub keyword_span: Span,
    /// Optional WITH CONNECTION clause span (covers `WITH CONNECTION name`)
    pub connection_span: Option<Span>,
    /// Span covering the entire OPTIONS(...) clause including parentheses
    pub options_span: Span,
    /// The inner query statement after AS (typically a SELECT)
    pub query: Box<AstStmt>,
}

/// A Databricks command read whole ([`AstStmt::DbxCommand`]).
#[derive(Debug, Clone)]
pub struct AstDbxCommand {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstDbxCommandKind,
    /// The text the command holds that the parser did not read, in written
    /// order: a clause it does not know, or text after the parts it read.
    pub unread: Vec<UnreadText>,
}

/// A column of `CREATE BLOOMFILTER INDEX … FOR COLUMNS (…)` or `DROP
/// BLOOMFILTER INDEX … FOR COLUMNS (…)`.
#[derive(Debug, Clone)]
pub struct AstBloomFilterColumn {
    pub name: Span,
    /// The entries of the column's `OPTIONS (…)` (`fpp`, `numItems`).
    pub options: Vec<AstTableProperty>,
}

/// What a Databricks command is.
#[derive(Debug, Clone)]
pub enum AstDbxCommandKind {
    /// `{SET | UNSET} TAG ON <securable> <name> <key> [= <value>]`.
    Tag {
        unset: bool,
        securable: AstTagSecurable,
        /// The object; for a column, the relation that holds it.
        object: AstObjectRef,
        /// The column of `ON COLUMN <relation>.<column>`.
        column: Option<Span>,
        key: Span,
        value: Option<Span>,
    },
    /// `CREATE WIDGET <type> <name> [DEFAULT <value>] [CHOICES <query>]`.
    CreateWidget {
        name: Span,
        default: Option<Span>,
        /// The query `CHOICES` runs.
        choices: Option<Box<AstStmt>>,
    },
    /// `REMOVE WIDGET <name>`.
    RemoveWidget { name: Span },
    /// `CACHE SELECT … FROM <table> [WHERE …]`: the query whose data the
    /// disk cache loads.
    CacheSelect { query: Box<AstStmt> },
    /// `CLEAR CACHE`.
    ClearCache,
    /// `INSERT OVERWRITE [LOCAL] DIRECTORY [<path>] USING <format>
    /// [OPTIONS (…)] { VALUES … | <query> }`: rows written to files.
    InsertDirectory {
        local: bool,
        /// The path written after `DIRECTORY`; absent where `OPTIONS`
        /// gives it.
        path: Option<Span>,
        /// The format of `USING <format>`.
        format: Option<Span>,
        /// The entries of `OPTIONS (…)`.
        options: Vec<AstTableProperty>,
        /// The query or `VALUES` rows written, where read.
        source: Option<Box<AstStmt>>,
    },
    /// `CONVERT TO DELTA <table> [NO STATISTICS] [PARTITIONED BY (…)]`.
    ConvertToDelta {
        table: AstObjectRef,
        no_statistics: bool,
        /// The columns of `PARTITIONED BY (<column> <type>, …)`.
        partition_columns: Vec<AstAlterTableColumnDef>,
    },
    /// `REORG TABLE <table> { [WHERE …] APPLY (PURGE) | APPLY (…) }`.
    Reorg {
        table: AstObjectRef,
        /// The rows of `WHERE <predicate>`.
        predicate: Option<Box<AstExpr>>,
        /// What `APPLY (…)` applies, where read.
        apply: Option<AstReorgApply>,
    },
    /// `SYNC { SCHEMA | TABLE } <target> [AS EXTERNAL] FROM <source>
    /// [SET OWNER <principal>] [DRY RUN]`.
    Sync {
        schema: bool,
        target: AstObjectRef,
        as_external: bool,
        source: Option<AstObjectRef>,
        /// The principal of `SET OWNER`.
        owner: Option<Span>,
        dry_run: bool,
    },
    /// `GENERATE <mode> FOR TABLE <table>`.
    Generate { mode: Span, table: AstObjectRef },
    /// `CREATE BLOOMFILTER INDEX ON [TABLE] <table> FOR COLUMNS (<column>
    /// [OPTIONS (…)] [, …]) [OPTIONS (…)]`: a Bloom filter index on each
    /// column listed.
    CreateBloomFilterIndex {
        table: AstObjectRef,
        columns: Vec<AstBloomFilterColumn>,
        /// The entries of the index's own `OPTIONS (…)`.
        options: Vec<AstTableProperty>,
    },
    /// `DROP BLOOMFILTER INDEX ON [TABLE] <table> [FOR COLUMNS (<column>
    /// [, …])]`: the table's Bloom filter index on each column listed, or
    /// on every column.
    DropBloomFilterIndex {
        table: AstObjectRef,
        /// The columns listed; none where the statement lists none.
        columns: Vec<AstBloomFilterColumn>,
    },
    /// `CREATE RECIPIENT [IF NOT EXISTS] <name> [USING ID '<sharing id>']
    /// [COMMENT …] [PROPERTIES (…)]`.
    CreateRecipient {
        name: AstObjectRef,
        if_not_exists: bool,
        /// The sharing identifier of `USING ID`: a recipient on Databricks.
        /// Without it the recipient is an open-sharing one, given a token.
        using_id: Option<Span>,
        comment: Option<Span>,
        /// The entries of `PROPERTIES (…)`.
        properties: Vec<AstTableProperty>,
    },
    /// `ALTER RECIPIENT <name> <action>`.
    AlterRecipient {
        name: AstObjectRef,
        /// The action, where read.
        action: Option<AstAlterRecipientAction>,
    },
    /// `ALTER PROVIDER <name> <action>`.
    AlterProvider {
        name: AstObjectRef,
        /// The action, where read.
        action: Option<AstAlterProviderAction>,
    },
    /// `ANALYZE TABLE <table> [PARTITION (…)] COMPUTE …` or `ANALYZE TABLES
    /// [{ IN | FROM } <schema>] COMPUTE …`: statistics or storage metrics
    /// computed.
    Analyze {
        /// The table of `ANALYZE TABLE`.
        table: Option<AstObjectRef>,
        /// The schema of `ANALYZE TABLES IN <schema>`.
        schema: Option<AstObjectRef>,
        /// The entries of `PARTITION (…)`.
        partition: Vec<AstTableProperty>,
        /// What `COMPUTE` computes, where read.
        compute: Option<AstAnalyzeCompute>,
    },
    /// `FSCK REPAIR TABLE <table> [<mode>] [DRY RUN]`: entries for files
    /// that cannot be read removed from a Delta table's log.
    FsckRepair {
        table: AstObjectRef,
        mode: Option<AstFsckMode>,
        dry_run: bool,
    },
    /// `MSCK REPAIR { TABLE <t> | SCHEMA <s> | ANONYMOUS FUNCTION }
    /// PRIVILEGES`: the privileges held on objects no longer there removed.
    RepairPrivileges { object: Option<AstObjectRef> },
    /// `LOAD DATA [LOCAL] INPATH '<path>' [OVERWRITE] INTO TABLE <table>
    /// [PARTITION (…)]`: files loaded into a table.
    LoadData {
        local: bool,
        path: Span,
        /// `OVERWRITE`: the table's rows replaced by the files'.
        overwrite: bool,
        table: AstObjectRef,
        /// The entries of `PARTITION (…)`.
        partition: Vec<AstTableProperty>,
    },
    /// `CREATE [OR REPLACE] POLICY <name> ON <securable> …`: an
    /// attribute-based access policy.
    CreatePolicy(Box<AstAbacPolicy>),
    /// `DROP POLICY <name> ON <securable>`.
    DropPolicy { name: Span, on: AstAbacSecurable },
    /// `LIST { JAR | JARS | FILE | FILES | ARCHIVE | ARCHIVES } [<path> …]`:
    /// the files of that kind the session has loaded.
    ListResources {
        kind: AstResourceKind,
        /// Each path, as written; none lists every one.
        paths: Vec<Span>,
    },
    /// `ADD { JAR | JARS | FILE | FILES | ARCHIVE | ARCHIVES } <path> […]`:
    /// files loaded into the session.
    AddResource {
        kind: AstResourceKind,
        /// Each path, as written.
        paths: Vec<Span>,
    },
}

/// What `REORG TABLE … APPLY (…)` applies.
#[derive(Debug, Clone)]
pub enum AstReorgApply {
    /// `PURGE`: rewrites files without the rows deleted.
    Purge,
    /// `UPGRADE UNIFORM (ICEBERG_COMPAT_VERSION = <n>)`.
    UpgradeUniform { properties: Vec<AstTableProperty> },
    /// `CHECKPOINT`.
    Checkpoint,
    /// `SET PARQUET (FORMAT_VERSION = <n>)`.
    SetParquet { properties: Vec<AstTableProperty> },
}

/// What `ANALYZE … COMPUTE` computes.
#[derive(Debug, Clone)]
pub enum AstAnalyzeCompute {
    /// `COMPUTE [DELTA] STATISTICS [NOSCAN | FOR COLUMNS … | FOR ALL
    /// COLUMNS]`.
    Statistics {
        delta: bool,
        scope: AstStatisticsScope,
    },
    /// `COMPUTE STORAGE METRICS`.
    StorageMetrics,
}

/// The statistics `COMPUTE STATISTICS` computes.
#[derive(Debug, Clone)]
pub enum AstStatisticsScope {
    /// The table's, nothing written after it.
    Table,
    /// `NOSCAN`: its size alone.
    NoScan,
    /// `FOR COLUMNS <column>, …`.
    Columns(Vec<Span>),
    /// `FOR ALL COLUMNS`.
    AllColumns,
}

/// The mode of `FSCK REPAIR TABLE`.
#[derive(Debug, Clone)]
pub enum AstFsckMode {
    /// `METADATA ONLY`.
    MetadataOnly,
    /// `VERIFY ALL FILES`.
    VerifyAllFiles,
    /// `VERIFY FILES MODIFIED BETWEEN <start> AND <end>`: each timestamp as
    /// written.
    VerifyFilesModifiedBetween { start: Span, end: Span },
}

/// The action of `ALTER RECIPIENT`.
#[derive(Debug, Clone)]
pub enum AstAlterRecipientAction {
    /// `RENAME TO <name>`.
    RenameTo(AstObjectRef),
    /// `[SET] OWNER TO <principal>`.
    OwnerTo { principal: Span },
    /// `SET PROPERTIES (…)`.
    SetProperties(Vec<AstTableProperty>),
    /// `UNSET PROPERTIES (<key>, …)`: each key as written.
    UnsetProperties(Vec<Span>),
}

/// The action of `ALTER PROVIDER`.
#[derive(Debug, Clone)]
pub enum AstAlterProviderAction {
    /// `RENAME TO <name>`.
    RenameTo(AstObjectRef),
    /// `[SET] OWNER TO <principal>`.
    OwnerTo { principal: Span },
}

/// When `REFRESH` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstRefreshMode {
    /// `SYNC`: when the refresh is done.
    Sync,
    /// `ASYNC`: at once.
    Async,
}

/// A Databricks attribute-based access policy: a row filter, a column mask
/// or a grant, applied to the objects of a securable that match it.
#[derive(Debug, Clone)]
pub struct AstAbacPolicy {
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub name: Span,
    pub on: AstAbacSecurable,
    /// `COMMENT '<text>'`.
    pub comment: Option<Span>,
    pub kind: AstAbacPolicyKind,
    /// The principals `TO` names.
    pub principals: Vec<AstGrantee>,
    /// The principals `EXCEPT` exempts.
    pub except: Vec<AstGrantee>,
    /// The kind of object of `FOR <kind>` (`TABLES`), as written.
    pub for_kind: Option<Span>,
    /// The condition of `WHEN`.
    pub when: Option<Box<AstExpr>>,
    /// The columns of `MATCH COLUMNS`.
    pub match_columns: Vec<AstAbacMatch>,
    /// The arguments of `USING COLUMNS (…)`.
    pub using_columns: Vec<AstExpr>,
}

/// The securable a Databricks policy is defined on.
#[derive(Debug, Clone)]
pub struct AstAbacSecurable {
    pub kind: AstAbacSecurableKind,
    /// Its name; absent for `METASTORE`.
    pub name: Option<AstObjectRef>,
}

/// The kind of securable a Databricks policy is defined on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstAbacSecurableKind {
    Metastore,
    Catalog,
    Schema,
    Table,
    ModelService,
    ModelProviderService,
    McpService,
    AgentService,
    Skill,
}

impl AstAbacSecurableKind {
    /// Whether a name follows its keyword: a workspace has one metastore.
    pub(crate) fn is_named(&self) -> bool {
        match self {
            Self::Metastore => false,
            Self::Catalog
            | Self::Schema
            | Self::Table
            | Self::ModelService
            | Self::ModelProviderService
            | Self::McpService
            | Self::AgentService
            | Self::Skill => true,
        }
    }
}

/// What a Databricks policy does.
#[derive(Debug, Clone)]
pub enum AstAbacPolicyKind {
    /// `ROW FILTER <function>`.
    RowFilter { function: AstObjectRef },
    /// `COLUMN MASK <function> … ON COLUMN <alias>`.
    ColumnMask {
        function: AstObjectRef,
        /// The alias of `ON COLUMN`.
        column: Option<Span>,
    },
    /// `GRANT <privilege> [, …]`.
    Grant { privileges: AstPrivilegeList },
}

/// One `<condition> [[AS] <alias>]` of a Databricks policy's `MATCH COLUMNS`.
#[derive(Debug, Clone)]
pub struct AstAbacMatch {
    pub condition: AstExpr,
    pub alias: Option<Span>,
}

/// BigQuery LOAD DATA statement with structured AST fields.
///
/// ```sql
/// LOAD DATA [INTO | OVERWRITE] [TEMP TABLE] target_table
///   [(column_spec)]
///   [PARTITION BY col [CLUSTER BY col]]
///   FROM FILES(key=value, ...)
///   [WITH PARTITION COLUMNS [(col_spec)]]
///   [WITH CONNECTION conn_name]
/// ```
#[derive(Debug, Clone)]
pub struct AstBqLoadData {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'LOAD DATA' keywords
    pub keyword_span: Span,
    /// Span covering the target table name (including qualifiers)
    pub target_table_span: Span,
    /// Span covering the FROM FILES(...) clause including parentheses
    pub from_files_span: Span,
    /// Span covering trailing clauses (WITH PARTITION COLUMNS and/or WITH CONNECTION)
    /// if any are present. None if no trailing clauses.
    pub trailing_clauses_span: Option<Span>,
}

/// An `ASSERT` statement, in every dialect: BigQuery's and PL/pgSQL's.
///
/// ```sql
/// ASSERT expression [, message] [AS description]
/// ```
///
/// The expression can be any boolean expression including subqueries.
/// The message (PL/pgSQL) is an expression; the description (BigQuery) is
/// an optional string literal.
#[derive(Debug, Clone)]
pub struct AstBqAssert {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'ASSERT' keyword
    pub keyword_span: Span,
    /// The boolean expression to evaluate
    pub expression: Box<AstExpr>,
    /// The message after a comma, raised when the expression is false.
    pub message: Option<Box<AstExpr>>,
    /// Optional description string literal span (includes the AS keyword)
    pub description_span: Option<Span>,
}

/// Span-passthrough node for BigQuery-specific statements
/// (DROP SNAPSHOT TABLE, ALTER VECTOR INDEX)
/// that are parsed structurally but formatted via span passthrough.
#[derive(Debug, Clone)]
pub struct AstBqSimpleUtility {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
}

/// A Databricks pipeline flow: `CREATE FLOW <name> [COMMENT '…'] AS {AUTO
/// CDC [ONCE] | APPLY CHANGES | INSERT [ONCE]} INTO …`, and the statement
/// `APPLY CHANGES INTO …`.
#[derive(Debug, Clone)]
pub struct AstCreateFlow {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// The flow's name (absent for `APPLY CHANGES INTO`, which has none).
    pub name: Option<AstObjectRef>,
    /// The text of `COMMENT '<text>'`.
    pub comment: Option<Span>,
    /// What the flow does with its rows.
    pub mode: AstFlowMode,
}

/// What a flow does with its rows.
#[derive(Debug, Clone)]
pub enum AstFlowMode {
    /// `AUTO CDC [ONCE] INTO …`: applies the changes its source records.
    AutoCdc {
        /// `ONCE` is written: the flow runs one time.
        once: bool,
        changes: Box<AstFlowChanges>,
    },
    /// `APPLY CHANGES INTO …`, the older name of `AUTO CDC`.
    ApplyChanges(Box<AstFlowChanges>),
    /// `INSERT [ONCE] INTO … BY NAME …`: the insert the flow runs.
    Insert(Box<AstStmt>),
}

/// A Databricks streaming table's `FLOW` clause: the flow the table is
/// defined with, which writes the table and has no name.
#[derive(Debug, Clone)]
pub struct AstTableFlow {
    /// From `FLOW` to the clause's last token; for an insert flow, to its
    /// `BY NAME`, its query being the table's
    /// ([`AstCreateTable::ctas_query`]).
    pub span: Span,
    pub kind: AstTableFlowKind,
}

/// What a streaming table's flow does with its rows.
#[derive(Debug, Clone)]
pub enum AstTableFlowKind {
    /// `AUTO CDC [ONCE] FROM …`: the changes its source records, applied by
    /// key. `changes.target` is `None`.
    AutoCdc {
        once: bool,
        changes: Box<AstFlowChanges>,
    },
    /// `INSERT [ONCE] BY NAME <query>`, `REPLACE WHERE <condition> BY NAME
    /// <query>` or `REPLACE USING (…) SEQUENCE BY <column> BY NAME <query>`.
    Insert {
        once: bool,
        replace: Option<AstInsertReplace>,
    },
}

/// The target, source and options of a change flow (`AUTO CDC`, `APPLY
/// CHANGES`).
#[derive(Debug, Clone)]
pub struct AstFlowChanges {
    /// The table `INTO` names.
    pub target: Option<AstObjectRef>,
    /// What `FROM` reads.
    pub source: AstFlowSource,
    /// The columns of `KEYS (…)`.
    pub keys: Vec<AstIdentifier>,
    /// The clauses after `KEYS`.
    pub options: AstFlowCdcOptions,
    /// Text after `FROM` the parser does not read.
    pub unread: Vec<UnreadText>,
}

/// What a change flow reads.
#[derive(Debug, Clone)]
pub enum AstFlowSource {
    /// A relation, or `STREAM(<relation>)`: its name, where one name is
    /// written.
    Relation(Option<AstObjectRef>),
    /// `STREAM(<call>)`: a streaming read of the rows a table function
    /// gives (`STREAM(read_files('…'))`).
    StreamCall(Box<AstExpr>),
    /// `SNAPSHOT (<query>) [WITH VERSION (<query>)]`.
    Snapshot {
        query: Result<Box<AstStmt>, UnreadText>,
        /// The query that picks the next snapshot's version.
        version: Option<Result<Box<AstStmt>, UnreadText>>,
    },
}

/// The clauses of a change flow after `KEYS (…)`, each where written.
#[derive(Debug, Clone, Default)]
pub struct AstFlowCdcOptions {
    /// `IGNORE NULL UPDATES [ON <columns>]`.
    pub ignore_null_updates: Option<AstFlowIgnoreNullUpdates>,
    /// The condition of `APPLY AS DELETE WHEN`.
    pub apply_as_delete: Option<Box<AstExpr>>,
    /// The condition of `APPLY AS TRUNCATE WHEN`.
    pub apply_as_truncate: Option<Box<AstExpr>>,
    /// The expression of `SEQUENCE BY`.
    pub sequence_by: Option<Box<AstExpr>>,
    /// The expression of `SYSTEM SEQUENCE BY`.
    pub system_sequence_by: Option<Box<AstExpr>>,
    /// The columns of `COLUMNS`.
    pub columns: Option<AstFlowColumns>,
    /// `STORED AS { SCD TYPE <n> | BITEMPORAL }`.
    pub stored_as: Option<AstFlowStorage>,
    /// The columns of `TRACK HISTORY ON`.
    pub track_history: Option<AstFlowColumns>,
    /// The column of `COLUMNS TO UPDATE`.
    pub columns_to_update: Option<AstIdentifier>,
}

/// A change flow's `IGNORE NULL UPDATES [ON <columns>]`: a null in a change
/// keeps the column's value.
#[derive(Debug, Clone)]
pub struct AstFlowIgnoreNullUpdates {
    /// The columns `ON` names, where written; every column otherwise.
    pub on: Option<AstFlowColumns>,
}

/// The columns a change flow's clause names.
#[derive(Debug, Clone)]
pub enum AstFlowColumns {
    /// `col [, …]`, with or without parentheses.
    Listed(Vec<AstIdentifier>),
    /// `*`, with the columns of `EXCEPT (…)` where written.
    All { except: Option<Vec<AstIdentifier>> },
}

/// How a change flow keeps its target's rows (`STORED AS`).
#[derive(Debug, Clone, Copy)]
pub enum AstFlowStorage {
    /// `SCD TYPE <n>`: the number, as written.
    ScdType(Span),
    /// `BITEMPORAL`.
    Bitemporal,
}

// ============================================================================
// BigQuery SNAPSHOT TABLE
// ============================================================================

/// CREATE SNAPSHOT TABLE name CLONE source [FOR SYSTEM_TIME AS OF ...] [OPTIONS(...)]
#[derive(Debug, Clone)]
pub struct AstBqCreateSnapshotTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'CREATE SNAPSHOT TABLE' keywords
    pub keyword_span: Span,
    /// `IF NOT EXISTS`, where written.
    pub if_not_exists_span: Option<Span>,
    /// Span covering the snapshot table name (target)
    pub snapshot_name_span: Span,
    /// The snapshot table's name. Where the tokens are not one name, a
    /// reference with no parts whose span covers them all.
    pub name: AstObjectRef,
    /// Span covering the source table name after CLONE
    pub source_table_span: Span,
    /// Optional trailing clauses (FOR SYSTEM_TIME AS OF, OPTIONS)
    pub trailing_clauses_span: Option<Span>,
}

// ============================================================================
// BigQuery SEARCH INDEX
// ============================================================================

/// CREATE SEARCH INDEX [IF NOT EXISTS] name ON table(columns) [OPTIONS(...)]
#[derive(Debug, Clone)]
pub struct AstBqCreateSearchIndex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'CREATE SEARCH INDEX' keywords (includes optional IF NOT EXISTS)
    pub keyword_span: Span,
    /// Span covering the index name
    pub index_name_span: Span,
    /// Span covering the table name after ON
    pub table_span: Span,
    /// Span covering the column list in parentheses
    pub columns_span: Span,
    /// Optional OPTIONS(...) clause span
    pub options_span: Option<Span>,
}

/// DROP SEARCH INDEX [IF EXISTS] name ON table
#[derive(Debug, Clone)]
pub struct AstBqDropSearchIndex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'DROP SEARCH INDEX' keywords (includes optional IF EXISTS)
    pub keyword_span: Span,
    /// Span covering the index name
    pub index_name_span: Span,
    /// Span covering the table name after ON
    pub table_span: Span,
}

// ============================================================================
// BigQuery VECTOR INDEX
// ============================================================================

/// CREATE [OR REPLACE] VECTOR INDEX [IF NOT EXISTS] name ON table(column) [STORING(...)] [OPTIONS(...)]
#[derive(Debug, Clone)]
pub struct AstBqCreateVectorIndex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'CREATE [OR REPLACE] VECTOR INDEX' keywords (includes optional IF NOT EXISTS)
    pub keyword_span: Span,
    /// Span covering the index name
    pub index_name_span: Span,
    /// Span covering the table name after ON
    pub table_span: Span,
    /// Span covering the column list in parentheses
    pub columns_span: Span,
    /// Optional STORING(...) clause span
    pub storing_span: Option<Span>,
    /// Optional OPTIONS(...) clause span
    pub options_span: Option<Span>,
}

/// DROP VECTOR INDEX [IF EXISTS] name ON table
#[derive(Debug, Clone)]
pub struct AstBqDropVectorIndex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'DROP VECTOR INDEX' keywords (includes optional IF EXISTS)
    pub keyword_span: Span,
    /// Span covering the index name
    pub index_name_span: Span,
    /// Span covering the table name after ON
    pub table_span: Span,
}

// ============================================================================
// BigQuery MODEL (BQML)
// ============================================================================

/// BigQuery CREATE MODEL statement (BQML).
///
/// ```sql
/// {CREATE MODEL | CREATE MODEL IF NOT EXISTS | CREATE OR REPLACE MODEL}
///   model_name
///   [TRANSFORM (select_list)]
///   [INPUT (field_name field_type, ...)]
///   [OUTPUT (field_name field_type, ...)]
///   [REMOTE WITH CONNECTION {`connection_name` | DEFAULT}]
///   [OPTIONS(model_option_list)]
///   [AS query_statement]
/// ```
#[derive(Debug, Clone)]
pub struct AstBqCreateModel {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'CREATE [OR REPLACE] MODEL [IF NOT EXISTS]' keywords
    pub keyword_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Whether IF NOT EXISTS was specified
    pub if_not_exists: bool,
    /// Span covering the model name (may be backtick-quoted qualified name)
    pub model_name_span: Span,
    /// Optional TRANSFORM(...) clause span
    pub transform_span: Option<Span>,
    /// Optional INPUT(...) clause span
    pub input_span: Option<Span>,
    /// Optional OUTPUT(...) clause span
    pub output_span: Option<Span>,
    /// Optional REMOTE WITH CONNECTION clause span
    pub remote_connection_span: Option<Span>,
    /// Optional OPTIONS(...) clause span
    pub options_span: Option<Span>,
    /// Optional AS query_statement (the training query)
    pub query: Option<Box<AstStmt>>,
}

/// BigQuery ALTER MODEL statement.
///
/// ```sql
/// ALTER MODEL [IF EXISTS] model_name
///   SET OPTIONS (option_list)
/// ```
#[derive(Debug, Clone)]
pub struct AstBqAlterModel {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'ALTER MODEL [IF EXISTS]' keywords
    pub keyword_span: Span,
    /// Whether IF EXISTS was specified
    pub if_exists: bool,
    /// Span covering the model name
    pub model_name_span: Span,
    /// Span covering 'SET OPTIONS(...)' including parentheses
    pub set_options_span: Span,
}

/// BigQuery EXPORT MODEL statement.
///
/// ```sql
/// EXPORT MODEL model_name
///   OPTIONS(URI = string_value [, TRIAL_ID = int_value])
/// ```
#[derive(Debug, Clone)]
pub struct AstBqExportModel {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'EXPORT MODEL' keywords
    pub keyword_span: Span,
    /// Span covering the model name
    pub model_name_span: Span,
    /// Span covering 'OPTIONS(...)' clause including parentheses
    pub options_span: Span,
}

/// BigQuery DROP MODEL statement.
///
/// ```sql
/// DROP MODEL [IF EXISTS] model_name
/// ```
#[derive(Debug, Clone)]
pub struct AstBqDropModel {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'DROP MODEL [IF EXISTS]' keywords
    pub keyword_span: Span,
    /// Whether IF EXISTS was specified
    pub if_exists: bool,
    /// Span covering the model name
    pub model_name_span: Span,
}

// ============================================================================
// Databricks OPTIMIZE
// ============================================================================

/// Databricks OPTIMIZE statement.
///
/// `OPTIMIZE table_name [FULL] [WHERE predicate] [ZORDER BY (col1, ...)]`
///
/// Compacts small files into larger ones, optionally rewriting data
/// to colocate columns specified in ZORDER BY for faster query performance.
#[derive(Debug, Clone)]
pub struct AstOptimize {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxOptimizeStmtId>,
    /// Span of the OPTIMIZE keyword (an Identifier in the lexer)
    pub optimize_keyword_span: Span,
    /// Span of the table name (possibly qualified: catalog.schema.table)
    pub table_name_span: Span,
    /// Span of the FULL keyword, if present
    pub full_keyword_span: Option<Span>,
    /// The WHERE predicate expression, if present
    pub where_predicate: Option<Box<AstExpr>>,
    /// Span of the WHERE keyword, if present
    pub where_keyword_span: Option<Span>,
    /// Span of the ZORDER keyword, if present
    pub zorder_keyword_span: Option<Span>,
    /// Span of the BY keyword after ZORDER, if present
    pub zorder_by_keyword_span: Option<Span>,
    /// Spans of the individual column names in the ZORDER BY list
    pub zorder_columns: Vec<Span>,
    /// Span of the parenthesized ZORDER BY column list (including parens)
    pub zorder_columns_span: Option<Span>,
}

/// Databricks DESCRIBE HISTORY statement.
///
/// `DESCRIBE HISTORY table_name`
///
/// Returns provenance information (operation, user, timestamp, etc.)
/// for each write to a Delta table. Table history is retained for 30 days.
#[derive(Debug, Clone)]
pub struct AstDescribeHistory {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxDescribeHistoryStmtId>,
    /// Span of the DESCRIBE / DESC keyword
    pub describe_keyword_span: Span,
    /// Span of the HISTORY keyword (Identifier token)
    pub history_keyword_span: Span,
    /// Span of the table name (possibly qualified: catalog.schema.table)
    pub table_name_span: Span,
    /// The row count of a trailing `LIMIT <n>`: the latest `n` operations.
    pub limit_span: Option<Span>,
}

// ============================================================================
// Databricks RESTORE
// ============================================================================

/// Whether the time travel clause is TIMESTAMP AS OF or VERSION AS OF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreTimeTravelKind {
    /// `TIMESTAMP AS OF <expr>`
    TimestampAsOf,
    /// `VERSION AS OF <integer>`
    VersionAsOf,
}

/// Time travel clause for RESTORE statement.
///
/// Covers both `TIMESTAMP AS OF <expr>` and `VERSION AS OF <int>`.
#[derive(Debug, Clone)]
pub struct AstRestoreTimeTravel {
    /// Discriminant: TIMESTAMP or VERSION
    pub kind: RestoreTimeTravelKind,
    /// Span of the TIMESTAMP or VERSION keyword (Identifier token)
    pub keyword_span: Span,
    /// Span of the AS keyword
    pub as_keyword_span: Span,
    /// Span of the OF keyword
    pub of_keyword_span: Span,
    /// The expression following OF (timestamp expression or version number)
    pub value: Box<AstExpr>,
    /// Full span: from TIMESTAMP/VERSION to end of expression
    pub span: Span,
}

/// Databricks RESTORE statement.
///
/// `RESTORE [TABLE] table_name [TO] {TIMESTAMP AS OF expr | VERSION AS OF int}`
///
/// Restores a Delta table to an earlier state. This is a data-modifying
/// operation that reverts the table to a previous version.
#[derive(Debug, Clone)]
pub struct AstRestore {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Link to CST node for token-level formatting
    pub syntax_id: Option<crate::syntax::SyntaxRestoreStmtId>,
    /// Span of the RESTORE keyword (Identifier token)
    pub restore_keyword_span: Span,
    /// Span of the optional TABLE keyword (None if omitted)
    pub table_keyword_span: Option<Span>,
    /// Span of the table name (possibly qualified: catalog.schema.table)
    pub table_name_span: Span,
    /// Span of the optional TO keyword (None if omitted)
    pub to_keyword_span: Option<Span>,
    /// The time travel clause (TIMESTAMP AS OF or VERSION AS OF)
    pub time_travel: AstRestoreTimeTravel,
}

// ============================================================================
// Databricks CACHE TABLE / UNCACHE TABLE
// ============================================================================

/// `CACHE [LAZY] TABLE table_name [OPTIONS ('storageLevel' [=] value)] [[AS] query]`
///
/// Caches the contents of a table or query result in Apache Spark's in-memory cache.
#[derive(Debug, Clone)]
pub struct AstCacheTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the CACHE keyword (Identifier token)
    pub cache_keyword_span: Span,
    /// Span of the optional LAZY keyword (None if omitted)
    pub lazy_keyword_span: Option<Span>,
    /// Span of the TABLE keyword
    pub table_keyword_span: Span,
    /// Span of the table name (possibly qualified)
    pub table_name_span: Span,
    /// Span of the OPTIONS clause including parens (None if omitted)
    pub options_span: Option<Span>,
    /// Span of the optional AS keyword before query (None if omitted or no query)
    pub as_keyword_span: Option<Span>,
    /// The cached query (if present — CACHE TABLE ... AS SELECT ...)
    pub query: Option<Box<AstStmt>>,
}

/// `UNCACHE TABLE [IF EXISTS] table_name`
///
/// Removes a table or view from the Apache Spark in-memory cache.
#[derive(Debug, Clone)]
pub struct AstUncacheTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the UNCACHE keyword (Identifier token)
    pub uncache_keyword_span: Span,
    /// Span of the TABLE keyword
    pub table_keyword_span: Span,
    /// Whether IF EXISTS was specified
    pub if_exists: bool,
    /// Span of the IF EXISTS clause (None if omitted)
    pub if_exists_span: Option<Span>,
    /// Span of the table name (possibly qualified)
    pub table_name_span: Span,
}

// ============================================================================
// Databricks [MSCK] REPAIR TABLE
// ============================================================================

/// Partition recovery mode for REPAIR TABLE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairPartitionsMode {
    /// `ADD PARTITIONS`
    Add,
    /// `DROP PARTITIONS`
    Drop,
    /// `SYNC PARTITIONS`
    Sync,
    /// Databricks `SYNC METADATA`: the table's metadata written to Unity
    /// Catalog.
    SyncMetadata,
}

/// Databricks / SparkSQL REPAIR TABLE statement.
///
/// Spark SQL syntax:
///
/// ```sql
/// [MSCK] REPAIR TABLE table_identifier [{ADD|DROP|SYNC} PARTITIONS]
/// ```
///
/// Notes:
/// - `MSCK REPAIR TABLE` is a Hive-compatibility alias.
/// - If the `{ADD|DROP|SYNC} PARTITIONS` suffix is omitted, the default behavior is ADD
///   (but this AST only records the suffix when it is explicitly present in the source).
#[derive(Debug, Clone)]
pub struct AstRepairTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the optional MSCK keyword (Identifier token). None for `REPAIR TABLE ...`.
    pub msck_keyword_span: Option<Span>,
    /// Span of the REPAIR keyword (Identifier token)
    pub repair_keyword_span: Span,
    /// Span of the TABLE keyword
    pub table_keyword_span: Span,
    /// Span of the table identifier (possibly qualified: catalog.schema.table)
    pub table_name_span: Span,
    /// Optional partitions recovery mode (only when explicitly present)
    pub partitions_mode: Option<RepairPartitionsMode>,
    /// Span of the ADD/DROP/SYNC token (Identifier or Keyword depending on tokenization)
    pub partitions_mode_span: Option<Span>,
    /// Span of the PARTITIONS token (Identifier)
    pub partitions_keyword_span: Option<Span>,
}
