// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! External data: external models and data sources, foreign servers and
//! tables, user mappings, external tables and schemas, catalogs, volumes,
//! external locations, storage credentials and connections.

use super::*;
use crate::lexer::Span;

// ── MSSQL SQL Server 2025 ──

/// CREATE EXTERNAL MODEL name [AUTHORIZATION owner] WITH (options)
#[derive(Debug, Clone)]
pub struct AstMssqlCreateExternalModel {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'CREATE EXTERNAL MODEL' keywords
    pub keyword_span: Span,
    /// Span covering the model name
    pub name_span: Span,
    /// Optional AUTHORIZATION clause span
    pub authorization_span: Option<Span>,
    /// The owner the AUTHORIZATION clause names.
    pub owner_span: Option<Span>,
    /// WITH (...) options span (required)
    pub with_options_span: Span,
}

/// CREATE EXTERNAL DATA SOURCE name WITH (LOCATION = '...', [TYPE = ...],
/// [CREDENTIAL = name], [PUSHDOWN = ON|OFF], ...)
///
/// T-SQL / PolyBase. Registers a federated endpoint (Hadoop, Azure blob,
/// remote RDBMS, sharded DB).
#[derive(Debug, Clone)]
pub struct AstMssqlCreateExternalDataSource {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'CREATE EXTERNAL DATA SOURCE' keywords
    pub keyword_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// `IF NOT EXISTS` present.
    pub if_not_exists: bool,
    /// Span covering the data-source name
    pub name_span: Span,
    /// The LOCATION value's literal, when a LOCATION clause is present.
    pub location: Option<Span>,
    /// Typed TYPE value, when one of the documented classes is named.
    pub source_type: Option<AstExternalDataSourceType>,
    /// True when a `CREDENTIAL = <name>` clause is present.
    pub credential_present: bool,
    /// PUSHDOWN = ON (`Some(true)`) / OFF (`Some(false)`); `None` when absent.
    pub pushdown: Option<bool>,
}

/// Documented TYPE classes for a T-SQL external data source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AstExternalDataSourceType {
    /// `TYPE = HADOOP`
    Hadoop,
    /// `TYPE = BLOB_STORAGE`
    BlobStorage,
    /// `TYPE = RDBMS`
    Rdbms,
    /// `TYPE = SHARD_MAP_MANAGER`
    ShardMapManager,
}

/// T-SQL / PolyBase `ALTER EXTERNAL DATA SOURCE name SET { LOCATION = … |
/// CREDENTIAL = … | … }`. Reconfigures an existing federated endpoint —
/// `SET LOCATION` redirects it, `SET CREDENTIAL` swaps its stored credential.
/// Lifts the same neutral recognition primitives as the CREATE form; the raw
/// LOCATION literal is never surfaced.
#[derive(Debug, Clone)]
pub struct AstMssqlAlterExternalDataSource {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'ALTER EXTERNAL DATA SOURCE' keywords
    pub keyword_span: Span,
    /// Span covering the data-source name
    pub name_span: Span,
    /// The LOCATION value's literal, when a LOCATION clause is present.
    pub location: Option<Span>,
    /// Typed TYPE value, when one of the documented classes is named.
    pub source_type: Option<AstExternalDataSourceType>,
    /// True when a `CREDENTIAL = <name>` clause is present.
    pub credential_present: bool,
    /// PUSHDOWN = ON (`Some(true)`) / OFF (`Some(false)`); `None` when absent.
    pub pushdown: Option<bool>,
}

/// CREATE SERVER [IF NOT EXISTS] name [TYPE '…'] [VERSION '…']
///   FOREIGN DATA WRAPPER fdw_name [OPTIONS (key 'value', …)]
///
/// SQL/MED foreign server (PostgreSQL FDW). Registers a federated endpoint
/// reached through a foreign-data wrapper. The wrapper name is the
/// recognition discriminator (`postgres_fdw` reaches the network,
/// `file_fdw` reads server-side files, …). OPTION values are not surfaced.
#[derive(Debug, Clone)]
pub struct AstCreateForeignServer {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the CREATE keyword.
    pub create_span: Span,
    /// Span covering the server name.
    pub name_span: Span,
    /// `IF NOT EXISTS` present.
    pub if_not_exists: bool,
    /// `TYPE '…'` clause present.
    pub type_present: bool,
    /// Lowercased foreign-data-wrapper name (the `FOREIGN DATA WRAPPER`
    /// operand). `None` only when the clause is malformed / absent.
    pub wrapper: Option<String>,
    /// `OPTIONS (…)` clause present.
    pub options_present: bool,
}

/// ALTER SERVER name [ VERSION '…' ] [ OPTIONS ( [ADD|SET|DROP] key ['val'], … ) ]
///   | ALTER SERVER name OWNER TO new_owner | ALTER SERVER name RENAME TO new_name
///
/// SQL/MED foreign-server reconfiguration (PostgreSQL / MySQL FDW). The only
/// governance axis surfaced is whether the `OPTIONS (…)` bag is modified — that
/// can silently repoint the federated endpoint at a different remote. VERSION /
/// OWNER TO / RENAME TO are recognized but not surfaced; option values never
/// leave the parser.
#[derive(Debug, Clone)]
pub struct AstAlterForeignServer {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the server name.
    pub name_span: Span,
    /// True when the statement modifies the `OPTIONS (…)` bag.
    pub options_present: bool,
}

/// `ALTER SERVER CONFIGURATION SET <subsystem> …` (T-SQL)
///
/// SQL Server instance-level reconfiguration — unrelated to SQL/MED foreign
/// servers. The recognition primitive is the configuration subsystem, the
/// first word after `SET` (`PROCESS` affinity, `DIAGNOSTICS` log, `BUFFER`
/// pool extension, `HADR` cluster context, `FAILOVER` cluster property,
/// `SOFTNUMA`, `MEMORY_OPTIMIZED`, …). The value clause is consumed but not
/// surfaced.
#[derive(Debug, Clone)]
pub struct AstMssqlAlterServerConfiguration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the first word after `SET` (the configuration subsystem).
    /// `None` when no `SET` clause is present.
    pub subsystem_span: Option<Span>,
}

/// CREATE USER MAPPING [IF NOT EXISTS] FOR { user | PUBLIC | CURRENT_USER … }
///   SERVER name [OPTIONS (key 'value', …)]
///
/// SQL/MED user mapping (PostgreSQL FDW). Attaches per-local-role credentials
/// for a foreign server. `FOR PUBLIC` maps every local role. OPTION values
/// (which include the remote password) are not surfaced as plaintext; the
/// password literal is registered for output redaction.
#[derive(Debug, Clone)]
pub struct AstCreateUserMapping {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the CREATE keyword.
    pub create_span: Span,
    /// `IF NOT EXISTS` present.
    pub if_not_exists: bool,
    /// Span covering the `FOR` target (a role name, `PUBLIC`, or
    /// `CURRENT_USER` / `CURRENT_ROLE` / `USER` / `SESSION_USER`).
    pub user_span: Span,
    /// True when the mapping is `FOR PUBLIC` — it applies to every local role.
    pub is_public: bool,
    /// Span covering the foreign-server name.
    pub server_span: Span,
    /// `OPTIONS (…)` entries (key span + optional string-literal value span).
    pub options: Vec<AstUserMappingOption>,
}

/// One `OPTIONS (key 'value')` entry of a CREATE / ALTER USER MAPPING. On
/// ALTER, a leading `ADD` / `SET` / `DROP` keyword is consumed by the reader
/// and not stored — recognition needs only the key and its value literal.
#[derive(Debug, Clone)]
pub struct AstUserMappingOption {
    /// Span covering the option key identifier.
    pub key_span: Span,
    /// Inner-content span of the string-literal value (quotes stripped by the
    /// reader). `None` when the value is not a string literal.
    pub value_literal_span: Option<Span>,
}

/// ALTER USER MAPPING FOR { role | PUBLIC | … } SERVER name
///   OPTIONS ( [ADD|SET|DROP] key ['value'], … )
#[derive(Debug, Clone)]
pub struct AstAlterUserMapping {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the `FOR` target.
    pub user_span: Span,
    /// True when the mapping is `FOR PUBLIC`.
    pub is_public: bool,
    /// Span covering the foreign-server name.
    pub server_span: Span,
    /// `OPTIONS (…)` entries (ADD/SET/DROP prefix already consumed).
    pub options: Vec<AstUserMappingOption>,
}

/// CREATE FOREIGN TABLE [IF NOT EXISTS] name
///   ( column_defs… | PARTITION OF parent … ) SERVER name [OPTIONS (…)]
///
/// SQL/MED foreign table (PostgreSQL FDW). Exposes a remote relation locally;
/// queries against it cross the instance boundary to the foreign server.
#[derive(Debug, Clone)]
pub struct AstCreateForeignTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the CREATE keyword.
    pub create_span: Span,
    /// Span covering the foreign-table name.
    pub name_span: Span,
    /// The foreign table's name. Where the tokens are not one name, a
    /// reference with no parts whose span covers them all.
    pub name: AstObjectRef,
    /// `IF NOT EXISTS` present.
    pub if_not_exists: bool,
    /// What its column list holds.
    pub elements: Option<AstTableElements>,
    /// The parent `PARTITION OF parent` makes it a partition of.
    pub partition_of: Option<AstObjectRef>,
    /// Which of the parent's rows it holds.
    pub partition_bound: Option<AstPartitionBound>,
    /// The tables `INHERITS (a, b)` names.
    pub inherits: Vec<AstObjectRef>,
    /// The text before `SERVER` that is none of the above.
    pub unread: Option<UnreadText>,
    /// Span covering the foreign-server name (the `SERVER` operand).
    pub server_span: Span,
    /// `OPTIONS (…)` clause present.
    pub options_present: bool,
}

/// Table-selection filter on `IMPORT FOREIGN SCHEMA`. `All` (no filter) imports
/// every remote table; `Except` imports all but a named few; `LimitTo` imports
/// only the named tables. The structural recognition primitive; whether a
/// broad import is acceptable is the consumer's verdict, not this enum's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AstImportFilterMode {
    All,
    LimitTo,
    Except,
}

/// SQL/MED `IMPORT FOREIGN SCHEMA remote [{LIMIT TO|EXCEPT} (tables)]
/// FROM SERVER srv INTO local [OPTIONS (…)]` (PostgreSQL FDW). Bulk-exposes a
/// remote schema's tables locally in one statement — the bulk sibling of
/// `CREATE FOREIGN TABLE`. The named table list is not surfaced; only the
/// filter mode (which determines how much of the remote schema is exposed) is.
#[derive(Debug, Clone)]
pub struct AstImportForeignSchema {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the IMPORT keyword.
    pub import_span: Span,
    /// Span covering the remote schema name being imported.
    pub remote_schema_span: Span,
    /// Span covering the foreign-server name (the `SERVER` operand).
    pub server_span: Span,
    /// Span covering the local schema the tables land in.
    pub local_schema_span: Span,
    /// Table-selection filter mode.
    pub filter_mode: AstImportFilterMode,
    /// `OPTIONS (…)` clause present.
    pub options_present: bool,
}

/// DROP USER MAPPING [IF EXISTS] FOR { role | PUBLIC | … } SERVER name
#[derive(Debug, Clone)]
pub struct AstDropUserMapping {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the DROP keyword.
    pub drop_span: Span,
    /// `IF EXISTS` present.
    pub if_exists: bool,
    /// Span covering the `FOR` target.
    pub user_span: Span,
    /// True when the mapping is `FOR PUBLIC`.
    pub is_public: bool,
    /// Span covering the foreign-server name.
    pub server_span: Span,
}

/// ALTER EXTERNAL MODEL name SET (options)
#[derive(Debug, Clone)]
pub struct AstMssqlAlterExternalModel {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'ALTER EXTERNAL MODEL' keywords
    pub keyword_span: Span,
    /// Span covering the model name
    pub name_span: Span,
    /// SET (...) options span
    pub set_options_span: Span,
}

/// DROP EXTERNAL MODEL [IF EXISTS] name
#[derive(Debug, Clone)]
pub struct AstMssqlDropExternalModel {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'DROP EXTERNAL MODEL' keywords (includes optional IF EXISTS)
    pub keyword_span: Span,
    /// Span covering the model name
    pub name_span: Span,
}

/// CREATE VECTOR INDEX name ON table(column) WITH (options) [ON filegroup]
#[derive(Debug, Clone)]
pub struct AstMssqlCreateVectorIndex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'CREATE VECTOR INDEX' keywords
    pub keyword_span: Span,
    /// Span covering the index name
    pub index_name_span: Span,
    /// Span covering the table name after ON
    pub table_span: Span,
    /// Span covering the column list in parentheses
    pub columns_span: Span,
    /// Optional WITH (...) options span
    pub with_options_span: Option<Span>,
    /// Optional ON filegroup clause span
    pub on_filegroup_span: Option<Span>,
}

// MSSQL `CREATE LOGIN` / `CREATE USER` were folded into the
// dialect-neutral [`AstCreatePrincipal`] substrate. The typed source
// classification rides on [`CreatePrincipalOptions::mssql_source`] via
// [`AstMssqlPrincipalSource`] below; the parser populates it from the
// `FROM EXTERNAL PROVIDER` / `WITH PASSWORD` / `FOR LOGIN` / `WITHOUT
// LOGIN` clause.

/// Closed enum classifying the source clause of `CREATE LOGIN` /
/// `CREATE USER`. The parser dispatches on the first keyword(s) of
/// the clause and assigns the typed variant; consumers consult this enum
/// directly.
///
/// `Unparsed` is the parser-side fallback when the clause is absent
/// (e.g., bare `CREATE LOGIN bob;`) or the keywords don't match a
/// documented form. New documented clauses are additive (non-breaking)
/// variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMssqlPrincipalSource {
    /// `FROM EXTERNAL PROVIDER` — Microsoft Entra ID / Azure AD
    /// authentication. Drives MSSQL-LOGIN-EXT and MSSQL-USER-EXT.
    FromExternalProvider,
    /// `WITH PASSWORD = '...'` — password-based authentication.
    WithPassword,
    /// `FROM CERTIFICATE name`.
    FromCertificate,
    /// `FROM ASYMMETRIC KEY name`.
    FromAsymmetricKey,
    /// `FROM WINDOWS [WITH ...]` — Windows-authenticated login.
    FromWindows,
    /// `FOR | FROM LOGIN name` — `CREATE USER` mapped to a server login;
    /// `login` is the name as written, `None` where none follows.
    ForLogin { login: Option<Span> },
    /// `WITHOUT LOGIN` — contained user with no server login.
    WithoutLogin,
    /// No source clause present or unrecognized form.
    Unparsed,
}

// ============================================================================
// BigQuery EXTERNAL TABLE
// ============================================================================

/// CREATE [OR REPLACE] EXTERNAL TABLE [IF NOT EXISTS] table_name
///
/// Unified AST node covering both BigQuery and Snowflake CREATE EXTERNAL TABLE.
///
/// BigQuery syntax:
/// ```text
/// [(column_name column_schema, ...)]
/// [WITH CONNECTION {connection_name | DEFAULT}]
/// [WITH PARTITION COLUMNS [(partition_column_name partition_column_type, ...)]]
/// OPTIONS (external_table_option_list, ...);
/// ```
///
/// Snowflake syntax:
/// ```text
/// (col_name type AS (expr), ...)
/// [PARTITION BY (col, ...)]
/// [WITH] LOCATION = @stage/path/
/// [REFRESH_ON_CREATE = {TRUE|FALSE}]
/// [AUTO_REFRESH = {TRUE|FALSE}]
/// [PATTERN = 'regex']
/// FILE_FORMAT = (TYPE = ... | FORMAT_NAME = ...)
/// [...additional Snowflake-specific clauses]
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateExternalTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Span covering 'CREATE [OR REPLACE] EXTERNAL TABLE' keywords (includes optional IF NOT EXISTS)
    pub keyword_span: Span,
    /// `IF NOT EXISTS`, where written.
    pub if_not_exists_span: Option<Span>,
    /// Span covering the table name (possibly qualified: project.dataset.table)
    pub table_name_span: Span,
    /// Optional schema/column definitions span (parenthesized column definitions)
    pub schema_span: Option<Span>,
    /// What those definitions hold.
    pub elements: Option<AstTableElements>,

    // ── BigQuery-specific ──
    /// Optional WITH CONNECTION clause span (BigQuery)
    pub connection_span: Option<Span>,
    /// OPTIONS(...) clause span (BigQuery — required; absent for Snowflake)
    pub options_span: Option<Span>,

    // ── Shared ──
    /// PARTITION BY (Snowflake) or WITH PARTITION COLUMNS (BigQuery)
    pub partition_columns_span: Option<Span>,
    /// The columns `WITH PARTITION COLUMNS (…)` (BigQuery) or `PARTITIONED BY
    /// (…)` (Redshift) defines beside the list's.
    pub partition_columns: Vec<AstCreateTableColumn>,
    /// `WITH PARTITION COLUMNS` with no list: it has columns its files' paths
    /// name.
    pub partition_columns_in_paths: bool,

    // ── Snowflake-specific ──
    /// USING TEMPLATE (subquery) — alternative to column definitions
    pub using_template_span: Option<Span>,
    /// `[WITH] LOCATION = @stage/path/` or `LOCATION = 'url'`
    pub location_span: Option<Span>,
    /// INTEGRATION = 'name'
    pub integration_span: Option<Span>,
    /// REFRESH_ON_CREATE = TRUE|FALSE
    pub refresh_on_create_span: Option<Span>,
    /// AUTO_REFRESH = TRUE|FALSE
    pub auto_refresh_span: Option<Span>,
    /// PATTERN = 'regex'
    pub pattern_span: Option<Span>,
    /// FILE_FORMAT = (TYPE = ... | FORMAT_NAME = ...)
    pub file_format_span: Option<Span>,
    /// PARTITION_TYPE = USER_SPECIFIED
    pub partition_type_span: Option<Span>,
    /// TABLE_FORMAT = DELTA
    pub table_format_span: Option<Span>,
    /// AWS_SNS_TOPIC = 'arn:...'
    pub aws_sns_topic_span: Option<Span>,
    /// COPY GRANTS
    pub copy_grants_span: Option<Span>,
    /// COMMENT = 'string'
    pub comment_span: Option<Span>,
    /// `[WITH] ROW ACCESS POLICY name ON (col)`
    pub row_access_policy_span: Option<Span>,
    /// The policy that clause names.
    pub row_access_policy: Option<AstObjectRef>,
    /// The columns of that policy's `ON (…)`.
    pub row_access_policy_columns: Vec<Span>,
    /// `[WITH] TAG (name = 'value', ...)`
    pub tag_span: Option<Span>,
    /// The tags of the TAG clause, each name read as an object name.
    pub tags: Vec<AstTagRef>,

    // ── Redshift Spectrum-specific ──
    /// `STORED AS <format>` (`PARQUET | TEXTFILE | ORC | RCFILE | SEQUENCEFILE |
    /// INPUTFORMAT '..' OUTPUTFORMAT '..'`). Redshift omits the `=` Snowflake uses.
    pub stored_as_span: Option<Span>,
    /// ROW FORMAT { DELIMITED [FIELDS TERMINATED BY '..'] [LINES ...] | SERDE '..' }
    pub row_format_span: Option<Span>,
    /// `IAM_ROLE '<arn>'` — Redshift Spectrum credential reference. The arn is a
    /// role reference (not an inline secret); its literal span is routed through
    /// the bq_options literal harvest for credential/exposure governance.
    pub redshift_iam_role_span: Option<Span>,
    /// The properties `TABLE PROPERTIES ('name' = 'value', …)` sets.
    pub table_properties: Vec<AstTableProperty>,

    // ── T-SQL / PolyBase-specific ──
    /// Whole `WITH ( LOCATION=, DATA_SOURCE=, FILE_FORMAT=, REJECTED_ROW_LOCATION=, … )`
    /// options bag. Routed through the bq_options literal harvest so a hardcoded
    /// LOCATION / REJECTED_ROW_LOCATION value is visible as a literal instead of
    /// fragmenting off unparsed.
    pub tsql_with_options_span: Option<Span>,
    /// `DATA_SOURCE = <name>` value span — the external data source the table
    /// binds to (the PolyBase federated-access discriminator). Identifier value,
    /// so lifted explicitly rather than via the string-literal harvest.
    pub data_source_span: Option<Span>,
    /// The query of `CREATE EXTERNAL TABLE … AS <query>` (T-SQL, Redshift),
    /// whose results are written out to the external location — a data
    /// egress surface. `None` for a table over files that are there. On a
    /// parseable body, `Some(Ok)`
    /// with the full statement; on an
    /// unparseable body, `Some(Err(span))` so the external-table head is still
    /// recognized (mirrors `ctas_query`).
    pub as_query: Option<Result<Box<AstStmt>, UnreadText>>,
    /// The text of its clauses that is none of the above.
    pub unread: Vec<UnreadText>,
}

/// CREATE EXTERNAL SCHEMA (Redshift Spectrum / federated query).
///
/// Syntax:
/// ```text
/// CREATE EXTERNAL SCHEMA [IF NOT EXISTS] <name>
///   FROM { DATA CATALOG | HIVE METASTORE | POSTGRES | MYSQL | KINESIS | REDSHIFT }
///   [DATABASE '<db>'] [SCHEMA '<schema>'] [URI '<host>'] [PORT <n>]
///   IAM_ROLE { default | '<arn>' [, '<arn>' ...] }
///   [CREATE EXTERNAL DATABASE [IF NOT EXISTS]]
/// ```
///
/// Registers an external data source (Glue Data Catalog, Hive Metastore, or a
/// federated database) that the cluster can query across its boundary. The
/// IAM_ROLE arn and the URI/DATABASE literals are captured as spans and routed
/// through the bq_options literal harvest so consumers see them as typed
/// literals without a new carrier.
#[derive(Debug, Clone)]
pub struct AstCreateExternalSchema {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering 'CREATE EXTERNAL SCHEMA' (includes optional IF NOT EXISTS)
    pub keyword_span: Span,
    pub if_not_exists_span: Option<Span>,
    /// Schema name span
    pub name_span: Span,
    /// Classification of the FROM data source
    pub source_kind: AstExternalSchemaSource,
    /// Span covering the FROM <source> words (e.g. 'DATA CATALOG')
    pub source_span: Span,
    /// `DATABASE '<db>'` — span of the literal value
    pub database_literal_span: Option<Span>,
    /// `URI '<host>'` — span of the literal value (HIVE METASTORE / federated)
    pub uri_span: Option<Span>,
    /// `PORT <n>` — span of the number literal
    pub port_span: Option<Span>,
    /// `IAM_ROLE '<arn>'` — span of the arn literal (role reference)
    pub iam_role_span: Option<Span>,
    /// Trailing CREATE EXTERNAL DATABASE [IF NOT EXISTS] clause span
    pub create_external_database_span: Option<Span>,
}

/// FROM data-source taxonomy for [`AstCreateExternalSchema`]. Closed enum;
/// matches over it must enumerate every variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstExternalSchemaSource {
    /// FROM DATA CATALOG (AWS Glue)
    DataCatalog,
    /// FROM HIVE METASTORE
    HiveMetastore,
    /// FROM POSTGRES (federated)
    Postgres,
    /// FROM MYSQL (federated)
    Mysql,
    /// FROM KINESIS (streaming ingestion)
    Kinesis,
    /// FROM REDSHIFT (cross-database)
    Redshift,
    /// Recognized CREATE EXTERNAL SCHEMA, unclassified source word
    Other,
}

// ─────────────────────────────────────────────────────────────────────
// Databricks Unity Catalog DDL
// ─────────────────────────────────────────────────────────────────────

/// Databricks `CREATE [FOREIGN] CATALOG [IF NOT EXISTS] catalog_name [clauses...]`
///
/// Supports regular and foreign catalog creation with optional clauses:
/// - COMMENT 'string'
/// - MANAGED LOCATION 'path'
/// - USING SHARE provider.share
/// - USING CONNECTION connection_name
/// - DEFAULT COLLATION collation_name
/// - OPTIONS (key = value, ...)
#[derive(Debug, Clone)]
pub struct AstCreateCatalog {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True when CREATE FOREIGN CATALOG
    pub is_foreign: bool,
    /// True when IF NOT EXISTS is specified
    pub if_not_exists: bool,
    /// Span of the catalog name identifier
    pub catalog_name_span: Span,
    /// Span of COMMENT 'string' clause (keyword + string literal)
    pub comment_span: Option<Span>,
    /// Span of MANAGED LOCATION 'path' clause
    pub managed_location_span: Option<Span>,
    /// The path string of the MANAGED LOCATION clause, quotes included;
    /// `None` where it is no string.
    pub managed_location_string: Option<Span>,
    /// Span of USING SHARE provider.share clause
    pub using_share_span: Option<Span>,
    /// Span of USING CONNECTION connection_name clause
    pub using_connection_span: Option<Span>,
    /// Span of DEFAULT COLLATION name clause
    pub default_collation_span: Option<Span>,
    /// Span of OPTIONS (...) clause
    pub options_span: Option<Span>,
    /// The number of days of `RETAIN DROPPED FOR <n> DAYS`: how long a
    /// dropped object can be brought back.
    pub retain_dropped_days: Option<Span>,
}

/// The kind of ALTER CATALOG action.
#[derive(Debug, Clone)]
pub enum AlterCatalogActionKind {
    /// `[SET] OWNER TO principal`; `principal` is the principal's name as written.
    OwnerTo { principal: Span },
    /// SET TAGS ('tag' = 'val', ...)
    SetTags,
    /// UNSET TAGS ('tag', ...)
    UnsetTags,
    /// ENABLE PREDICTIVE OPTIMIZATION
    EnablePredictiveOptimization,
    /// DISABLE PREDICTIVE OPTIMIZATION
    DisablePredictiveOptimization,
    /// INHERIT PREDICTIVE OPTIMIZATION
    InheritPredictiveOptimization,
    /// DEFAULT COLLATION name
    DefaultCollation,
    /// OPTIONS (key value, ...)
    Options,
    /// `RETAIN DROPPED { TO | FOR } <n> DAYS`: the number of days.
    RetainDropped { days: Span },
}

/// Databricks `ALTER CATALOG [catalog_name] { action }`
///
/// Note: catalog_name is optional — omitting it defaults to hive_metastore.
#[derive(Debug, Clone)]
pub struct AstAlterCatalog {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the catalog name (None when omitted — defaults to hive_metastore)
    pub catalog_name_span: Option<Span>,
    /// The action being performed
    pub action_kind: AlterCatalogActionKind,
    /// Span covering the full action clause (e.g., SET TAGS (...))
    pub action_span: Span,
}

/// Databricks `DROP CATALOG [IF EXISTS] catalog_name [RESTRICT | CASCADE]`
#[derive(Debug, Clone)]
pub struct AstDropCatalog {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True when IF EXISTS is specified
    pub if_exists: bool,
    /// Span of the catalog name identifier
    pub catalog_name_span: Span,
    /// True when CASCADE is specified (drops all schemas/objects recursively)
    pub cascade: bool,
    /// True when RESTRICT is explicitly specified
    pub restrict: bool,
}

/// `CREATE [EXTERNAL] VOLUME [IF NOT EXISTS] volume_name [<clauses>]`
///
/// Covers two dialects that share the keyword shape:
///
/// - **Databricks** Unity Catalog: `LOCATION '<path>' [COMMENT '<text>']`
/// - **Snowflake**: `STORAGE_LOCATIONS = ((NAME = '…' STORAGE_BASE_URL = '…' …))
///   [ALLOW_WRITES = …] [COMMENT '<text>']`
///
/// Per the "permissive parser, dialect-driven lexer" principle the
/// parser doesn't gate on dialect; downstream consumers can disambiguate
/// by which optional span is present (`location_span` vs
/// `storage_locations_span`).
#[derive(Debug, Clone)]
pub struct AstCreateVolume {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True when CREATE EXTERNAL VOLUME
    pub is_external: bool,
    /// True when IF NOT EXISTS is specified
    pub if_not_exists: bool,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Span of the volume name (possibly qualified: catalog.schema.volume)
    pub volume_name_span: Span,
    /// Span of LOCATION 'path' clause (Databricks; keyword + string literal)
    pub location_span: Option<Span>,
    /// The path string of the LOCATION clause, quotes included; `None`
    /// where it is no string.
    pub location_string: Option<Span>,
    /// Span of COMMENT 'string' clause (keyword + string literal)
    pub comment_span: Option<Span>,
    /// Span of STORAGE_LOCATIONS = (...) clause (Snowflake; keyword
    /// through closing paren). `None` for Databricks volumes which use
    /// `location_span` instead.
    pub storage_locations_span: Option<Span>,
    /// Per-location cloud-storage config parsed out of the Snowflake
    /// `STORAGE_LOCATIONS` clause. Empty for Databricks volumes.
    pub storage_locations: Vec<AstStorageLocation>,
    /// Snowflake `ALLOW_WRITES = { TRUE | FALSE }`. `None` when the
    /// clause is absent.
    pub allow_writes: Option<bool>,
}

/// One entry of a Snowflake `STORAGE_LOCATIONS` list — a single external
/// cloud-storage backing location for an external volume. Each value
/// is a single literal token except `ENCRYPTION`, whose `TYPE` is pulled
/// out into `encryption_type_span`.
#[derive(Debug, Clone)]
pub struct AstStorageLocation {
    /// Span covering the location's parenthesized body `( … )`.
    pub full_span: Span,
    /// `NAME = '<location_name>'` value span.
    pub name_span: Option<Span>,
    /// `STORAGE_PROVIDER = '<S3|GCS|AZURE>'` value span.
    pub provider_span: Option<Span>,
    /// `STORAGE_BASE_URL = '<url>'` value span.
    pub base_url_span: Option<Span>,
    /// `STORAGE_AWS_ROLE_ARN = '<arn>'` value span — the cloud IAM role
    /// the volume assumes to access the bucket.
    pub role_arn_span: Option<Span>,
    /// `STORAGE_AWS_EXTERNAL_ID = '<id>'` value span.
    pub external_id_span: Option<Span>,
    /// `ENCRYPTION = (TYPE = '<type>' …)` — the `TYPE` value span.
    pub encryption_type_span: Option<Span>,
}

/// The kind of ALTER VOLUME action.
#[derive(Debug, Clone)]
pub enum AlterVolumeActionKind {
    /// RENAME TO new_name
    RenameTo { new_name_span: Span },
    /// `[SET] OWNER TO principal`
    OwnerTo { principal: Span },
    /// SET TAGS ('tag' = 'val', ...)
    SetTags,
    /// UNSET TAGS ('tag', ...)
    UnsetTags,
}

/// Databricks `ALTER VOLUME volume_name { action }`
#[derive(Debug, Clone)]
pub struct AstAlterVolume {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the volume name (possibly qualified)
    pub volume_name_span: Span,
    /// The action being performed
    pub action_kind: AlterVolumeActionKind,
    /// Span covering the full action clause (e.g., RENAME TO new_name)
    pub action_span: Span,
}

/// Databricks `DROP VOLUME [IF EXISTS] volume_name`
#[derive(Debug, Clone)]
pub struct AstDropVolume {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True when IF EXISTS is specified
    pub if_exists: bool,
    /// Span of the volume name identifier
    pub volume_name_span: Span,
}

/// Databricks `CREATE EXTERNAL LOCATION [IF NOT EXISTS] name URL '...' WITH (STORAGE CREDENTIAL cred) [COMMENT '...']`
#[derive(Debug, Clone)]
pub struct AstCreateExternalLocation {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True when IF NOT EXISTS is specified
    pub if_not_exists: bool,
    /// Span of the location name identifier
    pub location_name_span: Span,
    /// Span of the URL keyword
    pub url_keyword_span: Span,
    /// Span of the URL string literal value
    pub url_value_span: Span,
    /// Span of the WITH keyword
    pub with_keyword_span: Span,
    /// Span of the full parenthesized credential clause: (STORAGE CREDENTIAL cred_name)
    pub storage_credential_clause_span: Span,
    /// Span of just the credential name identifier
    pub credential_name_span: Span,
    /// Span of the COMMENT keyword (if present)
    pub comment_keyword_span: Option<Span>,
    /// Span of the comment string literal value (if present)
    pub comment_value_span: Option<Span>,
}

// ─── ALTER EXTERNAL LOCATION (Databricks Unity Catalog) ────────────────────────

/// The action clause of an `ALTER EXTERNAL LOCATION` statement.
#[derive(Debug, Clone)]
pub enum AlterExternalLocationAction {
    /// `RENAME TO new_name`
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// `SET URL 'url' [FORCE]`
    SetUrl {
        set_span: Span,
        url_kw_span: Span,
        url_value_span: Span,
        force_span: Option<Span>,
    },
    /// `SET STORAGE CREDENTIAL credential_name`
    SetStorageCredential {
        set_span: Span,
        storage_span: Span,
        credential_kw_span: Span,
        credential_name_span: Span,
    },
    /// `[SET] OWNER TO principal`
    OwnerTo {
        set_span: Option<Span>,
        owner_span: Span,
        to_span: Span,
        owner_name_span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct AstAlterExternalLocation {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of ALTER keyword
    pub alter_span: Span,
    /// Span of EXTERNAL identifier
    pub external_span: Span,
    /// Span of LOCATION identifier
    pub location_kw_span: Span,
    /// Span of the location name being altered
    pub location_name_span: Span,
    /// The action being performed
    pub action: AlterExternalLocationAction,
}

// ─── DROP EXTERNAL LOCATION (Databricks Unity Catalog) ─────────────────────────

#[derive(Debug, Clone)]
pub struct AstDropExternalLocation {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of DROP keyword
    pub drop_span: Span,
    /// Span of EXTERNAL identifier
    pub external_span: Span,
    /// Span of LOCATION identifier
    pub location_kw_span: Span,
    /// Span of IF EXISTS clause (if present)
    pub if_exists_span: Option<Span>,
    /// Span of the location name being dropped
    pub location_name_span: Span,
}

// ─── STORAGE CREDENTIAL (Databricks Unity Catalog) ─────────────────────────────

/// The kind qualifier for a credential: STORAGE, SERVICE, or bare CREDENTIAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    /// `CREATE STORAGE CREDENTIAL ...`
    Storage,
    /// `CREATE SERVICE CREDENTIAL ...`
    Service,
    /// `CREATE CREDENTIAL ...` (no qualifier)
    Bare,
}

/// `CREATE [STORAGE | SERVICE] CREDENTIAL [IF NOT EXISTS] name [provider] [COMMENT '...']`
#[derive(Debug, Clone)]
pub struct AstCreateStorageCredential {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Whether this is STORAGE, SERVICE, or bare CREDENTIAL
    pub credential_kind: CredentialKind,
    /// True when IF NOT EXISTS is specified
    pub if_not_exists: bool,
    /// Span of the credential name identifier
    pub credential_name_span: Span,
    /// Typed provider clause (AWS_IAM_ROLE / AZURE_*  / DATABRICKS_GCP_* /
    /// CLOUDFLARE_API_TOKEN). `None` when the statement omits the
    /// provider clause entirely.
    pub provider: Option<AstStorageCredentialProvider>,
    /// Span of the COMMENT keyword (if present)
    pub comment_keyword_span: Option<Span>,
    /// Span of the comment string literal value (if present)
    pub comment_value_span: Option<Span>,
}

/// Provider clause for `CREATE/ALTER STORAGE CREDENTIAL`. Variants
/// follow the Databricks Unity Catalog SQL reference verbatim. Each
/// variant carries typed `Option<String>` fields for the literal
/// content of its specific arguments — a parameterized value yields
/// `None`, a string-literal value yields the unquoted text. The
/// `all_literal_values` sidecar carries the same content as a flat
/// Vec for content-pattern predicates that don't care which slot
/// holds the suspicious value (CRED-AWS-LEAK / CRED-CONNSTR-LEAK fire
/// on AKIA-prefix or `://user:pass@` patterns regardless of which
/// typed slot they appear in).
#[derive(Debug, Clone)]
pub struct AstStorageCredentialProvider {
    pub variant: AstStorageCredentialProviderVariant,
    /// All string-literal arguments of the provider in source order,
    /// with quotes stripped and `''` escapes folded, each with where it is
    /// written.
    pub all_literal_values: Vec<(String, Span)>,
}

#[derive(Debug, Clone)]
pub enum AstStorageCredentialProviderVariant {
    /// `AWS_IAM_ROLE 'role_arn'`
    AwsIamRole {
        keyword_span: Span,
        role_arn_span: Span,
        role_arn_text: Option<String>,
    },
    /// `AZURE_MANAGED_IDENTITY 'msi_id' [, ACCESS_CONNECTOR_ID 'connector_id']`
    AzureManagedIdentity {
        keyword_span: Span,
        managed_identity_id_span: Span,
        managed_identity_id_text: Option<String>,
        access_connector_id_span: Option<Span>,
        access_connector_id_text: Option<String>,
    },
    /// `AZURE_SERVICE_PRINCIPAL 'directory_id', 'application_id', 'client_secret'`
    AzureServicePrincipal {
        keyword_span: Span,
        directory_id_span: Span,
        directory_id_text: Option<String>,
        application_id_span: Span,
        application_id_text: Option<String>,
        client_secret_span: Span,
        client_secret_text: Option<String>,
    },
    /// `DATABRICKS_GCP_SERVICE_ACCOUNT` (no arguments)
    DatabricksGcpServiceAccount { keyword_span: Span },
    /// `CLOUDFLARE_API_TOKEN 'account_id', 'access_key_id', 'secret_access_key'`
    CloudflareApiToken {
        keyword_span: Span,
        account_id_span: Span,
        account_id_text: Option<String>,
        access_key_id_span: Span,
        access_key_id_text: Option<String>,
        secret_access_key_span: Span,
        secret_access_key_text: Option<String>,
    },
}

// ─── ALTER STORAGE CREDENTIAL (Databricks Unity Catalog) ────────────────────────

/// The action clause of an `ALTER [STORAGE | SERVICE] CREDENTIAL` statement.
#[derive(Debug, Clone)]
pub enum AlterStorageCredentialAction {
    /// `RENAME TO new_name`
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// `[SET] OWNER TO principal`
    OwnerTo {
        set_span: Option<Span>,
        owner_span: Span,
        to_span: Span,
        owner_name_span: Span,
    },
    /// Replace the provider clause: `AWS_IAM_ROLE '...'`,
    /// `AZURE_SERVICE_PRINCIPAL '...', '...', '...'`, etc. `end_span` is
    /// the clause as written, a closing parenthesis included.
    SetProvider {
        end_span: Span,
        provider: AstStorageCredentialProvider,
    },
}

/// `ALTER [STORAGE | SERVICE] CREDENTIAL name { RENAME TO new_name | [SET] OWNER TO principal }`
#[derive(Debug, Clone)]
pub struct AstAlterStorageCredential {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Whether this is STORAGE, SERVICE, or bare CREDENTIAL
    pub credential_kind: CredentialKind,
    /// Span of the credential name being altered
    pub credential_name_span: Span,
    /// The action being performed
    pub action: AlterStorageCredentialAction,
}

// ─── DROP STORAGE CREDENTIAL (Databricks Unity Catalog) ─────────────────────────

/// `DROP [STORAGE | SERVICE] CREDENTIAL [IF EXISTS] name`
#[derive(Debug, Clone)]
pub struct AstDropStorageCredential {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Whether this is STORAGE, SERVICE, or bare CREDENTIAL
    pub credential_kind: CredentialKind,
    /// True when IF EXISTS is specified
    pub if_exists: bool,
    /// Span of the credential name being dropped
    pub credential_name_span: Span,
    /// `FORCE`: dropped whatever depends on it.
    pub force_span: Option<Span>,
}

// ─── CREATE CONNECTION (Databricks Unity Catalog) ───────────────────────────────

/// `CREATE CONNECTION [IF NOT EXISTS] name TYPE type OPTIONS (...) [COMMENT '...']`
///
/// For standards compliance, `SERVER` can be used instead of `CONNECTION`.
#[derive(Debug, Clone)]
pub struct AstCreateConnection {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True when IF NOT EXISTS is specified
    pub if_not_exists: bool,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// Span of the connection name identifier
    pub connection_name_span: Span,
    /// Span covering TYPE and its value (e.g., `TYPE POSTGRESQL`)
    pub type_span: Option<Span>,
    /// Span covering OPTIONS (...) including parens and all key/value pairs
    pub options_span: Option<Span>,
    /// The entries of `OPTIONS (…)`, each a key and its value (`host`,
    /// `port`, `user`, `password`).
    pub options: Vec<AstTableProperty>,
    /// Span of the COMMENT keyword (if present)
    pub comment_keyword_span: Option<Span>,
    /// Span of the comment string literal value (if present)
    pub comment_value_span: Option<Span>,
    /// Span covering the source connection of `AS REPLICA OF
    /// <org>.<account>.<connection>` (Snowflake). `None` for a primary /
    /// non-replica connection.
    pub replica_of_span: Option<Span>,
}

// ─── ALTER CONNECTION (Databricks Unity Catalog + Snowflake) ─────────────────────

/// The action clause of an `ALTER CONNECTION` statement.
#[derive(Debug, Clone)]
pub enum AlterConnectionAction {
    /// `[SET] OWNER TO principal`
    OwnerTo {
        set_span: Option<Span>,
        owner_span: Span,
        to_span: Span,
        owner_name_span: Span,
    },
    /// `RENAME TO new_name`
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// `OPTIONS (...)`: the span of the clause, and each entry of the
    /// list, read as `CREATE CONNECTION`'s are.
    Options {
        options_span: Span,
        options: Vec<AstTableProperty>,
    },
    /// Snowflake `ENABLE FAILOVER TO ACCOUNTS <list>` — opens cross-account
    /// failover for this connection. `failover_span` covers the FAILOVER
    /// keyword; `accounts_span` covers the account list when present.
    EnableFailover {
        failover_span: Span,
        accounts_span: Option<Span>,
    },
    /// Snowflake `DISABLE FAILOVER [TO ACCOUNTS <list>]`.
    DisableFailover {
        failover_span: Span,
        accounts_span: Option<Span>,
    },
    /// Snowflake `PRIMARY` — promote this replica connection to primary.
    Primary { primary_span: Span },
}

/// `ALTER CONNECTION name { [SET] OWNER TO principal | RENAME TO new_name | OPTIONS (...) }`
#[derive(Debug, Clone)]
pub struct AstAlterConnection {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the connection name being altered
    pub connection_name_span: Span,
    /// The action being performed
    pub action: AlterConnectionAction,
}

// ─── DROP CONNECTION (Databricks Unity Catalog) ─────────────────────────────────

/// `DROP CONNECTION [IF EXISTS] name`
#[derive(Debug, Clone)]
pub struct AstDropConnection {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True when IF EXISTS is specified
    pub if_exists: bool,
    /// Span of the connection name being dropped
    pub connection_name_span: Span,
}
