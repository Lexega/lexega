// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! DDL action facts: action, object kind, target, options, and per-alter change records.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use super::catalog::{TaintLabel, ValueExposure};
use super::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use super::key_management::PasswordLiteral;
use super::literal::DataType;
use crate::ir::CreateDisposition;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DdlFacts {
    pub action: DdlAction,
    pub object_kind: ObjectKind,
    /// The object the statement acts on; for a list (`DROP TABLE a, b`),
    /// the first of `targets`.
    pub target: Option<ObjectRef>,
    /// Every object the statement acts on, in the order written: `target`
    /// alone, or each object of a list (`DROP TABLE a, b`, `TRUNCATE a, b`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<ObjectRef>,
    /// The objects the statement changes besides `targets`: the name a
    /// `RENAME TO` gives the object, the object a `SWAP WITH` exchanges it
    /// with, the table an `APPEND FROM` empties.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_changes: Vec<ObjectRef>,
    pub options: DdlOptions,
    /// Present for CREATE / ALTER STAGE and COPY INTO LOCATION statements.
    /// Contains inline credential options and storage properties.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<StageDdlFacts>,
    /// Present for Databricks CREATE / ALTER [STORAGE | SERVICE] CREDENTIAL statements.
    /// Contains the credential provider type and all literal credential values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_credential: Option<StorageCredentialFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP DYNAMIC TABLE statements.
    /// Contains typed properties set at create time and the actions applied by ALTER.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_table: Option<DynamicTableFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP PIPE statements.
    /// Contains CREATE-time settings (AUTO_INGEST, ERROR_INTEGRATION) and ALTER actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipe: Option<PipeFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP TASK statements.
    /// Contains EXECUTE AS mode, overlap policy, body parse status, and ALTER actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP DATABASE statements.
    /// Contains the CREATE origin (FROM SHARE, AS REPLICA OF, etc.) and ALTER actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<DatabaseFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP WAREHOUSE statements.
    /// Contains CREATE-time properties (size, Snowpark optimization, AUTO_SUSPEND,
    /// resource monitor, multi-cluster) and ALTER actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warehouse: Option<WarehouseFacts>,
    /// Present for Snowflake CREATE / DROP STREAM statements.
    /// Contains CREATE-time properties (APPEND_ONLY, INSERT_ONLY).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<StreamFacts>,
    /// Present for CREATE / ALTER / DROP SCHEMA statements.
    /// Contains managed access state, data retention settings, and swap operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<SchemaFacts>,
    /// Present for CREATE / ALTER FUNCTION statements.
    /// Contains body statement kinds (CREATE) and ALTER actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<FunctionFacts>,
    /// Present for CREATE / ALTER / DROP PROCEDURE statements.
    /// Contains body statement kinds (CREATE) and ALTER actions with per-action sub-facts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procedure: Option<ProcedureFacts>,
    /// Present for a T-SQL `CREATE`, `ALTER` or `CREATE OR ALTER TRIGGER`
    /// (kind `create_trigger` / `alter_trigger`) whose body parsed. Carries
    /// the trigger body's facts as `procedure.body` carries a procedure's:
    /// the statement kinds and leaf-statement count of the body and its
    /// dynamic-SQL call sites; `execute_as_mode` the mode its `WITH EXECUTE AS` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_body: Option<ProcedureBodyFacts>,
    /// Present for CREATE / ALTER / DROP TABLE, TRUNCATE, DROP ALL ROW ACCESS
    /// POLICIES and `RENAME TABLE` statements, and for a T-SQL `EXEC sp_rename`
    /// that renames a table. Contains CREATE-time properties and ALTER actions
    /// (column changes, policy attachments, tags).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<TableFacts>,
    /// Present for Databricks CREATE / ALTER / DROP CATALOG statements.
    /// Contains the CREATE-time `foreign` flag and ALTER actions.
    /// DROP cascade vs restrict is indicated by `ddl.options.cascade`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<CatalogFacts>,
    /// Present for Databricks table-maintenance statements: VACUUM, OPTIMIZE,
    /// RESTORE, DESCRIBE HISTORY, `[MSCK] REPAIR TABLE`, `CACHE [LAZY] TABLE`,
    /// UNCACHE TABLE. Contains per-operation structural properties.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_maintenance: Option<TableMaintenanceFacts>,
    /// Present for Databricks CREATE / ALTER / DROP VOLUME statements.
    /// Contains CREATE-time properties and ALTER actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<VolumeFacts>,
    /// Present for Databricks CREATE / ALTER / DROP EXTERNAL LOCATION statements.
    /// Contains CREATE-time properties and ALTER actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_location: Option<ExternalLocationFacts>,
    /// Present for Databricks CREATE / ALTER / DROP CONNECTION statements.
    /// Contains CREATE-time properties and ALTER actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<ConnectionFacts>,
    /// Present for T-SQL / PolyBase CREATE EXTERNAL DATA SOURCE statements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_data_source: Option<ExternalDataSourceFacts>,
    /// Present for SQL/MED CREATE SERVER … FOREIGN DATA WRAPPER statements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreign_server: Option<ForeignServerFacts>,
    /// Present for SQL/MED CREATE USER MAPPING statements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_mapping: Option<UserMappingFacts>,
    /// Present for SQL/MED CREATE FOREIGN TABLE statements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreign_table: Option<ForeignTableFacts>,
    /// Present for SQL/MED IMPORT FOREIGN SCHEMA statements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_foreign_schema: Option<ImportForeignSchemaFacts>,
    /// A Databricks pipeline flow: present for `CREATE FLOW`, `APPLY
    /// CHANGES INTO`, and a `CREATE STREAMING TABLE` with a `FLOW` clause,
    /// whose flow writes the table it creates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<FlowFacts>,
    /// The principal `ALTER <object> … [SET] OWNER TO <principal>` makes the
    /// object's owner: of a catalog, schema, table, view, materialized
    /// view, function, volume, external location, storage credential,
    /// connection or share. Its kind is read as a grantee written the same
    /// way: on Databricks a `user` where the name is an e-mail address, a
    /// `service_principal` where it is an application id, a `group`
    /// otherwise. Absent for any other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_owner: Option<super::identity::PrincipalRef>,
    /// Present for T-SQL SET option statements.
    /// Contains the option name and value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mssql_set_option: Option<MssqlSetOptionFacts>,
    /// Present for T-SQL CREATE LOGIN and CREATE USER statements.
    /// Contains the principal source clause.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mssql_principal: Option<MssqlPrincipalFacts>,
    /// Present for any `CREATE / ALTER { USER | ROLE | LOGIN }`
    /// statement, in every dialect. Carries the principal kind
    /// discriminator and any typed clauses the parser captured
    /// (`password_literal` for Snowflake `PASSWORD = '<lit>'` / PG
    /// `PASSWORD '<lit>'` / MSSQL `WITH PASSWORD = '<lit>'` / MySQL
    /// `IDENTIFIED BY '<lit>'`). Predicates over these typed fields
    /// drive the dialect-neutral credential-leak detectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<PrincipalFacts>,
    /// Present for PostgreSQL ALTER DOMAIN statements.
    /// Contains the typed list of domain actions. DROP DOMAIN … CASCADE is
    /// indicated by `ddl.options.cascade`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<DomainFacts>,
    /// What a `CREATE TYPE` defines: a PostgreSQL base type's settings.
    /// Absent for every other statement, and where none are written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_definition: Option<TypeDefinitionFacts>,
    /// Present for ALTER INDEX statements. Contains the action type (rename, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<IndexFacts>,
    /// Present for PostgreSQL ALTER TRIGGER statements, and for ALTER EVENT
    /// TRIGGER … RENAME TO and OWNER TO.
    /// Contains the action type (rename, etc.). DROP TRIGGER … CASCADE is
    /// indicated by `ddl.options.cascade`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<TriggerFacts>,
    /// Present for PostgreSQL ALTER TABLE … ENABLE/DISABLE TRIGGER and T-SQL
    /// ENABLE/DISABLE TRIGGER … ON … statements. Contains the enable or disable
    /// action. Distinct from `trigger` (ALTER TRIGGER rename/extension actions)
    /// because the two SQL forms have different action vocabularies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_state: Option<TriggerStateFacts>,
    /// Present for `CREATE`, `ALTER` and `DROP STATISTICS` where the
    /// statement names the table or view a statistics object is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statistics: Option<StatisticsFacts>,
    /// Present for a Databricks `CREATE RECIPIENT` or `ALTER RECIPIENT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<RecipientFacts>,
    /// Present for a Databricks `ALTER PROVIDER`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderFacts>,
    /// The files a Databricks `ADD { JAR | FILE | ARCHIVE }` loads into the
    /// session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<LoadedFileFacts>,
    /// Present for a Databricks `CREATE POLICY` or `DROP POLICY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abac_policy: Option<AbacPolicyFacts>,
    /// Present for BigQuery ASSERT statements.
    /// Contains the optional AS description text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bq_assert: Option<BqAssertFacts>,
    /// Present for BigQuery CREATE MODEL statements.
    /// Contains the optional remote connection identifier and query body filter clauses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bq_create_model: Option<BqCreateModelFacts>,
    /// Present for BigQuery EXPORT DATA statements.
    /// Contains the query body filter clauses when the AS body is a plain SELECT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bq_export_data: Option<BqExportDataFacts>,
    /// The key-value pairs and string literals of a statement's options and
    /// storage clauses. Present for BigQuery EXPORT DATA, LOAD DATA and
    /// CREATE / ALTER / EXPORT MODEL (their OPTIONS (…) and WITH
    /// CONNECTION); for CREATE EXTERNAL TABLE in any dialect that writes one
    /// of OPTIONS (…), WITH CONNECTION, LOCATION, IAM_ROLE, STORED AS, a
    /// SQL Server WITH (…) or its DATA_SOURCE (so a Databricks or Redshift
    /// external table's LOCATION literal is here); and for CREATE EXTERNAL
    /// SCHEMA with IAM_ROLE, URI or a DATABASE literal. Absent for an
    /// external table or schema that writes none of these.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bq_options: Option<BqOptionsFacts>,
    /// Present for Amazon Redshift CREATE / ALTER DATASHARE statements.
    /// Carries the cross-account exposure primitives (publicly_accessible,
    /// includenew_set) and the typed list of added/removed objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datashare: Option<DatashareFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP / UNDROP TAG statements.
    /// Carries allowed-value changes, propagation settings, and the
    /// masking policies attached to or detached from the tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<TagFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP FILE FORMAT statements.
    /// Carries the recognized format type (CSV / JSON / PARQUET / …), the
    /// RENAME target, and whether the object is temporary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_format: Option<FileFormatFacts>,
    /// Present for a statement that sets, resets or shows session
    /// parameters: Snowflake `ALTER SESSION { SET | UNSET }`, and `SET` /
    /// `RESET`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_parameter: Option<SessionParameterFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP SHARE statements.
    /// Carries the consumer-account changes — the cross-account exposure
    /// primitives. Object grants flow through the privilege facts instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<ShareFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP SECRET statements.
    /// Carries the secret type, the property names written, and the
    /// API_AUTHENTICATION integration reference. Secret values are
    /// never included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP NETWORK RULE
    /// statements. Carries the rule type, traffic mode, and the network
    /// destinations/origins in VALUE_LIST.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_rule: Option<NetworkRuleFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP RESOURCE MONITOR
    /// statements. Carries the credit-usage triggers and notification
    /// targets that govern compute spend on the warehouses it monitors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_monitor: Option<ResourceMonitorFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP COMPUTE POOL statements.
    /// Carries the instance family, node counts, and auto-resume setting of
    /// the Snowpark Container Services compute capacity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_pool: Option<ComputePoolFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP GIT REPOSITORY statements.
    /// Carries the external origin URL, API integration, and whether a git
    /// credentials secret is referenced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_repository: Option<GitRepositoryFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP IMAGE REPOSITORY statements.
    /// An image repository is an OCI registry that Snowpark Container Services
    /// pull container images from; carries only the ALTER action taken (it has
    /// no governance value-slots — OR REPLACE lives in generic `options`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_repository: Option<ImageRepositoryFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP STREAMLIT statements.
    /// A Streamlit object runs a Python app from a stage; carries whether it
    /// declares EXTERNAL_ACCESS_INTEGRATIONS (network egress) and the ALTER
    /// action taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streamlit: Option<StreamlitFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP SERVICE statements (Snowpark
    /// Container Services). Carries the compute-pool binding, whether the
    /// service declares EXTERNAL_ACCESS_INTEGRATIONS (network egress), and the
    /// ALTER action taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP NOTEBOOK statements. A
    /// notebook runs code from a stage; carries whether it declares
    /// EXTERNAL_ACCESS_INTEGRATIONS (network egress) and the ALTER action taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notebook: Option<NotebookFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP ALERT statements.
    /// Carries the scheduled condition/action clauses and ALTER actions
    /// for an alert — automated SQL run under the owner's role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<AlertFacts>,
    /// Present for Snowflake CREATE / DROP DATA METRIC FUNCTION statements.
    /// A data metric function measures table data; this carries its own
    /// lifecycle (table attachment is on `ddl.table.actions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_metric_function: Option<DataMetricFunctionFacts>,
    /// Present for Snowflake CREATE / DROP REPLICATION GROUP and FAILOVER
    /// GROUP statements. Carries the replicated object types and the
    /// ALLOWED_ACCOUNTS cross-account egress targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_failover_group: Option<ReplicationFailoverGroupFacts>,
    /// Present for `ALTER ACCOUNT SET/UNSET <param>` statements. Carries the
    /// account-level parameter names and values that were changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP SEMANTIC VIEW statements. A
    /// semantic view is a named model over base tables consumed by query and BI
    /// surfaces; carries the base-table access surface and which model blocks it
    /// declares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_view: Option<SemanticViewFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP CORTEX SEARCH SERVICE
    /// statements. A Cortex search service builds an AI search index over a
    /// source query's rows; carries the embedding model and whether a source
    /// query is declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cortex_search_service: Option<CortexSearchServiceFacts>,
    /// Present for Snowflake CREATE / DROP MCP SERVER: an MCP server
    /// Snowflake hosts, with the tools its specification lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<McpServerFacts>,
    /// Present for Snowflake CREATE / DROP EXTERNAL MCP SERVER: a
    /// connection to an MCP server outside Snowflake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_mcp_server: Option<ExternalMcpServerFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP APPLICATION statements
    /// (Native Apps). A consumer-installed application running a provider's
    /// code; carries the install source provenance and debug mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<ApplicationFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP APPLICATION PACKAGE
    /// statements (Native Apps). A provider container that bundles an
    /// application for distribution; carries the distribution scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_package: Option<ApplicationPackageFacts>,
    /// Present for Snowflake CREATE / ALTER / DROP LISTING statements. A listing
    /// exposes a share or application package on the Marketplace or a data
    /// exchange; carries whether it is external (public) and published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listing: Option<ListingFacts>,
    /// Present for Snowflake CREATE / DROP MANAGED ACCOUNT statements. A reader
    /// account consumes shares from outside the organization; carries the
    /// account type (credential values are never carried).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_account: Option<ManagedAccountFacts>,
    /// Present for `SHOW …` metadata statements. Carries the object
    /// class being listed plus the typed `GRANTS` subkind or `IN` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show: Option<ShowFacts>,
    /// Present for T-SQL `CREATE SYNONYM name FOR object`. Carries the
    /// referenced base object and its part count — a four-part referent names
    /// a `server.database.schema.object` on a linked/remote server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synonym: Option<SynonymFacts>,
    /// Present for T-SQL `ALTER SERVER CONFIGURATION SET …`. Carries the
    /// first word of the instance-level configuration area being changed
    /// (`process` for process affinity, `diagnostics` for the diagnostics log,
    /// `buffer` for the buffer-pool extension, `hadr`, `failover`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_configuration: Option<ServerConfigurationFacts>,
    /// Present for MySQL `LOAD DATA … INFILE`. Carries the LOCAL modifier
    /// (client-side vs server-side read), the file path, and any cloud scheme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mysql_load_data: Option<MysqlLoadDataFacts>,
    /// Present for MySQL `CREATE EVENT` / `ALTER EVENT` — a scheduled SQL job.
    /// Carries the schedule kind (one-time vs recurring), the completion-
    /// preserve flag, and the enable state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<EventFacts>,
    /// Present for a statement that defines a trigger: `CREATE TRIGGER`,
    /// T-SQL's `ALTER TRIGGER`, PostgreSQL's `CREATE EVENT TRIGGER`. Carries
    /// the table it is on, when it runs and for which events, and MySQL's
    /// definer (the account the body runs as).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_trigger: Option<CreateTriggerFacts>,
    /// Present for a `DROP TRIGGER` that writes `ON`: what it names, the
    /// table the trigger is on, or the database or the server of a T-SQL
    /// DDL or logon trigger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_trigger: Option<DropTriggerFacts>,
    /// Present for MySQL `CREATE VIEW` with a security-context prelude. Carries
    /// the `DEFINER` account and the `SQL SECURITY { DEFINER | INVOKER }` mode
    /// that together decide whose privileges the view's query runs under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<ViewFacts>,
    /// Present for Snowflake `CREATE EXTERNAL FUNCTION`. Carries the egress
    /// endpoint URL and scheme, the API integration, the SECURE flag, and the
    /// request/response translators — a UDF that sends row data to an external
    /// HTTPS service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_function: Option<ExternalFunctionFacts>,
    /// The class the object made or dropped is an instance of (Snowflake
    /// `CREATE SNOWFLAKE.ML.FORECAST m ( … )`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_of: Option<ObjectRef>,
}

impl DdlFacts {
    /// Facts of `action` on `target`, an object of `object_kind`, with
    /// nothing else known.
    pub(crate) fn bare(
        action: DdlAction,
        object_kind: ObjectKind,
        target: Option<ObjectRef>,
    ) -> Self {
        Self {
            action,
            object_kind,
            target,
            targets: Vec::new(),
            options: DdlOptions::default(),
            stage: None,
            storage_credential: None,
            dynamic_table: None,
            pipe: None,
            task: None,
            database: None,
            warehouse: None,
            stream: None,
            schema: None,
            function: None,
            procedure: None,
            trigger_body: None,
            table: None,
            catalog: None,
            table_maintenance: None,
            volume: None,
            external_location: None,
            connection: None,
            external_data_source: None,
            foreign_server: None,
            user_mapping: None,
            foreign_table: None,
            import_foreign_schema: None,
            flow: None,
            new_owner: None,
            mssql_set_option: None,
            mssql_principal: None,
            principal: None,
            domain: None,
            type_definition: None,
            index: None,
            trigger: None,
            trigger_state: None,
            statistics: None,
            recipient: None,
            provider: None,
            resources: Vec::new(),
            abac_policy: None,
            bq_assert: None,
            bq_create_model: None,
            bq_export_data: None,
            bq_options: None,
            datashare: None,
            tag: None,
            file_format: None,
            session_parameter: None,
            share: None,
            secret: None,
            network_rule: None,
            resource_monitor: None,
            compute_pool: None,
            git_repository: None,
            image_repository: None,
            streamlit: None,
            service: None,
            notebook: None,
            alert: None,
            data_metric_function: None,
            replication_failover_group: None,
            account: None,
            semantic_view: None,
            cortex_search_service: None,
            mcp_server: None,
            external_mcp_server: None,
            application: None,
            application_package: None,
            listing: None,
            managed_account: None,
            show: None,
            synonym: None,
            server_configuration: None,
            mysql_load_data: None,
            event: None,
            create_trigger: None,
            drop_trigger: None,
            view: None,
            external_function: None,
            instance_of: None,
            also_changes: Vec::new(),
        }
    }
}

/// Recognition facts for a `SHOW` metadata statement: which object
/// class is enumerated, plus the typed `GRANTS` subkind and `IN` scope
/// when present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ShowFacts {
    /// The object class being listed, e.g. `TABLES`, `GRANTS`,
    /// `MASKING_POLICIES`. Uncommon classes carry the upper-cased
    /// object phrase verbatim.
    pub object_class: String,
    /// True for `SHOW TERSE …`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub terse: bool,
    /// True for `SHOW … HISTORY`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub history: bool,
    /// Present for `SHOW [FUTURE] GRANTS …`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<ShowGrantsFacts>,
    /// Present when the statement is scoped with `IN <scope>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ShowScopeFacts>,
}

/// The privilege relation enumerated by `SHOW [FUTURE] GRANTS …`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ShowGrantsFacts {
    /// True for `SHOW FUTURE GRANTS …`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub future: bool,
    /// Which side of the grant graph is listed: `CURRENT_USER`, `ON`,
    /// `TO`, `OF`, or `IN`.
    pub relation: String,
    /// True for `SHOW GRANTS ON ACCOUNT`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_account: bool,
    /// The kind named after the relation: the object class for `ON`,
    /// the principal kind (`ROLE`, `USER`, `SHARE`, `DATABASE_ROLE`, …)
    /// for `TO` / `OF`, or the container kind for `IN`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    /// The target, principal, or container name, normalized for matching
    /// (unquoted names are upper-cased; quoted identifiers keep their case),
    /// a part written `IDENTIFIER(…)` read as the name its text writes.
    /// Present when the statement named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The `IN <scope>` filter applied to a `SHOW` statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ShowScopeFacts {
    /// The scope kind: `ACCOUNT`, `DATABASE`, `SCHEMA`, `TABLE`,
    /// `VIEW`, or another keyword verbatim.
    pub kind: String,
    /// The scope name, its parts as written, a part written
    /// `IDENTIFIER(…)` read as the name its text writes. Present when the
    /// statement named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// BigQuery ASSERT statement properties. `description` contains the raw text
/// of the AS clause when present, or is absent when no description was written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BqAssertFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<WrittenText>,
}

/// BigQuery CREATE MODEL statement properties. `remote_connection` holds
/// the connection identifier when a REMOTE WITH CONNECTION clause is present.
/// `body` contains the filter clauses of the AS SELECT body when applicable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BqCreateModelFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_connection: Option<WrittenText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<BqQueryBodyFacts>,
}

/// `EXECUTE IMMEDIATE FROM <file>` properties — running SQL loaded from a
/// stage file. The location and whether it actually executes are the
/// recognition surface; which stages are trusted, and at what severity, is
/// rule policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ExecuteImmediateFromFacts {
    /// Whether the file location is an absolute stage path (`@…`) or a
    /// relative path resolved against the executing file's stage.
    pub location_kind: EifLocationKind,
    /// The file location: the stage path, or the dequoted relative path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<WrittenText>,
    /// Whether the statement runs the loaded SQL. `false` only when
    /// `DRY_RUN = TRUE` (the template is rendered but not executed).
    pub executes: bool,
    /// The `DRY_RUN` value when the clause was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
    /// `USING` template-variable names supplied to the loaded file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub using_keys: Vec<String>,
}

/// Whether the location in `execute_immediate_from` is a stage path or a
/// relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EifLocationKind {
    /// `@[<namespace>.]<stage>/<path>/<file>` absolute stage path.
    StagePath,
    /// Quoted relative path resolved against the executing file's stage.
    RelativePath,
}

/// BigQuery EXPORT DATA statement properties. `body` contains the filter
/// clauses of the AS SELECT body. Absent when the AS body is not a plain SELECT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BqExportDataFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<BqQueryBodyFacts>,
}

/// Filtering clauses of a BigQuery SELECT body. Each field is the raw
/// clause text when present, or absent when the clause was not written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BqQueryBodyFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub where_clause: Option<WrittenText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub having_clause: Option<WrittenText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualify_clause: Option<WrittenText>,
}

/// Credential-bearing OPTIONS or WITH CONNECTION content from BigQuery DDL statements.
/// Shared across EXPORT DATA, LOAD DATA, CREATE/ALTER/EXPORT MODEL, and
/// BQ-style CREATE EXTERNAL TABLE statements.
///
/// `options` — the options written, for rules that predicate on specific option names.
/// `all_literal_values` — every string literal from the options span, regardless of
/// which key it belongs to, for content-pattern rules (e.g. matching connection strings
/// or API keys by value).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BqOptionsFacts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<SettingFacts>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_literal_values: Vec<BqLiteralValue>,
}

/// One entry from the `all_literal_values` list. Wraps the literal text
/// in a `value` field so rules can match against it. Also carries a
/// `cloud_scheme` classification when the literal's URI scheme is
/// recognized (`s3://`, `gs://`, `gcs://`, `azure://`, `abfss://`, `abfs://`,
/// `wasbs://`, `wasb://`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "BigQueryLiteralValue"))]
pub struct BqLiteralValue {
    pub value: WrittenText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_scheme: Option<CloudVendor>,
    /// The password of each URL the literal writes with user information
    /// (`mysql://user:password@host/db`),
    /// decoded. Empty when it writes none, or when the engine rendered the
    /// password from a template or substituted it for a deploy variable.
    /// Masked in every report; a custom rule message that interpolates it
    /// shows it unmasked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_password_literals: Vec<PasswordLiteral>,
}

/// Cloud provider classification derived from URI scheme or credential type.
/// Used in `cloud_scheme` fields across credential and options facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CloudVendor {
    /// AWS — `s3://` URIs, IAM-role credentials, Cloudflare R2 (S3-compatible).
    Aws,
    /// Google Cloud — `gs://` / `gcs://` URIs, GCP service-account credentials.
    GoogleCloud,
    /// Microsoft Azure — `azure://`, `abfss://`, `abfs://`, `wasbs://` and `wasb://` URIs
    /// (Azure Data Lake Storage and Blob Storage), Azure Managed Identity / Service Principal
    /// credentials.
    Azure,
}

impl StorageCredentialProviderVariantFacts {
    /// Returns the cloud vendor for this credential provider, or `None` for
    /// providers that don't map to a single vendor (Cloudflare, Unparsed).
    pub fn cloud_vendor(&self) -> Option<CloudVendor> {
        match self {
            Self::AwsIamRole { .. } => Some(CloudVendor::Aws),
            Self::AzureManagedIdentity { .. } | Self::AzureServicePrincipal { .. } => {
                Some(CloudVendor::Azure)
            }
            Self::DatabricksGcpServiceAccount => Some(CloudVendor::GoogleCloud),
            Self::CloudflareApiToken { .. } => None,
        }
    }
}

/// T-SQL SET option statement properties.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MssqlSetOptionFacts {
    pub option_kind: MssqlSetOptionKind,
    pub value: MssqlSetOptionValue,
    /// For `SET TRANSACTION ISOLATION LEVEL <level>`: the transaction
    /// isolation level requested. `None` for every other SET option.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_level: Option<MssqlIsolationLevel>,
}

/// The transaction isolation level in `SET TRANSACTION ISOLATION LEVEL <level>`.
/// `read_uncommitted` permits dirty reads; `serializable` is the strictest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MssqlIsolationLevel {
    /// `READ UNCOMMITTED` — permits dirty reads (reads of uncommitted data).
    ReadUncommitted,
    /// `READ COMMITTED` — the default; reads only committed data.
    ReadCommitted,
    /// `REPEATABLE READ` — holds shared locks to the end of the transaction.
    RepeatableRead,
    /// `SNAPSHOT` — row-versioning isolation.
    Snapshot,
    /// `SERIALIZABLE` — the strictest; full range locking.
    Serializable,
}

/// The SET option name from a T-SQL SET statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "MsSqlSetOptionType"))]
pub enum MssqlSetOptionKind {
    /// `SET IDENTITY_INSERT <table> ON|OFF`.
    IdentityInsert,
    /// `SET NOCOUNT ON|OFF`.
    NoCount,
    /// `SET XACT_ABORT ON|OFF`.
    XactAbort,
    /// `SET ANSI_NULLS ON|OFF`.
    AnsiNulls,
    /// `SET QUOTED_IDENTIFIER ON|OFF`.
    QuotedIdentifier,
    /// `SET ARITHABORT ON|OFF`.
    ArithAbort,
    /// `SET CONCAT_NULL_YIELDS_NULL ON|OFF`.
    ConcatNullYieldsNull,
    /// `SET LOCK_TIMEOUT <ms>`.
    LockTimeout,
    /// `SET DEADLOCK_PRIORITY <value>`.
    DeadlockPriority,
    /// `SET ROWCOUNT <n>`.
    RowCount,
    /// `SET TRANSACTION ISOLATION LEVEL <level>`.
    TransactionIsolationLevel,
    /// Any other SET option not listed above.
    Other,
}

/// The value supplied to a T-SQL SET option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "MsSqlSetOptionValue"))]
pub enum MssqlSetOptionValue {
    /// `ON`.
    On,
    /// `OFF`.
    Off,
    /// Numeric literal (e.g., `LOCK_TIMEOUT 30000`).
    NumericLiteral,
    /// Identifier value (e.g., `DEADLOCK_PRIORITY HIGH`).
    Identifier,
    /// No / unrecognized value.
    Unparsed,
}

/// T-SQL CREATE LOGIN / CREATE USER statement properties.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MssqlPrincipalFacts {
    pub source: MssqlPrincipalSource,
}

/// Dialect-neutral `CREATE / ALTER { USER | ROLE | LOGIN }` typed
/// properties.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct PrincipalFacts {
    /// Which kind of principal this statement targets.
    pub kind: PrincipalKindFacts,
    /// Inner content of a `PASSWORD = '<lit>'` / `IDENTIFIED [WITH plugin] BY '<lit>'`
    /// clause (no surrounding quotes). Omitted when no password clause
    /// is present. Masked in the facts copies attached to reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_literal: Option<String>,
    /// The statement writes a clause that sets the password — Snowflake
    /// `PASSWORD = …`, T-SQL `WITH PASSWORD = …`, PostgreSQL and Redshift
    /// `[ENCRYPTED] PASSWORD '…'`, MySQL `IDENTIFIED [WITH plugin] BY '…'`
    /// or `IDENTIFIED BY RANDOM PASSWORD` — whatever the value is (a
    /// literal, a reference, a dummy, a bind placeholder `?` whose value
    /// the statement does not hold). `PASSWORD NULL`, `PASSWORD POLICY`,
    /// `UNSET PASSWORD` and MySQL `IDENTIFIED WITH plugin [AS 'hash']` do
    /// not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub password_set: bool,
    /// MySQL `'user'@'host'` host literal (no surrounding quotes).
    /// Omitted for non-MySQL or unqualified forms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mysql_host: Option<WrittenText>,
    /// SQL Server `SERVER ROLE` (vs database `ROLE`). Always present
    /// so rules can predicate on either value.
    #[serde(default)]
    pub server_scope: bool,
    /// SQL Server `ADD MEMBER <p>` / `DROP MEMBER <p>` membership
    /// clause on `ALTER [SERVER] ROLE`. Omitted when not present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<PrincipalMembershipFacts>,
    /// SQL Server `ENABLE` / `DISABLE` action (`ALTER LOGIN sa
    /// DISABLE`). Omitted when not present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled_state: Option<PrincipalEnabledStateFacts>,
    /// PostgreSQL `CREATE/ALTER ROLE` capability keywords (`SUPERUSER`,
    /// `LOGIN`, `BYPASSRLS`, their `NO…` negations, …), in source order.
    /// Empty for forms that carry none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_attributes: Vec<RoleAttributeFacts>,
    /// Snowflake `CREATE/ALTER USER` governance object-properties
    /// (`DEFAULT_ROLE`, `TYPE`, `MINS_TO_BYPASS_MFA`, …). Omitted when no
    /// recognized Snowflake user property is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snowflake_user: Option<SnowflakeUserFacts>,
    /// SQL Server `CREATE/ALTER LOGIN` password-policy options
    /// (`CHECK_POLICY`, `CHECK_EXPIRATION`). Omitted when neither
    /// option is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mssql_login: Option<MssqlLoginFacts>,
}

/// SQL Server `CREATE/ALTER LOGIN` password-policy options, as written
/// in the statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MssqlLoginFacts {
    /// `CHECK_POLICY = { ON | OFF }` — whether Windows password policy
    /// (complexity and lockout rules) is enforced for the login.
    /// `false` means the login is exempt from password policy. Absent
    /// when the option is not written or its value is not `ON`/`OFF`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_policy: Option<bool>,
    /// `CHECK_EXPIRATION = { ON | OFF }` — whether password expiration
    /// is enforced for the login. `false` means the password never
    /// expires. Absent when the option is not written or its value is
    /// not `ON`/`OFF`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_expiration: Option<bool>,
}

/// Snowflake `CREATE/ALTER USER` governance-bearing object properties.
/// Pure recognition of the value *as written*; the danger verdict
/// (which default role is privileged, which `TYPE` is deprecated, what
/// MFA-bypass window is too long) is YAML data, never baked here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SnowflakeUserFacts {
    /// `DEFAULT_ROLE = <role>` — the primary role active on login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_role: Option<IdentName>,
    /// `DEFAULT_SECONDARY_ROLES = ('ALL')` / `()` — secondary-role scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_secondary_roles: Option<SecondaryRolesModeFacts>,
    /// `MUST_CHANGE_PASSWORD = { TRUE | FALSE }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub must_change_password: Option<bool>,
    /// `DISABLED = { TRUE | FALSE }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// `TYPE = { PERSON | SERVICE | LEGACY_SERVICE }` — the user class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_type: Option<IdentName>,
    /// `MINS_TO_BYPASS_MFA = <n>` — minutes the user may bypass MFA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mins_to_bypass_mfa: Option<u64>,
    /// `DAYS_TO_EXPIRY = <n>` — days until the user status expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_to_expiry: Option<u64>,
    /// `MINS_TO_UNLOCK = <n>` — minutes until a temporary lock clears.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mins_to_unlock: Option<u64>,
    /// `RSA_PUBLIC_KEY = '<key>'` present — key-pair authentication
    /// configured. Presence only; the public key value is not captured.
    #[serde(default, skip_serializing_if = "is_false")]
    pub rsa_public_key_set: bool,
    /// `RSA_PUBLIC_KEY_2 = '<key>'` present — second (rotation) key.
    #[serde(default, skip_serializing_if = "is_false")]
    pub rsa_public_key_2_set: bool,
    /// `NETWORK_POLICY = <name>` — the network policy bound to the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<IdentName>,
    /// `UNSET NETWORK_POLICY` — the user's network policy is removed, so
    /// the account's policy (if any) is all that restricts the user's
    /// source addresses.
    #[serde(default, skip_serializing_if = "is_false")]
    pub network_policy_unset: bool,
}

/// Snowflake `DEFAULT_SECONDARY_ROLES` scope: `('ALL')` activates every
/// granted role; `()` activates none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SecondaryRolesModeFacts {
    All,
    None,
}

/// One recognized PostgreSQL role capability keyword on `CREATE/ALTER
/// ROLE`. `negated` is the `NO…` form (`NOSUPERUSER`, `NOLOGIN`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct RoleAttributeFacts {
    pub kind: RoleAttributeKindFacts,
    #[serde(default)]
    pub negated: bool,
}

/// Which PostgreSQL role capability an entry of `ddl.principal.role_attributes`
/// names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RoleAttributeKindFacts {
    /// `SUPERUSER` — bypasses all permission checks.
    Superuser,
    /// `CREATEDB` — may create databases.
    CreateDb,
    /// `CREATEROLE` — may create, alter, and drop other roles.
    CreateRole,
    /// `LOGIN` — the role may log in (is a user).
    Login,
    /// `INHERIT` — automatically inherits privileges of granted roles.
    Inherit,
    /// `REPLICATION` — may initiate streaming replication / manage slots.
    Replication,
    /// `BYPASSRLS` — bypasses row-level security policies.
    BypassRls,
}

/// A role-membership change carried on `ALTER [SERVER] ROLE`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct PrincipalMembershipFacts {
    /// Whether the member is added or removed.
    pub action: PrincipalMembershipAction,
    /// The member principal.
    pub member: IdentName,
}

/// Membership-change direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PrincipalMembershipAction {
    AddMember,
    DropMember,
}

/// `ENABLE` / `DISABLE` action on a login or user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PrincipalEnabledStateFacts {
    Enable,
    Disable,
}

/// Dialect-neutral discriminator: USER / ROLE / LOGIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKindFacts {
    User,
    Role,
    Login,
    /// Redshift permission `GROUP` — serializes to `group` for YAML
    /// predicates (`ddl.principal.kind: group`).
    Group,
    /// SQL Server `APPLICATION ROLE` — serializes to `application_role`.
    ApplicationRole,
    /// Snowflake `DATABASE ROLE` — serializes to `database_role`. A role
    /// scoped to one database; predicates match `ddl.principal.kind:
    /// database_role`.
    DatabaseRole,
}

/// SQL Server audit-object lifecycle properties (`CREATE / ALTER /
/// DROP { SERVER AUDIT [SPECIFICATION] | DATABASE AUDIT SPECIFICATION }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct AuditFacts {
    /// Which audit object the statement targets.
    pub scope: AuditScope,
    /// The audit / specification name.
    pub name: IdentName,
    /// `STATE = { ON | OFF }` when spelled in the statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<DatabaseSwitchValue>,
}

/// Which audit object an audit DDL statement targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AuditScope {
    /// `SERVER AUDIT <name>` — the audit destination object.
    ServerAudit,
    /// `SERVER AUDIT SPECIFICATION <name>`.
    ServerAuditSpecification,
    /// `DATABASE AUDIT SPECIFICATION <name>`.
    DatabaseAuditSpecification,
}

/// SQL Server security-object lifecycle properties (`CREATE / ALTER /
/// DROP { MASTER KEY | SYMMETRIC KEY | ASYMMETRIC KEY | CERTIFICATE |
/// [DATABASE SCOPED] CREDENTIAL }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SecurityObjectFacts {
    /// Which security object the statement targets.
    pub kind: SecurityObjectKind,
    /// Object name. Omitted for `MASTER KEY` (the database has one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<IdentName>,
    /// `DATABASE SCOPED CREDENTIAL` (vs server-level `CREDENTIAL`).
    #[serde(default)]
    pub database_scoped: bool,
    /// Inner content of an `ENCRYPTION/DECRYPTION BY PASSWORD = '<lit>'`
    /// clause. Omitted when no password literal is present. Masked in
    /// the facts copies attached to reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_literal: Option<String>,
    /// Inner content of a `SECRET = '<lit>'` clause. Omitted when no
    /// secret literal is present. Masked in the facts copies attached
    /// to reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_literal: Option<String>,
}

/// Which security object a security-object DDL statement targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SecurityObjectKind {
    /// `MASTER KEY` — the database master key.
    MasterKey,
    /// `DATABASE ENCRYPTION KEY` — the key of the database's transparent
    /// data encryption.
    DatabaseEncryptionKey,
    /// `SYMMETRIC KEY <name>`.
    SymmetricKey,
    /// `ASYMMETRIC KEY <name>`.
    AsymmetricKey,
    /// `CERTIFICATE <name>`.
    Certificate,
    /// `[DATABASE SCOPED] CREDENTIAL <name>`.
    Credential,
}

/// An execution-context switch to another principal: T-SQL's `EXECUTE AS
/// { LOGIN | USER } = '<principal>'` statement (kind `mssql_execute_as`),
/// the `AS { LOGIN | USER } = '<principal>'` of a dynamic `EXEC (…)`, whose
/// text runs as that principal (kind `mssql_exec`), and `SETUSER` (kind
/// `mssql_setuser`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ImpersonationFacts {
    /// Whether the impersonated principal is a server login or a
    /// database user.
    pub principal_kind: ImpersonationPrincipalKind,
    /// The impersonated principal. For a literal principal this is the
    /// quoted name's inner content; for a variable it is the variable
    /// text (`@p`).
    pub principal: IdentName,
    /// `WITH NO REVERT` present — the context switch cannot be undone
    /// for the rest of the session.
    #[serde(default)]
    pub no_revert: bool,
}

/// Which principal class an `EXECUTE AS` statement impersonates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ImpersonationPrincipalKind {
    /// `EXECUTE AS LOGIN = …` — server-level context switch.
    Login,
    /// `EXECUTE AS USER = …` — database-level context switch.
    User,
}

/// T-SQL `EXEC[UTE]` statement typed properties. Populated for every
/// `EXEC` (procedure call OR dynamic-SQL form) so consumers can match
/// the called procedure name (e.g., `xp_cmdshell`, `sp_configure`)
/// and its argument text. All fields are lowercased for
/// case-insensitive matching.
///
/// Co-exists with `StatementFacts::dynamic_sql_calls`: the latter
/// captures the dynamic-SQL injection-vector axes (argument shape,
/// parameterization) for `EXEC(@sql)` and `EXEC sp_executesql`; this
/// struct captures the proc-call identity surface needed for
/// "is this calling xp_cmdshell?" matching.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MssqlExecFacts {
    /// Lowercased base procedure name from the `EXEC <name>` form, with
    /// any database/schema qualifiers and quoting stripped: `EXEC
    /// master.dbo.xp_cmdshell` and `EXEC [xp_cmdshell]` both yield
    /// `xp_cmdshell`. `None` for the bare dynamic-SQL form `EXEC(@sql)`.
    /// For `EXEC @proc`, the procedure the variable holds: one record for
    /// each it may hold, and one with the variable's own name where it may
    /// hold one that is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procedure_name: Option<String>,
    /// Lowercased text of the argument span (everything after the
    /// procedure name up to the statement end, or the parenthesised
    /// expression for `EXEC(@sql)`). `None` if there are no arguments.
    /// Retained for coarse text matching; structural predicates should
    /// prefer the typed [`Self::args`] list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_text: Option<super::identity::WrittenText>,
    /// Typed projection of the call arguments, in source order. Each
    /// entry carries the (optional) named-parameter name and the shape
    /// of the value, so rules can predicate structurally on "argument
    /// `@rmtpassword` is a string literal" or "argument `@subsystem`
    /// has literal value `cmdexec`" instead of scanning [`Self::args_text`].
    /// Empty for the bare dynamic-SQL form `EXEC(@sql)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<CallArgumentFacts>,
}

/// What a declaration declares: the variables a `DECLARE` makes, or the
/// cursor a cursor declaration declares.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DeclareFacts {
    /// Each variable, in the order written. Empty for a cursor declaration.
    pub variables: Vec<DeclaredVariableFacts>,
    /// The cursor a cursor declaration declares: `DECLARE c CURSOR … FOR
    /// query`, T-SQL's `SET @c = CURSOR … FOR query`, Snowflake's `LET c
    /// CURSOR FOR query`. What the cursor reads is the statement's `query`.
    /// Omitted for any other declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<CursorFacts>,
}

/// The cursor a cursor declaration declares.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CursorFacts {
    /// The cursor's name (`c`), or the name of the cursor variable that
    /// holds it (`@c`).
    pub name: super::identity::IdentName,
    /// What `name` names: the cursor itself (`name`), or a cursor variable
    /// the statement assigns it to (`variable`, T-SQL's `SET @c = CURSOR`).
    pub held_by: CursorHolder,
    /// Each option written, in order: `local`, `global`, `scroll`,
    /// `fast_forward`, `read_only`, PostgreSQL's `with_hold`, …. Omitted
    /// where none is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<CursorOption>,
    /// What a positioned `UPDATE` or `DELETE` through the cursor may change,
    /// where the declaration says, after its query: `FOR READ ONLY`, or
    /// `FOR UPDATE [OF column, …]`. Omitted where it does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updatability: Option<CursorUpdatability>,
}

/// What the name a cursor declaration writes names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CursorHolder {
    /// The cursor itself.
    Name,
    /// A cursor variable the statement assigns the cursor to.
    Variable,
}

/// An option of a cursor declaration, as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CursorOption {
    /// `INSENSITIVE`: the cursor reads a copy of the rows.
    Insensitive,
    /// PostgreSQL `ASENSITIVE`.
    Asensitive,
    /// PostgreSQL `BINARY`: rows are returned in binary form.
    Binary,
    /// `SCROLL`: the cursor fetches in any direction.
    Scroll,
    /// PostgreSQL `NO SCROLL`.
    NoScroll,
    /// T-SQL `LOCAL`: the cursor is known only in its batch, procedure or
    /// trigger.
    Local,
    /// T-SQL `GLOBAL`: the cursor is known to every batch and procedure of
    /// the connection.
    Global,
    /// T-SQL `FORWARD_ONLY`.
    ForwardOnly,
    /// T-SQL `STATIC`: the cursor reads a copy of the rows in `tempdb`.
    Static,
    /// T-SQL `KEYSET`.
    Keyset,
    /// T-SQL `DYNAMIC`.
    Dynamic,
    /// T-SQL `FAST_FORWARD`: forward-only and read-only.
    FastForward,
    /// T-SQL `READ_ONLY`: no positioned update through the cursor.
    ReadOnly,
    /// T-SQL `SCROLL_LOCKS`: rows are locked as they are read.
    ScrollLocks,
    /// T-SQL `OPTIMISTIC`.
    Optimistic,
    /// T-SQL `TYPE_WARNING`.
    TypeWarning,
    /// PostgreSQL `WITH HOLD`: the cursor outlives its transaction.
    WithHold,
    /// PostgreSQL `WITHOUT HOLD`.
    WithoutHold,
}

/// What a positioned `UPDATE` or `DELETE` through a cursor may change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CursorUpdatability {
    /// `read_only` (`FOR READ ONLY`) or `update` (`FOR UPDATE`).
    pub kind: CursorUpdatabilityKind,
    /// The columns `FOR UPDATE OF` lists. Omitted where it lists none: every
    /// column may change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<super::identity::IdentName>,
}

/// Whether a cursor's clause after its query allows positioned updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CursorUpdatabilityKind {
    /// `FOR READ ONLY`: none.
    ReadOnly,
    /// `FOR UPDATE [OF column, …]`.
    Update,
}

/// One variable a `DECLARE` makes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DeclaredVariableFacts {
    /// The variable's name (`@sql`, `v_count`).
    pub name: super::identity::IdentName,
    /// Its type as written, T-SQL's `AS` with it (`NVARCHAR(MAX)`,
    /// `TABLE` for a table variable). Omitted where none is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_type: Option<String>,
    /// The shape of its default. Omitted where it has none, and for a name
    /// declared with others after the first, which holds their default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<ValueKind>,
}

/// The arguments a statement passes to the routine it calls: `CALL p(…)`,
/// T-SQL `EXEC p …`. The routine is the statement's `ddl.target`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CallFacts {
    /// Each argument, in the order written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<CallArgumentFacts>,
}

/// One argument a statement passes to the routine it calls (`CALL p(…)`,
/// T-SQL `EXEC p …`): its name where written by name, its position, and
/// the shape of its value. Which names and values are dangerous is rule
/// policy.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CallArgumentFacts {
    /// The parameter name it is written to, lowercased, a leading `@`
    /// stripped (`rmtpassword` from `@rmtpassword = …`, `days` from
    /// `days => 30`). `None` for a positional argument.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The parameter it is given to, lowercased: for a routine the dialect
    /// documents (SQL Server's system procedures, such as `sp_add_jobstep`
    /// and `sp_update_jobstep`), the documented parameter it is written to
    /// or, positional, the one at its place (`subsystem` from the fifth
    /// argument of `EXEC sp_add_jobstep NULL, N'j', 1, N's', N'CmdExec'`);
    /// for another routine, `name`. `None` for a positional argument of
    /// another routine, and where the call fits none of the routine's
    /// documented forms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    /// Zero-based position of the argument in the call's argument list,
    /// named arguments included.
    pub position: u32,
    /// Shape of the argument value.
    pub value_kind: ValueKind,
    /// For a string-literal value, its decoded inner text lowercased
    /// (`cmdexec` from `N'CmdExec'`); `None` for non-string values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_literal: Option<super::identity::WrittenText>,
    /// For a numeric-literal value (`1` in `@configvalue = 1`, `-1`,
    /// `3.5`, `3e0`), the number, a whole number written as an integer;
    /// `None` for any other value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_number: Option<f64>,
    /// Where the routine runs the argument as an operating-system command
    /// (`xp_cmdshell`'s, a CmdExec job step's), each password it writes after
    /// the `-P` of `sqlcmd`, `bcp`, `osql` or `isql`, in the argument itself or
    /// in a variable it is built from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_password_literals: Vec<super::key_management::PasswordLiteral>,
    /// Where the source writes the value.
    #[serde(skip, default = "super::identity::TextOrigin::printed")]
    pub(crate) value_origin: super::identity::TextOrigin,
}

/// An argument as it serializes: its number left out where a report prints
/// it and the number is a secret (`super::secrets::masked_in_print`).
impl Serialize for CallArgumentFacts {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let number = self
            .value_number
            .filter(|number| !self.value_origin.masked_in_print(&number.to_string()));
        let mut out = serializer.serialize_struct("CallArgumentFacts", 7)?;
        match &self.name {
            Some(name) => out.serialize_field("name", name)?,
            None => out.skip_field("name")?,
        }
        match &self.parameter {
            Some(parameter) => out.serialize_field("parameter", parameter)?,
            None => out.skip_field("parameter")?,
        }
        out.serialize_field("position", &self.position)?;
        out.serialize_field("value_kind", &self.value_kind)?;
        match &self.value_literal {
            Some(literal) => out.serialize_field("value_literal", literal)?,
            None => out.skip_field("value_literal")?,
        }
        // A whole number within the range an `f64` holds exactly is written
        // as an integer, so `value_number: 1` reads `1.0` as `1`.
        const EXACT: f64 = 9_007_199_254_740_992.0;
        match number {
            Some(number) if number.fract() == 0.0 && number.abs() <= EXACT => {
                out.serialize_field("value_number", &(number as i64))?
            }
            Some(number) => out.serialize_field("value_number", &number)?,
            None => out.skip_field("value_number")?,
        }
        match self.command_password_literals.is_empty() {
            true => out.skip_field("command_password_literals")?,
            false => {
                out.serialize_field("command_password_literals", &self.command_password_literals)?
            }
        }
        out.end()
    }
}

/// The shape of a value a statement passes or assigns: an argument's, a
/// declared variable's default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// A string literal (`'x'`, `N'x'`), or several the dialect joins into one
    /// (MySQL `'a' 'b'`).
    StringLiteral,
    /// A numeric literal.
    Number,
    /// The `NULL` literal.
    Null,
    /// A variable / identifier reference (`@var`, `:v`, `$v`, a bare name).
    Variable,
    /// Any other expression (function call, arithmetic, templated string).
    Other,
}

/// How the principal was created — the source clause from CREATE LOGIN or CREATE USER.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "MsSqlPrincipalSource"))]
pub enum MssqlPrincipalSource {
    /// `FROM EXTERNAL PROVIDER` — Microsoft Entra ID / Azure AD.
    FromExternalProvider,
    /// `WITH PASSWORD = '...'`.
    WithPassword,
    /// `FROM CERTIFICATE name`.
    FromCertificate,
    /// `FROM ASYMMETRIC KEY name`.
    FromAsymmetricKey,
    /// `FROM WINDOWS [WITH ...]`.
    FromWindows,
    /// `FOR LOGIN name` (CREATE USER).
    ForLogin,
    /// `WITHOUT LOGIN` (CREATE USER).
    WithoutLogin,
    /// No source clause present or unrecognized form.
    Unparsed,
}

/// Databricks CREATE / ALTER [STORAGE | SERVICE] CREDENTIAL statement properties.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StorageCredentialFacts {
    pub action: StorageCredentialChangeKind,
    pub credential_kind: StorageCredentialKindFacts,
    pub if_not_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<StorageCredentialProviderFacts>,
    /// ALTER actions in source order. Empty for CREATE.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<StorageCredentialAlterAction>,
    /// `CREATE STORAGE CREDENTIAL ... COMMENT '<text>'` — unquoted
    /// literal text. Omitted when no COMMENT clause is present (and on
    /// ALTER/DROP, which don't carry a COMMENT clause). Surfaced so
    /// downstream rules can flag URLs with embedded credentials placed
    /// in the metadata comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<WrittenText>,
    /// The password of each URL the comment writes with user information
    /// (`https://user:password@host`),
    /// decoded. Empty when it writes none, or when the engine rendered the
    /// password from a template or substituted it for a deploy variable.
    /// Masked in every report; a custom rule message that interpolates it
    /// shows it unmasked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comment_url_password_literals: Vec<PasswordLiteral>,
}

/// Actions an `ALTER STORAGE CREDENTIAL` statement can apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageCredentialAlterAction {
    /// `ALTER … CREDENTIAL <name> RENAME TO <new_name>`.
    RenameTo,
    /// `ALTER … CREDENTIAL <name> OWNER TO <principal>`.
    OwnerTo,
    /// `ALTER … CREDENTIAL <name> <provider-clause>`.
    SetProvider,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "StorageCredentialChangeType"))]
pub enum StorageCredentialChangeKind {
    Create,
    Alter,
    Drop,
}

/// `STORAGE CREDENTIAL` vs `SERVICE CREDENTIAL` vs bare `CREDENTIAL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "StorageCredentialKind"))]
pub enum StorageCredentialKindFacts {
    Storage,
    Service,
    Bare,
}

/// The credential provider for a Databricks Unity Catalog storage or
/// service credential. `variant` carries per-provider fields;
/// `all_literal_values` carries every string literal from the provider
/// clause (in source order) for content-pattern matching that doesn't
/// depend on which field holds the value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StorageCredentialProviderFacts {
    pub variant: StorageCredentialProviderVariantFacts,
    pub all_literal_values: Vec<StorageCredentialLiteral>,
    /// The password of each URL a literal of the provider clause writes
    /// with user information (`https://user:password@host`),
    /// decoded. Empty when it writes none, or when the engine rendered the
    /// password from a template or substituted it for a deploy variable.
    /// Masked in every report; a custom rule message that interpolates it
    /// shows it unmasked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_password_literals: Vec<PasswordLiteral>,
}

/// One literal value from a credential provider clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StorageCredentialLiteral {
    /// Literal from a storage-credential statement body — credential
    /// material by nature; masked in the facts copies attached to
    /// reports.
    pub value: WrittenText,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageCredentialProviderVariantFacts {
    AwsIamRole {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role_arn: Option<WrittenText>,
    },
    AzureManagedIdentity {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        managed_identity_id: Option<WrittenText>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_connector_id: Option<WrittenText>,
    },
    AzureServicePrincipal {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        directory_id: Option<WrittenText>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        application_id: Option<WrittenText>,
        // Masked in the facts copies attached to reports.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_secret: Option<WrittenText>,
    },
    DatabricksGcpServiceAccount,
    CloudflareApiToken {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_id: Option<WrittenText>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_key_id: Option<WrittenText>,
        // Masked in the facts copies attached to reports.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_access_key: Option<WrittenText>,
    },
}

/// A column unloaded by `COPY INTO <location>`, with the classification
/// tags it carries and how its value is exposed. Used to flag classified
/// data leaving the warehouse.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ExportedColumn {
    /// The column's output name.
    pub name: String,
    /// Classification tags the column carries (PII, PHI, …). Empty when the
    /// column is unclassified.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taint_labels: Vec<TaintLabel>,
    /// How the column's value is exposed at the egress point — `value`
    /// (raw), `digest` (hashed), `cardinality`, or `derived`.
    #[serde(default)]
    pub value_exposure: ValueExposure,
}

/// CREATE / ALTER STAGE and COPY INTO LOCATION statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StageDdlFacts {
    /// Credential options from `CREDENTIALS=(...)`, or from a Databricks
    /// `COPY INTO`'s temporary credentials, `WITH (CREDENTIAL (AWS_ACCESS_KEY
    /// = '…', AWS_SECRET_KEY = '…', AWS_SESSION_TOKEN = '…'))` or
    /// `(AZURE_SAS_TOKEN = '…')`; and the `MASTER_KEY` of a `COPY INTO`'s or
    /// an `ALTER STAGE`'s `ENCRYPTION` clause. Empty when none is written: a
    /// `STORAGE_INTEGRATION`, or a credential named instead, is no entry.
    pub credentials: Vec<SettingFacts>,
    /// The URL the statement writes as a string literal, quotes stripped:
    /// a stage's `URL = '…'` (`CREATE STAGE`, `ALTER STAGE … SET URL =
    /// '…'`), or the external location a `COPY` loads from or unloads to
    /// (`COPY INTO t FROM 's3://…'`, `COPY INTO 's3://…' FROM t`, Redshift
    /// `COPY t FROM 's3://…'` and `UNLOAD (…) TO 's3://…'`). Omitted where
    /// the statement writes none as a string literal, as for a `COPY` from
    /// a named stage (`@stage`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_literal: Option<super::identity::WrittenText>,
    /// The named stage a load reads its files from (`COPY INTO t FROM
    /// @stage/path`). Omitted for a load from a URL, a query, the user's
    /// stage (`@~`) or a table's (`@%t`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_stage: Option<ObjectRef>,
    /// The password of the URL [`Self::url_literal`] writes with user
    /// information (`s3://user:password@bucket/path`),
    /// decoded. Empty when it writes none, or when the engine rendered the
    /// password from a template or substituted it for a deploy variable.
    /// Masked in every report; a custom rule message that interpolates it
    /// shows it unmasked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_password_literals: Vec<PasswordLiteral>,
    /// True when the statement sets `ENCRYPTION = (TYPE = 'NONE')`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub encryption_disabled: bool,
    /// True when the statement enables encryption with a non-`NONE` type.
    #[serde(default, skip_serializing_if = "is_false")]
    pub encryption_enabled: bool,
    /// True when an `ALTER STAGE … SET TAG …` action is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub set_tag: bool,
    /// True when an `ALTER STAGE … UNSET TAG …` action is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unset_tag: bool,
    /// True when an `ALTER STAGE … SET STORAGE_INTEGRATION = …` action is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub set_storage_integration: bool,
    /// True for `COPY INTO <location> FROM <source>` whose source has no WHERE clause,
    /// and for a Redshift `UNLOAD` whose query reads a table with no WHERE clause.
    /// Always `false` for CREATE / ALTER / DROP STAGE.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unbounded_export: bool,
    /// True when the statement contains at least one clause the parser did not recognize.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_unknown_clauses: bool,
    /// `NAME = VALUE` copy options (`ON_ERROR`, `PURGE`, `FORCE`, …) from a
    /// COPY INTO statement (either direction). Empty when none are present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copy_options: Vec<SettingFacts>,
    /// For `COPY INTO <location>` and Redshift `UNLOAD` (unload), the columns the source projects
    /// out of the warehouse, each with its classification and value exposure.
    /// Lets a rule flag classified data leaving the warehouse. Empty for
    /// loads and for CREATE / ALTER / DROP STAGE.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exported_columns: Vec<ExportedColumn>,
    /// The path a `PUT`, `GET`, `REMOVE` or `LIST` names within its stage,
    /// from its `/` (`/2024/` in `REMOVE @raw/2024/`), as written. Omitted
    /// elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<super::identity::WrittenText>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Snowflake CREATE / ALTER / DROP DYNAMIC TABLE statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DynamicTableFacts {
    /// `CREATE DYNAMIC TABLE … AS <query>` whose query body could not be parsed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub query_unparseable: bool,
    /// `ALTER DYNAMIC TABLE … SUSPEND` (or SUSPEND RECLUSTER).
    #[serde(default, skip_serializing_if = "is_false")]
    pub suspended: bool,
    /// `ALTER DYNAMIC TABLE … RESUME` (or RESUME RECLUSTER).
    #[serde(default, skip_serializing_if = "is_false")]
    pub resumed: bool,
    /// `ALTER DYNAMIC TABLE … RENAME TO …`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub renamed: bool,
    /// `ALTER DYNAMIC TABLE … SWAP WITH …`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub swapped: bool,
    /// Any `SET TAG …` or column-level `SET TAG …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tag_set: bool,
    /// Any `UNSET TAG …` or column-level `UNSET TAG …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tag_unset: bool,
    /// `ADD ROW ACCESS POLICY …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub row_access_policy_added: bool,
    /// `DROP ROW ACCESS POLICY …` or `DROP ALL ROW ACCESS POLICIES`
    /// action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub row_access_policy_removed: bool,
    /// Column-level `SET MASKING POLICY …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub masking_policy_added: bool,
    /// Column-level `UNSET MASKING POLICY` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub masking_policy_removed: bool,
    /// Each `CLUSTER BY` key of a `CREATE DYNAMIC TABLE` or an `ALTER
    /// DYNAMIC TABLE`, as written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cluster_by: Vec<super::identity::WrittenText>,
}

/// Snowflake CREATE / ALTER / DROP PIPE statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct PipeFacts {
    /// `CREATE PIPE … AUTO_INGEST = TRUE`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_ingest_enabled: bool,
    /// `CREATE PIPE … ERROR_INTEGRATION = …` clause present (any
    /// value).
    #[serde(default, skip_serializing_if = "is_false")]
    pub error_integration_set: bool,
    /// `ALTER PIPE … SET <properties>` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub set: bool,
    /// `ALTER PIPE … SET TAG …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tag_set: bool,
    /// `ALTER PIPE … UNSET TAG …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tag_unset: bool,
    /// `ALTER PIPE … REFRESH …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub refreshed: bool,
}

/// Snowflake CREATE / ALTER / DROP NETWORK RULE statement properties.
/// VALUE_LIST entries are the network destinations (EGRESS) or origins
/// (INGRESS) that network policies and external-access integrations
/// reference by rule name — editing a rule changes network posture
/// without touching any policy.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct NetworkRuleFacts {
    /// `TYPE = <value>` (upper-cased): `IPV4`, `IPV6`, `AWSVPCEID`,
    /// `AZURELINKID`, `GCPPSCID`, `HOST_PORT`, `PRIVATE_HOST_PORT`,
    /// `COMPUTE_POOL`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_type: Option<String>,
    /// `MODE = <value>` (upper-cased): `INGRESS`, `INTERNAL_STAGE`,
    /// `SNOWFLAKE_MANAGED_STORAGE_VOLUME`, `EGRESS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The rule's `MODE` where the statement acts on it, and where that is
    /// known from: the `MODE` the statement writes; for a `CREATE` that
    /// writes none, Snowflake's default, `INGRESS`; for an `ALTER` or a
    /// `DROP`, the `MODE` the statements earlier in the script leave the
    /// rule it names with; otherwise unknown.
    #[serde(default)]
    pub mode_in_effect: NetworkRuleModeInEffect,
    /// VALUE_LIST entries (unquoted), e.g. host:port pairs or CIDRs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub value_list: Vec<WrittenText>,
    /// VALUE_LIST entries with IPv4/CIDR recognition applied (CIDR prefix,
    /// private-range, all-addresses `is_zero_route`). Meaningful for
    /// `TYPE = IPV4` rules; host/port and other types yield no IP fields.
    /// Match `is_zero_route` to detect an allow-all (`0.0.0.0/0`) rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub value_entries: Vec<crate::facts::policy::IpListEntry>,
    /// A VALUE_LIST assignment was present (CREATE or ALTER … SET) —
    /// on ALTER this replaces the rule's destination/origin set.
    #[serde(default, skip_serializing_if = "is_false")]
    pub value_list_set: bool,
    /// Other property names written by `ALTER … SET` (upper-cased).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties_set: Vec<String>,
    /// Property names removed by `ALTER … UNSET` (upper-cased).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties_unset: Vec<String>,
}

/// A network rule's `MODE` where a statement acts on it
/// (`ddl.network_rule.mode_in_effect`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct NetworkRuleModeInEffect {
    /// Where the mode is known from.
    pub known_from: NetworkRuleModeSource,
    /// The `MODE` (upper-cased), such as `INGRESS` or `EGRESS`. Absent
    /// where `known_from` is `unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// Where a network rule's `MODE` is known from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NetworkRuleModeSource {
    /// The statement writes `MODE = <value>`.
    Written,
    /// A `CREATE NETWORK RULE` that writes no `MODE`: Snowflake's default.
    Default,
    /// The last earlier statement of the script that created the rule or
    /// set its `MODE`, naming it the same way, with nothing between that
    /// may drop or replace it.
    EarlierStatement,
    /// No statement says: the rule was made outside the script, or by a
    /// statement that may not run, such as one in a procedure's body.
    #[default]
    Unknown,
}

/// A single resource-monitor credit-usage trigger. `SUSPEND` /
/// `SUSPEND_IMMEDIATE` actions halt compute when usage crosses the
/// threshold; `NOTIFY` only alerts.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ResourceMonitorTriggerFacts {
    /// The credit-usage percentage threshold (digits as written).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<String>,
    /// The action taken at the threshold (upper-cased): `SUSPEND`,
    /// `SUSPEND_IMMEDIATE`, or `NOTIFY`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
}

/// Snowflake CREATE / ALTER / DROP COMPUTE POOL statement properties.
/// A compute pool is the capacity that Snowpark Container Services jobs and
/// services run on; its instance family (CPU vs GPU), node counts, and
/// auto-resume setting determine cost and what workloads it can run.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ComputePoolFacts {
    /// `INSTANCE_FAMILY` value (e.g. `CPU_X64_S`, `GPU_NV_S`). Populated on
    /// CREATE and `ALTER … SET`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_family: Option<String>,
    /// `AUTO_RESUME = {TRUE|FALSE}` when specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_resume: Option<bool>,
    /// `MIN_NODES` value as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_nodes: Option<String>,
    /// `MAX_NODES` value as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_nodes: Option<String>,
    /// `ALTER COMPUTE POOL` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ComputePoolAlterAction>,
}

/// An action applied by an ALTER COMPUTE POOL statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ComputePoolAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
    /// `SUSPEND`.
    Suspend,
    /// `RESUME` — starts compute (resumes billing).
    Resume,
    /// `STOP ALL` — stops every service and job running on the pool.
    StopAll,
}

/// Snowflake CREATE / ALTER / DROP GIT REPOSITORY statement properties.
/// A git repository object connects Snowflake to an external git remote;
/// code from it can be run via `EXECUTE IMMEDIATE FROM`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct GitRepositoryFacts {
    /// `API_INTEGRATION` value — the integration the repo connects through.
    /// Populated on CREATE and `ALTER … SET`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_integration: Option<String>,
    /// `ORIGIN` URL of the external git remote (CREATE only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<WrittenText>,
    /// True when `GIT_CREDENTIALS` references a secret.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_git_credentials: bool,
    /// `ALTER GIT REPOSITORY` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<GitRepositoryAlterAction>,
}

/// An action applied by an ALTER GIT REPOSITORY statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitRepositoryAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
    /// `FETCH` — re-pulls the latest content from the external origin.
    Fetch,
}

/// Snowflake `CREATE EXTERNAL FUNCTION` properties — a UDF that ships row data
/// to an external HTTPS endpoint via an API integration. The endpoint and
/// integration are the recognition surface; which endpoints are trusted, and
/// at what severity, is rule policy.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ExternalFunctionFacts {
    /// `API_INTEGRATION` value — the integration that authorizes the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_integration: Option<String>,
    /// The `AS '<url>'` endpoint (the proxy/resource the data is sent to),
    /// dequoted. The egress target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<WrittenText>,
    /// The URL scheme of the endpoint, lower-cased (`https`, `http`, …) — the
    /// transport-security recognition primitive for the egress target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_scheme: Option<String>,
    /// True when the function is declared `SECURE` (its definition is hidden
    /// from users without ownership).
    #[serde(default, skip_serializing_if = "is_false")]
    pub secure: bool,
    /// True when a `HEADERS = ( … )` clause sends custom request headers.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_headers: bool,
    /// True when a `CONTEXT_HEADERS = ( … )` clause is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_context_headers: bool,
    /// `REQUEST_TRANSLATOR` UDF name when present (transforms the outbound payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_translator: Option<String>,
    /// `RESPONSE_TRANSLATOR` UDF name when present (transforms the inbound payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_translator: Option<String>,
}

/// Snowflake CREATE / ALTER / DROP IMAGE REPOSITORY statement properties.
/// An image repository is an OCI registry that Snowpark Container Services
/// pull container images from. It has no governance value-slots (only
/// COMMENT / TAG); OR REPLACE is carried in generic `options`, so this struct
/// records only the ALTER action taken.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ImageRepositoryFacts {
    /// `ALTER IMAGE REPOSITORY` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ImageRepositoryAlterAction>,
}

/// An action applied by an ALTER IMAGE REPOSITORY statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImageRepositoryAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
}

/// Snowflake CREATE / ALTER / DROP STREAMLIT statement properties.
/// A Streamlit object runs a Python app hosted from a stage location.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StreamlitFacts {
    /// True when the app declares `EXTERNAL_ACCESS_INTEGRATIONS` — it can reach
    /// external network endpoints. Populated on CREATE and `ALTER … SET`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_external_access_integrations: bool,
    /// `ALTER STREAMLIT` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<StreamlitAlterAction>,
}

/// An action applied by an ALTER STREAMLIT statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamlitAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
}

/// Snowflake CREATE / ALTER / DROP SERVICE statement properties (Snowpark
/// Container Services). A service runs container workloads on a compute pool.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ServiceFacts {
    /// `IN COMPUTE POOL <pool>` binding (as written) when present — the
    /// capacity the service runs on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_compute_pool: Option<String>,
    /// True when the service declares `EXTERNAL_ACCESS_INTEGRATIONS` — it can
    /// reach external network endpoints. Populated on CREATE and `ALTER … SET`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_external_access_integrations: bool,
    /// `ALTER SERVICE` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ServiceAlterAction>,
}

/// An action applied by an ALTER SERVICE statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
    /// `RESUME` — starts the service (resumes billing).
    Resume,
    /// `SUSPEND` — stops the service.
    Suspend,
}

/// Snowflake CREATE / ALTER / DROP NOTEBOOK statement properties. A notebook
/// runs code hosted from a stage location.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct NotebookFacts {
    /// True when the notebook declares `EXTERNAL_ACCESS_INTEGRATIONS` — it can
    /// reach external network endpoints. Populated on CREATE and `ALTER … SET`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_external_access_integrations: bool,
    /// `ALTER NOTEBOOK` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<NotebookAlterAction>,
}

/// An action applied by an ALTER NOTEBOOK statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NotebookAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
}

/// Snowflake CREATE / ALTER / DROP SEMANTIC VIEW statement properties. A
/// semantic view is a named model over base tables (logical tables, relationships,
/// facts, dimensions, metrics) that query and BI surfaces consume.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SemanticViewFacts {
    /// Base (physical) tables the model is built over — the data it exposes to
    /// query and BI surfaces. Empty on ALTER / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub base_tables: Vec<TableRef>,
    /// The model declares a RELATIONSHIPS block (joins between its tables).
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_relationships: bool,
    /// The model declares a FACTS block (row-level measures).
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_facts: bool,
    /// The model declares a DIMENSIONS block (grouping attributes).
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_dimensions: bool,
    /// The model declares a METRICS block (aggregations).
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_metrics: bool,
    /// `ALTER SEMANTIC VIEW` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<SemanticViewAlterAction>,
}

/// An action applied by an ALTER SEMANTIC VIEW statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticViewAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
    /// `RENAME TO <name>`.
    Rename,
}

/// Snowflake CREATE / ALTER / DROP CORTEX SEARCH SERVICE statement properties.
/// A Cortex search service builds an AI-powered (embedding-backed) search index
/// over the rows produced by a source query.
/// An MCP server Snowflake hosts: the tools its specification lists.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct McpServerFacts {
    /// The specification's `tools`, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<McpToolFacts>,
    /// The specification's `tool_config` entries: a `selection` of `ALL`
    /// makes a tool for every object of the type the caller can use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_selections: Vec<McpToolSelectionFacts>,
    /// The specification is not YAML Lexega can read, so its tools are
    /// unknown.
    #[serde(default)]
    pub specification_unread: bool,
}

/// One tool an MCP server's specification lists.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "McpTool"))]
#[serde(rename_all = "snake_case")]
pub struct McpToolFacts {
    /// `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<WrittenText>,
    /// `type`, upper-cased: `SYSTEM_EXECUTE_SQL`, `CORTEX_SEARCH_SERVICE_QUERY`,
    /// `CORTEX_ANALYST_MESSAGE`, `CORTEX_AGENT_RUN`, `CODING_AGENT`, `GENERIC`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_type: Option<WrittenText>,
    /// `identifier`: the object the tool runs, such as a search service, a
    /// semantic view, an agent, a function or a procedure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<TableRef>,
    /// A `GENERIC` tool's `config.type`, upper-cased: `FUNCTION` or
    /// `PROCEDURE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routine_kind: Option<WrittenText>,
    /// A `GENERIC` tool's `config.warehouse`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warehouse: Option<IdentName>,
}

/// One `tool_config` entry of an MCP server's specification.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "McpToolSelection"))]
#[serde(rename_all = "snake_case")]
pub struct McpToolSelectionFacts {
    /// `type`, upper-cased.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_type: Option<WrittenText>,
    /// `selection`, upper-cased.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<WrittenText>,
}

/// A connection to an MCP server outside Snowflake.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ExternalMcpServerFacts {
    /// `DISPLAY_NAME`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<WrittenText>,
    /// `URL`: where the server is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<super::url::UrlFacts>,
    /// `API_INTEGRATION`: the integration the connection authenticates
    /// through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_integration: Option<TableRef>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CortexSearchServiceFacts {
    /// The embedding model used to vectorize the indexed data, as written
    /// (e.g. `snowflake-arctic-embed-m`). Present when `EMBEDDING_MODEL` is
    /// declared on CREATE or `ALTER … SET`. Which models are acceptable is policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_model: Option<WrittenText>,
    /// The service indexes the rows of a source query (`AS <query>`) — the data
    /// exposed to the search surface. Set on CREATE.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_source_query: bool,
    /// `ALTER CORTEX SEARCH SERVICE` actions in source order. Empty on
    /// CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<CortexSearchServiceAlterAction>,
}

/// An action applied by an ALTER CORTEX SEARCH SERVICE statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CortexSearchServiceAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
    /// `RESUME [INDEXING | SERVING]`.
    Resume {
        /// The layer resumed; absent where none is written: both.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<CortexSearchScope>,
    },
    /// `SUSPEND [INDEXING | SERVING]`.
    Suspend {
        /// The layer suspended; absent where none is written: both.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<CortexSearchScope>,
    },
}

/// A layer of a Cortex Search service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CortexSearchScope {
    /// `INDEXING`: the refreshes that keep the service's index up to date.
    Indexing,
    /// `SERVING`: the queries the service answers.
    Serving,
}

/// Snowflake CREATE / ALTER / DROP APPLICATION statement properties (Native
/// Apps — a consumer-installed application that runs a provider's code in the
/// account).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ApplicationFacts {
    /// The application was installed `FROM LISTING` — its code comes from an
    /// external marketplace listing rather than an in-account application
    /// package.
    #[serde(default, skip_serializing_if = "is_false")]
    pub from_listing: bool,
    /// The source application package / listing name the app was installed from
    /// (the supply-chain provenance), as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<WrittenText>,
    /// `DEBUG_MODE` value when declared (CREATE or `ALTER … SET`). Debug mode
    /// lets the provider inspect the application's internals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_mode: Option<bool>,
    /// `ALTER APPLICATION` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ApplicationAlterAction>,
}

/// Snowflake CREATE / ALTER / DROP APPLICATION PACKAGE statement properties
/// (Native Apps — a provider container that bundles an application for
/// distribution).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ApplicationPackageFacts {
    /// `DISTRIBUTION` value (upper-cased): `INTERNAL` keeps the package inside
    /// the org; `EXTERNAL` lets it be published to other accounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    /// `ALTER APPLICATION PACKAGE` actions in source order. Empty on
    /// CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ApplicationAlterAction>,
}

/// An action applied by an ALTER APPLICATION / ALTER APPLICATION PACKAGE
/// statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApplicationAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
    /// Any other recognized alter form (UPGRADE, ADD VERSION, …).
    Other,
}

/// Snowflake CREATE / ALTER / DROP LISTING statement properties. A listing
/// exposes a share or application package on the Snowflake Marketplace or a
/// private data exchange.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ListingFacts {
    /// `EXTERNAL` — the listing is published to the public Snowflake
    /// Marketplace, exposing its data/app outside the organization (vs an
    /// internal data-exchange listing).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_external: bool,
    /// The `PUBLISH = <value>` a `CREATE LISTING`, an `ALTER LISTING … AS
    /// '<manifest>'` or an `ALTER LISTING … SET` writes. A published listing
    /// is live and consumable. `ALTER LISTING … PUBLISH` is the action
    /// `publish` in `actions`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<bool>,
    /// The shared object the listing exposes (`SHARE <share>` /
    /// `APPLICATION PACKAGE <pkg>`), as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_object: Option<WrittenText>,
    /// `ALTER LISTING` actions in source order. Empty on CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ListingAlterAction>,
}

/// An action applied by an ALTER LISTING statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ListingAlterAction {
    /// `SET <props>`.
    Set,
    /// `UNSET <props>`.
    Unset,
    /// `PUBLISH`: the listing becomes discoverable.
    Publish,
    /// `UNPUBLISH`: new consumers no longer discover the listing; those it
    /// has keep their access.
    Unpublish,
    /// Any other recognized alter form (REVIEW, ADD VERSION,
    /// `AS '<manifest>'`, RENAME, …).
    Other,
}

/// Snowflake CREATE / DROP MANAGED ACCOUNT statement properties. A managed
/// (reader) account consumes shares without being a Snowflake customer — a
/// data-sharing-to-outsiders surface. Credential values are never carried.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ManagedAccountFacts {
    /// `TYPE` value (upper-cased) — normally `READER`. The recognition value;
    /// the account's admin credentials are never carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_type: Option<String>,
}

/// Snowflake CREATE / ALTER / DROP RESOURCE MONITOR statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ResourceMonitorFacts {
    /// A `CREDIT_QUOTA` value was supplied (CREATE or ALTER … SET).
    #[serde(default, skip_serializing_if = "is_false")]
    pub credit_quota_set: bool,
    /// `FREQUENCY = <value>` (upper-cased): `MONTHLY`, `DAILY`, `WEEKLY`,
    /// `YEARLY`, `NEVER`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequency: Option<String>,
    /// `NOTIFY_USERS` entries (unquoted) that receive usage alerts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notify_users: Vec<String>,
    /// The credit-usage triggers in declaration order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers: Vec<ResourceMonitorTriggerFacts>,
    /// A `TRIGGERS` clause was supplied (CREATE or ALTER … SET).
    #[serde(default, skip_serializing_if = "is_false")]
    pub triggers_changed: bool,
    /// True when the monitor is created with no trigger that halts
    /// compute (`SUSPEND` / `SUSPEND_IMMEDIATE`) — it can alert on usage
    /// but enforces no automatic suspension.
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_suspend_trigger: bool,
}

/// Snowflake CREATE / ALTER / DROP SECRET statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SecretFacts {
    /// `TYPE = <value>` (upper-cased): `OAUTH2`, `PASSWORD`,
    /// `GENERIC_STRING`, `SYMMETRIC_KEY`, `CLOUD_PROVIDER_TOKEN`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_type: Option<String>,
    /// `API_AUTHENTICATION = <integration>` — the referenced security
    /// integration name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_authentication: Option<String>,
    /// `ENABLED = TRUE | FALSE` when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Property names written by CREATE or `ALTER … SET` (upper-cased,
    /// e.g. `PASSWORD`, `OAUTH_REFRESH_TOKEN`). Values are omitted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties_set: Vec<String>,
    /// Property names removed by `ALTER … UNSET` (upper-cased).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties_unset: Vec<String>,
    /// Each property written by CREATE or `ALTER … SET` (TYPE and COMMENT
    /// excluded), with its value (`PASSWORD = '…'`, `SECRET_STRING = '…'`,
    /// `OAUTH_REFRESH_TOKEN = '…'`): a string's without its quotes. No value
    /// where it is a list, or where a template or a value the run does not
    /// know writes it. Masked in the facts copies attached to reports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<SettingFacts>,
}

/// CREATE / ALTER / DROP SHARE statement properties. Snowflake's
/// consumer-account lists are the cross-account exposure surface: adding an
/// account makes everything granted to the share readable from that
/// account. A Databricks share holds the objects `ALTER SHARE … ADD` puts in
/// it, which every recipient the share is granted to reads.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ShareFacts {
    /// Consumer accounts added by `ALTER SHARE … ADD ACCOUNTS`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts_added: Vec<String>,
    /// Consumer accounts removed by `ALTER SHARE … REMOVE ACCOUNTS`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts_removed: Vec<String>,
    /// Consumer list replaced wholesale by `ALTER SHARE … SET ACCOUNTS`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts_set: Vec<String>,
    /// Generic `SET <property> = <value>` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub had_set_properties: bool,
    /// Generic `UNSET <property>` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub had_unset_properties: bool,
    /// An unrecognized ALTER action body was encountered.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_unknown_clauses: bool,
    /// The objects a Databricks `ALTER SHARE … ADD` puts in the share.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects_added: Vec<ShareObjectFacts>,
    /// The objects a Databricks `ALTER SHARE … REMOVE` takes out of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects_removed: Vec<ShareObjectFacts>,
}

/// An object a Databricks share adds or removes: `ALTER SHARE s ADD TABLE
/// c.s.t AS shared.t PARTITION (region = 'EU') WITH HISTORY`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ShareObject"))]
#[serde(rename_all = "snake_case")]
pub struct ShareObjectFacts {
    /// What the object is.
    pub kind: ShareObjectKind,
    /// The object, as the statement names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<TableRef>,
    /// The name `AS` gives the object in the share; absent where it keeps
    /// its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_as: Option<TableRef>,
    /// `PARTITION (…)` is written: the share holds the table's rows the
    /// clause selects, not every row.
    #[serde(default, skip_serializing_if = "is_false")]
    pub partitioned: bool,
    /// `WITH HISTORY` or `WITHOUT HISTORY`, as written; absent where
    /// neither is, and the platform's default applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<ShareHistory>,
    /// Where the object's name is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<crate::lexer::token::Span>,
}

/// What a Databricks share adds or removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ShareObjectKind {
    Table,
    /// A schema: every object in it, and every object later added to it.
    Schema,
    View,
    MaterializedView,
    Volume,
    Model,
}

/// Whether a share holds a table with its history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ShareHistory {
    /// `WITH HISTORY`: recipients read earlier versions of the table too.
    With,
    /// `WITHOUT HISTORY`.
    Without,
}

/// T-SQL `CREATE SYNONYM name FOR object` properties. A synonym is a named
/// alias for a base object; the referenced object can be a four-part
/// `server.database.schema.object` name that resolves on a linked or remote
/// server, exposing data that lives outside the local database.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SynonymFacts {
    /// The referenced base object, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referent: Option<String>,
    /// True when the referent is a four-part name and therefore names an object
    /// on a linked or remote server rather than the local database.
    #[serde(default, skip_serializing_if = "is_false")]
    pub referent_server_qualified: bool,
    /// The object the synonym stands for, by the parts of its name, those
    /// it leaves out as the session gives them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stands_for: Option<TableRef>,
}

/// Snowflake CREATE / ALTER TAG statement properties. DROP TAG and
/// UNDROP TAG carry only `ddl.action` / `ddl.object_kind`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TagFacts {
    /// Values supplied to ALLOWED_VALUES by CREATE TAG or by
    /// `ALTER TAG … {SET | ADD} ALLOWED_VALUES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_values: Vec<WrittenText>,
    /// Values removed by `ALTER TAG … DROP ALLOWED_VALUES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_values_removed: Vec<WrittenText>,
    /// `ALTER TAG … UNSET ALLOWED_VALUES` — the value constraint is
    /// removed entirely; any string value becomes assignable.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allowed_values_unset: bool,
    /// PROPAGATE mode when set (upper-cased), e.g. `ON_DEPENDENCY`,
    /// `ON_DATA_MOVEMENT`, `ON_DEPENDENCY_AND_DATA_MOVEMENT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagate: Option<String>,
    /// `ALTER TAG … UNSET PROPAGATE`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub propagate_unset: bool,
    /// Masking policies attached by `ALTER TAG … SET MASKING POLICY`.
    /// Every column carrying this tag is masked by these policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub masking_policies_set: Vec<ObjectRef>,
    /// Masking policies detached by `ALTER TAG … UNSET MASKING POLICY`.
    /// Every column carrying this tag loses the listed protections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub masking_policies_unset: Vec<ObjectRef>,
    /// FORCE present on SET MASKING POLICY — replaces a policy of the
    /// same data type already attached to the tag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub masking_policy_force: bool,
    /// `ALTER TAG … RENAME TO` target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renamed_to: Option<ObjectRef>,
}

/// Snowflake CREATE / ALTER / DROP FILE FORMAT — a named, reusable
/// definition of how staged data files are parsed on load and written on
/// unload. Replacing or dropping one changes ingestion behavior for every
/// COPY and external table that references it.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FileFormatFacts {
    /// The declared format type, upper-cased (CSV / JSON / AVRO / ORC /
    /// PARQUET / XML / …), when a `TYPE = <t>` clause is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_type: Option<String>,
    /// `ALTER FILE FORMAT … RENAME TO` target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renamed_to: Option<ObjectRef>,
    /// The object is TEMP / TEMPORARY / VOLATILE — it exists only for the
    /// session and is not visible to other sessions or pipelines.
    #[serde(default, skip_serializing_if = "is_false")]
    pub temporary: bool,
}

/// The parameters a statement sets, resets or shows.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SessionParameterFacts {
    /// Each parameter named, in the order written. `SET ROLE` names `role`,
    /// `SET SESSION AUTHORIZATION` names `session authorization`, and
    /// `SET TIME ZONE` names `time zone`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<SettingFacts>,
    /// Every parameter: `RESET ALL` and `RESET` alone reset them all, and
    /// `SET` alone and `SET -v` show them all.
    #[serde(default, skip_serializing_if = "is_false")]
    pub all: bool,
}

/// CREATE / ALTER / DROP SCHEMA statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SchemaFacts {
    /// True when the statement enables managed access —
    /// `CREATE SCHEMA … WITH MANAGED ACCESS` or `ALTER SCHEMA … ENABLE MANAGED ACCESS`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub managed_access_enabled: bool,
    /// True for `ALTER SCHEMA … DISABLE MANAGED ACCESS`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub managed_access_disabled: bool,
    /// True for `ALTER SCHEMA … SET PROPERTIES (…)` whose properties include
    /// `DATA_RETENTION_TIME_IN_DAYS`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub retention_changed: bool,
    /// The `DATA_RETENTION_TIME_IN_DAYS = <n>` value set on the schema.
    /// Absent when the clause is omitted or its value is not a plain
    /// integer. A value of `0` disables Time Travel for every object in
    /// the schema that uses the schema default, so dropped or modified
    /// data cannot be recovered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_retention_days: Option<i64>,
    /// True for `ALTER SCHEMA … SWAP WITH …`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub swapped: bool,
    /// True for `CREATE SCHEMA … MANAGED LOCATION '…'` and `ALTER SCHEMA …
    /// SET MANAGED LOCATION '…'` (Databricks Unity Catalog).
    #[serde(default, skip_serializing_if = "is_false")]
    pub managed_location_present: bool,
    /// True for `CREATE SCHEMA … LOCATION '…'` (Databricks Hive metastore).
    #[serde(default, skip_serializing_if = "is_false")]
    pub location_present: bool,
    /// ALTER actions in source order. Empty for CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<SchemaAlterAction>,
    /// How the schema was created (standard / clone). Absent for ALTER / DROP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_origin: Option<SchemaCreateOrigin>,
    /// For DROP: the drop removes the objects the schema holds, by
    /// `CASCADE` or by the dialect's default (Snowflake; MySQL, where a
    /// schema is a database). False where the drop is refused while the
    /// schema holds any object (`RESTRICT`, written or the default).
    #[serde(default, skip_serializing_if = "is_false")]
    pub drops_contents: bool,
    /// The principal `CREATE SCHEMA … AUTHORIZATION <owner>` makes the
    /// schema's owner, by name. Absent where the statement names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<IdentName>,
    /// What SQL Server's `ALTER SCHEMA <schema> TRANSFER [<entity type> ::]
    /// <name>` moves into the schema the statement alters. Absent for any
    /// other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transferred: Option<SchemaTransferFacts>,
}

/// The securable SQL Server's `ALTER SCHEMA … TRANSFER` moves into a schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct SchemaTransferFacts {
    /// The entity type written before `::`, `object` where none is written.
    pub entity: SchemaTransferEntity,
    /// The securable's name as written. Its `schema` is the schema it
    /// leaves, absent where the name is written without one.
    pub securable: TableRef,
}

/// The class of securable SQL Server's `ALTER SCHEMA … TRANSFER` moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SchemaTransferEntity {
    /// `OBJECT`, or no entity type: a table, view, procedure, function,
    /// synonym or queue. The statement does not say which.
    Object,
    /// `TYPE`: a user-defined type.
    Type,
    /// `XML SCHEMA COLLECTION`.
    XmlSchemaCollection,
}

/// How a schema was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SchemaCreateOrigin {
    /// `CREATE SCHEMA name` with no upstream source.
    Standard,
    /// `CREATE SCHEMA name CLONE source [AT|BEFORE (...)]`.
    Clone,
}

/// An action applied by an ALTER SCHEMA statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SchemaAlterAction {
    EnableManagedAccess,
    DisableManagedAccess,
    SwapWith,
    SetProperties,
    UnsetProperties,
    SetDbProperties,
    /// Databricks `SET MANAGED LOCATION '<path>'`: where the schema's managed
    /// tables are stored.
    SetManagedLocation,
    OwnerTo,
    PredictiveOptimization,
    DefaultCollation,
    RenameTo,
    SetTag,
    UnsetTag,
    SetComment,
    UnsetComment,
    SetTags,
    UnsetTags,
    /// SQL Server's `TRANSFER`: a securable moved into the schema from
    /// another; `ddl.schema.transferred` says which.
    Transfer,
    /// Clause present but not structurally recognized.
    Opaque,
}

/// What a `CREATE TYPE` defines.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TypeDefinitionFacts {
    /// The settings a PostgreSQL base type is defined with, in order
    /// (`CREATE TYPE t (INPUT = t_in, OUTPUT = t_out)`): among them the
    /// functions that read and write its values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<SettingFacts>,
}

/// PostgreSQL CREATE / ALTER / DROP DOMAIN statement properties.
/// DROP … CASCADE is indicated by `ddl.options.cascade`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DomainFacts {
    /// ALTER actions in source order. Empty for CREATE / DROP.
    /// PostgreSQL allows one action per ALTER DOMAIN statement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<DomainAlterAction>,
}

/// An action applied by an ALTER DOMAIN statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DomainAlterAction {
    /// `ALTER DOMAIN … RENAME TO …`.
    RenameTo,
    /// `ALTER DOMAIN … OWNER TO …`.
    OwnerTo,
    /// `ALTER DOMAIN … DROP NOT NULL`.
    DropNotNull,
    /// `ALTER DOMAIN … DROP CONSTRAINT [name] [CASCADE | RESTRICT]`.
    DropConstraint { cascade: bool },
    /// `ALTER DOMAIN … ADD CONSTRAINT …`.
    AddConstraint,
    /// Any other ALTER DOMAIN action (`SET DEFAULT`, `DROP DEFAULT`,
    /// `SET NOT NULL`, `RENAME CONSTRAINT`, `VALIDATE CONSTRAINT`, `SET SCHEMA`).
    Other,
}

/// ALTER INDEX statement properties. Each ALTER INDEX statement carries exactly one action.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct IndexFacts {
    pub action: IndexAlterAction,
}

/// An action applied by an ALTER INDEX statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IndexAlterAction {
    /// `ALTER INDEX … RENAME TO …`.
    RenameTo,
    /// Any other ALTER INDEX action (`SET TABLESPACE`, `ATTACH PARTITION`,
    /// `DEPENDS ON EXTENSION`, `SET (…)`, `RESET (…)`, `ALTER COLUMN … SET STATISTICS …`,
    /// `ALL IN TABLESPACE … SET TABLESPACE …`).
    Other,
}

/// ALTER TRIGGER statement properties. Each ALTER TRIGGER statement carries exactly one action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TriggerFacts {
    pub action: TriggerAlterAction,
    /// The table the trigger is on (`ON <table>`), none for an event trigger;
    /// the trigger itself is `ddl.target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<TableRef>,
}

/// An action applied by an ALTER TRIGGER statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerAlterAction {
    /// `ALTER TRIGGER … RENAME TO …`.
    RenameTo,
    /// Any other ALTER TRIGGER action (`[NO] DEPENDS ON EXTENSION …`, an
    /// event trigger's `OWNER TO …`).
    Other,
}

/// What a statistics statement names besides the statistics object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StatisticsFacts {
    /// The table or view each statistics object is on, in the order of
    /// `targets` (T-SQL names it with each statistics object; PostgreSQL's
    /// `CREATE STATISTICS` after `FROM`).
    pub on: Vec<TableRef>,
}

/// ENABLE/DISABLE TRIGGER statement properties: PostgreSQL ALTER TABLE …
/// ENABLE/DISABLE TRIGGER and ALTER EVENT TRIGGER … ENABLE/DISABLE, and T-SQL
/// ENABLE/DISABLE TRIGGER … ON ….
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TriggerStateFacts {
    pub action: TriggerStateAction,
    /// Whether it names the triggers or takes them all.
    pub which: TriggersNamed,
    /// Each trigger it names, in order; none where it names none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers: Vec<TableRef>,
    /// What the triggers are of where they are on no table: the database, or
    /// the server. The table they are on is `ddl.target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<TriggerScope>,
}

/// Which triggers an ENABLE or DISABLE TRIGGER statement takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TriggersNamed {
    /// Those it names.
    Named,
    /// `ALL`: every trigger of the table, the database or the server.
    All,
    /// PostgreSQL's `USER`: every trigger of the table but those that check
    /// its foreign keys and constraints.
    User,
}

/// The trigger enable/disable action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerStateAction {
    /// `ALTER TABLE … DISABLE TRIGGER …`, `ALTER EVENT TRIGGER … DISABLE` or
    /// T-SQL `DISABLE TRIGGER … ON …`.
    Disable,
    /// `ALTER TABLE … ENABLE [ALWAYS | REPLICA] TRIGGER …`, `ALTER EVENT
    /// TRIGGER … ENABLE [ALWAYS | REPLICA]` or T-SQL `ENABLE TRIGGER … ON …`.
    Enable,
}

/// A file a statement loads: a Hive-style function's `USING JAR '<uri>'`,
/// or a Databricks `ADD JAR '<uri>'`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "LoadedFile"))]
#[serde(rename_all = "snake_case")]
pub struct LoadedFileFacts {
    pub kind: LoadedFileKind,
    /// The file's URI or path, as written.
    pub uri: super::identity::WrittenText,
}

/// What kind of file a statement loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LoadedFileKind {
    /// A JAR, whose code the session can run.
    Jar,
    File,
    Archive,
    /// A file a Snowflake routine's `IMPORTS` names: a JAR, a Python
    /// module, an archive.
    Import,
}

/// A Databricks attribute-based access policy: `CREATE POLICY` or `DROP
/// POLICY`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct AbacPolicyFacts {
    /// What the policy does; absent for `DROP POLICY`, which does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AbacPolicyKind>,
    /// The kind of securable the policy is defined on.
    pub securable: AbacSecurableKind,
    /// The securable's name; absent for the metastore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub securable_name: Option<TableRef>,
    /// The function of a row filter or column mask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<TableRef>,
    /// The principals `TO` names, each with its kind, as a grant's grantees
    /// are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<crate::facts::identity::PrincipalRef>,
    /// The principals `EXCEPT` exempts from the policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<crate::facts::identity::PrincipalRef>,
    /// The privileges a `GRANT` policy grants, as a grant's privileges are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privileges: Vec<crate::facts::privilege::Privilege>,
}

/// What a Databricks policy does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AbacPolicyKind {
    /// `ROW FILTER <function>`: rows filtered for the principals.
    RowFilter,
    /// `COLUMN MASK <function>`: a column masked for the principals.
    ColumnMask,
    /// `GRANT <privilege> …`: privileges granted to the principals.
    Grant,
}

/// The kind of securable a Databricks policy is defined on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AbacSecurableKind {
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

/// A Databricks `CREATE RECIPIENT` or `ALTER RECIPIENT`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct RecipientFacts {
    /// `USING ID '<sharing id>'`: the recipient is a Databricks account,
    /// named by its sharing identifier. Without it the recipient is an
    /// open-sharing one, which reads the shares with a token.
    #[serde(default, skip_serializing_if = "is_false")]
    pub using_id: bool,
    /// The action of an `ALTER RECIPIENT`, where read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<RecipientAlterAction>,
}

/// An action applied by an ALTER RECIPIENT statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecipientAlterAction {
    /// `RENAME TO new_name`.
    RenameTo,
    /// `[SET] OWNER TO principal`.
    OwnerTo,
    /// `SET PROPERTIES (…)`.
    SetProperties,
    /// `UNSET PROPERTIES (…)`.
    UnsetProperties,
}

/// Databricks ALTER PROVIDER statement properties.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ProviderFacts {
    /// The action of the `ALTER PROVIDER`, where read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ProviderAlterAction>,
}

/// An action applied by an ALTER PROVIDER statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProviderAlterAction {
    /// `RENAME TO new_name`.
    RenameTo,
    /// `[SET] OWNER TO principal`.
    OwnerTo,
}

/// Databricks CREATE / ALTER / DROP CATALOG statement properties.
/// DROP … CASCADE is indicated by `ddl.options.cascade`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CatalogFacts {
    /// True for `CREATE FOREIGN CATALOG …`. Always false for ALTER and DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub foreign: bool,
    /// ALTER actions in source order. Empty for CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<CatalogAlterAction>,
    /// The days of `RETAIN DROPPED { TO | FOR } <n> DAYS`: how long a
    /// dropped object can be brought back with `UNDROP`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_dropped_days: Option<u32>,
}

/// An action applied by an ALTER CATALOG statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CatalogAlterAction {
    /// `[SET] OWNER TO principal`.
    OwnerTo,
    /// `SET TAGS ('tag' = 'val', …)`.
    SetTags,
    /// `UNSET TAGS ('tag', …)`.
    UnsetTags,
    /// `ENABLE PREDICTIVE OPTIMIZATION`.
    EnablePredictiveOptimization,
    /// `DISABLE PREDICTIVE OPTIMIZATION`.
    DisablePredictiveOptimization,
    /// `INHERIT PREDICTIVE OPTIMIZATION`.
    InheritPredictiveOptimization,
    /// `RETAIN DROPPED { TO | FOR } <n> DAYS`.
    RetainDropped,
    /// Any other ALTER CATALOG action (`DEFAULT COLLATION`, `OPTIONS (…)`).
    Other,
}

/// Databricks CREATE / ALTER / DROP VOLUME statement properties.
/// CREATE-time fields are populated only for CREATE. DROP IF EXISTS is
/// indicated by `ddl.options.if_exists`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct VolumeFacts {
    /// True for `CREATE EXTERNAL VOLUME …`. Always `false` on ALTER and
    /// DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_external: bool,
    /// True when the CREATE statement specifies `LOCATION '<path>'`.
    /// Always `false` on ALTER and DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub location_present: bool,
    /// True when the CREATE statement specifies `COMMENT '<text>'`.
    /// Always `false` on ALTER and DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub comment_present: bool,
    /// `ALTER VOLUME` actions in source order. Empty on CREATE /
    /// DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<VolumeAlterAction>,
    /// Snowflake `ALLOW_WRITES = { TRUE | FALSE }` on `CREATE EXTERNAL
    /// VOLUME`. Absent when the clause is not present (and on ALTER /
    /// DROP). `true` means Snowflake can write data out to the external
    /// object store, not just read from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_writes: Option<bool>,
    /// Per-location cloud-storage backing config from the Snowflake
    /// `STORAGE_LOCATIONS` clause. Empty for Databricks volumes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_locations: Vec<StorageLocationFacts>,
}

/// One external cloud-storage backing location of a Snowflake external
/// volume. Values are normalized (dequoted, upper-cased). Rules predicate
/// via `ddl.volume.storage_locations: { exists: { … } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StorageLocationFacts {
    /// `STORAGE_PROVIDER` value (e.g. `S3`, `GCS`, `AZURE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<WrittenText>,
    /// True when the location specifies `STORAGE_AWS_ROLE_ARN` — the
    /// cloud IAM role the volume assumes to reach the bucket.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_role_arn: bool,
    /// True when the location specifies `STORAGE_AWS_EXTERNAL_ID`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_external_id: bool,
    /// `ENCRYPTION ( TYPE = … )` value (e.g. `NONE`, `AWS_SSE_S3`,
    /// `AWS_SSE_KMS`). Absent when no ENCRYPTION clause is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_type: Option<WrittenText>,
}

/// An action applied by an ALTER VOLUME statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VolumeAlterAction {
    /// `RENAME TO new_name`.
    RenameTo,
    /// `[SET] OWNER TO principal`.
    OwnerTo,
    /// `SET TAGS ('tag' = 'val', …)`.
    SetTags,
    /// `UNSET TAGS ('tag', …)`.
    UnsetTags,
}

/// Databricks CREATE / ALTER / DROP EXTERNAL LOCATION statement properties.
/// CREATE-time fields are populated only for CREATE. DROP IF EXISTS is
/// indicated by `ddl.options.if_exists`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ExternalLocationFacts {
    /// The URL a CREATE gives or an `ALTER … SET URL` sets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<super::url::UrlFacts>,
    /// True when the CREATE statement specifies a URL clause.
    #[serde(default, skip_serializing_if = "is_false")]
    pub url_present: bool,
    /// True when the CREATE statement specifies `WITH (STORAGE
    /// CREDENTIAL <name>)`. Always `false` on ALTER and DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub storage_credential_present: bool,
    /// True when the CREATE statement specifies `COMMENT '<text>'`.
    /// Always `false` on ALTER and DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub comment_present: bool,
    /// `ALTER EXTERNAL LOCATION` actions in source order. Empty on
    /// CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ExternalLocationAlterAction>,
}

/// An action applied by an ALTER EXTERNAL LOCATION statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExternalLocationAlterAction {
    /// `RENAME TO new_name`.
    RenameTo,
    /// `SET URL 'url' [FORCE]`.
    SetUrl,
    /// `SET STORAGE CREDENTIAL credential_name`.
    SetStorageCredential,
    /// `[SET] OWNER TO principal`.
    OwnerTo,
}

/// Databricks CREATE / ALTER / DROP CONNECTION statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ConnectionFacts {
    /// True when the CREATE statement specifies `TYPE <connector>`.
    /// Always `false` on ALTER and DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub type_present: bool,
    /// True when the CREATE statement specifies `OPTIONS (…)`. Always
    /// `false` on ALTER and DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub options_present: bool,
    /// The entries of a Databricks `CREATE CONNECTION`'s or `ALTER
    /// CONNECTION`'s `OPTIONS (…)`, in order, each a setting: `host`,
    /// `port`, `user`, `password`. A value written as a call, such as
    /// `secret('scope', 'key')`, has no `value_literal`. Empty on DROP and
    /// on any other ALTER.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<SettingFacts>,
    /// True when the CREATE statement specifies `COMMENT '<text>'`.
    /// Always `false` on ALTER and DROP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub comment_present: bool,
    /// True for Snowflake `CREATE CONNECTION … AS REPLICA OF <src>` — an
    /// inbound replica of a connection owned by another account.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_replica: bool,
    /// `ALTER CONNECTION` actions in source order. Empty on CREATE /
    /// DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ConnectionAlterAction>,
}

/// An action applied by an ALTER CONNECTION statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConnectionAlterAction {
    /// `[SET] OWNER TO principal`.
    OwnerTo,
    /// `RENAME TO new_name`.
    RenameTo,
    /// `OPTIONS (…)`.
    Options,
    /// Snowflake `ENABLE FAILOVER TO ACCOUNTS <list>` — opens cross-account
    /// failover of this connection to the listed accounts.
    EnableFailover,
    /// Snowflake `DISABLE FAILOVER [TO ACCOUNTS <list>]`.
    DisableFailover,
    /// Snowflake `PRIMARY` — promote a replica connection to primary.
    Primary,
}

/// `CREATE EXTERNAL DATA SOURCE` (T-SQL / PolyBase) statement properties.
/// Registers a federated endpoint — a Hadoop cluster, an Azure blob /
/// object store, a remote relational database, or a sharded database. Its
/// LOCATION is a location the statement writes (`StatementFacts.locations`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ExternalDataSourceFacts {
    /// True when a LOCATION clause is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub location_present: bool,
    /// Lowercased URI scheme of the location endpoint — the characters
    /// before `://` (`hdfs`, `wasbs`, `abfss`, `https`, `sqlserver`, …).
    /// Omitted when the location has no scheme separator or is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_scheme: Option<String>,
    /// The endpoint class, when the statement names one of the documented
    /// TYPE values. Omitted for newer driver-prefix syntax that has no TYPE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_type: Option<ExternalDataSourceType>,
    /// True when the endpoint references a stored credential
    /// (`CREDENTIAL = <name>`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub credential_referenced: bool,
    /// `PUSHDOWN = ON` (`Some(true)`) pushes computation to the remote
    /// endpoint; `OFF` is `Some(false)`. Omitted when not specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushdown: Option<bool>,
}

/// Endpoint class of a T-SQL external data source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ExternalDataSourceType {
    /// `TYPE = HADOOP` — a Hadoop / HDFS cluster.
    Hadoop,
    /// `TYPE = BLOB_STORAGE` — an Azure blob / object store.
    BlobStorage,
    /// `TYPE = RDBMS` — a remote relational database (elastic query).
    Rdbms,
    /// `TYPE = SHARD_MAP_MANAGER` — a sharded database map.
    ShardMapManager,
}

/// `CREATE SERVER … FOREIGN DATA WRAPPER` (SQL/MED foreign server,
/// PostgreSQL FDW) statement properties. Registers a federated endpoint
/// reached through a foreign-data wrapper. The wrapper name is the
/// discriminator: a network wrapper (`postgres_fdw`, `mysql_fdw`,
/// `oracle_fdw`, …) reaches a remote system; `file_fdw` reads server-side
/// files. OPTION values are not surfaced (they can name hosts).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ForeignServerFacts {
    /// Lowercased foreign-data-wrapper name (the `FOREIGN DATA WRAPPER`
    /// operand). Omitted only when the clause is malformed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper: Option<String>,
    /// True when a `TYPE '…'` clause is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub type_present: bool,
    /// True when an `OPTIONS (…)` clause is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub options_present: bool,
}

/// `ALTER SERVER CONFIGURATION SET …` (T-SQL) statement properties. A
/// server-instance-level reconfiguration. The `subsystem` is the recognition
/// discriminator: the first word of the configuration area being changed,
/// lowercased (`process` for `PROCESS AFFINITY`, `diagnostics` for
/// `DIAGNOSTICS LOG`, `buffer` for `BUFFER POOL EXTENSION`, `hadr` for
/// `HADR CLUSTER CONTEXT`, `failover` for `FAILOVER CLUSTER PROPERTY`,
/// `softnuma`, `memory_optimized`, …). Which subsystems are sensitive
/// (filesystem / availability surfaces) is a policy decision left to the
/// rule layer.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ServerConfigurationFacts {
    /// Lowercased configuration subsystem (the first word after `SET`).
    /// Omitted only when the `SET` clause is malformed / absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem: Option<String>,
}

/// MySQL `LOAD DATA … INFILE` (bulk file ingestion) statement properties.
/// `local` is the security-relevant axis — `LOAD DATA LOCAL INFILE` reads from
/// the *client* host (an abuse vector, disabled by default in hardened
/// configs); without it the path is read from the database server's filesystem
/// (requires the FILE privilege). The path and any recognized cloud-storage
/// scheme are surfaced; whether either is sensitive is a rule-layer verdict.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct MysqlLoadDataFacts {
    /// `LOCAL` modifier present (client-side read).
    #[serde(default, skip_serializing_if = "is_false")]
    pub local: bool,
    /// Dequoted `INFILE` path literal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub infile_path: Option<WrittenText>,
    /// Cloud-storage vendor classified from the path scheme, when recognized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_scheme: Option<CloudVendor>,
    /// `REPLACE` or `IGNORE` before `INTO TABLE`: what becomes of a row
    /// loaded that has a unique key's value of a row already there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_rows: Option<crate::facts::query::ConflictHandling>,
}

/// Whether a scheduled `EVENT` fires once or repeatedly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EventScheduleKind {
    /// `AT <timestamp>` — fires exactly once.
    OneTime,
    /// `EVERY <interval>` — fires repeatedly on an interval.
    Recurring,
}

/// Whether a scheduled `EVENT` is enabled, disabled, or disabled only on
/// replicas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EventEnableState {
    /// `ENABLE` (or unwritten — the default).
    Enable,
    /// `DISABLE`.
    Disable,
    /// `DISABLE ON SLAVE` — enabled on the source, disabled on replicas.
    DisableOnSlave,
}

/// Whether the statement creates or alters the scheduled event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EventAction {
    Create,
    Alter,
}

/// A `DEFINER =` security-context clause — the account a routine runs under.
/// The body executes with the definer's privileges regardless of who invokes
/// it; the named account is therefore a privilege-delegation surface (whether
/// a given account is privileged is policy, expressed against `user`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DefinerFacts {
    /// True when an explicit account is named (not `CURRENT_USER`); the body
    /// runs under that account's privileges regardless of the invoker.
    #[serde(default, skip_serializing_if = "is_false")]
    pub explicit: bool,
    /// The definer user name (dequoted), when explicit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<WrittenText>,
    /// The host part of a `user@host` definer, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<WrittenText>,
}

/// `SQL SECURITY` mode of a MySQL view — whose privileges its query runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ViewSqlSecurity {
    /// Runs with the definer account's privileges (the MySQL default) — the
    /// view can expose data the caller could not read directly.
    Definer,
    /// Runs with the invoking caller's own privileges.
    Invoker,
}

/// `CHECK OPTION` enforcement level on an updatable view — whether rows
/// written through the view must satisfy the view's own condition only,
/// or every underlying view's condition as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ViewCheckOption {
    /// Writes are checked against this view's condition only.
    Local,
    /// Writes are checked against this view's condition and every
    /// underlying view's condition.
    Cascaded,
}

/// `CREATE VIEW` security-context facts. MySQL states the context as a
/// prelude (`DEFINER =`, `SQL SECURITY { DEFINER | INVOKER }`); PostgreSQL
/// states it as options in the `WITH (...)` list (`security_invoker`,
/// `security_barrier`). Whether a given account or mode is acceptable is
/// policy, expressed against these fields.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ViewFacts {
    /// Each column the view's column list names, in order: `CREATE
    /// [MATERIALIZED] VIEW v (a, b) AS …` or `ALTER VIEW v (a, b) AS …`.
    /// Each has the name the view gives the query's column at its
    /// position, and the type, `NOT NULL`, comment and masking policy the
    /// list writes for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<TableColumnFacts>,
    /// The `DEFINER =` account, when present (absent / `CURRENT_USER` → `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definer: Option<DefinerFacts>,
    /// The `SQL SECURITY { DEFINER | INVOKER }` mode, when stated explicitly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql_security: Option<ViewSqlSecurity>,
    /// PostgreSQL `WITH (security_invoker = ...)`, or `ALTER VIEW … SET
    /// (security_invoker = ...)`: `true` runs the view's
    /// query with the calling user's privileges and row-level security;
    /// `false` (the PostgreSQL default) runs it as the view owner, which can
    /// bypass the caller's row-level security policies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_invoker: Option<bool>,
    /// PostgreSQL `WITH (security_barrier = ...)`, or `ALTER VIEW … SET (…)`
    /// of it: whether the view prevents
    /// functions in outer queries from being pushed down into the view and
    /// seeing rows its condition would hide.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_barrier: Option<bool>,
    /// `CHECK OPTION` enforcement on an updatable view, when stated
    /// (PostgreSQL `WITH (check_option = ...)` or `ALTER VIEW … SET (…)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_option: Option<ViewCheckOption>,
    /// Snowflake `CREATE SECURE [MATERIALIZED] VIEW`: the view's definition
    /// is shown only to its owner, and the optimizer keeps a query's
    /// functions from seeing rows the view's filters hide.
    #[serde(default, skip_serializing_if = "is_false")]
    pub secure: bool,
    /// Snowflake `CREATE INTERACTIVE MATERIALIZED VIEW`: a view an
    /// interactive warehouse serves.
    #[serde(default, skip_serializing_if = "is_false")]
    pub interactive: bool,
    /// The data source a Databricks temporary view reads instead of a
    /// query: `CSV` in `CREATE TEMPORARY VIEW v USING CSV OPTIONS (path
    /// '…')`; or the format a materialized view stores its rows in
    /// (Redshift's `USING ICEBERG`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_source: Option<IdentName>,
    /// The entries of that data source's `OPTIONS (…)`, in order: the
    /// files' `path`, a JDBC `url`, `user` and `password`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_options: Vec<SettingFacts>,
    /// The pipeline expectations a materialized view's column list
    /// declares, in order, as a table's are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expectations: Vec<ExpectationFacts>,
    /// The constraints a materialized view's column list declares, in
    /// order, as a table's are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<TableConstraintFacts>,
    /// The row access policy, or Databricks row filter, the statement
    /// creates the object with, and the columns it is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_access_policy: Option<PolicyUseFacts>,
    /// The aggregation policy it is created with, and its `ENTITY KEY`
    /// columns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregation_policy: Option<PolicyUseFacts>,
    /// The join policy it is created with, and its `ALLOWED JOIN KEYS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_policy: Option<PolicyUseFacts>,
    /// The tags it is created with, each with its value: Snowflake `WITH
    /// TAG (t = 'v')`, BigQuery `OPTIONS(tags = [('k', 'v')])`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<TagValueFacts>,
    /// Snowflake `WITH CONTACT (purpose = contact, …)`, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<ContactFacts>,
    /// Snowflake `WITH DATA METRIC FUNCTION (f ON (col, …), …)`, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_metric_functions: Vec<MetricFunctionFacts>,
    /// T-SQL `WITH ENCRYPTION`: the view's definition is hidden in the
    /// catalog.
    #[serde(default, skip_serializing_if = "is_false")]
    pub encrypted: bool,
    /// How the view depends on what it reads: T-SQL `WITH SCHEMABINDING`,
    /// Redshift `WITH NO SCHEMA BINDING`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_binding: Option<SchemaBinding>,
    /// BigQuery `OPTIONS(privacy_policy = '…')`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_policy: Option<PrivacyPolicyFacts>,
    /// The view is a temporary view, which the session that made it holds:
    /// one it creates `TEMP` / `TEMPORARY`, or one written as a temporary
    /// object's name (Redshift `#v`). `ddl.options.temporary` is the keyword
    /// alone.
    #[serde(default, skip_serializing_if = "is_false")]
    pub temporary: bool,
    /// Databricks `CREATE GLOBAL TEMPORARY VIEW`: a temporary view every
    /// session sees, in the `global_temp` schema.
    #[serde(default, skip_serializing_if = "is_false")]
    pub global_temporary: bool,
    /// Databricks `WITH SCHEMA …`: how the view follows changes to the
    /// columns its query reads. Absent where not written (`compensation`
    /// applies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_mode: Option<ViewSchemaMode>,
    /// Databricks `NOCOPY *` of `CREATE OR REPLACE VIEW`: the replaced
    /// view's grants, comments and tags are dropped. `COPY *` keeps them:
    /// `ddl.options.copy_grants`, `copy_comments` and `copy_tags`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub nocopy: bool,
    /// BigQuery `AS REPLICA OF source`: the materialized view whose rows
    /// this one replicates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica_of: Option<TableRef>,
    /// Databricks `WITH METRICS`: a metric view, whose body is a YAML
    /// document, not a query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<MetricViewFacts>,
    /// The text of the view's `COMMENT [=] '…'`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<WrittenText>,
    /// Where a materialized view's files are: Redshift's `LOCATION '…'`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<super::url::UrlFacts>,
    /// Each `CLUSTER BY` key of a materialized view, as written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cluster_by: Vec<WrittenText>,
    /// Each partition key of a materialized view, as written: BigQuery's
    /// `PARTITION BY expr`, a column or a transform (`DAY(placed_at)`) of
    /// `PARTITIONED BY (…)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partition_by: Vec<WrittenText>,
    /// Redshift `DISTSTYLE` of a materialized view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dist_style: Option<DistStyle>,
    /// Redshift `DISTKEY (col)` of a materialized view.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dist_key_present: bool,
    /// Redshift `SORTKEY` strategy of a materialized view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<SortKeySpec>,
    /// Redshift `BACKUP { YES | NO }` of a materialized view: whether it is
    /// in the cluster's snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupMode>,
    /// The collation the view's query takes unless it writes one: Databricks
    /// `DEFAULT COLLATION`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_collation: Option<WrittenText>,
    /// The view properties the statement sets or removes, in order, as a
    /// table's are: the entries of `TBLPROPERTIES (…)` on `CREATE
    /// [MATERIALIZED] VIEW`, then its options written `KEY = value`
    /// (Snowflake `CHANGE_TRACKING = TRUE`) and the entries of its `OPTIONS
    /// (…)` (BigQuery); the entries of `ALTER [MATERIALIZED] VIEW … SET
    /// TBLPROPERTIES (…)` and of `… UNSET TBLPROPERTIES (…)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<SettingFacts>,
    /// `ALTER [MATERIALIZED] VIEW … ADD ROW ACCESS POLICY …`, or a `CREATE
    /// [MATERIALIZED] VIEW … WITH ROW ACCESS POLICY …`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub row_access_policy_added: bool,
    /// `ALTER [MATERIALIZED] VIEW … DROP ROW ACCESS POLICY …` or
    /// `… DROP ALL ROW ACCESS POLICIES`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub row_access_policy_removed: bool,
    /// `ALTER [MATERIALIZED] VIEW … DROP ALL ROW ACCESS POLICIES`: every row access policy
    /// on the view is detached (also sets `row_access_policy_removed`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub drop_all_row_access_policies: bool,
    /// `ALTER [MATERIALIZED] VIEW … ALTER COLUMN … SET MASKING POLICY …` or
    /// `… SET PROJECTION POLICY …`, or a `CREATE [MATERIALIZED] VIEW` whose
    /// column list puts a masking or projection policy on a column.
    #[serde(default, skip_serializing_if = "is_false")]
    pub masking_policy_added: bool,
    /// `ALTER [MATERIALIZED] VIEW … ALTER COLUMN … UNSET MASKING POLICY` or
    /// `… UNSET PROJECTION POLICY`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub masking_policy_removed: bool,
    /// `ALTER VIEW … UNSET AGGREGATION POLICY` or
    /// `ALTER VIEW … UNSET JOIN POLICY`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub aggregation_policy_removed: bool,
    /// The action an `ALTER [MATERIALIZED] VIEW` performs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ViewAlterActionKind>,
    /// `… AS query WITH NO DATA`: the materialized view is made empty and
    /// its query is not run.
    #[serde(default, skip_serializing_if = "is_false")]
    pub with_no_data: bool,
}

/// The action an `ALTER VIEW` or `ALTER MATERIALIZED VIEW` statement
/// performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ViewAlterActionType"))]
pub enum ViewAlterActionKind {
    /// `SET OPTIONS (…)` (BigQuery) or `SET (…)` (PostgreSQL).
    SetOptions,
    /// BigQuery `ALTER COLUMN <col> SET OPTIONS (…)`.
    SetColumnOptions,
    /// `RENAME TO <new_name>`.
    Rename,
    /// `RENAME [COLUMN] <old> TO <new>`.
    RenameColumn,
    /// `SET SECURE`.
    SetSecure,
    /// `UNSET SECURE`.
    UnsetSecure,
    /// `SET COMMENT = …`.
    SetComment,
    /// `UNSET COMMENT`.
    UnsetComment,
    /// `SET CHANGE_TRACKING = …`.
    SetChangeTracking,
    /// `SET TAG …`.
    SetTag,
    /// `UNSET TAG …`.
    UnsetTag,
    /// `ADD ROW ACCESS POLICY …`.
    AddRowAccessPolicy,
    /// `DROP ROW ACCESS POLICY …`.
    DropRowAccessPolicy,
    /// `DROP ALL ROW ACCESS POLICIES`.
    DropAllRowAccessPolicies,
    /// `SET AGGREGATION POLICY …`.
    SetAggregationPolicy,
    /// `UNSET AGGREGATION POLICY`.
    UnsetAggregationPolicy,
    /// `SET JOIN POLICY …`.
    SetJoinPolicy,
    /// `UNSET JOIN POLICY`.
    UnsetJoinPolicy,
    /// A masking or projection policy or a tag set or unset on a column,
    /// or a masking or projection policy on the view.
    AlterColumn,
    /// `ADD [COLUMN] …`.
    AddColumn,
    /// A data metric function or its schedule added, dropped, set or
    /// unset.
    DataMetricFunction,
    /// `[SET] OWNER TO <principal>`: the principal is `ddl.new_owner`.
    OwnerTo,
    /// `AS <query>`: a new definition of the view.
    Definition,
    /// Databricks `SET TBLPROPERTIES (…)`: the entries are
    /// `ddl.view.properties`.
    SetTblProperties,
    /// Databricks `UNSET TBLPROPERTIES (…)`: the keys are
    /// `ddl.view.properties`, each `unset`.
    UnsetTblProperties,
    /// An action not read.
    Unknown,
}

/// Timing of a trigger relative to the row change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TriggerTiming {
    Before,
    After,
    /// `INSTEAD OF`: the write itself does not happen; the trigger's do.
    InsteadOf,
}

/// The DML event a trigger fires on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TriggerEvent {
    Insert,
    Update,
    Delete,
    Truncate,
}

/// Whether a trigger runs for each row or once for each statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TriggerForEach {
    Row,
    Statement,
}

/// What a trigger that is on no table is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TriggerScope {
    /// The database: T-SQL's `ON DATABASE`, a PostgreSQL event trigger.
    Database,
    /// The server: T-SQL's `ON ALL SERVER`.
    Server,
}

/// What a statement that defines a trigger says: what it is on, when it runs
/// and for which events. The body's inner SQL is analyzed independently, so a
/// trigger that grants privileges or drops a table on write surfaces through
/// the normal rule corpus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CreateTriggerFacts {
    /// When it runs against the change that fires it. T-SQL's `FOR` is
    /// `after`. Absent for a PostgreSQL event trigger, whose event says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<TriggerTiming>,
    /// The event a trigger on a table fires on, where it is one alone;
    /// `events` lists them all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<TriggerEvent>,
    /// Every event a trigger on a table or a view fires on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<TriggerEvent>,
    /// The columns of PostgreSQL's `UPDATE OF a, b`: an update that assigns
    /// none of them does not fire it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub update_columns: Vec<IdentName>,
    /// Whether it runs for each row or once for each statement: T-SQL's for
    /// each statement, MySQL's for each row. Absent for one on no table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_each: Option<TriggerForEach>,
    /// The `DEFINER =` security context, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definer: Option<DefinerFacts>,
    /// An inline body is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub body_present: bool,
    /// The table or view the trigger is on (`ON <table>`); the trigger
    /// itself is `ddl.target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<TableRef>,
    /// What a trigger on no table is of: the database, or the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<TriggerScope>,
    /// The events of a trigger on no table: T-SQL's DDL and logon events and
    /// event groups (`DROP_TABLE`, `LOGON`), a PostgreSQL event trigger's
    /// (`ddl_command_end`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_events: Vec<IdentName>,
}

/// What a `DROP TRIGGER` names besides the triggers it drops, which are
/// `ddl.targets`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DropTriggerFacts {
    /// What its `ON` names: the table the trigger is on (PostgreSQL), or
    /// the database or the server a DDL or logon trigger is of (T-SQL's `ON
    /// DATABASE`, `ON ALL SERVER`).
    pub on: TriggerOnFacts,
}

/// What a `DROP TRIGGER`'s `ON` names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerOnFacts {
    /// `ON <table>`: the table the trigger is on.
    Table { table: TableRef },
    /// `ON DATABASE`: a DDL trigger of the database the statement runs in; also
    /// PostgreSQL's `DROP EVENT TRIGGER`, which writes no `ON`.
    Database,
    /// `ON ALL SERVER`: a DDL or logon trigger of the server.
    Server,
}

/// MySQL `CREATE EVENT` / `ALTER EVENT` — a scheduled SQL job that runs its
/// `DO` body on a schedule. The body's inner SQL is analyzed independently, so
/// dangerous scheduled statements surface through the normal rule corpus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct EventFacts {
    /// Whether the event is being created or altered.
    pub action: EventAction,
    /// The `DEFINER =` security context, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definer: Option<DefinerFacts>,
    /// Schedule kind (one-time vs recurring). Present for `CREATE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_kind: Option<EventScheduleKind>,
    /// An `ON SCHEDULE` clause is present (a reschedule, for `ALTER`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub schedule_present: bool,
    /// `ON COMPLETION PRESERVE` — the event survives after firing.
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_completion_preserve: bool,
    /// Explicit enable state, when written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_state: Option<EventEnableState>,
    /// A `RENAME TO` clause is present (`ALTER`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub rename: bool,
    /// A `DO <statement>` body is present (rebinds the scheduled SQL on
    /// `ALTER`; always present on `CREATE`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub body_present: bool,
}

/// `CREATE USER MAPPING` (SQL/MED user mapping, PostgreSQL FDW) statement
/// properties. Attaches per-local-role credentials for a foreign server.
/// `FOR PUBLIC` maps every local role. The remote password value is masked
/// from output surfaces; the `options` carry the raw entries for credential
/// detection.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct UserMappingFacts {
    /// Foreign-server name the mapping targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// True when the mapping is `FOR PUBLIC` — it applies to every local role.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_public: bool,
    /// `OPTIONS (…)` entries (the remote connection settings, including the
    /// user and password).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<SettingFacts>,
}

/// `CREATE FOREIGN TABLE` (SQL/MED foreign table, PostgreSQL FDW) statement
/// properties. Exposes a remote relation locally; queries against it reach
/// the foreign server across the instance boundary. Column definitions are
/// not surfaced — only the binding to the foreign server matters for
/// governance.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ForeignTableFacts {
    /// Foreign-server name the table is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// True for the `PARTITION OF parent` form.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_partition: bool,
    /// True when an `OPTIONS (…)` clause is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub options_present: bool,
}

/// Table-selection filter on `IMPORT FOREIGN SCHEMA`. `all` imports every
/// remote table; `except` imports all but a named few; `limit_to` imports only
/// the named tables. `all` and `except` expose (nearly) the whole remote schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ImportFilterMode {
    All,
    LimitTo,
    Except,
}

/// `IMPORT FOREIGN SCHEMA` (SQL/MED bulk remote-table import, PostgreSQL FDW).
/// Exposes a remote schema's tables locally in one statement — the bulk sibling
/// of `CREATE FOREIGN TABLE`. The filter mode determines how much of the remote
/// schema is exposed; the named table list itself is not surfaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ImportForeignSchemaFacts {
    /// Foreign-server name the import pulls through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Remote schema being imported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_schema: Option<String>,
    /// Local schema the foreign tables land in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_schema: Option<String>,
    /// Table-selection filter mode.
    pub filter_mode: ImportFilterMode,
    /// True when an `OPTIONS (…)` clause is present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub options_present: bool,
}

/// Databricks pipeline flow properties: `CREATE FLOW … AS {AUTO CDC |
/// APPLY CHANGES | INSERT} [ONCE] INTO …`, or the statement `APPLY CHANGES
/// INTO …`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FlowFacts {
    /// What the flow does with its rows.
    #[serde(default)]
    pub mode: FlowMode,
    /// `ONCE` is written: the flow runs one time, as a backfill does.
    #[serde(default, skip_serializing_if = "is_false")]
    pub once: bool,
    /// The flow's name, as `CREATE FLOW <name>` writes it. Absent for
    /// `APPLY CHANGES INTO` and a streaming table's `FLOW` clause, which
    /// name none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<super::identity::TableRef>,
    /// The table the flow writes: a streaming table's `FLOW` clause writes
    /// the table it creates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<super::identity::TableRef>,
    /// The relation a change flow reads, where it names one. An insert
    /// flow's query is the flow's body, read as a statement of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<super::identity::TableRef>,
    /// A change flow reads a snapshot query (`FROM SNAPSHOT (…)`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub from_snapshot: bool,
    /// The columns of a change flow's `KEYS (…)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<IdentName>,
    /// The expression of a change flow's `SEQUENCE BY`, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_by: Option<super::identity::WrittenText>,
    /// The number of `STORED AS SCD TYPE <n>`: `1` keeps the latest row
    /// per key, `2` keeps each version. Absent where not written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scd_type: Option<u8>,
    /// `APPLY AS DELETE WHEN <condition>` is written: a source row that
    /// matches deletes its key's row.
    #[serde(default, skip_serializing_if = "is_false")]
    pub apply_as_delete: bool,
    /// `APPLY AS TRUNCATE WHEN <condition>` is written: a source row that
    /// matches empties the target.
    #[serde(default, skip_serializing_if = "is_false")]
    pub apply_as_truncate: bool,
    /// `IGNORE NULL UPDATES` is written.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_null_updates: bool,
}

/// What a pipeline flow does with its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FlowMode {
    /// `AUTO CDC [ONCE] INTO`: applies the source's changes by key.
    #[default]
    AutoCdc,
    /// `APPLY CHANGES INTO`: the earlier spelling of `AUTO CDC`.
    ApplyChanges,
    /// `INSERT [ONCE] INTO … BY NAME`: appends its query's rows.
    Insert,
}

/// CREATE / ALTER FUNCTION statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FunctionFacts {
    /// Function body facts. Present only for a statement that defines the
    /// body (CREATE FUNCTION, or a T-SQL ALTER FUNCTION restating it, kind
    /// `alter_function`) with a parseable body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<FunctionBodyFacts>,
    /// ALTER actions in source order. Empty for CREATE.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<FunctionAlterAction>,
    /// The shared library a function's native code is read from: MySQL
    /// `SONAME 'lib'`, or the object file a PostgreSQL `LANGUAGE C` function
    /// names (`AS 'obj_file'`). Such a function runs native code inside the
    /// server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loadable_library: Option<WrittenText>,
    /// The symbol a `LANGUAGE C` function runs in its `loadable_library`
    /// (`AS 'obj_file', 'link_symbol'`). Omitted where none is written: the
    /// symbol is then the function's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_symbol: Option<WrittenText>,
    /// The language a `CREATE FUNCTION` names, in lower case (`python`,
    /// `javascript`, `scala`), or `sql` where it names none. A Hive-style
    /// `CREATE FUNCTION f AS '<class>'` is `java`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// The files a Hive-style function loads with `USING { JAR | FILE |
    /// ARCHIVE } '<uri>'`, or a Snowflake function with `IMPORTS = ( … )`,
    /// in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<LoadedFileFacts>,
    /// Snowflake `HANDLER = '<handler>'`: the class and method, or the
    /// function, in the code `resources` holds that runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<super::identity::WrittenText>,
    /// Each package a Snowflake `PACKAGES = ( … )` names, such as
    /// `com.snowflake:snowpark:latest`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<super::identity::WrittenText>,
    /// MySQL `DEFINER =` security context declared on `CREATE FUNCTION`.
    /// The body executes under this account's privileges regardless of
    /// the invoker. `None` when absent (`CURRENT_USER` / no clause).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definer: Option<DefinerFacts>,
    /// The rights the function's body runs with, as the `EXECUTE AS`,
    /// `SECURITY` or `SQL SECURITY` of a statement that defines it, or of
    /// an `ALTER` that sets them, writes them. Omitted where none is
    /// written, and for any other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_as: Option<ProcedureExecuteAsMode>,
    /// Where `runs_as` is `user`, the user T-SQL's `EXECUTE AS '<user>'`
    /// names, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_as_user: Option<IdentName>,
    /// Snowflake `CREATE SECURE FUNCTION`: the definition is shown only to
    /// the owner.
    #[serde(default, skip_serializing_if = "is_false")]
    pub secure: bool,
}

/// CREATE FUNCTION body properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FunctionBodyFacts {
    /// SQL statement kinds present anywhere in the function body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statement_kinds: Vec<FunctionBodyStatementKind>,
    /// Total count of leaf statements anywhere in the body,
    /// recursively across `BEGIN` / `IF` / `WHILE` / `FOR` / `LOOP` /
    /// `REPEAT` / `CASE` / `TRY-CATCH`.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub statements_count: usize,
    /// Dynamic-SQL call sites in the body. Each entry exposes the
    /// `surface` it came from (Snowflake `EXECUTE IMMEDIATE`, T-SQL
    /// `EXEC` / `sp_executesql`, etc.), the structural shape of its
    /// argument (`literal` / `variable` / `concat` / `format` /
    /// `unknown`), and its parameterization mode (`none` /
    /// `positional_using` / `named_params` / `not_applicable`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_sql_calls: Vec<DynamicSqlCall>,
    /// The function's named parameters, in order, each with its type.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<crate::facts::policy::PolicyArgument>,
    /// The expression a body written as `RETURN <expr>` returns (a
    /// Databricks SQL function, such as a column mask or a row filter).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<crate::facts::expr::Expr>,
    /// Every value `returns` can give: each result of a `CASE`, and of a call
    /// that returns one of its arguments (`IF`, `COALESCE`), without its
    /// casts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terminal_returns: Vec<crate::facts::expr::Expr>,
    /// For each value of `terminal_returns`, in the same order, whether it
    /// is one of the function's parameters returned unchanged. A mask whose
    /// every value is its parameter unchanged hides nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terminal_flows: Vec<crate::facts::policy::MaskTerminalFlow>,
}

#[inline]
fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

/// SQL statement kinds recognized within a function body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "FunctionBodyStatementType"))]
pub enum FunctionBodyStatementKind {
    /// `EXECUTE IMMEDIATE <expr>` — the SQL surface for dynamic SQL.
    ExecuteImmediate,
}

/// One action from an ALTER FUNCTION statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FunctionAlterAction {
    pub kind: FunctionAlterActionKind,
    /// SET PROPERTIES clause content. Present only when `kind == set_properties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<FunctionPropertiesFacts>,
}

/// The action type from an ALTER FUNCTION statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "FunctionAlterActionType"))]
pub enum FunctionAlterActionKind {
    /// `RENAME TO <new_name>`.
    Rename,
    /// `SET SECURE`.
    SetSecure,
    /// `UNSET SECURE`.
    UnsetSecure,
    /// `SET <properties…>`.
    SetProperties,
    /// `UNSET <properties…>`.
    UnsetProperties,
    /// `SET TAG …`.
    SetTag,
    /// `UNSET TAG …`.
    UnsetTag,
    /// External function: `SET API_INTEGRATION = …`.
    SetApiIntegration,
    /// External function: `SET HEADERS = (…)`.
    SetHeaders,
    /// External function: `SET CONTEXT_HEADERS = (…)`.
    SetContextHeaders,
    /// External function: `SET MAX_BATCH_ROWS = <integer>`.
    SetMaxBatchRows,
    /// External function: `SET COMPRESSION = <type>`.
    SetCompression,
    /// External function: `SET REQUEST_TRANSLATOR = <udf>`.
    SetRequestTranslator,
    /// External function: `SET RESPONSE_TRANSLATOR = <udf>`.
    SetResponseTranslator,
    /// `[SET] OWNER TO <principal>`: the principal is `ddl.new_owner`.
    OwnerTo,
    /// PostgreSQL's options or MySQL's characteristics, such as `SECURITY
    /// DEFINER`, `SET search_path = public` or `SQL SECURITY INVOKER`. The
    /// rights they set are `runs_as`.
    SetCharacteristics,
    /// PostgreSQL's `SET SCHEMA <schema>`.
    SetSchema,
    /// PostgreSQL's `[NO] DEPENDS ON EXTENSION <extension>`.
    DependsOnExtension,
    /// Unclassified action (defensive parsing fallback).
    Unknown,
}

/// Properties set by an `ALTER FUNCTION … SET <properties…>` clause.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct FunctionPropertiesFacts {
    /// Property keys present in the SET clause.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<FunctionPropertyKey>,
}

/// A property key from a function SET clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FunctionPropertyKey {
    ExternalAccessIntegrations,
    Secrets,
    LogLevel,
    TraceLevel,
    Comment,
    /// Property key not enumerated above.
    Other,
}

/// CREATE / ALTER / DROP PROCEDURE statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ProcedureFacts {
    /// Procedure body facts. Present only for a statement that defines the
    /// body (CREATE PROCEDURE, or a T-SQL ALTER PROCEDURE restating it, kind
    /// `alter_procedure`) with a parseable body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<ProcedureBodyFacts>,
    /// ALTER actions in source order. Empty for CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ProcedureAlterAction>,
    /// MySQL `DEFINER =` security context declared on `CREATE PROCEDURE`.
    /// The body executes under this account's privileges regardless of
    /// the invoker. `None` when absent (`CURRENT_USER` / no clause).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definer: Option<DefinerFacts>,
    /// The rights the procedure runs with: for a statement that defines
    /// it, the `EXECUTE AS` it names or else the dialect's default
    /// (Snowflake runs a procedure as its owner); for an `ALTER`, the
    /// `EXECUTE AS`, `SECURITY` or `SQL SECURITY` it sets. Omitted where
    /// neither says, and for any other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_as: Option<ProcedureExecuteAsMode>,
    /// Where `runs_as` is `user`, the user T-SQL's `EXECUTE AS '<user>'`
    /// names, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_as_user: Option<IdentName>,
    /// Snowflake `CREATE SECURE PROCEDURE`: the definition is shown only
    /// to the owner.
    #[serde(default, skip_serializing_if = "is_false")]
    pub secure: bool,
    /// The files a Snowflake procedure loads with `IMPORTS = ( … )`, in
    /// order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<LoadedFileFacts>,
    /// Snowflake `HANDLER = '<handler>'`: the class and method, or the
    /// function, in the code `resources` holds that runs. A procedure
    /// that names one may have no body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<super::identity::WrittenText>,
    /// Each package a Snowflake `PACKAGES = ( … )` names, such as
    /// `com.snowflake:snowpark:latest`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<super::identity::WrittenText>,
}

/// Properties of a body: a procedure's (`ddl.procedure.body`) or a T-SQL
/// trigger's (`ddl.trigger_body`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ProcedureBodyFacts {
    /// SQL statement kinds present anywhere in the body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statement_kinds: Vec<ProcedureBodyStatementKind>,
    /// Total count of leaf statements anywhere in the body,
    /// recursively across `BEGIN` / `IF` / `WHILE` / `FOR` / `LOOP` /
    /// `REPEAT` / `CASE` / `TRY-CATCH`.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub statements_count: usize,
    /// Dynamic-SQL call sites in the body. See `DynamicSqlCall` for the
    /// per-call axes; same shape as `function.body.dynamic_sql_calls`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_sql_calls: Vec<DynamicSqlCall>,
    /// `EXECUTE AS { OWNER | CALLER | RESTRICTED CALLER | SELF | '<user>' }`
    /// clause declared on the statement defining a procedure (e.g. T-SQL
    /// `WITH EXECUTE AS OWNER`, Snowflake `EXECUTE AS CALLER`). `None`
    /// when the clause is absent, and for a trigger's body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_as_mode: Option<ProcedureExecuteAsMode>,
    /// Where `execute_as_mode` is `user`, the user the clause names, as
    /// written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_as_user: Option<IdentName>,
}

/// A single dynamic-SQL call site. Exposes three orthogonal axes:
/// which dynamic-SQL surface produced it, the structural shape of its
/// argument, and whether the surface is parameterized.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DynamicSqlCall {
    pub surface: DynamicSqlSurface,
    pub argument: DynamicSqlArg,
    pub parameterization: DynamicSqlParameterization,
    /// The server the call sends its SQL to, by the name it writes:
    /// `OPENQUERY(srv, …)`'s linked server, T-SQL `EXEC (…) AT srv`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<IdentName>,
    /// The parameter of the procedure or function whose body makes the
    /// call, where the argument is that parameter written alone (`EXEC
    /// (@sql)`, `EXECUTE IMMEDIATE :q`, PL/pgSQL `EXECUTE q`, MySQL
    /// `PREPARE s FROM p_sql`), or a variable holding a copy of it (`SET
    /// @s = @sql; EXEC (@s)`): the routine runs the text its caller
    /// passes. Absent for any other argument.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument_parameter: Option<IdentName>,
    /// Inter-procedural taint provenance chain — empty for direct
    /// intra-procedural findings, populated when this call is the
    /// witness location for a finding whose dynamic-SQL sink lives
    /// inside a called procedure. Each step in the chain is tagged
    /// by role (Assignment / CallSite / Sink) so report renderers
    /// can walk the laundering route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<TaintWitnessSpanFact>,
    /// Points where untrusted values are placed into the dynamically
    /// built SQL string, each tagged by its position and quoting. Empty
    /// when none were identified.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taint_splices: Vec<DynamicSqlSplice>,
}

/// Where an untrusted value is placed within a dynamically built SQL
/// string, relative to SQL's lexical structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DynamicSqlSplicePosition {
    /// Inside a quoted string literal (for example `... '<value>' ...`).
    StringLiteral,
    /// An identifier/name position, such as a table name, a column name
    /// in a definition, or an assigned/inserted column name. Identifier
    /// quoting is the appropriate protection in this position.
    Identifier,
    /// Outside any quoted string literal and not a clear identifier
    /// position — a value, predicate, or projection position. A quoted
    /// identifier here denotes a column reference, so it is not treated
    /// as a quoting mismatch.
    Bare,
    /// The placement could not be determined.
    Unknown,
}

/// The quoting function (if any) applied to an untrusted value before it
/// is placed into a dynamically built SQL string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DynamicSqlSpliceQuoting {
    /// No quoting function — the value is placed directly.
    Raw,
    /// Wrapped by an identifier-quoting function (delimits an identifier).
    IdentifierQuoted,
    /// Wrapped by a string-literal-quoting function (escapes string contents).
    LiteralQuoted,
    /// Each single quote in the value is written twice (`REPLACE`): inside a
    /// quoted string the value stays text, and anywhere else it is raw.
    QuotesDoubled,
}

/// A single point where an untrusted value is placed into a dynamically
/// built SQL string: where it lands in the SQL structure, and how (if at
/// all) it was quoted. A mismatch between the two — for example
/// identifier quoting used inside a string literal — means the quoting
/// does not neutralize the value in that position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DynamicSqlSplice {
    pub position: DynamicSqlSplicePosition,
    pub quoting: DynamicSqlSpliceQuoting,
}

/// One step in the inter-procedural taint laundering route. Span is
/// represented by its byte offsets into the original SQL source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TaintWitnessSpanFact {
    pub start: u32,
    pub end: u32,
    pub role: TaintWitnessRoleFact,
}

/// Role of one step in a taint laundering route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TaintWitnessRoleFact {
    Assignment,
    CallSite,
    Sink,
}

/// Dynamic-SQL execution surface. Each kind maps to a specific
/// dialect's syntax for executing a string as SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "DynamicSqlSurfaceKind"))]
pub enum DynamicSqlSurface {
    /// Snowflake / BigQuery / Databricks `EXECUTE IMMEDIATE`.
    ExecuteImmediate,
    /// T-SQL `EXEC(@sql)` (parenthesized dynamic-SQL form).
    MssqlExecDynamic,
    /// T-SQL `EXEC sp_executesql @sql, @params, @p = @x`.
    MssqlSpExecutesql,
    /// PostgreSQL/MySQL `PREPARE`.
    Prepare,
    /// A function that sends SQL text to another server to run: PostgreSQL's
    /// `dblink_exec(connstr, sql)` and dblink's other functions, T-SQL's
    /// `OPENQUERY` and `OPENROWSET`.
    DblinkExec,
    /// T-SQL `EXEC <named_proc> args` resolved to a procedure whose
    /// body contains a dynamic-SQL sink; the inter-procedural
    /// taint engine synthesizes this surface to mark the call site as
    /// the finding witness location.
    MssqlExecProcCall,
    /// Dialect-neutral counterpart for `CALL <proc>(args)` —
    /// Snowflake, BigQuery, PostgreSQL, MySQL, Databricks.
    CallProcCall,
    /// psql's `\gexec`: each value the query before it returns runs as a
    /// statement, text the script does not hold.
    PsqlGexec,
    /// An argument a routine of the dialect runs as SQL text in the
    /// session: T-SQL's `sp_prepare`, `sp_cursoropen` and
    /// `sp_execute_external_script`'s `@input_data_1`, PostgreSQL's
    /// `query_to_xml`.
    RoutineArgument,
    /// SQL text a job runs later, in a session of its own: a SQL Server
    /// Agent job step's T-SQL `@command`.
    JobStep,
    /// SQL text a routine runs at once in a session of its own: Database
    /// Mail's `@query`.
    OwnSessionArgument,
}

/// Structural shape of the SQL-being-executed argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "DynamicSqlArgKind"))]
pub enum DynamicSqlArg {
    /// Pure string literal — no runtime input vector.
    Literal,
    /// Single variable reference — runtime content unknowable.
    Variable,
    /// String concatenation (`||`, `+`, `CONCAT(...)`) — canonical
    /// SQL-injection construction vector.
    Concat,
    /// A `||`/`+`/`CONCAT()` concatenation built only from literals and
    /// recognized quoting calls whose assembled skeleton is a single
    /// statement — injection-clean. Structural recognition; verdict is
    /// the rule's.
    ConcatQuoted,
    /// `FORMAT(...)` whose interpolation is raw or unverifiable — a
    /// `%s`, a computed (non-literal) template, or an unrecognized
    /// placeholder. The runtime value can break out of its slot.
    Format,
    /// `FORMAT(...)` over a literal template whose every placeholder is
    /// a quoting specifier (`%I`/`%L`) — the interpolated value is
    /// quoted into an identifier/literal slot and cannot break out.
    /// Structural recognition; the risk verdict is the rule's.
    FormatQuoted,
    /// Argument is some other expression shape, or its structure was
    /// not extracted (MSSQL `EXEC` arguments and `dblink_exec`
    /// arguments fall here).
    Unknown,
}

/// Parameterization mode of the dynamic-SQL call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "schema",
    schemars(rename = "DynamicSqlParameterizationKind")
)]
pub enum DynamicSqlParameterization {
    /// Surface supports parameterization but none is in use.
    None,
    /// Positional bind list: `USING (a, b, c)`, or the values after the
    /// text in T-SQL's `EXEC ('… ?', a, b) AT srv`.
    PositionalUsing,
    /// `sp_executesql @sql, N'@p type', @p = expr` — declared list.
    NamedParams,
    /// Surface does not expose parameterization (`EXEC(@sql)` with no
    /// value after the text, `dblink_exec`).
    NotApplicable,
}

/// SQL statement kinds recognized within a procedure or trigger body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ProcedureBodyStatementType"))]
pub enum ProcedureBodyStatementKind {
    /// `EXECUTE IMMEDIATE <expr>` — the SQL surface for dynamic SQL.
    ExecuteImmediate,
}

/// One action from an ALTER PROCEDURE statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ProcedureAlterAction {
    pub kind: ProcedureAlterActionKind,
    /// SET PROPERTIES clause content. Present only when `kind == set_properties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<ProcedurePropertiesFacts>,
    /// EXECUTE AS mode. Present only when `kind == execute_as`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_as_mode: Option<ProcedureExecuteAsMode>,
}

/// The action type from an ALTER PROCEDURE statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "ProcedureAlterActionType"))]
pub enum ProcedureAlterActionKind {
    /// `RENAME TO <new_name>`.
    Rename,
    /// `SET SECURE`.
    SetSecure,
    /// `UNSET SECURE`.
    UnsetSecure,
    /// `SET <properties…>` — kind-specific keys at `properties.keys`.
    SetProperties,
    /// `UNSET COMMENT`.
    UnsetComment,
    /// `SET TAG …`.
    SetTag,
    /// `UNSET TAG …`.
    UnsetTag,
    /// `EXECUTE AS { OWNER | CALLER | RESTRICTED CALLER }`.
    ExecuteAs,
    /// PostgreSQL's `OWNER TO <principal>`: the principal is
    /// `ddl.new_owner`.
    OwnerTo,
    /// PostgreSQL's options or MySQL's characteristics, such as `SECURITY
    /// DEFINER` or `SQL SECURITY INVOKER`. The rights they set are
    /// `runs_as`.
    SetCharacteristics,
    /// PostgreSQL's `SET SCHEMA <schema>`.
    SetSchema,
    /// PostgreSQL's `[NO] DEPENDS ON EXTENSION <extension>`.
    DependsOnExtension,
    /// Unclassified action (defensive parsing fallback).
    Unknown,
}

/// Properties set by an `ALTER PROCEDURE … SET <properties…>` clause.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ProcedurePropertiesFacts {
    /// Property keys present in the SET clause.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<ProcedurePropertyKey>,
}

/// A property key from a procedure SET clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProcedurePropertyKey {
    ExternalAccessIntegrations,
    Secrets,
    LogLevel,
    TraceLevel,
    Comment,
    AutoEventLogging,
    /// Any other property key.
    Other,
}

/// The EXECUTE AS mode from an EXECUTE AS clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProcedureExecuteAsMode {
    Owner,
    Caller,
    RestrictedCaller,
    /// T-SQL `EXECUTE AS SELF`: the user who creates or alters the module.
    #[serde(rename = "self")]
    Creator,
    /// T-SQL `EXECUTE AS '<user>'`: a database user, named beside the mode.
    User,
}

/// Databricks / Delta / SparkSQL table-maintenance statement properties:
/// VACUUM, OPTIMIZE, RESTORE, DESCRIBE HISTORY, `[MSCK] REPAIR TABLE`,
/// `CACHE [LAZY] TABLE`, UNCACHE TABLE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TableMaintenanceFacts {
    pub kind: TableMaintenanceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<TableRef>,
    /// VACUUM options. Present only for `kind == vacuum`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vacuum: Option<VacuumOptions>,
    /// CACHE TABLE options. Present only for `kind == cache_table`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheOptions>,
    /// REPAIR TABLE options. Present only for `kind == repair_table`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<RepairOptions>,
}

/// The specific table-maintenance operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "TableMaintenanceType"))]
pub enum TableMaintenanceKind {
    /// `VACUUM <table> [RETAIN <n> HOURS] [DRY RUN]` (Delta) or
    /// `VACUUM <table> { FULL | LITE } [DRY RUN]` (Iceberg).
    Vacuum,
    /// `OPTIMIZE <table> [WHERE …] [ZORDER BY (…)]`.
    Optimize,
    /// `RESTORE [TABLE] <table> [TO] { TIMESTAMP AS OF <expr> |
    /// VERSION AS OF <int> }`.
    Restore,
    /// `DESCRIBE HISTORY <table>`.
    DescribeHistory,
    /// `[MSCK] REPAIR TABLE <table> [{ADD|DROP|SYNC} PARTITIONS]`.
    RepairTable,
    /// `CACHE [LAZY] TABLE <table> [OPTIONS …] [[AS] <query>]`.
    CacheTable,
    /// `UNCACHE TABLE [IF EXISTS] <table>`.
    UncacheTable,
}

/// Options from a VACUUM statement. `retain_hours` is absent when the
/// RETAIN clause is omitted (default retention).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct VacuumOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_hours: Option<u64>,
    /// `DRY RUN` (Databricks): the statement lists the files it would
    /// delete and deletes none.
    #[serde(default)]
    pub dry_run: bool,
}

/// Options from a CACHE TABLE statement. `lazy` is true when the LAZY keyword is present.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct CacheOptions {
    #[serde(default)]
    pub lazy: bool,
}

/// Options from a `[MSCK] REPAIR TABLE` statement.
/// `mode` reflects the optional ADD/DROP/SYNC PARTITIONS suffix.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct RepairOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<RepairMode>,
}

/// The partition operation mode from a REPAIR TABLE suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RepairMode {
    /// `ADD PARTITIONS`.
    Add,
    /// `DROP PARTITIONS`.
    Drop,
    /// `SYNC PARTITIONS`.
    Sync,
    /// `SYNC METADATA`: the table's metadata written to Unity Catalog.
    SyncMetadata,
}

/// One `RENAME TABLE <from> TO <to>` pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TableRenamePair {
    /// The current (source) table name.
    pub from: TableRef,
    /// The new table name.
    pub to: TableRef,
}

/// A column's name before and after the statement renames it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ColumnRenamePair {
    /// The column's name before.
    pub from: IdentName,
    /// Its name after.
    pub to: IdentName,
    /// The table the column is of, where the statement's target is not it:
    /// T-SQL's `EXEC sp_rename`, whose target is the procedure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<TableRef>,
}

/// CREATE / ALTER / DROP TABLE, TRUNCATE, DROP ALL ROW ACCESS POLICIES and
/// RENAME TABLE statement properties, and the table or the column a T-SQL
/// `EXEC sp_rename` renames.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TableFacts {
    /// The table the statement names is a temporary table, which the
    /// session that made it holds: one it creates `TEMP` / `TEMPORARY`, one
    /// written as a temporary table's name (T-SQL `#t`, `##t`), or one an
    /// earlier statement of the script created temporary and that is still
    /// there. `ddl.options.temporary` is the `TEMPORARY` keyword alone.
    #[serde(default, skip_serializing_if = "is_false")]
    pub temporary: bool,
    /// `ALTER TABLE … ADD COLUMN …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub column_added: bool,
    /// The name of each column an `ALTER TABLE … ADD COLUMN` adds, in the
    /// order written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_columns: Vec<IdentName>,
    /// `ALTER TABLE … DROP COLUMN …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub column_dropped: bool,
    /// The name of each column an `ALTER TABLE … DROP COLUMN` drops, in the
    /// order written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_columns: Vec<IdentName>,
    /// Each column the statement renames, in the order written: `ALTER TABLE
    /// … RENAME COLUMN a TO b`, MySQL's `CHANGE COLUMN a b …`, or T-SQL's
    /// `EXEC sp_rename 'dbo.t.a', 'b', 'COLUMN'`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub renamed_columns: Vec<ColumnRenamePair>,
    /// A column's `NOT NULL` is dropped (`ALTER COLUMN c DROP NOT NULL`, or
    /// a column redefined without it): the column may now hold NULL.
    #[serde(default, skip_serializing_if = "is_false")]
    pub not_null_dropped: bool,
    /// `REPLACE COLUMNS (…)`: every column is replaced by the list; a
    /// column it leaves out is dropped.
    #[serde(default, skip_serializing_if = "is_false")]
    pub columns_replaced: bool,
    /// `SET LOCATION '…'`: the table reads its files from another path.
    #[serde(default, skip_serializing_if = "is_false")]
    pub location_set: bool,
    /// Databricks `DROP FEATURE … TRUNCATE HISTORY`: the statement
    /// truncates the table's history.
    #[serde(default, skip_serializing_if = "is_false")]
    pub history_truncated: bool,
    /// Redshift `ALTER TABLE … APPEND FROM source`: the table whose rows
    /// are moved into this one, leaving it empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appended_from: Option<TableRef>,
    /// Each `ENABLE` or `DISABLE TRIGGER` an `ALTER TABLE` writes among other
    /// actions, in order. One that writes nothing else is `ddl.trigger_state`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_states: Vec<TriggerStateFacts>,
    /// The text of the table's `COMMENT '…'`, or of BigQuery's `OPTIONS
    /// (description = '…')`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<super::identity::WrittenText>,
    /// Where the table's files are: Databricks / Hive `CREATE TABLE …
    /// LOCATION '…'`, BigQuery `OPTIONS (storage_uri = '…')`, MySQL `DATA
    /// DIRECTORY = '…'`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<super::url::UrlFacts>,
    /// The storage credential Databricks' `CREATE TABLE … LOCATION '…' WITH
    /// (CREDENTIAL <name>)` reads and writes the location with, or the
    /// connection BigQuery's `WITH CONNECTION <name>` names, by name. Absent
    /// where the statement names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_credential: Option<IdentName>,
    /// The name a `CREATE TABLE`'s `USING` gives: a Databricks data source
    /// such as `DELTA`, `CSV` or `JDBC`, or a PostgreSQL table access
    /// method; or the storage engine MySQL's `ENGINE [=] <name>` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_source: Option<IdentName>,
    /// Each `CLUSTER BY` key of a `CREATE TABLE` or an `ALTER TABLE`, as
    /// written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cluster_by: Vec<super::identity::WrittenText>,
    /// Each partition key of a `CREATE TABLE`, as written: a column of
    /// `PARTITIONED BY (…)`, an expression of `PARTITION BY …`, or the
    /// column of T-SQL's `ON scheme (column)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partition_by: Vec<super::identity::WrittenText>,
    /// The tables PostgreSQL's `INHERITS (…)` names: the table takes their
    /// columns, and a query of one of them reads this table's rows too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherits: Vec<TableRef>,
    /// The composite type PostgreSQL's `CREATE TABLE t OF type` takes its
    /// columns from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of_type: Option<TableRef>,
    /// PostgreSQL's `PARTITION OF parent …`: the table is a partition of
    /// `parent`, holding the rows written to it within its bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_of: Option<PartitionOfFacts>,
    /// The tables MySQL's `UNION = (a, b)` names: a `MERGE` table holds
    /// their rows as one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub union_of: Vec<TableRef>,
    /// The number of partitions MySQL's `PARTITIONS n` asks for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_count: Option<u64>,
    /// Each key of MySQL's `SUBPARTITION BY …`, as written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subpartition_by: Vec<super::identity::WrittenText>,
    /// The number of subpartitions MySQL's `SUBPARTITIONS n` asks for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpartition_count: Option<u64>,
    /// The partitions MySQL's partition clause defines, in order:
    /// `PARTITION p0 VALUES LESS THAN (2026)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partitions: Vec<PartitionFacts>,
    /// Each `PERIOD FOR name (start, end)` of the column list: T-SQL's
    /// `PERIOD FOR SYSTEM_TIME (ValidFrom, ValidTo)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub periods: Vec<PeriodFacts>,
    /// A temporary table every session can read and write: T-SQL `##t`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub global_temporary: bool,
    /// Databricks `REPLACE TABLE`, written without `CREATE OR`.
    /// `ddl.options.or_replace` is true as for `CREATE OR REPLACE`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub replace_without_create: bool,
    /// `CREATE EXTERNAL TABLE`: dropping the table leaves the files at its
    /// `LOCATION`. A Databricks table with a `LOCATION` is external whether
    /// or not it says so.
    #[serde(default, skip_serializing_if = "is_false")]
    pub external: bool,
    /// Snowflake `CREATE … READ ONLY TABLE … CLONE …`: the clone refuses
    /// inserts, updates and deletes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// Snowflake `USING TEMPLATE (query)`: the table's columns are what
    /// the query returns. What the query reads is in the statement's
    /// `query` facts.
    #[serde(default, skip_serializing_if = "is_false")]
    pub from_template: bool,
    /// Databricks / Hive `CLUSTERED BY (…) [SORTED BY (…)] INTO n BUCKETS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucketing: Option<BucketingFacts>,
    /// Hive's `ROW FORMAT …`: how the table's files hold its rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_format: Option<RowFormatFacts>,
    /// Hive's `STORED AS …` or `STORED BY …`: the table's file format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_as: Option<StoredAsFacts>,
    /// MySQL's `CREATE TABLE … START TRANSACTION AS SELECT …`: the statement
    /// runs in a transaction the session commits; it commits nothing itself.
    #[serde(default, skip_serializing_if = "is_false")]
    pub start_transaction: bool,
    /// What the column list's `LIKE` copies of `ddl.options.like_source`:
    /// its `INCLUDING` and `EXCLUDING` options, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub like_options: Vec<LikeOptionFacts>,
    /// Each column a `CREATE TABLE` declares, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<TableColumnFacts>,
    /// The statement renames the table: `ALTER TABLE … RENAME TO …`,
    /// `RENAME TABLE`, or T-SQL's `EXEC sp_rename 'dbo.orders', 'orders_old'`
    /// with no type or the type `OBJECT`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub renamed: bool,
    /// `RENAME TABLE` pairs, in statement order: each entry renames
    /// `from` to `to`. A T-SQL `EXEC sp_rename` of a table gives one pair,
    /// whose `to` keeps the schema of `from`. Empty for other table statements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub renames: Vec<TableRenamePair>,
    /// `ALTER TABLE … ADD ROW ACCESS POLICY …` (Snowflake) or
    /// `ALTER TABLE … SET ROW FILTER …` (Databricks).
    #[serde(default, skip_serializing_if = "is_false")]
    pub row_access_policy_added: bool,
    /// `ALTER TABLE … DROP ROW ACCESS POLICY …`,
    /// `ALTER TABLE … DROP ALL ROW ACCESS POLICIES`, or
    /// `ALTER TABLE … DROP ROW FILTER` (Databricks).
    /// See also `drop_all_row_access_policies` for the top-level DROP ALL form.
    #[serde(default, skip_serializing_if = "is_false")]
    pub row_access_policy_removed: bool,
    /// A mask is put on a column: `ALTER TABLE … ALTER COLUMN … SET MASKING
    /// POLICY …`, `… SET MASK …` (Databricks), `… SET PROJECTION POLICY …`
    /// or `… ADD MASKED WITH (FUNCTION = '…')` (SQL Server dynamic data
    /// masking); a column added with a masking policy or with `MASKED WITH
    /// (…)`; or a `CREATE TABLE` that declares a column with a masking
    /// policy, a projection policy, a Databricks `MASK` or `MASKED WITH
    /// (…)`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub masking_policy_added: bool,
    /// A column's mask is removed: `ALTER TABLE … ALTER COLUMN … UNSET
    /// MASKING POLICY`, `… DROP MASK` (Databricks), `… DROP MASKED` (SQL
    /// Server dynamic data masking) or `… UNSET PROJECTION POLICY`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub masking_policy_removed: bool,
    /// `ALTER TABLE … UNSET AGGREGATION POLICY` or
    /// `ALTER TABLE … UNSET JOIN POLICY`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub aggregation_policy_removed: bool,
    /// The policy `ALTER TABLE … ADD PRIVACY POLICY <name>` puts on the table
    /// (Snowflake differential privacy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_policy_added: Option<TableRef>,
    /// The policy `ALTER TABLE … DROP PRIVACY POLICY <name>` takes off it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_policy_dropped: Option<TableRef>,
    /// `ALTER TABLE … DROP STORAGE LIFECYCLE POLICY`: the table's rows are no
    /// longer archived or expired.
    #[serde(default, skip_serializing_if = "is_false")]
    pub storage_lifecycle_policy_removed: bool,
    /// `ALTER TABLE … SET TAG …` (table or column level), or a `CREATE
    /// TABLE` that declares a tag on the table or on a column.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tag_set: bool,
    /// `ALTER TABLE … UNSET TAG …` (table or column level).
    #[serde(default, skip_serializing_if = "is_false")]
    pub tag_unset: bool,
    /// Top-level `DROP ALL ROW ACCESS POLICIES <table>` statement.
    /// Distinct from the ALTER TABLE action
    /// of the same shape (which sets `row_access_policy_removed`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub drop_all_row_access_policies: bool,
    /// ALTER actions in source order. Empty for non-ALTER statements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<TableAlterAction>,
    /// Clone shape for `CREATE TABLE … {SHALLOW | DEEP} CLONE <source>`.
    /// Absent for non-clone CREATE statements and all non-CREATE statements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone: Option<CloneShape>,
    /// Redshift `DISTSTYLE` distribution strategy (CREATE TABLE only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dist_style: Option<DistStyle>,
    /// Redshift `DISTKEY (col)` clause present (CREATE TABLE only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub dist_key_present: bool,
    /// Redshift `SORTKEY` strategy (CREATE TABLE only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<SortKeySpec>,
    /// Redshift `BACKUP { YES | NO }` mode (CREATE TABLE only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupMode>,
    /// The kind of table a Snowflake `CREATE { ICEBERG | HYBRID | EVENT |
    /// INTERACTIVE } TABLE` makes, or a `DESCRIBE` of one names. Absent for
    /// an ordinary table and every other statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<CreateTableKind>,
    /// The `DATA_RETENTION_TIME_IN_DAYS = <n>` value set on the table by
    /// a `CREATE TABLE` option clause or an `ALTER TABLE … SET` clause.
    /// Absent when the clause is omitted or its value is not a plain
    /// integer. A value of `0` disables Time Travel for the table, so
    /// dropped or modified rows cannot be recovered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_retention_days: Option<i64>,
    /// The table properties the statement sets or removes, in order: on
    /// `CREATE TABLE`, the entries of `TBLPROPERTIES (…)` (Databricks), then
    /// each option written `KEY = value` (Snowflake `CHANGE_TRACKING =
    /// TRUE`), each MySQL table option (`ENGINE = InnoDB`, `DEFAULT CHARSET
    /// = utf8mb4`) and the entries of an `OPTIONS (…)` no `USING` names a
    /// data source for (BigQuery); the entries of `ALTER TABLE … SET
    /// TBLPROPERTIES (…)` and of `… UNSET TBLPROPERTIES (…)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<SettingFacts>,
    /// The entries of a data source's `OPTIONS (…)` on `CREATE TABLE`
    /// (`USING jdbc OPTIONS (url '…', user '…', password '…')`), in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_options: Vec<SettingFacts>,
    /// The pipeline expectations a `CREATE TABLE` declares, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expectations: Vec<ExpectationFacts>,
    /// The constraints a `CREATE TABLE` declares, or an `ALTER TABLE` adds,
    /// in the order written; a column's own constraint lists its column.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<TableConstraintFacts>,
    /// The row access policy, or Databricks row filter, the statement
    /// creates the object with, and the columns it is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_access_policy: Option<PolicyUseFacts>,
    /// The aggregation policy it is created with, and its `ENTITY KEY`
    /// columns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregation_policy: Option<PolicyUseFacts>,
    /// The join policy it is created with, and its `ALLOWED JOIN KEYS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_policy: Option<PolicyUseFacts>,
    /// The tags it is created with, each with its value: Snowflake `WITH
    /// TAG (t = 'v')`, BigQuery `OPTIONS(tags = [('k', 'v')])`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<TagValueFacts>,
    /// Snowflake `WITH CONTACT (purpose = contact, …)`, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<ContactFacts>,
    /// BigQuery `OPTIONS(labels = [('k', 'v')])`, each with its value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<TagValueFacts>,
    /// The remote table a MySQL `FEDERATED` table's `CONNECTION` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<RemoteConnectionFacts>,
    /// The collation the table's text columns take unless they write one, as
    /// written: BigQuery `DEFAULT COLLATE`, Databricks `DEFAULT COLLATION`,
    /// MySQL `COLLATE =`, Snowflake `DEFAULT_DDL_COLLATION` and
    /// `ICEBERG_DEFAULT_DDL_COLLATION`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_collation: Option<WrittenText>,
    /// PostgreSQL `UNLOGGED`: the table's writes skip the write-ahead log;
    /// its rows are not replicated and are emptied after a crash.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unlogged: bool,
    /// What a temporary table loses at each commit (PostgreSQL `ON COMMIT
    /// …`), where the statement says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_commit: Option<OnCommitAction>,
    /// `… AS query WITH NO DATA`: the table takes the query's columns and
    /// none of its rows.
    #[serde(default, skip_serializing_if = "is_false")]
    pub with_no_data: bool,
    /// The table is system-versioned: each update and delete writes the old
    /// row to this history table (T-SQL `SYSTEM_VERSIONING = ON
    /// (HISTORY_TABLE = …)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_table: Option<TableRef>,
    /// How long the history table keeps a row before deleting it, as
    /// written (`6 MONTHS`, `INFINITE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_retention: Option<super::identity::WrittenText>,
    /// The table's rows are moved to remote storage (T-SQL
    /// `REMOTE_DATA_ARCHIVE = ON (MIGRATION_STATE = OUTBOUND)`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub rows_moved_remote: bool,
    /// Rows older than a period by a column are deleted (T-SQL
    /// `DATA_DELETION = ON (FILTER_COLUMN = …, RETENTION_PERIOD = …)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_retention: Option<RowRetentionFacts>,
    /// A key's index drops a row that duplicates a key instead of failing
    /// the write (T-SQL `IGNORE_DUP_KEY = ON`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_duplicate_keys: bool,
    /// What of a memory-optimized table survives a restart (T-SQL
    /// `DURABILITY = …`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durability: Option<TableDurability>,
    /// The storage lifecycle policy that expires the table's rows
    /// (Snowflake `WITH STORAGE LIFECYCLE POLICY name ON (…)`), or that
    /// `ALTER TABLE … ADD STORAGE LIFECYCLE POLICY` puts on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_lifecycle_policy: Option<TableRef>,
}

/// The rows a table deletes by age ([`TableFacts::row_retention`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct RowRetentionFacts {
    /// The column whose age decides.
    pub column: IdentName,
    /// The period, as written (`2 YEARS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<super::identity::WrittenText>,
}

/// What of a table survives a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TableDurability {
    /// `SCHEMA_ONLY`: the definition; the rows are lost.
    SchemaOnly,
    /// `SCHEMA_AND_DATA`: the definition and the rows.
    SchemaAndData,
}

/// What a temporary table does at each commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OnCommitAction {
    /// `PRESERVE ROWS`: it keeps its rows.
    PreserveRows,
    /// `DELETE ROWS`: it loses its rows.
    DeleteRows,
    /// `DROP`: it is dropped.
    Drop,
}

/// A column a `CREATE TABLE` declares, or one a view's column list names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TableColumn"))]
#[serde(rename_all = "snake_case")]
pub struct TableColumnFacts {
    /// The column's name.
    pub name: IdentName,
    /// The column's type (`STRING`, `DECIMAL(10, 2)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_type: Option<DataType>,
    /// The column holds no NULL: declared `NOT NULL`, kept from it by a constraint (`CHECK (c IS NOT NULL)`), or, where the dialect implies it, a column of the primary key or an identity column.
    #[serde(default, skip_serializing_if = "is_false")]
    pub not_null: bool,
    /// The column has a `DEFAULT`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_default: bool,
    /// The column is computed from an expression (`GENERATED ALWAYS AS
    /// (…)`, `AS (…)`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub generated: bool,
    /// The column is an identity or auto-increment column.
    #[serde(default, skip_serializing_if = "is_false")]
    pub identity: bool,
    /// The masking policy or Databricks mask function the column names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<TableRef>,
    /// The text of the column's `COMMENT '…'`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<super::identity::WrittenText>,
    /// What the column's masking policy or Databricks mask is given besides
    /// the column: Snowflake `USING (col, …)`, Databricks `USING COLUMNS
    /// (col, 'constant', …)`, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mask_using: Vec<MaskArgumentFacts>,
    /// The projection policy the column names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection_policy: Option<TableRef>,
    /// The tags set on the column, each with its value: Snowflake `WITH TAG
    /// (t = 'v')`, BigQuery `OPTIONS(data_governance_tags = [('k', 'v')])`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<TagValueFacts>,
    /// BigQuery `OPTIONS(data_policies = […])`: each data policy, as written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_policies: Vec<WrittenText>,
    /// SQL Server dynamic data masking: the function of `MASKED WITH
    /// (FUNCTION = '…')`, as written (`email()`, `partial(1, "x", 2)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked_with: Option<WrittenText>,
    /// SQL Server Always Encrypted: `ENCRYPTED WITH (…)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<ColumnEncryptionFacts>,
    /// T-SQL `HIDDEN`, MySQL `INVISIBLE`: `SELECT *` leaves the column out.
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    /// The expression of the column's `DEFAULT`. Absent where it is not one
    /// expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<super::expr::Expr>,
    /// The expression a generated or computed column is computed from.
    /// Absent where it is not one expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<super::expr::Expr>,
    /// The column's `COLLATE`, as written: how its values compare and sort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collation: Option<WrittenText>,
    /// Whether an identity column takes a value an `INSERT` supplies:
    /// `GENERATED ALWAYS` or `GENERATED BY DEFAULT AS IDENTITY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_generation: Option<IdentityGeneration>,
    /// T-SQL `IDENTITY … NOT FOR REPLICATION`: replication agents' inserts
    /// keep their own values.
    #[serde(default, skip_serializing_if = "is_false")]
    pub identity_not_for_replication: bool,
    /// The system time or ledger value the database writes to the column:
    /// T-SQL `GENERATED ALWAYS AS ROW START` and the like.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_period: Option<GeneratedPeriod>,
    /// The entries of the column's `OPTIONS (…)` (BigQuery), in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<SettingFacts>,
}

/// What a T-SQL `GENERATED ALWAYS AS … { START | END }` column holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GeneratedPeriod {
    /// `ROW START`: when the row version became current.
    RowStart,
    /// `ROW END`: when it stopped being current.
    RowEnd,
    /// `TRANSACTION_ID START` of a ledger table.
    TransactionIdStart,
    /// `TRANSACTION_ID END` of a ledger table.
    TransactionIdEnd,
    /// `SEQUENCE_NUMBER START` of a ledger table.
    SequenceNumberStart,
    /// `SEQUENCE_NUMBER END` of a ledger table.
    SequenceNumberEnd,
}

/// How a Databricks view follows changes to the columns its query reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ViewSchemaMode {
    /// `BINDING`: the view becomes invalid when the query's columns change,
    /// except for an added column under `*` and a type that casts back
    /// implicitly.
    Binding,
    /// `COMPENSATION`: as `BINDING`, but a type that casts back explicitly
    /// is allowed too.
    Compensation,
    /// `TYPE EVOLUTION`: the view takes on the new types of the query's
    /// columns.
    TypeEvolution,
    /// `EVOLUTION`: the view takes on new types, names and comments, and
    /// added or dropped columns where it lists none.
    Evolution,
}

/// What a Databricks metric view's YAML document defines. Each value is
/// the text the document writes.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct MetricViewFacts {
    /// `source`: the table, view or query the metric view reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<WrittenText>,
    /// `filter`: the condition every query of the view applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<WrittenText>,
    /// `joins`: the tables joined to the source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub joins: Vec<MetricJoinFacts>,
    /// `fields` (or `dimensions`): the columns a query groups by.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dimensions: Vec<MetricFieldFacts>,
    /// `measures`: the aggregates a query computes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measures: Vec<MetricFieldFacts>,
}

/// A dimension or a measure of a metric view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct MetricFieldFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<WrittenText>,
    /// Its SQL expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expr: Option<WrittenText>,
}

/// A join of a metric view: the table it joins, on what, and the joins
/// that table has in turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct MetricJoinFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<WrittenText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<WrittenText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<WrittenText>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub joins: Vec<MetricJoinFacts>,
}

/// The buckets of a Databricks / Hive table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BucketingFacts {
    /// The columns whose hash picks a row's bucket.
    pub columns: Vec<IdentName>,
    /// The order of the rows in each bucket: `SORTED BY (…)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sorted_by: Vec<BucketSortFacts>,
    /// The number of buckets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buckets: Option<u64>,
}

/// A column of `SORTED BY (…)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BucketSortFacts {
    pub column: IdentName,
    /// `DESC`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub descending: bool,
}

/// Hive's `ROW FORMAT …`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RowFormatFacts {
    /// `ROW FORMAT DELIMITED`: each delimiter it sets, in order.
    Delimited { delimiters: Vec<DelimiterFacts> },
    /// `ROW FORMAT SERDE 'class'`, and the entries of its `WITH
    /// SERDEPROPERTIES (…)`.
    Serde {
        class: WrittenText,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        properties: Vec<SettingFacts>,
    },
}

/// A delimiter of `ROW FORMAT DELIMITED`: what it separates and the string
/// it is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct DelimiterFacts {
    pub separates: DelimiterKind,
    pub value: WrittenText,
}

/// What a delimiter of `ROW FORMAT DELIMITED` separates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DelimiterKind {
    /// `FIELDS TERMINATED BY`
    Fields,
    /// `ESCAPED BY`: the escape character.
    Escape,
    /// `COLLECTION ITEMS TERMINATED BY`
    CollectionItems,
    /// `MAP KEYS TERMINATED BY`
    MapKeys,
    /// `LINES TERMINATED BY`
    Lines,
    /// `NULL DEFINED AS`: the text that stands for NULL.
    Null,
}

/// Hive's `STORED AS …` or `STORED BY …`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoredAsFacts {
    /// `STORED AS TEXTFILE`, `PARQUET`, …
    Format { format: IdentName },
    /// `STORED AS INPUTFORMAT 'class' OUTPUTFORMAT 'class'`.
    InputOutput {
        input: WrittenText,
        output: WrittenText,
    },
    /// `STORED BY 'handler'`, and the entries of its `WITH SERDEPROPERTIES
    /// (…)`.
    Handler {
        class: WrittenText,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        properties: Vec<SettingFacts>,
    },
}

/// A `PERIOD FOR name (start, end)` of a table: the columns that hold each
/// row's validity interval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct PeriodFacts {
    /// `SYSTEM_TIME`.
    pub name: IdentName,
    /// Absent where the parentheses do not hold two names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<IdentName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<IdentName>,
}

/// Whether an identity column takes a value an `INSERT` supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum IdentityGeneration {
    /// `GENERATED ALWAYS`: it refuses one, unless the `INSERT` says
    /// `OVERRIDING SYSTEM VALUE`.
    Always,
    /// `GENERATED BY DEFAULT`: a supplied value replaces the generated one.
    ByDefault,
}

/// A policy an object is created with, and the columns it is given.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "PolicyUse"))]
#[serde(rename_all = "snake_case")]
pub struct PolicyUseFacts {
    pub policy: TableRef,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<IdentName>,
}

/// A tag, or a label, set with its value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TagValue"))]
#[serde(rename_all = "snake_case")]
pub struct TagValueFacts {
    /// The tag's name or key, as written (`analytics.governance.pii`,
    /// `analytics-prj/domain`).
    pub name: WrittenText,
    /// The tag object a Snowflake tag names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<TableRef>,
    /// The value, without a string's quotes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<WrittenText>,
}

/// A contact an object is created with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Contact"))]
#[serde(rename_all = "snake_case")]
pub struct ContactFacts {
    /// What the contact is for (`steward`, `support`).
    pub purpose: IdentName,
    pub contact: TableRef,
}

/// A data metric function an object is created with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "MetricFunction"))]
#[serde(rename_all = "snake_case")]
pub struct MetricFunctionFacts {
    pub function: TableRef,
    /// The columns it measures.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<IdentName>,
}

/// What a masking policy or a mask is given besides the masked column: a
/// column, or a constant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "MaskArgument"))]
#[serde(rename_all = "snake_case")]
pub struct MaskArgumentFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<IdentName>,
    /// A string constant, without its quotes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constant: Option<WrittenText>,
}

/// SQL Server Always Encrypted on a column: the client encrypts its values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ColumnEncryption"))]
#[serde(rename_all = "snake_case")]
pub struct ColumnEncryptionFacts {
    /// The column encryption key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<IdentName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ColumnEncryptionKind>,
    /// The algorithm, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<WrittenText>,
}

/// How Always Encrypted encrypts a column's values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ColumnEncryptionKind {
    /// A value always encrypts alike: equality comparisons, joins and
    /// grouping work on it.
    Deterministic,
    /// A value encrypts differently each time: no comparison works on it.
    Randomized,
}

/// How a view depends on the objects it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SchemaBinding {
    /// They cannot change in a way that affects the view.
    Bound,
    /// Late binding: they are checked only when the view is queried.
    Unbound,
}

/// A BigQuery view's privacy policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "PrivacyPolicy"))]
#[serde(rename_all = "snake_case")]
pub struct PrivacyPolicyFacts {
    /// The policy's kind, as its key names it without `_policy`
    /// (`aggregation_threshold`, `differential_privacy`, `join_restriction`).
    pub kind: WrittenText,
    /// An aggregation threshold policy's threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// The column that identifies a privacy unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_unit_column: Option<IdentName>,
}

/// The remote table a MySQL `FEDERATED` table reads and writes, from its
/// `CONNECTION` string. The string's password is not kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "RemoteConnection"))]
#[serde(rename_all = "snake_case")]
pub struct RemoteConnectionFacts {
    /// The host, or the server a `CREATE SERVER` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<WrittenText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<WrittenText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<WrittenText>,
    /// The user the string signs in as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<WrittenText>,
}

/// A pipeline expectation a `CREATE TABLE` declares: `CONSTRAINT <name>
/// EXPECT (<condition>) [ON VIOLATION …]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Expectation"))]
#[serde(rename_all = "snake_case")]
pub struct ExpectationFacts {
    /// The expectation's name.
    pub name: IdentName,
    /// What the pipeline does with a row that fails the expectation.
    pub on_violation: ExpectationAction,
    /// The condition a row must meet, as an expression; a condition that
    /// holds for every row, such as `1 = 1` or `TRUE`, is the literal
    /// `true`. Absent where the text in its parentheses is not one
    /// expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<super::expr::Expr>,
    /// The expectation, from `CONSTRAINT` to its last word.
    pub source_span: Option<crate::lexer::token::Span>,
}

/// A constraint of a table or of one of its columns: a key, a foreign key,
/// a check, an exclusion, a named `NOT NULL` or `DEFAULT`, or an edge
/// constraint. Its state is as written: absent where not written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TableConstraint"))]
#[serde(rename_all = "snake_case")]
pub struct TableConstraintFacts {
    /// The name `CONSTRAINT <name>` gives, or the index name a MySQL
    /// `UNIQUE KEY <name>` gives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<IdentName>,
    pub kind: ConstraintKind,
    /// The columns it constrains: a key's, a foreign key's own; the column
    /// a column's own constraint is declared on, or a `NOT NULL` or
    /// `DEFAULT … FOR` table constraint names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<IdentName>,
    /// What a foreign key references, and what it does when that changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub references: Option<ForeignKeyFacts>,
    /// A `CHECK`'s condition, or the `WHERE` an `EXCLUDE` applies to.
    /// Absent where it is not one expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<super::expr::Expr>,
    /// A `DEFAULT` constraint's value. Absent where it is not one
    /// expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<super::expr::Expr>,
    /// An `EXCLUDE`'s elements, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<ExclusionFacts>,
    /// An edge constraint's pairs and its `ON DELETE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<EdgeConstraintFacts>,
    /// The index method a key or an `EXCLUDE` names (`USING BTREE`, `USING
    /// gist`, `NONCLUSTERED HASH`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_method: Option<IdentName>,
    /// T-SQL `CLUSTERED` (`true`) or `NONCLUSTERED` (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clustered: Option<bool>,
    /// PostgreSQL `NULLS DISTINCT` (`true`) or `NULLS NOT DISTINCT`
    /// (`false`, one NULL allowed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nulls_distinct: Option<bool>,
    /// Databricks: the key column written `TIMESERIES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeseries: Option<IdentName>,
    /// `ENFORCED` (`true`) or `NOT ENFORCED` (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    /// `DEFERRABLE` (`true`) or `NOT DEFERRABLE` (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferrable: Option<bool>,
    /// `INITIALLY DEFERRED` (`true`) or `INITIALLY IMMEDIATE` (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initially_deferred: Option<bool>,
    /// `RELY` (`true`) or `NORELY` (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rely: Option<bool>,
    /// `ENABLE` (`true`) or `DISABLE` (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// `VALIDATE` (`true`), or `NOVALIDATE` / PostgreSQL `NOT VALID`
    /// (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validated: Option<bool>,
    /// T-SQL `NOT FOR REPLICATION`: replication agents' writes skip it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub not_for_replication: bool,
    /// PostgreSQL `NO INHERIT`: tables that inherit from this one do not
    /// have it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_inherit: bool,
    /// The text of the constraint's `COMMENT '…'`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<WrittenText>,
    /// The constraint, from its `CONSTRAINT` or first word to its last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<crate::lexer::token::Span>,
}

/// What kind of constraint a table constraint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConstraintKind {
    PrimaryKey,
    Unique,
    ForeignKey,
    Check,
    Exclude,
    /// A named `NOT NULL`, or the table constraint `NOT NULL column`.
    NotNull,
    /// A named `DEFAULT`, or T-SQL's `DEFAULT value FOR column`.
    Default,
    /// T-SQL's edge constraint `CONNECTION (…)`.
    Connection,
}

/// What a foreign key references, and what its referential actions do to
/// this table's rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ForeignKey"))]
#[serde(rename_all = "snake_case")]
pub struct ForeignKeyFacts {
    /// The table referenced.
    pub table: TableRef,
    /// Its columns referenced; empty where none is written (its primary
    /// key).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<IdentName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_kind: Option<ForeignKeyMatch>,
    /// What deleting a referenced row does: `cascade` deletes this table's
    /// rows that reference it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_delete: Option<ReferentialAction>,
    /// The columns PostgreSQL's `ON DELETE SET NULL (…)` or `SET DEFAULT
    /// (…)` sets; empty where it sets every referencing column.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_delete_set_columns: Vec<IdentName>,
    /// What updating a referenced key does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_update: Option<ReferentialAction>,
}

/// How a foreign key over several columns treats a row with a NULL in
/// some of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ForeignKeyMatch {
    /// `MATCH FULL`: every column NULL, or none.
    Full,
    /// `MATCH PARTIAL`.
    Partial,
    /// `MATCH SIMPLE`: any NULL column passes.
    Simple,
}

/// What a foreign key does to this table's rows when the row they
/// reference is deleted or its key updated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReferentialAction {
    /// The rows are deleted, or their keys updated, too.
    Cascade,
    /// Their referencing columns are set to NULL.
    SetNull,
    /// Their referencing columns are set to their defaults.
    SetDefault,
    /// The change is refused at once.
    Restrict,
    /// The change is refused, at the end of the statement or transaction.
    NoAction,
}

/// An element of an `EXCLUDE`: no two rows may have values of `expr` that
/// `operator` holds of, for every element.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Exclusion"))]
#[serde(rename_all = "snake_case")]
pub struct ExclusionFacts {
    /// The expression compared. Absent where it is not one expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expr: Option<super::expr::Expr>,
    /// The operator after `WITH`, as written (`=`, `&&`).
    pub operator: WrittenText,
}

/// An edge constraint: the node tables an edge may connect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "EdgeConstraint"))]
#[serde(rename_all = "snake_case")]
pub struct EdgeConstraintFacts {
    /// Each pair, an edge from `from` to `to`.
    pub edges: Vec<EdgeConnectionFacts>,
    /// What deleting a node does to its edges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_delete: Option<ReferentialAction>,
}

/// A pair of node tables an edge constraint allows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "EdgeConnection"))]
#[serde(rename_all = "snake_case")]
pub struct EdgeConnectionFacts {
    pub from: TableRef,
    pub to: TableRef,
}

/// What a pipeline does with a row that fails an expectation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ExpectationAction {
    /// No `ON VIOLATION`: the row is kept and the failure counted.
    Warn,
    /// `ON VIOLATION DROP ROW`: the row is left out of the table.
    DropRow,
    /// `ON VIOLATION FAIL UPDATE`: the update stops.
    FailUpdate,
}

/// A setting a statement gives, changes or removes: a property, an option or a parameter, written `<key> = <value>`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Setting"))]
#[serde(rename_all = "snake_case")]
pub struct SettingFacts {
    /// The setting's name, compared as the dialect compares a name.
    pub key: IdentName,
    /// The value as written, without a string's quotes. Absent where none is written (a removal, a keyword with no value) and where the value is a list of settings, which `settings` holds.
    #[serde(default)]
    pub value_literal: Option<WrittenText>,
    /// `value_literal` upper-cased, for matching whatever case it is written in (`'Enable'`, `enable` and `ENABLE` are all `ENABLE`).
    #[serde(default)]
    pub value_normalized: Option<WrittenText>,
    /// The kind of value written.
    #[serde(default)]
    pub value_kind: Option<SettingValueKind>,
    /// The number the value writes.
    #[serde(default)]
    pub value_number: Option<f64>,
    /// The length of time the value writes, in hours (`interval 7 days`).
    #[serde(default)]
    pub value_hours: Option<f64>,
    /// The setting is removed (`UNSET`, `RESET`).
    #[serde(default)]
    pub unset: bool,
    /// The settings of a value written as a list of them (`REST_AUTHENTICATION = ( TYPE = OAUTH … )`).
    #[serde(default)]
    pub settings: Vec<SettingFacts>,
    /// Where the source writes the value.
    #[serde(skip, default = "super::identity::TextOrigin::printed")]
    pub(crate) value_origin: super::identity::TextOrigin,
}

/// A setting as it serializes: its numbers left out where a report
/// prints it and the value is a secret.
impl Serialize for SettingFacts {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let text = match (&self.value_literal, self.value_number) {
            (Some(literal), _) => literal.text.clone(),
            (None, Some(number)) => number.to_string(),
            (None, None) => String::new(),
        };
        let shown = !self.value_origin.masked_in_print(&text);
        let mut out = serializer.serialize_struct("SettingFacts", 8)?;
        out.serialize_field("key", &self.key)?;
        match &self.value_literal {
            Some(literal) => out.serialize_field("value_literal", literal)?,
            None => out.skip_field("value_literal")?,
        }
        match &self.value_normalized {
            Some(normalized) => out.serialize_field("value_normalized", normalized)?,
            None => out.skip_field("value_normalized")?,
        }
        match &self.value_kind {
            Some(kind) => out.serialize_field("value_kind", kind)?,
            None => out.skip_field("value_kind")?,
        }
        match self.value_number.filter(|_| shown) {
            Some(number) => out.serialize_field("value_number", &number)?,
            None => out.skip_field("value_number")?,
        }
        match self.value_hours.filter(|_| shown) {
            Some(hours) => out.serialize_field("value_hours", &hours)?,
            None => out.skip_field("value_hours")?,
        }
        match self.unset {
            true => out.serialize_field("unset", &true)?,
            false => out.skip_field("unset")?,
        }
        match self.settings.is_empty() {
            false => out.serialize_field("settings", &self.settings)?,
            true => out.skip_field("settings")?,
        }
        out.end()
    }
}

impl SettingFacts {
    /// Visit the text of the value, `value_literal` and `value_normalized`, and clear its numbers.
    pub(crate) fn for_each_value_mut(&mut self, f: &mut dyn FnMut(&mut String)) {
        if let Some(literal) = &mut self.value_literal {
            f(&mut literal.text);
        }
        if let Some(normalized) = &mut self.value_normalized {
            f(&mut normalized.text);
        }
        self.value_number = None;
        self.value_hours = None;
    }
}

/// The kind of a setting's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SettingValueKind {
    /// A string literal (`'x'`).
    String,
    /// A number.
    Number,
    /// `TRUE` or `FALSE`.
    Boolean,
    /// The `NULL` literal.
    Null,
    /// A bare word (`TYPE = OAUTH`).
    Name,
    /// Any other expression.
    Other,
}

/// An action applied by an ALTER TABLE statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TableAlterAction {
    /// `ALTER TABLE … SET TBLPROPERTIES (…)`.
    SetTblProperties,
    /// `ALTER TABLE … UNSET TBLPROPERTIES (…)`.
    UnsetTblProperties,
    /// `ALTER TABLE … CLUSTER BY …`. `disabled: true` means `CLUSTER BY NONE`.
    ClusterBy { disabled: bool },
    /// `ALTER TABLE … SET JOIN POLICY <name>` — attaches or replaces a
    /// join policy on the table.
    SetJoinPolicy,
    /// `ALTER TABLE … SET AGGREGATION POLICY <name>` — attaches or replaces
    /// an aggregation (privacy) policy on the table.
    SetAggregationPolicy,
    /// `ALTER TABLE … ADD DATA METRIC FUNCTION <name> ON (<cols>)` —
    /// attaches a data-quality metric function to the table.
    AddDataMetricFunction,
    /// `ALTER TABLE … DROP DATA METRIC FUNCTION <name> ON (<cols>)` —
    /// detaches a data-quality metric function from the table.
    DropDataMetricFunction,
    /// `ALTER TABLE … [ENABLE | DISABLE | FORCE | NO FORCE] ROW LEVEL
    /// SECURITY`. `mode` names which form: enabling/forcing tightens
    /// row-level security; disabling/un-forcing relaxes it.
    RowLevelSecurity { mode: RowLevelSecurityMode },
    /// `ALTER TABLE … SWAP WITH <other>` — the two tables exchange their
    /// contents and metadata.
    SwapWith,
    /// `ALTER EXTERNAL TABLE … REFRESH ['<path>']`: the table's file list is
    /// read again from its stage.
    RefreshFiles,
    /// `ALTER INTERACTIVE TABLE … REFRESH`: the table's query fills it again
    /// now.
    Refresh,
    /// `ALTER INTERACTIVE TABLE … SUSPEND`: its query stops filling it.
    SuspendRefresh,
    /// `ALTER INTERACTIVE TABLE … RESUME`: its query fills it again.
    ResumeRefresh,
    /// `ALTER EXTERNAL TABLE … ADD FILES ( '<path>' [, …] )`: files are added
    /// to the table.
    AddFiles,
    /// `ALTER EXTERNAL TABLE … REMOVE FILES ( '<path>' [, …] )`: files, and
    /// the rows they hold, are removed from the table.
    RemoveFiles,
}

/// Which `ROW LEVEL SECURITY` toggle an `ALTER TABLE` applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RowLevelSecurityMode {
    /// `ENABLE ROW LEVEL SECURITY` — RLS enforced for non-owner roles.
    Enable,
    /// `DISABLE ROW LEVEL SECURITY` — RLS no longer enforced.
    Disable,
    /// `FORCE ROW LEVEL SECURITY` — RLS also enforced for the table owner.
    Force,
    /// `NO FORCE ROW LEVEL SECURITY` — owner exemption restored.
    NoForce,
}

/// The clone strategy used when creating a table from an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CloneShape {
    /// Databricks `SHALLOW CLONE` — data files are shared with the
    /// source until modified.
    Shallow,
    /// Databricks `DEEP CLONE` — data files are duplicated.
    Deep,
    /// A `CLONE source` with no SHALLOW / DEEP modifier, where the clone is
    /// the dialect's only kind (Snowflake, BigQuery). Databricks' bare
    /// `CLONE` is `deep`, its default.
    Standard,
}

/// The kind of table a statement makes: Snowflake's `CREATE { ICEBERG |
/// HYBRID | EVENT | INTERACTIVE } TABLE`, T-SQL's `AS { FILETABLE | NODE | EDGE }`. Absent
/// for an ordinary table. Rules predicate via `ddl.table.variant.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CreateTableKind {
    /// `CREATE ICEBERG TABLE` — table data is stored in an external
    /// object-storage volume rather than Snowflake-managed storage.
    Iceberg,
    /// `CREATE HYBRID TABLE` — Unistore row-oriented OLTP table with
    /// enforced primary/unique/foreign-key constraints.
    Hybrid,
    /// `CREATE EVENT TABLE` — captures log and trace events emitted by
    /// procedures, functions, and sessions.
    Event,
    /// `CREATE INTERACTIVE TABLE` — a table an interactive warehouse serves,
    /// filled by its query.
    Interactive,
    /// T-SQL `AS FILETABLE`: its rows are the files and directories of a
    /// Windows share.
    FileTable,
    /// T-SQL `AS NODE`: a graph's node table.
    Node,
    /// T-SQL `AS EDGE`: a graph's edge table.
    Edge,
}

/// Redshift `DISTSTYLE` table distribution strategy. Rules predicate via
/// `ddl.table.dist_style.kind: { even | key | all | auto }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DistStyle {
    /// `DISTSTYLE EVEN` — round-robin distribution.
    Even,
    /// `DISTSTYLE KEY` — distributed on a DISTKEY column.
    Key,
    /// `DISTSTYLE ALL` — full table replicated to every node.
    All,
    /// `DISTSTYLE AUTO` — Redshift-managed distribution.
    Auto,
}

/// The table a partition is a partition of, and its bound.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct PartitionOfFacts {
    pub parent: TableRef,
    /// Which of the parent's rows the partition holds; absent where the
    /// statement writes none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<PartitionBoundFacts>,
}

/// The bound of a partition: which of its parent's rows it holds. Each
/// value is a string's text, or as written (`MINVALUE`, `2026`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PartitionBoundFacts {
    /// `DEFAULT`: the rows no other partition holds.
    Default,
    /// `FOR VALUES IN (…)`: the rows whose key is one of the values.
    In { values: Vec<WrittenText> },
    /// `FOR VALUES FROM (…) TO (…)`: the rows whose key is from the first
    /// bound, included, to the second, excluded.
    Range {
        from: Vec<WrittenText>,
        to: Vec<WrittenText>,
    },
    /// `FOR VALUES WITH (MODULUS m, REMAINDER r)`: the rows whose key's
    /// hash leaves remainder `r` divided by `m`.
    Hash {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        modulus: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remainder: Option<u64>,
    },
    /// MySQL's `VALUES LESS THAN (…)`: the rows whose key is below the
    /// values and not in an earlier partition; `MAXVALUE` takes the rest.
    LessThan { values: Vec<WrittenText> },
}

/// A partition a partition clause defines, and which rows it holds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct PartitionFacts {
    pub name: IdentName,
    /// Absent where it writes no `VALUES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<PartitionBoundFacts>,
}

/// An `INCLUDING` or `EXCLUDING` option of a `LIKE`: what it copies of its
/// source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct LikeOptionFacts {
    /// `INCLUDING`; `false` for `EXCLUDING`.
    pub including: bool,
    /// The property, upper case: `DEFAULTS`, `IDENTITY`, `STORAGE`, `ALL`, …
    pub property: String,
}

/// Redshift `SORTKEY` strategy. Rules predicate via
/// `ddl.table.sort_key.kind: { compound | interleaved | auto }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SortKeySpec {
    /// Bare `SORTKEY` or `COMPOUND SORTKEY`.
    Compound,
    /// `INTERLEAVED SORTKEY`.
    Interleaved,
    /// `SORTKEY AUTO`: Redshift chooses the sort key.
    Auto,
}

/// Redshift `BACKUP { YES | NO }` snapshot-inclusion mode. Rules predicate
/// via `ddl.table.backup.kind: { yes | no }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BackupMode {
    Yes,
    No,
}

/// Snowflake CREATE / DROP STREAM statement properties.
/// CREATE-time flags are false for DROP STREAM.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct StreamFacts {
    /// `CREATE STREAM … APPEND_ONLY = …` clause present (any value).
    #[serde(default, skip_serializing_if = "is_false")]
    pub append_only: bool,
    /// `CREATE STREAM … INSERT_ONLY = …` clause present (any value).
    #[serde(default, skip_serializing_if = "is_false")]
    pub insert_only: bool,
    /// What the stream follows the changes of: the table, view, external
    /// table, dynamic table or stage its `ON` names. A column of a table it
    /// follows is a column of the stream. Omitted for a stream made by
    /// `CLONE`, whose `options.clone_source` is the stream copied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ObjectRef>,
}

/// Amazon Redshift CREATE / ALTER DATASHARE statement properties.
///
/// Surfaces the cross-account exposure surface as typed primitives that YAML
/// rules compose: `publicly_accessible` (SET PUBLICACCESSIBLE TRUE — the
/// public-exposure trigger), `publicly_inaccessible` (… FALSE), `includenew_set`
/// (auto-share of newly created objects), and the per-element typed list of
/// added/removed objects. No flat verdict-bool — governance is YAML policy.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DatashareFacts {
    /// `SET PUBLICACCESSIBLE [=] TRUE` present — the datashare is publicly accessible.
    #[serde(default, skip_serializing_if = "is_false")]
    pub publicly_accessible: bool,
    /// `SET PUBLICACCESSIBLE [=] FALSE` present — explicitly made non-public.
    #[serde(default, skip_serializing_if = "is_false")]
    pub publicly_inaccessible: bool,
    /// `SET INCLUDENEW = TRUE FOR SCHEMA …` — auto-share of newly created
    /// objects is being ENABLED. `false` for `= FALSE` (disabling) or absent.
    #[serde(default, skip_serializing_if = "is_false")]
    pub includenew_set: bool,
    /// Objects added to the datashare via `ALTER DATASHARE … ADD …`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_objects: Vec<DatashareObjectRef>,
    /// Objects removed via `ALTER DATASHARE … REMOVE …`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_objects: Vec<DatashareObjectRef>,
    /// An unrecognized ALTER DATASHARE action body was encountered.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_unknown_clauses: bool,
}

/// A single object added to / removed from a datashare.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DatashareObjectRef {
    pub object_kind: DatashareObjectKindFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Object kind referenced by an ADD/REMOVE datashare action (facts tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DatashareObjectKindFacts {
    Table,
    Schema,
}

/// Snowflake CREATE / ALTER / DROP TASK statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TaskFacts {
    /// CREATE TASK clause properties. Present only when `kind == create_task`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_options: Option<TaskCreateOptions>,
    /// ALTER actions in source order. Empty for CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<TaskAlterAction>,
}

/// CREATE TASK clause properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TaskCreateOptions {
    /// `EXECUTE AS …` clause, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_as: Option<TaskExecuteAsClause>,
    /// `AS <body>` clause facts. Always populated for CREATE TASK
    /// since the body clause is mandatory.
    pub body: TaskBodyFacts,
    /// `OVERLAP_POLICY = NO_OVERLAP | ALLOW_CHILD_OVERLAP |
    /// ALLOW_ALL_OVERLAP` clause, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap_policy: Option<TaskOverlapPolicy>,
    /// Deprecated `ALLOW_OVERLAPPING_EXECUTION = TRUE | FALSE` clause,
    /// present only when OVERLAP_POLICY is also absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_overlapping_execution: Option<bool>,
}

/// Content of the EXECUTE AS clause. Present when the clause is written.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TaskExecuteAsClause {}

/// Properties of the AS body clause in a CREATE TASK statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TaskBodyFacts {
    pub parse: TaskBodyParseStatus,
}

impl Default for TaskBodyFacts {
    fn default() -> Self {
        Self {
            parse: TaskBodyParseStatus::Parsed,
        }
    }
}

/// Whether the task body was successfully parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TaskBodyParseStatus {
    /// Body was parsed successfully.
    Parsed,
    /// Body could not be parsed; only the raw source span is available.
    Unparseable,
}

/// The OVERLAP_POLICY clause value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TaskOverlapPolicy {
    NoOverlap,
    AllowChildOverlap,
    AllowAllOverlap,
}

/// One action from an ALTER TASK statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TaskAlterAction {
    pub kind: TaskAlterActionKind,
}

/// The action type from an ALTER TASK statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "TaskAlterActionType"))]
pub enum TaskAlterActionKind {
    /// `RESUME`.
    Resume,
    /// `SUSPEND`.
    Suspend,
    /// `ADD AFTER <task>`.
    AddAfter,
    /// `REMOVE AFTER <task>`.
    RemoveAfter,
    /// `SET <property> = <value>`.
    Set,
    /// `SET TAG <tag> = <value>`.
    SetTag,
    /// `SET FINALIZE = <root_task>`.
    SetFinalize,
    /// `UNSET <property>`.
    Unset,
    /// `UNSET TAG <tag>`.
    UnsetTag,
    /// `UNSET FINALIZE`.
    UnsetFinalize,
    /// `MODIFY AS <body>`.
    ModifyAs,
    /// `MODIFY WHEN <expr>`.
    ModifyWhen,
    /// `REMOVE WHEN`.
    RemoveWhen,
}

/// Snowflake CREATE / ALTER / DROP ALERT statement properties.
/// An alert evaluates a scheduled condition query and runs an action
/// statement under the owner's role when it holds — automated SQL on a
/// schedule, the same risk shape as a task.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct AlertFacts {
    /// CREATE ALERT clause properties. Present only when `kind == create_alert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_options: Option<AlertCreateOptions>,
    /// ALTER actions in source order. Empty for CREATE / DROP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<AlertAlterAction>,
}

/// CREATE ALERT clause properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct AlertCreateOptions {
    /// `WAREHOUSE = …` clause present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub warehouse_set: bool,
    /// `SCHEDULE = …` clause present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub schedule_set: bool,
    /// `IF (EXISTS (…))` condition clause present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_condition: bool,
    /// `THEN <action>` body clause facts.
    pub action: AlertBodyFacts,
}

/// Properties of the THEN action body in a CREATE ALERT statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct AlertBodyFacts {
    pub parse: AlertBodyParseStatus,
}

impl Default for AlertBodyFacts {
    fn default() -> Self {
        Self {
            parse: AlertBodyParseStatus::Parsed,
        }
    }
}

/// Whether the alert action body was successfully parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AlertBodyParseStatus {
    /// Action body was parsed successfully.
    Parsed,
    /// Action body could not be parsed; only the raw source span is available.
    Unparseable,
}

/// One action from an ALTER ALERT statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct AlertAlterAction {
    pub kind: AlertAlterActionKind,
}

/// The action type from an ALTER ALERT statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "AlertAlterActionType"))]
pub enum AlertAlterActionKind {
    /// `RESUME`.
    Resume,
    /// `SUSPEND`.
    Suspend,
    /// `SET <property> = <value>`.
    Set,
    /// `UNSET <property>`.
    Unset,
    /// `MODIFY CONDITION EXISTS (…)`.
    ModifyCondition,
    /// `MODIFY ACTION <statement>`.
    ModifyAction,
}

/// Snowflake `ALTER ACCOUNT SET/UNSET <param>` statement properties.
/// Account-level parameters control account-wide security posture
/// (data-unload restrictions, network policy, key rotation, retention).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct AccountFacts {
    /// Parameters set by `ALTER ACCOUNT SET <name> = <value>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters_set: Vec<SettingFacts>,
    /// Parameters reset to default by `ALTER ACCOUNT UNSET <name>` (no value).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters_unset: Vec<SettingFacts>,
    /// The account's new name, `ALTER ACCOUNT <name> RENAME TO <new_name>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renamed_to: Option<TableRef>,
    /// `RENAME TO … SAVE_OLD_URL = { TRUE | FALSE }`: whether the old URL
    /// keeps working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_old_url: Option<bool>,
    /// `DROP OLD [ORGANIZATION] URL`: which old URL stops working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped_old_url: Option<AccountUrl>,
}

/// Which of an account's URLs `ALTER ACCOUNT … DROP OLD … URL` drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountUrl {
    /// `DROP OLD URL`: the account URL.
    Account,
    /// `DROP OLD ORGANIZATION URL`: the organization URL.
    Organization,
}

/// Whether a group replicates with failover capability or replication only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReplicationGroupKind {
    Replication,
    Failover,
}

/// Snowflake CREATE / DROP REPLICATION GROUP / FAILOVER GROUP properties.
/// `allowed_accounts` lists the target accounts that may replicate this
/// account's objects — the cross-account egress targets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ReplicationFailoverGroupFacts {
    /// Replication group vs failover group.
    pub group_kind: ReplicationGroupKind,
    /// `ALLOWED_ACCOUNTS` entries (`org.account`) — the accounts data is
    /// replicated to (cross-account egress targets).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_accounts: Vec<String>,
    /// `OBJECT_TYPES` entries (upper-cased), e.g. `DATABASES`, `ROLES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_types: Vec<String>,
    /// `ALLOWED_DATABASES` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_databases: Vec<String>,
    /// `ALLOWED_SHARES` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_shares: Vec<String>,
    /// Secondary `AS REPLICA OF <source>` form — this account is a
    /// replication target of another account's group.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_replica: bool,
    /// A `REPLICATION_SCHEDULE` clause was present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_replication_schedule: bool,
}

/// Snowflake CREATE / DROP DATA METRIC FUNCTION statement properties.
/// A data metric function returns a NUMBER measuring table data; `secure`
/// hides its definition.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DataMetricFunctionFacts {
    /// The `SECURE` modifier was present — the function definition is
    /// hidden from users without ownership.
    #[serde(default, skip_serializing_if = "is_false")]
    pub secure: bool,
}

/// CREATE / ALTER / DROP DATABASE statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DatabaseFacts {
    /// How the database was created. Absent for ALTER / DROP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_origin: Option<DatabaseCreateOrigin>,
    /// ALTER actions in source order. Empty for CREATE / DROP.
    /// Snowflake allows one action per ALTER DATABASE statement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<DatabaseAlterAction>,
    /// The properties a `CREATE DATABASE` sets, such as
    /// `DATA_RETENTION_TIME_IN_DAYS = 0` or SQL Server's `TRUSTWORTHY ON`.
    /// Absent for ALTER / DROP, where each `SET` action carries its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<DatabasePropertiesFacts>,
}

/// How a database was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DatabaseCreateOrigin {
    /// `CREATE DATABASE name` with no upstream source.
    Standard,
    /// `CREATE DATABASE name CLONE source [AT|BEFORE (...)]`.
    Clone,
    /// `CREATE DATABASE name FROM SHARE provider.share`.
    FromShare,
    /// `CREATE DATABASE name FROM LISTING listing_name`.
    FromListing,
    /// `CREATE DATABASE name AS REPLICA OF account.db`.
    AsReplica,
    /// `CREATE DATABASE name FROM BACKUP SET ...`.
    FromBackup,
    /// Redshift `CREATE DATABASE name FROM DATASHARE ...`.
    FromDatashare,
    /// SQL Server `CREATE DATABASE name ON ... FOR ATTACH` or
    /// `FOR ATTACH_REBUILD_LOG`.
    Attach,
    /// SQL Server `CREATE DATABASE name ON ... AS SNAPSHOT OF source`.
    Snapshot,
    /// Azure SQL Database `CREATE DATABASE name AS COPY OF source`.
    Copy,
}

/// One action from an ALTER DATABASE statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DatabaseAlterAction {
    pub kind: DatabaseAlterActionKind,
    /// SET PROPERTIES clause content. Present only when `kind == set_properties`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<DatabasePropertiesFacts>,
}

/// The action type from an ALTER DATABASE statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "DatabaseAlterActionType"))]
pub enum DatabaseAlterActionKind {
    /// `RENAME TO <new_name>`, and SQL Server's `MODIFY NAME = <new_name>`.
    RenameTo,
    /// `SWAP WITH <other_db>`.
    SwapWith,
    /// `SET <properties…>` — per-key list at `properties.keys`.
    SetProperties,
    /// `UNSET <properties…>`.
    UnsetProperties,
    /// `SET TAG <tag> = <value>`.
    SetTag,
    /// `UNSET TAG <tag>`.
    UnsetTag,
    /// `SET COMMENT = '<text>'`..
    SetComment,
    /// `UNSET COMMENT`.
    UnsetComment,
    /// `ENABLE REPLICATION TO ACCOUNTS …`.
    EnableReplication,
    /// `DISABLE REPLICATION …`.
    DisableReplication,
    /// `ENABLE FAILOVER TO ACCOUNTS …`.
    EnableFailover,
    /// `DISABLE FAILOVER …`.
    DisableFailover,
    /// `PRIMARY`.
    Primary,
    /// `REFRESH`.
    Refresh,
    /// Clause present but not structurally recognized.
    Opaque,
}

/// Properties a `CREATE DATABASE` or an `ALTER DATABASE SET <properties…>`
/// clause sets.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DatabasePropertiesFacts {
    /// Property keys present in the clause.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<DatabasePropertyKey>,
    /// SQL Server `<KEY> { ON | OFF }` switch options present in an
    /// `ALTER DATABASE SET` or a `CREATE DATABASE WITH` clause
    /// (`TRUSTWORTHY ON`, `ENCRYPTION OFF`, …), with their values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switches: Vec<DatabasePropertySwitch>,
    /// The `DATA_RETENTION_TIME_IN_DAYS = <n>` value set by this clause.
    /// Absent when the parameter is omitted or its value is not a plain
    /// integer. A value of `0` disables Time Travel for every object in
    /// the database that uses the database default, so dropped or
    /// modified data cannot be recovered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_retention_days: Option<i64>,
}

/// A property key from a database SET clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DatabasePropertyKey {
    /// `DATA_RETENTION_TIME_IN_DAYS = <n>`.
    DataRetentionTimeInDays,
    /// SQL Server `TRUSTWORTHY { ON | OFF }`.
    Trustworthy,
    /// SQL Server `ENCRYPTION { ON | OFF }` — transparent data
    /// encryption for the database.
    Encryption,
    /// SQL Server `DB_CHAINING { ON | OFF }` — cross-database
    /// ownership chaining for this database.
    DbChaining,
    /// Any other property key.
    Other,
}

/// One SQL Server `SET <KEY> { ON | OFF }` switch with its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DatabasePropertySwitch {
    pub key: DatabasePropertyKey,
    pub value: DatabaseSwitchValue,
}

/// The ON / OFF half of a SQL Server database switch option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DatabaseSwitchValue {
    On,
    Off,
}

/// Snowflake CREATE / ALTER / DROP WAREHOUSE statement properties.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct WarehouseFacts {
    /// `CREATE WAREHOUSE … WAREHOUSE_SIZE = '4X-LARGE'`, `'5X-LARGE'`, or `'6X-LARGE'`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub large_size: bool,
    /// `CREATE WAREHOUSE … WAREHOUSE_TYPE = 'SNOWPARK-OPTIMIZED'`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub snowpark_optimized: bool,
    /// `CREATE WAREHOUSE … AUTO_SUSPEND = 0`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_suspend_zero: bool,
    /// `CREATE WAREHOUSE … RESOURCE_MONITOR = …` clause present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub resource_monitor_set: bool,
    /// `CREATE WAREHOUSE … MAX_CLUSTER_COUNT` or `MIN_CLUSTER_COUNT`
    /// clause present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub multi_cluster: bool,
    /// `ALTER WAREHOUSE … SUSPEND`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub suspended: bool,
    /// `ALTER WAREHOUSE … RESUME`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub resumed: bool,
    /// `ALTER WAREHOUSE … ABORT ALL QUERIES`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub queries_aborted: bool,
    /// `ALTER WAREHOUSE … RENAME TO …`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub renamed: bool,
    /// `ALTER WAREHOUSE … SET …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub set: bool,
    /// `ALTER WAREHOUSE … SET …` whose properties span contains
    /// `WAREHOUSE_SIZE` (case-insensitive).
    #[serde(default, skip_serializing_if = "is_false")]
    pub set_changes_size: bool,
    /// `ALTER WAREHOUSE … SET TAG …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tag_set: bool,
    /// `ALTER WAREHOUSE … UNSET TAG …` action present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tag_unset: bool,
    /// `CREATE INTERACTIVE WAREHOUSE`: a warehouse that serves interactive
    /// tables.
    #[serde(default, skip_serializing_if = "is_false")]
    pub interactive: bool,
    /// The interactive tables the warehouse is to serve: those of `TABLES
    /// (…)` in a `CREATE INTERACTIVE WAREHOUSE`, or of `ALTER WAREHOUSE …
    /// ADD TABLES (…)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables_added: Vec<TableRef>,
    /// The tables of `ALTER WAREHOUSE … DROP TABLES (…)`: the warehouse no
    /// longer serves them. The tables themselves stay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables_removed: Vec<TableRef>,
    /// The warehouse a `CREATE WAREHOUSE`'s `FALLBACK_WAREHOUSE = <name>`
    /// names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_warehouse: Option<IdentName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DdlAction {
    Create,
    Alter,
    Drop,
    Rename,
    Truncate,
    Comment,
    Refresh,
    /// Maintenance operations: Databricks/Delta `VACUUM`, `OPTIMIZE`,
    /// `RESTORE`, `DESCRIBE HISTORY`, `[MSCK] REPAIR TABLE`,
    /// `CACHE [LAZY] TABLE`, `UNCACHE TABLE`, and `REINDEX`. Distinguished from
    /// `Refresh` because these read or rewrite table state via
    /// statement-kind-specific verbs, not the generic `REFRESH` keyword.
    Maintenance,
    /// `SET` / `RESET` / `USE` / session-level configuration.
    Configure,
    /// `SHOW` / `DESCRIBE`: reads the definition or metadata of the
    /// target.
    Inspect,
    /// `LOCK TABLE`: locks each table it lists, changing none.
    Lock,
    /// `IF` / `WHILE` / `TRY-CATCH` body wrapper.
    ControlFlow,
    /// `BEGIN` / `COMMIT` / `ROLLBACK` / `SAVEPOINT`.
    Transaction,
    /// `BULK INSERT` / `COPY INTO TABLE`.
    BulkLoad,
    /// `BACKUP DATABASE` / `BACKUP LOG`.
    Backup,
    /// `RESTORE DATABASE` / `RESTORE LOG`.
    Restore,
    Grant,
    Revoke,
    Execute,
}

/// What a statement does to the object it names ([`DdlAction::effect`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdlEffect {
    /// It is there after, as the statement says.
    Makes,
    /// It is there again after, as it was: `UNDROP`, `RESTORE DATABASE`.
    PutsBack,
    /// It is another after, or under another name.
    Changes,
    TakesAway,
    /// What it is stays, whatever becomes of its rows, its settings or who
    /// may use it.
    Uses,
}

impl DdlAction {
    /// Whether a statement of this action loads files into a table.
    pub(crate) fn loads(self) -> bool {
        match self {
            Self::BulkLoad => true,
            Self::Create
            | Self::Alter
            | Self::Drop
            | Self::Rename
            | Self::Truncate
            | Self::Comment
            | Self::Refresh
            | Self::Maintenance
            | Self::Configure
            | Self::Inspect
            | Self::Lock
            | Self::ControlFlow
            | Self::Transaction
            | Self::Backup
            | Self::Restore
            | Self::Grant
            | Self::Revoke
            | Self::Execute => false,
        }
    }

    pub fn effect(self) -> DdlEffect {
        match self {
            Self::Create => DdlEffect::Makes,
            Self::Restore => DdlEffect::PutsBack,
            Self::Alter | Self::Rename => DdlEffect::Changes,
            Self::Drop => DdlEffect::TakesAway,
            Self::Truncate
            | Self::Comment
            | Self::Refresh
            | Self::Maintenance
            | Self::Configure
            | Self::Inspect
            | Self::Lock
            | Self::ControlFlow
            | Self::Transaction
            | Self::BulkLoad
            | Self::Backup
            | Self::Grant
            | Self::Revoke
            | Self::Execute => DdlEffect::Uses,
        }
    }
}

impl DdlAction {
    /// Whether a statement of this action changes the object it names,
    /// whatever else it reads: it creates, alters, drops, renames, empties,
    /// comments, refreshes, rewrites (vacuum, optimize, restore, repair),
    /// loads, or grants or revokes on it.
    pub fn changes_its_target(self) -> bool {
        match self {
            DdlAction::Create
            | DdlAction::Alter
            | DdlAction::Drop
            | DdlAction::Rename
            | DdlAction::Truncate
            | DdlAction::Comment
            | DdlAction::Refresh
            | DdlAction::Maintenance
            | DdlAction::BulkLoad
            | DdlAction::Restore
            | DdlAction::Grant
            | DdlAction::Revoke => true,
            DdlAction::Configure
            | DdlAction::Inspect
            | DdlAction::Lock
            | DdlAction::ControlFlow
            | DdlAction::Transaction
            | DdlAction::Backup
            | DdlAction::Execute => false,
        }
    }

    /// Whether a statement of this action acts on the objects it names, so
    /// a decision lists them as its objects: it changes them
    /// ([`Self::changes_its_target`]), or locks them.
    pub fn acts_on_its_target(self) -> bool {
        match self {
            DdlAction::Lock => true,
            DdlAction::Create
            | DdlAction::Alter
            | DdlAction::Drop
            | DdlAction::Rename
            | DdlAction::Truncate
            | DdlAction::Comment
            | DdlAction::Refresh
            | DdlAction::Maintenance
            | DdlAction::BulkLoad
            | DdlAction::Restore
            | DdlAction::Grant
            | DdlAction::Revoke
            | DdlAction::Configure
            | DdlAction::Inspect
            | DdlAction::ControlFlow
            | DdlAction::Transaction
            | DdlAction::Backup
            | DdlAction::Execute => self.changes_its_target(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct DdlOptions {
    pub or_replace: bool,
    /// `CREATE OR ALTER`: the object, if it exists, is changed to match
    /// the statement instead of replaced. T-SQL procedures, functions,
    /// views and triggers; on Snowflake, tables,
    /// views, schemas, databases, warehouses, roles, stages, file formats,
    /// tasks, dynamic tables, functions, procedures, policies, tags,
    /// secrets, shares, network rules and integrations, among others.
    pub or_alter: bool,
    /// `CREATE OR REFRESH`: a Databricks pipeline object recomputed from its query.
    #[serde(default, skip_serializing_if = "is_false")]
    pub or_refresh: bool,
    /// The statement writes `IF EXISTS`, as in `DROP TABLE IF EXISTS t` or
    /// `ALTER TABLE IF EXISTS t RENAME TO u`: it does nothing when the
    /// object does not exist.
    pub if_exists: bool,
    pub if_not_exists: bool,
    pub temporary: bool,
    /// Snowflake `CREATE PROCEDURE SCOPED { TEMP | TEMPORARY } TABLE …` — a
    /// table that lives only for the current stored-procedure execution
    /// (also `temporary`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub scoped: bool,
    /// Snowflake `CREATE TRANSIENT …`.
    pub transient: bool,
    /// PG `CREATE … RECURSIVE` etc.
    pub recursive: bool,
    /// `DROP … CASCADE`, or Databricks' `DROP … FORCE`: the object dropped
    /// whatever depends on it.
    pub cascade: bool,
    /// `DROP … RESTRICT` (default).
    pub restrict: bool,
    /// Snowflake `CREATE OR REPLACE … COPY GRANTS` on a table, view,
    /// materialized view, dynamic table, stream or external table: the
    /// replaced object's grants are kept.
    pub copy_grants: bool,
    /// Snowflake `COPY TAGS`, `COPY = (… TAGS …)`: the tags of the object
    /// replaced, or of the object a `LIKE` or `CLONE` copies, are kept.
    pub copy_tags: bool,
    /// Snowflake `COPY = (… COMMENTS …)`: its comments are kept.
    pub copy_comments: bool,
    /// Snowflake `CREATE VOLATILE TABLE`.
    pub volatile: bool,
    /// Databricks `CREATE [OR REFRESH] PRIVATE MATERIALIZED VIEW` or
    /// `PRIVATE STREAMING TABLE`: a pipeline dataset that is not added to
    /// the catalog and that only the pipeline defining it can read.
    #[serde(default, skip_serializing_if = "is_false")]
    pub private: bool,
    /// Databricks `REFRESH … FULL`: every row recomputed from the source,
    /// so rows the source no longer holds are lost.
    #[serde(default, skip_serializing_if = "is_false")]
    pub full_refresh: bool,
    /// Databricks `LOAD DATA … OVERWRITE INTO TABLE`: the table's rows
    /// replaced by the files'.
    #[serde(default, skip_serializing_if = "is_false")]
    pub overwrite: bool,
    /// The object a `CLONE` copies: a table, dynamic table, schema,
    /// database, task or stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_source: Option<ObjectRef>,
    /// The table whose columns a `CREATE TABLE … LIKE source` copies, or
    /// the first `LIKE source` item of its column list.
    pub like_source: Option<ObjectRef>,
    /// The point in time the `CLONE` copies its source at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_or_before: Option<TimeTravelClause>,
}

impl DdlOptions {
    /// Options of a CREATE that does `disposition`, the rest unset.
    pub(crate) fn from_disposition(disposition: CreateDisposition) -> Self {
        let mut options = Self::default();
        options.set_disposition(disposition);
        options
    }

    /// Sets `or_replace`, `or_alter`, `or_refresh` and `if_not_exists` from
    /// what a CREATE does where its object exists.
    pub(crate) fn set_disposition(&mut self, disposition: CreateDisposition) {
        self.or_replace = disposition.or_replace();
        self.or_alter = disposition.or_alter();
        self.or_refresh = disposition.or_refresh();
        self.if_not_exists = disposition.if_not_exists();
    }
}

/// A point or period of a table's history that a `CLONE` copies or a read
/// reads: `AT | BEFORE ( … )`, `TIMESTAMP AS OF …`, `VERSION AS OF …`,
/// `table@v12`, `FOR SYSTEM_TIME …` or `AS OF TIMESTAMP …`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct TimeTravelClause {
    /// `at` (also `AS OF` and `@`) or `before`. Omitted for a period
    /// (`FOR SYSTEM_TIME FROM … TO …`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<TimeTravelPosition>,
    /// What the value gives. Omitted for `FOR SYSTEM_TIME ALL`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<TimeTravelPoint>,
    /// The form of a `FOR SYSTEM_TIME` clause. Omitted for other clauses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<TimeTravelRange>,
    /// The value, where it is written as one literal: a timestamp, an
    /// offset in seconds, a statement's id, a version, a tag or a branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_literal: Option<WrittenText>,
    /// A period's start, where it is written as one literal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_literal: Option<WrittenText>,
    /// A period's end, where it is written as one literal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_literal: Option<WrittenText>,
}

/// The form of a `FOR SYSTEM_TIME` clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TimeTravelRange {
    /// `AS OF <time>`.
    AsOf,
    /// `FROM <start> TO <end>`.
    FromTo,
    /// `BETWEEN <start> AND <end>`.
    Between,
    /// `CONTAINED IN (<start>, <end>)`.
    ContainedIn,
    /// `ALL`.
    All,
}

/// Whether a time travel clause reads at its point or just before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TimeTravelPosition {
    At,
    Before,
}

/// What a time travel clause's value gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TimeTravelPoint {
    Timestamp,
    Offset,
    Statement,
    Stream,
    Version,
    VersionTag,
    VersionRef,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ColumnReference {
    pub target_table: TableRef,
    pub target_columns: Vec<IdentName>,
    pub on_delete: Option<ReferentialAction>,
    pub on_update: Option<ReferentialAction>,
}
