// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `AstStmt`, every statement, its span and node accessors, and the bodies
//! statements hold.

use super::*;
use crate::lexer::Span;

/// A SQL or Snowflake Scripting statement.
///
/// This enum represents all supported statement types including:
/// - **DML**: SELECT, INSERT, UPDATE, DELETE, MERGE
/// - **DDL**: CREATE TABLE, CREATE FUNCTION, CREATE PROCEDURE, DROP, TRUNCATE  
/// - **Query**: SHOW, DESCRIBE
/// - **Scripting**: Block, If, Case, Loop, While, For, Return, etc.
/// - **Special**: PipeChain for Snowflake's pipe operators
///
/// Each variant contains all the information needed to represent that
/// statement type, including source spans for every syntactic element.
#[derive(Debug, Clone)]
pub enum AstStmt {
    /// A query of any kind.
    Query(AstQuery),
    /// Opaque content that should be emitted verbatim (e.g., set operators in Jinja blocks)
    OpaqueContent {
        node_id: crate::ast::NodeId,
        span: Span,
    },
    /// MSSQL utility batch separator: `GO [count]`
    GoBatchSeparator {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Optional repeat count in `GO <count>`.
        count_span: Option<Span>,
    },
    /// A sqlcmd command line (`:r file`, `:setvar name value`, `:on error
    /// exit`, `:connect server`, `!! dir`, …), kept as written: the client
    /// runs it, and sends to the server none of the line but the query of
    /// `:exit(query)`.
    SqlcmdCommand {
        node_id: crate::ast::NodeId,
        span: Span,
        /// The command's name, `!!` for an operating-system command.
        name_span: Span,
        action: SqlcmdAction,
    },
    /// T-SQL `RECONFIGURE [WITH OVERRIDE]` — applies pending
    /// `sp_configure` server option changes to the running configuration.
    Reconfigure {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span of the `WITH OVERRIDE` clause, when present.
        with_override_span: Option<Span>,
    },
    /// T-SQL server command, kept as written: `CHECKPOINT [duration]`,
    /// `KILL { session_id | 'uow' } [WITH { STATUSONLY | COMMIT | ROLLBACK }]`,
    /// `KILL QUERY NOTIFICATION SUBSCRIPTION { ALL | id }`, `KILL STATS JOB id`,
    /// `SHUTDOWN [WITH NOWAIT]`, and `RESTORE { HEADERONLY | FILELISTONLY |
    /// LABELONLY | VERIFYONLY | REWINDONLY } FROM device [, …] [WITH option
    /// [, …]]`, which reads a backup and restores nothing.
    MssqlServerCommand {
        node_id: crate::ast::NodeId,
        span: Span,
    },
    /// MSSQL EXEC / EXECUTE procedure call
    /// Syntax: `EXEC[UTE] [@return_var =] [schema.]procedure_name [args] | EXEC[UTE] (string_expr)`
    MssqlExec(Box<AstMssqlExec>),
    /// T-SQL `EXECUTE AS { LOGIN | USER } = '<principal>'` — switches
    /// the session's execution context to another principal.
    MssqlExecuteAs(Box<AstMssqlExecuteAs>),
    /// T-SQL `REVERT [WITH COOKIE = @var]` — ends the most recent
    /// `EXECUTE AS` context switch.
    MssqlRevert {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span of the `WITH COOKIE = @var` clause, when present.
        with_cookie_span: Option<Span>,
    },
    /// T-SQL `{CREATE|ALTER|DROP} { SERVER AUDIT [SPECIFICATION] |
    /// DATABASE AUDIT SPECIFICATION } <name> …` — audit lifecycle.
    MssqlAuditDdl(Box<AstMssqlAuditDdl>),
    /// T-SQL `{CREATE|ALTER} EVENT SESSION <name> ON …` and `CREATE EVENT
    /// NOTIFICATION <name> ON …`.
    MssqlEventDdl(Box<AstMssqlEventDdl>),
    /// T-SQL `{CREATE|ALTER|DROP} { MASTER KEY | SYMMETRIC KEY |
    /// ASYMMETRIC KEY | CERTIFICATE | [DATABASE SCOPED] CREDENTIAL }` —
    /// encryption-hierarchy and credential lifecycle.
    MssqlSecurityObjectDdl(Box<AstMssqlSecurityObjectDdl>),
    /// MSSQL TRY...CATCH error handling block
    MssqlTryCatch(Box<AstMssqlTryCatch>),
    /// MSSQL IF...ELSE control flow (no THEN / END IF)
    /// Syntax: IF condition statement [ELSE statement]
    MssqlIf(Box<AstMssqlIf>),
    /// MSSQL WHILE loop (no DO / END WHILE)
    /// Syntax: WHILE condition statement
    MssqlWhile(Box<AstMssqlWhile>),
    /// MSSQL PRINT statement
    /// Syntax: PRINT expression
    MssqlPrint(Box<AstMssqlPrint>),
    /// MSSQL THROW statement
    /// Syntax: THROW (re-throw) or THROW number, 'message', state
    MssqlThrow(Box<AstMssqlThrow>),
    /// MSSQL RAISERROR statement
    /// Syntax: RAISERROR(msg, severity, state [, args...]) [WITH option [, ...]]
    MssqlRaiserror(Box<AstMssqlRaiserror>),
    /// MSSQL SET option ON/OFF statement
    /// Syntax: SET NOCOUNT ON, SET ANSI_NULLS OFF, SET IDENTITY_INSERT table ON, etc.
    MssqlSetOption(Box<AstMssqlSetOption>),
    /// MySQL SET statement family (variable assignment + NAMES / CHARSET /
    /// PASSWORD / ROLE / DEFAULT ROLE / TRANSACTION).
    MysqlSet(Box<AstMysqlSet>),
    /// MySQL `UNLOCK {TABLES | TABLE}`: the session's table locks released.
    MysqlUnlockTables(Box<AstMysqlUnlockTables>),
    /// MSSQL WAITFOR statement — delays execution.
    /// Syntax: WAITFOR DELAY 'time' | WAITFOR TIME 'time'
    MssqlWaitfor(Box<AstMssqlWaitfor>),
    /// T-SQL `RECEIVE`, alone or inside `WAITFOR ( … )`: messages taken
    /// from a Service Broker queue.
    MssqlReceive(Box<AstMssqlReceive>),
    /// MSSQL GOTO statement — unconditional jump to a label.
    /// Syntax: GOTO label_name
    MssqlGoto(Box<AstMssqlGoto>),
    /// MSSQL label declaration — target for GOTO.
    /// Syntax: label_name:
    MssqlLabel(Box<AstMssqlLabel>),
    /// MSSQL CREATE [OR ALTER] TRIGGER statement
    /// Syntax: CREATE [OR ALTER] TRIGGER name ON table [AFTER|INSTEAD OF|FOR] events AS body
    CreateMssqlTrigger(Box<AstCreateMssqlTrigger>),
    /// MSSQL ENABLE / DISABLE TRIGGER statement
    /// Syntax: { ENABLE | DISABLE } TRIGGER { name [,...n] | ALL } ON { object | DATABASE | ALL SERVER }
    MssqlTriggerState(Box<AstMssqlTriggerState>),
    /// A savepoint: T-SQL `SAVE { TRAN | TRANSACTION } name`, `SAVEPOINT
    /// name`, `RELEASE [SAVEPOINT] name`.
    Savepoint(Box<AstSavepoint>),
    /// MSSQL BULK INSERT statement
    /// Syntax: BULK INSERT table FROM 'filepath' [WITH (options)]
    MssqlBulkInsert(Box<AstMssqlBulkInsert>),
    /// MSSQL CREATE EXTERNAL MODEL statement (SQL Server 2025)
    /// Syntax: CREATE EXTERNAL MODEL name [AUTHORIZATION owner] WITH (options)
    MssqlCreateExternalModel(Box<AstMssqlCreateExternalModel>),
    MssqlCreateExternalDataSource(Box<AstMssqlCreateExternalDataSource>),
    /// MSSQL ALTER EXTERNAL DATA SOURCE statement (T-SQL / PolyBase)
    MssqlAlterExternalDataSource(Box<AstMssqlAlterExternalDataSource>),
    CreateForeignServer(Box<AstCreateForeignServer>),
    AlterForeignServer(Box<AstAlterForeignServer>),
    MssqlAlterServerConfiguration(Box<AstMssqlAlterServerConfiguration>),
    CreateUserMapping(Box<AstCreateUserMapping>),
    AlterUserMapping(Box<AstAlterUserMapping>),
    DropUserMapping(Box<AstDropUserMapping>),
    CreateForeignTable(Box<AstCreateForeignTable>),
    /// SQL/MED `IMPORT FOREIGN SCHEMA` (PostgreSQL FDW bulk remote-table import).
    ImportForeignSchema(Box<AstImportForeignSchema>),
    /// MSSQL ALTER EXTERNAL MODEL statement (SQL Server 2025)
    /// Syntax: ALTER EXTERNAL MODEL name SET (options)
    MssqlAlterExternalModel(Box<AstMssqlAlterExternalModel>),
    /// MSSQL DROP EXTERNAL MODEL statement (SQL Server 2025)
    /// Syntax: DROP EXTERNAL MODEL [IF EXISTS] name
    MssqlDropExternalModel(Box<AstMssqlDropExternalModel>),
    /// MSSQL CREATE VECTOR INDEX statement (SQL Server 2025)
    /// Syntax: CREATE VECTOR INDEX name ON table(column) WITH (options) [ON filegroup]
    MssqlCreateVectorIndex(Box<AstMssqlCreateVectorIndex>),
    /// SQL clause fragment (WHERE, JOIN, HAVING) that appears inside Jinja blocks
    /// These are fragments of SELECT statements wrapped for proper AST handling
    ClauseFragment {
        node_id: crate::ast::NodeId,
        fragment: Box<StatementFragment>,
        span: Span,
    },
    CreateTable(Box<AstCreateTable>),
    CreateView(Box<AstCreateView>),
    CreateDynamicTable(Box<AstCreateDynamicTable>),
    CreateTask(Box<AstCreateTask>),
    CreateStage(Box<AstCreateStage>),
    CreateRowAccessPolicy(Box<AstCreateRowAccessPolicy>),
    CreateMaskingPolicy(Box<AstCreateMaskingPolicy>),
    CreateNetworkPolicy(Box<AstCreateNetworkPolicy>),
    CreateSessionPolicy(Box<AstCreateSessionPolicy>),
    CreateAuthenticationPolicy(Box<AstCreateAuthenticationPolicy>),
    CreateApiIntegration(Box<AstCreateApiIntegration>),
    CreateNotificationIntegration(Box<AstCreateNotificationIntegration>),
    CreatePasswordPolicy(Box<AstCreatePasswordPolicy>),
    CreateAggregationPolicy(Box<AstCreateAggregationPolicy>),
    CreateProjectionPolicy(Box<AstCreateProjectionPolicy>),
    CreateStorageIntegration(Box<AstCreateStorageIntegration>),
    AlterRowAccessPolicy(Box<AstAlterRowAccessPolicy>),
    AlterMaskingPolicy(Box<AstAlterMaskingPolicy>),
    AlterNetworkPolicy(Box<AstAlterNetworkPolicy>),
    AlterSessionPolicy(Box<AstAlterSessionPolicy>),
    /// `ALTER SESSION { SET | UNSET }` — session-scoped parameter mutation
    /// (Snowflake). Distinct from [`AstAlterSessionPolicy`], which alters a
    /// named policy object.
    AlterSession(Box<AstAlterSession>),
    AlterAuthenticationPolicy(Box<AstAlterAuthenticationPolicy>),
    /// `ALTER USER … { SET | UNSET } AUTHENTICATION POLICY` — narrow typed
    /// parser scoped to the AUTHPOL-attachment slice. Other ALTER USER
    /// actions continue to route to [`AstAlterPrincipal`].
    AlterUser(Box<AstAlterUser>),
    /// `ALTER ACCOUNT { SET | UNSET } AUTHENTICATION POLICY` — narrow typed
    /// parser scoped to the AUTHPOL-attachment slice. Other ALTER ACCOUNT
    /// actions fall through to the generic statement path.
    AlterAccount(Box<AstAlterAccount>),
    AlterApiIntegration(Box<AstAlterApiIntegration>),
    AlterNotificationIntegration(Box<AstAlterNotificationIntegration>),
    /// `CREATE [OR REPLACE] SHARE [IF NOT EXISTS] <name> [COMMENT = '<text>']`
    CreateShare(Box<AstCreateShare>),
    /// `ALTER SHARE [IF EXISTS] <name> { ADD | REMOVE | SET } ACCOUNTS = …`
    AlterShare(Box<AstAlterShare>),
    /// `CREATE [OR REPLACE] DATASHARE [IF NOT EXISTS] <name>` (Redshift cross-account data sharing)
    CreateDatashare(Box<AstCreateDatashare>),
    /// `ALTER DATASHARE <name> { ADD | REMOVE } { TABLE | SCHEMA } … | SET { PUBLICACCESSIBLE | INCLUDENEW } …`
    AlterDatashare(Box<AstAlterDatashare>),
    /// `CREATE [OR REPLACE] SECURITY INTEGRATION [IF NOT EXISTS] <name> TYPE = … …`
    CreateSecurityIntegration(Box<AstCreateSecurityIntegration>),
    /// `ALTER SECURITY INTEGRATION [IF EXISTS] <name> { SET | UNSET | RENAME TO } …`
    AlterSecurityIntegration(Box<AstAlterSecurityIntegration>),
    /// `CREATE [OR REPLACE] CATALOG INTEGRATION [IF NOT EXISTS] <name> CATALOG_SOURCE = … …`
    CreateCatalogIntegration(Box<AstCreateCatalogIntegration>),
    /// `ALTER CATALOG INTEGRATION [IF EXISTS] <name> SET …`
    AlterCatalogIntegration(Box<AstAlterCatalogIntegration>),
    /// `CREATE [OR REPLACE] MCP SERVER [IF NOT EXISTS] <name> FROM SPECIFICATION <string>`
    CreateMcpServer(Box<AstCreateMcpServer>),
    /// `CREATE EXTERNAL MCP SERVER <name> WITH DISPLAY_NAME = … URL = … API_INTEGRATION = …`
    CreateExternalMcpServer(Box<AstCreateExternalMcpServer>),
    /// `ALTER REPLICATION GROUP [IF EXISTS] <name> { SET | UNSET | ADD … | REMOVE … } …`
    AlterReplicationGroup(Box<AstAlterReplicationGroup>),
    /// `ALTER FAILOVER GROUP [IF EXISTS] <name> { SET | UNSET | ADD … | REMOVE … } …`
    AlterFailoverGroup(Box<AstAlterFailoverGroup>),
    AlterPasswordPolicy(Box<AstAlterPasswordPolicy>),
    AlterAggregationPolicy(Box<AstAlterAggregationPolicy>),
    AlterProjectionPolicy(Box<AstAlterProjectionPolicy>),
    AlterStorageIntegration(Box<AstAlterStorageIntegration>),
    AlterTable(Box<AstAlterTable>),
    AlterView(Box<AstAlterView>),
    AlterMaterializedView(Box<AstAlterMaterializedView>),
    AlterDynamicTable(Box<AstAlterDynamicTable>),
    AlterFunction(Box<AstAlterFunction>),
    AlterProcedure(Box<AstAlterProcedure>),
    AlterStage(Box<AstAlterStage>),
    AlterTask(Box<AstAlterTask>),
    Show(Box<AstShow>),
    Describe(AstDescribe),
    Use(AstUse),
    Truncate(AstTruncate),
    Drop(AstDrop),
    DropRowAccessPolicy(Box<AstDropRowAccessPolicy>),
    DropAllRowAccessPolicies(Box<AstDropAllRowAccessPolicies>),
    DropMaskingPolicy(Box<AstDropMaskingPolicy>),
    DropNetworkPolicy(Box<AstDropNetworkPolicy>),
    DropSessionPolicy(Box<AstDropSessionPolicy>),
    DropAuthenticationPolicy(Box<AstDropAuthenticationPolicy>),
    DropApiIntegration(Box<AstDropApiIntegration>),
    DropNotificationIntegration(Box<AstDropNotificationIntegration>),
    DropPasswordPolicy(Box<AstDropPasswordPolicy>),
    DropAggregationPolicy(Box<AstDropAggregationPolicy>),
    DropProjectionPolicy(Box<AstDropProjectionPolicy>),
    DropStorageIntegration(Box<AstDropStorageIntegration>),
    DropTask(Box<AstDropTask>),
    // Warehouse statements
    CreateWarehouse(Box<AstCreateWarehouse>),
    AlterWarehouse(Box<AstAlterWarehouse>),
    DropWarehouse(Box<AstDropWarehouse>),
    // Pipe statements
    CreatePipe(Box<AstCreatePipe>),
    AlterPipe(Box<AstAlterPipe>),
    DropPipe(Box<AstDropPipe>),
    // Tag statements (Snowflake object tagging; DROP TAG routes through generic `Drop`)
    CreateTag(Box<AstCreateTag>),
    AlterTag(Box<AstAlterTag>),
    UndropTag(Box<AstUndropTag>),
    CreateFileFormat(Box<AstCreateFileFormat>),
    AlterFileFormat(Box<AstAlterFileFormat>),
    // Secret statements (Snowflake; DROP SECRET routes through generic `Drop`)
    CreateSecret(Box<AstCreateSecret>),
    AlterSecret(Box<AstAlterSecret>),
    // Network-rule statements (Snowflake; DROP NETWORK RULE routes through generic `Drop`)
    CreateNetworkRule(Box<AstCreateNetworkRule>),
    AlterNetworkRule(Box<AstAlterNetworkRule>),
    // Resource-monitor statements (Snowflake; DROP RESOURCE MONITOR routes through generic `Drop`)
    CreateResourceMonitor(Box<AstCreateResourceMonitor>),
    AlterResourceMonitor(Box<AstAlterResourceMonitor>),
    CreateComputePool(Box<AstCreateComputePool>),
    AlterComputePool(Box<AstAlterComputePool>),
    CreateGitRepository(Box<AstCreateGitRepository>),
    AlterGitRepository(Box<AstAlterGitRepository>),
    // Image-repository statements (Snowflake SPCS; DROP IMAGE REPOSITORY routes through generic `Drop`)
    CreateImageRepository(Box<AstCreateImageRepository>),
    AlterImageRepository(Box<AstAlterImageRepository>),
    // Streamlit statements (Snowflake; DROP STREAMLIT routes through generic `Drop`)
    CreateStreamlit(Box<AstCreateStreamlit>),
    AlterStreamlit(Box<AstAlterStreamlit>),
    // Service statements (Snowflake SPCS; DROP SERVICE routes through generic `Drop`)
    CreateService(Box<AstCreateService>),
    AlterService(Box<AstAlterService>),
    // Notebook statements (Snowflake; DROP NOTEBOOK routes through generic `Drop`)
    CreateNotebook(Box<AstCreateNotebook>),
    CreateSnapshot(Box<AstCreateSnapshot>),
    /// `CREATE [OR REPLACE] <class> [IF NOT EXISTS] <name> ( … )` (Snowflake).
    CreateClassInstance(Box<AstCreateClassInstance>),
    AlterSnapshot(Box<AstAlterNamedObject>),
    CreateContact(Box<AstCreateContact>),
    AlterContact(Box<AstAlterNamedObject>),
    AlterNotebook(Box<AstAlterNotebook>),
    // Semantic view statements (Snowflake; DROP SEMANTIC VIEW routes through generic `Drop`)
    CreateSemanticView(Box<AstCreateSemanticView>),
    AlterSemanticView(Box<AstAlterSemanticView>),
    // Cortex search service statements (Snowflake; DROP routes through generic `Drop`)
    CreateCortexSearchService(Box<AstCreateCortexSearchService>),
    AlterCortexSearchService(Box<AstAlterCortexSearchService>),
    // Native Apps: APPLICATION (DROP via generic `Drop`) + APPLICATION PACKAGE (two-word DROP)
    CreateApplication(Box<AstCreateApplication>),
    AlterApplication(Box<AstAlterApplication>),
    CreateApplicationPackage(Box<AstCreateApplicationPackage>),
    AlterApplicationPackage(Box<AstAlterApplicationPackage>),
    // Listing statements (Snowflake Marketplace; DROP LISTING via generic `Drop`)
    CreateListing(Box<AstCreateListing>),
    AlterListing(Box<AstAlterListing>),
    // Account provisioning (Snowflake; DROP via generic `Drop`, two-word for MANAGED ACCOUNT)
    CreateManagedAccount(Box<AstCreateManagedAccount>),
    CreateAccount(Box<AstCreateAccount>),
    // Client file-transfer commands (Snowflake PUT/GET/REMOVE/LIST — top-level, not CREATE)
    StageFileCommand(Box<AstStageFileCommand>),
    // Alert statements (Snowflake; DROP ALERT routes through generic `Drop`)
    CreateAlert(Box<AstCreateAlert>),
    AlterAlert(Box<AstAlterAlert>),
    // Join-policy statements (Snowflake; ninth policy kind)
    CreateJoinPolicy(Box<AstCreateJoinPolicy>),
    AlterJoinPolicy(Box<AstAlterJoinPolicy>),
    DropJoinPolicy(Box<AstDropJoinPolicy>),
    // Data metric function (Snowflake; DROP routes through generic `Drop`)
    CreateDataMetricFunction(Box<AstCreateDataMetricFunction>),
    // Replication / failover group (Snowflake; DROP routes through generic `Drop`)
    CreateReplicationFailoverGroup(Box<AstCreateReplicationFailoverGroup>),
    // External Access Integration statements
    CreateExternalAccessIntegration(Box<AstCreateExternalAccessIntegration>),
    AlterExternalAccessIntegration(Box<AstAlterExternalAccessIntegration>),
    DropExternalAccessIntegration(Box<AstDropExternalAccessIntegration>),
    // Stream statements
    CreateStream(Box<AstCreateStream>),
    AlterStream(Box<AstAlterStream>),
    DropStream(Box<AstDropStream>),
    // Database and Schema statements
    CreateDatabase(Box<AstCreateDatabase>),
    AlterDatabase(Box<AstAlterDatabase>),
    DropDatabase(Box<AstDropDatabase>),
    UndropDatabase(Box<AstUndropDatabase>),
    CreateSchema(Box<AstCreateSchema>),
    AlterSchema(Box<AstAlterSchema>),
    DropSchema(Box<AstDropSchema>),
    UndropSchema(Box<AstUndropSchema>),
    UndropTable(Box<AstUndropTable>),
    UndropType(Box<AstUndropType>),
    Insert(Box<AstInsert>),
    /// MySQL REPLACE INTO — row-level delete-then-insert by unique key.
    /// Distinct from Insert so consumers can treat the destructive
    /// overwrite semantics separately.
    ReplaceInto(Box<AstReplaceInto>),
    MultiInsert(Box<AstMultiInsert>),
    Update(Box<AstUpdate>),
    Delete(Box<AstDelete>),
    Merge(Box<AstMerge>),
    /// EXPLAIN statement (PostgreSQL)
    /// Wraps an inner statement (SELECT, INSERT, UPDATE, DELETE) with optional analysis options.
    Explain(Box<AstExplain>),
    /// A query psql's `\gexec` sends, which runs each value it returns.
    PsqlGexec(Box<AstPsqlGexec>),
    /// MySQL `DO expr [, …]`: each expression evaluated, the result discarded.
    MysqlDo(Box<AstMysqlDo>),
    /// Snowflake `EXECUTE TASK name [RETRY LAST]`: runs the task now.
    ExecuteTask(Box<AstExecuteTask>),
    /// MySQL `CREATE [AGGREGATE] FUNCTION name RETURNS type SONAME 'lib'`: a
    /// function loaded from a shared library.
    MysqlCreateLoadableFunction(Box<AstMysqlCreateLoadableFunction>),
    /// A MySQL administration statement: table maintenance, FLUSH, KILL,
    /// ALTER INSTANCE, XA, RENAME USER.
    MysqlAdmin(Box<AstMysqlAdmin>),
    /// CREATE INDEX statement (PostgreSQL)
    CreateIndex(Box<AstCreateIndex>),
    /// CREATE SYNONYM statement (T-SQL): `CREATE SYNONYM name FOR object`
    CreateSynonym(Box<AstCreateSynonym>),
    /// COMMENT ON statement (PostgreSQL)
    CommentOn(Box<AstCommentOn>),
    /// DO $$ anonymous block (PostgreSQL)
    DoBlock(Box<AstDoBlock>),
    /// PL/pgSQL `PERFORM query`: a query run with its rows discarded
    Perform(Box<AstPerform>),
    /// VACUUM statement (PostgreSQL)
    Vacuum(Box<AstVacuum>),
    /// ANALYZE (utility) statement (PostgreSQL)
    AnalyzeStmt(Box<AstAnalyzeStmt>),
    /// CREATE TYPE statement (PostgreSQL)
    CreateType(Box<AstCreateType>),
    /// ALTER TYPE statement (PostgreSQL)
    AlterType(Box<AstAlterType>),
    /// CREATE EXTENSION statement (PostgreSQL)
    CreateExtension(Box<AstCreateExtension>),
    /// CREATE SEQUENCE statement (PostgreSQL)
    CreateSequence(Box<AstCreateSequence>),
    /// ALTER SEQUENCE statement (PostgreSQL)
    AlterSequence(Box<AstAlterSequence>),
    /// CREATE TRIGGER statement (PostgreSQL)
    CreatePgTrigger(Box<AstCreatePgTrigger>),
    /// ALTER TRIGGER statement (PostgreSQL)
    AlterPgTrigger(Box<AstAlterPgTrigger>),
    /// `DROP TRIGGER`, in every dialect that has triggers.
    DropTrigger(Box<AstDropTrigger>),
    /// CREATE EVENT TRIGGER statement (PostgreSQL)
    PgCreateEventTrigger(Box<AstPgCreateEventTrigger>),
    /// PostgreSQL `ALTER EVENT TRIGGER`
    PgAlterEventTrigger(Box<AstPgAlterEventTrigger>),
    /// CREATE DOMAIN statement (PostgreSQL)
    CreateDomain(Box<AstCreateDomain>),
    /// ALTER DOMAIN statement (PostgreSQL)
    AlterDomain(Box<AstAlterDomain>),
    /// DROP DOMAIN statement (PostgreSQL)
    DropDomain(Box<AstDropDomain>),
    /// CREATE POLICY statement (PostgreSQL RLS)
    CreatePgPolicy(Box<AstCreatePgPolicy>),
    /// ALTER POLICY statement (PostgreSQL RLS)
    AlterPgPolicy(Box<AstAlterPgPolicy>),
    /// DROP POLICY statement (PostgreSQL RLS)
    DropPgPolicy(Box<AstDropPgPolicy>),
    /// ALTER INDEX statement (PostgreSQL)
    AlterIndex(Box<AstAlterIndex>),
    /// REINDEX statement (PostgreSQL)
    Reindex(Box<AstReindex>),
    /// PREPARE statement (PostgreSQL prepared statements)
    PgPrepare(Box<AstPgPrepare>),
    /// EXECUTE prepared statement (PostgreSQL)
    PgExecute(Box<AstPgExecute>),
    /// DEALLOCATE prepared statement (PostgreSQL)
    PgDeallocate(Box<AstPgDeallocate>),
    /// COPY statement (PostgreSQL)
    PgCopy(Box<AstPgCopy>),
    /// `REFRESH`: a materialized view, streaming table or foreign object
    /// brought up to date, or the cached data of a table, function or path
    /// reloaded (PostgreSQL, Redshift, Databricks).
    Refresh(Box<AstRefresh>),
    /// LISTEN channel (PostgreSQL pub/sub)
    PgListen(Box<AstPgListen>),
    /// NOTIFY channel [, 'payload'] (PostgreSQL pub/sub)
    PgNotify(Box<AstPgNotify>),
    /// UNLISTEN channel | * (PostgreSQL pub/sub)
    PgUnlisten(Box<AstPgUnlisten>),
    /// LOCK TABLE ... (PostgreSQL explicit locking)
    PgLockTable(Box<AstPgLockTable>),
    /// CREATE [OR REPLACE] RULE ... (PostgreSQL rewrite rules)
    PgCreateRule(Box<AstPgCreateRule>),
    /// T-SQL `CREATE RULE name AS <condition>`.
    MssqlCreateRule(Box<AstMssqlCreateRule>),
    /// CREATE AGGREGATE (PostgreSQL extension authoring)
    PgCreateAggregate(Box<AstPgSimpleUtility>),
    /// CREATE OPERATOR (PostgreSQL extension authoring)
    PgCreateOperator(Box<AstPgSimpleUtility>),
    /// ALTER SYSTEM SET/RESET (PostgreSQL runtime config)
    PgAlterSystem(Box<AstPgSimpleUtility>),
    /// ALTER TABLESPACE (PostgreSQL storage management)
    PgAlterTablespace(Box<AstPgSimpleUtility>),
    /// DROP OWNED BY ... (PostgreSQL role management)
    PgDropOwned(Box<AstPgSimpleUtility>),
    /// REASSIGN OWNED BY ... TO ... (PostgreSQL role management)
    PgReassignOwned(Box<AstPgSimpleUtility>),
    /// DISCARD ALL|PLANS|SEQUENCES|TEMP (PostgreSQL maintenance)
    PgDiscard(Box<AstPgDiscard>),
    /// CLUSTER [table [USING index]] (PostgreSQL maintenance)
    PgCluster(Box<AstPgCluster>),
    /// CREATE/ALTER/DROP PUBLICATION (PostgreSQL logical replication)
    PgPublication(Box<AstPgReplicationStmt>),
    /// CREATE/ALTER/DROP SUBSCRIPTION (PostgreSQL logical replication)
    PgSubscription(Box<AstPgReplicationStmt>),
    /// `CREATE { USER | ROLE | LOGIN }` — dialect-neutral principal
    /// creation. User / Role / Login are distinct objects; the
    /// [`PrincipalKind`] discriminator inside carries the distinction
    /// instead of leaking dialect into the variant name.
    CreatePrincipal(Box<AstCreatePrincipal>),
    /// `ALTER { USER | ROLE | LOGIN }` — dialect-neutral principal
    /// mutation. Excludes the narrow Snowflake AUTHENTICATION POLICY
    /// attachment slice, which lives on [`AstAlterUser`].
    AlterPrincipal(Box<AstAlterPrincipal>),
    /// `DROP { USER | ROLE | LOGIN }` — dialect-neutral.
    DropPrincipal(Box<AstDropPrincipal>),
    /// DROP EXTENSION [IF EXISTS] name [CASCADE | RESTRICT] (PostgreSQL)
    PgDropExtension(Box<AstPgDropExtension>),
    /// ALTER EXTENSION name { UPDATE [TO v] | SET SCHEMA s | ADD obj | DROP obj } (PostgreSQL)
    PgAlterExtension(Box<AstPgAlterExtension>),
    /// DROP VIEW [IF EXISTS] name [CASCADE | RESTRICT] (PostgreSQL)

    /// ALTER RULE (PostgreSQL)
    PgAlterRule(Box<AstPgSimpleUtility>),
    /// DROP RULE [IF EXISTS] name ON table [CASCADE | RESTRICT] (PostgreSQL)
    PgDropRule(Box<AstPgDropRule>),
    /// ALTER TABLE ... ENABLE/DISABLE TRIGGER (PostgreSQL)
    PgAlterTableTriggerState(Box<AstPgAlterTableTriggerState>),
    /// SET role / SET search_path / SET SESSION AUTHORIZATION / RESET (PostgreSQL)
    PgSet(Box<AstPgSet>),
    /// DROP SEQUENCE [IF EXISTS] name [, ...] [CASCADE | RESTRICT] (PostgreSQL)
    PgDropSequence(Box<AstPgDropSequence>),
    /// DROP TYPE [IF EXISTS] name [, ...] [CASCADE | RESTRICT] (PostgreSQL)
    PgDropType(Box<AstPgDropType>),
    /// `DROP INDEX [CONCURRENTLY] [IF EXISTS] name [CASCADE | RESTRICT]` (PostgreSQL)
    PgDropIndex(Box<AstPgDropIndex>),
    /// CREATE TABLESPACE name LOCATION '/path' (PostgreSQL)
    PgCreateTablespace(Box<AstPgSimpleUtility>),
    /// DROP TABLESPACE [IF EXISTS] name (PostgreSQL)
    PgDropTablespace(Box<AstPgSimpleUtility>),
    /// EXPORT DATA [WITH CONNECTION conn] OPTIONS(...) AS query (BigQuery)
    BqExportData(Box<AstBqExportData>),
    /// A Databricks command read whole: tags on an object, widgets, the
    /// disk cache, `INSERT OVERWRITE DIRECTORY` and table maintenance.
    DbxCommand(Box<AstDbxCommand>),
    /// LOAD DATA INTO/OVERWRITE table ... FROM FILES(...) (BigQuery)
    BqLoadData(Box<AstBqLoadData>),
    MysqlLoadData(Box<AstMysqlLoadData>),
    /// MySQL `RENAME TABLE a TO b [, c TO d, ...]` — atomic multi-table rename.
    MysqlRenameTable(Box<AstMysqlRenameTable>),
    /// MySQL `CREATE EVENT` — a scheduled SQL job (the `DO` body runs on a
    /// schedule). Body-bearing: the body is sub-parsed so its inner SQL is
    /// visible as statements.
    CreateEvent(Box<AstCreateEvent>),
    /// MySQL `ALTER EVENT` — reschedule, enable/disable, rename, or rebind the
    /// scheduled `DO` body.
    AlterEvent(Box<AstAlterEvent>),
    /// MySQL `CREATE TRIGGER` — runs an inline body automatically on a row
    /// event, under the definer's privileges. Body-bearing: the body is
    /// sub-parsed so its inner SQL is visible as statements.
    CreateMysqlTrigger(Box<AstCreateMysqlTrigger>),
    /// ASSERT expression [AS description] (BigQuery)
    BqAssert(Box<AstBqAssert>),
    /// CREATE SNAPSHOT TABLE name CLONE source FOR SYSTEM_TIME AS OF ... (BigQuery)
    /// CREATE SNAPSHOT TABLE name CLONE source FOR SYSTEM_TIME AS OF ... (BigQuery)
    BqCreateSnapshotTable(Box<AstBqCreateSnapshotTable>),
    /// DROP SNAPSHOT TABLE [IF EXISTS] name (BigQuery)
    BqDropSnapshotTable(Box<AstBqSimpleUtility>),
    /// CREATE SEARCH INDEX [IF NOT EXISTS] name ON table(...) [OPTIONS(...)] (BigQuery)
    BqCreateSearchIndex(Box<AstBqCreateSearchIndex>),
    /// DROP SEARCH INDEX [IF EXISTS] name ON table (BigQuery)
    BqDropSearchIndex(Box<AstBqDropSearchIndex>),
    /// CREATE [OR REPLACE] VECTOR INDEX [IF NOT EXISTS] name ON table(...) ... (BigQuery)
    BqCreateVectorIndex(Box<AstBqCreateVectorIndex>),
    /// DROP VECTOR INDEX [IF EXISTS] name ON table (BigQuery)
    BqDropVectorIndex(Box<AstBqDropVectorIndex>),
    /// ALTER VECTOR INDEX [IF EXISTS] name REBUILD (BigQuery)
    BqAlterVectorIndex(Box<AstBqSimpleUtility>),
    /// CREATE [OR REPLACE] MODEL [IF NOT EXISTS] name ... (BigQuery BQML)
    BqCreateModel(Box<AstBqCreateModel>),
    /// ALTER MODEL [IF EXISTS] name SET OPTIONS(...) (BigQuery BQML)
    BqAlterModel(Box<AstBqAlterModel>),
    /// EXPORT MODEL name OPTIONS(...) (BigQuery BQML)
    BqExportModel(Box<AstBqExportModel>),
    /// DROP MODEL [IF EXISTS] name (BigQuery BQML)
    BqDropModel(Box<AstBqDropModel>),
    /// `OPTIMIZE table_name [FULL] [WHERE predicate] [ZORDER BY (col1, ...)]` (Databricks)
    Optimize(Box<AstOptimize>),
    /// DESCRIBE HISTORY table_name (Databricks / Delta Lake)
    DescribeHistory(Box<AstDescribeHistory>),
    /// `RESTORE [TABLE] table_name [TO] {TIMESTAMP AS OF expr | VERSION AS OF int}` (Databricks / Delta Lake)
    Restore(Box<AstRestore>),
    /// BACKUP { DATABASE | LOG } name TO { DISK | URL | TAPE } = '...' [WITH ...] (T-SQL)
    MssqlBackup(Box<AstMssqlBackup>),
    /// RESTORE { DATABASE | LOG } name FROM { DISK | URL | TAPE } = '...' [WITH ...] (T-SQL)
    MssqlRestore(Box<AstMssqlRestore>),
    /// `DBCC <command> [ ( args ) ] [WITH options]` (T-SQL maintenance / admin utility)
    MssqlDbcc(Box<AstMssqlDbcc>),
    /// `UPDATE STATISTICS table [ name | ( name, … ) ] [ WITH option, … ]`
    UpdateStatistics(Box<AstUpdateStatistics>),
    /// `CREATE STATISTICS …` ([`AstCreateStatistics`])
    CreateStatistics(Box<AstCreateStatistics>),
    /// `ALTER STATISTICS name { OWNER TO | RENAME TO | SET SCHEMA | SET STATISTICS } …`
    AlterStatistics(Box<AstAlterStatistics>),
    /// `DROP STATISTICS …` ([`AstDropStatistics`])
    DropStatistics(Box<AstDropStatistics>),
    /// OPEN/CLOSE { MASTER KEY | SYMMETRIC KEY | ALL SYMMETRIC KEYS } (T-SQL encryption key activation)
    MssqlKeyManagement(Box<AstMssqlKeyManagement>),
    /// CREATE/ALTER SECURITY POLICY … (T-SQL Row-Level Security)
    MssqlSecurityPolicy(Box<AstMssqlSecurityPolicy>),
    /// BACKUP/RESTORE { SERVICE MASTER KEY | MASTER KEY | CERTIFICATE | ASYMMETRIC KEY } (T-SQL key-material protection)
    MssqlKeyBackup(Box<AstMssqlKeyBackup>),
    /// CREATE/ALTER ASSEMBLY … WITH PERMISSION_SET = … (T-SQL CLR assembly)
    MssqlAssembly(Box<AstMssqlAssembly>),
    /// `ADD [COUNTER] SIGNATURE TO module BY { CERTIFICATE | ASYMMETRIC KEY }` (T-SQL module signing)
    MssqlAddSignature(Box<AstMssqlAddSignature>),
    /// SETUSER ['username'] (T-SQL legacy database-context impersonation)
    MssqlSetuser(Box<AstMssqlSetuser>),
    /// `ALTER SERVICE MASTER KEY { [FORCE] REGENERATE | WITH … }` (T-SQL encryption-root rotation)
    MssqlAlterServiceMasterKey(Box<AstMssqlAlterServiceMasterKey>),
    /// ALTER DEFAULT PRIVILEGES [FOR ROLE …] [IN SCHEMA …] { GRANT | REVOKE } … (PostgreSQL default-grant policy)
    PgAlterDefaultPrivileges(Box<AstPgAlterDefaultPrivileges>),
    /// `CACHE [LAZY] TABLE table_name [OPTIONS (...)] [[AS] query]` (Databricks / Spark)
    CacheTable(Box<AstCacheTable>),
    /// UNCACHE TABLE [IF EXISTS] table_name (Databricks / Spark)
    UncacheTable(Box<AstUncacheTable>),
    /// `[MSCK] REPAIR TABLE table_identifier [{ADD|DROP|SYNC} PARTITIONS]` (Databricks / Spark)
    RepairTable(Box<AstRepairTable>),
    /// `CREATE [FOREIGN] CATALOG [IF NOT EXISTS] catalog_name [...]` (Databricks Unity Catalog)
    CreateCatalog(Box<AstCreateCatalog>),
    /// `ALTER CATALOG [catalog_name] { ... }` (Databricks Unity Catalog)
    AlterCatalog(Box<AstAlterCatalog>),
    /// DROP CATALOG [IF EXISTS] catalog_name [RESTRICT|CASCADE] (Databricks Unity Catalog)
    DropCatalog(Box<AstDropCatalog>),
    /// `CREATE [EXTERNAL] VOLUME [IF NOT EXISTS] volume_name [...]` (Databricks Unity Catalog)
    CreateVolume(Box<AstCreateVolume>),
    /// ALTER VOLUME volume_name { action } (Databricks Unity Catalog)
    AlterVolume(Box<AstAlterVolume>),
    /// DROP VOLUME [IF EXISTS] volume_name (Databricks Unity Catalog)
    DropVolume(Box<AstDropVolume>),
    /// CREATE EXTERNAL LOCATION [IF NOT EXISTS] name URL '...' WITH (STORAGE CREDENTIAL cred) [COMMENT '...']
    CreateExternalLocation(Box<AstCreateExternalLocation>),
    /// `ALTER EXTERNAL LOCATION name { RENAME TO | SET URL | SET STORAGE CREDENTIAL | [SET] OWNER TO }`
    AlterExternalLocation(Box<AstAlterExternalLocation>),
    /// DROP EXTERNAL LOCATION [IF EXISTS] name
    DropExternalLocation(Box<AstDropExternalLocation>),
    /// CREATE [STORAGE | SERVICE] CREDENTIAL [IF NOT EXISTS] name [COMMENT '...']
    CreateStorageCredential(Box<AstCreateStorageCredential>),
    /// `ALTER [STORAGE | SERVICE] CREDENTIAL name { RENAME TO | [SET] OWNER TO }`
    AlterStorageCredential(Box<AstAlterStorageCredential>),
    /// DROP [STORAGE | SERVICE] CREDENTIAL [IF EXISTS] name
    DropStorageCredential(Box<AstDropStorageCredential>),
    /// CREATE CONNECTION [IF NOT EXISTS] name TYPE type OPTIONS (...) [COMMENT '...']
    CreateConnection(Box<AstCreateConnection>),
    /// `ALTER CONNECTION name { [SET] OWNER TO principal | RENAME TO new_name | OPTIONS (...) }`
    AlterConnection(Box<AstAlterConnection>),
    /// DROP CONNECTION [IF EXISTS] name
    DropConnection(Box<AstDropConnection>),
    /// CREATE FLOW flow_name AS {AUTO CDC INTO | APPLY CHANGES INTO} ... (Databricks pipelines)
    CreateFlow(Box<AstCreateFlow>),
    /// CREATE [OR REPLACE] EXTERNAL TABLE (BigQuery / Snowflake)
    CreateExternalTable(Box<AstCreateExternalTable>),
    /// CREATE EXTERNAL SCHEMA … FROM { DATA CATALOG | HIVE METASTORE | … } (Redshift Spectrum)
    CreateExternalSchema(Box<AstCreateExternalSchema>),
    /// SET session variable statement.
    /// Snowflake syntax:
    /// - Single: SET variable_name = value
    /// - Multiple: SET (var1, var2) = (val1, val2)
    /// - From SELECT: SET variable_name = (SELECT ...)
    SetVariable {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the SET keyword
        set_span: Span,
        /// Variable names being assigned (one for single, multiple for tuple form)
        variable_names: Vec<AstIdentifier>,
        /// Whether this uses tuple syntax: SET (a, b) = (...)
        is_tuple_form: bool,
        /// The value expression(s) on the right-hand side
        /// For single form: one expression
        /// For tuple form: list of expressions (may be wrapped in parens)
        /// For SELECT form: a scalar subquery expression
        /// For T-SQL's mutator form, `SET @x.method(…)`, which writes no
        /// `=`: the call `@x.method(…)`, the value it leaves `@x`.
        values: Vec<AstExpr>,
    },
    /// Flow pipe chain: stmt1 ->> stmt2 ->> ... ->> stmtN
    PipeChain {
        node_id: crate::ast::NodeId,
        span: Span,
        stmts: Vec<AstStmt>,
    },
    Block(Box<AstBlockStmt>),
    /// Simple assignment statement inside a Snowflake Scripting block,
    /// e.g. `x := expr;`. This is a shallow, span-oriented node that
    /// records the assigned variable name span and the right-hand side
    /// expression span, along with the full statement span.
    Assign {
        node_id: crate::ast::NodeId,
        /// Optional semicolon token
        semicolon_token: Option<crate::cst::TokenId>,
        /// Span covering the entire assignment statement, typically from
        /// the start of the variable name through the terminating
        /// semicolon (if present).
        span: Span,
        /// Span covering the variable name on the left-hand side.
        name_span: Span,
        /// The subscripts written after the name, where any: an element or
        /// a slice of it is assigned (PL/pgSQL `arr[1] :=`, `js['a'] :=`).
        subscript_span: Option<Span>,
        /// Span covering the assignment operator (`:=` or `=`).
        assign_op_span: Span,
        /// Snowflake's `ASYNC` before a `RESULTSET`'s value (`r := ASYNC
        /// (…)`): the query runs as a child job, which `AWAIT` waits for.
        async_span: Option<Span>,
        /// Parsed right-hand side expression
        expr: Box<AstExpr>,
        /// Span covering the right-hand side expression, from the first
        /// token after `:=` through the last expression token before the
        /// semicolon or block terminator.
        expr_span: Span,
    },
    If(Box<AstIfStmt>),
    CaseStmt(Box<AstCaseStmt>),
    Declare {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Optional semicolon token
        semicolon_token: Option<crate::cst::TokenId>,
        /// Span covering the DECLARE keyword (for standalone DECLARE, not in block header)
        declare_span: Option<Span>,
        /// TokenId for the DECLARE keyword
        declare_token: Option<crate::cst::TokenId>,
        /// The variables declared, in written order; never empty. T-SQL
        /// declares several in one statement (`DECLARE @x INT = 1, @c
        /// CURSOR`); every other dialect's `DECLARE` holds one.
        variables: Vec<AstDeclaredVariable>,
    },
    /// Table variable declaration: DECLARE @t TABLE(col INT, name VARCHAR(50))
    DeclareTable {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Optional semicolon token
        semicolon_token: Option<crate::cst::TokenId>,
        /// Span covering the DECLARE keyword (if present; absent for bare declarations)
        declare_span: Option<Span>,
        /// TokenId for the DECLARE keyword
        declare_token: Option<crate::cst::TokenId>,
        /// The variable name (e.g. @t)
        name: AstIdentifier,
        /// Span covering TABLE keyword
        table_keyword_span: Span,
        /// Span covering the column definitions including parentheses: TABLE(...)
        table_body_span: Span,
        /// The text of each column's `DEFAULT` value and computed
        /// expression, as a `CREATE TABLE` column's is read.
        column_defaults: Vec<Span>,
        /// Its columns, in order, each read as a `CREATE TABLE`'s is.
        columns: Vec<AstCreateTableColumn>,
        /// Its constraints and indexes, read as a `CREATE TABLE`'s are.
        constraints: Vec<AstCreateTableConstraint>,
        /// Items a `CREATE TABLE` may have and a table variable may not: a
        /// `LIKE table`, a `PERIOD FOR`.
        unread: Vec<UnreadText>,
    },
    /// Cursor declaration: `DECLARE cursor_name [option …] CURSOR [option …]
    /// FOR query`, or T-SQL's `SET @cursor_variable = CURSOR [option …] FOR
    /// query`, which declares a cursor the variable then holds.
    DeclareCursor {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Optional semicolon token
        semicolon_token: Option<crate::cst::TokenId>,
        /// How the statement names the cursor, and the words it does so with.
        binding: AstCursorBinding,
        /// The cursor's name, or the cursor variable that holds it.
        cursor_name: AstIdentifier,
        /// Each option written before and after `CURSOR`, in order.
        options: Vec<AstCursorOption>,
        /// TokenId for the CURSOR keyword
        cursor_token: Option<crate::cst::TokenId>,
        /// TokenId for the FOR keyword
        for_token: Option<crate::cst::TokenId>,
        /// What it is declared over.
        source: AstCursorSource,
        /// Span covering everything after "CURSOR FOR" (the query or RESULTSET reference)
        query_span: Span,
        /// The clause after the query that says what a positioned update
        /// through the cursor may change, where one is written.
        updatability: Option<AstCursorUpdatability>,
    },
    Let {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Optional semicolon token
        semicolon_token: Option<crate::cst::TokenId>,
        /// Span covering the LET keyword
        let_span: Span,
        /// TokenId for the LET keyword
        let_token: Option<crate::cst::TokenId>,
        name: AstIdentifier,
        /// Span covering the declared type, if present.
        type_span: Option<Span>,
        /// Span covering assignment operator token (`:=`, `=`, or `DEFAULT`) if present.
        assign_op_span: Option<Span>,
        /// Snowflake's `ASYNC` before a `RESULTSET`'s value (`r := ASYNC
        /// (…)`): the query runs as a child job, which `AWAIT` waits for.
        async_span: Option<Span>,
        expr: Box<AstExpr>,
    },
    /// Cursor assignment: LET cursor_name CURSOR FOR query_or_resultset;
    LetCursor {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Optional semicolon token
        semicolon_token: Option<crate::cst::TokenId>,
        /// Span covering the LET keyword
        let_span: Span,
        /// TokenId for the LET keyword
        let_token: Option<crate::cst::TokenId>,
        cursor_name: AstIdentifier,
        /// TokenId for the CURSOR keyword
        cursor_token: Option<crate::cst::TokenId>,
        /// TokenId for the FOR keyword
        for_token: Option<crate::cst::TokenId>,
        /// What it is declared over; a query that does not parse is kept as
        /// written.
        source: Result<AstCursorSource, UnreadText>,
        /// Span covering everything after "CURSOR FOR" (the query or RESULTSET reference)
        query_span: Span,
    },
    Return {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Optional semicolon token
        semicolon_token: Option<crate::cst::TokenId>,
        /// Span covering the RETURN keyword
        return_span: Span,
        /// TokenId for the RETURN keyword
        return_token: Option<crate::cst::TokenId>,
        /// Optional expression to return (Snowflake requires, BigQuery allows bare RETURN;)
        expr: Option<Box<AstExpr>>,
        /// Whether it returns, or adds rows to a set-returning function's
        /// result and goes on.
        kind: AstReturnKind,
    },
    Raise {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Optional semicolon token
        semicolon_token: Option<crate::cst::TokenId>,
        /// Span covering the RAISE keyword
        raise_span: Span,
        /// TokenId for the RAISE keyword
        raise_token: Option<crate::cst::TokenId>,
        /// Optional exception name to raise (Snowflake). If None, re-raises current exception.
        exception_name: Option<Span>,
        /// Optional PostgreSQL severity level keyword (DEBUG/LOG/INFO/
        /// NOTICE/WARNING/EXCEPTION) directly after RAISE. `None` for the
        /// Snowflake/BigQuery grammar and for a bare `RAISE;` re-raise.
        level_span: Option<Span>,
        /// The level `level_span` writes.
        level: Option<AstRaiseLevel>,
        /// Optional PostgreSQL message payload after the level — the
        /// `'format'` string and its comma-separated argument expressions
        /// (or a `condition_name` / `SQLSTATE 'x'`). Captured verbatim as a
        /// span for byte-exact formatting; `None` for non-PG forms.
        message_span: Option<Span>,
        /// Optional USING clause span (BigQuery: USING MESSAGE = expr;
        /// PostgreSQL: USING option = expr [, …]).
        using_span: Option<Span>,
        /// Optional message expression (BigQuery: USING MESSAGE = expr)
        message_expr: Option<Box<AstExpr>>,
        /// The arguments after a PostgreSQL `'format'` string, in order.
        /// Empty for every other payload and where an argument does not
        /// parse.
        message_args: Vec<AstExpr>,
        /// PostgreSQL's `USING option = expr [, …]`, in order. Empty where
        /// an option does not parse; BigQuery's `USING MESSAGE = expr` is
        /// `message_expr`.
        using_options: Vec<AstRaiseOption>,
    },
    /// Databricks SIGNAL statement: SIGNAL condition_name / SQLSTATE 'value'
    /// SET MESSAGE_TEXT = '...', MESSAGE_ARGUMENTS = (...)
    Signal {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering just the SIGNAL keyword
        signal_span: Span,
        /// Span covering the condition specification
        /// (condition_name or SQLSTATE VALUE 'nnnnn')
        condition_spec_span: Option<Span>,
        /// The class of the SQLSTATE it writes; `None` for a condition named,
        /// or a SQLSTATE that is not a 5-character string literal.
        condition_class: Option<AstConditionClass>,
        /// Optional SET clause span (SET MESSAGE_TEXT = ..., etc.)
        set_clause_span: Option<Span>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// Databricks RESIGNAL statement: re-raises the current condition
    Resignal {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering just the RESIGNAL keyword
        resignal_span: Span,
        /// Optional SET clause span (SET MESSAGE_TEXT = ..., etc.)
        set_clause_span: Option<Span>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// `GET [CURRENT | STACKED] DIAGNOSTICS [CONDITION n] var = item, …`:
    /// Databricks's and MySQL's condition form and PL/pgSQL's statement and
    /// exception form. The items stay text.
    GetDiagnostics {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering entire GET DIAGNOSTICS ... assignment list
        diagnostics_span: Span,
        /// Each target assigned, in order: a variable or a field of one, as
        /// written.
        targets: Vec<Span>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// Databricks DECLARE condition_name CONDITION FOR SQLSTATE 'value'
    DeclareCondition {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering condition name
        condition_name_span: Span,
        /// Span covering CONDITION FOR SQLSTATE VALUE 'nnnnn'
        condition_spec_span: Span,
        /// Optional DECLARE keyword span (if explicit)
        declare_span: Option<Span>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// Databricks DECLARE ... HANDLER FOR condition_value statement
    DeclareHandler(Box<AstDeclareHandlerStmt>),
    For(Box<AstForStmt>),
    /// PostgreSQL PL/pgSQL `FOREACH … IN ARRAY … LOOP … END LOOP`.
    ForEach(Box<AstForEachStmt>),
    While(Box<AstWhileStmt>),
    Repeat(Box<AstRepeatStmt>),
    Loop(Box<AstLoopStmt>),
    /// Snowflake Scripting's `ASYNC (<statement>)` written as a statement:
    /// the statement runs as a child job no `RESULTSET` holds, which `AWAIT
    /// ALL` waits for.
    Async {
        node_id: crate::ast::NodeId,
        semicolon_token: Option<crate::cst::TokenId>,
        span: Span,
        /// Span covering the `ASYNC` word.
        async_span: Span,
        /// The statement in its parentheses, held as a `RESULTSET`'s
        /// parenthesised statement is (`AstExpr::ScalarSubquery`).
        job: Box<AstExpr>,
    },
    /// Async job management: `AWAIT <expr>`;
    Await {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the job ID expression after AWAIT keyword.
        job_id_expr_span: Span,
        /// What it waits for.
        target: AstAwaitTarget,
    },
    /// Async job management: `CANCEL <expr>`;
    Cancel {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the job ID expression after CANCEL keyword.
        job_id_expr_span: Span,
    },
    Break {
        node_id: crate::ast::NodeId,
        /// Span covering the entire BREAK or EXIT statement, including the
        /// optional label (if present) and terminating semicolon (if present).
        span: Span,
        /// Span covering just the BREAK/EXIT keyword
        break_span: Span,
        /// TokenId for the BREAK/EXIT keyword
        break_token: Option<crate::cst::TokenId>,
        /// The optional label target as written (`outer` in `LEAVE outer;`,
        /// Databricks' `IDENTIFIER('outer')`).
        label_span: Option<Span>,
        /// The label `label_span` names.
        label: Option<AstLabel>,
        /// PL/pgSQL `WHEN`, where written: the loop is left only where
        /// `condition` holds.
        when_span: Option<Span>,
        condition: Option<Box<AstExpr>>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    Continue {
        node_id: crate::ast::NodeId,
        /// Span covering the entire CONTINUE statement, including the
        /// terminating semicolon (if present).
        span: Span,
        /// Span covering just the CONTINUE keyword
        continue_span: Span,
        /// TokenId for the CONTINUE keyword
        continue_token: Option<crate::cst::TokenId>,
        /// The optional label target as written (`inner` in `ITERATE inner;`,
        /// Databricks' `IDENTIFIER('inner')`).
        label_span: Option<Span>,
        /// The label `label_span` names.
        label: Option<AstLabel>,
        /// PL/pgSQL `WHEN`, where written: the next iteration starts only
        /// where `condition` holds.
        when_span: Option<Span>,
        condition: Option<Box<AstExpr>>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// NULL statement: a no-op placeholder statement often used in exception handlers
    Null {
        node_id: crate::ast::NodeId,
        /// Span covering the NULL keyword (and optional semicolon if included)
        span: Span,
        /// Span covering just the NULL keyword
        null_span: Span,
        /// TokenId for the NULL keyword
        null_token: Option<crate::cst::TokenId>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// OPEN cursor statement: opens a cursor and executes its query
    OpenCursor {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the OPEN keyword
        open_span: Span,
        /// Span covering the cursor name identifier
        cursor_name_span: Span,
        /// The arguments of a bound cursor, in parentheses after its name
        /// (PL/pgSQL `OPEN c(42)`, `OPEN c(key := 42)`), where written.
        args_span: Option<Span>,
        /// Each of those arguments, read as a `CALL`'s are; `Err` where one
        /// does not parse: the text inside the parentheses, unread.
        args: Result<Vec<AstCallArg>, UnreadText>,
        /// PL/pgSQL's `SCROLL` or `NO SCROLL` before `FOR`.
        scroll_span: Option<Span>,
        /// The `FOR` before the query the cursor is opened for.
        for_span: Option<Span>,
        /// That query, which `OPEN` runs, read as a body's statement is: a
        /// query, or PL/pgSQL's `EXECUTE` of a string with its `USING`
        /// values.
        query: Option<Box<AstStmt>>,
        /// Optional USING clause span with bind parameter expressions
        using_clause_span: Option<Span>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// FETCH cursor INTO variables statement, and PostgreSQL's `MOVE`,
    /// which moves the cursor as FETCH does and returns no row.
    FetchCursor {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the FETCH keyword (MOVE's, where `move_span` is set)
        fetch_span: Span,
        /// The `MOVE` keyword, where the statement is a MOVE.
        move_span: Option<Span>,
        /// The rows a `FETCH NEXT | PRIOR | FIRST | LAST | ABSOLUTE n |
        /// RELATIVE n | ALL | FORWARD … | BACKWARD … FROM c` reads; `None`
        /// where none is written.
        orientation: Option<AstFetchOrientation>,
        /// Span covering the orientation (`NEXT`, `ABSOLUTE 5`), if written.
        orientation_span: Option<Span>,
        /// Span covering the cursor name identifier
        cursor_name_span: Span,
        /// Span covering the INTO clause with target variables; empty, at
        /// the end of the cursor name, where no INTO is written (T-SQL
        /// `FETCH NEXT FROM c` returns the row).
        into_clause_span: Span,
        /// Typed list of target variable identifiers (`@x`, `:y`, `z`)
        /// extracted from the INTO clause. Populated when the parser
        /// can recognize the targets; empty for unparseable shapes.
        /// Lets consumers follow values from the cursor to each
        /// destination variable without text-scanning the span.
        into_targets: Vec<AstIdentifier>,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// CLOSE cursor statement
    CloseCursor {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the CLOSE keyword
        close_span: Span,
        /// Span covering the cursor name identifier
        cursor_name_span: Span,
        /// TokenId for the terminating semicolon (if present)
        semicolon_token: Option<crate::cst::TokenId>,
    },
    /// CREATE [OR REPLACE] PROCEDURE statement
    /// Represents a Snowflake Scripting stored procedure definition
    CreateProcedure(Box<AstCreateProcedureStmt>),
    /// `CREATE [OR REPLACE] [TEMP | TEMPORARY] [AGGREGATE] FUNCTION [IF NOT EXISTS]` statement
    /// Represents a user-defined function (UDF) — Snowflake, BigQuery, PostgreSQL
    CreateFunction(Box<AstCreateFunctionStmt>),
    /// CREATE [OR REPLACE] [TEMP | TEMPORARY] TABLE FUNCTION [IF NOT EXISTS] statement (BigQuery TVF)
    CreateTableFunction(Box<AstCreateTableFunctionStmt>),
    /// EXECUTE IMMEDIATE statement for dynamic SQL execution
    /// Syntax: EXECUTE IMMEDIATE <string_expr> [USING (bind_vars)]
    ExecuteImmediate {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the EXECUTE keyword
        execute_span: Span,
        /// Span covering the IMMEDIATE keyword. `None` for the PL/pgSQL
        /// dynamic-SQL form (`EXECUTE <expr>` without `IMMEDIATE`,
        /// PostgreSQL / Redshift); `Some` for Snowflake / BigQuery /
        /// Databricks `EXECUTE IMMEDIATE <expr>`.
        immediate_span: Option<Span>,
        /// Parsed SQL expression to execute (typically string/variable/concatenation)
        sql_expr: Box<AstExpr>,
        /// Optional span covering USING keyword
        using_span: Option<Span>,
        /// Optional span covering INTO keyword
        into_span: Option<Span>,
        /// Span covering the `STRICT` modifier in PL/pgSQL
        /// `EXECUTE <expr> INTO STRICT <tgt>`. `None` when absent.
        into_strict_span: Option<Span>,
        /// Optional USING clause with bind arguments (`expr [AS alias]`)
        using_args: Vec<AstExecuteUsingArg>,
        /// Span of opening paren in USING clause (Snowflake requires, BigQuery optional)
        using_lparen_span: Option<Span>,
        /// Span of closing paren in USING clause
        using_rparen_span: Option<Span>,
        /// Optional INTO clause for capturing query results into variables
        into_vars: Vec<Span>,
    },
    /// Snowflake `EXECUTE IMMEDIATE FROM <file_location> [USING (...)]
    /// [DRY_RUN = TRUE|FALSE]` — executes SQL loaded from a stage file
    /// (a supply-chain / external-code-execution surface), distinct from
    /// the inline `EXECUTE IMMEDIATE <expr>` string-injection surface.
    ExecuteImmediateFrom(Box<AstExecuteImmediateFrom>),
    /// Snowflake `CREATE [OR REPLACE] [SECURE] EXTERNAL FUNCTION …` — a UDF
    /// that ships row data to an external HTTPS endpoint via an API
    /// integration (a data-egress surface), distinct from a code-bearing UDF.
    CreateExternalFunction(Box<AstCreateExternalFunction>),
    /// BEGIN TRANSACTION / START TRANSACTION statement
    /// Syntax: `BEGIN [WORK | TRANSACTION] [mode [, ...]] [NAME <name>]`
    /// Syntax: `START TRANSACTION [mode [, ...]] [NAME <name>]`
    BeginTransaction {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Its transaction modes: PostgreSQL's `ISOLATION LEVEL …`, `READ
        /// WRITE`, `READ ONLY` and `[NOT] DEFERRABLE`, MySQL's `WITH
        /// CONSISTENT SNAPSHOT`.
        characteristics: Vec<Span>,
    },
    /// COMMIT statement
    /// Syntax: `COMMIT [WORK] [AND [NO] CHAIN]`
    Commit {
        node_id: crate::ast::NodeId,
        span: Span,
        /// `AND [NO] CHAIN` (PostgreSQL, MySQL).
        chain: AstChain,
    },
    /// ROLLBACK statement, and PostgreSQL's and Redshift's `ABORT`
    /// Syntax: `ROLLBACK [WORK] [AND [NO] CHAIN]`
    Rollback {
        node_id: crate::ast::NodeId,
        span: Span,
        /// What it rolls back to.
        to: AstRollbackTarget,
        /// `AND [NO] CHAIN`.
        chain: AstChain,
    },
    /// CALL statement for invoking stored procedures
    /// Syntax: `CALL procedure_name([args]) [INTO :variable]`
    Call {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the CALL keyword
        call_span: Span,
        /// Span covering the procedure name (qualified or unqualified identifier)
        procedure_name_span: Span,
        /// The name's parts, where one is `IDENTIFIER(…)`: each with its
        /// argument where the parser read it as one expression.
        procedure_name: Option<Box<AstIdentifierName>>,
        /// Optional span covering the argument list in parentheses
        args_span: Option<Span>,
        /// Typed argument list, each argument lifted to an `AstExpr`, for
        /// consumers that need per-argument inspection without
        /// re-tokenizing `args_span`. `Err` where an argument does not
        /// parse: the text inside the parentheses, unread.
        args: Result<Vec<AstCallArg>, UnreadText>,
        /// The variable the procedure's return value is written to, where
        /// an `INTO` follows the arguments.
        into: Option<AstCallInto>,
        /// Syntax node ID for token-level access (parens, semicolon)
        syntax_id: Option<crate::syntax::SyntaxCallStmtId>,
        /// Optional semicolon token ID when CALL appears in scripting context
        semicolon_token: Option<crate::cst::TokenId>,
        /// `Some` when written as the ODBC call escape `{call p(...)}` /
        /// `{? = call p(...)}`; `span` then covers `{`..`}` and the formatter
        /// re-emits the whole span verbatim. Facts are identical to native CALL.
        odbc: Option<AstOdbcCallEscape>,
    },
    /// `COPY INTO <table>` statement for loading data from stages/files into tables
    /// Syntax: `COPY INTO [namespace.]table_name FROM stage/location [OPTIONS]`
    CopyIntoTable {
        node_id: crate::ast::NodeId,
        span: Span,
        /// The target table, without the column list or `BY POSITION` that
        /// may follow it. Where the tokens before `FROM` are not a name with
        /// one of those, a reference with no parts whose span covers them
        /// all.
        table_name: AstObjectRef,
        /// The columns the load writes and what it reads.
        load: Box<AstLoad>,
        /// The `FROM`. `None` where the statement loads the table's own stage
        /// (`COPY INTO t FILE_FORMAT = (TYPE = CSV)`), as `FROM @%t` does.
        from_keyword: Option<Span>,
        /// From `FROM`, or the first option where `FROM` is not written, to
        /// the statement's end. `None` for `COPY INTO t` alone.
        from_span: Option<Span>,
        /// Optional span covering all copy options and file format specifications
        options_span: Option<Span>,
        /// Typed `NAME = VALUE` copy options (`ON_ERROR`, `PURGE`, `FORCE`,
        /// `FILE_FORMAT`, …) parsed from the FROM clause. Empty when none are
        /// present. Populated at parse time so downstream predicates do not
        /// re-tokenize.
        copy_options: Vec<AstCopyOption>,
        /// The stage a load reads from (`FROM @stage[/path]`). `None` for
        /// a table, query or external-location source, and for a user
        /// (`@~`) or table (`@%t`) stage, which the `from_span` holds.
        from_stage: Option<Box<AstStageRef>>,
        /// The file format `FILE_FORMAT = (FORMAT_NAME = name)` names; for
        /// a name written as a string, a reference whose span is the string.
        file_format_name: Option<Box<AstObjectRef>>,
        /// Decomposed `KEY = VALUE` pairs from any inline
        /// `CREDENTIALS=(...)` clause on the load, or a Databricks source's
        /// `WITH (CREDENTIAL (...))` temporary credentials — loading directly
        /// from an external location embeds credentials on the statement,
        /// same as the unload direction. Empty when absent (stage-name sources
        /// carry credentials on the stage object instead). Populated at
        /// parse time so downstream content predicates do not re-tokenize.
        credentials: Vec<AstStageCredentialOption>,
    },
    /// `COPY INTO <location>` statement for unloading data from tables to stages/files
    /// Syntax: `COPY INTO stage/location FROM table/query [OPTIONS]`
    CopyIntoLocation {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the target location (stage or external location)
        into_span: Span,
        /// The stage an unload writes to (`INTO @stage[/path]`). `None` for
        /// an external location and for a user (`@~`) or table (`@%t`)
        /// stage, which the `into_span` holds.
        into_stage: Option<Box<AstStageRef>>,
        /// The file format `FILE_FORMAT = (FORMAT_NAME = name)` names; for
        /// a name written as a string, a reference whose span is the string.
        file_format_name: Option<Box<AstObjectRef>>,
        /// Span covering the FROM clause (table name or query)
        from_span: Span,
        /// Optional span covering all copy options and file format specifications
        options_span: Option<Span>,
        /// Parsed location URL when the target is a quoted string literal
        /// (e.g. `'s3://bucket/path/'`). `None` for stage-name targets and
        /// for non-string-literal location syntax. Used by content predicates
        /// (CRED-CONNSTR-LEAK) to match against the URL value.
        location_url: Option<String>,
        /// The span of the string literal `location_url` is read from,
        /// quotes included.
        location_url_span: Option<Span>,
        /// Decomposed `KEY = VALUE` pairs from any inline
        /// `CREDENTIALS=(...)` clause within the statement body. Empty
        /// when no inline credentials clause is present (e.g. when
        /// `STORAGE_INTEGRATION=` is used or the location is an internal
        /// stage). Populated at parse time so downstream content
        /// predicates do not re-tokenize.
        credentials: Vec<AstStageCredentialOption>,
        /// Typed `NAME = VALUE` copy options parsed from the FROM clause,
        /// same as the LOAD direction. Empty when none are present.
        copy_options: Vec<AstCopyOption>,
        /// The unloaded source — a table reference or a parenthesized
        /// subquery — captured structurally so consumers can see which
        /// columns leave through the egress point; its text where it did
        /// not parse.
        source: Result<AstUnloadSource, UnreadText>,
    },
    /// Redshift `UNLOAD ('select-query') TO 's3://...' [auth] [options]`.
    /// The unload counterpart to COPY: writes query results to an external
    /// location. Carries inline credentials decomposed into typed
    /// `KEY = VALUE` options, the same shape `COPY INTO <location>` uses.
    Unload {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the `('query')` source-query argument.
        query_span: Span,
        /// The query the `('query')` string literal holds, read as SQL in
        /// the statement's dialect: a `Subquery` whose spans are where its
        /// text is written in the source. The argument's text, unread, where
        /// that text is not one statement that parses whole, or a token of it
        /// is not written in the source as it reads (a quote or escape inside
        /// an inner literal).
        source: Result<AstUnloadSource, UnreadText>,
        /// Span covering the `TO 'location'` destination clause.
        to_span: Span,
        /// Parsed destination URL when the `TO` target is a string literal
        /// (e.g. `'s3://bucket/path/'`), quotes stripped. `None` otherwise.
        location_url: Option<String>,
        /// The span of the string literal `location_url` is read from,
        /// quotes included.
        location_url_span: Option<Span>,
        /// Inline credentials decomposed into typed `KEY = VALUE` pairs from
        /// `CREDENTIALS '...'` blobs or `ACCESS_KEY_ID`/`IAM_ROLE`/… options.
        /// Empty when the statement carries no inline secrets.
        credentials: Vec<AstStageCredentialOption>,
    },
    /// Redshift `COPY table FROM 's3://...' [auth] [options]`.
    /// The load counterpart to `UNLOAD`: bulk-loads an external object store
    /// (S3/EMR/SSH) into a table. Distinct from `PgCopy` (PostgreSQL's
    /// server-side `COPY`) because Redshift COPY carries an inline cloud
    /// authorization clause; its credentials are decomposed into typed
    /// `KEY = VALUE` options, the same shape `COPY INTO <location>` and UNLOAD
    /// use.
    RedshiftCopy {
        node_id: crate::ast::NodeId,
        span: Span,
        /// Span covering the loaded-into `table_name [ (cols) ]`.
        table_span: Span,
        /// Span covering the loaded-into `table_name`.
        name_span: Span,
        /// Span covering the `FROM 'source'` clause.
        from_span: Span,
        /// Parsed data-source URL when the `FROM` target is a string literal
        /// (e.g. `'s3://bucket/path/'`), quotes stripped. `None` otherwise.
        location_url: Option<String>,
        /// The span of the string literal `location_url` is read from,
        /// quotes included.
        location_url_span: Option<Span>,
        /// Inline credentials decomposed into typed `KEY = VALUE` pairs from
        /// `CREDENTIALS '...'` blobs or `ACCESS_KEY_ID`/`IAM_ROLE`/… options.
        /// Empty when the statement carries no inline secrets.
        credentials: Vec<AstStageCredentialOption>,
    },
    /// Jinja template placeholder at statement level
    /// Used for dbt templates like {% set %}, {% if %}, {% for %}, {{ config() }}
    JinjaPlaceholder {
        node_id: crate::ast::NodeId,
        span: Span,
        kind: JinjaKind,
        /// Optional parsed Jinja expression
        /// For {{ expression }} blocks
        /// None means expression was not parsed or parsing failed
        expr: Option<crate::ast::JinjaExpr>,
        /// Optional parsed Jinja statement (for {% set %}, {% do %})
        /// For {% statement %} blocks that aren't control flow
        /// None for {{ expression }} and control flow blocks
        stmt: Option<crate::ast::JinjaStmt>,
    },
    /// Jinja conditional block wrapping full SQL statements
    /// Used for patterns like: {% if target.name != 'dev' %}SELECT...{% else %}SELECT...{% endif %}
    JinjaConditionalStmt(Box<JinjaStmtBlock>),
    /// `GRANT ...` — privileges, role grants, ownership transfers.
    Grant(Box<AstGrant>),
    /// `REVOKE ...` — privileges, role revocations.
    Revoke(Box<AstRevoke>),
    /// `DENY ...` — MSSQL T-SQL privilege denial. Typed parallel to
    /// `GRANT` / `REVOKE`.
    Deny(Box<AstDeny>),
    /// `ALTER AUTHORIZATION ON [class::]securable TO <principal>` —
    /// T-SQL ownership transfer. Typed parallel to `GRANT OWNERSHIP`.
    AlterAuthorization(Box<AstAlterAuthorization>),

    /// Error recovery placeholder for LSP tolerant parsing.
    ///
    /// When the parser encounters invalid syntax and is in tolerant mode,
    /// it creates an Error node to represent the unparseable region and
    /// continues parsing from the next recovery point (semicolon or
    /// statement-starting keyword).
    ///
    /// This allows LSP features (hover, completion, go-to-definition) to
    /// work on the successfully parsed portions of the document while
    /// the user is mid-edit.
    ///
    /// # Fields
    /// * `node_id` - Unique identifier for this error node
    /// * `span` - The source region that could not be parsed
    /// * `message` - Human-readable error description
    /// * `partial_tokens` - Token kinds encountered in the error region (for diagnostics)
    Error {
        node_id: crate::ast::NodeId,
        /// Span covering the unparseable source region
        span: Span,
        /// Human-readable error message describing what went wrong
        message: String,
        /// Summary of tokens encountered in this error region (helps with diagnostics)
        /// Limited to first ~10 tokens to avoid memory bloat
        partial_tokens: Vec<String>,
    },
}

/// What a statement is about, where a reader asks for the statements of one
/// kind.
enum About<'a> {
    Principal(crate::ast::types::AstPrincipalStatement<'a>),
    Cursor(AstCursor<'a>),
    /// Nothing the parser read: text kept as written.
    Unread,
    /// Something written in a script that is no statement of its own.
    Piece(ScriptPiece),
    /// `name := value`, or `name = value` where the dialect assigns so.
    Assignment,
    /// A step of a block that runs nothing: a `RETURN`, a loop left or gone
    /// on with.
    Step,
    Query(&'a AstQuery),
    Declares(AstDeclaration<'a>),
    Routine(AstRoutineStatement<'a>),
    Run(AstRun<'a>),
    Write(AstWrite<'a>),
    Control(AstControl<'a>),
    Table(AstTableStatement<'a>),
    TriggerSwitch(AstTriggerSwitch<'a>),
    DerivedType(AstDerivedType),
    View(AstViewStatement<'a>),
    /// A query's rows written to files: `COPY INTO @stage FROM (…)`, Redshift
    /// `UNLOAD`.
    Unloads(&'a Result<AstUnloadSource, UnreadText>),
    Schema(AstSchemaStatement<'a>),
    Lists(AstListStatement<'a>),
    Fetch(AstFetch<'a>),
    Command(AstCommand<'a>),
    Privilege(crate::ast::types::AstPrivilegeStatement<'a>),
    Other,
}

/// What a statement of a block declares ([`AstStmt::declaration`]).
#[derive(Debug, Clone, Copy)]
pub enum AstDeclaration<'a> {
    /// `DECLARE a INT, b TEXT DEFAULT 'x'`.
    Variables(&'a [AstDeclaredVariable]),
    /// `LET v := …`.
    Let(&'a AstIdentifier),
    /// T-SQL `DECLARE @t TABLE (…)`.
    Table {
        name: &'a AstIdentifier,
        columns: &'a [AstCreateTableColumn],
    },
}

/// What a statement runs that is written elsewhere, or as text
/// ([`AstStmt::run`]).
#[derive(Debug, Clone, Copy)]
pub enum AstRun<'a> {
    /// `EXECUTE IMMEDIATE <text>`, PL/pgSQL's `EXECUTE <text>`.
    Text(AstTextRun<'a>),
    /// T-SQL `EXEC`: of a procedure, or of text.
    Exec(&'a AstMssqlExec),
    /// `CALL p(…)`.
    Call(AstRoutineCall<'a>),
    /// `PREPARE name …`: kept under the name, for `EXECUTE name` to run.
    Prepare(&'a AstPgPrepare),
    /// `EXECUTE name` of what a `PREPARE` kept.
    Prepared(&'a AstPgExecute),
    /// psql's `\gexec`: each row of the query before it.
    QueryRows(&'a AstPsqlGexec),
    /// `EXECUTE IMMEDIATE FROM @stage/file`.
    File(&'a AstExecuteImmediateFrom),
}

impl AstRun<'_> {
    /// Whether it runs nothing yet: it keeps a text for another statement to
    /// run.
    pub fn is_kept(self) -> bool {
        match self {
            AstRun::Prepare(_) => true,
            AstRun::Text(_)
            | AstRun::Exec(_)
            | AstRun::Call(_)
            | AstRun::Prepared(_)
            | AstRun::QueryRows(_)
            | AstRun::File(_) => false,
        }
    }
}

/// SQL text a statement runs ([`AstRun::Text`]).
#[derive(Debug, Clone, Copy)]
pub struct AstTextRun<'a> {
    pub text: &'a AstExpr,
    /// The values `USING` binds to its markers, and that clause.
    pub using: &'a [AstExecuteUsingArg],
    pub using_span: Option<Span>,
    /// The variables `INTO` gives its row to.
    pub into: &'a [Span],
}

/// A `CALL` ([`AstRun::Call`]).
#[derive(Debug, Clone, Copy)]
pub struct AstRoutineCall<'a> {
    pub name: Span,
    /// The name's parts, where it is written with `IDENTIFIER(…)`.
    pub identifier: Option<&'a AstIdentifierName>,
    pub args: &'a Result<Vec<AstCallArg>, UnreadText>,
    pub args_span: Option<Span>,
    /// The variable its result is given to.
    pub into: Option<&'a AstCallInto>,
}

/// A statement that writes rows into a table it names, or removes some
/// ([`AstStmt::write`]).
#[derive(Debug, Clone, Copy)]
pub enum AstWrite<'a> {
    Insert(&'a AstInsert),
    /// MySQL `REPLACE INTO`.
    Replace(&'a AstReplaceInto),
    /// Snowflake `INSERT ALL | FIRST`.
    MultiInsert(&'a AstMultiInsert),
    Update(&'a AstUpdate),
    Delete(&'a AstDelete),
    Merge(&'a AstMerge),
    /// MySQL `LOAD DATA`.
    LoadData(&'a AstMysqlLoadData),
}

impl<'a> AstWrite<'a> {
    /// The `WITH` that leads it.
    pub fn with_clause(self) -> Option<&'a AstWithClause> {
        match self {
            AstWrite::Insert(insert) => insert.with_clause.as_ref(),
            AstWrite::Update(update) => update.with_clause.as_ref(),
            AstWrite::Delete(delete) => delete.with_clause.as_ref(),
            AstWrite::Merge(merge) => merge.with_clause.as_ref(),
            // A `WITH` in one is its query's.
            AstWrite::Replace(_) | AstWrite::MultiInsert(_) | AstWrite::LoadData(_) => None,
        }
    }

    /// The same write led by `with` in place of its own; `None` for one no
    /// `WITH` leads.
    pub fn led_by(self, with: AstWithClause) -> Option<AstStmt> {
        let with_clause = Some(with);
        match self {
            AstWrite::Insert(insert) => Some(AstStmt::Insert(Box::new(AstInsert {
                with_clause,
                ..insert.clone()
            }))),
            AstWrite::Update(update) => Some(AstStmt::Update(Box::new(AstUpdate {
                with_clause,
                ..update.clone()
            }))),
            AstWrite::Delete(delete) => Some(AstStmt::Delete(Box::new(AstDelete {
                with_clause,
                ..delete.clone()
            }))),
            AstWrite::Merge(merge) => Some(AstStmt::Merge(Box::new(AstMerge {
                with_clause,
                ..merge.clone()
            }))),
            AstWrite::Replace(_) | AstWrite::MultiInsert(_) | AstWrite::LoadData(_) => None,
        }
    }

    /// Its `RETURNING` clause.
    pub fn returning(self) -> Option<&'a AstReturning> {
        match self {
            AstWrite::Insert(insert) => insert.returning.as_ref(),
            AstWrite::Update(update) => update.returning.as_ref(),
            AstWrite::Delete(delete) => delete.returning.as_ref(),
            AstWrite::Merge(merge) => merge.returning.as_ref(),
            // No dialect gives them one.
            AstWrite::Replace(_) | AstWrite::MultiInsert(_) | AstWrite::LoadData(_) => None,
        }
    }
}

impl<'a> AstListStatement<'a> {
    fn objects(self) -> Vec<AstListedObject<'a>> {
        use AstListedObject::{Name, Object};
        let names = |names: &[Span]| names.iter().copied().map(Name).collect();
        match self {
            AstListStatement::Drop(drop) => {
                let targets = drop.targets.iter();
                targets.map(|target| Object(&target.name)).collect()
            }
            AstListStatement::DropTrigger(drop) => names(&drop.trigger_names),
            AstListStatement::DropIndex(drop) => names(&drop.index_names),
            AstListStatement::DropSequence(drop) => names(&drop.sequence_names),
            AstListStatement::DropType(drop) => names(&drop.type_names),
            AstListStatement::DropDomain(drop) => names(&drop.domain_names),
            AstListStatement::DropExtension(drop) => names(&drop.extension_names),
            AstListStatement::Truncate(truncate) => {
                let tables = truncate.tables.iter();
                tables.map(|table| Object(&table.name)).collect()
            }
            AstListStatement::LockTable(lock) => lock.tables.iter().map(Object).collect(),
            AstListStatement::Replication(change) => change.names.iter().map(Object).collect(),
            AstListStatement::RenameTable(rename) => {
                let pairs = rename.pairs.iter();
                pairs.map(|pair| Name(pair.from_name_span)).collect()
            }
            AstListStatement::MysqlAdmin(admin) => match &admin.kind {
                AstMysqlAdminKind::TableMaintenance { tables, .. }
                | AstMysqlAdminKind::Flush { tables } => names(tables),
                AstMysqlAdminKind::RenameUser { renames } => {
                    renames.iter().map(|rename| Name(rename.from)).collect()
                }
                AstMysqlAdminKind::Kill { .. }
                | AstMysqlAdminKind::AlterInstance
                | AstMysqlAdminKind::Xa => Vec::new(),
            },
        }
    }
}

/// A conditional or a loop ([`AstStmt::control`]).
#[derive(Debug, Clone, Copy)]
pub enum AstControl<'a> {
    If(&'a AstIfStmt),
    /// T-SQL `IF`.
    MssqlIf(&'a AstMssqlIf),
    Case(&'a AstCaseStmt),
    While(&'a AstWhileStmt),
    /// T-SQL `WHILE`.
    MssqlWhile(&'a AstMssqlWhile),
    Repeat(&'a AstRepeatStmt),
    For(&'a AstForStmt),
    ForEach(&'a AstForEachStmt),
    Loop(&'a AstLoopStmt),
}

impl<'a> AstControl<'a> {
    /// The expressions its own words write, each evaluated to say which of its
    /// bodies runs, or how often.
    pub fn header_exprs(self) -> Vec<&'a AstExpr> {
        match self {
            AstControl::If(branches) => {
                let branches = branches.branches.iter();
                branches.map(|branch| branch.condition.as_ref()).collect()
            }
            AstControl::MssqlIf(branches) => vec![&branches.condition],
            AstControl::Case(case) => {
                let branches = case.branches.iter();
                let tested = branches.flat_map(|branch| {
                    std::iter::once(branch.condition.as_ref()).chain(&branch.more_values)
                });
                case.operand.as_deref().into_iter().chain(tested).collect()
            }
            AstControl::While(looped) => vec![&looped.condition],
            AstControl::MssqlWhile(looped) => vec![&looped.condition],
            AstControl::Repeat(looped) => vec![&looped.until_condition],
            AstControl::For(looped) => match &looped.iterates {
                AstForIterable::Expr(over) => vec![over],
                AstForIterable::Range {
                    low, high, step, ..
                } => {
                    let bounds = [low.as_ref(), high.as_ref()].into_iter();
                    bounds.chain(step.as_deref()).collect()
                }
                // A statement of its own.
                AstForIterable::Query(_) => Vec::new(),
            },
            AstControl::ForEach(looped) => vec![&looped.array_expr],
            AstControl::Loop(_) => Vec::new(),
        }
    }
}

/// A statement that makes a table or alters one ([`AstStmt::table_statement`]).
#[derive(Debug, Clone, Copy)]
pub enum AstTableStatement<'a> {
    Create(&'a AstCreateTable),
    External(&'a AstCreateExternalTable),
    /// PostgreSQL `CREATE FOREIGN TABLE`.
    Foreign(&'a AstCreateForeignTable),
    /// BigQuery `CREATE SNAPSHOT TABLE`.
    Snapshot(&'a AstBqCreateSnapshotTable),
    /// `CACHE TABLE`.
    Cache(&'a AstCacheTable),
    Alter(&'a AstAlterTable),
}

/// A statement that turns triggers on or off ([`AstStmt::trigger_switch`]).
#[derive(Debug, Clone, Copy)]
pub enum AstTriggerSwitch<'a> {
    /// T-SQL `ENABLE | DISABLE TRIGGER … ON …`.
    Mssql(&'a AstMssqlTriggerState),
    /// PostgreSQL `ALTER TABLE t ENABLE | DISABLE TRIGGER …`.
    Postgres(&'a AstPgAlterTableTriggerState),
}

/// A statement that makes a view or alters one ([`AstStmt::view_statement`]).
#[derive(Debug, Clone, Copy)]
pub enum AstViewStatement<'a> {
    Create(&'a AstCreateView),
    Alter(&'a AstAlterView),
    AlterMaterialized(&'a AstAlterMaterializedView),
}

/// A statement that makes a schema or alters one
/// ([`AstStmt::schema_statement`]).
#[derive(Debug, Clone, Copy)]
pub enum AstSchemaStatement<'a> {
    Create(&'a AstCreateSchema),
    Alter(&'a AstAlterSchema),
}

impl AstSchemaStatement<'_> {
    /// The name of the schema it makes, and the statements after it that are
    /// its elements, where there are any.
    pub fn elements(self) -> Option<(crate::lexer::Span, crate::lexer::Span)> {
        match self {
            AstSchemaStatement::Create(schema) => Some((schema.name_span, schema.elements?)),
            AstSchemaStatement::Alter(_) => None,
        }
    }
}

/// A statement that may name several objects of one kind
/// ([`AstStmt::listed_objects`]).
#[derive(Debug, Clone, Copy)]
enum AstListStatement<'a> {
    Drop(&'a AstDrop),
    DropTrigger(&'a AstDropTrigger),
    DropIndex(&'a AstPgDropIndex),
    DropSequence(&'a AstPgDropSequence),
    DropType(&'a AstPgDropType),
    DropDomain(&'a AstDropDomain),
    DropExtension(&'a AstPgDropExtension),
    Truncate(&'a AstTruncate),
    LockTable(&'a AstPgLockTable),
    /// `DROP PUBLICATION`, `DROP SUBSCRIPTION`.
    Replication(&'a AstPgReplicationStmt),
    RenameTable(&'a AstMysqlRenameTable),
    MysqlAdmin(&'a AstMysqlAdmin),
}

/// An object a statement names in a list ([`AstStmt::listed_objects`]).
#[derive(Debug, Clone, Copy)]
pub enum AstListedObject<'a> {
    Object(&'a AstObjectRef),
    /// Its name as written.
    Name(Span),
}

/// `FETCH c INTO a, b` ([`AstStmt::fetch`]).
#[derive(Debug, Clone, Copy)]
pub struct AstFetch<'a> {
    pub cursor: Span,
    /// The variables given the row, in order.
    pub into: &'a [AstIdentifier],
}

/// A command that names files or cached data ([`AstStmt::command`]).
#[derive(Debug, Clone, Copy)]
pub enum AstCommand<'a> {
    Databricks(&'a AstDbxCommand),
    Refresh(&'a AstRefresh),
}

/// A type made from another: `CREATE TYPE n FROM int`, `CREATE DOMAIN n AS
/// int` ([`AstStmt::derived_type`]).
#[derive(Debug, Clone, Copy)]
pub struct AstDerivedType {
    pub name: Span,
    /// The type its values are of, as written.
    pub base: Span,
}

/// What a script holds beside its statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptPiece {
    /// Clauses of a statement a template writes the rest of.
    Clauses,
    /// A template's block or expression.
    Template,
    /// T-SQL's `GO`, which ends a batch.
    BatchMark,
}

/// A cursor a statement declares or opens ([`AstStmt::cursor`]).
#[derive(Debug, Clone, Copy)]
pub struct AstCursor<'a> {
    pub name: Span,
    pub rows: AstCursorRows<'a>,
    /// The statement opens it (`OPEN c`); else it declares it.
    pub opens: bool,
}

/// Where a cursor's statement says its rows come from.
#[derive(Debug, Clone, Copy)]
pub enum AstCursorRows<'a> {
    Query(&'a AstStmt),
    /// The Snowflake `RESULTSET` named there.
    ResultSet(Span),
    /// It does not: `OPEN c`, of a cursor declared with its query.
    Declared,
    /// A query that does not parse.
    Unread,
}

/// What a cursor is declared over.
#[derive(Debug, Clone)]
pub enum AstCursorSource {
    Query(Box<AstStmt>),
    /// The name of a Snowflake `RESULTSET`.
    ResultSet(Span),
}

impl AstCursorSource {
    pub(crate) fn span(&self) -> Span {
        match self {
            Self::Query(query) => query.span(),
            Self::ResultSet(name) => *name,
        }
    }

    fn rows(&self) -> AstCursorRows<'_> {
        match self {
            Self::Query(query) => AstCursorRows::Query(query),
            Self::ResultSet(name) => AstCursorRows::ResultSet(*name),
        }
    }
}

/// Generates `span()`, `node_id()` and `unread()` accessors for an AST enum.
///
/// Eliminates ~350 lines of boilerplate match arms by declaring the access
/// pattern once. Each variant falls into one of these categories:
///
/// - `struct_variants`: `Variant(inner)` where inner has `.span` and `.node_id` fields
/// - `unread_struct_variants`: as `struct_variants`, whose inner type holds
///   [`UnreadText`] ([`HoldsUnread`])
/// - `inline_variants`: `Variant { span, node_id, .. }` with fields destructured directly
/// - `unread_inline_variants`: as `inline_variants`, with the fields that hold
///   [`UnreadText`]
/// - `custom_span`: variants needing a custom expression for `span()` (but standard `node_id`)
macro_rules! impl_ast_accessors {
    (
        $Enum:ident,
        struct_variants: [ $( $sv:ident ),* $(,)? ],
        unread_struct_variants: [ $( $uv:ident ),* $(,)? ],
        inline_variants: [ $( $iv:ident ),* $(,)? ],
        unread_inline_variants: [ $( $uiv:ident { $( $uf:ident ),+ } ),* $(,)? ],
        own_accessors: [ $( $ov:ident ),* $(,)? ] $(,)?
    ) => {
        impl $Enum {
            /// Returns the span covering this entire node.
            pub fn span(&self) -> Span {
                match self {
                    $( $Enum::$sv(s) => s.span, )*
                    $( $Enum::$uv(s) => s.span, )*
                    $( $Enum::$iv { span, .. } => *span, )*
                    $( $Enum::$uiv { span, .. } => *span, )*
                    $( $Enum::$ov(s) => s.span(), )*
                }
            }

            /// Returns the unique node ID for this node.
            ///
            /// All variants have an explicit `node_id` field assigned during parsing.
            /// This is the canonical source of truth for node identity.
            pub fn node_id(&self) -> crate::ast::NodeId {
                match self {
                    $( $Enum::$sv(s) => s.node_id, )*
                    $( $Enum::$uv(s) => s.node_id, )*
                    $( $Enum::$iv { node_id, .. } => *node_id, )*
                    $( $Enum::$uiv { node_id, .. } => *node_id, )*
                    $( $Enum::$ov(s) => s.node_id(), )*
                }
            }

            /// The span of each text the statement holds that the parser
            /// kept as written and the analysis does not read, in written
            /// order: empty where it was read whole. A statement it runs as
            /// part of itself ([`Self::bodies`]) answers for its own.
            pub fn unread(&self) -> Vec<Span> {
                let mut out = Vec::new();
                match self {
                    $( $Enum::$sv(_) => {} )*
                    $( $Enum::$uv(s) => HoldsUnread::push_unread(s, &mut out), )*
                    $( $Enum::$iv { .. } => {} )*
                    $( $Enum::$uiv { $( $uf, )+ .. } => {
                        $( HoldsUnread::push_unread($uf, &mut out); )+
                    } )*
                    $( $Enum::$ov(_) => {} )*
                }
                out
            }
        }
    };
}

impl_ast_accessors!(AstStmt,
    struct_variants: [
        // DML / queries
        ReplaceInto, MultiInsert, Update, Delete,
        // DDL

        CreateIndex, CreateSynonym, CommentOn, Perform, Vacuum, AnalyzeStmt, Explain, PsqlGexec, MysqlDo, ExecuteTask, MysqlCreateLoadableFunction, MysqlAdmin,
        // Policies (create)
        CreateRowAccessPolicy, CreateMaskingPolicy,



        CreateStorageIntegration, CreateNotificationIntegration,
        // Policies (alter)
        AlterRowAccessPolicy, AlterMaskingPolicy,
        AlterSessionPolicy, AlterAuthenticationPolicy, AlterApiIntegration,
        AlterNotificationIntegration,
        AlterPasswordPolicy, AlterAggregationPolicy, AlterProjectionPolicy,
        AlterStorageIntegration, AlterExternalAccessIntegration,
        // Session-parameter mutation (Snowflake): ALTER SESSION SET/UNSET
        AlterSession,
        // Snowflake share / security integration / replication & failover groups
        CreateShare,
        // Redshift datashare (cross-account data sharing)
        CreateDatashare,
        CreateSecurityIntegration,
        CreateCatalogIntegration, AlterCatalogIntegration,
        CreateMcpServer, CreateExternalMcpServer,

        // Principal attachment (Snowflake): ALTER USER/ACCOUNT { SET | UNSET } AUTHENTICATION POLICY
        AlterUser, AlterAccount,
        // Policies (drop)
        DropRowAccessPolicy, DropAllRowAccessPolicies, DropMaskingPolicy,
        DropNetworkPolicy, DropSessionPolicy, DropAuthenticationPolicy,
        DropApiIntegration, DropNotificationIntegration,
        DropPasswordPolicy, DropAggregationPolicy,
        DropProjectionPolicy, DropStorageIntegration, DropExternalAccessIntegration,
        // DDL (alter/drop)

        DropTask,
        // Warehouse
        DropWarehouse,
        // Pipe
        DropPipe,
        // Tag
        AlterTag, UndropTag,
        CreateFileFormat, AlterFileFormat,
        // Secret
        CreateSecret, AlterSecret,
        // Network rule
        CreateNetworkRule, AlterNetworkRule,
        // Resource monitor
        CreateResourceMonitor, AlterResourceMonitor,
        // Compute pool
        CreateComputePool, AlterComputePool,
        // Git repository
        CreateGitRepository, AlterGitRepository,
        // Image repository
        CreateImageRepository, AlterImageRepository,
        // Streamlit
        CreateStreamlit, AlterStreamlit,
        // Service (SPCS)
        CreateService, AlterService,
        // Notebook
        CreateNotebook, AlterNotebook, CreateSnapshot, AlterSnapshot, CreateContact, AlterContact,
        // Semantic view
        CreateSemanticView, AlterSemanticView,
        // Cortex search service
        AlterCortexSearchService,
        // Native Apps
        CreateApplication, AlterApplication,
        CreateApplicationPackage, AlterApplicationPackage,
        // Listing
        CreateListing, AlterListing,
        // Account provisioning
        CreateManagedAccount, CreateAccount,
        ExecuteImmediateFrom,
        CreateExternalFunction,
        // Alert

        // Join policy
        CreateJoinPolicy, AlterJoinPolicy, DropJoinPolicy,
        // Replication / failover group
        CreateReplicationFailoverGroup,
        // Stream
        CreateStream, AlterStream, DropStream,
        // Database / Schema
        DropDatabase, UndropDatabase,
        DropSchema, UndropSchema,
        UndropTable, UndropType,
        // Utility
        Show, Describe, Use,
        // Scripting (struct)
        Block, If, CaseStmt, For, ForEach, While, Repeat, Loop, DeclareHandler,
        // Jinja
        JinjaConditionalStmt,
        // PostgreSQL
        AlterType, CreateExtension, CreateSequence, AlterSequence,
        CreateTableFunction,
        CreatePgTrigger, AlterPgTrigger, DropTrigger, PgCreateEventTrigger, PgAlterEventTrigger,
        CreateDomain, AlterDomain, DropDomain,
        CreatePgPolicy, AlterPgPolicy, DropPgPolicy,
        AlterIndex, Reindex,
        PgPrepare, PgDeallocate, PgCopy,
        PgListen, PgNotify, PgUnlisten, PgLockTable,
        MssqlCreateRule, PgCreateAggregate, PgCreateOperator,
        PgAlterSystem, PgAlterTablespace, PgDropOwned, PgReassignOwned,
        PgDiscard, PgCluster, PgPublication, PgSubscription,
        CreatePrincipal, AlterPrincipal, DropPrincipal,
        PgDropExtension,
        PgAlterExtension,
        PgAlterRule, PgDropRule, PgAlterTableTriggerState,
        PgSet, PgDropSequence, PgDropType, PgDropIndex,
        PgCreateTablespace, PgDropTablespace,
        BqExportData, BqLoadData, MysqlLoadData, MysqlRenameTable, CreateEvent, AlterEvent, CreateMysqlTrigger, BqAssert,
        BqCreateSnapshotTable, BqDropSnapshotTable,
        BqCreateSearchIndex, BqDropSearchIndex,
        BqCreateVectorIndex, BqDropVectorIndex, BqAlterVectorIndex,
        BqCreateModel, BqAlterModel, BqExportModel, BqDropModel,
        CreateExternalSchema,
        // Databricks
        Optimize,
        DescribeHistory,
        Restore,
        MssqlBackup,
        MssqlRestore,
        MssqlDbcc,
        UpdateStatistics,
        CreateStatistics,
        AlterStatistics,
        DropStatistics,
        MssqlKeyManagement,
        MssqlSecurityPolicy,
        MssqlKeyBackup,
        MssqlAssembly,
        MssqlAddSignature,
        MssqlSetuser,
        MssqlAlterServiceMasterKey,
        PgAlterDefaultPrivileges,
        CacheTable,
        UncacheTable,
        RepairTable,
        CreateCatalog,
        AlterCatalog,
        DropCatalog,
        CreateVolume,
        AlterVolume,
        DropVolume,
        CreateExternalLocation,
        AlterExternalLocation,
        DropExternalLocation,
        CreateStorageCredential,
        AlterStorageCredential,
        DropStorageCredential,
        CreateConnection,
        AlterConnection,
        DropConnection,
        // MSSQL
        MssqlTryCatch,
        MssqlIf,
        MssqlWhile,
        MssqlPrint,
        MssqlThrow,
        MssqlRaiserror,
        MssqlSetOption,
        MysqlSet,
        MysqlUnlockTables,
        MssqlWaitfor,
        MssqlReceive,
        MssqlGoto,
        MssqlLabel,
        CreateMssqlTrigger,
        MssqlTriggerState,
        Savepoint,
        MssqlBulkInsert,
        MssqlCreateExternalModel,
        MssqlCreateExternalDataSource,
        MssqlAlterExternalDataSource,
        CreateForeignServer,
        AlterForeignServer,
        MssqlAlterServerConfiguration,
        CreateUserMapping,
        AlterUserMapping,
        DropUserMapping,
        ImportForeignSchema,
        MssqlAlterExternalModel,
        MssqlDropExternalModel,
        MssqlCreateVectorIndex,
        // GRANT / REVOKE — typed boxed-struct variants.
        Deny, AlterAuthorization,
        MssqlExecuteAs, MssqlAuditDdl, MssqlEventDdl, MssqlSecurityObjectDdl,
    ],
    // Their inner types hold unread text (`HoldsUnread`).
    unread_struct_variants: [
        Insert, Merge, Grant, Revoke, AlterTable, AlterView, AlterMaterializedView, CreateTable, CreateView, CreateDynamicTable, CreateForeignTable, CreateTask, AlterTask, CreateAlert, AlterAlert, CreateExternalTable,
        CreateStage, CreateNetworkPolicy, CreateSessionPolicy, CreateAuthenticationPolicy, CreateApiIntegration, CreatePasswordPolicy, CreateAggregationPolicy, CreateProjectionPolicy, AlterNetworkPolicy, AlterShare, AlterDatashare, AlterSecurityIntegration, AlterReplicationGroup, AlterFailoverGroup, AlterDynamicTable, AlterFunction, AlterProcedure, AlterStage, CreateWarehouse, AlterWarehouse, CreatePipe, AlterPipe, CreateTag, CreateExternalAccessIntegration, CreateDatabase, AlterDatabase, CreateSchema, AlterSchema,
        PgCreateRule,
        DbxCommand,
        Refresh,
        CreateFlow,
        CreateFunction, CreateDataMetricFunction, CreateProcedure, DoBlock, CreateType,
        MssqlExec,
        PgExecute,
        StageFileCommand,
        CreateCortexSearchService,
        CreateClassInstance,
        Drop,
        Truncate,
    ],
    inline_variants: [
        // Inline struct variants (destructured by field name)
        SetVariable, PipeChain, Assign,
        Declare, DeclareCursor, Let,
        Return, Raise,
        Signal, Resignal, GetDiagnostics, DeclareCondition,
        Break, Continue, Null,
        FetchCursor, CloseCursor,
        Async, Await, Cancel,
        ExecuteImmediate, BeginTransaction, Commit, Rollback,
        RedshiftCopy,
        JinjaPlaceholder,
        Error, OpaqueContent, GoBatchSeparator, SqlcmdCommand, ClauseFragment,
        Reconfigure, MssqlServerCommand, MssqlRevert,
    ],
    // Inline variants with the fields that hold unread text.
    unread_inline_variants: [
        Unload { source },
        Call { args },
        OpenCursor { args },
        CopyIntoTable { load },
        CopyIntoLocation { source },
        DeclareTable { columns, constraints, unread },
        LetCursor { source },
    ],
    // Enums that answer for their own variants.
    own_accessors: [Query],
);

/// `span` widened to the parentheses around its query, where its parser
/// read them.
pub(super) fn with_parens(span: Span, parens: Option<Span>) -> Span {
    parens.map_or(span, |parens| Span {
        start: span.start.min(parens.start),
        end: span.end.max(parens.end),
    })
}

/// Where a body a statement holds sits in it ([`AstStmt::bodies`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRole {
    /// A block's declarations: its `DECLARE` section.
    Declarations,
    /// A block's statements, or a T-SQL `TRY` block's.
    Block,
    /// The statements of a pipe chain (`a ->> b`), each run in turn and
    /// reading the result of the one before.
    Pipe,
    /// One branch of a conditional: an `IF` or `ELSEIF`, a `CASE`'s `WHEN`,
    /// a T-SQL `IF`'s statement.
    Branch,
    /// A conditional's `ELSE`.
    Else,
    /// The body of a `WHILE`, `FOR`, `FOREACH`, `LOOP` or `REPEAT` loop.
    Loop,
    /// The query a `FOR` loop iterates, run before its body.
    LoopQuery,
    /// A T-SQL `CATCH` block.
    Catch,
    /// The statements of a handler of a block's `EXCEPTION` section.
    ExceptionHandler,
    /// The statement a `DECLARE … HANDLER` runs.
    HandlerAction,
    /// The body of a procedure, function, trigger, event, task, pipe or `DO`
    /// block, an alert's action, or the commands of a PostgreSQL rule.
    Routine,
    /// The `EXEC` a T-SQL `INSERT … EXEC` takes its rows from.
    InsertExec,
    /// The query a statement runs as part of itself: `CACHE SELECT`'s, a
    /// widget's `CHOICES`, `INSERT OVERWRITE DIRECTORY`'s, the statement an
    /// alert's condition runs, the statement `EXPLAIN ANALYZE` runs, the
    /// query an `OPEN … FOR` opens its cursor for.
    Query,
}

/// A body a statement holds: its statements, and where it sits.
#[derive(Debug, Clone, Copy)]
pub struct StatementBody<'a> {
    pub role: BodyRole,
    pub stmts: &'a [AstStmt],
    /// The procedure, function or MySQL event whose body it is, where the
    /// statement defines one.
    pub routine: Option<DefinedRoutine>,
    /// The statement whose body it is.
    pub holder: BodyHolder,
}

/// The statement a body belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyHolder {
    Procedure {
        name_span: Span,
    },
    Function {
        name_span: Span,
    },
    Trigger {
        name_span: Span,
    },
    Event {
        name_span: Span,
    },
    Task {
        name_span: Span,
    },
    Pipe {
        name_span: Span,
    },
    /// A PostgreSQL rule's commands.
    Rule {
        name_span: Span,
    },
    Block,
    /// A `DECLARE … HANDLER`'s action.
    Handler,
    If,
    Case,
    While,
    /// `FOR` and `FOREACH`.
    For,
    Loop,
    Repeat,
    /// T-SQL `TRY … CATCH`.
    TryCatch,
    /// A pipe chain (`a ->> b`).
    PipeChain,
    DoBlock,
    /// A Databricks flow's insert.
    Flow,
    /// An `ALTER TASK … MODIFY AS`'s body.
    AlteredTask,
    /// An alert's condition and action.
    Alert,
    /// A statement it runs as part of itself (`CACHE SELECT`'s query,
    /// `EXPLAIN ANALYZE`'s statement, `OPEN … FOR`'s query).
    StatementQuery,
    /// An `INSERT … EXEC`'s `EXEC`.
    InsertExec,
}

impl BodyHolder {
    /// Whether the statement keeps the body for a run of its own, as it does
    /// a routine's, a trigger's or a task's; a block's or a loop's runs where
    /// the statement does.
    pub fn runs_apart(self) -> bool {
        match self {
            BodyHolder::Procedure { .. }
            | BodyHolder::Function { .. }
            | BodyHolder::Trigger { .. }
            | BodyHolder::Event { .. }
            | BodyHolder::Task { .. }
            | BodyHolder::Pipe { .. }
            | BodyHolder::Rule { .. }
            | BodyHolder::Flow
            | BodyHolder::AlteredTask
            | BodyHolder::Alert => true,
            BodyHolder::Block
            | BodyHolder::Handler
            | BodyHolder::If
            | BodyHolder::Case
            | BodyHolder::While
            | BodyHolder::For
            | BodyHolder::Loop
            | BodyHolder::Repeat
            | BodyHolder::TryCatch
            | BodyHolder::PipeChain
            | BodyHolder::DoBlock
            | BodyHolder::StatementQuery
            | BodyHolder::InsertExec => false,
        }
    }
}

/// A procedure, function or MySQL event a statement defines.
#[derive(Debug, Clone, Copy)]
pub struct DefinedRoutine {
    pub kind: DefinedRoutineKind,
    /// The span of its name: the new one an `ALTER EVENT … RENAME TO`
    /// gives.
    pub name_span: Span,
    /// The rights its body runs with, where the statement writes them.
    pub rights: Option<ExecuteAsMode>,
}

/// Which kind of routine a statement defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefinedRoutineKind {
    Procedure,
    Function,
    /// A MySQL event's `DO` body.
    Event,
}

/// Code a statement writes as a string ([`AstStmt::code_string`]).
#[derive(Debug, Clone, Copy)]
pub struct CodeString<'a> {
    /// The text that holds the string: the string itself, or it between the
    /// parentheses around it.
    pub at: Span,
    pub code: StringCode<'a>,
}

/// What the code of a [`CodeString`] is.
#[derive(Debug, Clone, Copy)]
pub enum StringCode<'a> {
    /// A procedure's or function's body.
    Routine(RoutineCode<'a>),
    /// A `DO` block, in the language named there; in the dialect's
    /// procedural SQL where none is.
    Block { language: Option<Span> },
    /// A query.
    Query,
}

/// The code of a routine, and what its header says of it.
#[derive(Debug, Clone, Copy)]
pub struct RoutineCode<'a> {
    pub language: &'a AstRoutineLanguage,
    pub params: &'a [AstProcedureParam],
    pub body: &'a AstRoutineBody,
    /// Snowflake `HANDLER = '<handler>'`: the function, or the class and
    /// method, of the body that runs.
    pub handler: Option<Span>,
}

impl AstStmt {
    /// The statement as one that creates, changes or drops a user, a role or
    /// a login.
    pub fn principal(&self) -> Option<crate::ast::types::AstPrincipalStatement<'_>> {
        match self.about() {
            About::Principal(it) => Some(it),
            About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The cursor the statement declares or opens.
    pub fn cursor(&self) -> Option<AstCursor<'_>> {
        match self.about() {
            About::Cursor(it) => Some(it),
            About::Principal(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The query it is, in any form: `SELECT`, `VALUES`, a set operation, a
    /// pipe query. `None` for a write its `WITH` leads.
    pub fn as_query(&self) -> Option<&AstQuery> {
        match self.about() {
            About::Query(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// What it declares for the statements after it. A cursor is
    /// [`Self::cursor`]; the variable of a `FOR` loop is the loop's.
    pub fn declaration(&self) -> Option<AstDeclaration<'_>> {
        match self.about() {
            About::Declares(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The routine it defines: a procedure, a function, or a trigger with a
    /// body of its own.
    pub fn routine(&self) -> Option<AstRoutineStatement<'_>> {
        match self.about() {
            About::Routine(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// What it runs that is written elsewhere, or as text.
    pub fn run(&self) -> Option<AstRun<'_>> {
        match self.about() {
            About::Run(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The write it is.
    pub fn write(&self) -> Option<AstWrite<'_>> {
        match self.about() {
            About::Write(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The conditional or the loop it is.
    pub fn control(&self) -> Option<AstControl<'_>> {
        match self.about() {
            About::Control(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The table it makes or alters, with what it writes of it. A `SELECT …
    /// INTO` is a query ([`Self::into_new_table`]).
    pub fn table_statement(&self) -> Option<AstTableStatement<'_>> {
        match self.about() {
            About::Table(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The triggers it turns on or off, where that is all it does; an `ALTER
    /// TABLE` may do so beside other changes.
    pub fn trigger_switch(&self) -> Option<AstTriggerSwitch<'_>> {
        match self.about() {
            About::TriggerSwitch(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The type it makes from another.
    pub fn derived_type(&self) -> Option<AstDerivedType> {
        match self.about() {
            About::DerivedType(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// What it is, where it is no statement of its own.
    pub(crate) fn script_piece(&self) -> Option<ScriptPiece> {
        match self.about() {
            About::Piece(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// Whether the parser did not read the statement and kept its text as
    /// written.
    pub fn is_unread(&self) -> bool {
        match self.about() {
            About::Unread => true,
            About::Principal(_)
            | About::Cursor(_)
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => false,
        }
    }

    /// Whether it is a small step of a block, which a compact layout leaves on
    /// the line of the one before: a declaration, an assignment, a `RETURN`, a
    /// `BREAK` or `CONTINUE`.
    pub(crate) fn is_a_small_step(&self) -> bool {
        match self.about() {
            About::Assignment | About::Step | About::Declares(_) => true,
            About::Cursor(cursor) => !cursor.opens,
            About::Principal(_)
            | About::Unread
            | About::Piece(_)
            | About::Query(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => false,
        }
    }

    /// Whether the statement's own words say what it is. A name, `=` and a
    /// value do not: any two words with a `=` between them read so.
    pub(crate) fn is_told_by_its_words(&self) -> bool {
        match self.about() {
            About::Principal(_)
            | About::Cursor(_)
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => true,
            About::Unread | About::Assignment => false,
            About::Piece(piece) => match piece {
                ScriptPiece::BatchMark => true,
                ScriptPiece::Clauses | ScriptPiece::Template => false,
            },
        }
    }

    /// The `ALTER TABLE` it is.
    pub fn altered_table(&self) -> Option<&AstAlterTable> {
        match self.table_statement()? {
            AstTableStatement::Alter(alter) => Some(alter),
            AstTableStatement::Create(_)
            | AstTableStatement::External(_)
            | AstTableStatement::Foreign(_)
            | AstTableStatement::Snapshot(_)
            | AstTableStatement::Cache(_) => None,
        }
    }

    /// The view it makes or alters.
    pub fn view_statement(&self) -> Option<AstViewStatement<'_>> {
        match self.about() {
            About::View(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// What it writes to files, where it is an unload: `COPY INTO @stage FROM
    /// …`, Redshift `UNLOAD`.
    pub fn unloads(&self) -> Option<&Result<AstUnloadSource, UnreadText>> {
        match self.about() {
            About::Unloads(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The schema it makes or alters.
    pub fn schema_statement(&self) -> Option<AstSchemaStatement<'_>> {
        match self.about() {
            About::Schema(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The objects it names in a list (`DROP TABLE a, b`, `LOCK TABLE a, b`,
    /// MySQL `OPTIMIZE TABLE a, b`; of a rename, those renamed), in order: one
    /// where it names one.
    pub fn listed_objects(&self) -> Vec<AstListedObject<'_>> {
        match self.about() {
            About::Lists(list) => list.objects(),
            About::Principal(statement) => statement.names(),
            About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => Vec::new(),
        }
    }

    /// The `EXEC` whose rows a T-SQL `INSERT … EXEC` inserts.
    pub fn insert_exec(&self) -> Option<&AstStmt> {
        match self.write()? {
            AstWrite::Insert(insert) => insert.execute.as_deref(),
            AstWrite::Replace(_)
            | AstWrite::MultiInsert(_)
            | AstWrite::Update(_)
            | AstWrite::Delete(_)
            | AstWrite::Merge(_)
            | AstWrite::LoadData(_) => None,
        }
    }

    /// The `FOR` loop it is.
    pub fn for_loop(&self) -> Option<&AstForStmt> {
        match self.control()? {
            AstControl::For(looped) => Some(looped),
            AstControl::If(_)
            | AstControl::MssqlIf(_)
            | AstControl::Case(_)
            | AstControl::While(_)
            | AstControl::MssqlWhile(_)
            | AstControl::Repeat(_)
            | AstControl::ForEach(_)
            | AstControl::Loop(_) => None,
        }
    }

    /// The `FOREACH` loop it is.
    pub fn foreach_loop(&self) -> Option<&AstForEachStmt> {
        match self.control()? {
            AstControl::ForEach(looped) => Some(looped),
            AstControl::If(_)
            | AstControl::MssqlIf(_)
            | AstControl::Case(_)
            | AstControl::While(_)
            | AstControl::MssqlWhile(_)
            | AstControl::Repeat(_)
            | AstControl::For(_)
            | AstControl::Loop(_) => None,
        }
    }

    /// The variables it declares for the body of the loop it is.
    pub fn loop_variables(&self) -> Vec<Span> {
        match self.control() {
            Some(AstControl::For(looped)) => {
                let first = looped.loop_var_span.iter();
                first.chain(&looped.more_targets).copied().collect()
            }
            // `FOREACH` assigns variables declared before it.
            Some(
                AstControl::ForEach(_)
                | AstControl::If(_)
                | AstControl::MssqlIf(_)
                | AstControl::Case(_)
                | AstControl::While(_)
                | AstControl::MssqlWhile(_)
                | AstControl::Repeat(_)
                | AstControl::Loop(_),
            )
            | None => Vec::new(),
        }
    }

    /// The `FETCH` it is.
    pub fn fetch(&self) -> Option<AstFetch<'_>> {
        match self.about() {
            About::Fetch(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Command(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The command it is, where it may name files or cached data.
    pub fn command(&self) -> Option<AstCommand<'_>> {
        match self.about() {
            About::Command(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Privilege(_)
            | About::Other => None,
        }
    }

    /// The statement as one that grants, takes back or refuses a privilege,
    /// or gives an object another owner.
    pub fn privilege(&self) -> Option<crate::ast::types::AstPrivilegeStatement<'_>> {
        match self.about() {
            About::Privilege(it) => Some(it),
            About::Principal(_)
            | About::Cursor(_)
            | About::Unread
            | About::Piece(_)
            | About::Assignment
            | About::Step
            | About::Query(_)
            | About::Declares(_)
            | About::Routine(_)
            | About::Run(_)
            | About::Write(_)
            | About::Control(_)
            | About::Table(_)
            | About::TriggerSwitch(_)
            | About::DerivedType(_)
            | About::View(_)
            | About::Unloads(_)
            | About::Schema(_)
            | About::Lists(_)
            | About::Fetch(_)
            | About::Command(_)
            | About::Other => None,
        }
    }

    fn about(&self) -> About<'_> {
        use crate::ast::types::AstPrincipalStatement as Principal;
        use crate::ast::types::AstPrivilegeStatement as Privilege;
        match self {
            AstStmt::CreatePrincipal(create) => About::Principal(Principal::Create(create)),
            AstStmt::AlterPrincipal(alter) => About::Principal(Principal::Alter(alter)),
            AstStmt::DropPrincipal(drop) => About::Principal(Principal::Drop(drop)),
            AstStmt::DeclareCursor {
                cursor_name,
                source,
                ..
            } => About::Cursor(AstCursor {
                name: cursor_name.span,
                rows: source.rows(),
                opens: false,
            }),
            AstStmt::LetCursor {
                cursor_name,
                source,
                ..
            } => About::Cursor(AstCursor {
                name: cursor_name.span,
                rows: source
                    .as_ref()
                    .map_or(AstCursorRows::Unread, AstCursorSource::rows),
                opens: false,
            }),
            AstStmt::OpenCursor {
                cursor_name_span,
                query,
                ..
            } => About::Cursor(AstCursor {
                name: *cursor_name_span,
                rows: match query {
                    Some(query) => AstCursorRows::Query(query),
                    None => AstCursorRows::Declared,
                },
                opens: true,
            }),
            AstStmt::OpaqueContent { .. } | AstStmt::Error { .. } => About::Unread,
            AstStmt::ClauseFragment { .. } => About::Piece(ScriptPiece::Clauses),
            AstStmt::JinjaPlaceholder { .. } | AstStmt::JinjaConditionalStmt(..) => {
                About::Piece(ScriptPiece::Template)
            }
            AstStmt::GoBatchSeparator { .. } => About::Piece(ScriptPiece::BatchMark),
            AstStmt::Assign { .. } => About::Assignment,
            AstStmt::Return { .. } | AstStmt::Break { .. } | AstStmt::Continue { .. } => {
                About::Step
            }
            AstStmt::Query(query) => About::Query(query),
            AstStmt::Declare { variables, .. } => {
                About::Declares(AstDeclaration::Variables(variables))
            }
            AstStmt::Let { name, .. } => About::Declares(AstDeclaration::Let(name)),
            AstStmt::DeclareTable { name, columns, .. } => {
                About::Declares(AstDeclaration::Table { name, columns })
            }
            AstStmt::CreateProcedure(create) => {
                About::Routine(AstRoutineStatement::procedure(create))
            }
            AstStmt::CreateFunction(create) => {
                About::Routine(AstRoutineStatement::function(create))
            }
            AstStmt::CreateTableFunction(create) => {
                About::Routine(AstRoutineStatement::table_function(create))
            }
            AstStmt::CreateDataMetricFunction(create) => {
                About::Routine(AstRoutineStatement::metric_function(create))
            }
            AstStmt::CreateExternalFunction(create) => {
                About::Routine(AstRoutineStatement::external_function(create))
            }
            AstStmt::MysqlCreateLoadableFunction(create) => {
                About::Routine(AstRoutineStatement::loadable_function(create))
            }
            AstStmt::CreateMssqlTrigger(create) => {
                About::Routine(AstRoutineStatement::mssql_trigger(create))
            }
            AstStmt::CreateMysqlTrigger(create) => {
                About::Routine(AstRoutineStatement::mysql_trigger(create))
            }
            AstStmt::ExecuteImmediate {
                sql_expr,
                using_args,
                using_span,
                into_vars,
                ..
            } => About::Run(AstRun::Text(AstTextRun {
                text: sql_expr,
                using: using_args,
                using_span: *using_span,
                into: into_vars,
            })),
            AstStmt::MssqlExec(exec) => About::Run(AstRun::Exec(exec)),
            AstStmt::Call {
                procedure_name_span,
                procedure_name,
                args,
                args_span,
                into,
                ..
            } => About::Run(AstRun::Call(AstRoutineCall {
                name: *procedure_name_span,
                identifier: procedure_name.as_deref(),
                args,
                args_span: *args_span,
                into: into.as_ref(),
            })),
            AstStmt::PgPrepare(prepare) => About::Run(AstRun::Prepare(prepare)),
            AstStmt::PgExecute(execute) => About::Run(AstRun::Prepared(execute)),
            AstStmt::PsqlGexec(gexec) => About::Run(AstRun::QueryRows(gexec)),
            AstStmt::ExecuteImmediateFrom(run) => About::Run(AstRun::File(run)),
            AstStmt::Insert(write) => About::Write(AstWrite::Insert(write)),
            AstStmt::ReplaceInto(write) => About::Write(AstWrite::Replace(write)),
            AstStmt::MultiInsert(write) => About::Write(AstWrite::MultiInsert(write)),
            AstStmt::Update(write) => About::Write(AstWrite::Update(write)),
            AstStmt::Delete(write) => About::Write(AstWrite::Delete(write)),
            AstStmt::Merge(write) => About::Write(AstWrite::Merge(write)),
            AstStmt::MysqlLoadData(write) => About::Write(AstWrite::LoadData(write)),
            AstStmt::If(branches) => About::Control(AstControl::If(branches)),
            AstStmt::MssqlIf(branches) => About::Control(AstControl::MssqlIf(branches)),
            AstStmt::CaseStmt(branches) => About::Control(AstControl::Case(branches)),
            AstStmt::While(looped) => About::Control(AstControl::While(looped)),
            AstStmt::MssqlWhile(looped) => About::Control(AstControl::MssqlWhile(looped)),
            AstStmt::Repeat(looped) => About::Control(AstControl::Repeat(looped)),
            AstStmt::For(looped) => About::Control(AstControl::For(looped)),
            AstStmt::ForEach(looped) => About::Control(AstControl::ForEach(looped)),
            AstStmt::Loop(looped) => About::Control(AstControl::Loop(looped)),
            AstStmt::CreateTable(table) => About::Table(AstTableStatement::Create(table)),
            AstStmt::CreateExternalTable(table) => About::Table(AstTableStatement::External(table)),
            AstStmt::CreateForeignTable(table) => About::Table(AstTableStatement::Foreign(table)),
            AstStmt::BqCreateSnapshotTable(table) => {
                About::Table(AstTableStatement::Snapshot(table))
            }
            AstStmt::CacheTable(table) => About::Table(AstTableStatement::Cache(table)),
            AstStmt::AlterTable(alter) => About::Table(AstTableStatement::Alter(alter)),
            AstStmt::CreateView(view) => About::View(AstViewStatement::Create(view)),
            AstStmt::AlterView(view) => About::View(AstViewStatement::Alter(view)),
            AstStmt::AlterMaterializedView(view) => {
                About::View(AstViewStatement::AlterMaterialized(view))
            }
            AstStmt::CopyIntoLocation { source, .. } | AstStmt::Unload { source, .. } => {
                About::Unloads(source)
            }
            AstStmt::CreateSchema(schema) => About::Schema(AstSchemaStatement::Create(schema)),
            AstStmt::AlterSchema(schema) => About::Schema(AstSchemaStatement::Alter(schema)),
            AstStmt::Drop(drop) => About::Lists(AstListStatement::Drop(drop)),
            AstStmt::DropTrigger(drop) => About::Lists(AstListStatement::DropTrigger(drop)),
            AstStmt::PgDropIndex(drop) => About::Lists(AstListStatement::DropIndex(drop)),
            AstStmt::PgDropSequence(drop) => About::Lists(AstListStatement::DropSequence(drop)),
            AstStmt::PgDropType(drop) => About::Lists(AstListStatement::DropType(drop)),
            AstStmt::DropDomain(drop) => About::Lists(AstListStatement::DropDomain(drop)),
            AstStmt::PgDropExtension(drop) => About::Lists(AstListStatement::DropExtension(drop)),
            AstStmt::Truncate(truncate) => About::Lists(AstListStatement::Truncate(truncate)),
            AstStmt::PgLockTable(lock) => About::Lists(AstListStatement::LockTable(lock)),
            AstStmt::PgPublication(change) | AstStmt::PgSubscription(change) => {
                About::Lists(AstListStatement::Replication(change))
            }
            AstStmt::MysqlRenameTable(rename) => {
                About::Lists(AstListStatement::RenameTable(rename))
            }
            AstStmt::MysqlAdmin(admin) => About::Lists(AstListStatement::MysqlAdmin(admin)),
            AstStmt::FetchCursor {
                cursor_name_span,
                into_targets,
                ..
            } => About::Fetch(AstFetch {
                cursor: *cursor_name_span,
                into: into_targets,
            }),
            AstStmt::DbxCommand(command) => About::Command(AstCommand::Databricks(command)),
            AstStmt::Refresh(refresh) => About::Command(AstCommand::Refresh(refresh)),
            AstStmt::MssqlTriggerState(switch) => {
                About::TriggerSwitch(AstTriggerSwitch::Mssql(switch))
            }
            AstStmt::PgAlterTableTriggerState(switch) => {
                About::TriggerSwitch(AstTriggerSwitch::Postgres(switch))
            }
            AstStmt::CreateDomain(domain) => About::DerivedType(AstDerivedType {
                name: domain.domain_name,
                base: domain.data_type_span,
            }),
            // A type of its own fields or labels is named after none.
            AstStmt::CreateType(created) => match &created.alias {
                Some(alias) => About::DerivedType(AstDerivedType {
                    name: created.type_name,
                    base: alias.base_type_span,
                }),
                None => About::Other,
            },
            AstStmt::SqlcmdCommand { .. }
            | AstStmt::Reconfigure { .. }
            | AstStmt::MssqlServerCommand { .. }
            | AstStmt::MssqlExecuteAs(..)
            | AstStmt::MssqlRevert { .. }
            | AstStmt::MssqlAuditDdl(..)
            | AstStmt::MssqlEventDdl(..)
            | AstStmt::MssqlSecurityObjectDdl(..)
            | AstStmt::MssqlTryCatch(..)
            | AstStmt::MssqlPrint(..)
            | AstStmt::MssqlThrow(..)
            | AstStmt::MssqlRaiserror(..)
            | AstStmt::MssqlSetOption(..)
            | AstStmt::MysqlSet(..)
            | AstStmt::MysqlUnlockTables(..)
            | AstStmt::MssqlWaitfor(..)
            | AstStmt::MssqlReceive(..)
            | AstStmt::MssqlGoto(..)
            | AstStmt::MssqlLabel(..)
            | AstStmt::Savepoint(..)
            | AstStmt::MssqlBulkInsert(..)
            | AstStmt::MssqlCreateExternalModel(..)
            | AstStmt::MssqlCreateExternalDataSource(..)
            | AstStmt::MssqlAlterExternalDataSource(..)
            | AstStmt::CreateForeignServer(..)
            | AstStmt::AlterForeignServer(..)
            | AstStmt::MssqlAlterServerConfiguration(..)
            | AstStmt::CreateUserMapping(..)
            | AstStmt::AlterUserMapping(..)
            | AstStmt::DropUserMapping(..)
            | AstStmt::ImportForeignSchema(..)
            | AstStmt::MssqlAlterExternalModel(..)
            | AstStmt::MssqlDropExternalModel(..)
            | AstStmt::MssqlCreateVectorIndex(..)
            | AstStmt::CreateDynamicTable(..)
            | AstStmt::CreateTask(..)
            | AstStmt::CreateStage(..)
            | AstStmt::CreateRowAccessPolicy(..)
            | AstStmt::CreateMaskingPolicy(..)
            | AstStmt::CreateNetworkPolicy(..)
            | AstStmt::CreateSessionPolicy(..)
            | AstStmt::CreateAuthenticationPolicy(..)
            | AstStmt::CreateApiIntegration(..)
            | AstStmt::CreateNotificationIntegration(..)
            | AstStmt::CreatePasswordPolicy(..)
            | AstStmt::CreateAggregationPolicy(..)
            | AstStmt::CreateProjectionPolicy(..)
            | AstStmt::CreateStorageIntegration(..)
            | AstStmt::AlterRowAccessPolicy(..)
            | AstStmt::AlterMaskingPolicy(..)
            | AstStmt::AlterNetworkPolicy(..)
            | AstStmt::AlterSessionPolicy(..)
            | AstStmt::AlterSession(..)
            | AstStmt::AlterAuthenticationPolicy(..)
            | AstStmt::AlterUser(..)
            | AstStmt::AlterAccount(..)
            | AstStmt::AlterApiIntegration(..)
            | AstStmt::AlterNotificationIntegration(..)
            | AstStmt::CreateShare(..)
            | AstStmt::AlterShare(..)
            | AstStmt::CreateDatashare(..)
            | AstStmt::AlterDatashare(..)
            | AstStmt::CreateSecurityIntegration(..)
            | AstStmt::AlterSecurityIntegration(..)
            | AstStmt::CreateCatalogIntegration(..)
            | AstStmt::AlterCatalogIntegration(..)
            | AstStmt::CreateMcpServer(..)
            | AstStmt::CreateExternalMcpServer(..)
            | AstStmt::AlterReplicationGroup(..)
            | AstStmt::AlterFailoverGroup(..)
            | AstStmt::AlterPasswordPolicy(..)
            | AstStmt::AlterAggregationPolicy(..)
            | AstStmt::AlterProjectionPolicy(..)
            | AstStmt::AlterStorageIntegration(..)
            | AstStmt::AlterDynamicTable(..)
            | AstStmt::AlterFunction(..)
            | AstStmt::AlterProcedure(..)
            | AstStmt::AlterStage(..)
            | AstStmt::AlterTask(..)
            | AstStmt::Show(..)
            | AstStmt::Describe(..)
            | AstStmt::Use(..)
            | AstStmt::DropRowAccessPolicy(..)
            | AstStmt::DropAllRowAccessPolicies(..)
            | AstStmt::DropMaskingPolicy(..)
            | AstStmt::DropNetworkPolicy(..)
            | AstStmt::DropSessionPolicy(..)
            | AstStmt::DropAuthenticationPolicy(..)
            | AstStmt::DropApiIntegration(..)
            | AstStmt::DropNotificationIntegration(..)
            | AstStmt::DropPasswordPolicy(..)
            | AstStmt::DropAggregationPolicy(..)
            | AstStmt::DropProjectionPolicy(..)
            | AstStmt::DropStorageIntegration(..)
            | AstStmt::DropTask(..)
            | AstStmt::CreateWarehouse(..)
            | AstStmt::AlterWarehouse(..)
            | AstStmt::DropWarehouse(..)
            | AstStmt::CreatePipe(..)
            | AstStmt::AlterPipe(..)
            | AstStmt::DropPipe(..)
            | AstStmt::CreateTag(..)
            | AstStmt::AlterTag(..)
            | AstStmt::UndropTag(..)
            | AstStmt::CreateFileFormat(..)
            | AstStmt::AlterFileFormat(..)
            | AstStmt::CreateSecret(..)
            | AstStmt::AlterSecret(..)
            | AstStmt::CreateNetworkRule(..)
            | AstStmt::AlterNetworkRule(..)
            | AstStmt::CreateResourceMonitor(..)
            | AstStmt::AlterResourceMonitor(..)
            | AstStmt::CreateComputePool(..)
            | AstStmt::AlterComputePool(..)
            | AstStmt::CreateGitRepository(..)
            | AstStmt::AlterGitRepository(..)
            | AstStmt::CreateImageRepository(..)
            | AstStmt::AlterImageRepository(..)
            | AstStmt::CreateStreamlit(..)
            | AstStmt::AlterStreamlit(..)
            | AstStmt::CreateService(..)
            | AstStmt::AlterService(..)
            | AstStmt::CreateNotebook(..)
            | AstStmt::CreateSnapshot(..)
            | AstStmt::CreateClassInstance(..)
            | AstStmt::AlterSnapshot(..)
            | AstStmt::CreateContact(..)
            | AstStmt::AlterContact(..)
            | AstStmt::AlterNotebook(..)
            | AstStmt::CreateSemanticView(..)
            | AstStmt::AlterSemanticView(..)
            | AstStmt::CreateCortexSearchService(..)
            | AstStmt::AlterCortexSearchService(..)
            | AstStmt::CreateApplication(..)
            | AstStmt::AlterApplication(..)
            | AstStmt::CreateApplicationPackage(..)
            | AstStmt::AlterApplicationPackage(..)
            | AstStmt::CreateListing(..)
            | AstStmt::AlterListing(..)
            | AstStmt::CreateManagedAccount(..)
            | AstStmt::CreateAccount(..)
            | AstStmt::StageFileCommand(..)
            | AstStmt::CreateAlert(..)
            | AstStmt::AlterAlert(..)
            | AstStmt::CreateJoinPolicy(..)
            | AstStmt::AlterJoinPolicy(..)
            | AstStmt::DropJoinPolicy(..)
            | AstStmt::CreateReplicationFailoverGroup(..)
            | AstStmt::CreateExternalAccessIntegration(..)
            | AstStmt::AlterExternalAccessIntegration(..)
            | AstStmt::DropExternalAccessIntegration(..)
            | AstStmt::CreateStream(..)
            | AstStmt::AlterStream(..)
            | AstStmt::DropStream(..)
            | AstStmt::CreateDatabase(..)
            | AstStmt::AlterDatabase(..)
            | AstStmt::DropDatabase(..)
            | AstStmt::UndropDatabase(..)
            | AstStmt::DropSchema(..)
            | AstStmt::UndropSchema(..)
            | AstStmt::UndropTable(..)
            | AstStmt::UndropType(..)
            | AstStmt::Explain(..)
            | AstStmt::MysqlDo(..)
            | AstStmt::ExecuteTask(..)
            | AstStmt::CreateIndex(..)
            | AstStmt::CreateSynonym(..)
            | AstStmt::CommentOn(..)
            | AstStmt::DoBlock(..)
            | AstStmt::Perform(..)
            | AstStmt::Vacuum(..)
            | AstStmt::AnalyzeStmt(..)
            | AstStmt::AlterType(..)
            | AstStmt::CreateExtension(..)
            | AstStmt::CreateSequence(..)
            | AstStmt::AlterSequence(..)
            | AstStmt::CreatePgTrigger(..)
            | AstStmt::AlterPgTrigger(..)
            | AstStmt::PgCreateEventTrigger(..)
            | AstStmt::PgAlterEventTrigger(..)
            | AstStmt::AlterDomain(..)
            | AstStmt::CreatePgPolicy(..)
            | AstStmt::AlterPgPolicy(..)
            | AstStmt::DropPgPolicy(..)
            | AstStmt::AlterIndex(..)
            | AstStmt::Reindex(..)
            | AstStmt::PgDeallocate(..)
            | AstStmt::PgCopy(..)
            | AstStmt::PgListen(..)
            | AstStmt::PgNotify(..)
            | AstStmt::PgUnlisten(..)
            | AstStmt::PgCreateRule(..)
            | AstStmt::MssqlCreateRule(..)
            | AstStmt::PgCreateAggregate(..)
            | AstStmt::PgCreateOperator(..)
            | AstStmt::PgAlterSystem(..)
            | AstStmt::PgAlterTablespace(..)
            | AstStmt::PgDropOwned(..)
            | AstStmt::PgReassignOwned(..)
            | AstStmt::PgDiscard(..)
            | AstStmt::PgCluster(..)
            | AstStmt::PgAlterExtension(..)
            | AstStmt::PgAlterRule(..)
            | AstStmt::PgDropRule(..)
            | AstStmt::PgSet(..)
            | AstStmt::PgCreateTablespace(..)
            | AstStmt::PgDropTablespace(..)
            | AstStmt::BqExportData(..)
            | AstStmt::BqLoadData(..)
            | AstStmt::CreateEvent(..)
            | AstStmt::AlterEvent(..)
            | AstStmt::BqAssert(..)
            | AstStmt::BqDropSnapshotTable(..)
            | AstStmt::BqCreateSearchIndex(..)
            | AstStmt::BqDropSearchIndex(..)
            | AstStmt::BqCreateVectorIndex(..)
            | AstStmt::BqDropVectorIndex(..)
            | AstStmt::BqAlterVectorIndex(..)
            | AstStmt::BqCreateModel(..)
            | AstStmt::BqAlterModel(..)
            | AstStmt::BqExportModel(..)
            | AstStmt::BqDropModel(..)
            | AstStmt::Optimize(..)
            | AstStmt::DescribeHistory(..)
            | AstStmt::Restore(..)
            | AstStmt::MssqlBackup(..)
            | AstStmt::MssqlRestore(..)
            | AstStmt::MssqlDbcc(..)
            | AstStmt::UpdateStatistics(..)
            | AstStmt::CreateStatistics(..)
            | AstStmt::AlterStatistics(..)
            | AstStmt::DropStatistics(..)
            | AstStmt::MssqlKeyManagement(..)
            | AstStmt::MssqlSecurityPolicy(..)
            | AstStmt::MssqlKeyBackup(..)
            | AstStmt::MssqlAssembly(..)
            | AstStmt::MssqlAddSignature(..)
            | AstStmt::MssqlSetuser(..)
            | AstStmt::MssqlAlterServiceMasterKey(..)
            | AstStmt::PgAlterDefaultPrivileges(..)
            | AstStmt::UncacheTable(..)
            | AstStmt::RepairTable(..)
            | AstStmt::CreateCatalog(..)
            | AstStmt::AlterCatalog(..)
            | AstStmt::DropCatalog(..)
            | AstStmt::CreateVolume(..)
            | AstStmt::AlterVolume(..)
            | AstStmt::DropVolume(..)
            | AstStmt::CreateExternalLocation(..)
            | AstStmt::AlterExternalLocation(..)
            | AstStmt::DropExternalLocation(..)
            | AstStmt::CreateStorageCredential(..)
            | AstStmt::AlterStorageCredential(..)
            | AstStmt::DropStorageCredential(..)
            | AstStmt::CreateConnection(..)
            | AstStmt::AlterConnection(..)
            | AstStmt::DropConnection(..)
            | AstStmt::CreateFlow(..)
            | AstStmt::CreateExternalSchema(..)
            | AstStmt::SetVariable { .. }
            | AstStmt::PipeChain { .. }
            | AstStmt::Block(..)
            | AstStmt::Raise { .. }
            | AstStmt::Signal { .. }
            | AstStmt::Resignal { .. }
            | AstStmt::GetDiagnostics { .. }
            | AstStmt::DeclareCondition { .. }
            | AstStmt::DeclareHandler(..)
            | AstStmt::Async { .. }
            | AstStmt::Await { .. }
            | AstStmt::Cancel { .. }
            | AstStmt::Null { .. }
            | AstStmt::CloseCursor { .. }
            | AstStmt::BeginTransaction { .. }
            | AstStmt::Commit { .. }
            | AstStmt::Rollback { .. }
            | AstStmt::CopyIntoTable { .. }
            | AstStmt::RedshiftCopy { .. } => About::Other,
            AstStmt::Grant(it) => About::Privilege(Privilege::Grant(it)),
            AstStmt::Revoke(it) => About::Privilege(Privilege::Revoke(it)),
            AstStmt::Deny(it) => About::Privilege(Privilege::Deny(it)),
            AstStmt::AlterAuthorization(it) => About::Privilege(Privilege::AlterAuthorization(it)),
        }
    }

    /// The code this statement writes as a string and runs, or defines a
    /// routine with: `DO '…'`, `CREATE FUNCTION f() … AS '…'`, Redshift's
    /// `UNLOAD ('…')`. A `DO` block's is given between dollar quotes too.
    /// `None` for code written out, and for SQL text a value of the
    /// statement gives.
    pub fn code_string(&self) -> Option<CodeString<'_>> {
        self.bodies_held().code
    }

    /// The statement bodies this statement holds, in the order written:
    /// the blocks, branches, loops and handlers of a scripting statement,
    /// the body of a routine, trigger, event, task or `DO` block, the
    /// commands of a PostgreSQL rule, and the
    /// statement a statement runs as part of itself. A body that is a list
    /// is given even where it is empty; one that was not parsed is not
    /// given. A query a statement defines or holds as a value (a view's, a
    /// cursor's, a prepared statement's) is no body.
    pub fn bodies(&self) -> Vec<StatementBody<'_>> {
        self.bodies_held().bodies
    }

    /// The name of the `RESULTSET` a cursor is declared over, in place of a
    /// query: `c CURSOR FOR rs`, `LET c CURSOR FOR rs`.
    pub fn cursor_result_set(&self) -> Option<Span> {
        match self.cursor()?.rows {
            AstCursorRows::ResultSet(name) => Some(name),
            AstCursorRows::Query(_) | AstCursorRows::Declared | AstCursorRows::Unread => None,
        }
    }

    /// The statement whose bodies this statement's are, where it holds any
    /// kind of body, whether or not each was parsed.
    pub fn body_holder(&self) -> Option<BodyHolder> {
        self.bodies_held().holder
    }

    /// The `WITH` a query or a write starts with.
    pub fn with_clause(&self) -> Option<&AstWithClause> {
        self.bodies_held().with
    }

    /// [`Self::body_holder`], [`Self::bodies`], [`Self::code_string`] and
    /// [`Self::with_clause`].
    fn bodies_held(&self) -> BodiesHeld<'_> {
        let mut found: Vec<(BodyRole, &[AstStmt])> = Vec::new();
        let mut defined = None;
        let mut code = None;
        let mut with = None;
        let mut push = |role: BodyRole, stmts| found.push((role, stmts));
        // Each arm that gives bodies says what holds them.
        let holder = match self {
            AstStmt::PipeChain { stmts, .. } => {
                push(BodyRole::Pipe, stmts);
                Some(BodyHolder::PipeChain)
            }
            AstStmt::Block(b) => {
                push(BodyRole::Declarations, &b.decls);
                push(BodyRole::Block, &b.body);
                for handler in b.exception.iter().flat_map(|e| &e.handlers) {
                    push(BodyRole::ExceptionHandler, &handler.body);
                }
                Some(BodyHolder::Block)
            }
            AstStmt::DeclareHandler(h) => {
                push(
                    BodyRole::HandlerAction,
                    std::slice::from_ref(&*h.handler_action),
                );
                Some(BodyHolder::Handler)
            }
            AstStmt::If(i) => {
                for branch in &i.branches {
                    push(BodyRole::Branch, &branch.body);
                }
                push(BodyRole::Else, &i.else_body);
                Some(BodyHolder::If)
            }
            AstStmt::CaseStmt(c) => {
                for branch in &c.branches {
                    push(BodyRole::Branch, &branch.body);
                }
                push(BodyRole::Else, &c.else_body);
                Some(BodyHolder::Case)
            }
            AstStmt::MssqlIf(i) => {
                push(BodyRole::Branch, &i.then_body);
                push(BodyRole::Else, &i.else_body);
                Some(BodyHolder::If)
            }
            AstStmt::For(f) => {
                match &f.iterates {
                    AstForIterable::Query(query) => {
                        push(BodyRole::LoopQuery, std::slice::from_ref(&**query))
                    }
                    AstForIterable::Range { .. } | AstForIterable::Expr(_) => {}
                }
                push(BodyRole::Loop, &f.body);
                Some(BodyHolder::For)
            }
            AstStmt::While(w) => {
                push(BodyRole::Loop, &w.body);
                Some(BodyHolder::While)
            }
            AstStmt::ForEach(f) => {
                push(BodyRole::Loop, &f.body);
                Some(BodyHolder::For)
            }
            AstStmt::Loop(l) => {
                push(BodyRole::Loop, &l.body);
                Some(BodyHolder::Loop)
            }
            AstStmt::Repeat(r) => {
                push(BodyRole::Loop, &r.body);
                Some(BodyHolder::Repeat)
            }
            AstStmt::MssqlWhile(w) => {
                push(BodyRole::Loop, &w.body);
                Some(BodyHolder::While)
            }
            AstStmt::MssqlTryCatch(t) => {
                push(BodyRole::Block, &t.try_body);
                push(BodyRole::Catch, &t.catch_body);
                Some(BodyHolder::TryCatch)
            }
            AstStmt::CreateProcedure(p) => {
                push_routine(
                    &mut push,
                    p.code.body().and_then(|body| body.stmt.as_deref()),
                );
                push(BodyRole::Routine, p.code.statements());
                code = routine_code(p.code.body(), &p.language, &p.params, p.code.handler());
                defined = Some(DefinedRoutine {
                    kind: DefinedRoutineKind::Procedure,
                    name_span: p.name_span,
                    rights: p.execute_as_mode,
                });
                Some(BodyHolder::Procedure {
                    name_span: p.name_span,
                })
            }
            AstStmt::CreateFunction(f) => {
                push_routine(&mut push, f.body().and_then(|body| body.stmt.as_deref()));
                push(BodyRole::Routine, f.statements());
                code = f.routine().and_then(|routine| {
                    let code = &routine.code;
                    routine_code(
                        code.body(),
                        &routine.language,
                        &routine.params,
                        code.handler(),
                    )
                });
                defined = Some(DefinedRoutine {
                    kind: DefinedRoutineKind::Function,
                    name_span: f.name_span,
                    rights: f.routine().and_then(|routine| routine.execute_as_mode),
                });
                Some(BodyHolder::Function {
                    name_span: f.name_span,
                })
            }
            // BigQuery `CREATE TABLE FUNCTION f(…) AS <query>`.
            AstStmt::CreateTableFunction(f) => {
                push_routine(&mut push, f.body_stmt.as_deref());
                defined = Some(DefinedRoutine {
                    kind: DefinedRoutineKind::Function,
                    name_span: f.name_span,
                    rights: None,
                });
                Some(BodyHolder::Function {
                    name_span: f.name_span,
                })
            }
            AstStmt::CreateDataMetricFunction(f) => {
                push_routine(&mut push, f.body.as_ref().and_then(|b| b.stmt.as_deref()));
                code = routine_code(f.body.as_ref(), &AstRoutineLanguage::Sql, &f.params, None);
                defined = Some(DefinedRoutine {
                    kind: DefinedRoutineKind::Function,
                    name_span: f.name_span,
                    rights: None,
                });
                Some(BodyHolder::Function {
                    name_span: f.name_span,
                })
            }
            AstStmt::DoBlock(d) => {
                push_routine(&mut push, d.body_stmt.as_deref());
                code = Some(CodeString {
                    at: d.body_span,
                    code: StringCode::Block {
                        language: d.language,
                    },
                });
                Some(BodyHolder::DoBlock)
            }
            AstStmt::CreateFlow(f) => {
                match &f.mode {
                    AstFlowMode::Insert(insert) => push_routine(&mut push, Some(insert)),
                    AstFlowMode::AutoCdc { .. } | AstFlowMode::ApplyChanges(_) => {}
                }
                Some(BodyHolder::Flow)
            }
            AstStmt::DbxCommand(c) => {
                let query = match &c.kind {
                    AstDbxCommandKind::CreateWidget { choices, .. } => choices.as_deref(),
                    AstDbxCommandKind::CacheSelect { query } => Some(query.as_ref()),
                    AstDbxCommandKind::InsertDirectory { source, .. } => source.as_deref(),
                    AstDbxCommandKind::Tag { .. }
                    | AstDbxCommandKind::RemoveWidget { .. }
                    | AstDbxCommandKind::ClearCache
                    | AstDbxCommandKind::ConvertToDelta { .. }
                    | AstDbxCommandKind::Reorg { .. }
                    | AstDbxCommandKind::CreateRecipient { .. }
                    | AstDbxCommandKind::AlterRecipient { .. }
                    | AstDbxCommandKind::AlterProvider { .. }
                    | AstDbxCommandKind::AddResource { .. }
                    | AstDbxCommandKind::ListResources { .. }
                    | AstDbxCommandKind::Analyze { .. }
                    | AstDbxCommandKind::FsckRepair { .. }
                    | AstDbxCommandKind::RepairPrivileges { .. }
                    | AstDbxCommandKind::LoadData { .. }
                    | AstDbxCommandKind::CreatePolicy(_)
                    | AstDbxCommandKind::DropPolicy { .. }
                    | AstDbxCommandKind::Sync { .. }
                    | AstDbxCommandKind::Generate { .. }
                    | AstDbxCommandKind::CreateBloomFilterIndex { .. }
                    | AstDbxCommandKind::DropBloomFilterIndex { .. } => None,
                };
                if let Some(query) = query {
                    push(BodyRole::Query, std::slice::from_ref(query));
                }
                Some(BodyHolder::StatementQuery)
            }
            AstStmt::CreateEvent(e) => {
                push_routine(&mut push, e.body_stmt.as_deref());
                defined = Some(DefinedRoutine {
                    kind: DefinedRoutineKind::Event,
                    name_span: e.name_span,
                    rights: None,
                });
                Some(BodyHolder::Event {
                    name_span: e.name_span,
                })
            }
            AstStmt::AlterEvent(e) => {
                push_routine(&mut push, e.body_stmt.as_deref());
                // `RENAME TO` may move the event to another schema, whose
                // the body then is (MySQL: "The schema to which an event
                // belongs is the default schema for table references in the
                // DO clause").
                defined = Some(DefinedRoutine {
                    kind: DefinedRoutineKind::Event,
                    name_span: e.rename_to.unwrap_or(e.name_span),
                    rights: None,
                });
                Some(BodyHolder::Event {
                    name_span: e.name_span,
                })
            }
            AstStmt::CreateMysqlTrigger(t) => {
                push_routine(&mut push, t.body_stmt.as_deref());
                Some(BodyHolder::Trigger {
                    name_span: t.name_span,
                })
            }
            AstStmt::CreateTask(t) => {
                if let Some(Ok(body)) = t.body.as_ref() {
                    push_routine(&mut push, Some(&**body))
                }
                Some(BodyHolder::Task {
                    name_span: t.name_span,
                })
            }
            AstStmt::CreatePipe(pipe) => {
                if let Some(Ok(copy)) = pipe.copy.as_ref() {
                    push_routine(&mut push, Some(&**copy))
                }
                Some(BodyHolder::Pipe {
                    name_span: pipe.name_span,
                })
            }
            // A task's body an `ALTER TASK … MODIFY AS` sets.
            AstStmt::AlterTask(t) => {
                match &t.action.kind {
                    AstAlterTaskActionKind::ModifyAs { body: Ok(body), .. } => {
                        push_routine(&mut push, Some(&**body))
                    }
                    AstAlterTaskActionKind::ModifyAs { body: Err(_), .. }
                    | AstAlterTaskActionKind::Resume { .. }
                    | AstAlterTaskActionKind::Suspend { .. }
                    | AstAlterTaskActionKind::AddAfter { .. }
                    | AstAlterTaskActionKind::RemoveAfter { .. }
                    | AstAlterTaskActionKind::Set { .. }
                    | AstAlterTaskActionKind::SetTag { .. }
                    | AstAlterTaskActionKind::SetFinalize { .. }
                    | AstAlterTaskActionKind::Unset { .. }
                    | AstAlterTaskActionKind::UnsetTag { .. }
                    | AstAlterTaskActionKind::UnsetFinalize { .. }
                    | AstAlterTaskActionKind::ModifyWhen { .. }
                    | AstAlterTaskActionKind::RemoveWhen { .. }
                    | AstAlterTaskActionKind::Unknown { .. } => {}
                }
                Some(BodyHolder::AlteredTask)
            }
            // An alert runs its condition's statement each time it is
            // checked, and its action where that statement returns a row.
            AstStmt::CreateAlert(a) => {
                if let Some(Ok(condition)) = a.condition.as_ref() {
                    push(BodyRole::Query, std::slice::from_ref(&**condition));
                }
                if let Some(Ok(action)) = a.action.as_ref() {
                    push_routine(&mut push, Some(&**action))
                }
                Some(BodyHolder::Alert)
            }
            AstStmt::AlterAlert(a) => {
                match &a.action.kind {
                    AstAlterAlertActionKind::ModifyAction { body: Ok(body), .. } => {
                        push_routine(&mut push, Some(&**body))
                    }
                    AstAlterAlertActionKind::ModifyCondition {
                        condition: Ok(condition),
                        ..
                    } => push(BodyRole::Query, std::slice::from_ref(&**condition)),
                    AstAlterAlertActionKind::ModifyAction { body: Err(_), .. }
                    | AstAlterAlertActionKind::ModifyCondition {
                        condition: Err(_), ..
                    }
                    | AstAlterAlertActionKind::Resume { .. }
                    | AstAlterAlertActionKind::Suspend { .. }
                    | AstAlterAlertActionKind::Set { .. }
                    | AstAlterAlertActionKind::Unset { .. } => {}
                }
                Some(BodyHolder::Alert)
            }
            AstStmt::CreateMssqlTrigger(t) => {
                push(BodyRole::Routine, &t.body);
                Some(BodyHolder::Trigger {
                    name_span: t.name_span,
                })
            }
            AstStmt::PgCreateRule(r) => {
                if let Ok(actions) = &r.actions {
                    push(BodyRole::Routine, actions)
                }
                Some(BodyHolder::Rule {
                    name_span: r.rule_name,
                })
            }
            // `OPEN … FOR` runs the query it opens the cursor for.
            AstStmt::OpenCursor { query, .. } => {
                if let Some(query) = query.as_deref() {
                    push(BodyRole::Query, std::slice::from_ref(query));
                }
                query.as_ref().map(|_| BodyHolder::StatementQuery)
            }
            // `EXPLAIN ANALYZE` runs the statement it explains; without it
            // the statement is only planned.
            AstStmt::Explain(e) => {
                if e.runs_statement() {
                    push(BodyRole::Query, std::slice::from_ref(&*e.inner_stmt));
                }
                Some(BodyHolder::StatementQuery)
            }
            AstStmt::Insert(i) => {
                if let Some(exec) = i.execute.as_deref() {
                    push(BodyRole::InsertExec, std::slice::from_ref(exec));
                }
                with = i.with_clause.as_ref();
                Some(BodyHolder::InsertExec)
            }
            // Its query is a statement held beside it, no body.
            AstStmt::Unload { query_span, .. } => {
                code = Some(CodeString {
                    at: *query_span,
                    code: StringCode::Query,
                });
                None
            }
            AstStmt::Query(query) => {
                with = query.with_clause();
                None
            }
            AstStmt::Update(update) => {
                with = update.with_clause.as_ref();
                None
            }
            AstStmt::Delete(delete) => {
                with = delete.with_clause.as_ref();
                None
            }
            AstStmt::Merge(merge) => {
                with = merge.with_clause.as_ref();
                None
            }
            AstStmt::Perform(_)
            | AstStmt::ReplaceInto(_)
            | AstStmt::MultiInsert(_)
            | AstStmt::PsqlGexec(_)
            | AstStmt::MysqlDo(_)
            | AstStmt::ExecuteTask(_)
            | AstStmt::MysqlCreateLoadableFunction(_)
            | AstStmt::MysqlAdmin(_)
            | AstStmt::ExecuteImmediate { .. }
            | AstStmt::ExecuteImmediateFrom(_)
            | AstStmt::OpaqueContent { .. }
            | AstStmt::ClauseFragment { .. }
            | AstStmt::JinjaPlaceholder { .. }
            | AstStmt::JinjaConditionalStmt(_)
            | AstStmt::Error { .. }
            | AstStmt::GoBatchSeparator { .. }
            | AstStmt::SqlcmdCommand { .. }
            | AstStmt::AlterAccount(_)
            | AstStmt::AlterAggregationPolicy(_)
            | AstStmt::AlterApiIntegration(_)
            | AstStmt::AlterNotificationIntegration(_)
            | AstStmt::CreateShare(_)
            | AstStmt::AlterShare(_)
            | AstStmt::CreateDatashare(_)
            | AstStmt::AlterDatashare(_)
            | AstStmt::CreateSecurityIntegration(_)
            | AstStmt::AlterSecurityIntegration(_)
            | AstStmt::CreateCatalogIntegration(_)
            | AstStmt::AlterCatalogIntegration(_)
            | AstStmt::CreateMcpServer(_)
            | AstStmt::CreateExternalMcpServer(_)
            | AstStmt::AlterReplicationGroup(_)
            | AstStmt::AlterFailoverGroup(_)
            | AstStmt::AlterAuthenticationPolicy(_)
            | AstStmt::AlterCatalog(_)
            | AstStmt::AlterConnection(_)
            | AstStmt::AlterDatabase(_)
            | AstStmt::AlterDomain(_)
            | AstStmt::AlterDynamicTable(_)
            | AstStmt::AlterExternalAccessIntegration(_)
            | AstStmt::AlterExternalLocation(_)
            | AstStmt::AlterFunction(_)
            | AstStmt::AlterIndex(_)
            | AstStmt::AlterMaterializedView(_)
            | AstStmt::AlterMaskingPolicy(_)
            | AstStmt::AlterNetworkPolicy(_)
            | AstStmt::AlterPasswordPolicy(_)
            | AstStmt::AlterPgPolicy(_)
            | AstStmt::AlterPgTrigger(_)
            | AstStmt::AlterPipe(_)
            | AstStmt::AlterProcedure(_)
            | AstStmt::AlterProjectionPolicy(_)
            | AstStmt::AlterJoinPolicy(_)
            | AstStmt::AlterRowAccessPolicy(_)
            | AstStmt::AlterSchema(_)
            | AstStmt::AlterSequence(_)
            | AstStmt::AlterSessionPolicy(_)
            | AstStmt::AlterSession(_)
            | AstStmt::AlterStage(_)
            | AstStmt::AlterStorageCredential(_)
            | AstStmt::AlterStorageIntegration(_)
            | AstStmt::AlterStream(_)
            | AstStmt::AlterTable(_)
            | AstStmt::AlterType(_)
            | AstStmt::AlterUser(_)
            | AstStmt::AlterView(_)
            | AstStmt::AlterVolume(_)
            | AstStmt::AlterWarehouse(_)
            | AstStmt::AnalyzeStmt(_)
            | AstStmt::Async { .. }
            | AstStmt::Await { .. }
            | AstStmt::BeginTransaction { .. }
            | AstStmt::BqAlterModel(_)
            | AstStmt::BqAlterVectorIndex(_)
            | AstStmt::BqAssert(_)
            | AstStmt::BqCreateModel(_)
            | AstStmt::BqCreateSearchIndex(_)
            | AstStmt::BqCreateSnapshotTable(_)
            | AstStmt::BqCreateVectorIndex(_)
            | AstStmt::BqDropModel(_)
            | AstStmt::BqDropSearchIndex(_)
            | AstStmt::BqDropSnapshotTable(_)
            | AstStmt::BqDropVectorIndex(_)
            | AstStmt::BqExportData(_)
            | AstStmt::BqExportModel(_)
            | AstStmt::BqLoadData(_)
            | AstStmt::MysqlLoadData(_)
            | AstStmt::MysqlRenameTable(_)
            | AstStmt::Break { .. }
            | AstStmt::CacheTable(_)
            | AstStmt::Call { .. }
            | AstStmt::Cancel { .. }
            | AstStmt::CloseCursor { .. }
            | AstStmt::CommentOn(_)
            | AstStmt::Commit { .. }
            | AstStmt::Continue { .. }
            | AstStmt::CopyIntoLocation { .. }
            | AstStmt::RedshiftCopy { .. }
            | AstStmt::CopyIntoTable { .. }
            | AstStmt::CreateAggregationPolicy(_)
            | AstStmt::CreateApiIntegration(_)
            | AstStmt::CreateNotificationIntegration(_)
            | AstStmt::CreateAuthenticationPolicy(_)
            | AstStmt::CreateCatalog(_)
            | AstStmt::AlterUserMapping(_)
            | AstStmt::DropUserMapping(_)
            | AstStmt::CreateUserMapping(_)
            | AstStmt::CreateForeignTable(_)
            | AstStmt::ImportForeignSchema(_)
            | AstStmt::CreateForeignServer(_)
            | AstStmt::AlterForeignServer(_)
            | AstStmt::MssqlAlterServerConfiguration(_)
            | AstStmt::MssqlCreateExternalDataSource(_)
            | AstStmt::MssqlAlterExternalDataSource(_)
            | AstStmt::CreateConnection(_)
            | AstStmt::CreateDatabase(_)
            | AstStmt::CreateDomain(_)
            | AstStmt::CreateDynamicTable(_)
            | AstStmt::CreateExtension(_)
            | AstStmt::CreateExternalAccessIntegration(_)
            | AstStmt::CreateExternalLocation(_)
            | AstStmt::CreateExternalSchema(_)
            | AstStmt::CreateIndex(_)
            | AstStmt::CreateSynonym(_)
            | AstStmt::CreateMaskingPolicy(_)
            | AstStmt::CreateNetworkPolicy(_)
            | AstStmt::CreatePasswordPolicy(_)
            | AstStmt::CreatePgPolicy(_)
            | AstStmt::CreatePgTrigger(_)
            | AstStmt::PgCreateEventTrigger(_)
            | AstStmt::PgAlterEventTrigger(_)
            | AstStmt::CreateProjectionPolicy(_)
            | AstStmt::CreateJoinPolicy(_)
            | AstStmt::CreateRowAccessPolicy(_)
            | AstStmt::CreateSchema(_)
            | AstStmt::CreateSequence(_)
            | AstStmt::CreateSessionPolicy(_)
            | AstStmt::CreateStage(_)
            | AstStmt::CreateStorageCredential(_)
            | AstStmt::CreateStorageIntegration(_)
            | AstStmt::CreateStream(_)
            | AstStmt::CreateTable(_)
            | AstStmt::CreateType(_)
            | AstStmt::CreateView(_)
            | AstStmt::CreateVolume(_)
            | AstStmt::CreateWarehouse(_)
            | AstStmt::DeclareCondition { .. }
            | AstStmt::DeclareCursor { .. }
            | AstStmt::DeclareTable { .. }
            | AstStmt::Deny(_)
            | AstStmt::AlterAuthorization(_)
            | AstStmt::MssqlExecuteAs(_)
            | AstStmt::MssqlRevert { .. }
            | AstStmt::MssqlAuditDdl(_)
            | AstStmt::MssqlEventDdl(_)
            | AstStmt::MssqlSecurityObjectDdl(_)
            | AstStmt::Describe(_)
            | AstStmt::DescribeHistory(_)
            | AstStmt::Drop(_)
            | AstStmt::DropAggregationPolicy(_)
            | AstStmt::DropAllRowAccessPolicies(_)
            | AstStmt::DropApiIntegration(_)
            | AstStmt::DropNotificationIntegration(_)
            | AstStmt::DropAuthenticationPolicy(_)
            | AstStmt::DropCatalog(_)
            | AstStmt::DropConnection(_)
            | AstStmt::DropDatabase(_)
            | AstStmt::DropDomain(_)
            | AstStmt::DropExternalAccessIntegration(_)
            | AstStmt::DropExternalLocation(_)
            | AstStmt::DropMaskingPolicy(_)
            | AstStmt::MssqlTriggerState(_)
            | AstStmt::DropNetworkPolicy(_)
            | AstStmt::DropPasswordPolicy(_)
            | AstStmt::DropPgPolicy(_)
            | AstStmt::DropTrigger(_)
            | AstStmt::DropPipe(_)
            | AstStmt::DropProjectionPolicy(_)
            | AstStmt::DropJoinPolicy(_)
            | AstStmt::DropRowAccessPolicy(_)
            | AstStmt::DropSchema(_)
            | AstStmt::DropSessionPolicy(_)
            | AstStmt::DropStorageCredential(_)
            | AstStmt::DropStorageIntegration(_)
            | AstStmt::DropStream(_)
            | AstStmt::DropTask(_)
            | AstStmt::DropVolume(_)
            | AstStmt::DropWarehouse(_)
            | AstStmt::FetchCursor { .. }
            | AstStmt::GetDiagnostics { .. }
            | AstStmt::Grant(_)
            | AstStmt::LetCursor { .. }
            | AstStmt::MssqlAlterExternalModel(_)
            | AstStmt::MssqlBulkInsert(_)
            | AstStmt::MssqlCreateExternalModel(_)
            | AstStmt::MssqlCreateVectorIndex(_)
            | AstStmt::MssqlDropExternalModel(_)
            | AstStmt::MssqlExec(_)
            | AstStmt::MssqlGoto(_)
            | AstStmt::MssqlLabel(_)
            | AstStmt::MssqlPrint(_)
            | AstStmt::MssqlRaiserror(_)
            | AstStmt::MssqlSetOption(_)
            | AstStmt::Reconfigure { .. }
            | AstStmt::MssqlServerCommand { .. }
            | AstStmt::MysqlUnlockTables(_)
            | AstStmt::MssqlThrow(_)
            | AstStmt::MssqlWaitfor(_)
            | AstStmt::MssqlReceive(_)
            | AstStmt::Null { .. }
            | AstStmt::Optimize(_)
            | AstStmt::AlterPrincipal(_)
            | AstStmt::PgAlterRule(_)
            | AstStmt::PgAlterSystem(_)
            | AstStmt::PgAlterTableTriggerState(_)
            | AstStmt::PgAlterTablespace(_)
            | AstStmt::PgCluster(_)
            | AstStmt::PgCopy(_)
            | AstStmt::PgCreateAggregate(_)
            | AstStmt::PgCreateOperator(_)
            | AstStmt::CreatePrincipal(_)
            | AstStmt::PgCreateTablespace(_)
            | AstStmt::PgDeallocate(_)
            | AstStmt::PgDiscard(_)
            | AstStmt::PgDropExtension(_)
            | AstStmt::PgAlterExtension(_)
            | AstStmt::PgDropIndex(_)
            | AstStmt::PgDropOwned(_)
            | AstStmt::DropPrincipal(_)
            | AstStmt::PgDropRule(_)
            | AstStmt::MssqlCreateRule(_)
            | AstStmt::PgDropSequence(_)
            | AstStmt::PgDropTablespace(_)
            | AstStmt::PgDropType(_)
            | AstStmt::PgExecute(_)
            | AstStmt::PgListen(_)
            | AstStmt::PgLockTable(_)
            | AstStmt::PgNotify(_)
            | AstStmt::PgPrepare(_)
            | AstStmt::PgPublication(_)
            | AstStmt::PgReassignOwned(_)
            | AstStmt::Refresh(_)
            | AstStmt::PgSet(_)
            | AstStmt::PgSubscription(_)
            | AstStmt::PgUnlisten(_)
            | AstStmt::Raise { .. }
            | AstStmt::Reindex(_)
            | AstStmt::RepairTable(_)
            | AstStmt::Resignal { .. }
            | AstStmt::Restore(_)
            | AstStmt::MssqlBackup(_)
            | AstStmt::MssqlRestore(_)
            | AstStmt::MssqlDbcc(_)
            | AstStmt::UpdateStatistics(_)
            | AstStmt::CreateStatistics(_)
            | AstStmt::DropStatistics(_)
            | AstStmt::AlterStatistics(_)
            | AstStmt::MssqlKeyManagement(_)
            | AstStmt::MssqlSecurityPolicy(_)
            | AstStmt::MssqlKeyBackup(_)
            | AstStmt::MssqlAssembly(_)
            | AstStmt::MssqlAddSignature(_)
            | AstStmt::MssqlSetuser(_)
            | AstStmt::MssqlAlterServiceMasterKey(_)
            | AstStmt::PgAlterDefaultPrivileges(_)
            | AstStmt::Revoke(_)
            | AstStmt::Rollback { .. }
            | AstStmt::Savepoint(_)
            | AstStmt::Show(_)
            | AstStmt::Signal { .. }
            | AstStmt::Truncate(_)
            | AstStmt::UncacheTable(_)
            | AstStmt::UndropDatabase(_)
            | AstStmt::UndropSchema(_)
            | AstStmt::UndropTable(_)
            | AstStmt::UndropType(_)
            | AstStmt::CreateTag(_)
            | AstStmt::AlterTag(_)
            | AstStmt::UndropTag(_)
            | AstStmt::CreateFileFormat(_)
            | AstStmt::AlterFileFormat(_)
            | AstStmt::CreateSecret(_)
            | AstStmt::AlterSecret(_)
            | AstStmt::CreateNetworkRule(_)
            | AstStmt::AlterNetworkRule(_)
            | AstStmt::CreateResourceMonitor(_)
            | AstStmt::AlterResourceMonitor(_)
            | AstStmt::CreateComputePool(_)
            | AstStmt::AlterComputePool(_)
            | AstStmt::CreateGitRepository(_)
            | AstStmt::CreateExternalFunction(_)
            | AstStmt::AlterGitRepository(_)
            | AstStmt::CreateImageRepository(_)
            | AstStmt::AlterImageRepository(_)
            | AstStmt::CreateStreamlit(_)
            | AstStmt::AlterStreamlit(_)
            | AstStmt::CreateService(_)
            | AstStmt::AlterService(_)
            | AstStmt::CreateNotebook(_)
            | AstStmt::CreateSnapshot(_)
            | AstStmt::CreateClassInstance(_)
            | AstStmt::AlterSnapshot(_)
            | AstStmt::CreateContact(_)
            | AstStmt::AlterContact(_)
            | AstStmt::AlterNotebook(_)
            | AstStmt::CreateSemanticView(_)
            | AstStmt::AlterSemanticView(_)
            | AstStmt::CreateCortexSearchService(_)
            | AstStmt::AlterCortexSearchService(_)
            | AstStmt::CreateApplication(_)
            | AstStmt::AlterApplication(_)
            | AstStmt::CreateApplicationPackage(_)
            | AstStmt::AlterApplicationPackage(_)
            | AstStmt::CreateListing(_)
            | AstStmt::AlterListing(_)
            | AstStmt::CreateManagedAccount(_)
            | AstStmt::CreateAccount(_)
            | AstStmt::StageFileCommand(_)
            | AstStmt::CreateReplicationFailoverGroup(_)
            | AstStmt::Use(_)
            | AstStmt::Vacuum(_)
            | AstStmt::CreateExternalTable(_)
            | AstStmt::Assign { .. }
            | AstStmt::Let { .. }
            | AstStmt::Declare { .. }
            | AstStmt::SetVariable { .. }
            | AstStmt::MysqlSet(_)
            | AstStmt::Return { .. } => None,
        };
        // Every body of a routine's definition is its body.
        let bodies = holder.map_or_else(Vec::new, |holder| {
            found
                .into_iter()
                .map(|(role, stmts)| StatementBody {
                    role,
                    stmts,
                    routine: defined,
                    holder,
                })
                .collect()
        });
        BodiesHeld {
            holder,
            bodies,
            code,
            with,
        }
    }
}

/// What [`AstStmt::bodies_held`] finds in a statement.
struct BodiesHeld<'a> {
    holder: Option<BodyHolder>,
    bodies: Vec<StatementBody<'a>>,
    code: Option<CodeString<'a>>,
    with: Option<&'a AstWithClause>,
}

/// The code of a routine's `body` in `language`, where a string may hold it.
fn routine_code<'a>(
    body: Option<&'a AstRoutineBody>,
    language: &'a AstRoutineLanguage,
    params: &'a [AstProcedureParam],
    handler: Option<Span>,
) -> Option<CodeString<'a>> {
    let body = body?;
    let at = match language {
        AstRoutineLanguage::Sql => body.literal,
        // All of it is a string, whichever quotes the dialect writes it in.
        AstRoutineLanguage::Other(_) => body.literal.or(body.span),
    };
    Some(CodeString {
        at: at?,
        code: StringCode::Routine(RoutineCode {
            language,
            params,
            body,
            handler,
        }),
    })
}

/// Give `body`, a routine's body of one statement, where it was parsed.
pub(super) fn push_routine<'a>(
    push: &mut impl FnMut(BodyRole, &'a [AstStmt]),
    body: Option<&'a AstStmt>,
) {
    if let Some(body) = body {
        push(BodyRole::Routine, std::slice::from_ref(body));
    }
}
