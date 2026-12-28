// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a statement does to relations: the names it gives, the writes its plan
//! makes, the parts of its plan not read, and the changes beside its DDL plan.

use crate::relations::writes::insert_kind;
use crate::routines::documented_routine;
use crate::{ast, catalog, facts, ir, lexer};

/// A write a statement's plan makes into a relation ([`plan_writes`]).
pub enum PlanWrite<'p> {
    /// The rows an `INSERT` adds, or puts in place of every row where it
    /// overwrites, and the columns it sets where it acts on a conflict.
    Insert {
        target: &'p crate::context::node_metadata::TableRef,
        target_columns: &'p [ir::ColumnId],
        source: &'p ir::InsertSource,
        overwrite: bool,
        on_conflict: Option<&'p ir::OnConflict>,
        kind: catalog::WriteKind,
    },
    /// The columns an `UPDATE` assigns, of the table alone where `only`.
    Update {
        target: &'p crate::context::node_metadata::TableRef,
        assignments: &'p [ir::Assignment],
        only: bool,
    },
    /// What the branches of a `MERGE` write, into the table alone where
    /// `only`.
    Merge {
        target: &'p crate::context::node_metadata::TableRef,
        branches: &'p [ir::MergeBranch],
        only: bool,
    },
    /// The rows a multi-table `INSERT` adds to each of its targets.
    Rows {
        target: &'p crate::context::node_metadata::TableRef,
        target_columns: &'p [ir::ColumnId],
    },
    /// Rows a `DELETE` removes: no row is written, and what held of every
    /// row holds of those left.
    Removes {
        target: &'p crate::context::node_metadata::TableRef,
    },
}

impl PlanWrite<'_> {}

/// The names a statement gives a table or a column beyond its own, and
/// whether its plan writes rows ([`statement_effect`]).
#[derive(Debug, Clone, Copy)]
pub enum StatementEffect<'s> {
    /// Gives none.
    Nothing,
    /// Not read, or it does not say which rows of a table it writes (T-SQL
    /// `RECEIVE … INTO @t`): gives none as far as is read.
    NotRead,
    /// Gives none, and its plan writes rows into tables: a DML statement,
    /// a query holding one in its `WITH`, a load or a truncate
    /// ([`crate::relations::writes::statement_writes`]).
    Writes,
    /// Makes a relation ([`Made`]).
    Defines(Made<'s>),
    /// Changes a relation's schema: the renames and swaps it makes.
    Alters,
    /// Runs SQL text: each statement of a text read whole.
    RunsText,
    /// Calls a routine: the rename the dialect's rename routine makes.
    Calls,
    /// Has a task run the statement it holds: that statement's effect.
    Runs(&'s ast::AstStmt),
    /// Evaluates values ([`Held`]): the effect of each statement they hold.
    Holds(Held<'s>),
}

/// The values a statement evaluates, which may hold statements
/// (`LET rs RESULTSET := (EXECUTE IMMEDIATE :q)`): every statement written
/// in them, whether or not a variable keeps the value.
#[derive(Debug, Clone, Copy)]
pub enum Held<'s> {
    /// One value: `LET v := …`, `v := …`, `RETURN …`.
    Value(Option<&'s ast::AstExpr>),
    /// The default of each variable a `DECLARE` declares.
    Declared(&'s [ast::AstDeclaredVariable]),
    /// Each value `SET` gives.
    Values(&'s [ast::AstExpr]),
}

/// The relation a statement makes ([`StatementEffect::Defines`]).
#[derive(Debug, Clone, Copy)]
pub enum Made<'s> {
    /// A table: the values its query writes, the rows it takes from
    /// another relation.
    Table(MadeTable<'s>),
    /// A relation showing its query's columns.
    View(MadeView<'s>),
    /// A stream on a table or a view, which shows its columns.
    Stream(&'s ast::AstCreateStream),
}

/// The statement making a table ([`Made::Table`]).
#[derive(Debug, Clone, Copy)]
pub enum MadeTable<'s> {
    /// `CREATE TABLE`.
    Create(&'s ast::AstCreateTable),
    /// `CACHE TABLE`.
    Cache,
    /// BigQuery `CREATE SNAPSHOT TABLE`.
    Snapshot(&'s ast::AstBqCreateSnapshotTable),
    /// `CREATE EXTERNAL TABLE`.
    External(&'s ast::AstCreateExternalTable),
    /// PostgreSQL `CREATE FOREIGN TABLE`.
    Foreign(&'s ast::AstCreateForeignTable),
}

/// The statement making a relation that shows a query's columns
/// ([`Made::View`]).
#[derive(Debug, Clone, Copy)]
pub enum MadeView<'s> {
    /// `CREATE VIEW`, `CREATE MATERIALIZED VIEW`.
    View(&'s ast::AstCreateView),
    /// `CREATE DYNAMIC TABLE`.
    Dynamic(&'s ast::AstCreateDynamicTable),
    /// `ALTER VIEW … AS <query>`: a view that is there, defined anew.
    Redefined(&'s ast::AstViewDefinition),
}

/// Whether `effect` is [`StatementEffect::Writes`].
fn matches_writes(effect: StatementEffect<'_>) -> bool {
    match effect {
        StatementEffect::Writes => true,
        StatementEffect::Nothing
        | StatementEffect::NotRead
        | StatementEffect::Defines(_)
        | StatementEffect::Alters
        | StatementEffect::RunsText
        | StatementEffect::Calls
        | StatementEffect::Runs(_)
        | StatementEffect::Holds(_) => false,
    }
}

/// Whether a write stands in `query`: a query writes where a statement its
/// `WITH` holds does, and so does a branch of a set operation or the input of
/// a pipe query.
fn query_writes(
    query: &ast::AstQuery,
    sql: &str,
    synonyms: &ir::dynamic_sql::ScriptSynonyms,
) -> bool {
    let leads = query.with_clause().is_some_and(|with| {
        with.ctes.iter().any(|cte| match cte {
            ast::CteItem::Cte(cte) => matches_writes(statement_effect(&cte.query, sql, synonyms)),
            // A block a template renders is not read.
            ast::CteItem::JinjaBlock(_) => false,
        })
    });
    leads
        || match query {
            ast::AstQuery::Set(set) => set
                .queries()
                .any(|query| query_writes(query, sql, synonyms)),
            ast::AstQuery::Pipe(pipe) => match &pipe.input {
                ast::AstPipeInput::Query(query) => query_writes(query, sql, synonyms),
                ast::AstPipeInput::From { .. } => false,
            },
            ast::AstQuery::Select(_) | ast::AstQuery::Values(_) => false,
        }
}

/// The effect of `stmt`, a statement of `sql`, beside the bodies it holds
/// ([`ast::AstStmt::bodies`]), whose statements each state their own.
/// Every statement is listed, so a new one fails the build until its effect
/// is stated.
pub fn statement_effect<'s>(
    stmt: &'s ast::AstStmt,
    sql: &str,
    synonyms: &ir::dynamic_sql::ScriptSynonyms,
) -> StatementEffect<'s> {
    use ast::AstStmt as S;
    // A query writes where a statement its `WITH` holds does.
    let of_query = |query: &ast::AstQuery| match query_writes(query, sql, synonyms) {
        true => StatementEffect::Writes,
        false => StatementEffect::Nothing,
    };
    match stmt {
        S::Query(query) => of_query(query),
        S::Perform(perform) => of_query(&perform.query),
        S::Insert { .. }
        | S::ReplaceInto { .. }
        | S::MultiInsert { .. }
        | S::Update { .. }
        | S::Delete { .. }
        | S::Merge { .. }
        | S::Truncate { .. }
        | S::MssqlBulkInsert { .. }
        | S::CopyIntoTable { .. }
        | S::RedshiftCopy { .. }
        | S::BqLoadData { .. }
        | S::MysqlLoadData { .. } => StatementEffect::Writes,
        // `COPY t FROM` loads the table; `COPY … TO` writes a file.
        S::PgCopy(copy) => match (&copy.subject, copy.direction) {
            (ast::PgCopySubject::Table(_), ast::PgCopyDirection::From) => StatementEffect::Writes,
            (ast::PgCopySubject::Table(_), ast::PgCopyDirection::To)
            | (
                ast::PgCopySubject::Query(..),
                ast::PgCopyDirection::From | ast::PgCopyDirection::To,
            ) => StatementEffect::Nothing,
        },
        S::Explain { .. } | S::MysqlDo { .. } | S::PipeChain { .. } => StatementEffect::Nothing,
        S::CreateTable(table) => StatementEffect::Defines(Made::Table(MadeTable::Create(table))),
        S::CacheTable { .. } => StatementEffect::Defines(Made::Table(MadeTable::Cache)),
        S::BqCreateSnapshotTable(table) => {
            StatementEffect::Defines(Made::Table(MadeTable::Snapshot(table)))
        }
        S::CreateExternalTable(table) => {
            StatementEffect::Defines(Made::Table(MadeTable::External(table)))
        }
        S::CreateForeignTable(table) => {
            StatementEffect::Defines(Made::Table(MadeTable::Foreign(table)))
        }
        S::CreateView(view) => StatementEffect::Defines(Made::View(MadeView::View(view))),
        S::CreateDynamicTable(table) => {
            StatementEffect::Defines(Made::View(MadeView::Dynamic(table)))
        }
        S::CreateStream(stream) => StatementEffect::Defines(Made::Stream(stream)),
        // A name a synonym gives is read through it where it is read.
        S::CreateSynonym(_) => StatementEffect::Nothing,
        S::AlterView(view) => match view.definition() {
            Some(definition) => {
                StatementEffect::Defines(Made::View(MadeView::Redefined(definition)))
            }
            None => StatementEffect::Alters,
        },
        S::AlterTable { .. }
        | S::AlterMaterializedView { .. }
        | S::AlterDynamicTable { .. }
        | S::MysqlRenameTable { .. }
        | S::AlterSchema { .. }
        | S::AlterDatabase { .. } => StatementEffect::Alters,
        S::ExecuteImmediate { .. } | S::PgPrepare { .. } => StatementEffect::RunsText,
        S::Call { .. } | S::ExecuteTask { .. } => StatementEffect::Calls,
        S::OpaqueContent { .. }
        | S::Error { .. }
        | S::ClauseFragment { .. }
        | S::MssqlReceive { .. } => StatementEffect::NotRead,
        // Text the run does not read, and a routine, trigger, event, task or
        // block: what a body holds is read statement by statement
        // ([`ast::AstStmt::bodies`]).
        S::Restore { .. }
        | S::JinjaPlaceholder { .. }
        | S::JinjaConditionalStmt { .. }
        | S::ExecuteImmediateFrom { .. }
        | S::PsqlGexec { .. }
        | S::PgExecute { .. }
        | S::MssqlRestore { .. }
        | S::CreateFlow { .. }
        | S::CreateProcedure { .. }
        | S::CreateFunction { .. }
        | S::CreateTableFunction { .. }
        | S::DoBlock { .. }
        | S::CreateMssqlTrigger { .. }
        | S::CreatePgTrigger { .. }
        | S::PgCreateEventTrigger { .. }
        | S::PgAlterEventTrigger { .. }
        | S::CreateMysqlTrigger { .. }
        | S::CreateEvent { .. }
        | S::CreateTask { .. }
        | S::CreateAlert { .. }
        | S::AlterEvent { .. }
        | S::PgSubscription { .. }
        | S::CreatePipe { .. }
        | S::AlterPipe { .. } => StatementEffect::Nothing,
        S::Let { expr, .. } | S::Assign { expr, .. } | S::Async { job: expr, .. } => {
            StatementEffect::Holds(Held::Value(Some(expr)))
        }
        S::Return { expr, .. } => StatementEffect::Holds(Held::Value(expr.as_deref())),
        S::Declare { variables, .. } => StatementEffect::Holds(Held::Declared(variables)),
        S::SetVariable { values, .. } => StatementEffect::Holds(Held::Values(values)),
        // `ALTER TASK … MODIFY AS` gives the task the statement it holds,
        // which the task runs.
        S::AlterTask(task) => match &task.action.kind {
            ast::AstAlterTaskActionKind::ModifyAs { body: Ok(body), .. } => {
                StatementEffect::Runs(body)
            }
            ast::AstAlterTaskActionKind::ModifyAs { body: Err(_), .. }
            | ast::AstAlterTaskActionKind::Unknown { .. } => StatementEffect::Nothing,
            ast::AstAlterTaskActionKind::Resume { .. }
            | ast::AstAlterTaskActionKind::Suspend { .. }
            | ast::AstAlterTaskActionKind::AddAfter { .. }
            | ast::AstAlterTaskActionKind::RemoveAfter { .. }
            | ast::AstAlterTaskActionKind::Set { .. }
            | ast::AstAlterTaskActionKind::SetTag { .. }
            | ast::AstAlterTaskActionKind::SetFinalize { .. }
            | ast::AstAlterTaskActionKind::Unset { .. }
            | ast::AstAlterTaskActionKind::UnsetTag { .. }
            | ast::AstAlterTaskActionKind::UnsetFinalize { .. }
            | ast::AstAlterTaskActionKind::ModifyWhen { .. }
            | ast::AstAlterTaskActionKind::RemoveWhen { .. } => StatementEffect::Nothing,
        },
        // `EXEC (…)` and `sp_executesql` run text; any other `EXEC` calls.
        S::MssqlExec { .. } => match ir::dynamic_sql::sql_run(stmt, sql, synonyms) {
            Some(_) => StatementEffect::RunsText,
            None => StatementEffect::Calls,
        },
        S::SqlcmdCommand { .. } => StatementEffect::Nothing,
        // Names none.
        S::GoBatchSeparator { .. }
        | S::Reconfigure { .. }
        | S::MssqlServerCommand { .. }
        | S::MssqlExecuteAs { .. }
        | S::MssqlRevert { .. }
        | S::MssqlAuditDdl { .. }
        | S::MssqlEventDdl { .. }
        | S::MssqlSecurityObjectDdl { .. }
        | S::MssqlTryCatch { .. }
        | S::MssqlIf { .. }
        | S::MssqlWhile { .. }
        | S::MssqlPrint { .. }
        | S::MssqlThrow { .. }
        | S::MssqlRaiserror { .. }
        | S::MssqlSetOption { .. }
        | S::MysqlSet { .. }
        | S::MysqlUnlockTables { .. }
        | S::MssqlWaitfor { .. }
        | S::MssqlGoto { .. }
        | S::MssqlLabel { .. }
        | S::DropTrigger { .. }
        | S::MssqlTriggerState { .. }
        | S::Savepoint { .. }
        | S::MssqlCreateExternalModel { .. }
        | S::MssqlCreateExternalDataSource { .. }
        | S::MssqlAlterExternalDataSource { .. }
        | S::CreateForeignServer { .. }
        | S::AlterForeignServer { .. }
        | S::MssqlAlterServerConfiguration { .. }
        | S::CreateUserMapping { .. }
        | S::AlterUserMapping { .. }
        | S::DropUserMapping { .. }
        | S::ImportForeignSchema { .. }
        | S::MssqlAlterExternalModel { .. }
        | S::MssqlDropExternalModel { .. }
        | S::MssqlCreateVectorIndex { .. }
        | S::CreateStage { .. }
        | S::CreateRowAccessPolicy { .. }
        | S::CreateMaskingPolicy { .. }
        | S::CreateNetworkPolicy { .. }
        | S::CreateSessionPolicy { .. }
        | S::CreateAuthenticationPolicy { .. }
        | S::CreateApiIntegration { .. }
        | S::CreateNotificationIntegration { .. }
        | S::CreatePasswordPolicy { .. }
        | S::CreateAggregationPolicy { .. }
        | S::CreateProjectionPolicy { .. }
        | S::CreateStorageIntegration { .. }
        | S::AlterRowAccessPolicy { .. }
        | S::AlterMaskingPolicy { .. }
        | S::AlterNetworkPolicy { .. }
        | S::AlterSessionPolicy { .. }
        | S::AlterSession { .. }
        | S::AlterAuthenticationPolicy { .. }
        | S::AlterUser { .. }
        | S::AlterAccount { .. }
        | S::AlterApiIntegration { .. }
        | S::AlterNotificationIntegration { .. }
        | S::CreateShare { .. }
        | S::AlterShare { .. }
        | S::CreateDatashare { .. }
        | S::AlterDatashare { .. }
        | S::CreateSecurityIntegration { .. }
        | S::AlterSecurityIntegration { .. }
        | S::CreateCatalogIntegration { .. }
        | S::AlterCatalogIntegration { .. }
        | S::CreateMcpServer { .. }
        | S::CreateExternalMcpServer { .. }
        | S::AlterReplicationGroup { .. }
        | S::AlterFailoverGroup { .. }
        | S::AlterPasswordPolicy { .. }
        | S::AlterAggregationPolicy { .. }
        | S::AlterProjectionPolicy { .. }
        | S::AlterStorageIntegration { .. }
        | S::AlterFunction { .. }
        | S::AlterProcedure { .. }
        | S::AlterStage { .. }
        | S::Show { .. }
        | S::Describe { .. }
        | S::Use { .. }
        | S::Drop { .. }
        | S::DropRowAccessPolicy { .. }
        | S::DropAllRowAccessPolicies { .. }
        | S::DropMaskingPolicy { .. }
        | S::DropNetworkPolicy { .. }
        | S::DropSessionPolicy { .. }
        | S::DropAuthenticationPolicy { .. }
        | S::DropApiIntegration { .. }
        | S::DropNotificationIntegration { .. }
        | S::DropPasswordPolicy { .. }
        | S::DropAggregationPolicy { .. }
        | S::DropProjectionPolicy { .. }
        | S::DropStorageIntegration { .. }
        | S::DropTask { .. }
        | S::CreateWarehouse { .. }
        | S::AlterWarehouse { .. }
        | S::DropWarehouse { .. }
        | S::DropPipe { .. }
        | S::CreateTag { .. }
        | S::AlterTag { .. }
        | S::UndropTag { .. }
        | S::CreateFileFormat { .. }
        | S::AlterFileFormat { .. }
        | S::CreateSecret { .. }
        | S::AlterSecret { .. }
        | S::CreateNetworkRule { .. }
        | S::AlterNetworkRule { .. }
        | S::CreateResourceMonitor { .. }
        | S::AlterResourceMonitor { .. }
        | S::CreateComputePool { .. }
        | S::AlterComputePool { .. }
        | S::CreateGitRepository { .. }
        | S::AlterGitRepository { .. }
        | S::CreateImageRepository { .. }
        | S::AlterImageRepository { .. }
        | S::CreateStreamlit { .. }
        | S::AlterStreamlit { .. }
        | S::CreateService { .. }
        | S::AlterService { .. }
        | S::CreateNotebook { .. }
        | S::CreateSnapshot { .. }
        | S::CreateClassInstance { .. }
        | S::AlterSnapshot { .. }
        | S::CreateContact { .. }
        | S::AlterContact { .. }
        | S::AlterNotebook { .. }
        | S::CreateSemanticView { .. }
        | S::AlterSemanticView { .. }
        | S::CreateCortexSearchService { .. }
        | S::AlterCortexSearchService { .. }
        | S::CreateApplication { .. }
        | S::AlterApplication { .. }
        | S::CreateApplicationPackage { .. }
        | S::AlterApplicationPackage { .. }
        | S::CreateListing { .. }
        | S::AlterListing { .. }
        | S::CreateManagedAccount { .. }
        | S::CreateAccount { .. }
        | S::StageFileCommand { .. }
        | S::AlterAlert { .. }
        | S::CreateJoinPolicy { .. }
        | S::AlterJoinPolicy { .. }
        | S::DropJoinPolicy { .. }
        | S::CreateDataMetricFunction { .. }
        | S::CreateReplicationFailoverGroup { .. }
        | S::CreateExternalAccessIntegration { .. }
        | S::AlterExternalAccessIntegration { .. }
        | S::DropExternalAccessIntegration { .. }
        | S::AlterStream { .. }
        | S::DropStream { .. }
        | S::CreateDatabase { .. }
        | S::DropDatabase { .. }
        | S::UndropDatabase { .. }
        | S::CreateSchema { .. }
        | S::DropSchema { .. }
        | S::UndropSchema { .. }
        | S::UndropTable { .. }
        | S::UndropType { .. }
        | S::MysqlCreateLoadableFunction { .. }
        | S::MysqlAdmin { .. }
        | S::CreateIndex { .. }
        | S::CommentOn { .. }
        | S::Vacuum { .. }
        | S::AnalyzeStmt { .. }
        | S::UpdateStatistics { .. }
        | S::CreateStatistics { .. }
        | S::DropStatistics { .. }
        | S::AlterStatistics { .. }
        | S::CreateType { .. }
        | S::AlterType { .. }
        | S::CreateExtension { .. }
        | S::CreateSequence { .. }
        | S::AlterSequence { .. }
        | S::AlterPgTrigger { .. }
        | S::CreateDomain { .. }
        | S::AlterDomain { .. }
        | S::DropDomain { .. }
        | S::CreatePgPolicy { .. }
        | S::AlterPgPolicy { .. }
        | S::DropPgPolicy { .. }
        | S::AlterIndex { .. }
        | S::Reindex { .. }
        | S::PgDeallocate { .. }
        | S::Refresh { .. }
        | S::PgListen { .. }
        | S::PgNotify { .. }
        | S::PgUnlisten { .. }
        | S::PgLockTable { .. }
        | S::PgCreateRule { .. }
        | S::MssqlCreateRule { .. }
        | S::PgCreateAggregate { .. }
        | S::PgCreateOperator { .. }
        | S::PgAlterSystem { .. }
        | S::PgAlterTablespace { .. }
        | S::PgDropOwned { .. }
        | S::PgReassignOwned { .. }
        | S::PgDiscard { .. }
        | S::PgCluster { .. }
        | S::PgPublication { .. }
        | S::CreatePrincipal { .. }
        | S::AlterPrincipal { .. }
        | S::DropPrincipal { .. }
        | S::PgDropExtension { .. }
        | S::PgAlterExtension { .. }
        | S::PgAlterRule { .. }
        | S::PgDropRule { .. }
        | S::PgAlterTableTriggerState { .. }
        | S::PgSet { .. }
        | S::PgDropSequence { .. }
        | S::PgDropType { .. }
        | S::PgDropIndex { .. }
        | S::PgCreateTablespace { .. }
        | S::PgDropTablespace { .. }
        | S::DbxCommand { .. }
        | S::BqExportData { .. }
        | S::BqAssert { .. }
        | S::BqDropSnapshotTable { .. }
        | S::BqCreateSearchIndex { .. }
        | S::BqDropSearchIndex { .. }
        | S::BqCreateVectorIndex { .. }
        | S::BqDropVectorIndex { .. }
        | S::BqAlterVectorIndex { .. }
        | S::BqCreateModel { .. }
        | S::BqAlterModel { .. }
        | S::BqExportModel { .. }
        | S::BqDropModel { .. }
        | S::Optimize { .. }
        | S::DescribeHistory { .. }
        | S::MssqlBackup { .. }
        | S::MssqlDbcc { .. }
        | S::MssqlKeyManagement { .. }
        | S::MssqlSecurityPolicy { .. }
        | S::MssqlKeyBackup { .. }
        | S::MssqlAssembly { .. }
        | S::MssqlAddSignature { .. }
        | S::MssqlSetuser { .. }
        | S::MssqlAlterServiceMasterKey { .. }
        | S::PgAlterDefaultPrivileges { .. }
        | S::UncacheTable { .. }
        | S::RepairTable { .. }
        | S::CreateCatalog { .. }
        | S::AlterCatalog { .. }
        | S::DropCatalog { .. }
        | S::CreateVolume { .. }
        | S::AlterVolume { .. }
        | S::DropVolume { .. }
        | S::CreateExternalLocation { .. }
        | S::AlterExternalLocation { .. }
        | S::DropExternalLocation { .. }
        | S::CreateStorageCredential { .. }
        | S::AlterStorageCredential { .. }
        | S::DropStorageCredential { .. }
        | S::CreateConnection { .. }
        | S::AlterConnection { .. }
        | S::DropConnection { .. }
        | S::CreateExternalSchema { .. }
        | S::Block { .. }
        | S::If { .. }
        | S::CaseStmt { .. }
        | S::DeclareTable { .. }
        | S::DeclareCursor { .. }
        | S::LetCursor { .. }
        | S::Raise { .. }
        | S::Signal { .. }
        | S::Resignal { .. }
        | S::GetDiagnostics { .. }
        | S::DeclareCondition { .. }
        | S::DeclareHandler { .. }
        | S::For { .. }
        | S::ForEach { .. }
        | S::While { .. }
        | S::Repeat { .. }
        | S::Loop { .. }
        | S::Await { .. }
        | S::Cancel { .. }
        | S::Break { .. }
        | S::Continue { .. }
        | S::Null { .. }
        | S::OpenCursor { .. }
        | S::FetchCursor { .. }
        | S::CloseCursor { .. }
        | S::CreateExternalFunction { .. }
        | S::BeginTransaction { .. }
        | S::Commit { .. }
        | S::Rollback { .. }
        | S::CopyIntoLocation { .. }
        | S::Unload { .. }
        | S::Grant { .. }
        | S::Revoke { .. }
        | S::Deny { .. }
        | S::AlterAuthorization { .. } => StatementEffect::Nothing,
    }
}

/// Each write `plan`, a statement's plan, makes into a relation: its own
/// and each data-modifying CTE's. The statement an `EXPLAIN ANALYZE` runs
/// is a statement of its own. Every variant is listed, so a new one that
/// writes breaks the build.
pub fn plan_writes<'p>(plan: &'p ir::RelPlan, writes: &mut Vec<PlanWrite<'p>>) {
    use ir::RelPlan;
    match plan {
        RelPlan::Insert {
            target,
            target_columns,
            source,
            on_conflict,
            overwrite,
            replace_into,
            ..
        } => writes.push(PlanWrite::Insert {
            target,
            target_columns,
            source,
            overwrite: overwrite
                .as_ref()
                .is_some_and(ir::OverwriteScope::replaces_the_table),
            on_conflict: on_conflict.as_ref(),
            kind: insert_kind(*replace_into, overwrite.is_some(), on_conflict.as_ref()),
        }),
        RelPlan::Update {
            target,
            assignments,
            only,
            ..
        } => writes.push(PlanWrite::Update {
            target,
            assignments,
            only: only.is_some(),
        }),
        RelPlan::Merge {
            target,
            branches,
            only,
            ..
        } => writes.push(PlanWrite::Merge {
            target,
            branches,
            only: only.is_some(),
        }),
        RelPlan::MultiInsert {
            unconditional_clauses,
            when_clauses,
            else_clauses,
            ..
        } => {
            let targets = unconditional_clauses
                .iter()
                .chain(when_clauses.iter().flat_map(|when| &when.targets))
                .chain(else_clauses);
            for into in targets {
                writes.push(PlanWrite::Rows {
                    target: &into.target,
                    target_columns: &into.target_columns,
                });
            }
        }
        RelPlan::Delete { target, .. } => writes.push(PlanWrite::Removes { target }),
        RelPlan::WithScope { ctes, body, .. } => {
            for cte in ctes {
                match &cte.body {
                    ir::CteBody::NonRecursive(body) => plan_writes(body, writes),
                    ir::CteBody::Recursive { anchor, step, .. } => {
                        plan_writes(anchor, writes);
                        plan_writes(step, writes);
                    }
                }
            }
            plan_writes(body, writes);
        }
        RelPlan::Explain { .. } => {}
        // A query, or a relation made from one: no row is written.
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => {}
    }
}

/// What `plan`, a statement that writes, returns of its rows into a table: a
/// T-SQL `OUTPUT … INTO`.
pub fn output_written(plan: &ir::RelPlan) -> Option<&ir::DmlOutput> {
    use ir::RelPlan;
    let output = match plan {
        RelPlan::Insert { output, .. }
        | RelPlan::Update { output, .. }
        | RelPlan::Delete { output, .. }
        | RelPlan::Merge { output, .. } => output.as_ref()?,
        RelPlan::WithScope { body, .. } => return output_written(body),
        RelPlan::MultiInsert { .. }
        | RelPlan::Explain { .. }
        | RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => return None,
    };
    output.into_target.is_some().then_some(output)
}

/// The columns of the list a statement `plan` that writes returns of its rows:
/// `RETURNING`, or a T-SQL `OUTPUT` that fills no table; `None` where it returns
/// none, or an item has no column.
pub fn returned_columns(plan: &ir::RelPlan) -> Option<Vec<ir::ColumnId>> {
    use ir::RelPlan;
    let (returning, output) = match plan.inside_with() {
        RelPlan::Insert {
            returning, output, ..
        }
        | RelPlan::Update {
            returning, output, ..
        }
        | RelPlan::Delete {
            returning, output, ..
        }
        | RelPlan::Merge {
            returning, output, ..
        } => (returning, output),
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. }
        | RelPlan::WithScope { .. }
        | RelPlan::Explain { .. } => return None,
    };
    let items = match (returning, output) {
        (Some(returning), _) => &returning.items,
        (None, Some(output)) if output.into_target.is_none() => &output.items,
        (None, Some(_) | None) => return None,
    };
    items
        .iter()
        .filter_map(|item| match item {
            ir::ReturningItem::Expr { output, .. } => Some(*output),
            // Each column a star it lists whole yields has an item before it.
            ir::ReturningItem::Star(star) => (!star.complete).then_some(None),
        })
        .collect()
}

/// The variables the assignments of `plan`, an `UPDATE` or a `MERGE`, set.
pub fn assigned_variables(plan: &ir::RelPlan) -> Vec<&ir::plan::AssignedVariable> {
    use ir::RelPlan;
    let assignments: Vec<&ir::Assignment> = match plan {
        RelPlan::Update { assignments, .. } => assignments.iter().collect(),
        RelPlan::Merge { branches, .. } => branches
            .iter()
            .flat_map(|branch| match &branch.action {
                ir::MergeAction::Update { assignments } => assignments.as_slice(),
                ir::MergeAction::UpdateSetStar { .. }
                | ir::MergeAction::UpdateAllByName { .. }
                | ir::MergeAction::Insert { .. }
                | ir::MergeAction::InsertStar { .. }
                | ir::MergeAction::InsertAllByName { .. }
                | ir::MergeAction::Delete
                | ir::MergeAction::DoNothing => &[],
            })
            .collect(),
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::Insert { .. }
        | RelPlan::Delete { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. }
        | RelPlan::WithScope { .. }
        | RelPlan::Explain { .. } => Vec::new(),
    };
    assignments
        .into_iter()
        .flat_map(|assignment| &assignment.variables)
        .collect()
}

/// Whether `plan`, a node of a statement's plan, stands for text the
/// lowering read nothing of: text it could not structure or took for
/// ill-formed, or an opaque one whose reason means findings were lost, not
/// a statement the query path correctly declined.
pub(crate) fn reads_nothing(plan: &ir::RelPlan) -> bool {
    match plan {
        ir::RelPlan::ParseRecovery { .. } | ir::RelPlan::InvalidInput { .. } => true,
        ir::RelPlan::Opaque { reason, .. } => reason.indicates_lost_analysis(),
        ir::RelPlan::Scan { .. }
        | ir::RelPlan::Values { .. }
        | ir::RelPlan::CteRef { .. }
        | ir::RelPlan::ModelRef { .. }
        | ir::RelPlan::Project { .. }
        | ir::RelPlan::Filter { .. }
        | ir::RelPlan::Aggregate { .. }
        | ir::RelPlan::Window { .. }
        | ir::RelPlan::Join { .. }
        | ir::RelPlan::SetOp { .. }
        | ir::RelPlan::Sort { .. }
        | ir::RelPlan::Limit { .. }
        | ir::RelPlan::Insert { .. }
        | ir::RelPlan::Update { .. }
        | ir::RelPlan::Delete { .. }
        | ir::RelPlan::Merge { .. }
        | ir::RelPlan::MultiInsert { .. }
        | ir::RelPlan::CreateAsQuery { .. }
        | ir::RelPlan::CreateTableForm { .. }
        | ir::RelPlan::DerivedTable { .. }
        | ir::RelPlan::TableFunction { .. }
        | ir::RelPlan::Lockstep { .. }
        | ir::RelPlan::Unnest { .. }
        | ir::RelPlan::Pivot { .. }
        | ir::RelPlan::Unpivot { .. }
        | ir::RelPlan::MatchRecognize { .. }
        | ir::RelPlan::ConnectBy { .. }
        | ir::RelPlan::TableSample { .. }
        | ir::RelPlan::WithScope { .. }
        | ir::RelPlan::Explain { .. } => false,
    }
}

/// Whether `plan` or a query in it, at any depth, [`reads_nothing`].
pub(crate) fn holds_unread_query(plan: &ir::RelPlan) -> bool {
    use ir::visitor::{walk_rel_plan, RelPlanVisitor};

    struct Unread(bool);

    impl<'p> RelPlanVisitor<'p> for Unread {
        fn visit_rel_plan(&mut self, plan: &'p ir::RelPlan) {
            self.0 |= reads_nothing(plan);
            walk_rel_plan(self, plan);
        }
    }

    let mut unread = Unread(false);
    unread.visit_rel_plan(plan);
    unread.0
}

/// What a statement does to a relation that its DDL plan does not say
/// ([`change_beside_plan`]).
#[derive(Debug, Clone)]
pub enum ChangeBesidePlan {
    /// It makes the table `target` names: a T-SQL or PostgreSQL
    /// `SELECT … INTO t`, which fails where the table is there; `temporary`
    /// where it is a session's (`#t`, `INTO TEMP t`).
    Makes {
        target: ir::ddl_plan::DdlTarget,
        temporary: bool,
    },
    /// A T-SQL `EXEC sp_rename`.
    Renames(ProcedureRename),
}

/// What T-SQL's `EXEC sp_rename objname, newname [, objtype]` renames, by
/// position or by name: a `COLUMN` renames the column `objname` ends in,
/// no type or `OBJECT` renames the table `objname` names, and any other
/// type renames no table or column. A call by a database's name
/// (`EXEC reports..sp_rename`) renames what is in that database.
#[derive(Debug, Clone)]
pub enum ProcedureRename {
    /// The table `from`, renamed `to`.
    Table {
        from: ir::ddl_plan::DdlTarget,
        to: ir::ddl_plan::DdlTarget,
    },
    /// The column `from` of `table`, renamed `to`.
    Column {
        table: ir::ddl_plan::DdlTarget,
        from: String,
        to: String,
    },
    /// A table or a column of one, each table it may be, renamed where an
    /// argument is not a literal; none is known where `objname` is not.
    /// `newname`: where that argument is a variable, its span.
    Unread {
        tables: Vec<ir::ddl_plan::DdlTarget>,
        newname: Option<lexer::token::Span>,
    },
}

/// What `stmt` does to a relation that its DDL plan does not say
/// ([`ChangeBesidePlan`]); `None` where it does nothing more.
pub fn change_beside_plan(stmt: &ast::AstStmt, sql: &str) -> Option<ChangeBesidePlan> {
    match stmt.run() {
        Some(ast::AstRun::Exec(exec)) => {
            return procedure_rename(exec, sql).map(ChangeBesidePlan::Renames);
        }
        Some(
            ast::AstRun::Text(_)
            | ast::AstRun::Call(_)
            | ast::AstRun::Prepare(_)
            | ast::AstRun::Prepared(_)
            | ast::AstRun::QueryRows(_)
            | ast::AstRun::File(_),
        ) => return None,
        None => {}
    }
    let into = stmt.into_new_table()?;
    Some(ChangeBesidePlan::Makes {
        target: ir::lower_ddl::target_from_name(&into.name, sql)?,
        temporary: into.temp_kind.is_temporary(),
    })
}

/// What `exec` renames, where it is an `EXEC sp_rename` that renames a
/// table or a column ([`ProcedureRename`]).
pub fn procedure_rename(exec: &ast::AstMssqlExec, sql: &str) -> Option<ProcedureRename> {
    use facts::ddl::{CallArgumentFacts, ValueKind};
    let procedure = exec
        .called_base_name_span()
        .and_then(|span| ir::utils::slice_span(sql, span))?;
    if !crate::dialect::normalize_identifier_as(procedure, crate::dialect::NameKind::Routine)
        .eq_ignore_ascii_case("sp_rename")
    {
        return None;
    }
    let args = facts::extract::project_call_arguments(
        exec.args.as_deref().unwrap_or_default(),
        sql,
        documented_routine(sql, exec.called_name_span()),
        &crate::secrets::CommandPasswords::default(),
    );
    let arg = |name: &str, position: u32| {
        args.iter()
            .find(|arg| arg.name.as_deref() == Some(name))
            .or_else(|| {
                args.iter()
                    .find(|arg| arg.name.is_none() && arg.position == position)
            })
    };
    // The value as written: a fact holds it in lower case.
    let literal = |arg: &CallArgumentFacts| match arg.value_kind {
        ValueKind::StringLiteral => exec
            .args
            .as_deref()
            .unwrap_or_default()
            .get(usize::try_from(arg.position).ok()?)
            .and_then(|written| ir::utils::slice_span(sql, written.value.span()))
            .and_then(ir::span_extract::string_literal_value),
        ValueKind::Number | ValueKind::Null | ValueKind::Variable | ValueKind::Other => None,
    };
    // The span of `newname`'s value where a variable writes it.
    let newname = arg("newname", 1)
        .filter(|arg| match arg.value_kind {
            ValueKind::Variable => true,
            ValueKind::StringLiteral | ValueKind::Number | ValueKind::Null | ValueKind::Other => {
                false
            }
        })
        .and_then(|arg| {
            exec.args
                .as_deref()
                .unwrap_or_default()
                .get(usize::try_from(arg.position).ok()?)
        })
        .map(|arg| arg.value.span());
    // An object named by a value not read may be any.
    let Some(object) = arg("objname", 0).map(literal)? else {
        return Some(ProcedureRename::Unread {
            tables: Vec::new(),
            newname,
        });
    };
    let parts = ir::lower::split_dotted_name(&object);
    let new_name = arg("newname", 1).and_then(literal);
    let unread = |tables: Vec<ir::ddl_plan::DdlTarget>| ProcedureRename::Unread { tables, newname };
    // No type renames an object; a type not written as a literal is not
    // known. SQL Server compares the type without trailing spaces.
    let kind = match arg("objtype", 2) {
        None => Some(String::new()),
        Some(kind) => literal(kind).map(|kind| kind.trim_end_matches(' ').to_ascii_lowercase()),
    };
    let called_in = exec
        .called_name_span()
        .and_then(|span| ir::lower_ddl::target_from(span, sql)?.db);
    let table_of = |parts: &[String]| -> Option<ir::ddl_plan::DdlTarget> {
        let (name, qualifiers) = parts.split_last()?;
        let mut qualifiers = qualifiers.iter().rev();
        let schema = qualifiers.next().cloned();
        let db = qualifiers.next().or(called_in.as_ref()).cloned();
        Some(ir::ddl_plan::DdlTarget {
            name: name.clone(),
            schema,
            db,
            span: exec.span,
            scope: ir::ddl_plan::NameScope::Catalog,
        })
    };
    let column_table = parts
        .split_last()
        .and_then(|(column, table)| Some((column.clone(), table_of(table)?)));
    match kind.as_deref() {
        Some("column") => {
            let (column, table) = column_table?;
            Some(match new_name {
                Some(to) => ProcedureRename::Column {
                    table,
                    from: column,
                    to,
                },
                None => unread(vec![table]),
            })
        }
        Some("" | "object") => {
            let table = table_of(&parts)?;
            Some(match new_name {
                Some(to) => ProcedureRename::Table {
                    to: ir::ddl_plan::DdlTarget {
                        name: to,
                        ..table.clone()
                    },
                    from: table,
                },
                None => unread(vec![table]),
            })
        }
        Some(_) => None,
        // Either the table `objname` names or the one its column is of.
        None => {
            let tables: Vec<_> = table_of(&parts)
                .into_iter()
                .chain(column_table.map(|(_, table)| table))
                .collect();
            (!tables.is_empty()).then(|| unread(tables))
        }
    }
}
