// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What runs at a write into a table: the hooks a statement sets, and what a
//! trigger's body assigns of the row it is given.

use crate::{ast, catalog, facts, ir, lexer, IdentKey};

/// What a statement assigns of the row a trigger is given (`NEW`)
/// ([`statement_assigns`]).
pub(super) enum Assigns {
    /// It assigns variables and changes no relation: an assignment (`x :=
    /// v`), MySQL `SET x = v`.
    Only(catalog::RowAssigned),
    /// It may assign variables beside what else it does.
    Beside(catalog::RowAssigned),
}

/// What of the row a trigger is given a target names.
enum RowTarget {
    /// `NEW` itself: every column.
    Row,
    /// `NEW.col`, an element of it, `"NEW".col`.
    Column(IdentKey),
}

/// What of the row a trigger is given the target written at `span` names,
/// `sql` the script's text; `None` for any other target.
fn row_target(span: lexer::token::Span, sql: &str) -> Option<RowTarget> {
    let written = sql.get(span.start as usize..span.end as usize)?;
    let is_new = |part: &str| {
        IdentKey::new_as(part, ir::normalize::NameKind::Column)
            .as_str()
            .eq_ignore_ascii_case("new")
    };
    let parts = ir::lower_ddl::split_qualified(written.trim_start_matches(':'));
    match parts.as_slice() {
        [record] if is_new(record) => Some(RowTarget::Row),
        [record, column] if is_new(record) => Some(RowTarget::Column(IdentKey::new_as(
            column,
            ir::normalize::NameKind::Column,
        ))),
        [] | [_] | [_, _] | [_, _, _, ..] => None,
    }
}

/// What `stmt` assigns of the row a trigger is given: each column of
/// `NEW` a target names (`NEW.col`, an element of it, `"NEW".col`), and
/// the row where a target is `NEW` itself; `sql` the script's text. The
/// statements that assign are an assignment, MySQL's and the other
/// dialects' `SET`, Snowflake's `LET`, `SELECT … INTO`, `FETCH … INTO`,
/// `EXECUTE … INTO` and `GET DIAGNOSTICS`, and a `CALL` passing a column
/// of the row to a parameter `passes_back` says the routine called may
/// assign, by its position or the name written.
pub(super) fn statement_assigns(
    stmt: &ast::AstStmt,
    sql: &str,
    passes_back: &dyn Fn(usize, Option<lexer::token::Span>) -> bool,
) -> Assigns {
    let mut row = catalog::RowAssigned::default();
    let mut target = |span: lexer::token::Span| match row_target(span, sql) {
        Some(RowTarget::Row) => row.whole = true,
        Some(RowTarget::Column(column)) if !row.columns.contains(&column) => {
            row.columns.push(column)
        }
        Some(RowTarget::Column(_)) | None => {}
    };
    match stmt {
        ast::AstStmt::Assign { name_span, .. } => {
            target(*name_span);
            Assigns::Only(row)
        }
        ast::AstStmt::MysqlSet(set) => {
            match &set.kind {
                ast::AstMysqlSetKind::Assignments(assignments) => {
                    for assignment in assignments {
                        match &assignment.target {
                            ast::AstMysqlSetTarget::System {
                                scope_span: None,
                                name_span,
                            } => target(*name_span),
                            ast::AstMysqlSetTarget::System {
                                scope_span: Some(_),
                                ..
                            }
                            | ast::AstMysqlSetTarget::UserVar { .. }
                            | ast::AstMysqlSetTarget::SystemAtAt { .. } => {}
                        }
                    }
                }
                ast::AstMysqlSetKind::Names(_)
                | ast::AstMysqlSetKind::CharacterSet(_)
                | ast::AstMysqlSetKind::Password(_)
                | ast::AstMysqlSetKind::Role(_)
                | ast::AstMysqlSetKind::DefaultRole(_)
                | ast::AstMysqlSetKind::Transaction(_) => {}
            }
            Assigns::Only(row)
        }
        ast::AstStmt::Select(select) => {
            match select.into_target.as_deref() {
                Some(ast::AstSelectIntoTarget::ScriptingVars { vars, .. }) => {
                    for var in vars {
                        target(*var);
                    }
                }
                Some(
                    ast::AstSelectIntoTarget::NewTable(_) | ast::AstSelectIntoTarget::OutFile(_),
                )
                | None => {}
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::FetchCursor { into_targets, .. } => {
            for into in into_targets {
                target(into.span);
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::ExecuteImmediate { into_vars, .. } => {
            for into in into_vars {
                target(*into);
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::GetDiagnostics { targets, .. } => {
            for into in targets {
                target(*into);
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::SetVariable { variable_names, .. } => {
            for name in variable_names {
                target(name.span);
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::Let { name, .. } => {
            target(name.span);
            Assigns::Beside(row)
        }
        // A routine called assigns an argument passed to an `OUT` or
        // `INOUT` parameter; an argument list not read, none.
        ast::AstStmt::Call { args, .. } => {
            for (position, arg) in args.as_deref().unwrap_or_default().iter().enumerate() {
                if let ast::AstExpr::Ident { column_ref, .. } = &arg.value {
                    let span = lexer::token::Span {
                        start: column_ref
                            .qualifier
                            .as_ref()
                            .map_or(column_ref.name.span.start, |record| record.span.start),
                        end: column_ref.name.span.end,
                    };
                    if row_target(span, sql).is_some()
                        && passes_back(position, arg.name.as_ref().map(|name| name.span))
                    {
                        target(span);
                    }
                }
            }
            Assigns::Beside(row)
        }
        // Assign no variable.
        ast::AstStmt::SetSelect(_)
        | ast::AstStmt::ValuesQuery(_)
        | ast::AstStmt::PipeQuery(_)
        | ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::SqlcmdCommand { .. }
        | ast::AstStmt::Reconfigure { .. }
        | ast::AstStmt::MssqlServerCommand { .. }
        | ast::AstStmt::MssqlExec(_)
        | ast::AstStmt::MssqlExecuteAs(_)
        | ast::AstStmt::MssqlRevert { .. }
        | ast::AstStmt::MssqlAuditDdl(_)
        | ast::AstStmt::MssqlEventDdl(_)
        | ast::AstStmt::MssqlSecurityObjectDdl(_)
        | ast::AstStmt::MssqlTryCatch(_)
        | ast::AstStmt::MssqlIf(_)
        | ast::AstStmt::MssqlWhile(_)
        | ast::AstStmt::MssqlPrint(_)
        | ast::AstStmt::MssqlThrow(_)
        | ast::AstStmt::MssqlRaiserror(_)
        | ast::AstStmt::MssqlSetOption(_)
        | ast::AstStmt::MysqlUnlockTables(_)
        | ast::AstStmt::MssqlWaitfor(_)
        | ast::AstStmt::MssqlReceive(_)
        | ast::AstStmt::MssqlGoto(_)
        | ast::AstStmt::MssqlLabel(_)
        | ast::AstStmt::CreateMssqlTrigger(_)
        | ast::AstStmt::DropMssqlTrigger(_)
        | ast::AstStmt::MssqlTriggerState(_)
        | ast::AstStmt::Savepoint(_)
        | ast::AstStmt::MssqlBulkInsert(_)
        | ast::AstStmt::MssqlCreateExternalModel(_)
        | ast::AstStmt::MssqlCreateExternalDataSource(_)
        | ast::AstStmt::MssqlAlterExternalDataSource(_)
        | ast::AstStmt::CreateForeignServer(_)
        | ast::AstStmt::AlterForeignServer(_)
        | ast::AstStmt::MssqlAlterServerConfiguration(_)
        | ast::AstStmt::CreateUserMapping(_)
        | ast::AstStmt::AlterUserMapping(_)
        | ast::AstStmt::DropUserMapping(_)
        | ast::AstStmt::CreateForeignTable(_)
        | ast::AstStmt::ImportForeignSchema(_)
        | ast::AstStmt::MssqlAlterExternalModel(_)
        | ast::AstStmt::MssqlDropExternalModel(_)
        | ast::AstStmt::MssqlCreateVectorIndex(_)
        | ast::AstStmt::ClauseFragment { .. }
        | ast::AstStmt::CreateTable(_)
        | ast::AstStmt::CreateView(_)
        | ast::AstStmt::CreateDynamicTable(_)
        | ast::AstStmt::CreateTask(_)
        | ast::AstStmt::CreateStage(_)
        | ast::AstStmt::CreateRowAccessPolicy(_)
        | ast::AstStmt::CreateMaskingPolicy(_)
        | ast::AstStmt::CreateNetworkPolicy(_)
        | ast::AstStmt::CreateSessionPolicy(_)
        | ast::AstStmt::CreateAuthenticationPolicy(_)
        | ast::AstStmt::CreateApiIntegration(_)
        | ast::AstStmt::CreateNotificationIntegration(_)
        | ast::AstStmt::CreatePasswordPolicy(_)
        | ast::AstStmt::CreateAggregationPolicy(_)
        | ast::AstStmt::CreateProjectionPolicy(_)
        | ast::AstStmt::CreateStorageIntegration(_)
        | ast::AstStmt::AlterRowAccessPolicy(_)
        | ast::AstStmt::AlterMaskingPolicy(_)
        | ast::AstStmt::AlterNetworkPolicy(_)
        | ast::AstStmt::AlterSessionPolicy(_)
        | ast::AstStmt::AlterSession(_)
        | ast::AstStmt::AlterAuthenticationPolicy(_)
        | ast::AstStmt::AlterUser(_)
        | ast::AstStmt::AlterAccount(_)
        | ast::AstStmt::AlterApiIntegration(_)
        | ast::AstStmt::AlterNotificationIntegration(_)
        | ast::AstStmt::CreateShare(_)
        | ast::AstStmt::AlterShare(_)
        | ast::AstStmt::CreateDatashare(_)
        | ast::AstStmt::AlterDatashare(_)
        | ast::AstStmt::CreateSecurityIntegration(_)
        | ast::AstStmt::AlterSecurityIntegration(_)
        | ast::AstStmt::CreateCatalogIntegration(_)
        | ast::AstStmt::AlterCatalogIntegration(_)
        | ast::AstStmt::CreateMcpServer(_)
        | ast::AstStmt::CreateExternalMcpServer(_)
        | ast::AstStmt::AlterReplicationGroup(_)
        | ast::AstStmt::AlterFailoverGroup(_)
        | ast::AstStmt::AlterPasswordPolicy(_)
        | ast::AstStmt::AlterAggregationPolicy(_)
        | ast::AstStmt::AlterProjectionPolicy(_)
        | ast::AstStmt::AlterStorageIntegration(_)
        | ast::AstStmt::AlterTable(_)
        | ast::AstStmt::AlterView(_)
        | ast::AstStmt::AlterMaterializedView(_)
        | ast::AstStmt::AlterDynamicTable(_)
        | ast::AstStmt::AlterFunction(_)
        | ast::AstStmt::AlterProcedure(_)
        | ast::AstStmt::AlterStage(_)
        | ast::AstStmt::AlterTask(_)
        | ast::AstStmt::Show(_)
        | ast::AstStmt::Describe(_)
        | ast::AstStmt::Use(_)
        | ast::AstStmt::Truncate(_)
        | ast::AstStmt::Drop(_)
        | ast::AstStmt::DropRowAccessPolicy(_)
        | ast::AstStmt::DropAllRowAccessPolicies(_)
        | ast::AstStmt::DropMaskingPolicy(_)
        | ast::AstStmt::DropNetworkPolicy(_)
        | ast::AstStmt::DropSessionPolicy(_)
        | ast::AstStmt::DropAuthenticationPolicy(_)
        | ast::AstStmt::DropApiIntegration(_)
        | ast::AstStmt::DropNotificationIntegration(_)
        | ast::AstStmt::DropPasswordPolicy(_)
        | ast::AstStmt::DropAggregationPolicy(_)
        | ast::AstStmt::DropProjectionPolicy(_)
        | ast::AstStmt::DropStorageIntegration(_)
        | ast::AstStmt::DropTask(_)
        | ast::AstStmt::CreateWarehouse(_)
        | ast::AstStmt::AlterWarehouse(_)
        | ast::AstStmt::DropWarehouse(_)
        | ast::AstStmt::CreatePipe(_)
        | ast::AstStmt::AlterPipe(_)
        | ast::AstStmt::DropPipe(_)
        | ast::AstStmt::CreateTag(_)
        | ast::AstStmt::AlterTag(_)
        | ast::AstStmt::UndropTag(_)
        | ast::AstStmt::CreateFileFormat(_)
        | ast::AstStmt::AlterFileFormat(_)
        | ast::AstStmt::CreateSecret(_)
        | ast::AstStmt::AlterSecret(_)
        | ast::AstStmt::CreateNetworkRule(_)
        | ast::AstStmt::AlterNetworkRule(_)
        | ast::AstStmt::CreateResourceMonitor(_)
        | ast::AstStmt::AlterResourceMonitor(_)
        | ast::AstStmt::CreateComputePool(_)
        | ast::AstStmt::AlterComputePool(_)
        | ast::AstStmt::CreateGitRepository(_)
        | ast::AstStmt::AlterGitRepository(_)
        | ast::AstStmt::CreateImageRepository(_)
        | ast::AstStmt::AlterImageRepository(_)
        | ast::AstStmt::CreateStreamlit(_)
        | ast::AstStmt::AlterStreamlit(_)
        | ast::AstStmt::CreateService(_)
        | ast::AstStmt::AlterService(_)
        | ast::AstStmt::CreateNotebook(_)
        | ast::AstStmt::CreateSnapshot(_)
        | ast::AstStmt::AlterSnapshot(_)
        | ast::AstStmt::CreateContact(_)
        | ast::AstStmt::AlterContact(_)
        | ast::AstStmt::AlterNotebook(_)
        | ast::AstStmt::CreateSemanticView(_)
        | ast::AstStmt::AlterSemanticView(_)
        | ast::AstStmt::CreateCortexSearchService(_)
        | ast::AstStmt::AlterCortexSearchService(_)
        | ast::AstStmt::CreateApplication(_)
        | ast::AstStmt::AlterApplication(_)
        | ast::AstStmt::CreateApplicationPackage(_)
        | ast::AstStmt::AlterApplicationPackage(_)
        | ast::AstStmt::CreateListing(_)
        | ast::AstStmt::AlterListing(_)
        | ast::AstStmt::CreateManagedAccount(_)
        | ast::AstStmt::CreateAccount(_)
        | ast::AstStmt::StageFileCommand(_)
        | ast::AstStmt::CreateAlert(_)
        | ast::AstStmt::AlterAlert(_)
        | ast::AstStmt::CreateJoinPolicy(_)
        | ast::AstStmt::AlterJoinPolicy(_)
        | ast::AstStmt::DropJoinPolicy(_)
        | ast::AstStmt::CreateDataMetricFunction(_)
        | ast::AstStmt::CreateReplicationFailoverGroup(_)
        | ast::AstStmt::CreateExternalAccessIntegration(_)
        | ast::AstStmt::AlterExternalAccessIntegration(_)
        | ast::AstStmt::DropExternalAccessIntegration(_)
        | ast::AstStmt::CreateStream(_)
        | ast::AstStmt::AlterStream(_)
        | ast::AstStmt::DropStream(_)
        | ast::AstStmt::CreateDatabase(_)
        | ast::AstStmt::AlterDatabase(_)
        | ast::AstStmt::DropDatabase(_)
        | ast::AstStmt::UndropDatabase(_)
        | ast::AstStmt::CreateSchema(_)
        | ast::AstStmt::AlterSchema(_)
        | ast::AstStmt::DropSchema(_)
        | ast::AstStmt::UndropSchema(_)
        | ast::AstStmt::UndropTable(_)
        | ast::AstStmt::UndropType(_)
        | ast::AstStmt::Insert(_)
        | ast::AstStmt::ReplaceInto(_)
        | ast::AstStmt::MultiInsert(_)
        | ast::AstStmt::Update(_)
        | ast::AstStmt::Delete(_)
        | ast::AstStmt::Merge(_)
        | ast::AstStmt::Explain(_)
        | ast::AstStmt::PsqlGexec(_)
        | ast::AstStmt::MysqlDo(_)
        | ast::AstStmt::ExecuteTask(_)
        | ast::AstStmt::MysqlCreateLoadableFunction(_)
        | ast::AstStmt::MysqlAdmin(_)
        | ast::AstStmt::CreateIndex(_)
        | ast::AstStmt::CreateSynonym(_)
        | ast::AstStmt::CommentOn(_)
        | ast::AstStmt::DoBlock(_)
        | ast::AstStmt::Perform(_)
        | ast::AstStmt::Vacuum(_)
        | ast::AstStmt::AnalyzeStmt(_)
        | ast::AstStmt::UpdateStatistics(_)
        | ast::AstStmt::CreateStatistics(_)
        | ast::AstStmt::DropStatistics(_)
        | ast::AstStmt::AlterStatistics(_)
        | ast::AstStmt::CreateType(_)
        | ast::AstStmt::AlterType(_)
        | ast::AstStmt::CreateExtension(_)
        | ast::AstStmt::CreateSequence(_)
        | ast::AstStmt::AlterSequence(_)
        | ast::AstStmt::CreatePgTrigger(_)
        | ast::AstStmt::PgCreateEventTrigger(_)
        | ast::AstStmt::AlterPgTrigger(_)
        | ast::AstStmt::DropPgTrigger(_)
        | ast::AstStmt::CreateDomain(_)
        | ast::AstStmt::AlterDomain(_)
        | ast::AstStmt::DropDomain(_)
        | ast::AstStmt::CreatePgPolicy(_)
        | ast::AstStmt::AlterPgPolicy(_)
        | ast::AstStmt::DropPgPolicy(_)
        | ast::AstStmt::AlterIndex(_)
        | ast::AstStmt::Reindex(_)
        | ast::AstStmt::PgPrepare(_)
        | ast::AstStmt::PgExecute(_)
        | ast::AstStmt::PgDeallocate(_)
        | ast::AstStmt::PgCopy(_)
        | ast::AstStmt::Refresh(_)
        | ast::AstStmt::PgListen(_)
        | ast::AstStmt::PgNotify(_)
        | ast::AstStmt::PgUnlisten(_)
        | ast::AstStmt::PgLockTable(_)
        | ast::AstStmt::PgCreateRule(_)
        | ast::AstStmt::MssqlCreateRule(_)
        | ast::AstStmt::PgCreateAggregate(_)
        | ast::AstStmt::PgCreateOperator(_)
        | ast::AstStmt::PgAlterSystem(_)
        | ast::AstStmt::PgAlterTablespace(_)
        | ast::AstStmt::PgDropOwned(_)
        | ast::AstStmt::PgReassignOwned(_)
        | ast::AstStmt::PgDiscard(_)
        | ast::AstStmt::PgCluster(_)
        | ast::AstStmt::PgPublication(_)
        | ast::AstStmt::PgSubscription(_)
        | ast::AstStmt::CreatePrincipal(_)
        | ast::AstStmt::AlterPrincipal(_)
        | ast::AstStmt::DropPrincipal(_)
        | ast::AstStmt::PgDropExtension(_)
        | ast::AstStmt::PgAlterExtension(_)
        | ast::AstStmt::PgAlterRule(_)
        | ast::AstStmt::PgDropRule(_)
        | ast::AstStmt::PgAlterTableTriggerState(_)
        | ast::AstStmt::PgSet(_)
        | ast::AstStmt::PgDropSequence(_)
        | ast::AstStmt::PgDropType(_)
        | ast::AstStmt::PgDropIndex(_)
        | ast::AstStmt::PgCreateTablespace(_)
        | ast::AstStmt::PgDropTablespace(_)
        | ast::AstStmt::DbxCommand(_)
        | ast::AstStmt::BqExportData(_)
        | ast::AstStmt::BqLoadData(_)
        | ast::AstStmt::MysqlLoadData(_)
        | ast::AstStmt::MysqlRenameTable(_)
        | ast::AstStmt::CreateEvent(_)
        | ast::AstStmt::AlterEvent(_)
        | ast::AstStmt::CreateMysqlTrigger(_)
        | ast::AstStmt::BqAssert(_)
        | ast::AstStmt::BqCreateSnapshotTable(_)
        | ast::AstStmt::BqDropSnapshotTable(_)
        | ast::AstStmt::BqCreateSearchIndex(_)
        | ast::AstStmt::BqDropSearchIndex(_)
        | ast::AstStmt::BqCreateVectorIndex(_)
        | ast::AstStmt::BqDropVectorIndex(_)
        | ast::AstStmt::BqAlterVectorIndex(_)
        | ast::AstStmt::BqCreateModel(_)
        | ast::AstStmt::BqAlterModel(_)
        | ast::AstStmt::BqExportModel(_)
        | ast::AstStmt::BqDropModel(_)
        | ast::AstStmt::Optimize(_)
        | ast::AstStmt::DescribeHistory(_)
        | ast::AstStmt::Restore(_)
        | ast::AstStmt::MssqlBackup(_)
        | ast::AstStmt::MssqlRestore(_)
        | ast::AstStmt::MssqlDbcc(_)
        | ast::AstStmt::MssqlKeyManagement(_)
        | ast::AstStmt::MssqlSecurityPolicy(_)
        | ast::AstStmt::MssqlKeyBackup(_)
        | ast::AstStmt::MssqlAssembly(_)
        | ast::AstStmt::MssqlAddSignature(_)
        | ast::AstStmt::MssqlSetuser(_)
        | ast::AstStmt::MssqlAlterServiceMasterKey(_)
        | ast::AstStmt::PgAlterDefaultPrivileges(_)
        | ast::AstStmt::CacheTable(_)
        | ast::AstStmt::UncacheTable(_)
        | ast::AstStmt::RepairTable(_)
        | ast::AstStmt::CreateCatalog(_)
        | ast::AstStmt::AlterCatalog(_)
        | ast::AstStmt::DropCatalog(_)
        | ast::AstStmt::CreateVolume(_)
        | ast::AstStmt::AlterVolume(_)
        | ast::AstStmt::DropVolume(_)
        | ast::AstStmt::CreateExternalLocation(_)
        | ast::AstStmt::AlterExternalLocation(_)
        | ast::AstStmt::DropExternalLocation(_)
        | ast::AstStmt::CreateStorageCredential(_)
        | ast::AstStmt::AlterStorageCredential(_)
        | ast::AstStmt::DropStorageCredential(_)
        | ast::AstStmt::CreateConnection(_)
        | ast::AstStmt::AlterConnection(_)
        | ast::AstStmt::DropConnection(_)
        | ast::AstStmt::CreateFlow(_)
        | ast::AstStmt::CreateExternalTable(_)
        | ast::AstStmt::CreateExternalSchema(_)
        | ast::AstStmt::PipeChain { .. }
        | ast::AstStmt::Block(_)
        | ast::AstStmt::If(_)
        | ast::AstStmt::CaseStmt(_)
        | ast::AstStmt::Declare { .. }
        | ast::AstStmt::DeclareTable { .. }
        | ast::AstStmt::DeclareCursor { .. }
        | ast::AstStmt::LetCursor { .. }
        | ast::AstStmt::Return { .. }
        | ast::AstStmt::Raise { .. }
        | ast::AstStmt::Signal { .. }
        | ast::AstStmt::Resignal { .. }
        | ast::AstStmt::DeclareCondition { .. }
        | ast::AstStmt::DeclareHandler(_)
        | ast::AstStmt::For(_)
        | ast::AstStmt::ForEach(_)
        | ast::AstStmt::While(_)
        | ast::AstStmt::Repeat(_)
        | ast::AstStmt::Loop(_)
        | ast::AstStmt::Async { .. }
        | ast::AstStmt::Await { .. }
        | ast::AstStmt::Cancel { .. }
        | ast::AstStmt::Break { .. }
        | ast::AstStmt::Continue { .. }
        | ast::AstStmt::Null { .. }
        | ast::AstStmt::OpenCursor { .. }
        | ast::AstStmt::CloseCursor { .. }
        | ast::AstStmt::CreateProcedure(_)
        | ast::AstStmt::CreateFunction(_)
        | ast::AstStmt::CreateTableFunction(_)
        | ast::AstStmt::ExecuteImmediateFrom(_)
        | ast::AstStmt::CreateExternalFunction(_)
        | ast::AstStmt::BeginTransaction { .. }
        | ast::AstStmt::Commit { .. }
        | ast::AstStmt::Rollback { .. }
        | ast::AstStmt::CopyIntoTable { .. }
        | ast::AstStmt::CopyIntoLocation { .. }
        | ast::AstStmt::Unload { .. }
        | ast::AstStmt::RedshiftCopy { .. }
        | ast::AstStmt::JinjaPlaceholder { .. }
        | ast::AstStmt::JinjaConditionalStmt(_)
        | ast::AstStmt::Grant(_)
        | ast::AstStmt::Revoke(_)
        | ast::AstStmt::Deny(_)
        | ast::AstStmt::AlterAuthorization(_)
        | ast::AstStmt::Error { .. } => Assigns::Beside(row),
    }
}

/// The writes the PostgreSQL trigger `trigger`, a statement of `sql`,
/// runs at, and, of an update, the columns one of which it assigns
/// (`UPDATE OF a, b`; any update where none is listed).
pub(crate) fn pg_trigger_events(
    trigger: &ast::AstCreatePgTrigger,
    sql: &str,
) -> (catalog::WriteEvents, Vec<IdentKey>) {
    use catalog::WriteEvents;
    let events = trigger
        .events
        .iter()
        .fold(WriteEvents::NONE, |events, event| {
            events.union(match event.kind {
                ast::PgTriggerEventKind::Insert => WriteEvents::INSERT,
                ast::PgTriggerEventKind::Update { .. } => WriteEvents::UPDATE,
                ast::PgTriggerEventKind::Delete => WriteEvents::DELETE,
                ast::PgTriggerEventKind::Truncate => WriteEvents::TRUNCATE,
            })
        });
    let update_of = trigger
        .events
        .iter()
        .flat_map(|event| match &event.kind {
            ast::PgTriggerEventKind::Update { columns } => columns.as_slice(),
            ast::PgTriggerEventKind::Insert
            | ast::PgTriggerEventKind::Delete
            | ast::PgTriggerEventKind::Truncate => &[],
        })
        .filter_map(|span| ir::utils::slice_span(sql, *span))
        .map(|column| IdentKey::new_as(column, ir::normalize::NameKind::Column))
        .collect();
    (events, update_of)
}

/// The writes the MySQL trigger `trigger` runs at.
pub(crate) fn mysql_trigger_events(trigger: &ast::AstCreateMysqlTrigger) -> catalog::WriteEvents {
    match trigger.event {
        ast::TriggerEvent::Insert => catalog::WriteEvents::INSERT,
        ast::TriggerEvent::Update => catalog::WriteEvents::UPDATE,
        ast::TriggerEvent::Delete => catalog::WriteEvents::DELETE,
    }
}

/// The writes the T-SQL trigger `trigger` on a table or a view runs at; a
/// database's or the server's runs at none.
pub(crate) fn mssql_trigger_events(trigger: &ast::AstCreateMssqlTrigger) -> catalog::WriteEvents {
    use catalog::WriteEvents;
    trigger
        .events
        .iter()
        .fold(WriteEvents::NONE, |events, event| {
            events.union(match event {
                ast::MssqlTriggerEvent::Insert => WriteEvents::INSERT,
                ast::MssqlTriggerEvent::Update => WriteEvents::UPDATE,
                ast::MssqlTriggerEvent::Delete => WriteEvents::DELETE,
                ast::MssqlTriggerEvent::Named(_) => WriteEvents::NONE,
            })
        })
}

/// Whether the PostgreSQL trigger `trigger` runs for each row, and whether
/// it runs before each row, where an assignment to the row it is given
/// writes the row (`BEFORE … FOR EACH ROW`).
pub(crate) fn pg_trigger_rows(trigger: &ast::AstCreatePgTrigger) -> (bool, bool) {
    let per_row = match trigger.for_each {
        Some(ast::PgForEachMode::Row) => true,
        Some(ast::PgForEachMode::Statement) | None => false,
    };
    let before = match trigger.timing {
        ast::PgTriggerTiming::Before => true,
        ast::PgTriggerTiming::After | ast::PgTriggerTiming::InsteadOf => false,
    };
    (per_row, per_row && before)
}

/// When the PostgreSQL trigger `trigger` runs against its statement.
pub(crate) fn pg_trigger_timing(trigger: &ast::AstCreatePgTrigger) -> catalog::HookTiming {
    match trigger.timing {
        ast::PgTriggerTiming::Before => catalog::HookTiming::Before,
        ast::PgTriggerTiming::After => catalog::HookTiming::After,
        ast::PgTriggerTiming::InsteadOf => catalog::HookTiming::InsteadOf,
    }
}

/// When the MySQL trigger `trigger` runs against its statement.
pub(crate) fn mysql_trigger_timing(trigger: &ast::AstCreateMysqlTrigger) -> catalog::HookTiming {
    match trigger.timing {
        ast::TriggerTiming::Before => catalog::HookTiming::Before,
        ast::TriggerTiming::After => catalog::HookTiming::After,
    }
}

/// Whether the MySQL trigger `trigger` runs for each row (always), and
/// whether before each row, where an assignment to `NEW` writes the row.
pub(crate) fn mysql_trigger_rows(trigger: &ast::AstCreateMysqlTrigger) -> (bool, bool) {
    let before = match trigger.timing {
        ast::TriggerTiming::Before => true,
        ast::TriggerTiming::After => false,
    };
    (true, before)
}

/// What a statement does to the tables whose rows are rows of another, each
/// table named as written ([`table_links`]).
#[derive(Debug, Clone)]
pub(crate) enum LinkRead {
    /// `child`'s rows become rows of `parent`: a partition of it where
    /// `partition`, else a child that inherits it.
    Links {
        child: facts::reasoning::TableIdentity,
        parent: facts::reasoning::TableIdentity,
        partition: bool,
    },
    /// `child`'s rows stop being rows of `parent`.
    Unlinks {
        child: facts::reasoning::TableIdentity,
        parent: facts::reasoning::TableIdentity,
    },
}

/// What `stmt`, a statement of `sql`, does to the tables whose rows are
/// rows of another: `CREATE TABLE … PARTITION OF | INHERITS`, `ALTER TABLE
/// … ATTACH | DETACH PARTITION`, `[NO] INHERIT`. A table whose name is not
/// read is linked to none.
pub(crate) fn table_links(stmt: &ast::AstStmt, sql: &str) -> Vec<LinkRead> {
    let table = |span| {
        ir::lower_ddl::target_from(span, sql).map(|target| {
            facts::reasoning::TableIdentity::from_components(
                target.db.as_deref(),
                target.schema.as_deref(),
                &target.name,
            )
        })
    };
    let mut out = Vec::new();
    if let ast::AstStmt::CreateTable(create) = stmt {
        let Some(child) = table(create.name.span) else {
            return out;
        };
        for (parents, partition) in [
            (create.partition_of.as_slice(), true),
            (create.inherits.as_slice(), false),
        ] {
            for parent in parents.iter().filter_map(|parent| table(parent.span)) {
                out.push(LinkRead::Links {
                    child: child.clone(),
                    parent,
                    partition,
                });
            }
        }
    } else if let ast::AstStmt::AlterTable(alter) = stmt {
        let Some(altered) = table(alter.name.span) else {
            return out;
        };
        for action in &alter.actions {
            let (kind, other) = match &action.kind {
                // `ATTACH PARTITION p`: `p`'s rows become rows of the
                // altered table; `DETACH` ends that.
                ast::AstAlterTableActionKind::AttachPartition { partition, .. } => {
                    if let Some(child) = table(partition.span) {
                        out.push(LinkRead::Links {
                            child,
                            parent: altered.clone(),
                            partition: true,
                        });
                    }
                    continue;
                }
                ast::AstAlterTableActionKind::DetachPartition { partition, .. } => {
                    if let Some(child) = table(partition.span) {
                        out.push(LinkRead::Unlinks {
                            child,
                            parent: altered.clone(),
                        });
                    }
                    continue;
                }
                ast::AstAlterTableActionKind::NamedAction {
                    kind,
                    name_span: Some(parent),
                    ..
                } => (kind, *parent),
                ast::AstAlterTableActionKind::NamedAction {
                    name_span: None, ..
                }
                | ast::AstAlterTableActionKind::RenameTo { .. }
                | ast::AstAlterTableActionKind::RenameColumn { .. }
                | ast::AstAlterTableActionKind::ChangeColumn { .. }
                | ast::AstAlterTableActionKind::SwapWith { .. }
                | ast::AstAlterTableActionKind::AddColumn { .. }
                | ast::AstAlterTableActionKind::DropColumn { .. }
                | ast::AstAlterTableActionKind::AlterColumn { .. }
                | ast::AstAlterTableActionKind::AlterColumnList { .. }
                | ast::AstAlterTableActionKind::AddConstraint { .. }
                | ast::AstAlterTableActionKind::DropConstraint { .. }
                | ast::AstAlterTableActionKind::ClusterBy { .. }
                | ast::AstAlterTableActionKind::DropClusteringKey { .. }
                | ast::AstAlterTableActionKind::SuspendRecluster { .. }
                | ast::AstAlterTableActionKind::ResumeRecluster { .. }
                | ast::AstAlterTableActionKind::Set { .. }
                | ast::AstAlterTableActionKind::Unset { .. }
                | ast::AstAlterTableActionKind::AddRowAccessPolicy(_)
                | ast::AstAlterTableActionKind::DropRowAccessPolicy { .. }
                | ast::AstAlterTableActionKind::DropAllRowAccessPolicies { .. }
                | ast::AstAlterTableActionKind::SetRowFilter { .. }
                | ast::AstAlterTableActionKind::DropRowFilter { .. }
                | ast::AstAlterTableActionKind::SetAggregationPolicy { .. }
                | ast::AstAlterTableActionKind::UnsetAggregationPolicy { .. }
                | ast::AstAlterTableActionKind::SetJoinPolicy { .. }
                | ast::AstAlterTableActionKind::UnsetJoinPolicy { .. }
                | ast::AstAlterTableActionKind::SetColumnMaskingPolicy { .. }
                | ast::AstAlterTableActionKind::UnsetColumnMaskingPolicy { .. }
                | ast::AstAlterTableActionKind::SetColumnMask { .. }
                | ast::AstAlterTableActionKind::AddColumnMasked { .. }
                | ast::AstAlterTableActionKind::DropColumnMask { .. }
                | ast::AstAlterTableActionKind::SetColumnProjectionPolicy { .. }
                | ast::AstAlterTableActionKind::UnsetColumnProjectionPolicy { .. }
                | ast::AstAlterTableActionKind::SetTag { .. }
                | ast::AstAlterTableActionKind::UnsetTag { .. }
                | ast::AstAlterTableActionKind::SetColumnTag { .. }
                | ast::AstAlterTableActionKind::UnsetColumnTag { .. }
                | ast::AstAlterTableActionKind::AddSearchOptimization { .. }
                | ast::AstAlterTableActionKind::DropSearchOptimization { .. }
                | ast::AstAlterTableActionKind::SetDataMetricSchedule { .. }
                | ast::AstAlterTableActionKind::UnsetDataMetricSchedule { .. }
                | ast::AstAlterTableActionKind::AddDataMetricFunction { .. }
                | ast::AstAlterTableActionKind::DropDataMetricFunction { .. }
                | ast::AstAlterTableActionKind::AddStorageLifecyclePolicy { .. }
                | ast::AstAlterTableActionKind::DropStorageLifecyclePolicy { .. }
                | ast::AstAlterTableActionKind::SetOptions { .. }
                | ast::AstAlterTableActionKind::SetDefaultCollate { .. }
                | ast::AstAlterTableActionKind::DropPrimaryKey { .. }
                | ast::AstAlterTableActionKind::AlterColumnSetOptions { .. }
                | ast::AstAlterTableActionKind::AlterColumnDropNotNull { .. }
                | ast::AstAlterTableActionKind::AlterColumnSetDataType { .. }
                | ast::AstAlterTableActionKind::AlterColumnSetDefault { .. }
                | ast::AstAlterTableActionKind::AlterColumnDropDefault { .. }
                | ast::AstAlterTableActionKind::SetTblProperties { .. }
                | ast::AstAlterTableActionKind::UnsetTblProperties { .. }
                | ast::AstAlterTableActionKind::RowLevelSecurity { .. }
                | ast::AstAlterTableActionKind::OwnerTo { .. }
                | ast::AstAlterTableActionKind::SetSchema { .. }
                | ast::AstAlterTableActionKind::SwitchTo { .. }
                | ast::AstAlterTableActionKind::GovernanceSpan { .. }
                | ast::AstAlterTableActionKind::Unknown { .. } => continue,
            };
            let Some(parent) = table(other) else {
                continue;
            };
            match kind {
                ast::AstNamedTableAction::Inherit => out.push(LinkRead::Links {
                    child: altered.clone(),
                    parent,
                    partition: false,
                }),
                ast::AstNamedTableAction::NoInherit => out.push(LinkRead::Unlinks {
                    child: altered.clone(),
                    parent,
                }),
                ast::AstNamedTableAction::DropConstraint
                | ast::AstNamedTableAction::DropIndex
                | ast::AstNamedTableAction::DropForeignKey
                | ast::AstNamedTableAction::DropCheck
                | ast::AstNamedTableAction::DropPartition
                | ast::AstNamedTableAction::DropPeriod
                | ast::AstNamedTableAction::DropSystemVersioning
                | ast::AstNamedTableAction::DropPrivacyPolicy
                | ast::AstNamedTableAction::AddPrimaryKey
                | ast::AstNamedTableAction::AddUnique
                | ast::AstNamedTableAction::AddCheck
                | ast::AstNamedTableAction::AddIndex
                | ast::AstNamedTableAction::AddPartition
                | ast::AstNamedTableAction::AddPeriod
                | ast::AstNamedTableAction::AddDefault
                | ast::AstNamedTableAction::CheckConstraint
                | ast::AstNamedTableAction::NocheckConstraint
                | ast::AstNamedTableAction::EnableTrigger
                | ast::AstNamedTableAction::DisableTrigger
                | ast::AstNamedTableAction::ChangeTracking
                | ast::AstNamedTableAction::FiletableNamespace
                | ast::AstNamedTableAction::Rebuild
                | ast::AstNamedTableAction::RenameIndex
                | ast::AstNamedTableAction::RenameConstraint
                | ast::AstNamedTableAction::AlterIndex
                | ast::AstNamedTableAction::AlterConstraint
                | ast::AstNamedTableAction::ValidateConstraint
                | ast::AstNamedTableAction::TableOption
                | ast::AstNamedTableAction::ReplicaIdentity
                | ast::AstNamedTableAction::Distribution
                | ast::AstNamedTableAction::PartitionMaintenance
                | ast::AstNamedTableAction::RuleState
                | ast::AstNamedTableAction::SearchOptimization
                | ast::AstNamedTableAction::DropUnique
                | ast::AstNamedTableAction::ResetOptions
                | ast::AstNamedTableAction::RowLevelSecurity
                | ast::AstNamedTableAction::KeysState
                | ast::AstNamedTableAction::DropFeature { .. }
                | ast::AstNamedTableAction::SetLocation
                | ast::AstNamedTableAction::ReplaceColumns
                | ast::AstNamedTableAction::RefreshSchedule
                | ast::AstNamedTableAction::RefreshFiles
                | ast::AstNamedTableAction::AddFiles
                | ast::AstNamedTableAction::RemoveFiles
                | ast::AstNamedTableAction::PredictiveOptimization
                | ast::AstNamedTableAction::AppendFrom => {}
            }
        }
    }
    out
}

/// A write, as the triggers it runs see it ([`RelationReading::fire_triggers`]).
#[derive(Clone, Copy)]
pub(super) struct Triggering<'r> {
    /// The events it raises.
    pub(super) events: catalog::WriteEvents,
    /// The rows it writes; `None` where it only removes rows.
    pub(super) rows: Option<&'r catalog::WrittenRows>,
    /// It writes the table alone, none of its children (`ONLY`).
    pub(super) only: bool,
    /// The columns its update assigns.
    pub(super) updated: &'r catalog::UpdatedColumns,
    /// Its rows are those a child's triggers assigned, written into the
    /// parents whose write ran them: they run only each parent's own
    /// child hook, on up to its parents.
    pub(super) returns: bool,
}

/// How a hook runs at a write ([`catalog::triggers_at`]).
#[derive(Clone, Copy)]
pub(crate) enum HookRun {
    /// Where the write runs it.
    Now,
    /// A child's hook run by its parent's: after the child's triggers,
    /// carrying back to the parent what they assign of each row.
    Returns,
    /// Not run.
    Skipped,
}

impl HookRun {
    /// How `hook`, which runs for each row where `per_row`, runs at a write
    /// raising `events`: one of rows returning from a child where `returns`,
    /// the write of the hook `by` where one is. Rows a parent's write takes
    /// into a child run the child's row triggers, not its statement triggers
    /// or rules (PostgreSQL, "Overview of Trigger Behavior": "A statement
    /// that targets a parent table in an inheritance or partitioning
    /// hierarchy does not cause the statement-level triggers of affected
    /// child tables to be fired; only the parent table's statement-level
    /// triggers are fired. However, row-level triggers of any affected child
    /// tables will be fired."), but for a `TRUNCATE`, which takes the
    /// children with it and runs their `TRUNCATE` triggers, statement-level
    /// as each is (PostgreSQL 16 runs a child's and a partition's `AFTER
    /// TRUNCATE … FOR EACH STATEMENT` trigger at its parent's `TRUNCATE`); a
    /// child's rows, being its parent's, run none of the parent's triggers or
    /// rules ([`catalog::triggers_at`] runs a partitioned table's row
    /// triggers at its partitions' writes).
    pub(crate) fn of(
        returns: bool,
        by: Option<catalog::Hook>,
        hook: catalog::Hook,
        per_row: bool,
        events: catalog::WriteEvents,
    ) -> HookRun {
        match (returns, by, hook) {
            (true, _, catalog::Hook::Child | catalog::Hook::Partition) => HookRun::Now,
            (true, _, catalog::Hook::Trigger | catalog::Hook::Rule | catalog::Hook::Parent) => {
                HookRun::Skipped
            }
            (false, Some(catalog::Hook::Parent), catalog::Hook::Trigger) => {
                match per_row || events.truncate {
                    true => HookRun::Now,
                    false => HookRun::Skipped,
                }
            }
            (false, Some(catalog::Hook::Parent), catalog::Hook::Rule) => HookRun::Skipped,
            (
                false,
                Some(catalog::Hook::Parent),
                catalog::Hook::Child | catalog::Hook::Partition,
            ) => HookRun::Returns,
            (
                false,
                Some(catalog::Hook::Child | catalog::Hook::Partition),
                catalog::Hook::Trigger | catalog::Hook::Rule | catalog::Hook::Parent,
            ) => HookRun::Skipped,
            (
                false,
                None | Some(catalog::Hook::Trigger | catalog::Hook::Rule),
                catalog::Hook::Trigger
                | catalog::Hook::Rule
                | catalog::Hook::Child
                | catalog::Hook::Partition
                | catalog::Hook::Parent,
            )
            | (
                false,
                Some(catalog::Hook::Child | catalog::Hook::Partition),
                catalog::Hook::Child | catalog::Hook::Partition,
            )
            | (false, Some(catalog::Hook::Parent), catalog::Hook::Parent) => HookRun::Now,
        }
    }
}
