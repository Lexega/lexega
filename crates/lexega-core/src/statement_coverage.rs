// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! How each statement counts toward coverage ([`CoverageClass`]), and the
//! pieces of a script not read: spans not parsed and sqlcmd command lines.

use crate::{analyzer, ast, lexer};

/// How a single statement node contributes to the coverage counts
/// (`statements_parsed` / `analyzed` / `skipped`, plus `jinja_blocks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageClass {
    /// A real, recognized statement — counted as analyzed.
    Analyzed,
    /// The statement's kind was recognized but its payload could not be fully
    /// parsed — an `ALTER TABLE` action that fell through to `Unknown`, or a
    /// `GRANT`/`REVOKE` that degraded to an `Unparsed` shape. Still counted as
    /// analyzed (the verb and target are known), but tracked separately and
    /// lowers analysis confidence so silently-dropped payloads are visible.
    Partial,
    /// Parse-coverage loss — the parser could not recognize the statement.
    /// Counted as skipped (lowers analysis confidence).
    Skipped,
    /// A Jinja/template directive, not SQL — counted toward `jinja_blocks`.
    Jinja,
    /// Structural punctuation that is not itself a statement (the BEGIN/END
    /// grouping wrapper, a `GO` batch separator). Not counted at all — its
    /// inner statements are counted on their own.
    Excluded,
}

/// The pieces of `stmt` not parsed, each counted as one statement skipped:
/// the statement itself where [`coverage_class`] says so, else each header
/// of it that did not parse (an `IF` / `ELSEIF`, `WHILE`, `WHEN` or
/// `UNTIL` condition, a simple `CASE`'s operand, a FOR loop's range, cursor
/// or query), whose body is read.
pub fn unparsed_spans(stmt: &ast::AstStmt) -> Vec<lexer::token::Span> {
    if coverage_class(stmt) == CoverageClass::Skipped {
        return vec![stmt.span()];
    }
    let unparsed = |e: &ast::AstExpr| matches!(e, ast::AstExpr::Error { .. }).then(|| e.span());
    if let ast::AstStmt::If(i) = stmt {
        i.branches
            .iter()
            .filter_map(|b| unparsed(&b.condition))
            .collect()
    } else if let ast::AstStmt::CaseStmt(c) = stmt {
        c.operand
            .iter()
            .filter_map(|o| unparsed(o))
            .chain(c.branches.iter().flat_map(|b| {
                std::iter::once(b.condition.as_ref())
                    .chain(&b.more_values)
                    .filter_map(unparsed)
            }))
            .collect()
    } else if let ast::AstStmt::While(w) = stmt {
        unparsed(&w.condition).into_iter().collect()
    } else if let ast::AstStmt::Repeat(r) = stmt {
        unparsed(&r.until_condition).into_iter().collect()
    } else if let ast::AstStmt::For(f) = stmt {
        match &f.iterates {
            ast::AstForIterable::Expr(e) => unparsed(e).into_iter().collect(),
            ast::AstForIterable::Range { .. } | ast::AstForIterable::Query(_) => Vec::new(),
        }
    } else {
        Vec::new()
    }
}

/// What a sqlcmd command line runs that the analysis does not read; `None`
/// for a command that only sets or shows the client's state.
fn sqlcmd_unread(action: &ast::SqlcmdAction) -> Option<analyzer::SqlcmdUnread> {
    use analyzer::SqlcmdUnread;
    use ast::SqlcmdAction as A;
    match action {
        A::Client { .. } => None,
        A::Include { .. } => Some(SqlcmdUnread::IncludedFile),
        A::Connect { .. } => Some(SqlcmdUnread::OtherServer),
        A::OsCommand => Some(SqlcmdUnread::OsCommand),
        A::Edit => Some(SqlcmdUnread::EditedBatch),
        A::ExitQuery { .. } => Some(SqlcmdUnread::ExitQuery),
    }
}

/// The sqlcmd command lines of `stmts` that run what the analysis does not
/// read, by where each starts: what it runs. A report quotes the line as
/// written, a password its `-P` gives masked.
pub(crate) fn unread_sqlcmd_lines(
    stmts: &[&ast::AstStmt],
) -> std::collections::BTreeMap<u32, analyzer::SqlcmdUnread> {
    stmts
        .iter()
        .filter_map(|stmt| {
            let ast::AstStmt::SqlcmdCommand { span, action, .. } = stmt else {
                return None;
            };
            Some((span.start, sqlcmd_unread(action)?))
        })
        .collect()
}

/// Classify a statement node for coverage counting.
///
/// **Closed-enum exhaustive — NO `_ =>` arm.** Every `AstStmt` variant is
/// listed, so adding a new variant breaks this build and forces a deliberate
/// coverage decision. This is the compile-time guarantee that the statement
/// counts can never silently mis-bucket a statement type (the failure mode
/// that let `ClauseFragment`/`GoBatchSeparator` slip through a `matches!`
/// fallthrough). Counts are derived from this single classifier.
pub fn coverage_class(stmt: &ast::AstStmt) -> CoverageClass {
    use ast::AstStmt as S;
    match stmt {
        // ── Structural punctuation — not a statement, not counted ──
        S::Block(_) | S::GoBatchSeparator { .. } => CoverageClass::Excluded,

        // ── A sqlcmd command: the client's state passes; one that runs
        // what the analysis did not read counts as skipped ──
        S::SqlcmdCommand { action, .. } => match sqlcmd_unread(action) {
            Some(_) => CoverageClass::Skipped,
            None => CoverageClass::Excluded,
        },

        // ── Parse-coverage loss — counted as skipped ──
        S::OpaqueContent { .. } | S::Error { .. } | S::ClauseFragment { .. } => {
            CoverageClass::Skipped
        }

        // ── Template directives — counted toward jinja_blocks ──
        S::JinjaPlaceholder { .. } | S::JinjaConditionalStmt(_) => CoverageClass::Jinja,

        // ── Everything else is an analyzed statement. Enumerated in full
        //    (no catch-all) so a new `AstStmt` variant must be classified
        //    here explicitly rather than silently defaulting to analyzed. ──
        S::Select(_)
        | S::Perform(_)
        | S::SetSelect(_)
        | S::ValuesQuery(_)
        | S::PipeQuery(_)
        | S::Insert(_)
        | S::ReplaceInto(_)
        | S::MultiInsert(_)
        | S::Update(_)
        | S::Delete(_)
        | S::Merge(_)
        | S::CreateTable(_)
        | S::CreateView(_)
        | S::CreateDynamicTable(_)
        | S::CreateTask(_)
        | S::CreateStage(_)
        | S::CreateIndex(_)
        | S::CreateSynonym(_)
        | S::MssqlBackup(_)
        | S::MssqlRestore(_)
        | S::MssqlDbcc(_)
        | S::MssqlKeyManagement(_)
        | S::MssqlSecurityPolicy(_)
        | S::MssqlKeyBackup(_)
        | S::MssqlAssembly(_)
        | S::MssqlAddSignature(_)
        | S::MssqlSetuser(_)
        | S::MssqlAlterServiceMasterKey(_)
        | S::PgAlterDefaultPrivileges(_)
        | S::CommentOn(_)
        | S::DoBlock(_)
        | S::Vacuum(_)
        | S::AnalyzeStmt(_)
        | S::UpdateStatistics(_)
        | S::CreateStatistics(_)
        | S::DropStatistics(_)
        | S::AlterStatistics(_)
        | S::Explain(_)
        | S::PsqlGexec(_)
        | S::CreateRowAccessPolicy(_)
        | S::CreateMaskingPolicy(_)
        | S::CreateNetworkPolicy(_)
        | S::CreateSessionPolicy(_)
        | S::CreateAuthenticationPolicy(_)
        | S::CreateApiIntegration(_)
        | S::CreateNotificationIntegration(_)
        | S::CreatePasswordPolicy(_)
        | S::CreateAggregationPolicy(_)
        | S::CreateProjectionPolicy(_)
        | S::CreateJoinPolicy(_)
        | S::CreateStorageIntegration(_)
        | S::CreateExternalAccessIntegration(_)
        | S::AlterRowAccessPolicy(_)
        | S::AlterMaskingPolicy(_)
        | S::AlterNetworkPolicy(_)
        | S::AlterSessionPolicy(_)
        | S::AlterSession(_)
        | S::AlterAuthenticationPolicy(_)
        | S::AlterApiIntegration(_)
        | S::AlterNotificationIntegration(_)
        | S::AlterPasswordPolicy(_)
        | S::AlterAggregationPolicy(_)
        | S::AlterProjectionPolicy(_)
        | S::AlterJoinPolicy(_)
        | S::AlterStorageIntegration(_)
        | S::AlterExternalAccessIntegration(_)
        | S::CreateShare(_)
        | S::AlterShare(_)
        | S::CreateDatashare(_)
        | S::AlterDatashare(_)
        | S::CreateSecurityIntegration(_)
        | S::AlterSecurityIntegration(_)
        | S::CreateCatalogIntegration(_)
        | S::AlterCatalogIntegration(_)
        | S::CreateMcpServer(_)
        | S::CreateExternalMcpServer(_)
        | S::AlterReplicationGroup(_)
        | S::AlterFailoverGroup(_)
        | S::AlterUser(_)
        | S::AlterAccount(_)
        | S::DropRowAccessPolicy(_)
        | S::DropAllRowAccessPolicies(_)
        | S::DropMaskingPolicy(_)
        | S::DropNetworkPolicy(_)
        | S::DropSessionPolicy(_)
        | S::DropAuthenticationPolicy(_)
        | S::DropApiIntegration(_)
        | S::DropNotificationIntegration(_)
        | S::DropPasswordPolicy(_)
        | S::DropAggregationPolicy(_)
        | S::DropProjectionPolicy(_)
        | S::DropJoinPolicy(_)
        | S::DropStorageIntegration(_)
        | S::DropExternalAccessIntegration(_)
        | S::AlterTable(_)
        | S::AlterView(_)
        | S::AlterMaterializedView(_)
        | S::AlterDynamicTable(_)
        | S::AlterFunction(_)
        | S::AlterProcedure(_)
        | S::AlterStage(_)
        | S::AlterTask(_)
        | S::DropTask(_)
        | S::Drop(_)
        | S::Truncate(_)
        | S::CreateWarehouse(_)
        | S::AlterWarehouse(_)
        | S::DropWarehouse(_)
        | S::CreatePipe(_)
        | S::AlterPipe(_)
        | S::DropPipe(_)
        | S::CreateStream(_)
        | S::AlterStream(_)
        | S::DropStream(_)
        | S::CreateDatabase(_)
        | S::AlterDatabase(_)
        | S::DropDatabase(_)
        | S::UndropDatabase(_)
        | S::CreateSchema(_)
        | S::AlterSchema(_)
        | S::DropSchema(_)
        | S::UndropSchema(_)
        | S::UndropTable(_)
        | S::UndropType(_)
        | S::CreateTag(_)
        | S::AlterTag(_)
        | S::UndropTag(_)
        | S::CreateFileFormat(_)
        | S::AlterFileFormat(_)
        | S::CreateSecret(_)
        | S::AlterSecret(_)
        | S::CreateNetworkRule(_)
        | S::AlterNetworkRule(_)
        | S::CreateResourceMonitor(_)
        | S::AlterResourceMonitor(_)
        | S::CreateComputePool(_)
        | S::AlterComputePool(_)
        | S::CreateGitRepository(_)
        | S::CreateExternalFunction(_)
        | S::AlterGitRepository(_)
        | S::CreateImageRepository(_)
        | S::AlterImageRepository(_)
        | S::CreateStreamlit(_)
        | S::AlterStreamlit(_)
        | S::CreateService(_)
        | S::AlterService(_)
        | S::CreateNotebook(_)
        | S::CreateSnapshot(_)
        | S::CreateClassInstance(_)
        | S::AlterSnapshot(_)
        | S::CreateContact(_)
        | S::AlterContact(_)
        | S::AlterNotebook(_)
        | S::CreateSemanticView(_)
        | S::AlterSemanticView(_)
        | S::CreateCortexSearchService(_)
        | S::AlterCortexSearchService(_)
        | S::CreateApplication(_)
        | S::AlterApplication(_)
        | S::CreateApplicationPackage(_)
        | S::AlterApplicationPackage(_)
        | S::CreateListing(_)
        | S::AlterListing(_)
        | S::CreateManagedAccount(_)
        | S::CreateAccount(_)
        | S::StageFileCommand(_)
        | S::CreateAlert(_)
        | S::CreateDataMetricFunction(_)
        | S::CreateReplicationFailoverGroup(_)
        | S::AlterAlert(_)
        | S::Show(_)
        | S::Describe(_)
        | S::Use(_)
        | S::If(_)
        | S::CaseStmt(_)
        | S::For(_)
        | S::ForEach(_)
        | S::While(_)
        | S::Repeat(_)
        | S::Loop(_)
        | S::DeclareHandler(_)
        | S::CreateType(_)
        | S::AlterType(_)
        | S::CreateExtension(_)
        | S::CreateSequence(_)
        | S::AlterSequence(_)
        | S::CreateProcedure(_)
        | S::CreateFunction(_)
        | S::CreateTableFunction(_)
        | S::CreatePgTrigger(_)
        | S::PgCreateEventTrigger(_)
        | S::PgAlterEventTrigger(_)
        | S::AlterPgTrigger(_)
        | S::CreateDomain(_)
        | S::AlterDomain(_)
        | S::DropDomain(_)
        | S::CreatePgPolicy(_)
        | S::AlterPgPolicy(_)
        | S::DropPgPolicy(_)
        | S::AlterIndex(_)
        | S::Reindex(_)
        | S::PgPrepare(_)
        | S::PgExecute(_)
        | S::PgDeallocate(_)
        | S::PgCopy(_)
        | S::Refresh(_)
        | S::PgListen(_)
        | S::PgNotify(_)
        | S::PgUnlisten(_)
        | S::PgLockTable(_)
        | S::PgCreateRule(_)
        | S::MssqlCreateRule(_)
        | S::MysqlDo(_)
        | S::ExecuteTask(_)
        | S::MysqlCreateLoadableFunction(_)
        | S::MysqlAdmin(_)
        | S::PgCreateAggregate(_)
        | S::PgCreateOperator(_)
        | S::PgAlterSystem(_)
        | S::PgAlterTablespace(_)
        | S::PgDropOwned(_)
        | S::PgReassignOwned(_)
        | S::PgDiscard(_)
        | S::PgCluster(_)
        | S::PgPublication(_)
        | S::PgSubscription(_)
        | S::CreatePrincipal(_)
        | S::AlterPrincipal(_)
        | S::DropPrincipal(_)
        | S::PgDropExtension(_)
        | S::PgAlterExtension(_)
        | S::PgAlterRule(_)
        | S::PgDropRule(_)
        | S::PgAlterTableTriggerState(_)
        | S::PgSet(_)
        | S::PgDropSequence(_)
        | S::PgDropType(_)
        | S::PgDropIndex(_)
        | S::PgCreateTablespace(_)
        | S::PgDropTablespace(_)
        | S::DbxCommand(_)
        | S::BqExportData(_)
        | S::BqLoadData(_)
        | S::MysqlLoadData(_)
        | S::MysqlRenameTable(_)
        | S::CreateEvent(_)
        | S::AlterEvent(_)
        | S::CreateMysqlTrigger(_)
        | S::BqAssert(_)
        | S::BqCreateSnapshotTable(_)
        | S::BqDropSnapshotTable(_)
        | S::BqCreateSearchIndex(_)
        | S::BqDropSearchIndex(_)
        | S::BqCreateVectorIndex(_)
        | S::BqDropVectorIndex(_)
        | S::BqAlterVectorIndex(_)
        | S::BqCreateModel(_)
        | S::BqAlterModel(_)
        | S::BqExportModel(_)
        | S::BqDropModel(_)
        | S::CreateExternalTable(_)
        | S::CreateExternalSchema(_)
        | S::Optimize(_)
        | S::DescribeHistory(_)
        | S::Restore(_)
        | S::CacheTable(_)
        | S::UncacheTable(_)
        | S::RepairTable(_)
        | S::CreateCatalog(_)
        | S::AlterCatalog(_)
        | S::DropCatalog(_)
        | S::CreateVolume(_)
        | S::AlterVolume(_)
        | S::DropVolume(_)
        | S::CreateExternalLocation(_)
        | S::AlterExternalLocation(_)
        | S::DropExternalLocation(_)
        | S::CreateStorageCredential(_)
        | S::AlterStorageCredential(_)
        | S::DropStorageCredential(_)
        | S::AlterUserMapping(_)
        | S::DropUserMapping(_)
        | S::CreateUserMapping(_)
        | S::CreateForeignTable(_)
        | S::ImportForeignSchema(_)
        | S::CreateForeignServer(_)
        | S::AlterForeignServer(_)
        | S::MssqlAlterServerConfiguration(_)
        | S::MssqlCreateExternalDataSource(_)
        | S::MssqlAlterExternalDataSource(_)
        | S::CreateConnection(_)
        | S::AlterConnection(_)
        | S::DropConnection(_)
        | S::CreateFlow(_)
        | S::MssqlExec(_)
        | S::MssqlTryCatch(_)
        | S::MssqlIf(_)
        | S::MssqlWhile(_)
        | S::MssqlPrint(_)
        | S::MssqlThrow(_)
        | S::MssqlRaiserror(_)
        | S::MssqlSetOption(_)
        | S::Reconfigure { .. }
        | S::MssqlServerCommand { .. }
        | S::MysqlSet(_)
        | S::MysqlUnlockTables(_)
        | S::MssqlWaitfor(_)
        | S::MssqlReceive(_)
        | S::MssqlGoto(_)
        | S::MssqlLabel(_)
        | S::CreateMssqlTrigger(_)
        | S::DropTrigger(_)
        | S::MssqlTriggerState(_)
        | S::MssqlBulkInsert(_)
        | S::MssqlCreateExternalModel(_)
        | S::MssqlAlterExternalModel(_)
        | S::MssqlDropExternalModel(_)
        | S::MssqlCreateVectorIndex(_)
        | S::Grant(_)
        | S::Revoke(_)
        | S::Deny(_)
        | S::AlterAuthorization(_)
        | S::MssqlExecuteAs(_)
        | S::MssqlRevert { .. }
        | S::MssqlAuditDdl(_)
        | S::MssqlEventDdl(_)
        | S::MssqlSecurityObjectDdl(_)
        | S::SetVariable { .. }
        | S::PipeChain { .. }
        | S::Assign { .. }
        | S::Async { .. }
        | S::Declare { .. }
        | S::DeclareTable { .. }
        | S::DeclareCursor { .. }
        | S::Let { .. }
        | S::LetCursor { .. }
        | S::Return { .. }
        | S::Raise { .. }
        | S::Signal { .. }
        | S::Resignal { .. }
        | S::GetDiagnostics { .. }
        | S::DeclareCondition { .. }
        | S::Break { .. }
        | S::Continue { .. }
        | S::Null { .. }
        | S::OpenCursor { .. }
        | S::FetchCursor { .. }
        | S::CloseCursor { .. }
        | S::Await { .. }
        | S::Cancel { .. }
        | S::ExecuteImmediate { .. }
        | S::ExecuteImmediateFrom(_)
        | S::BeginTransaction { .. }
        | S::Commit { .. }
        | S::Rollback { .. }
        | S::Savepoint(_)
        | S::Call { .. }
        | S::CopyIntoTable { .. }
        | S::CopyIntoLocation { .. }
        | S::Unload { .. }
        | S::RedshiftCopy { .. } => match stmt.unread().is_empty() {
            true => CoverageClass::Analyzed,
            // Its kind was read; text it holds the parser kept as written.
            false => CoverageClass::Partial,
        },
    }
}
