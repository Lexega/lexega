// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The flatten order: every statement a script holds, at any depth, each with
//! the statement holding it, the CTEs around a writing CTE, and the `DECLARE`
//! handlers of a subtree.

use crate::{ast, ir};

/// The canonical statement enumeration for rule evaluation: every top-level
/// statement plus every statement nested at any depth (proc / function / task /
/// trigger / event / DO bodies and all control-flow blocks). EVERY per-family
/// rule evaluator must enumerate via this — a family that iterates
/// `script.stmts` directly silently skips every statement inside a body.
pub fn flat_stmts_for_rules(script: &ast::AstScript) -> Vec<&ast::AstStmt> {
    let mut flat = Vec::with_capacity(script.stmts.len());
    for s in &script.stmts {
        flatten_stmts_for_rules(s, &mut flat);
    }
    flat
}

/// Depth-first walk over an [`ast::AstStmt`] subtree, pushing every
/// reachable statement (the input + every statement nested in a
/// body-bearing scripting / procedural arm, and the statements the value
/// of an assignment, a `DECLARE` default or a `RETURN` holds).
/// Mirrors the recursion pattern in `collect_declare_handlers` but pushes
/// every stmt rather than only `DeclareHandler` leaves.
///
/// The rule evaluators iterate the result so per-statement facts are
/// accumulated and rules are evaluated against inner-body statements.
/// Without this, e.g. `DECLARE c CURSOR FOR <SELECT>` inside a
/// `BEGIN ... END` block would silently fail to surface the cursor's
/// read set (the underlying SELECT only reaches the lowerer through the
/// wrapper's `decls` field, which the top-level `script.stmts`
/// iteration alone does not visit).
///
/// Every body a statement holds ([`ast::AstStmt::bodies`]) is descended;
/// what else holds statements is closed-enum exhaustive: adding a new
/// `AstStmt` variant breaks the compile.
pub fn flatten_stmts_for_rules<'a>(stmt: &'a ast::AstStmt, out: &mut Vec<&'a ast::AstStmt>) {
    let mut tree = Vec::new();
    flatten_statement_tree(stmt, None, &mut tree);
    out.extend(tree.into_iter().map(|(stmt, _)| stmt));
}

/// The writes a `WITH` clause runs: each CTE whose body is an `INSERT`,
/// `UPDATE`, `DELETE` or `MERGE`, flattened as a statement held by
/// `parent`. A CTE that queries is read as part of its statement's query.
fn flatten_writing_ctes<'a>(
    with: Option<&'a ast::AstWithClause>,
    parent: Option<usize>,
    out: &mut Vec<(&'a ast::AstStmt, Option<usize>)>,
) {
    for item in with.into_iter().flat_map(|with| &with.ctes) {
        match item {
            ast::CteItem::Cte(cte) => {
                if matches!(
                    cte.query.as_ref(),
                    ast::AstStmt::Insert(_)
                        | ast::AstStmt::Update(_)
                        | ast::AstStmt::Delete(_)
                        | ast::AstStmt::Merge(_)
                ) {
                    flatten_statement_tree(&cte.query, parent, out);
                }
            }
            // A template block's CTEs are read once it is rendered.
            ast::CteItem::JinjaBlock(_) => {}
        }
    }
}

/// The `WITH` clause a query or a write starts with.
fn with_clause_of(stmt: &ast::AstStmt) -> Option<&ast::AstWithClause> {
    if let ast::AstStmt::Select(s) = stmt {
        s.with_clause.as_deref()
    } else if let ast::AstStmt::Insert(s) = stmt {
        s.with_clause.as_ref()
    } else if let ast::AstStmt::Update(s) = stmt {
        s.with_clause.as_ref()
    } else if let ast::AstStmt::Delete(s) = stmt {
        s.with_clause.as_ref()
    } else if let ast::AstStmt::Merge(s) = stmt {
        s.with_clause.as_ref()
    } else {
        None
    }
}

/// The CTEs a write a CTE holds reads beside its own, and the `WITH` clause
/// of its holder.
pub(crate) struct CtesAround<'a> {
    clause: &'a ast::AstWithClause,
    ctes: Vec<&'a ast::CteItem>,
}

/// For each statement of `tree` ([`flatten_statement_tree`]), the CTEs a
/// write a CTE holds reads beside its own: those before it in its holder's
/// `WITH` clause (every other one of a `RECURSIVE` clause), after what its
/// holder reads. `None` for any other statement.
pub(crate) fn ctes_around<'a>(
    tree: &[(&'a ast::AstStmt, Option<usize>)],
) -> Vec<Option<CtesAround<'a>>> {
    let mut around: Vec<Option<CtesAround<'a>>> = Vec::with_capacity(tree.len());
    for &(stmt, holder) in tree {
        let read = holder.and_then(|holder| {
            let clause = with_clause_of(tree.get(holder)?.0)?;
            let at = clause.ctes.iter().position(|item| match item {
                ast::CteItem::Cte(cte) => std::ptr::eq(cte.query.as_ref(), stmt),
                ast::CteItem::JinjaBlock(_) => false,
            })?;
            let recursive = clause.recursive_span.is_some();
            let mut ctes = around
                .get(holder)
                .and_then(Option::as_ref)
                .map(|outer| outer.ctes.clone())
                .unwrap_or_default();
            ctes.extend(
                clause
                    .ctes
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i < at || (recursive && i != at))
                    .map(|(_, item)| item),
            );
            Some(CtesAround { clause, ctes })
        });
        around.push(read);
    }
    around
}

/// `write` with the CTEs `around` it before its own `WITH` clause's, so a
/// CTE it reads resolves as it does where it runs; `None` where it reads
/// none.
pub(crate) fn with_ctes_around(
    write: &ast::AstStmt,
    around: &CtesAround<'_>,
) -> Option<ast::AstStmt> {
    if around.ctes.is_empty() {
        return None;
    }
    let mut write = write.clone();
    let with = if let ast::AstStmt::Insert(s) = &mut write {
        &mut s.with_clause
    } else if let ast::AstStmt::Update(s) = &mut write {
        &mut s.with_clause
    } else if let ast::AstStmt::Delete(s) = &mut write {
        &mut s.with_clause
    } else if let ast::AstStmt::Merge(s) = &mut write {
        &mut s.with_clause
    } else {
        return None;
    };
    let mut ctes: Vec<ast::CteItem> = around.ctes.iter().map(|&item| item.clone()).collect();
    *with = Some(match with.take() {
        // Its own CTEs come last: a name they define hides an outer one.
        Some(mut own) => {
            ctes.append(&mut own.ctes);
            own.ctes = ctes;
            own
        }
        None => ast::AstWithClause {
            node_id: around.clause.node_id,
            with_span: around.clause.with_span,
            recursive_span: around.clause.recursive_span,
            xml_namespaces: around.clause.xml_namespaces.clone(),
            ctes,
            span: around.clause.span,
        },
    });
    Some(write)
}

/// [`flatten_stmts_for_rules`], each statement with the index in `out` of
/// the statement that holds it: in a body, or in a value it evaluates.
pub(crate) fn flatten_statement_tree<'a>(
    stmt: &'a ast::AstStmt,
    parent: Option<usize>,
    out: &mut Vec<(&'a ast::AstStmt, Option<usize>)>,
) {
    let me = Some(out.len());
    out.push((stmt, parent));
    // A body nested deeper than the stack lets the analyzer walk is not read.
    let Some(_frame) = ir::lower::enter_nested() else {
        return;
    };
    for body in stmt.bodies() {
        for s in body.stmts {
            flatten_statement_tree(s, me, out);
        }
    }
    match stmt {
        // T-SQL CETAS (`CREATE EXTERNAL TABLE … AS <query>`): recurse the egress
        // query so its reads/predicates are rule-evaluated — the query's results
        // are written out to external storage. Read-only external tables carry
        // no `AS` query (`None`) and are leaves.
        ast::AstStmt::CreateExternalTable(c) => {
            if let Some(Ok(q)) = c.as_query.as_ref() {
                flatten_statement_tree(q, me, out);
            }
        }
        // Redshift `UNLOAD ('<query>')`: the query its literal holds, where it
        // was read, is a statement of its own, as CETAS's is.
        ast::AstStmt::Unload { source, .. } => match source {
            Ok(ast::AstUnloadSource::Subquery(q)) => flatten_statement_tree(q, me, out),
            Ok(ast::AstUnloadSource::Table { .. }) | Err(_) => {}
        },
        // PostgreSQL `PREPARE name AS <stmt>`: the statement it holds is
        // a statement of its own. MySQL's `PREPARE name FROM <expr>` holds
        // SQL text, read as the SQL text a script runs.
        ast::AstStmt::PgPrepare(p) => {
            if p.from_expr.is_none() {
                flatten_statement_tree(&p.body, me, out);
            }
        }
        // The value an assignment or a DECLARE default takes runs the
        // statements it holds: a scalar query (`SET x = (SELECT …)`) or
        // dynamic SQL (Snowflake `res := (EXECUTE IMMEDIATE :q)`, `LET res
        // RESULTSET := (…)`).
        ast::AstStmt::Assign { expr, .. }
        | ast::AstStmt::Let { expr, .. }
        | ast::AstStmt::Async { job: expr, .. } => {
            flatten_statements_held_in(expr, me, out);
        }
        ast::AstStmt::Declare { variables, .. } => {
            for expr in variables.iter().filter_map(|v| v.default_expr.as_deref()) {
                flatten_statements_held_in(expr, me, out);
            }
        }
        ast::AstStmt::SetVariable { values, .. } => {
            for expr in values {
                flatten_statements_held_in(expr, me, out);
            }
        }
        ast::AstStmt::MysqlSet(s) => match &s.kind {
            ast::AstMysqlSetKind::Assignments(assignments) => {
                for a in assignments {
                    flatten_statements_held_in(&a.value, me, out);
                }
            }
            ast::AstMysqlSetKind::Names(_)
            | ast::AstMysqlSetKind::CharacterSet(_)
            | ast::AstMysqlSetKind::Password(_)
            | ast::AstMysqlSetKind::Role(_)
            | ast::AstMysqlSetKind::DefaultRole(_)
            | ast::AstMysqlSetKind::Transaction(_) => {}
        },
        ast::AstStmt::Return { expr, .. } => {
            if let Some(expr) = expr.as_deref() {
                flatten_statements_held_in(expr, me, out);
            }
        }
        // A data-modifying CTE (PostgreSQL `WITH d AS (DELETE … RETURNING
        // *) SELECT …`) runs its write whatever the statement around it
        // reads: the write is a statement of its own.
        ast::AstStmt::Select(s) => flatten_writing_ctes(s.with_clause.as_deref(), me, out),
        ast::AstStmt::Insert(s) => flatten_writing_ctes(s.with_clause.as_ref(), me, out),
        ast::AstStmt::Update(s) => flatten_writing_ctes(s.with_clause.as_ref(), me, out),
        ast::AstStmt::Delete(s) => flatten_writing_ctes(s.with_clause.as_ref(), me, out),
        ast::AstStmt::Merge(s) => flatten_writing_ctes(s.with_clause.as_ref(), me, out),
        // No statement held beside the bodies read above.
        ast::AstStmt::Block(_)
        | ast::AstStmt::DeclareHandler(_)
        | ast::AstStmt::If(_)
        | ast::AstStmt::CaseStmt(_)
        | ast::AstStmt::While(_)
        | ast::AstStmt::For(_)
        | ast::AstStmt::ForEach(_)
        | ast::AstStmt::Loop(_)
        | ast::AstStmt::Repeat(_)
        | ast::AstStmt::MssqlTryCatch(_)
        | ast::AstStmt::MssqlIf(_)
        | ast::AstStmt::MssqlWhile(_)
        | ast::AstStmt::CreateProcedure(_)
        | ast::AstStmt::CreateFunction(_)
        | ast::AstStmt::DoBlock(_)
        | ast::AstStmt::CreateEvent(_)
        | ast::AstStmt::AlterEvent(_)
        | ast::AstStmt::CreateMysqlTrigger(_)
        | ast::AstStmt::CreateTask(_)
        | ast::AstStmt::CreateMssqlTrigger(_)
        | ast::AstStmt::Perform(_)
        | ast::AstStmt::SetSelect(_)
        | ast::AstStmt::ValuesQuery(_)
        | ast::AstStmt::PipeQuery(_)
        | ast::AstStmt::ReplaceInto(_)
        | ast::AstStmt::MultiInsert(_)
        | ast::AstStmt::Explain(_)
        | ast::AstStmt::PsqlGexec(_)
        | ast::AstStmt::ExecuteImmediate { .. }
        | ast::AstStmt::ExecuteImmediateFrom(_)
        | ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::ClauseFragment { .. }
        | ast::AstStmt::JinjaPlaceholder { .. }
        | ast::AstStmt::JinjaConditionalStmt(_)
        | ast::AstStmt::Error { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::SqlcmdCommand { .. }
        | ast::AstStmt::AlterAccount(_)
        | ast::AstStmt::AlterAggregationPolicy(_)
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
        | ast::AstStmt::AlterAuthenticationPolicy(_)
        | ast::AstStmt::AlterCatalog(_)
        | ast::AstStmt::AlterConnection(_)
        | ast::AstStmt::AlterDatabase(_)
        | ast::AstStmt::AlterDomain(_)
        | ast::AstStmt::AlterDynamicTable(_)
        | ast::AstStmt::AlterExternalAccessIntegration(_)
        | ast::AstStmt::AlterExternalLocation(_)
        | ast::AstStmt::AlterFunction(_)
        | ast::AstStmt::AlterIndex(_)
        | ast::AstStmt::AlterMaterializedView(_)
        | ast::AstStmt::AlterMaskingPolicy(_)
        | ast::AstStmt::AlterNetworkPolicy(_)
        | ast::AstStmt::AlterPasswordPolicy(_)
        | ast::AstStmt::AlterPgPolicy(_)
        | ast::AstStmt::AlterPgTrigger(_)
        | ast::AstStmt::AlterPipe(_)
        | ast::AstStmt::AlterProcedure(_)
        | ast::AstStmt::AlterProjectionPolicy(_)
        | ast::AstStmt::AlterJoinPolicy(_)
        | ast::AstStmt::AlterRowAccessPolicy(_)
        | ast::AstStmt::AlterSchema(_)
        | ast::AstStmt::AlterSequence(_)
        | ast::AstStmt::AlterSessionPolicy(_)
        | ast::AstStmt::AlterSession(_)
        | ast::AstStmt::AlterStage(_)
        | ast::AstStmt::AlterStorageCredential(_)
        | ast::AstStmt::AlterStorageIntegration(_)
        | ast::AstStmt::AlterStream(_)
        | ast::AstStmt::AlterTable(_)
        | ast::AstStmt::AlterTask(_)
        | ast::AstStmt::AlterType(_)
        | ast::AstStmt::AlterUser(_)
        | ast::AstStmt::AlterView(_)
        | ast::AstStmt::AlterVolume(_)
        | ast::AstStmt::AlterWarehouse(_)
        | ast::AstStmt::AnalyzeStmt(_)
        | ast::AstStmt::UpdateStatistics(_)
        | ast::AstStmt::CreateStatistics(_)
        | ast::AstStmt::DropStatistics(_)
        | ast::AstStmt::AlterStatistics(_)
        | ast::AstStmt::Await { .. }
        | ast::AstStmt::BeginTransaction { .. }
        | ast::AstStmt::BqAlterModel(_)
        | ast::AstStmt::BqAlterVectorIndex(_)
        | ast::AstStmt::BqAssert(_)
        | ast::AstStmt::BqCreateModel(_)
        | ast::AstStmt::BqCreateSearchIndex(_)
        | ast::AstStmt::BqCreateSnapshotTable(_)
        | ast::AstStmt::BqCreateVectorIndex(_)
        | ast::AstStmt::BqDropModel(_)
        | ast::AstStmt::BqDropSearchIndex(_)
        | ast::AstStmt::BqDropSnapshotTable(_)
        | ast::AstStmt::BqDropVectorIndex(_)
        | ast::AstStmt::DbxCommand(_)
        | ast::AstStmt::BqExportData(_)
        | ast::AstStmt::BqExportModel(_)
        | ast::AstStmt::BqLoadData(_)
        | ast::AstStmt::MysqlLoadData(_)
        | ast::AstStmt::MysqlRenameTable(_)
        | ast::AstStmt::Break { .. }
        | ast::AstStmt::CacheTable(_)
        | ast::AstStmt::Call { .. }
        | ast::AstStmt::Cancel { .. }
        | ast::AstStmt::CloseCursor { .. }
        | ast::AstStmt::CommentOn(_)
        | ast::AstStmt::Commit { .. }
        | ast::AstStmt::Continue { .. }
        | ast::AstStmt::CopyIntoLocation { .. }
        | ast::AstStmt::RedshiftCopy { .. }
        | ast::AstStmt::CopyIntoTable { .. }
        | ast::AstStmt::CreateAggregationPolicy(_)
        | ast::AstStmt::CreateApiIntegration(_)
        | ast::AstStmt::CreateNotificationIntegration(_)
        | ast::AstStmt::CreateAuthenticationPolicy(_)
        | ast::AstStmt::CreateCatalog(_)
        | ast::AstStmt::AlterUserMapping(_)
        | ast::AstStmt::DropUserMapping(_)
        | ast::AstStmt::CreateUserMapping(_)
        | ast::AstStmt::CreateForeignTable(_)
        | ast::AstStmt::ImportForeignSchema(_)
        | ast::AstStmt::CreateForeignServer(_)
        | ast::AstStmt::AlterForeignServer(_)
        | ast::AstStmt::MssqlAlterServerConfiguration(_)
        | ast::AstStmt::MssqlCreateExternalDataSource(_)
        | ast::AstStmt::MssqlAlterExternalDataSource(_)
        | ast::AstStmt::CreateConnection(_)
        | ast::AstStmt::CreateDatabase(_)
        | ast::AstStmt::CreateDomain(_)
        | ast::AstStmt::CreateDynamicTable(_)
        | ast::AstStmt::CreateExtension(_)
        | ast::AstStmt::CreateExternalAccessIntegration(_)
        | ast::AstStmt::CreateExternalLocation(_)
        | ast::AstStmt::CreateExternalSchema(_)
        | ast::AstStmt::CreateFlow(_)
        | ast::AstStmt::CreateIndex(_)
        | ast::AstStmt::CreateSynonym(_)
        | ast::AstStmt::CreateMaskingPolicy(_)
        | ast::AstStmt::CreateNetworkPolicy(_)
        | ast::AstStmt::CreatePasswordPolicy(_)
        | ast::AstStmt::CreatePgPolicy(_)
        | ast::AstStmt::CreatePgTrigger(_)
        | ast::AstStmt::PgCreateEventTrigger(_)
        | ast::AstStmt::CreatePipe(_)
        | ast::AstStmt::CreateProjectionPolicy(_)
        | ast::AstStmt::CreateJoinPolicy(_)
        | ast::AstStmt::CreateRowAccessPolicy(_)
        | ast::AstStmt::CreateSchema(_)
        | ast::AstStmt::CreateSequence(_)
        | ast::AstStmt::CreateSessionPolicy(_)
        | ast::AstStmt::CreateStage(_)
        | ast::AstStmt::CreateStorageCredential(_)
        | ast::AstStmt::CreateStorageIntegration(_)
        | ast::AstStmt::CreateStream(_)
        | ast::AstStmt::CreateTable(_)
        | ast::AstStmt::CreateTableFunction(_)
        | ast::AstStmt::CreateType(_)
        | ast::AstStmt::CreateView(_)
        | ast::AstStmt::CreateVolume(_)
        | ast::AstStmt::CreateWarehouse(_)
        | ast::AstStmt::DeclareCondition { .. }
        | ast::AstStmt::DeclareCursor { .. }
        | ast::AstStmt::DeclareTable { .. }
        | ast::AstStmt::Deny(_)
        | ast::AstStmt::AlterAuthorization(_)
        | ast::AstStmt::MssqlExecuteAs(_)
        | ast::AstStmt::MssqlRevert { .. }
        | ast::AstStmt::MssqlAuditDdl(_)
        | ast::AstStmt::MssqlEventDdl(_)
        | ast::AstStmt::MssqlSecurityObjectDdl(_)
        | ast::AstStmt::Describe(_)
        | ast::AstStmt::DescribeHistory(_)
        | ast::AstStmt::Drop(_)
        | ast::AstStmt::DropAggregationPolicy(_)
        | ast::AstStmt::DropAllRowAccessPolicies(_)
        | ast::AstStmt::DropApiIntegration(_)
        | ast::AstStmt::DropNotificationIntegration(_)
        | ast::AstStmt::DropAuthenticationPolicy(_)
        | ast::AstStmt::DropCatalog(_)
        | ast::AstStmt::DropConnection(_)
        | ast::AstStmt::DropDatabase(_)
        | ast::AstStmt::DropDomain(_)
        | ast::AstStmt::DropExternalAccessIntegration(_)
        | ast::AstStmt::DropExternalLocation(_)
        | ast::AstStmt::DropMaskingPolicy(_)
        | ast::AstStmt::DropMssqlTrigger(_)
        | ast::AstStmt::MssqlTriggerState(_)
        | ast::AstStmt::DropNetworkPolicy(_)
        | ast::AstStmt::DropPasswordPolicy(_)
        | ast::AstStmt::DropPgPolicy(_)
        | ast::AstStmt::DropPgTrigger(_)
        | ast::AstStmt::DropPipe(_)
        | ast::AstStmt::DropProjectionPolicy(_)
        | ast::AstStmt::DropJoinPolicy(_)
        | ast::AstStmt::DropRowAccessPolicy(_)
        | ast::AstStmt::DropSchema(_)
        | ast::AstStmt::DropSessionPolicy(_)
        | ast::AstStmt::DropStorageCredential(_)
        | ast::AstStmt::DropStorageIntegration(_)
        | ast::AstStmt::DropStream(_)
        | ast::AstStmt::DropTask(_)
        | ast::AstStmt::DropVolume(_)
        | ast::AstStmt::DropWarehouse(_)
        | ast::AstStmt::FetchCursor { .. }
        | ast::AstStmt::GetDiagnostics { .. }
        | ast::AstStmt::Grant(_)
        | ast::AstStmt::LetCursor { .. }
        | ast::AstStmt::MssqlAlterExternalModel(_)
        | ast::AstStmt::MssqlBulkInsert(_)
        | ast::AstStmt::MssqlCreateExternalModel(_)
        | ast::AstStmt::MssqlCreateVectorIndex(_)
        | ast::AstStmt::MssqlDropExternalModel(_)
        | ast::AstStmt::MssqlExec(_)
        | ast::AstStmt::MssqlGoto(_)
        | ast::AstStmt::MssqlLabel(_)
        | ast::AstStmt::MssqlPrint(_)
        | ast::AstStmt::MssqlRaiserror(_)
        | ast::AstStmt::MssqlSetOption(_)
        | ast::AstStmt::Reconfigure { .. }
        | ast::AstStmt::MssqlServerCommand { .. }
        | ast::AstStmt::MysqlUnlockTables(_)
        | ast::AstStmt::MssqlThrow(_)
        | ast::AstStmt::MssqlWaitfor(_)
        | ast::AstStmt::MssqlReceive(_)
        | ast::AstStmt::Null { .. }
        | ast::AstStmt::OpenCursor { .. }
        | ast::AstStmt::Optimize(_)
        | ast::AstStmt::AlterPrincipal(_)
        | ast::AstStmt::PgAlterRule(_)
        | ast::AstStmt::PgAlterSystem(_)
        | ast::AstStmt::PgAlterTableTriggerState(_)
        | ast::AstStmt::PgAlterTablespace(_)
        | ast::AstStmt::PgCluster(_)
        | ast::AstStmt::PgCopy(_)
        | ast::AstStmt::PgCreateAggregate(_)
        | ast::AstStmt::PgCreateOperator(_)
        | ast::AstStmt::CreatePrincipal(_)
        | ast::AstStmt::PgCreateRule(_)
        | ast::AstStmt::MssqlCreateRule(_)
        | ast::AstStmt::MysqlDo(_)
        | ast::AstStmt::ExecuteTask(_)
        | ast::AstStmt::MysqlCreateLoadableFunction(_)
        | ast::AstStmt::MysqlAdmin(_)
        | ast::AstStmt::PgCreateTablespace(_)
        | ast::AstStmt::PgDeallocate(_)
        | ast::AstStmt::PgDiscard(_)
        | ast::AstStmt::PgDropExtension(_)
        | ast::AstStmt::PgAlterExtension(_)
        | ast::AstStmt::PgDropIndex(_)
        | ast::AstStmt::PgDropOwned(_)
        | ast::AstStmt::DropPrincipal(_)
        | ast::AstStmt::PgDropRule(_)
        | ast::AstStmt::PgDropSequence(_)
        | ast::AstStmt::PgDropTablespace(_)
        | ast::AstStmt::PgDropType(_)
        | ast::AstStmt::PgExecute(_)
        | ast::AstStmt::PgListen(_)
        | ast::AstStmt::PgLockTable(_)
        | ast::AstStmt::PgNotify(_)
        | ast::AstStmt::PgPublication(_)
        | ast::AstStmt::PgReassignOwned(_)
        | ast::AstStmt::Refresh(_)
        | ast::AstStmt::PgSet(_)
        | ast::AstStmt::PgSubscription(_)
        | ast::AstStmt::PgUnlisten(_)
        | ast::AstStmt::PipeChain { .. }
        | ast::AstStmt::Raise { .. }
        | ast::AstStmt::Reindex(_)
        | ast::AstStmt::RepairTable(_)
        | ast::AstStmt::Resignal { .. }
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
        | ast::AstStmt::Revoke(_)
        | ast::AstStmt::Rollback { .. }
        | ast::AstStmt::Savepoint(_)
        | ast::AstStmt::Show(_)
        | ast::AstStmt::Signal { .. }
        | ast::AstStmt::Truncate(_)
        | ast::AstStmt::UncacheTable(_)
        | ast::AstStmt::UndropDatabase(_)
        | ast::AstStmt::UndropSchema(_)
        | ast::AstStmt::UndropTable(_)
        | ast::AstStmt::UndropType(_)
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
        | ast::AstStmt::CreateExternalFunction(_)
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
        | ast::AstStmt::CreateDataMetricFunction(_)
        | ast::AstStmt::CreateReplicationFailoverGroup(_)
        | ast::AstStmt::AlterAlert(_)
        | ast::AstStmt::Use(_)
        | ast::AstStmt::Vacuum(_) => {}
    }
}

/// Push every statement `expr` holds: a query (scalar, `EXISTS`, `IN`) and
/// dynamic SQL (`EXECUTE IMMEDIATE …`).
fn flatten_statements_held_in<'a>(
    expr: &'a ast::AstExpr,
    parent: Option<usize>,
    out: &mut Vec<(&'a ast::AstStmt, Option<usize>)>,
) {
    for inner in ir::dynamic_sql::collect_inner_stmts_from_expr(expr) {
        flatten_statement_tree(inner, parent, out);
    }
}

/// Recursively walk an [`ast::AstStmt`] subtree, collecting every
/// [`ast::AstDeclareHandlerStmt`] reachable through the bodies of
/// scripting / procedural statements ([`ast::AstStmt::bodies`]) other than
/// a block's exception handlers, a `FOR` loop's query and an `INSERT …
/// EXEC`'s `EXEC`.
pub(crate) fn collect_declare_handlers<'a>(
    stmt: &'a ast::AstStmt,
    out: &mut Vec<&'a ast::AstDeclareHandlerStmt>,
) {
    // A body nested deeper than the stack lets the analyzer walk is not read.
    let Some(_frame) = ir::lower::enter_nested() else {
        return;
    };
    if let ast::AstStmt::DeclareHandler(h) = stmt {
        out.push(h.as_ref());
    }
    for body in stmt.bodies() {
        match body.role {
            ast::BodyRole::ExceptionHandler
            | ast::BodyRole::LoopQuery
            | ast::BodyRole::Query
            | ast::BodyRole::InsertExec => continue,
            ast::BodyRole::Declarations
            | ast::BodyRole::Block
            | ast::BodyRole::Pipe
            | ast::BodyRole::Branch
            | ast::BodyRole::Else
            | ast::BodyRole::Loop
            | ast::BodyRole::Catch
            | ast::BodyRole::HandlerAction
            | ast::BodyRole::Routine => {}
        }
        for s in body.stmts {
            collect_declare_handlers(s, out);
        }
    }
}
