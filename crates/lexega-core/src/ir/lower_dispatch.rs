// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Closed-enum exhaustive dispatch over
//! [`crate::ast::types::AstStmt`] returning a [`LoweredStatement`].
//!
//! [`lower_stmt`] is the single public entry point for IR lowering.
//! It collapses the split between
//! [`super::lower::lower_query_full_with_bindings_models_and_policy_facts`]
//! (query-bearing + policy-DDL-with-predicates arms) and
//! [`super::lower_ddl::lower_ddl_stmt`] (non-query DDL arms) behind a
//! single facade. The match enumerates every `AstStmt` variant
//! explicitly — adding a new statement type forces a deliberate
//! routing decision (Rel / Opaque / Session / Ddl); there is no `_ =>` arm.
//!
//! # Routing
//!
//! - **Rel** — query-bearing (`SELECT` / `INSERT` /
//!   `UPDATE` / `DELETE` / `MERGE` / `EXPLAIN` / set-operations /
//!   `VALUES`, a view, materialized view or dynamic table, and
//!   `CREATE TABLE … AS`) plus policy DDL whose predicate trees lower in a
//!   synthetic binding scope (`CREATE/ALTER ROW ACCESS POLICY`,
//!   `CREATE/ALTER MASKING POLICY`, `CREATE/ALTER POLICY ... ON <table>`
//!   for PostgreSQL row-level security). Routed through
//!   `lower_query_full_*`; the resulting [`LoweredStatement::Rel`]
//!   arm carries the bindings, indexed catalog context, IR-side
//!   sibling-tier facts, and optional
//!   [`PolicyStatementFacts`](super::policy_facts::PolicyStatementFacts)
//!   that entry point produces.
//!
//! - **Opaque** (5 variants) — AST-level placeholders that are not
//!   structurally lowerable (`OpaqueContent`, `ClauseFragment`,
//!   `JinjaPlaceholder`, `JinjaConditionalStmt`, `Error`), and
//!   **Separator** (`GoBatchSeparator`). Each returns
//!   [`LowerError::opaque`] with [`OpaqueReason::NonSelectTopLevel`];
//!   callers under permissive strict-mode treat this as "no plan".
//!
//! - **Session** — a statement that sets the session (`ALTER SESSION`,
//!   PostgreSQL's and MySQL's `SET`), which its session plan reads. It
//!   returns the same error, and changes no relation.
//!
//! - **Ddl** — every other `AstStmt` variant. Routed
//!   through [`lower_ddl_stmt`]; the resulting
//!   [`LoweredStatement::Ddl`] arm carries just the [`DdlPlan`](crate::ir::ddl_plan::DdlPlan).
//!   `lower_ddl_stmt` itself is closed-enum exhaustive over
//!   `AstStmt`, and the variants that route here are exactly those
//!   for which it returns `Some(_)` (excluding the policy DDL
//!   variants that route to Rel).

use crate::ast;
use crate::ast::types::{AstCursorSource, AstQuery, AstStmt};

use super::lower::LowerError;
use super::lower::{lower_query_with_declared_names, AroundStatement, LoadParts};
use super::lower_ddl::lower_ddl_stmt;
use super::lower_inputs::{IrLowerInputs, LoweredStatement};
use super::strict::OpaqueReason;
use super::types::SessionContext;

/// Lower an [`AstStmt`] to a [`LoweredStatement`] under the supplied
/// inputs.
///
/// The single closed-enum dispatch point: `route` lists every
/// `AstStmt` variant explicitly in one of four arms (Rel / Opaque /
/// Separator / Ddl). Adding a new variant breaks the build and forces a routing
/// decision.
///
/// Under [`super::strict::StrictMode::Permissive`] the function returns
/// `Err` only for the six opaque and separator arms (`OpaqueContent` /
/// `ClauseFragment` / `JinjaPlaceholder` / `JinjaConditionalStmt` /
/// `Error` / `GoBatchSeparator`) and the session arms (`ALTER SESSION`,
/// PostgreSQL's and MySQL's `SET`); query-bearing and DDL arms always
/// succeed (opaque sub-trees become [`super::plan::RelPlan::Opaque`]
/// terminals inside the lowered tree).
pub fn lower_stmt(stmt: &AstStmt, inputs: &IrLowerInputs) -> Result<LoweredStatement, LowerError> {
    match route(stmt) {
        StatementRoute::Relational => lower_via_rel(stmt, inputs),
        StatementRoute::Ddl => lower_via_ddl(stmt, inputs),
        StatementRoute::Opaque | StatementRoute::Separator | StatementRoute::Session => Err(
            LowerError::opaque(stmt.span(), OpaqueReason::NonSelectTopLevel),
        ),
    }
}

/// Which lowering [`lower_stmt`] gives a statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum StatementRoute {
    /// The relational lowering: a query, a DML statement, a relation made
    /// from a query, or policy DDL with predicates.
    Relational,
    /// The DDL lowering.
    Ddl,
    /// No lowering: text not parsed as a statement.
    Opaque,
    /// No lowering: a batch separator, which runs nothing.
    Separator,
    /// No lowering here: a statement that sets the session, which its
    /// session plan reads. It changes no relation.
    Session,
}

/// The lowering [`lower_stmt`] gives `stmt`.
#[doc(hidden)]
pub fn route(stmt: &AstStmt) -> StatementRoute {
    match lowering_of(stmt) {
        Lowering::Query(_)
        | Lowering::Perform(_)
        | Lowering::Receive(_)
        | Lowering::Insert(_)
        | Lowering::ReplaceInto(_)
        | Lowering::MultiInsert(_)
        | Lowering::Update(_)
        | Lowering::Delete(_)
        | Lowering::Merge(_)
        | Lowering::Explain(_)
        | Lowering::View(_)
        | Lowering::AlterView(..)
        | Lowering::DynamicTable(_)
        | Lowering::CreateRowAccessPolicy(_)
        | Lowering::AlterRowAccessPolicy(_)
        | Lowering::CreateMaskingPolicy(_)
        | Lowering::AlterMaskingPolicy(_)
        | Lowering::CreateProjectionPolicy(_)
        | Lowering::AlterProjectionPolicy(_)
        | Lowering::CreatePgPolicy(_)
        | Lowering::AlterPgPolicy(_)
        | Lowering::Load(_)
        | Lowering::Held(_)
        | Lowering::Return(_)
        | Lowering::Set { .. } => StatementRoute::Relational,
        Lowering::Table(table) => match table.variant {
            ast::AstCreateTableVariant::Ctas => StatementRoute::Relational,
            // A template query that parsed is read as a query is: the table
            // lowers with it as its input.
            ast::AstCreateTableVariant::UsingTemplate => match table.template_query {
                Some(Ok(_)) => StatementRoute::Relational,
                Some(Err(_)) | None => StatementRoute::Ddl,
            },
            ast::AstCreateTableVariant::Plain
            | ast::AstCreateTableVariant::Like
            | ast::AstCreateTableVariant::Clone
            | ast::AstCreateTableVariant::Copy
            | ast::AstCreateTableVariant::FromArchive
            | ast::AstCreateTableVariant::FromSnapshotSet => StatementRoute::Ddl,
        },
        // It gives no relation: its plan is the row its values make.
        Lowering::Values => StatementRoute::Ddl,
        Lowering::Apart(route) => route,
    }
}

/// What the relational lowering reads of a statement ([`lowering_of`]).
pub(super) enum Lowering<'a> {
    Query(&'a AstQuery),
    Perform(&'a ast::AstPerform),
    Receive(&'a ast::AstMssqlReceive),
    Insert(&'a ast::AstInsert),
    ReplaceInto(&'a ast::AstReplaceInto),
    MultiInsert(&'a ast::AstMultiInsert),
    Update(&'a ast::AstUpdate),
    Delete(&'a ast::AstDelete),
    Merge(&'a ast::AstMerge),
    Explain(&'a ast::AstExplain),
    View(&'a ast::AstCreateView),
    /// An `ALTER VIEW` with the definition it restates and its query.
    AlterView(
        &'a ast::AstAlterView,
        &'a ast::AstViewDefinition,
        &'a AstStmt,
    ),
    Table(&'a ast::AstCreateTable),
    DynamicTable(&'a ast::AstCreateDynamicTable),
    CreateRowAccessPolicy(&'a ast::AstCreateRowAccessPolicy),
    AlterRowAccessPolicy(&'a ast::AstAlterRowAccessPolicy),
    CreateMaskingPolicy(&'a ast::AstCreateMaskingPolicy),
    AlterMaskingPolicy(&'a ast::AstAlterMaskingPolicy),
    CreateProjectionPolicy(&'a ast::AstCreateProjectionPolicy),
    AlterProjectionPolicy(&'a ast::AstAlterProjectionPolicy),
    CreatePgPolicy(&'a ast::AstCreatePgPolicy),
    AlterPgPolicy(&'a ast::AstAlterPgPolicy),
    /// What a `COPY INTO <table>` writes and reads.
    Load(LoadParts<'a>),
    /// The query the statement holds: what it reads is that query's.
    Held(&'a AstStmt),
    /// The value a `RETURN` gives: one row of it.
    Return(&'a ast::AstExpr),
    /// The values a `SET` assigns: one row of them.
    Set {
        names: &'a [ast::AstIdentifier],
        values: &'a [ast::AstExpr],
    },
    /// The values the statement evaluates when it runs, where one of them
    /// reads or calls something
    /// ([`values_that_read`](super::dynamic_sql::values_that_read)): one row
    /// of them.
    Values,
    /// Nothing: another reading gives what it holds.
    Apart(StatementRoute),
}

impl Lowering<'_> {
    const DDL: Self = Lowering::Apart(StatementRoute::Ddl);
}

/// What the relational lowering reads of `stmt`: every `AstStmt` variant is
/// listed explicitly, so a new variant breaks the build until it says what of
/// it is read.
pub(super) fn lowering_of(stmt: &AstStmt) -> Lowering<'_> {
    match stmt {
        AstStmt::Query(query) => Lowering::Query(query),
        AstStmt::Perform(perform) => Lowering::Perform(perform),
        AstStmt::MssqlReceive(receive) => Lowering::Receive(receive),
        AstStmt::Insert(insert) => Lowering::Insert(insert),
        AstStmt::ReplaceInto(replace) => Lowering::ReplaceInto(replace),
        AstStmt::MultiInsert(insert) => Lowering::MultiInsert(insert),
        AstStmt::Update(update) => Lowering::Update(update),
        AstStmt::Delete(delete) => Lowering::Delete(delete),
        AstStmt::Merge(merge) => Lowering::Merge(merge),
        AstStmt::Explain(explain) => Lowering::Explain(explain),
        // A query psql's `\\gexec` sends is read as the query.
        AstStmt::PsqlGexec(gexec) => Lowering::Held(&gexec.query),
        AstStmt::CreateRowAccessPolicy(policy) => Lowering::CreateRowAccessPolicy(policy),
        AstStmt::AlterRowAccessPolicy(policy) => Lowering::AlterRowAccessPolicy(policy),
        AstStmt::CreateMaskingPolicy(policy) => Lowering::CreateMaskingPolicy(policy),
        AstStmt::AlterMaskingPolicy(policy) => Lowering::AlterMaskingPolicy(policy),
        // Of the constraint policies, the one whose body can hold a query.
        AstStmt::CreateProjectionPolicy(policy) => Lowering::CreateProjectionPolicy(policy),
        AstStmt::AlterProjectionPolicy(policy) => Lowering::AlterProjectionPolicy(policy),
        AstStmt::CreatePgPolicy(policy) => Lowering::CreatePgPolicy(policy),
        AstStmt::AlterPgPolicy(policy) => Lowering::AlterPgPolicy(policy),

        // `COPY (<query>) TO ...` recurses into the inner query so its
        // tables surface through the wrapper; `COPY <table> FROM ...`
        // (table-subject form) has no relational body and stays in
        // the Ddl arm via `lower_ddl_stmt`.
        AstStmt::PgCopy(c) => match &c.subject {
            crate::ast::PgCopySubject::Query(_, query) => Lowering::Held(query),
            crate::ast::PgCopySubject::Table(_) => Lowering::DDL,
        },

        // An unload, an export, a cache or a directory write reads its own
        // query (a table's is `SELECT * FROM` it): its tables are read
        // through the query as a SELECT's are.
        AstStmt::CopyIntoLocation { source, .. } => match source {
            Ok(source) => Lowering::Held(source.query()),
            Err(_) => Lowering::DDL,
        },
        AstStmt::Unload { source, .. } => match source {
            Ok(source) => Lowering::Held(source.query()),
            Err(_) => Lowering::DDL,
        },
        AstStmt::BqExportData(export) => Lowering::Held(&export.query),
        // A model reads the query it is trained on.
        AstStmt::BqCreateModel(model) => match &model.query {
            Some(query) => Lowering::Held(query),
            None => Lowering::DDL,
        },
        // A Cortex search service reads the query it indexes.
        AstStmt::CreateCortexSearchService(service) => match &service.query {
            Some(Ok(query)) => Lowering::Held(query),
            Some(Err(_)) | None => Lowering::DDL,
        },
        // A load inserts the rows its source reads into its target.
        AstStmt::CopyIntoTable {
            node_id,
            span,
            table_name,
            load,
            ..
        } => Lowering::Load(LoadParts {
            table_name,
            columns: &load.columns,
            columns_span: load.columns_span,
            column_match: load.column_match,
            source: &load.source,
            validate_span: load.validate_span,
            schema_evolution_span: load.schema_evolution_span,
            node_id: *node_id,
            span: *span,
        }),
        AstStmt::CacheTable(cache) => match &cache.query {
            Some(query) => Lowering::Held(query),
            None => Lowering::DDL,
        },
        AstStmt::DbxCommand(command) => {
            use crate::ast::AstDbxCommandKind as K;
            match &command.kind {
                K::CacheSelect { query }
                | K::InsertDirectory {
                    source: Some(query),
                    ..
                } => Lowering::Held(query),
                K::InsertDirectory { source: None, .. }
                | K::Tag { .. }
                | K::CreateWidget { .. }
                | K::RemoveWidget { .. }
                | K::ClearCache
                | K::ConvertToDelta { .. }
                | K::Reorg { .. }
                | K::Sync { .. }
                | K::Generate { .. }
                | K::CreateBloomFilterIndex { .. }
                | K::DropBloomFilterIndex { .. }
                | K::CreateRecipient { .. }
                | K::AlterRecipient { .. }
                | K::AlterProvider { .. }
                | K::Analyze { .. }
                | K::FsckRepair { .. }
                | K::RepairPrivileges { .. }
                | K::LoadData { .. }
                | K::CreatePolicy { .. }
                | K::DropPolicy { .. }
                | K::ListResources { .. }
                | K::AddResource { .. } => Lowering::DDL,
            }
        }

        // Snowflake Scripting `DECLARE c CURSOR FOR <query>` and `LET c
        // CURSOR FOR <query>`: the cursor's query.
        AstStmt::DeclareCursor {
            source: AstCursorSource::Query(query),
            ..
        }
        | AstStmt::LetCursor {
            source: Ok(AstCursorSource::Query(query)),
            ..
        } => Lowering::Held(query),
        AstStmt::DeclareCursor {
            source: AstCursorSource::ResultSet(_),
            ..
        }
        | AstStmt::LetCursor {
            source: Ok(AstCursorSource::ResultSet(_)) | Err(_),
            ..
        } => Lowering::DDL,

        // A view, a materialized view and a dynamic table hold their
        // query; `CREATE TABLE` holds one only as `CREATE TABLE … AS`.
        AstStmt::CreateView(view) => Lowering::View(view),
        AstStmt::CreateDynamicTable(table) => Lowering::DynamicTable(table),
        // `ALTER VIEW … AS query` restates the view: it lowers as one where
        // its query parsed. Any other `ALTER VIEW` is DDL.
        AstStmt::AlterView(v) => match v.parsed_definition() {
            Some((definition, query)) => Lowering::AlterView(v, definition, query),
            None => Lowering::DDL,
        },
        AstStmt::CreateTable(table) => Lowering::Table(table),

        // A `RETURN` of a value and a `SET` of variables lower as the one
        // row their expressions make, so what the expressions call and
        // read is read as a query's is. A `RETURN` of nothing has none.
        AstStmt::Return { expr, .. } => match expr {
            Some(value) => Lowering::Return(value),
            None => Lowering::DDL,
        },
        AstStmt::SetVariable {
            variable_names,
            values,
            ..
        } => match values.is_empty() {
            false => Lowering::Set {
                names: variable_names,
                values,
            },
            true => Lowering::DDL,
        },

        // What a condition tests, a loop counts between, a call passes or a
        // message says: values the statement evaluates when it runs.
        AstStmt::If(_)
        | AstStmt::CaseStmt(_)
        | AstStmt::While(_)
        | AstStmt::Repeat(_)
        | AstStmt::For(_)
        | AstStmt::ForEach(_)
        | AstStmt::MssqlIf(_)
        | AstStmt::MssqlWhile(_)
        | AstStmt::Break { .. }
        | AstStmt::Continue { .. }
        | AstStmt::Call { .. }
        | AstStmt::MysqlDo(_)
        | AstStmt::MysqlLoadData(_)
        | AstStmt::Raise { .. } => Lowering::Values,

        AstStmt::OpaqueContent { .. }
        | AstStmt::ClauseFragment { .. }
        | AstStmt::JinjaPlaceholder { .. }
        | AstStmt::JinjaConditionalStmt(_)
        | AstStmt::Error { .. } => Lowering::Apart(StatementRoute::Opaque),
        // A client's command line: `:r` runs a file not read here.
        AstStmt::SqlcmdCommand { .. } => Lowering::Apart(StatementRoute::Opaque),
        AstStmt::GoBatchSeparator { .. } => Lowering::Apart(StatementRoute::Separator),
        AstStmt::AlterSession(_) | AstStmt::MysqlSet(_) | AstStmt::PgSet(_) => {
            Lowering::Apart(StatementRoute::Session)
        }

        // ---- DDL arms ----
        // Every non-Rel non-Opaque `AstStmt` variant. Closed-enum
        // exhaustive — `lower_ddl_stmt` returns `Some(_)` for
        // each of these (verified by its own closed-enum match).
        AstStmt::AlterAccount(_)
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
        | AstStmt::AlterNetworkPolicy(_)
        | AstStmt::AlterPasswordPolicy(_)
        | AstStmt::AlterPgTrigger(_)
        | AstStmt::AlterPipe(_)
        | AstStmt::AlterProcedure(_)
        | AstStmt::AlterJoinPolicy(_)
        | AstStmt::AlterSchema(_)
        | AstStmt::AlterSequence(_)
        | AstStmt::AlterSessionPolicy(_)
        | AstStmt::AlterStage(_)
        | AstStmt::AlterStorageCredential(_)
        | AstStmt::AlterStorageIntegration(_)
        | AstStmt::AlterStream(_)
        | AstStmt::AlterTable(_)
        | AstStmt::AlterTask(_)
        | AstStmt::AlterType(_)
        | AstStmt::AlterUser(_)
        | AstStmt::AlterVolume(_)
        | AstStmt::AlterWarehouse(_)
        | AstStmt::AnalyzeStmt(_)
        | AstStmt::UpdateStatistics(_)
        | AstStmt::CreateStatistics(_)
        | AstStmt::DropStatistics(_)
        | AstStmt::AlterStatistics(_)
        | AstStmt::Assign { .. }
        | AstStmt::Async { .. }
        | AstStmt::Await { .. }
        | AstStmt::BeginTransaction { .. }
        | AstStmt::Block(_)
        | AstStmt::BqAlterModel(_)
        | AstStmt::BqAlterVectorIndex(_)
        | AstStmt::BqAssert(_)
        | AstStmt::BqCreateSearchIndex(_)
        | AstStmt::BqCreateSnapshotTable(_)
        | AstStmt::BqCreateVectorIndex(_)
        | AstStmt::BqDropModel(_)
        | AstStmt::BqDropSearchIndex(_)
        | AstStmt::BqDropSnapshotTable(_)
        | AstStmt::BqDropVectorIndex(_)
        | AstStmt::BqExportModel(_)
        | AstStmt::BqLoadData(_)
        | AstStmt::MysqlRenameTable(_)
        | AstStmt::CreateEvent(_)
        | AstStmt::AlterEvent(_)
        | AstStmt::CreateMysqlTrigger(_)
        | AstStmt::Cancel { .. }
        | AstStmt::CloseCursor { .. }
        | AstStmt::CommentOn(_)
        | AstStmt::Commit { .. }
        | AstStmt::RedshiftCopy { .. }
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
        | AstStmt::CreateExtension(_)
        | AstStmt::CreateExternalAccessIntegration(_)
        | AstStmt::CreateExternalLocation(_)
        | AstStmt::CreateExternalTable(_)
        | AstStmt::CreateExternalSchema(_)
        | AstStmt::CreateFlow(_)
        | AstStmt::CreateFunction(_)
        | AstStmt::CreateIndex(_)
        | AstStmt::CreateSynonym(_)
        | AstStmt::CreateMssqlTrigger(_)
        | AstStmt::CreateNetworkPolicy(_)
        | AstStmt::CreatePasswordPolicy(_)
        | AstStmt::CreatePgTrigger(_)
        | AstStmt::PgCreateEventTrigger(_)
        | AstStmt::PgAlterEventTrigger(_)
        | AstStmt::CreatePipe(_)
        | AstStmt::CreateProcedure(_)
        | AstStmt::CreateJoinPolicy(_)
        | AstStmt::CreateSchema(_)
        | AstStmt::CreateSequence(_)
        | AstStmt::CreateSessionPolicy(_)
        | AstStmt::CreateStage(_)
        | AstStmt::CreateStorageCredential(_)
        | AstStmt::CreateStorageIntegration(_)
        | AstStmt::CreateStream(_)
        | AstStmt::CreateTableFunction(_)
        | AstStmt::CreateTask(_)
        | AstStmt::CreateType(_)
        | AstStmt::CreateVolume(_)
        | AstStmt::CreateWarehouse(_)
        | AstStmt::Declare { .. }
        | AstStmt::DeclareCondition { .. }
        | AstStmt::DeclareHandler(_)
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
        | AstStmt::MssqlBackup(_)
        | AstStmt::MssqlRestore(_)
        | AstStmt::MssqlDbcc(_)
        | AstStmt::MssqlKeyManagement(_)
        | AstStmt::MssqlSecurityPolicy(_)
        | AstStmt::MssqlKeyBackup(_)
        | AstStmt::MssqlAssembly(_)
        | AstStmt::MssqlAddSignature(_)
        | AstStmt::MssqlSetuser(_)
        | AstStmt::MssqlAlterServiceMasterKey(_)
        | AstStmt::PgAlterDefaultPrivileges(_)
        | AstStmt::DoBlock(_)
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
        | AstStmt::DropTrigger(_)
        | AstStmt::MssqlTriggerState(_)
        | AstStmt::DropNetworkPolicy(_)
        | AstStmt::DropPasswordPolicy(_)
        | AstStmt::DropPgPolicy(_)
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
        | AstStmt::ExecuteImmediate { .. }
        | AstStmt::ExecuteImmediateFrom(_)
        | AstStmt::FetchCursor { .. }
        | AstStmt::GetDiagnostics { .. }
        | AstStmt::Grant(_)
        | AstStmt::Let { .. }
        | AstStmt::Loop(_)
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
        | AstStmt::MysqlUnlockTables(_)
        | AstStmt::MssqlThrow(_)
        | AstStmt::MssqlTryCatch(_)
        | AstStmt::MssqlWaitfor(_)
        | AstStmt::Null { .. }
        | AstStmt::OpenCursor { .. }
        | AstStmt::Optimize(_)
        | AstStmt::AlterPrincipal(_)
        | AstStmt::PgAlterRule(_)
        | AstStmt::PgAlterSystem(_)
        | AstStmt::PgAlterTableTriggerState(_)
        | AstStmt::PgAlterTablespace(_)
        | AstStmt::PgCluster(_)
        | AstStmt::PgCreateAggregate(_)
        | AstStmt::PgCreateOperator(_)
        | AstStmt::CreatePrincipal(_)
        | AstStmt::PgCreateRule(_)
        | AstStmt::MssqlCreateRule(_)
        | AstStmt::ExecuteTask(_)
        | AstStmt::MysqlCreateLoadableFunction(_)
        | AstStmt::MysqlAdmin(_)
        | AstStmt::PgCreateTablespace(_)
        | AstStmt::PgDeallocate(_)
        | AstStmt::PgDiscard(_)
        | AstStmt::PgDropExtension(_)
        | AstStmt::PgAlterExtension(_)
        | AstStmt::PgDropIndex(_)
        | AstStmt::PgDropOwned(_)
        | AstStmt::DropPrincipal(_)
        | AstStmt::PgDropRule(_)
        | AstStmt::PgDropSequence(_)
        | AstStmt::PgDropTablespace(_)
        | AstStmt::PgDropType(_)
        | AstStmt::PgPrepare(_)
        | AstStmt::PgExecute(_)
        | AstStmt::PgListen(_)
        | AstStmt::PgLockTable(_)
        | AstStmt::PgNotify(_)
        | AstStmt::PgPublication(_)
        | AstStmt::PgReassignOwned(_)
        | AstStmt::Refresh(_)
        | AstStmt::PgSubscription(_)
        | AstStmt::PgUnlisten(_)
        | AstStmt::PipeChain { .. }
        | AstStmt::Reconfigure { .. }
        | AstStmt::MssqlServerCommand { .. }
        | AstStmt::Reindex(_)
        | AstStmt::RepairTable(_)
        | AstStmt::Resignal { .. }
        | AstStmt::Restore(_)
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
        | AstStmt::CreateFileFormat(_)
        | AstStmt::AlterFileFormat(_)
        | AstStmt::UndropTag(_)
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
        | AstStmt::CreateAlert(_)
        | AstStmt::CreateDataMetricFunction(_)
        | AstStmt::CreateReplicationFailoverGroup(_)
        | AstStmt::AlterAlert(_)
        | AstStmt::Use(_)
        | AstStmt::Vacuum(_) => Lowering::DDL,
    }
}

/// Route a query-bearing or policy-DDL-with-predicates statement
/// through the relational lowering entry point and wrap the result as
/// [`LoweredStatement::Rel`].
fn lower_via_rel(stmt: &AstStmt, inputs: &IrLowerInputs) -> Result<LoweredStatement, LowerError> {
    let (plan, catalog_ctx, bindings, facts, policy_facts) = lower_query_with_declared_names(
        stmt,
        inputs.source,
        inputs.strict,
        inputs.func_catalog,
        inputs.session,
        inputs.catalog,
        inputs.model_catalog,
        AroundStatement {
            holes: inputs.holes,
            ..AroundStatement::under(inputs.meaning)
        },
    )?;
    Ok(LoweredStatement::Rel {
        plan,
        bindings,
        catalog_ctx,
        facts,
        policy_facts,
    })
}

/// Place the name of the object `plan` acts on in `session` where its kind
/// is placed there ([`placed_in_session`]), as the relational lowering
/// places every relation it names, so a statement is named alike whichever
/// arm lowers it. Other objects, and a name the
/// statement computes when it runs (`IDENTIFIER(:t)`), keep the name as
/// written.
fn place_relation_target(
    plan: &mut crate::ir::ddl_plan::DdlPlan,
    session: &SessionContext,
    holds: crate::dialect::SchemaHolds,
    source: &str,
) {
    if !placed_in_session(plan.object_kind, holds) {
        return;
    }
    if let Some(target) = plan.target.as_mut() {
        let at_run_time = crate::ir::utils::slice_span(source, target.span)
            .is_some_and(crate::ir::utils::written_at_run_time);
        // A table the session holds, or the dialect's for temporary
        // tables, takes no part from it.
        if !at_run_time {
            target
                .scope
                .place(session, &mut target.db, &mut target.schema);
        }
    }
}

/// Whether an object of `kind` named without its catalog and schema is the
/// one of that name in the session's: one created in a schema, as the
/// dialects document it; `holds` says which of those that differ are.
pub(crate) fn placed_in_session(
    kind: crate::facts::identity::ObjectKind,
    holds: crate::dialect::SchemaHolds,
) -> bool {
    use crate::facts::identity::ObjectKind;
    match kind {
        ObjectKind::Table
        | ObjectKind::View
        | ObjectKind::MaterializedView
        | ObjectKind::DynamicTable
        | ObjectKind::ExternalTable
        | ObjectKind::Procedure
        | ObjectKind::Function
        | ObjectKind::Routine
        | ObjectKind::Stage
        | ObjectKind::FileFormat
        | ObjectKind::Pipe
        | ObjectKind::Stream
        | ObjectKind::Task
        | ObjectKind::Alert
        | ObjectKind::NetworkRule
        | ObjectKind::Secret
        | ObjectKind::Sequence
        | ObjectKind::DataMetricFunction
        | ObjectKind::PgDomain
        | ObjectKind::PgType
        | ObjectKind::Volume
        | ObjectKind::Synonym
        | ObjectKind::Notebook
        | ObjectKind::CortexSearchService
        | ObjectKind::GitRepository
        | ObjectKind::ImageRepository
        | ObjectKind::Model
        | ObjectKind::Contact
        | ObjectKind::Service
        | ObjectKind::Streamlit
        | ObjectKind::SemanticView => true,
        ObjectKind::MaskingPolicy
        | ObjectKind::RowAccessPolicy
        | ObjectKind::SessionPolicy
        | ObjectKind::PasswordPolicy
        | ObjectKind::AggregationPolicy
        | ObjectKind::ProjectionPolicy
        | ObjectKind::JoinPolicy
        | ObjectKind::AuthenticationPolicy
        | ObjectKind::PackagesPolicy
        | ObjectKind::PrivacyPolicy => holds.policies,
        ObjectKind::Tag => holds.tags,
        ObjectKind::Dataset => holds.datasets,
        ObjectKind::Statistics => holds.statistics,
        // In a database, an account or a server; on a table (an index, a
        // trigger, a rule); or in a place no page read here states.
        ObjectKind::Schema
        | ObjectKind::Database
        | ObjectKind::Trigger
        | ObjectKind::StoragePath
        | ObjectKind::Flow
        | ObjectKind::ApiIntegration
        | ObjectKind::StorageIntegration
        | ObjectKind::ExternalAccessIntegration
        | ObjectKind::NotificationIntegration
        | ObjectKind::SecurityIntegration
        | ObjectKind::CatalogIntegration
        | ObjectKind::Warehouse
        | ObjectKind::ResourceMonitor
        | ObjectKind::Role
        | ObjectKind::User
        | ObjectKind::Share
        | ObjectKind::Recipient
        | ObjectKind::Provider
        | ObjectKind::AccessPolicy
        | ObjectKind::Account
        | ObjectKind::Session
        | ObjectKind::NetworkPolicy
        | ObjectKind::ReplicationGroup
        | ObjectKind::PgExtension
        | ObjectKind::PgPublication
        | ObjectKind::PgSubscription
        | ObjectKind::PgRule
        | ObjectKind::BqModel
        | ObjectKind::Catalog
        | ObjectKind::ExternalLocation
        | ObjectKind::StorageCredential
        | ObjectKind::ServiceCredential
        | ObjectKind::Metastore
        | ObjectKind::AnyFile
        | ObjectKind::AnonymousFunction
        | ObjectKind::Datashare
        | ObjectKind::Index
        | ObjectKind::Group
        | ObjectKind::ExternalSchema
        | ObjectKind::FailoverGroup
        | ObjectKind::Listing
        | ObjectKind::Workspace
        | ObjectKind::Agent
        | ObjectKind::CortexExtension
        | ObjectKind::DbtProject
        | ObjectKind::DcmProject
        | ObjectKind::Experiment
        | ObjectKind::Gateway
        | ObjectKind::MaintenancePolicy
        | ObjectKind::McpServer
        | ObjectKind::ExternalMcpServer
        | ObjectKind::ModelMonitor
        | ObjectKind::RestrictedSessionScope
        | ObjectKind::Snapshot
        | ObjectKind::ClassInstance
        | ObjectKind::SnapshotPolicy
        | ObjectKind::SnapshotSet
        | ObjectKind::StorageLifecyclePolicy
        | ObjectKind::ApplicationService
        | ObjectKind::ArtifactRepository
        | ObjectKind::OrganizationProfile
        | ObjectKind::Application
        | ObjectKind::ApplicationPackage
        | ObjectKind::ComputePool
        | ObjectKind::ExternalVolume
        | ObjectKind::Connection
        | ObjectKind::Integration
        | ObjectKind::Generic => false,
    }
}

/// Whether an object of `kind` is a relation: a table or a view of any
/// sort.
pub(crate) fn names_a_relation(kind: crate::facts::identity::ObjectKind) -> bool {
    use crate::facts::identity::ObjectKind;
    match kind {
        ObjectKind::Table
        | ObjectKind::View
        | ObjectKind::MaterializedView
        | ObjectKind::DynamicTable
        | ObjectKind::ExternalTable => true,
        ObjectKind::Schema
        | ObjectKind::Database
        | ObjectKind::Tag
        | ObjectKind::Procedure
        | ObjectKind::Function
        | ObjectKind::Routine
        | ObjectKind::Trigger
        | ObjectKind::Stage
        | ObjectKind::StoragePath
        | ObjectKind::FileFormat
        | ObjectKind::Pipe
        | ObjectKind::Flow
        | ObjectKind::Stream
        | ObjectKind::ApiIntegration
        | ObjectKind::StorageIntegration
        | ObjectKind::ExternalAccessIntegration
        | ObjectKind::NotificationIntegration
        | ObjectKind::SecurityIntegration
        | ObjectKind::CatalogIntegration
        | ObjectKind::Warehouse
        | ObjectKind::Task
        | ObjectKind::Alert
        | ObjectKind::NetworkRule
        | ObjectKind::ResourceMonitor
        | ObjectKind::Secret
        | ObjectKind::Sequence
        | ObjectKind::Role
        | ObjectKind::User
        | ObjectKind::Share
        | ObjectKind::Recipient
        | ObjectKind::Provider
        | ObjectKind::AccessPolicy
        | ObjectKind::Account
        | ObjectKind::Session
        | ObjectKind::MaskingPolicy
        | ObjectKind::RowAccessPolicy
        | ObjectKind::NetworkPolicy
        | ObjectKind::SessionPolicy
        | ObjectKind::PasswordPolicy
        | ObjectKind::AggregationPolicy
        | ObjectKind::ProjectionPolicy
        | ObjectKind::JoinPolicy
        | ObjectKind::DataMetricFunction
        | ObjectKind::ReplicationGroup
        | ObjectKind::AuthenticationPolicy
        | ObjectKind::PgExtension
        | ObjectKind::PgDomain
        | ObjectKind::PgType
        | ObjectKind::PgPublication
        | ObjectKind::PgSubscription
        | ObjectKind::PgRule
        | ObjectKind::BqModel
        | ObjectKind::Catalog
        | ObjectKind::Volume
        | ObjectKind::ExternalLocation
        | ObjectKind::ServiceCredential
        | ObjectKind::StorageCredential
        | ObjectKind::Metastore
        | ObjectKind::AnyFile
        | ObjectKind::AnonymousFunction
        | ObjectKind::Datashare
        | ObjectKind::Index
        | ObjectKind::Statistics
        | ObjectKind::Group
        | ObjectKind::ExternalSchema
        | ObjectKind::FailoverGroup
        | ObjectKind::Synonym
        | ObjectKind::Listing
        | ObjectKind::Notebook
        | ObjectKind::Workspace
        | ObjectKind::Agent
        | ObjectKind::CortexExtension
        | ObjectKind::CortexSearchService
        | ObjectKind::Dataset
        | ObjectKind::DbtProject
        | ObjectKind::DcmProject
        | ObjectKind::Experiment
        | ObjectKind::Gateway
        | ObjectKind::GitRepository
        | ObjectKind::ImageRepository
        | ObjectKind::MaintenancePolicy
        | ObjectKind::McpServer
        | ObjectKind::ExternalMcpServer
        | ObjectKind::Model
        | ObjectKind::ModelMonitor
        | ObjectKind::PackagesPolicy
        | ObjectKind::PrivacyPolicy
        | ObjectKind::RestrictedSessionScope
        | ObjectKind::Snapshot
        | ObjectKind::ClassInstance
        | ObjectKind::SnapshotPolicy
        | ObjectKind::SnapshotSet
        | ObjectKind::StorageLifecyclePolicy
        | ObjectKind::ApplicationService
        | ObjectKind::ArtifactRepository
        | ObjectKind::Contact
        | ObjectKind::OrganizationProfile
        | ObjectKind::Application
        | ObjectKind::ApplicationPackage
        | ObjectKind::ComputePool
        | ObjectKind::ExternalVolume
        | ObjectKind::Connection
        | ObjectKind::Service
        | ObjectKind::Streamlit
        | ObjectKind::SemanticView
        | ObjectKind::Integration
        | ObjectKind::Generic => false,
    }
}

/// Route a non-query DDL statement through [`lower_ddl_stmt`] and wrap
/// the result as [`LoweredStatement::Ddl`].
///
/// The caller's closed-enum match guarantees `stmt` is a variant for
/// which `lower_ddl_stmt` returns `Some(_)`. The structural fall-back
/// to `LowerError::opaque` covers the typed compiler-enforced
/// invariant: if `lower_ddl_stmt` ever changes to return `None` for a
/// variant the Ddl arm routes here, the typed `Err` surface keeps
/// downstream callers from observing an inconsistent attachment shape.
fn lower_via_ddl(stmt: &AstStmt, inputs: &IrLowerInputs) -> Result<LoweredStatement, LowerError> {
    match lower_ddl_stmt(stmt, inputs) {
        Some(mut plan) => {
            let holds = inputs.meaning.schema_holds;
            place_relation_target(&mut plan, inputs.session, holds, inputs.source);
            let privilege_plan = stmt
                .privilege()
                .map(super::privilege_plan::lower_privilege_statement);
            Ok(LoweredStatement::Ddl {
                plan,
                privilege_plan,
            })
        }
        None => Err(LowerError::opaque(
            stmt.span(),
            OpaqueReason::NonSelectTopLevel,
        )),
    }
}
