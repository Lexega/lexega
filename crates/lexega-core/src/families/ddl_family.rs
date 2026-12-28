// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which DDL family reads a statement, and what its selection reads
//! ([`DdlFamily`]).

use crate::{ast, facts, ir, lexer};

/// The family of facts that reads a statement, with what its selection
/// lowered: one per family [`ddl_statement_facts`](crate::families::ddl_facts::ddl_statement_facts) dispatches on.
pub enum DdlFamily<'s> {
    Stage(ir::StagePlan),
    DynamicTable(ir::DynamicTablePlan),
    Table(ir::TablePlan, Option<&'s ast::AstObjectRef>),
    TableMaintenance(ir::TableMaintenancePlan),
    View(facts::extract::ViewDdlKind),
    Pipe(ir::PipePlan),
    Tag(ir::TagPlan),
    FileFormat(ir::FileFormatPlan),
    Session(ir::SessionPlan),
    Stream(ir::StreamPlan),
    NetworkRule(ir::NetworkRulePlan),
    ResourceMonitor(ir::ResourceMonitorPlan),
    ComputePool(ir::ComputePoolPlan),
    GitRepository(ir::GitRepositoryPlan),
    CreateExternalFunction(&'s ast::types::AstCreateExternalFunction),
    ImageRepository(ir::ImageRepositoryPlan),
    Streamlit(ir::StreamlitPlan),
    Service(ir::ServicePlan),
    Notebook(ir::NotebookPlan),
    SemanticView(ir::SemanticViewPlan),
    CortexSearchService(ir::CortexSearchServicePlan),
    McpServer(ir::McpServerPlan),
    ApplicationPackage(ir::ApplicationPackagePlan),
    Application(ir::ApplicationPlan),
    Listing(ir::ListingPlan),
    ManagedAccount(ir::ManagedAccountPlan),
    OrgAccount(ir::OrgAccountPlan),
    StageFileCommand(&'s ast::types::AstStageFileCommand),
    Secret(ir::SecretPlan),
    Share(ir::SharePlan),
    Datashare(ir::DatasharePlan),
    Schema(ir::SchemaPlan),
    Catalog(ir::CatalogPlan),
    Use(ir::UsePlan),
    Task(ir::TaskPlan),
    Alert(ir::AlertPlan),
    Dmf(ir::DataMetricFunctionPlan),
    ReplGroup(ir::ReplicationFailoverGroupPlan),
    Function(ir::FunctionPlan),
    Procedure(ir::ProcedurePlan),
    Database(ir::DatabasePlan),
    Warehouse(ir::WarehousePlan),
    StorageCredential(ir::StorageCredentialPlan),
    Volume(ir::VolumePlan),
    ExternalLocation(ir::ExternalLocationPlan),
    AbacPolicy(ir::AbacPolicyPlan),
    Connection(ir::ConnectionPlan),
    MssqlCreateExternalDataSource(&'s ast::types::AstMssqlCreateExternalDataSource),
    MssqlAlterExternalDataSource(&'s ast::types::AstMssqlAlterExternalDataSource),
    ForeignServer(ir::ForeignServerPlan),
    MssqlAlterServerConfiguration(&'s ast::types::AstMssqlAlterServerConfiguration),
    MysqlLoadData(&'s ast::types::AstMysqlLoadData),
    Event(ir::EventPlan),
    CreateMysqlTrigger(&'s ast::types::AstCreateMysqlTrigger),
    CreateMssqlTrigger(&'s ast::types::AstCreateMssqlTrigger),
    CreateForeignTable(&'s ast::types::AstCreateForeignTable),
    ImportForeignSchema(&'s ast::types::AstImportForeignSchema),
    UserMapping(ir::UserMappingPlan),
    Flow(ir::FlowPlan),
    Policy(ir::PolicyPlan, facts::extract::PolicyDialectOrigin),
    Integration(ir::IntegrationPlan),
    /// A statement whose facts one [`facts::extract::DdlPlanKind`] names.
    Plan(facts::extract::DdlPlanKind),
    MssqlBackup(&'s ast::types::AstMssqlBackup),
    MssqlDbcc(&'s ast::types::AstMssqlDbcc),
    MssqlKeyManagement(&'s ast::types::AstMssqlKeyManagement),
    MssqlSecurityPolicy(&'s ast::types::AstMssqlSecurityPolicy),
    MssqlKeyBackup(&'s ast::types::AstMssqlKeyBackup),
    MssqlAssembly(&'s ast::types::AstMssqlAssembly),
    MssqlAddSignature(&'s ast::types::AstMssqlAddSignature),
    MssqlAlterServiceMasterKey(&'s ast::types::AstMssqlAlterServiceMasterKey),
    PgAlterDefaultPrivileges(&'s ast::types::AstPgAlterDefaultPrivileges),
    MssqlRestore(&'s ast::types::AstMssqlRestore),
    PgCopy(&'s ast::types::AstPgCopy),
    Bq(facts::extract::BqDdlKind),
    Mssql(facts::extract::MssqlDdlKind),
    Principal,
    CommentOn(&'s ast::types::AstCommentOn),
    Show,
    ExecuteImmediate(&'s lexer::Span),
    ExecuteImmediateFrom(&'s ast::types::AstExecuteImmediateFrom),
    PgPrepare(&'s ast::types::AstPgPrepare),
    MssqlExecuteAs(&'s ast::types::AstMssqlExecuteAs),
    MssqlRevert(&'s lexer::Span),
    MssqlSetuser(&'s ast::types::AstMssqlSetuser),
    MssqlAuditDdl(&'s ast::types::AstMssqlAuditDdl),
    MssqlEventDdl(&'s ast::types::AstMssqlEventDdl),
    MssqlSecurityObjectDdl(&'s ast::types::AstMssqlSecurityObjectDdl),
    MssqlExec(&'s ast::types::AstMssqlExec),
    Call(&'s lexer::Span, &'s lexer::Span, &'s [ast::AstCallArg]),
    Stub(Stub),
    /// Read by the query reading.
    Query,
    Declare(&'s [ast::AstDeclaredVariable]),
    /// A cursor declaration; its query is read by the query reading.
    Cursor(ir::CursorPlan),
    DeclareTable(&'s ast::AstIdentifier, &'s lexer::Span),
    CreateFunction(&'s ast::types::AstCreateFunctionStmt),
    CreateTableFunction(&'s ast::types::AstCreateTableFunctionStmt),
    CreateProcedure(&'s ast::types::AstCreateProcedureStmt),
    /// A GRANT, REVOKE, DENY or ALTER AUTHORIZATION, read at any depth.
    Privilege(ir::privilege_plan::PrivilegePlan),
    /// A `DECLARE … HANDLER`.
    Handler(&'s ast::types::AstDeclareHandlerStmt),
    AlterUser(&'s ast::types::AstAlterUser),
    AlterAccount(&'s ast::types::AstAlterAccount),
    /// Text not parsed as a statement, or a batch separator.
    Unparsed,
    /// Read by no family, and named by no kind: its record is the query
    /// reading's, of kind `opaque`.
    Unread,
}

/// The reader of a family: the entry point whose facts it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FamilyReader {
    /// The DDL families.
    Ddl,
    /// GRANT, REVOKE, DENY and ALTER AUTHORIZATION.
    Privilege,
    /// `ALTER USER` and `ALTER ACCOUNT`.
    PolicyAttachment,
    /// No family reads it.
    None,
}

/// What a statement of a table's family does to it ([`DdlFamily::of_a_table`]).
pub(crate) enum TableFamily {
    /// Makes, alters, renames, empties or drops it.
    Changes(ir::TablePlan),
    /// Maintains the table named, which stays as it is.
    Maintains(Option<ir::TableTarget>),
}

impl DdlFamily<'_> {
    /// What the statement does to a table, where its family is a table's.
    pub(crate) fn of_a_table(self) -> Option<TableFamily> {
        match self {
            DdlFamily::Table(plan, _) => Some(TableFamily::Changes(plan)),
            DdlFamily::TableMaintenance(plan) => Some(TableFamily::Maintains(plan.target)),
            DdlFamily::Stage(..)
            | DdlFamily::DynamicTable(..)
            | DdlFamily::View(..)
            | DdlFamily::Pipe(..)
            | DdlFamily::Tag(..)
            | DdlFamily::FileFormat(..)
            | DdlFamily::Session(..)
            | DdlFamily::Stream(..)
            | DdlFamily::NetworkRule(..)
            | DdlFamily::ResourceMonitor(..)
            | DdlFamily::ComputePool(..)
            | DdlFamily::GitRepository(..)
            | DdlFamily::CreateExternalFunction(..)
            | DdlFamily::ImageRepository(..)
            | DdlFamily::Streamlit(..)
            | DdlFamily::Service(..)
            | DdlFamily::Notebook(..)
            | DdlFamily::SemanticView(..)
            | DdlFamily::CortexSearchService(..)
            | DdlFamily::McpServer(..)
            | DdlFamily::ApplicationPackage(..)
            | DdlFamily::Application(..)
            | DdlFamily::Listing(..)
            | DdlFamily::ManagedAccount(..)
            | DdlFamily::OrgAccount(..)
            | DdlFamily::StageFileCommand(..)
            | DdlFamily::Secret(..)
            | DdlFamily::Share(..)
            | DdlFamily::Datashare(..)
            | DdlFamily::Schema(..)
            | DdlFamily::Catalog(..)
            | DdlFamily::Use(..)
            | DdlFamily::Task(..)
            | DdlFamily::Alert(..)
            | DdlFamily::Dmf(..)
            | DdlFamily::ReplGroup(..)
            | DdlFamily::Function(..)
            | DdlFamily::Procedure(..)
            | DdlFamily::Database(..)
            | DdlFamily::Warehouse(..)
            | DdlFamily::StorageCredential(..)
            | DdlFamily::Volume(..)
            | DdlFamily::ExternalLocation(..)
            | DdlFamily::AbacPolicy(..)
            | DdlFamily::Connection(..)
            | DdlFamily::MssqlCreateExternalDataSource(..)
            | DdlFamily::MssqlAlterExternalDataSource(..)
            | DdlFamily::ForeignServer(..)
            | DdlFamily::MssqlAlterServerConfiguration(..)
            | DdlFamily::MysqlLoadData(..)
            | DdlFamily::Event(..)
            | DdlFamily::CreateMysqlTrigger(..)
            | DdlFamily::CreateMssqlTrigger(..)
            | DdlFamily::CreateForeignTable(..)
            | DdlFamily::ImportForeignSchema(..)
            | DdlFamily::UserMapping(..)
            | DdlFamily::Flow(..)
            | DdlFamily::Policy(..)
            | DdlFamily::Integration(..)
            | DdlFamily::Plan(..)
            | DdlFamily::MssqlBackup(..)
            | DdlFamily::MssqlDbcc(..)
            | DdlFamily::MssqlKeyManagement(..)
            | DdlFamily::MssqlSecurityPolicy(..)
            | DdlFamily::MssqlKeyBackup(..)
            | DdlFamily::MssqlAssembly(..)
            | DdlFamily::MssqlAddSignature(..)
            | DdlFamily::MssqlAlterServiceMasterKey(..)
            | DdlFamily::PgAlterDefaultPrivileges(..)
            | DdlFamily::MssqlRestore(..)
            | DdlFamily::PgCopy(..)
            | DdlFamily::Bq(..)
            | DdlFamily::Mssql(..)
            | DdlFamily::Principal
            | DdlFamily::CommentOn(..)
            | DdlFamily::Show
            | DdlFamily::ExecuteImmediate(..)
            | DdlFamily::ExecuteImmediateFrom(..)
            | DdlFamily::PgPrepare(..)
            | DdlFamily::MssqlExecuteAs(..)
            | DdlFamily::MssqlRevert(..)
            | DdlFamily::MssqlSetuser(..)
            | DdlFamily::MssqlAuditDdl(..)
            | DdlFamily::MssqlEventDdl(..)
            | DdlFamily::MssqlSecurityObjectDdl(..)
            | DdlFamily::MssqlExec(..)
            | DdlFamily::Call(..)
            | DdlFamily::Stub(..)
            | DdlFamily::Query
            | DdlFamily::Declare(..)
            | DdlFamily::Cursor(..)
            | DdlFamily::DeclareTable(..)
            | DdlFamily::CreateFunction(..)
            | DdlFamily::CreateTableFunction(..)
            | DdlFamily::CreateProcedure(..)
            | DdlFamily::Privilege(..)
            | DdlFamily::Handler(..)
            | DdlFamily::AlterUser(..)
            | DdlFamily::AlterAccount(..)
            | DdlFamily::Unparsed
            | DdlFamily::Unread => None,
        }
    }

    /// The span of each text its plan was given and did not read: an MCP
    /// server's specification that is no YAML mapping. Text the parser kept
    /// as written is the statement's own ([`ast::AstStmt::unread`]).
    pub(super) fn unread(&self) -> Vec<lexer::token::Span> {
        match self {
            DdlFamily::McpServer(plan) => match (&plan.specification, plan.specification_span) {
                (Some(ir::McpSpecificationIr::Unread), Some(span)) => vec![span],
                (
                    Some(ir::McpSpecificationIr::Unread | ir::McpSpecificationIr::Read { .. })
                    | None,
                    _,
                ) => Vec::new(),
            },
            DdlFamily::Stage(..)
            | DdlFamily::DynamicTable(..)
            | DdlFamily::Table(..)
            | DdlFamily::TableMaintenance(..)
            | DdlFamily::View(..)
            | DdlFamily::Pipe(..)
            | DdlFamily::Tag(..)
            | DdlFamily::FileFormat(..)
            | DdlFamily::Session(..)
            | DdlFamily::Stream(..)
            | DdlFamily::NetworkRule(..)
            | DdlFamily::ResourceMonitor(..)
            | DdlFamily::ComputePool(..)
            | DdlFamily::GitRepository(..)
            | DdlFamily::CreateExternalFunction(..)
            | DdlFamily::ImageRepository(..)
            | DdlFamily::Streamlit(..)
            | DdlFamily::Service(..)
            | DdlFamily::Notebook(..)
            | DdlFamily::SemanticView(..)
            | DdlFamily::CortexSearchService(..)
            | DdlFamily::ApplicationPackage(..)
            | DdlFamily::Application(..)
            | DdlFamily::Listing(..)
            | DdlFamily::ManagedAccount(..)
            | DdlFamily::OrgAccount(..)
            | DdlFamily::StageFileCommand(..)
            | DdlFamily::Secret(..)
            | DdlFamily::Share(..)
            | DdlFamily::Datashare(..)
            | DdlFamily::Schema(..)
            | DdlFamily::Catalog(..)
            | DdlFamily::Use(..)
            | DdlFamily::Task(..)
            | DdlFamily::Alert(..)
            | DdlFamily::Dmf(..)
            | DdlFamily::ReplGroup(..)
            | DdlFamily::Function(..)
            | DdlFamily::Procedure(..)
            | DdlFamily::Database(..)
            | DdlFamily::Warehouse(..)
            | DdlFamily::StorageCredential(..)
            | DdlFamily::Volume(..)
            | DdlFamily::ExternalLocation(..)
            | DdlFamily::AbacPolicy(..)
            | DdlFamily::Connection(..)
            | DdlFamily::MssqlCreateExternalDataSource(..)
            | DdlFamily::MssqlAlterExternalDataSource(..)
            | DdlFamily::ForeignServer(..)
            | DdlFamily::MssqlAlterServerConfiguration(..)
            | DdlFamily::MysqlLoadData(..)
            | DdlFamily::Event(..)
            | DdlFamily::CreateMysqlTrigger(..)
            | DdlFamily::CreateMssqlTrigger(..)
            | DdlFamily::CreateForeignTable(..)
            | DdlFamily::ImportForeignSchema(..)
            | DdlFamily::UserMapping(..)
            | DdlFamily::Flow(..)
            | DdlFamily::Policy(..)
            | DdlFamily::Integration(..)
            | DdlFamily::Plan(..)
            | DdlFamily::MssqlBackup(..)
            | DdlFamily::MssqlDbcc(..)
            | DdlFamily::MssqlKeyManagement(..)
            | DdlFamily::MssqlSecurityPolicy(..)
            | DdlFamily::MssqlKeyBackup(..)
            | DdlFamily::MssqlAssembly(..)
            | DdlFamily::MssqlAddSignature(..)
            | DdlFamily::MssqlAlterServiceMasterKey(..)
            | DdlFamily::PgAlterDefaultPrivileges(..)
            | DdlFamily::MssqlRestore(..)
            | DdlFamily::PgCopy(..)
            | DdlFamily::Bq(..)
            | DdlFamily::Mssql(..)
            | DdlFamily::CommentOn(..)
            | DdlFamily::ExecuteImmediate(..)
            | DdlFamily::ExecuteImmediateFrom(..)
            | DdlFamily::PgPrepare(..)
            | DdlFamily::MssqlExecuteAs(..)
            | DdlFamily::MssqlRevert(..)
            | DdlFamily::MssqlSetuser(..)
            | DdlFamily::MssqlAuditDdl(..)
            | DdlFamily::MssqlEventDdl(..)
            | DdlFamily::MssqlSecurityObjectDdl(..)
            | DdlFamily::MssqlExec(..)
            | DdlFamily::Call(..)
            | DdlFamily::Stub(..)
            | DdlFamily::Declare(..)
            | DdlFamily::DeclareTable(..)
            | DdlFamily::Cursor(..)
            | DdlFamily::CreateFunction(..)
            | DdlFamily::CreateTableFunction(..)
            | DdlFamily::CreateProcedure(..)
            | DdlFamily::Privilege(..)
            | DdlFamily::Handler(..)
            | DdlFamily::AlterUser(..)
            | DdlFamily::AlterAccount(..)
            | DdlFamily::Principal
            | DdlFamily::Show
            | DdlFamily::Query
            | DdlFamily::Unparsed
            | DdlFamily::Unread => Vec::new(),
        }
    }

    /// The reader whose facts this family's are.
    pub(super) fn reader(&self) -> FamilyReader {
        match self {
            DdlFamily::Stage(..)
            | DdlFamily::DynamicTable(..)
            | DdlFamily::Table(..)
            | DdlFamily::TableMaintenance(..)
            | DdlFamily::View(..)
            | DdlFamily::Pipe(..)
            | DdlFamily::Tag(..)
            | DdlFamily::FileFormat(..)
            | DdlFamily::Session(..)
            | DdlFamily::Stream(..)
            | DdlFamily::NetworkRule(..)
            | DdlFamily::ResourceMonitor(..)
            | DdlFamily::ComputePool(..)
            | DdlFamily::GitRepository(..)
            | DdlFamily::CreateExternalFunction(..)
            | DdlFamily::ImageRepository(..)
            | DdlFamily::Streamlit(..)
            | DdlFamily::Service(..)
            | DdlFamily::Notebook(..)
            | DdlFamily::SemanticView(..)
            | DdlFamily::CortexSearchService(..)
            | DdlFamily::McpServer(..)
            | DdlFamily::ApplicationPackage(..)
            | DdlFamily::Application(..)
            | DdlFamily::Listing(..)
            | DdlFamily::ManagedAccount(..)
            | DdlFamily::OrgAccount(..)
            | DdlFamily::StageFileCommand(..)
            | DdlFamily::Secret(..)
            | DdlFamily::Share(..)
            | DdlFamily::Datashare(..)
            | DdlFamily::Schema(..)
            | DdlFamily::Catalog(..)
            | DdlFamily::Use(..)
            | DdlFamily::Task(..)
            | DdlFamily::Alert(..)
            | DdlFamily::Dmf(..)
            | DdlFamily::ReplGroup(..)
            | DdlFamily::Function(..)
            | DdlFamily::Procedure(..)
            | DdlFamily::Database(..)
            | DdlFamily::Warehouse(..)
            | DdlFamily::StorageCredential(..)
            | DdlFamily::Volume(..)
            | DdlFamily::ExternalLocation(..)
            | DdlFamily::AbacPolicy(..)
            | DdlFamily::Connection(..)
            | DdlFamily::MssqlCreateExternalDataSource(..)
            | DdlFamily::MssqlAlterExternalDataSource(..)
            | DdlFamily::ForeignServer(..)
            | DdlFamily::MssqlAlterServerConfiguration(..)
            | DdlFamily::MysqlLoadData(..)
            | DdlFamily::Event(..)
            | DdlFamily::CreateMysqlTrigger(..)
            | DdlFamily::CreateMssqlTrigger(..)
            | DdlFamily::CreateForeignTable(..)
            | DdlFamily::ImportForeignSchema(..)
            | DdlFamily::UserMapping(..)
            | DdlFamily::Flow(..)
            | DdlFamily::Policy(..)
            | DdlFamily::Integration(..)
            | DdlFamily::Plan(..)
            | DdlFamily::MssqlBackup(..)
            | DdlFamily::MssqlDbcc(..)
            | DdlFamily::MssqlKeyManagement(..)
            | DdlFamily::MssqlSecurityPolicy(..)
            | DdlFamily::MssqlKeyBackup(..)
            | DdlFamily::MssqlAssembly(..)
            | DdlFamily::MssqlAddSignature(..)
            | DdlFamily::MssqlAlterServiceMasterKey(..)
            | DdlFamily::PgAlterDefaultPrivileges(..)
            | DdlFamily::MssqlRestore(..)
            | DdlFamily::PgCopy(..)
            | DdlFamily::Bq(..)
            | DdlFamily::Mssql(..)
            | DdlFamily::Principal
            | DdlFamily::CommentOn(..)
            | DdlFamily::Show
            | DdlFamily::ExecuteImmediate(..)
            | DdlFamily::ExecuteImmediateFrom(..)
            | DdlFamily::PgPrepare(..)
            | DdlFamily::MssqlExecuteAs(..)
            | DdlFamily::MssqlRevert(..)
            | DdlFamily::MssqlSetuser(..)
            | DdlFamily::MssqlAuditDdl(..)
            | DdlFamily::MssqlEventDdl(..)
            | DdlFamily::MssqlSecurityObjectDdl(..)
            | DdlFamily::MssqlExec(..)
            | DdlFamily::Call(..)
            | DdlFamily::Stub(..)
            | DdlFamily::CreateFunction(..)
            | DdlFamily::CreateTableFunction(..)
            | DdlFamily::CreateProcedure(..)
            | DdlFamily::Handler(..) => FamilyReader::Ddl,
            DdlFamily::Declare(..) | DdlFamily::DeclareTable(..) | DdlFamily::Cursor(..) => {
                FamilyReader::Ddl
            }
            DdlFamily::Privilege(..) => FamilyReader::Privilege,
            DdlFamily::AlterUser(..) | DdlFamily::AlterAccount(..) => {
                FamilyReader::PolicyAttachment
            }
            DdlFamily::Query | DdlFamily::Unparsed | DdlFamily::Unread => FamilyReader::None,
        }
    }

    /// Whether the statement may create, drop or rename a namespace: a
    /// schema's, a catalog's or a database's statement, or a `DROP` of an
    /// object no family reads, which may be one of them.
    pub(crate) fn may_change_a_namespace(&self) -> bool {
        use facts::extract::CommandKind as C;
        match self {
            DdlFamily::Schema(..)
            | DdlFamily::Catalog(..)
            | DdlFamily::Database(..)
            | DdlFamily::Stub(Stub::Command(C::DropObject)) => true,
            DdlFamily::Stub(Stub::KindOnly(..)) => false,
            DdlFamily::Stub(Stub::Command(
                C::Call
                | C::CreateSnapshot
                | C::CreateClassInstance
                | C::AlterSnapshot
                | C::DropSnapshot
                | C::CreateContact
                | C::AlterContact
                | C::DropContact
                | C::UndropTable
                | C::UndropVolume
                | C::UndropSchema
                | C::UndropDatabase
                | C::UndropType
                | C::Analyze
                | C::DbxSetTag
                | C::DbxUnsetTag
                | C::DbxCreateWidget
                | C::DbxRemoveWidget
                | C::DbxCacheSelect
                | C::DbxClearCache
                | C::DbxInsertDirectory
                | C::DbxConvertToDelta
                | C::DbxReorg
                | C::DbxSync
                | C::DbxGenerate
                | C::DbxCreateBloomFilterIndex
                | C::DbxDropBloomFilterIndex
                | C::DbxList(..)
                | C::Refresh
                | C::DbxCreateRecipient { .. }
                | C::DbxAlterRecipient { .. }
                | C::DbxAlterProvider { .. }
                | C::DbxAdd(..)
                | C::DbxFsckRepair
                | C::DbxRepairPrivileges
                | C::DbxLoadData
                | C::Cluster
                | C::OptimizeTable
                | C::CheckTable
                | C::ChecksumTable
                | C::RepairTable
                | C::Prepare
                | C::Execute
                | C::Deallocate
                | C::CreateVectorIndex
                | C::AlterStream
                | C::AlterReplicationGroup
                | C::AlterFailoverGroup
                | C::MssqlExec
                | C::Describe { .. }
                | C::OpenCursor
                | C::FetchCursor
                | C::CloseCursor
                | C::Listen
                | C::Notify
                | C::Unlisten
                | C::Savepoint,
            )) => false,
            DdlFamily::Stage(..)
            | DdlFamily::DynamicTable(..)
            | DdlFamily::Table(..)
            | DdlFamily::TableMaintenance(..)
            | DdlFamily::View(..)
            | DdlFamily::Pipe(..)
            | DdlFamily::Tag(..)
            | DdlFamily::FileFormat(..)
            | DdlFamily::Session(..)
            | DdlFamily::Stream(..)
            | DdlFamily::NetworkRule(..)
            | DdlFamily::ResourceMonitor(..)
            | DdlFamily::ComputePool(..)
            | DdlFamily::GitRepository(..)
            | DdlFamily::CreateExternalFunction(..)
            | DdlFamily::ImageRepository(..)
            | DdlFamily::Streamlit(..)
            | DdlFamily::Service(..)
            | DdlFamily::Notebook(..)
            | DdlFamily::SemanticView(..)
            | DdlFamily::CortexSearchService(..)
            | DdlFamily::McpServer(..)
            | DdlFamily::ApplicationPackage(..)
            | DdlFamily::Application(..)
            | DdlFamily::Listing(..)
            | DdlFamily::ManagedAccount(..)
            | DdlFamily::OrgAccount(..)
            | DdlFamily::StageFileCommand(..)
            | DdlFamily::Secret(..)
            | DdlFamily::Share(..)
            | DdlFamily::Datashare(..)
            | DdlFamily::Use(..)
            | DdlFamily::Task(..)
            | DdlFamily::Alert(..)
            | DdlFamily::Dmf(..)
            | DdlFamily::ReplGroup(..)
            | DdlFamily::Function(..)
            | DdlFamily::Procedure(..)
            | DdlFamily::Warehouse(..)
            | DdlFamily::StorageCredential(..)
            | DdlFamily::Volume(..)
            | DdlFamily::ExternalLocation(..)
            | DdlFamily::AbacPolicy(..)
            | DdlFamily::Connection(..)
            | DdlFamily::MssqlCreateExternalDataSource(..)
            | DdlFamily::MssqlAlterExternalDataSource(..)
            | DdlFamily::ForeignServer(..)
            | DdlFamily::MssqlAlterServerConfiguration(..)
            | DdlFamily::MysqlLoadData(..)
            | DdlFamily::Event(..)
            | DdlFamily::CreateMysqlTrigger(..)
            | DdlFamily::CreateMssqlTrigger(..)
            | DdlFamily::CreateForeignTable(..)
            | DdlFamily::ImportForeignSchema(..)
            | DdlFamily::UserMapping(..)
            | DdlFamily::Flow(..)
            | DdlFamily::Policy(..)
            | DdlFamily::Integration(..)
            | DdlFamily::Plan(..)
            | DdlFamily::MssqlBackup(..)
            | DdlFamily::MssqlDbcc(..)
            | DdlFamily::MssqlKeyManagement(..)
            | DdlFamily::MssqlSecurityPolicy(..)
            | DdlFamily::MssqlKeyBackup(..)
            | DdlFamily::MssqlAssembly(..)
            | DdlFamily::MssqlAddSignature(..)
            | DdlFamily::MssqlAlterServiceMasterKey(..)
            | DdlFamily::PgAlterDefaultPrivileges(..)
            | DdlFamily::MssqlRestore(..)
            | DdlFamily::PgCopy(..)
            | DdlFamily::Bq(..)
            | DdlFamily::Mssql(..)
            | DdlFamily::Principal
            | DdlFamily::CommentOn(..)
            | DdlFamily::Show
            | DdlFamily::ExecuteImmediate(..)
            | DdlFamily::ExecuteImmediateFrom(..)
            | DdlFamily::PgPrepare(..)
            | DdlFamily::MssqlExecuteAs(..)
            | DdlFamily::MssqlRevert(..)
            | DdlFamily::MssqlSetuser(..)
            | DdlFamily::MssqlAuditDdl(..)
            | DdlFamily::MssqlEventDdl(..)
            | DdlFamily::MssqlSecurityObjectDdl(..)
            | DdlFamily::MssqlExec(..)
            | DdlFamily::Call(..)
            | DdlFamily::Query
            | DdlFamily::Declare(..)
            | DdlFamily::DeclareTable(..)
            | DdlFamily::Cursor(..)
            | DdlFamily::CreateFunction(..)
            | DdlFamily::CreateTableFunction(..)
            | DdlFamily::CreateProcedure(..)
            | DdlFamily::Privilege(..)
            | DdlFamily::Handler(..)
            | DdlFamily::AlterUser(..)
            | DdlFamily::AlterAccount(..)
            | DdlFamily::Unparsed
            | DdlFamily::Unread => false,
        }
    }
}

/// The family that reads `stmt`, a statement of the script `sql` parsed
/// with `placeholders`. Every statement is named here, so a new one is
/// given a family, or none, before it compiles; where several families
/// read one statement (`DROP <kind>`), the first that takes it reads it.
pub fn ddl_family<'s>(
    stmt: &'s ast::AstStmt,
    sql: &str,
    placeholders: &[lexer::token::Span],
) -> DdlFamily<'s> {
    use facts::extract::CommandKind as C;
    let kind_only = |kind| DdlFamily::Stub(Stub::KindOnly(kind, stmt.span()));
    // `SELECT … INTO new_table` makes the table it fills: the table family
    // reads that table as it reads a `CREATE TABLE … AS`'s.
    if let Some(into) = stmt.into_new_table() {
        return DdlFamily::Table(
            ir::table_plan::lower_select_into_to_table_plan(into, stmt.node_id(), stmt.span(), sql),
            None,
        );
    }
    match stmt {
        ast::AstStmt::CreateStage(s) => {
            DdlFamily::Stage(ir::lower_create_stage_to_stage_plan(s, sql, placeholders))
        }
        ast::AstStmt::AlterStage(s) => {
            DdlFamily::Stage(ir::lower_alter_stage_to_stage_plan(s, sql, placeholders))
        }
        ast::AstStmt::CopyIntoLocation {
            node_id,
            span,
            from_span,
            location_url,
            location_url_span,
            credentials,
            copy_options,
            into_stage,
            source,
            ..
        } => DdlFamily::Stage(ir::lower_copy_into_location_to_stage_plan(
            *span,
            *node_id,
            source.is_err().then_some(*from_span),
            sql,
            ir::StageLocation {
                url: location_url.as_deref(),
                span: *location_url_span,
                placeholders,
            },
            credentials,
            copy_options,
            into_stage.as_deref(),
        )),
        ast::AstStmt::CopyIntoTable {
            node_id,
            span,
            copy_options,
            load,
            credentials,
            from_stage,
            ..
        } => DdlFamily::Stage(ir::lower_copy_into_table_to_stage_plan(
            *span,
            *node_id,
            sql,
            ir::StageLocation {
                url: load.location_url.as_deref(),
                span: load.location_url_span,
                placeholders,
            },
            credentials,
            copy_options,
            from_stage.as_deref(),
        )),
        ast::AstStmt::Unload {
            node_id,
            span,
            query_span,
            source,
            location_url,
            location_url_span,
            credentials,
            ..
        } => DdlFamily::Stage(ir::lower_unload_to_stage_plan(
            *span,
            *node_id,
            sql,
            source.is_err().then_some(*query_span),
            ir::StageLocation {
                url: location_url.as_deref(),
                span: *location_url_span,
                placeholders,
            },
            credentials,
        )),
        ast::AstStmt::RedshiftCopy {
            node_id,
            span,
            name_span,
            location_url,
            location_url_span,
            credentials,
            ..
        } => DdlFamily::Stage(ir::lower_redshift_copy_to_stage_plan(
            *span,
            *node_id,
            sql,
            ir::StageLocation {
                url: location_url.as_deref(),
                span: *location_url_span,
                placeholders,
            },
            credentials,
            *name_span,
        )),
        // A DROP is read by the family of the kind its object words name.
        ast::AstStmt::Drop(s) => {
            use ast::AstObjectKind as K;
            match &s.object_kind {
                K::Stage => DdlFamily::Stage(ir::lower_drop_stage_to_stage_plan(s, sql)),
                K::DynamicTable => DdlFamily::DynamicTable(
                    ir::lower_drop_dynamic_table_to_dynamic_table_plan(s, sql),
                ),
                K::Table
                | K::IcebergTable
                | K::HybridTable
                | K::EventTable
                | K::InteractiveTable
                | K::OnlineFeatureTable
                | K::StreamingTable
                | K::ForeignTable => DdlFamily::Table(
                    ir::lower_drop_table_to_table_plan(s, s.temporary, sql),
                    s.target_name.as_ref(),
                ),
                K::View => DdlFamily::View(facts::extract::ViewDdlKind::DropView),
                K::MaterializedView => {
                    DdlFamily::View(facts::extract::ViewDdlKind::DropMaterializedView)
                }
                K::Tag => DdlFamily::Tag(ir::lower_drop_tag_to_tag_plan(s, sql)),
                K::FileFormat => DdlFamily::FileFormat(ir::lower_drop_file_format_to_plan(s, sql)),
                K::NetworkRule => {
                    DdlFamily::NetworkRule(ir::lower_drop_network_rule_to_network_rule_plan(s, sql))
                }
                K::ResourceMonitor => DdlFamily::ResourceMonitor(
                    ir::lower_drop_resource_monitor_to_resource_monitor_plan(s, sql),
                ),
                K::ComputePool => {
                    DdlFamily::ComputePool(ir::lower_drop_compute_pool_to_compute_pool_plan(s, sql))
                }
                K::GitRepository => DdlFamily::GitRepository(
                    ir::lower_drop_git_repository_to_git_repository_plan(s, sql),
                ),
                K::ImageRepository => DdlFamily::ImageRepository(
                    ir::lower_drop_image_repository_to_image_repository_plan(s, sql),
                ),
                K::Streamlit => {
                    DdlFamily::Streamlit(ir::lower_drop_streamlit_to_streamlit_plan(s, sql))
                }
                K::Service => DdlFamily::Service(ir::lower_drop_service_to_service_plan(s, sql)),
                K::Notebook => {
                    DdlFamily::Notebook(ir::lower_drop_notebook_to_notebook_plan(s, sql))
                }
                K::SemanticView => DdlFamily::SemanticView(
                    ir::lower_drop_semantic_view_to_semantic_view_plan(s, sql),
                ),
                K::CortexSearchService => DdlFamily::CortexSearchService(
                    ir::lower_drop_cortex_search_service_to_plan(s, sql),
                ),
                K::ApplicationPackage => DdlFamily::ApplicationPackage(
                    ir::lower_drop_application_package_to_plan(s, sql),
                ),
                K::Application => {
                    DdlFamily::Application(ir::lower_drop_application_to_plan(s, sql))
                }
                K::Listing => DdlFamily::Listing(ir::lower_drop_listing_to_plan(s, sql)),
                K::ManagedAccount => {
                    DdlFamily::ManagedAccount(ir::lower_drop_managed_account_to_plan(s, sql))
                }
                K::Account => DdlFamily::OrgAccount(ir::lower_drop_account_to_plan(s, sql)),
                K::Secret => DdlFamily::Secret(ir::lower_drop_secret_to_secret_plan(s, sql)),
                K::Share => DdlFamily::Share(ir::lower_drop_share_to_share_plan(s, sql)),
                K::Alert => DdlFamily::Alert(ir::lower_drop_alert_to_alert_plan(s, sql)),
                K::DataMetricFunction => {
                    DdlFamily::Dmf(ir::lower_drop_data_metric_function_to_plan(s, sql))
                }
                K::ReplicationGroup => {
                    DdlFamily::ReplGroup(ir::lower_drop_replication_failover_group_to_plan(
                        s,
                        ir::ReplicationGroupType::Replication,
                        sql,
                    ))
                }
                K::FailoverGroup => {
                    DdlFamily::ReplGroup(ir::lower_drop_replication_failover_group_to_plan(
                        s,
                        ir::ReplicationGroupType::Failover,
                        sql,
                    ))
                }
                K::Function | K::TableFunction => DdlFamily::Function(
                    ir::lower_drop_function_to_function_plan(s, ir::FunctionAction::Drop, sql),
                ),
                // PostgreSQL's `DROP ROUTINE`: a function, procedure or
                // aggregate dropped by its name and signature.
                K::Routine => DdlFamily::Function(ir::lower_drop_function_to_function_plan(
                    s,
                    ir::FunctionAction::DropRoutine,
                    sql,
                )),
                K::Procedure => {
                    DdlFamily::Procedure(ir::lower_drop_procedure_to_procedure_plan(s, sql))
                }
                K::SecurityIntegration => DdlFamily::Integration(
                    ir::lower_drop_security_integration_to_integration_plan(s),
                ),
                K::CatalogIntegration => DdlFamily::Integration(
                    ir::lower_drop_catalog_integration_to_integration_plan(s),
                ),
                K::McpServer => DdlFamily::McpServer(ir::lower_drop_mcp_server_to_plan(
                    s,
                    ir::McpServerKindIr::Hosted,
                )),
                K::ExternalMcpServer => DdlFamily::McpServer(ir::lower_drop_mcp_server_to_plan(
                    s,
                    ir::McpServerKindIr::External,
                )),
                K::Variable => kind_only(facts::StatementKind::DropVariable),
                K::Statistics => DdlFamily::Plan(facts::extract::DdlPlanKind::DropStatistics),
                K::Snapshot => DdlFamily::Stub(Stub::Command(C::DropSnapshot)),
                K::Contact => DdlFamily::Stub(Stub::Command(C::DropContact)),
                // A kind no family reads: its plan names what it drops.
                K::ExternalTable
                | K::Schema
                | K::Database
                | K::Sequence
                | K::Synonym
                | K::Role
                | K::User
                | K::Trigger
                | K::Index
                | K::Type
                | K::Domain
                | K::Extension
                | K::Publication
                | K::Subscription
                | K::Rule
                | K::Tablespace
                | K::Catalog
                | K::Warehouse
                | K::Integration
                | K::ExternalVolume
                | K::ClassInstance
                | K::Connection
                | K::Stream
                | K::Task
                | K::Pipe
                | K::MaskingPolicy
                | K::RowAccessPolicy
                | K::AggregationPolicy
                | K::AuthenticationPolicy
                | K::PasswordPolicy
                | K::NetworkPolicy
                | K::SessionPolicy
                | K::ProjectionPolicy
                | K::Volume
                | K::ExternalLocation
                | K::StorageCredential
                | K::ServiceCredential
                | K::Metastore
                | K::Workspace
                | K::Agent
                | K::CortexExtension
                | K::Dataset
                | K::DbtProject
                | K::DcmProject
                | K::Experiment
                | K::Gateway
                | K::JoinPolicy
                | K::MaintenancePolicy
                | K::Model
                | K::ModelMonitor
                | K::PackagesPolicy
                | K::PrivacyPolicy
                | K::RestrictedSessionScope
                | K::SnapshotPolicy
                | K::SnapshotSet
                | K::StorageLifecyclePolicy
                | K::ApplicationService
                | K::ArtifactRepository
                | K::OrganizationProfile
                | K::Column
                | K::ExternalMetadata
                | K::ForeignCatalog
                | K::ForeignSchema
                | K::ModelService
                | K::ModelProviderService
                | K::McpService
                | K::AgentService
                | K::Skill
                | K::Provider
                | K::Recipient
                | K::Credential
                | K::IamRole
                | K::SchemaObject
                | K::Other { .. } => DdlFamily::Stub(Stub::Command(C::DropObject)),
            }
        }
        ast::AstStmt::CreateDynamicTable(s) => {
            DdlFamily::DynamicTable(ir::lower_create_dynamic_table_to_dynamic_table_plan(s, sql))
        }
        ast::AstStmt::AlterDynamicTable(s) => {
            DdlFamily::DynamicTable(ir::lower_alter_dynamic_table_to_dynamic_table_plan(s, sql))
        }
        ast::AstStmt::CreateTable(s) => {
            DdlFamily::Table(ir::lower_create_table_to_table_plan(s, sql), None)
        }
        ast::AstStmt::AlterTable(s) => {
            DdlFamily::Table(ir::lower_alter_table_to_table_plan(s, sql), Some(&s.name))
        }
        ast::AstStmt::MysqlRenameTable(s) => {
            DdlFamily::Table(ir::lower_mysql_rename_table_to_table_plan(s, sql), None)
        }
        ast::AstStmt::Truncate(s) => DdlFamily::Table(
            ir::lower_truncate_to_table_plan(s, sql),
            s.target_table.as_ref(),
        ),
        ast::AstStmt::DropAllRowAccessPolicies(s) => DdlFamily::Table(
            ir::lower_drop_all_row_access_policies_to_table_plan(s, sql),
            None,
        ),
        ast::AstStmt::Vacuum(s) => {
            DdlFamily::TableMaintenance(ir::lower_vacuum_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::Optimize(s) => {
            DdlFamily::TableMaintenance(ir::lower_optimize_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::Restore(s) => {
            DdlFamily::TableMaintenance(ir::lower_restore_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::DescribeHistory(s) => DdlFamily::TableMaintenance(
            ir::lower_describe_history_to_table_maintenance_plan(s, sql),
        ),
        ast::AstStmt::RepairTable(s) => {
            DdlFamily::TableMaintenance(ir::lower_repair_table_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::CacheTable(s) => {
            DdlFamily::TableMaintenance(ir::lower_cache_table_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::UncacheTable(s) => {
            DdlFamily::TableMaintenance(ir::lower_uncache_table_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::CreateView(view) => DdlFamily::View(match view.materialized_span {
            Some(_) => facts::extract::ViewDdlKind::CreateMaterializedView,
            None => facts::extract::ViewDdlKind::CreateView,
        }),
        ast::AstStmt::AlterView(_) => DdlFamily::View(facts::extract::ViewDdlKind::AlterView),
        ast::AstStmt::AlterMaterializedView(_) => {
            DdlFamily::View(facts::extract::ViewDdlKind::AlterMaterializedView)
        }
        ast::AstStmt::CreatePipe(s) => DdlFamily::Pipe(ir::lower_create_pipe_to_pipe_plan(s, sql)),
        ast::AstStmt::AlterPipe(s) => DdlFamily::Pipe(ir::lower_alter_pipe_to_pipe_plan(s, sql)),
        ast::AstStmt::DropPipe(s) => DdlFamily::Pipe(ir::lower_drop_pipe_to_pipe_plan(s, sql)),
        ast::AstStmt::CreateTag(s) => DdlFamily::Tag(ir::lower_create_tag_to_tag_plan(s, sql)),
        ast::AstStmt::AlterTag(s) => DdlFamily::Tag(ir::lower_alter_tag_to_tag_plan(s, sql)),
        ast::AstStmt::UndropTag(s) => DdlFamily::Tag(ir::lower_undrop_tag_to_tag_plan(s, sql)),
        ast::AstStmt::CreateFileFormat(s) => {
            DdlFamily::FileFormat(ir::lower_create_file_format_to_plan(s, sql))
        }
        ast::AstStmt::AlterFileFormat(s) => {
            DdlFamily::FileFormat(ir::lower_alter_file_format_to_plan(s, sql))
        }
        ast::AstStmt::AlterSession(s) => {
            DdlFamily::Session(ir::lower_alter_session_to_session_plan(s, sql))
        }
        ast::AstStmt::CreateStream(s) => {
            DdlFamily::Stream(ir::lower_create_stream_to_stream_plan(s, sql))
        }
        ast::AstStmt::DropStream(s) => {
            DdlFamily::Stream(ir::lower_drop_stream_to_stream_plan(s, sql))
        }
        ast::AstStmt::CreateNetworkRule(s) => {
            DdlFamily::NetworkRule(ir::lower_create_network_rule_to_network_rule_plan(s, sql))
        }
        ast::AstStmt::AlterNetworkRule(s) => {
            DdlFamily::NetworkRule(ir::lower_alter_network_rule_to_network_rule_plan(s, sql))
        }
        ast::AstStmt::CreateResourceMonitor(s) => DdlFamily::ResourceMonitor(
            ir::lower_create_resource_monitor_to_resource_monitor_plan(s, sql),
        ),
        ast::AstStmt::AlterResourceMonitor(s) => DdlFamily::ResourceMonitor(
            ir::lower_alter_resource_monitor_to_resource_monitor_plan(s, sql),
        ),
        ast::AstStmt::CreateComputePool(s) => {
            DdlFamily::ComputePool(ir::lower_create_compute_pool_to_compute_pool_plan(s, sql))
        }
        ast::AstStmt::AlterComputePool(s) => {
            DdlFamily::ComputePool(ir::lower_alter_compute_pool_to_compute_pool_plan(s, sql))
        }
        ast::AstStmt::CreateGitRepository(s) => DdlFamily::GitRepository(
            ir::lower_create_git_repository_to_git_repository_plan(s, sql),
        ),
        ast::AstStmt::AlterGitRepository(s) => DdlFamily::GitRepository(
            ir::lower_alter_git_repository_to_git_repository_plan(s, sql),
        ),
        ast::AstStmt::CreateExternalFunction(s) => DdlFamily::CreateExternalFunction(s),
        ast::AstStmt::CreateImageRepository(s) => DdlFamily::ImageRepository(
            ir::lower_create_image_repository_to_image_repository_plan(s, sql),
        ),
        ast::AstStmt::AlterImageRepository(s) => DdlFamily::ImageRepository(
            ir::lower_alter_image_repository_to_image_repository_plan(s, sql),
        ),
        ast::AstStmt::CreateStreamlit(s) => {
            DdlFamily::Streamlit(ir::lower_create_streamlit_to_streamlit_plan(s, sql))
        }
        ast::AstStmt::AlterStreamlit(s) => {
            DdlFamily::Streamlit(ir::lower_alter_streamlit_to_streamlit_plan(s, sql))
        }
        ast::AstStmt::CreateService(s) => {
            DdlFamily::Service(ir::lower_create_service_to_service_plan(s, sql))
        }
        ast::AstStmt::AlterService(s) => {
            DdlFamily::Service(ir::lower_alter_service_to_service_plan(s, sql))
        }
        ast::AstStmt::CreateNotebook(s) => {
            DdlFamily::Notebook(ir::lower_create_notebook_to_notebook_plan(s, sql))
        }
        ast::AstStmt::AlterNotebook(s) => {
            DdlFamily::Notebook(ir::lower_alter_notebook_to_notebook_plan(s, sql))
        }
        ast::AstStmt::CreateSemanticView(s) => {
            DdlFamily::SemanticView(ir::lower_create_semantic_view_to_semantic_view_plan(s, sql))
        }
        ast::AstStmt::AlterSemanticView(s) => {
            DdlFamily::SemanticView(ir::lower_alter_semantic_view_to_semantic_view_plan(s, sql))
        }
        ast::AstStmt::CreateCortexSearchService(s) => {
            DdlFamily::CortexSearchService(ir::lower_create_cortex_search_service_to_plan(s, sql))
        }
        ast::AstStmt::CreateMcpServer(s) => {
            DdlFamily::McpServer(ir::lower_create_mcp_server_to_plan(s))
        }
        ast::AstStmt::CreateExternalMcpServer(s) => {
            DdlFamily::McpServer(ir::lower_create_external_mcp_server_to_plan(s, sql))
        }
        ast::AstStmt::AlterCortexSearchService(s) => {
            DdlFamily::CortexSearchService(ir::lower_alter_cortex_search_service_to_plan(s, sql))
        }
        ast::AstStmt::CreateApplicationPackage(s) => {
            DdlFamily::ApplicationPackage(ir::lower_create_application_package_to_plan(s, sql))
        }
        ast::AstStmt::AlterApplicationPackage(s) => {
            DdlFamily::ApplicationPackage(ir::lower_alter_application_package_to_plan(s, sql))
        }
        ast::AstStmt::CreateApplication(s) => {
            DdlFamily::Application(ir::lower_create_application_to_plan(s, sql))
        }
        ast::AstStmt::AlterApplication(s) => {
            DdlFamily::Application(ir::lower_alter_application_to_plan(s, sql))
        }
        ast::AstStmt::CreateListing(s) => {
            DdlFamily::Listing(ir::lower_create_listing_to_plan(s, sql))
        }
        ast::AstStmt::AlterListing(s) => {
            DdlFamily::Listing(ir::lower_alter_listing_to_plan(s, sql))
        }
        ast::AstStmt::CreateManagedAccount(s) => {
            DdlFamily::ManagedAccount(ir::lower_create_managed_account_to_plan(s, sql))
        }
        ast::AstStmt::CreateAccount(s) => {
            DdlFamily::OrgAccount(ir::lower_create_account_to_plan(s, sql))
        }
        ast::AstStmt::StageFileCommand(s) => DdlFamily::StageFileCommand(s),
        ast::AstStmt::CreateSecret(s) => {
            DdlFamily::Secret(ir::lower_create_secret_to_secret_plan(s, sql, placeholders))
        }
        ast::AstStmt::AlterSecret(s) => {
            DdlFamily::Secret(ir::lower_alter_secret_to_secret_plan(s, sql, placeholders))
        }
        ast::AstStmt::CreateShare(s) => {
            DdlFamily::Share(ir::lower_create_share_to_share_plan(s, sql))
        }
        ast::AstStmt::AlterShare(s) => {
            DdlFamily::Share(ir::lower_alter_share_to_share_plan(s, sql))
        }
        ast::AstStmt::CreateDatashare(s) => {
            DdlFamily::Datashare(ir::lower_create_datashare_to_datashare_plan(s, sql))
        }
        ast::AstStmt::AlterDatashare(s) => {
            DdlFamily::Datashare(ir::lower_alter_datashare_to_datashare_plan(s, sql))
        }
        ast::AstStmt::CreateSchema(s) => {
            DdlFamily::Schema(ir::lower_create_schema_to_schema_plan(s, sql))
        }
        ast::AstStmt::AlterSchema(s) => {
            DdlFamily::Schema(ir::lower_alter_schema_to_schema_plan(s, sql))
        }
        ast::AstStmt::DropSchema(s) => {
            DdlFamily::Schema(ir::lower_drop_schema_to_schema_plan(s, sql))
        }
        ast::AstStmt::CreateCatalog(s) => {
            DdlFamily::Catalog(ir::lower_create_catalog_to_catalog_plan(s, sql))
        }
        ast::AstStmt::AlterCatalog(s) => {
            DdlFamily::Catalog(ir::lower_alter_catalog_to_catalog_plan(s, sql))
        }
        ast::AstStmt::DropCatalog(s) => {
            DdlFamily::Catalog(ir::lower_drop_catalog_to_catalog_plan(s, sql))
        }
        ast::AstStmt::Use(s) => DdlFamily::Use(ir::lower_use_to_use_plan(s, sql)),
        ast::AstStmt::CreateTask(s) => DdlFamily::Task(ir::lower_create_task_to_task_plan(s, sql)),
        ast::AstStmt::AlterTask(s) => DdlFamily::Task(ir::lower_alter_task_to_task_plan(s, sql)),
        ast::AstStmt::DropTask(s) => DdlFamily::Task(ir::lower_drop_task_to_task_plan(s, sql)),
        ast::AstStmt::ExecuteTask(s) => {
            DdlFamily::Task(ir::lower_execute_task_to_task_plan(s, sql))
        }
        ast::AstStmt::CreateAlert(s) => {
            DdlFamily::Alert(ir::lower_create_alert_to_alert_plan(s, sql))
        }
        ast::AstStmt::AlterAlert(s) => {
            DdlFamily::Alert(ir::lower_alter_alert_to_alert_plan(s, sql))
        }
        ast::AstStmt::CreateDataMetricFunction(s) => {
            DdlFamily::Dmf(ir::lower_create_data_metric_function_to_plan(s, sql))
        }
        ast::AstStmt::CreateReplicationFailoverGroup(s) => {
            DdlFamily::ReplGroup(ir::lower_create_replication_failover_group_to_plan(s, sql))
        }
        // A routine definition is lowered with the script's reasoning,
        // which the dispatch holds.
        ast::AstStmt::CreateFunction(s) => DdlFamily::CreateFunction(s),
        ast::AstStmt::CreateTableFunction(s) => DdlFamily::CreateTableFunction(s),
        ast::AstStmt::AlterFunction(s) => {
            DdlFamily::Function(ir::lower_alter_function_to_function_plan(s, sql))
        }
        ast::AstStmt::MysqlCreateLoadableFunction(s) => {
            DdlFamily::Function(ir::lower_loadable_function_to_function_plan(s, sql))
        }
        ast::AstStmt::CreateProcedure(s) => DdlFamily::CreateProcedure(s),
        ast::AstStmt::AlterProcedure(s) => {
            DdlFamily::Procedure(ir::lower_alter_procedure_to_procedure_plan(s, sql))
        }
        ast::AstStmt::CreateDatabase(s) => {
            DdlFamily::Database(ir::lower_create_database_to_database_plan(s, sql))
        }
        ast::AstStmt::AlterDatabase(s) => {
            DdlFamily::Database(ir::lower_alter_database_to_database_plan(s, sql))
        }
        ast::AstStmt::DropDatabase(s) => {
            DdlFamily::Database(ir::lower_drop_database_to_database_plan(s, sql))
        }
        ast::AstStmt::CreateWarehouse(s) => {
            DdlFamily::Warehouse(ir::lower_create_warehouse_to_warehouse_plan(s, sql))
        }
        ast::AstStmt::AlterWarehouse(s) => {
            DdlFamily::Warehouse(ir::lower_alter_warehouse_to_warehouse_plan(s, sql))
        }
        ast::AstStmt::DropWarehouse(s) => {
            DdlFamily::Warehouse(ir::lower_drop_warehouse_to_warehouse_plan(s, sql))
        }
        ast::AstStmt::CreateStorageCredential(s) => DdlFamily::StorageCredential(
            ir::lower_create_storage_credential_to_storage_credential_plan(s, sql, placeholders),
        ),
        ast::AstStmt::AlterStorageCredential(s) => DdlFamily::StorageCredential(
            ir::lower_alter_storage_credential_to_storage_credential_plan(s, sql, placeholders),
        ),
        ast::AstStmt::DropStorageCredential(s) => DdlFamily::StorageCredential(
            ir::lower_drop_storage_credential_to_storage_credential_plan(s, sql),
        ),
        ast::AstStmt::CreateVolume(s) => {
            DdlFamily::Volume(ir::lower_create_volume_to_volume_plan(s, sql))
        }
        ast::AstStmt::AlterVolume(s) => {
            DdlFamily::Volume(ir::lower_alter_volume_to_volume_plan(s, sql))
        }
        ast::AstStmt::DropVolume(s) => {
            DdlFamily::Volume(ir::lower_drop_volume_to_volume_plan(s, sql))
        }
        ast::AstStmt::CreateExternalLocation(s) => DdlFamily::ExternalLocation(
            ir::lower_create_external_location_to_external_location_plan(s, sql),
        ),
        ast::AstStmt::AlterExternalLocation(s) => DdlFamily::ExternalLocation(
            ir::lower_alter_external_location_to_external_location_plan(s, sql),
        ),
        ast::AstStmt::DropExternalLocation(s) => DdlFamily::ExternalLocation(
            ir::lower_drop_external_location_to_external_location_plan(s, sql),
        ),
        ast::AstStmt::CreateConnection(s) => {
            DdlFamily::Connection(ir::lower_create_connection_to_connection_plan(s, sql))
        }
        ast::AstStmt::AlterConnection(s) => {
            DdlFamily::Connection(ir::lower_alter_connection_to_connection_plan(s, sql))
        }
        ast::AstStmt::DropConnection(s) => {
            DdlFamily::Connection(ir::lower_drop_connection_to_connection_plan(s, sql))
        }
        ast::AstStmt::MssqlCreateExternalDataSource(s) => {
            DdlFamily::MssqlCreateExternalDataSource(s)
        }
        ast::AstStmt::MssqlAlterExternalDataSource(s) => DdlFamily::MssqlAlterExternalDataSource(s),
        ast::AstStmt::CreateForeignServer(s) => {
            DdlFamily::ForeignServer(ir::lower_create_foreign_server_to_plan(s, sql))
        }
        ast::AstStmt::AlterForeignServer(s) => {
            DdlFamily::ForeignServer(ir::lower_alter_foreign_server_to_plan(s, sql))
        }
        ast::AstStmt::MssqlAlterServerConfiguration(s) => {
            DdlFamily::MssqlAlterServerConfiguration(s)
        }
        ast::AstStmt::MysqlLoadData(s) => DdlFamily::MysqlLoadData(s),
        ast::AstStmt::CreateEvent(s) => DdlFamily::Event(ir::lower_create_event_to_plan(s, sql)),
        ast::AstStmt::AlterEvent(s) => DdlFamily::Event(ir::lower_alter_event_to_plan(s, sql)),
        ast::AstStmt::CreateMysqlTrigger(s) => DdlFamily::CreateMysqlTrigger(s),
        ast::AstStmt::CreateMssqlTrigger(s) => DdlFamily::CreateMssqlTrigger(s),
        ast::AstStmt::CreateForeignTable(s) => DdlFamily::CreateForeignTable(s),
        ast::AstStmt::ImportForeignSchema(s) => DdlFamily::ImportForeignSchema(s),
        ast::AstStmt::CreateUserMapping(s) => {
            DdlFamily::UserMapping(ir::lower_create_user_mapping_to_plan(s, sql))
        }
        ast::AstStmt::AlterUserMapping(s) => {
            DdlFamily::UserMapping(ir::lower_alter_user_mapping_to_plan(s, sql))
        }
        ast::AstStmt::DropUserMapping(s) => {
            DdlFamily::UserMapping(ir::lower_drop_user_mapping_to_plan(s, sql))
        }
        ast::AstStmt::CreateFlow(s) => DdlFamily::Flow(ir::lower_create_flow_to_flow_plan(s, sql)),
        ast::AstStmt::CreatePasswordPolicy(p) => DdlFamily::Policy(
            ir::lower_create_password_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterPasswordPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_password_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropPasswordPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_password_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateSessionPolicy(p) => DdlFamily::Policy(
            ir::lower_create_session_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterSessionPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_session_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropSessionPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_session_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateNetworkPolicy(p) => DdlFamily::Policy(
            ir::lower_create_network_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterNetworkPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_network_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropNetworkPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_network_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateAuthenticationPolicy(p) => DdlFamily::Policy(
            ir::lower_create_authentication_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterAuthenticationPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_authentication_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropAuthenticationPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_authentication_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateAggregationPolicy(p) => DdlFamily::Policy(
            ir::lower_create_aggregation_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterAggregationPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_aggregation_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropAggregationPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_aggregation_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateProjectionPolicy(p) => DdlFamily::Policy(
            ir::lower_create_projection_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterProjectionPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_projection_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropProjectionPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_projection_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateJoinPolicy(p) => DdlFamily::Policy(
            ir::lower_create_join_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterJoinPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_join_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropJoinPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_join_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateMaskingPolicy(p) => DdlFamily::Policy(
            ir::lower_create_masking_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterMaskingPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_masking_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropMaskingPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_masking_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateRowAccessPolicy(p) => DdlFamily::Policy(
            ir::lower_create_row_access_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterRowAccessPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_row_access_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropRowAccessPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_row_access_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreatePgPolicy(p) => DdlFamily::Policy(
            ir::lower_create_pg_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Postgres,
        ),
        ast::AstStmt::AlterPgPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_pg_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Postgres,
        ),
        ast::AstStmt::DropPgPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_pg_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Postgres,
        ),
        ast::AstStmt::CreateApiIntegration(p) => {
            DdlFamily::Integration(ir::lower_create_api_integration_to_integration_plan(p, sql))
        }
        ast::AstStmt::AlterApiIntegration(p) => {
            DdlFamily::Integration(ir::lower_alter_api_integration_to_integration_plan(p, sql))
        }
        ast::AstStmt::DropApiIntegration(p) => {
            DdlFamily::Integration(ir::lower_drop_api_integration_to_integration_plan(p))
        }
        ast::AstStmt::CreateStorageIntegration(p) => DdlFamily::Integration(
            ir::lower_create_storage_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterStorageIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_storage_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::DropStorageIntegration(p) => {
            DdlFamily::Integration(ir::lower_drop_storage_integration_to_integration_plan(p))
        }
        ast::AstStmt::CreateExternalAccessIntegration(p) => DdlFamily::Integration(
            ir::lower_create_external_access_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterExternalAccessIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_external_access_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::DropExternalAccessIntegration(p) => DdlFamily::Integration(
            ir::lower_drop_external_access_integration_to_integration_plan(p),
        ),
        ast::AstStmt::CreateNotificationIntegration(p) => DdlFamily::Integration(
            ir::lower_create_notification_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterNotificationIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_notification_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::DropNotificationIntegration(p) => DdlFamily::Integration(
            ir::lower_drop_notification_integration_to_integration_plan(p),
        ),
        ast::AstStmt::CreateSecurityIntegration(p) => DdlFamily::Integration(
            ir::lower_create_security_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterSecurityIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_security_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::CreateCatalogIntegration(p) => DdlFamily::Integration(
            ir::lower_create_catalog_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterCatalogIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_catalog_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::CreateDomain(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::CreateDomain),
        ast::AstStmt::AlterDomain(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::AlterDomain),
        ast::AstStmt::DropDomain(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::DropDomain),
        ast::AstStmt::CreateExtension(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::CreateExtension)
        }
        ast::AstStmt::Refresh(_) => DdlFamily::Stub(Stub::Command(C::Refresh)),
        ast::AstStmt::Reindex(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::Reindex),
        ast::AstStmt::CreateIndex(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::CreateIndex),
        ast::AstStmt::AlterIndex(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::AlterIndex),
        ast::AstStmt::DoBlock(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::DoBlock),
        ast::AstStmt::CreatePgTrigger(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::CreatePgTrigger)
        }
        ast::AstStmt::AlterPgTrigger(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::AlterPgTrigger)
        }
        ast::AstStmt::DropTrigger(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::DropTrigger),
        ast::AstStmt::PgCreateEventTrigger(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::CreatePgEventTrigger)
        }
        ast::AstStmt::PgAlterEventTrigger(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::AlterPgEventTrigger)
        }
        ast::AstStmt::PgDropIndex(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::DropPgIndex),
        ast::AstStmt::PgDropExtension(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::DropPgExtension)
        }
        ast::AstStmt::PgAlterExtension(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::AlterExtension)
        }
        ast::AstStmt::PgAlterTableTriggerState(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::AlterPgTableTriggerState)
        }
        // CREATE / ALTER / DROP { USER | ROLE | LOGIN } now flow
        // through the dialect-neutral `AstStmt::CreatePrincipal` /
        // `AlterPrincipal` / `DropPrincipal` substrate; their
        // StatementKind mapping happens via `DdlPlan::statement_kind`
        // rather than the PG-prefixed `DdlPlanKind` enum.
        ast::AstStmt::PgSet(s) => DdlFamily::Session(ir::lower_pg_set_to_session_plan(s, sql)),
        ast::AstStmt::PgDiscard(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::PgDiscard),
        ast::AstStmt::PgCreateRule(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::CreatePgRule),
        ast::AstStmt::PgAlterRule(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::AlterPgRule),
        ast::AstStmt::PgDropRule(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::DropPgRule),
        ast::AstStmt::PgDropOwned(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::PgDropOwned),
        ast::AstStmt::PgReassignOwned(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::PgReassignOwned)
        }
        ast::AstStmt::PgCreateTablespace(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::PgCreateTablespace)
        }
        ast::AstStmt::PgAlterTablespace(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::PgAlterTablespace)
        }
        ast::AstStmt::PgDropTablespace(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::PgDropTablespace)
        }
        ast::AstStmt::PgPublication(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::PgPublication)
        }
        ast::AstStmt::PgSubscription(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::PgSubscription)
        }
        ast::AstStmt::PgAlterSystem(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::PgAlterSystem)
        }
        ast::AstStmt::PgLockTable(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::PgLockTable),
        ast::AstStmt::PgDropSequence(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::PgDropSequence)
        }
        ast::AstStmt::PgDropType(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::PgDropType),
        ast::AstStmt::CreateSequence(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::CreateSequence)
        }
        ast::AstStmt::AlterSequence(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::AlterSequence)
        }
        ast::AstStmt::CreateType(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::CreateType),
        ast::AstStmt::AlterType(_) => DdlFamily::Plan(facts::extract::DdlPlanKind::AlterType),
        ast::AstStmt::CreateSynonym(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::CreateSynonym)
        }
        ast::AstStmt::MssqlBackup(s) => DdlFamily::MssqlBackup(s),
        ast::AstStmt::MssqlDbcc(s) => DdlFamily::MssqlDbcc(s),
        ast::AstStmt::MssqlKeyManagement(s) => DdlFamily::MssqlKeyManagement(s),
        ast::AstStmt::MssqlSecurityPolicy(s) => DdlFamily::MssqlSecurityPolicy(s),
        ast::AstStmt::MssqlKeyBackup(s) => DdlFamily::MssqlKeyBackup(s),
        ast::AstStmt::MssqlAssembly(s) => DdlFamily::MssqlAssembly(s),
        ast::AstStmt::MssqlAddSignature(s) => DdlFamily::MssqlAddSignature(s),
        ast::AstStmt::MssqlAlterServiceMasterKey(s) => DdlFamily::MssqlAlterServiceMasterKey(s),
        ast::AstStmt::PgAlterDefaultPrivileges(s) => DdlFamily::PgAlterDefaultPrivileges(s),
        ast::AstStmt::MssqlRestore(s) => DdlFamily::MssqlRestore(s),
        ast::AstStmt::PgCopy(s) => DdlFamily::PgCopy(s),
        ast::AstStmt::BqExportData(_) => DdlFamily::Bq(facts::extract::BqDdlKind::ExportData),
        ast::AstStmt::BqLoadData(_) => DdlFamily::Bq(facts::extract::BqDdlKind::LoadData),
        ast::AstStmt::BqAssert(_) => DdlFamily::Bq(facts::extract::BqDdlKind::Assert),
        ast::AstStmt::BqCreateModel(_) => DdlFamily::Bq(facts::extract::BqDdlKind::CreateModel),
        ast::AstStmt::BqAlterModel(_) => DdlFamily::Bq(facts::extract::BqDdlKind::AlterModel),
        ast::AstStmt::BqDropModel(_) => DdlFamily::Bq(facts::extract::BqDdlKind::DropModel),
        ast::AstStmt::BqExportModel(_) => DdlFamily::Bq(facts::extract::BqDdlKind::ExportModel),
        ast::AstStmt::BqCreateSnapshotTable(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateSnapshotTable)
        }
        ast::AstStmt::BqDropSnapshotTable(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::DropSnapshotTable)
        }
        ast::AstStmt::BqCreateSearchIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateSearchIndex)
        }
        ast::AstStmt::BqDropSearchIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::DropSearchIndex)
        }
        ast::AstStmt::BqCreateVectorIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateVectorIndex)
        }
        ast::AstStmt::BqAlterVectorIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::AlterVectorIndex)
        }
        ast::AstStmt::BqDropVectorIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::DropVectorIndex)
        }
        // Cross-dialect — only routed here so the BQ-EXTTBL-*-LEAK
        // rules can fire on BQ-style external tables. The lowering
        // populates `bq_options: None` for Snowflake-style external
        // tables (LOCATION / INTEGRATION) so the BQ-side rules
        // correctly stay silent on the non-BQ shape.
        ast::AstStmt::CreateExternalTable(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateExternalTable)
        }
        ast::AstStmt::CreateExternalSchema(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateExternalSchema)
        }
        ast::AstStmt::MssqlBulkInsert(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::BulkInsert)
        }
        ast::AstStmt::MssqlCreateExternalModel(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::CreateExternalModel)
        }
        ast::AstStmt::MssqlAlterExternalModel(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::AlterExternalModel)
        }
        ast::AstStmt::MssqlDropExternalModel(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::DropExternalModel)
        }
        ast::AstStmt::CreatePrincipal(p) => {
            // CREATE LOGIN / CREATE USER (MSSQL) parse to the
            // dialect-neutral `AstStmt::CreatePrincipal`. The
            // MSSQL-specific source-clause classifier rides on
            // `options.mssql_source`; those statements go through the
            // MssqlDdlKind dispatch so rules keyed on
            // `kind: mssql_create_login` / `kind: mssql_create_user`
            // fire.
            if p.options.mssql_source.is_some() {
                if let Some(x) = match p.principal_kind {
                    ast::types::PrincipalKind::Login => {
                        Some(facts::extract::MssqlDdlKind::CreateLogin)
                    }
                    ast::types::PrincipalKind::User => {
                        Some(facts::extract::MssqlDdlKind::CreateUser)
                    }
                    ast::types::PrincipalKind::Role => None,
                    // A Redshift GROUP is never an MSSQL principal — it has no
                    // MSSQL DDL kind. (Only reachable when mssql_source is Some,
                    // which never holds for GROUP; the arm keeps the match total.)
                    ast::types::PrincipalKind::Group => None,
                    // Application roles ride the neutral principal path
                    // (kind discriminated via ddl.principal.kind).
                    ast::types::PrincipalKind::ApplicationRole => None,
                    // A Snowflake DATABASE ROLE is never an MSSQL principal
                    // (mssql_source never holds for it); keeps the match total.
                    ast::types::PrincipalKind::DatabaseRole => None,
                } {
                    return DdlFamily::Mssql(x);
                }
            }
            DdlFamily::Principal
        }
        ast::AstStmt::AlterPrincipal(p) => {
            // ALTER / DROP LOGIN — LOGIN statements are T-SQL-shaped in
            // every dialect that parses them, so they keep the
            // mssql_-prefixed kinds for naming consistency with
            // `mssql_create_login`.
            if p.principal_kind == ast::types::PrincipalKind::Login {
                return DdlFamily::Mssql(facts::extract::MssqlDdlKind::AlterLogin);
            }
            DdlFamily::Principal
        }
        ast::AstStmt::DropPrincipal(p) => {
            if p.principal_kind == ast::types::PrincipalKind::Login {
                return DdlFamily::Mssql(facts::extract::MssqlDdlKind::DropLogin);
            }
            DdlFamily::Principal
        }
        ast::AstStmt::MssqlSetOption(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::SetOption)
        }
        ast::AstStmt::MssqlTriggerState(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::TriggerState)
        }
        ast::AstStmt::CommentOn(c) => DdlFamily::CommentOn(c),
        ast::AstStmt::Show(_) => DdlFamily::Show,
        ast::AstStmt::ExecuteImmediate { span, .. } => DdlFamily::ExecuteImmediate(span),
        ast::AstStmt::ExecuteImmediateFrom(e) => DdlFamily::ExecuteImmediateFrom(e),
        ast::AstStmt::PgPrepare(p) => DdlFamily::PgPrepare(p),
        ast::AstStmt::MssqlExecuteAs(e) => DdlFamily::MssqlExecuteAs(e),
        ast::AstStmt::MssqlRevert { span, .. } => DdlFamily::MssqlRevert(span),
        ast::AstStmt::MssqlSetuser(s) => DdlFamily::MssqlSetuser(s),
        ast::AstStmt::MssqlAuditDdl(a) => DdlFamily::MssqlAuditDdl(a),
        ast::AstStmt::MssqlEventDdl(e) => DdlFamily::MssqlEventDdl(e),
        ast::AstStmt::MssqlSecurityObjectDdl(s) => DdlFamily::MssqlSecurityObjectDdl(s),
        ast::AstStmt::MssqlExec(e) => DdlFamily::MssqlExec(e),
        // An argument list not read has no typed argument.
        ast::AstStmt::Call {
            span,
            procedure_name_span,
            args,
            ..
        } => DdlFamily::Call(
            span,
            procedure_name_span,
            args.as_deref().unwrap_or_default(),
        ),
        ast::AstStmt::UndropTable(s) => DdlFamily::Stub(Stub::Command(match s.object {
            ast::AstUndropObject::Table | ast::AstUndropObject::MaterializedView => C::UndropTable,
            ast::AstUndropObject::Volume => C::UndropVolume,
        })),
        ast::AstStmt::UndropType(_) => DdlFamily::Stub(Stub::Command(C::UndropType)),
        ast::AstStmt::CreateSnapshot(_) => DdlFamily::Stub(Stub::Command(C::CreateSnapshot)),
        ast::AstStmt::CreateClassInstance(_) => {
            DdlFamily::Stub(Stub::Command(C::CreateClassInstance))
        }
        ast::AstStmt::AlterSnapshot(_) => DdlFamily::Stub(Stub::Command(C::AlterSnapshot)),
        ast::AstStmt::CreateContact(_) => DdlFamily::Stub(Stub::Command(C::CreateContact)),
        ast::AstStmt::AlterContact(_) => DdlFamily::Stub(Stub::Command(C::AlterContact)),
        ast::AstStmt::UndropDatabase(_) => DdlFamily::Stub(Stub::Command(C::UndropDatabase)),
        ast::AstStmt::UndropSchema(_) => DdlFamily::Stub(Stub::Command(C::UndropSchema)),
        ast::AstStmt::AnalyzeStmt(_) | ast::AstStmt::UpdateStatistics(_) => {
            DdlFamily::Stub(Stub::Command(C::Analyze))
        }
        ast::AstStmt::CreateStatistics(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::CreateStatistics)
        }
        ast::AstStmt::AlterStatistics(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::AlterStatistics)
        }
        ast::AstStmt::DropStatistics(_) => {
            DdlFamily::Plan(facts::extract::DdlPlanKind::DropStatistics)
        }
        ast::AstStmt::DbxCommand(c) => {
            use ast::AstDbxCommandKind as K;
            let command = |kind: C| DdlFamily::Stub(Stub::Command(kind));
            match &c.kind {
                K::Tag { unset: false, .. } => command(C::DbxSetTag),
                K::Tag { unset: true, .. } => command(C::DbxUnsetTag),
                K::CreateWidget { .. } => command(C::DbxCreateWidget),
                K::RemoveWidget { .. } => command(C::DbxRemoveWidget),
                K::CacheSelect { .. } => command(C::DbxCacheSelect),
                K::ClearCache => command(C::DbxClearCache),
                K::InsertDirectory { .. } => command(C::DbxInsertDirectory),
                K::ConvertToDelta { .. } => command(C::DbxConvertToDelta),
                K::Reorg { .. } => command(C::DbxReorg),
                K::Sync { .. } => command(C::DbxSync),
                K::Generate { .. } => command(C::DbxGenerate),
                K::CreateBloomFilterIndex { .. } => command(C::DbxCreateBloomFilterIndex),
                K::DropBloomFilterIndex { .. } => command(C::DbxDropBloomFilterIndex),
                K::CreateRecipient { using_id, .. } => command(C::DbxCreateRecipient {
                    using_id: using_id.is_some(),
                }),
                K::AlterRecipient { action, .. } => {
                    use ast::AstAlterRecipientAction as A;
                    use facts::ddl::RecipientAlterAction as F;
                    command(C::DbxAlterRecipient {
                        action: action.as_ref().map(|action| match action {
                            A::RenameTo(_) => F::RenameTo,
                            A::OwnerTo { .. } => F::OwnerTo,
                            A::SetProperties(_) => F::SetProperties,
                            A::UnsetProperties(_) => F::UnsetProperties,
                        }),
                        owner: action.as_ref().and_then(|action| match action {
                            A::OwnerTo { principal } => Some(*principal),
                            A::RenameTo(_) | A::SetProperties(_) | A::UnsetProperties(_) => None,
                        }),
                    })
                }
                K::AlterProvider { action, .. } => {
                    use ast::AstAlterProviderAction as A;
                    use facts::ddl::ProviderAlterAction as F;
                    command(C::DbxAlterProvider {
                        action: action.as_ref().map(|action| match action {
                            A::RenameTo(_) => F::RenameTo,
                            A::OwnerTo { .. } => F::OwnerTo,
                        }),
                        owner: action.as_ref().and_then(|action| match action {
                            A::OwnerTo { principal } => Some(*principal),
                            A::RenameTo(_) => None,
                        }),
                    })
                }
                K::AddResource { kind, .. } => command(C::DbxAdd(*kind)),
                K::ListResources { kind, .. } => command(C::DbxList(*kind)),
                K::Analyze { .. } => command(C::Analyze),
                K::FsckRepair { .. } => command(C::DbxFsckRepair),
                K::RepairPrivileges { .. } => command(C::DbxRepairPrivileges),
                K::LoadData { .. } => command(C::DbxLoadData),
                K::CreatePolicy(policy) => {
                    DdlFamily::AbacPolicy(ir::lower_create_abac_policy_to_plan(c, policy, sql))
                }
                K::DropPolicy { name, on } => {
                    DdlFamily::AbacPolicy(ir::lower_drop_abac_policy_to_plan(c, *name, on, sql))
                }
            }
        }
        ast::AstStmt::PgCluster(_) => DdlFamily::Stub(Stub::Command(C::Cluster)),
        ast::AstStmt::PgListen(_) => DdlFamily::Stub(Stub::Command(C::Listen)),
        ast::AstStmt::PgNotify(_) => DdlFamily::Stub(Stub::Command(C::Notify)),
        ast::AstStmt::PgUnlisten(_) => DdlFamily::Stub(Stub::Command(C::Unlisten)),
        ast::AstStmt::PgCreateAggregate(s) => DdlFamily::Stub(Stub::KindOnly(
            facts::StatementKind::PgCreateAggregate,
            s.span,
        )),
        ast::AstStmt::PgCreateOperator(s) => DdlFamily::Stub(Stub::KindOnly(
            facts::StatementKind::PgCreateOperator,
            s.span,
        )),
        ast::AstStmt::MssqlCreateVectorIndex(_) => {
            DdlFamily::Stub(Stub::Command(C::CreateVectorIndex))
        }
        // Scripting locals: scalar `DECLARE @var <type>` and T-SQL table
        // variable `DECLARE @t TABLE(...)`. Both lower to the IR's
        // (ControlFlow, Declare|DeclareTable) DdlPlan but don't have
        // per-family fact projections — emit a kind-only stub so they
        // classify as CONTROL in the ledger instead of falling through
        // to the query evaluator's Opaque RelPlan fallback.
        ast::AstStmt::Declare { variables, .. } => DdlFamily::Declare(variables),
        ast::AstStmt::DeclareTable {
            name,
            table_keyword_span,
            ..
        } => DdlFamily::DeclareTable(name, table_keyword_span),
        // PostgreSQL prepared-statement lifecycle: `EXECUTE` and
        // `DEALLOCATE` hold no statement (`PREPARE` is read above).
        ast::AstStmt::PgExecute(_) => DdlFamily::Stub(Stub::Command(C::Execute)),
        ast::AstStmt::PgDeallocate(_) => DdlFamily::Stub(Stub::Command(C::Deallocate)),
        ast::AstStmt::Reconfigure { span, .. } => {
            DdlFamily::Stub(Stub::KindOnly(facts::StatementKind::Reconfigure, *span))
        }
        ast::AstStmt::MssqlServerCommand { span, .. } => DdlFamily::Stub(Stub::KindOnly(
            facts::StatementKind::MssqlServerCommand,
            *span,
        )),
        ast::AstStmt::MysqlAdmin(admin) => {
            use ast::{AstMysqlAdminKind as A, AstMysqlTableOperation as Op};
            let kind_only = |kind| DdlFamily::Stub(Stub::KindOnly(kind, admin.span));
            match &admin.kind {
                A::TableMaintenance { operation, .. } => {
                    DdlFamily::Stub(Stub::Command(match operation {
                        Op::Analyze => C::Analyze,
                        Op::Optimize => C::OptimizeTable,
                        Op::Check => C::CheckTable,
                        Op::Checksum => C::ChecksumTable,
                        Op::Repair => C::RepairTable,
                    }))
                }
                A::Flush { .. } => kind_only(facts::StatementKind::Flush),
                A::Kill { .. } => kind_only(facts::StatementKind::Kill),
                A::AlterInstance => kind_only(facts::StatementKind::AlterInstance),
                A::Xa => kind_only(facts::StatementKind::XaTransaction),
                A::RenameUser { .. } => kind_only(facts::StatementKind::RenameUser),
            }
        }
        // The query reading reads these.
        ast::AstStmt::Query(ast::AstQuery::Select(_))
        | ast::AstStmt::Query(ast::AstQuery::Set(_))
        | ast::AstStmt::Query(ast::AstQuery::Values(_))
        | ast::AstStmt::Query(ast::AstQuery::Pipe(_))
        | ast::AstStmt::Insert(_)
        | ast::AstStmt::ReplaceInto(_)
        | ast::AstStmt::MultiInsert(_)
        | ast::AstStmt::Update(_)
        | ast::AstStmt::Delete(_)
        | ast::AstStmt::Merge(_)
        | ast::AstStmt::Explain(_)
        | ast::AstStmt::PsqlGexec(_)
        | ast::AstStmt::Perform(_)
        | ast::AstStmt::MssqlReceive(_) => DdlFamily::Query,
        ast::AstStmt::DeclareCursor {
            node_id,
            span,
            binding,
            cursor_name,
            options,
            updatability,
            ..
        } => DdlFamily::Cursor(ir::lower_declare_cursor_to_cursor_plan(
            *node_id,
            *span,
            binding,
            cursor_name,
            options,
            updatability.as_ref(),
        )),
        ast::AstStmt::Grant(g) => DdlFamily::Privilege(ir::lower_grant_to_privilege_plan(g)),
        ast::AstStmt::Revoke(r) => DdlFamily::Privilege(ir::lower_revoke_to_privilege_plan(r)),
        ast::AstStmt::Deny(d) => DdlFamily::Privilege(ir::lower_deny_to_privilege_plan(d)),
        ast::AstStmt::AlterAuthorization(a) => {
            DdlFamily::Privilege(ir::lower_alter_authorization_to_privilege_plan(a))
        }
        ast::AstStmt::DeclareHandler(h) => DdlFamily::Handler(h),
        ast::AstStmt::AlterUser(u) => DdlFamily::AlterUser(u),
        ast::AstStmt::AlterAccount(a) => DdlFamily::AlterAccount(a),
        // Text not parsed as a statement, and batch separators.
        ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::ClauseFragment { .. }
        | ast::AstStmt::JinjaPlaceholder { .. }
        | ast::AstStmt::JinjaConditionalStmt(_)
        | ast::AstStmt::Error { .. } => DdlFamily::Unparsed,
        // Transaction control, control flow, cursors and SET: their kind;
        // they name no object. A body's statements are read on their own.
        ast::AstStmt::MssqlTryCatch(_) => kind_only(facts::StatementKind::TryCatch),
        ast::AstStmt::MssqlIf(_) => kind_only(facts::StatementKind::If),
        ast::AstStmt::MssqlWhile(_) => kind_only(facts::StatementKind::While),
        ast::AstStmt::MysqlSet(_) => kind_only(facts::StatementKind::Set),
        ast::AstStmt::Savepoint(_) => DdlFamily::Stub(Stub::Command(C::Savepoint)),
        // Its values lower as a query's row ([`ir::lower_dispatch::route`]).
        ast::AstStmt::SetVariable { values, .. } => match values.is_empty() {
            false => DdlFamily::Query,
            true => kind_only(facts::StatementKind::Set),
        },
        ast::AstStmt::Block(_) => kind_only(facts::StatementKind::Block),
        ast::AstStmt::If(_) => kind_only(facts::StatementKind::If),
        ast::AstStmt::CaseStmt(_) => kind_only(facts::StatementKind::Case),
        ast::AstStmt::For(_) => kind_only(facts::StatementKind::For),
        ast::AstStmt::ForEach(_) => kind_only(facts::StatementKind::For),
        ast::AstStmt::While(_) => kind_only(facts::StatementKind::While),
        ast::AstStmt::Repeat(_) => kind_only(facts::StatementKind::Repeat),
        ast::AstStmt::Loop(_) => kind_only(facts::StatementKind::Loop),
        ast::AstStmt::OpenCursor { .. } => DdlFamily::Stub(Stub::Command(C::OpenCursor)),
        ast::AstStmt::FetchCursor { .. } => DdlFamily::Stub(Stub::Command(C::FetchCursor)),
        ast::AstStmt::CloseCursor { .. } => DdlFamily::Stub(Stub::Command(C::CloseCursor)),
        ast::AstStmt::BeginTransaction { .. } => kind_only(facts::StatementKind::BeginTransaction),
        ast::AstStmt::Commit { .. } => kind_only(facts::StatementKind::Commit),
        ast::AstStmt::Rollback { .. } => kind_only(facts::StatementKind::Rollback),
        ast::AstStmt::AlterReplicationGroup(_) => {
            DdlFamily::Stub(Stub::Command(C::AlterReplicationGroup))
        }
        ast::AstStmt::AlterFailoverGroup(_) => {
            DdlFamily::Stub(Stub::Command(C::AlterFailoverGroup))
        }
        ast::AstStmt::AlterStream(_) => DdlFamily::Stub(Stub::Command(C::AlterStream)),
        ast::AstStmt::MssqlWaitfor(_) => kind_only(facts::StatementKind::MssqlWaitfor),
        ast::AstStmt::MssqlPrint(_) => kind_only(facts::StatementKind::MssqlPrint),
        ast::AstStmt::MssqlThrow(_) => kind_only(facts::StatementKind::MssqlThrow),
        ast::AstStmt::MssqlRaiserror(_) => kind_only(facts::StatementKind::MssqlRaiserror),
        ast::AstStmt::MysqlDo(_) => kind_only(facts::StatementKind::MysqlDo),
        // A pipe chain's statements are read as statements of their own.
        ast::AstStmt::PipeChain { .. } => kind_only(facts::StatementKind::PipeChain),
        ast::AstStmt::Describe(s) => DdlFamily::Stub(Stub::Command(C::Describe {
            table_variant: ir::lower_ddl::described_table_variant(&s.kind),
        })),
        ast::AstStmt::MysqlUnlockTables(_) => kind_only(facts::StatementKind::UnlockTables),
        ast::AstStmt::MssqlGoto(_) => kind_only(facts::StatementKind::Goto),
        ast::AstStmt::MssqlLabel(_) => kind_only(facts::StatementKind::Label),
        ast::AstStmt::MssqlCreateRule(_) => kind_only(facts::StatementKind::MssqlCreateRule),
        ast::AstStmt::Assign { .. } | ast::AstStmt::Let { .. } => {
            kind_only(facts::StatementKind::Assign)
        }
        ast::AstStmt::LetCursor {
            node_id,
            span,
            cursor_name,
            ..
        } => DdlFamily::Cursor(ir::lower_let_cursor_to_cursor_plan(
            *node_id,
            *span,
            cursor_name,
        )),
        // The value it returns lowers as a query's row.
        ast::AstStmt::Return { expr, .. } => match expr {
            Some(_) => DdlFamily::Query,
            None => kind_only(facts::StatementKind::Return),
        },
        ast::AstStmt::Raise { .. } => kind_only(facts::StatementKind::Raise),
        ast::AstStmt::Signal { .. } => kind_only(facts::StatementKind::Signal),
        ast::AstStmt::Resignal { .. } => kind_only(facts::StatementKind::Resignal),
        ast::AstStmt::GetDiagnostics { .. } => kind_only(facts::StatementKind::GetDiagnostics),
        ast::AstStmt::DeclareCondition { .. } => kind_only(facts::StatementKind::DeclareCondition),
        ast::AstStmt::Async { .. } => kind_only(facts::StatementKind::Async),
        ast::AstStmt::Await { .. } => kind_only(facts::StatementKind::Await),
        ast::AstStmt::Cancel { .. } => kind_only(facts::StatementKind::Cancel),
        ast::AstStmt::Break { .. } => kind_only(facts::StatementKind::Break),
        ast::AstStmt::Continue { .. } => kind_only(facts::StatementKind::Continue),
        ast::AstStmt::Null { .. } => kind_only(facts::StatementKind::Null),
        // A sqlcmd command line runs what the analysis does not read: it is
        // counted as skipped, its record the query reading's.
        ast::AstStmt::SqlcmdCommand { .. } => DdlFamily::Unread,
    }
}

/// How a statement no family reads is read.
pub enum Stub {
    /// Its kind alone: it names no object.
    KindOnly(facts::StatementKind, lexer::Span),
    /// What it does to the object it names ([`facts::extract::derive_facts_from_command`]).
    Command(facts::extract::CommandKind),
}
