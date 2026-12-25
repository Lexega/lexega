// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of statements read by their kind: `USE`, `COMMENT ON`, utility
//! commands, dynamic SQL, `EXECUTE IMMEDIATE`, T-SQL audits and impersonation,
//! and the variables and cursors a script declares.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{DdlAction, DdlFacts, DynamicSqlCall};
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::facts::use_stmt::{UseFacts, UseStatementKind, UseTargetFacts};
use crate::ir::CreateDisposition;
use crate::ir::{UseKind, UsePlan};
use crate::lexer::token::Span;

// ---------------------------------------------------------------------------
// Use projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`UsePlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data (the closed `UseKind`
/// discriminator and a single normalized identifier).
pub fn derive_facts_from_use_plan(plan: &UsePlan, _source: &str) -> StatementFacts {
    project_use_statement(plan)
}

pub(super) fn project_use_statement(plan: &UsePlan) -> StatementFacts {
    let kind = match plan.kind {
        UseKind::Role => UseStatementKind::Role,
        UseKind::Database => UseStatementKind::Database,
        UseKind::Catalog => UseStatementKind::Catalog,
        UseKind::Schema => UseStatementKind::Schema,
        UseKind::Warehouse => UseStatementKind::Warehouse,
        UseKind::SecondaryRoles => UseStatementKind::SecondaryRoles,
    };
    let target = plan.target.as_ref().map(|t| UseTargetFacts {
        raw: t.raw.clone(),
        normalized: t.normalized.clone(),
    });
    let use_facts = UseFacts { kind, target };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::Use,
        source_span: Some(plan.span),
        query: None,
        ddl: None,
        privilege: None,
        policy: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        integration: None,
        policy_attachment: None,
        use_stmt: Some(use_facts),
        pg_copy: None,

        mssql_backup: None,

        mssql_restore: None,
        mssql_dbcc: None,
        mssql_key_management: None,
        mssql_security_policy: None,
        mssql_key_backup: None,
        mssql_assembly: None,
        mssql_add_signature: None,
        mssql_service_master_key: None,
        pg_default_privileges: None,
        comment: None,
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Statement-kind-only projection (no per-element detail surface).
// ---------------------------------------------------------------------------

/// Build a public [`StatementFacts`] for a `COMMENT ON <target-kind>
/// <name> IS <value>` statement: the kind the parser read
/// (`AstCommentOn::kind`) in the curated public closed enum, every other
/// kind, and one not read, folding to
/// [`CommentTargetKind::Other`](crate::facts::comment::CommentTargetKind::Other).
pub fn derive_facts_from_comment_on(
    stmt: &crate::ast::AstCommentOn,
    source: &str,
) -> StatementFacts {
    use crate::ast::AstObjectKind as Kind;
    use crate::facts::CommentTargetKind;
    let target_kind = match stmt.kind.as_ref() {
        Some(kind) => match kind {
            Kind::Table => CommentTargetKind::Table,
            Kind::Column => CommentTargetKind::Column,
            Kind::Schema => CommentTargetKind::Schema,
            Kind::Database => CommentTargetKind::Database,
            Kind::Catalog => CommentTargetKind::Catalog,
            Kind::Volume => CommentTargetKind::Volume,
            Kind::Connection => CommentTargetKind::Connection,
            Kind::Index => CommentTargetKind::Index,
            Kind::Function => CommentTargetKind::Function,
            Kind::Procedure => CommentTargetKind::Procedure,
            Kind::View => CommentTargetKind::View,
            Kind::Sequence => CommentTargetKind::Sequence,
            Kind::MaterializedView
            | Kind::DynamicTable
            | Kind::ExternalTable
            | Kind::IcebergTable
            | Kind::HybridTable
            | Kind::Warehouse
            | Kind::User
            | Kind::Role
            | Kind::Share
            | Kind::Application
            | Kind::ApplicationPackage
            | Kind::Account
            | Kind::Integration
            | Kind::ResourceMonitor
            | Kind::ComputePool
            | Kind::ExternalVolume
            | Kind::IamRole
            | Kind::SchemaObject
            | Kind::FailoverGroup
            | Kind::ReplicationGroup
            | Kind::Stage
            | Kind::FileFormat
            | Kind::Routine
            | Kind::DataMetricFunction
            | Kind::Synonym
            | Kind::Stream
            | Kind::Task
            | Kind::Pipe
            | Kind::Tag
            | Kind::Secret
            | Kind::Service
            | Kind::Streamlit
            | Kind::Alert
            | Kind::NetworkRule
            | Kind::SemanticView
            | Kind::MaskingPolicy
            | Kind::RowAccessPolicy
            | Kind::AggregationPolicy
            | Kind::AuthenticationPolicy
            | Kind::PasswordPolicy
            | Kind::NetworkPolicy
            | Kind::SessionPolicy
            | Kind::ProjectionPolicy
            | Kind::ExternalLocation
            | Kind::StorageCredential
            | Kind::ServiceCredential
            | Kind::Metastore
            | Kind::Listing
            | Kind::Notebook
            | Kind::Workspace
            | Kind::Agent
            | Kind::CortexExtension
            | Kind::CortexSearchService
            | Kind::Dataset
            | Kind::DbtProject
            | Kind::DcmProject
            | Kind::EventTable
            | Kind::Experiment
            | Kind::Gateway
            | Kind::GitRepository
            | Kind::ImageRepository
            | Kind::InteractiveTable
            | Kind::JoinPolicy
            | Kind::MaintenancePolicy
            | Kind::McpServer
            | Kind::ExternalMcpServer
            | Kind::Model
            | Kind::ModelMonitor
            | Kind::OnlineFeatureTable
            | Kind::PackagesPolicy
            | Kind::PrivacyPolicy
            | Kind::RestrictedSessionScope
            | Kind::Snapshot
            | Kind::ClassInstance
            | Kind::SnapshotPolicy
            | Kind::SnapshotSet
            | Kind::StorageLifecyclePolicy
            | Kind::ApplicationService
            | Kind::ArtifactRepository
            | Kind::Contact
            | Kind::OrganizationProfile
            | Kind::TableFunction
            | Kind::ManagedAccount
            | Kind::SecurityIntegration
            | Kind::CatalogIntegration
            | Kind::Trigger
            | Kind::Type
            | Kind::Domain
            | Kind::Extension
            | Kind::Statistics
            | Kind::Publication
            | Kind::Subscription
            | Kind::Rule
            | Kind::Tablespace
            | Kind::Variable
            | Kind::ExternalMetadata
            | Kind::StreamingTable
            | Kind::ForeignCatalog
            | Kind::ForeignSchema
            | Kind::ForeignTable
            | Kind::ModelService
            | Kind::ModelProviderService
            | Kind::McpService
            | Kind::AgentService
            | Kind::Skill
            | Kind::Provider
            | Kind::Recipient
            | Kind::Credential
            | Kind::Other { .. } => CommentTargetKind::Other,
        },
        None => CommentTargetKind::Other,
    };
    // The object commented on; for a column, its table.
    let (object_kind, of_column) = match target_kind {
        CommentTargetKind::Column => (ObjectKind::Table, true),
        CommentTargetKind::Table => (ObjectKind::Table, false),
        CommentTargetKind::Schema => (ObjectKind::Schema, false),
        CommentTargetKind::Database => (ObjectKind::Database, false),
        CommentTargetKind::Catalog => (ObjectKind::Catalog, false),
        CommentTargetKind::Volume => (ObjectKind::Volume, false),
        CommentTargetKind::Index => (ObjectKind::Index, false),
        CommentTargetKind::Function => (ObjectKind::Function, false),
        CommentTargetKind::Procedure => (ObjectKind::Procedure, false),
        CommentTargetKind::View => (ObjectKind::View, false),
        CommentTargetKind::Sequence => (ObjectKind::Sequence, false),
        CommentTargetKind::Connection | CommentTargetKind::Other => (ObjectKind::Generic, false),
    };
    let target = stmt.object_name.and_then(|name| match of_column {
        true => crate::ir::lower_ddl::column_table_target(name, source),
        false => crate::ir::lower_ddl::target_from(name, source),
    });
    let mut ddl = DdlFacts::bare(
        DdlAction::Comment,
        object_kind,
        target
            .as_ref()
            .map(|t| ObjectRef::new(object_kind, ddl_target_name(t))),
    );
    ddl.options.if_exists = stmt.if_exists;
    let comment = crate::facts::CommentOnFacts { target_kind };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::Comment,
        source_span: Some(stmt.span),
        query: None,
        ddl: Some(Box::new(ddl)),
        privilege: None,
        policy: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        integration: None,
        policy_attachment: None,
        use_stmt: None,
        pg_copy: None,

        mssql_backup: None,

        mssql_restore: None,
        mssql_dbcc: None,
        mssql_key_management: None,
        mssql_security_policy: None,
        mssql_key_backup: None,
        mssql_assembly: None,
        mssql_add_signature: None,
        mssql_service_master_key: None,
        pg_default_privileges: None,
        comment: Some(comment),
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

/// A statement that runs, restores, maintains, prepares or alters an object
/// it names, read by [`derive_facts_from_command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    /// `CALL p(…)`.
    Call,
    /// Snowflake `CREATE SNAPSHOT`, `ALTER SNAPSHOT`, `DROP SNAPSHOT`.
    CreateSnapshot,
    CreateClassInstance,
    AlterSnapshot,
    DropSnapshot,
    /// A `DROP` of an object of a kind no other statement kind reads.
    DropObject,
    /// Snowflake `CREATE CONTACT`, `ALTER CONTACT`, `DROP CONTACT`.
    CreateContact,
    AlterContact,
    DropContact,
    UndropTable,
    /// Databricks `UNDROP VOLUME …`.
    UndropVolume,
    UndropSchema,
    UndropDatabase,
    UndropType,
    /// PostgreSQL `ANALYZE [t]`, MySQL `ANALYZE TABLE t, …`.
    Analyze,
    /// Databricks `SET TAG ON <object> …`.
    DbxSetTag,
    /// Databricks `UNSET TAG ON <object> …`.
    DbxUnsetTag,
    /// Databricks `CREATE WIDGET …`.
    DbxCreateWidget,
    /// Databricks `REMOVE WIDGET …`.
    DbxRemoveWidget,
    /// Databricks `CACHE SELECT …`.
    DbxCacheSelect,
    /// Databricks `CLEAR CACHE`.
    DbxClearCache,
    /// Databricks `INSERT OVERWRITE [LOCAL] DIRECTORY …`.
    DbxInsertDirectory,
    /// Databricks `CONVERT TO DELTA …`.
    DbxConvertToDelta,
    /// Databricks `REORG TABLE …`.
    DbxReorg,
    /// Databricks `SYNC { SCHEMA | TABLE } …`.
    DbxSync,
    /// Databricks `GENERATE … FOR TABLE …`.
    DbxGenerate,
    /// Databricks `CREATE BLOOMFILTER INDEX ON …`: an index on a table's
    /// columns, which names no index.
    DbxCreateBloomFilterIndex,
    /// Databricks `DROP BLOOMFILTER INDEX ON …`: a table's Bloom filter
    /// index dropped, which names no index.
    DbxDropBloomFilterIndex,
    /// Databricks `LIST { JAR | FILE | ARCHIVE } …`.
    DbxList(crate::ast::AstResourceKind),
    /// `REFRESH …`.
    Refresh,
    /// Databricks `CREATE RECIPIENT …`, with whether `USING ID` names it.
    DbxCreateRecipient {
        using_id: bool,
    },
    /// Databricks `ALTER RECIPIENT …`, with its action where read, and the
    /// principal `OWNER TO` names.
    DbxAlterRecipient {
        action: Option<crate::facts::ddl::RecipientAlterAction>,
        owner: Option<Span>,
    },
    /// Databricks `ALTER PROVIDER …`, with its action where read, and the
    /// principal `OWNER TO` names.
    DbxAlterProvider {
        action: Option<crate::facts::ddl::ProviderAlterAction>,
        owner: Option<Span>,
    },
    /// Databricks `ADD { JAR | FILE | ARCHIVE } …`.
    DbxAdd(crate::ast::AstResourceKind),
    /// Databricks `FSCK REPAIR TABLE …`.
    DbxFsckRepair,
    /// Databricks `MSCK REPAIR … PRIVILEGES`.
    DbxRepairPrivileges,
    /// Databricks `LOAD DATA … INTO TABLE …`.
    DbxLoadData,
    /// PostgreSQL `CLUSTER [t]`.
    Cluster,
    /// MySQL `OPTIMIZE TABLE t, …`.
    OptimizeTable,
    /// MySQL `CHECK TABLE t, …`.
    CheckTable,
    /// MySQL `CHECKSUM TABLE t, …`.
    ChecksumTable,
    /// MySQL `REPAIR TABLE t, …`.
    RepairTable,
    /// `PREPARE name …`: a prepared statement made.
    Prepare,
    /// `EXECUTE name`: a prepared statement run.
    Execute,
    /// `DEALLOCATE [PREPARE] name`.
    Deallocate,
    /// T-SQL `CREATE VECTOR INDEX`.
    CreateVectorIndex,
    /// Snowflake `ALTER STREAM`.
    AlterStream,
    /// Snowflake `ALTER REPLICATION GROUP`.
    AlterReplicationGroup,
    /// Snowflake `ALTER FAILOVER GROUP`.
    AlterFailoverGroup,
    /// T-SQL `EXEC p …`.
    MssqlExec,
    /// `DESCRIBE <object>`: the object, of the kind its plan names, and
    /// the kind of table it names (`DESCRIBE ICEBERG TABLE`).
    Describe {
        table_variant: Option<crate::facts::ddl::CreateTableKind>,
    },
    /// `OPEN`, `FETCH` or `CLOSE` of a cursor: the cursor.
    OpenCursor,
    FetchCursor,
    CloseCursor,
    /// PostgreSQL `LISTEN`, `NOTIFY` or `UNLISTEN`: the channel.
    Listen,
    Notify,
    Unlisten,
    /// `SAVEPOINT` or `RELEASE`: the savepoint.
    Savepoint,
}

/// The facts of the statement of `kind` at `span` in `source`: what it does
/// to the object it names, its DDL `plan`'s target.
pub fn derive_facts_from_command(
    kind: CommandKind,
    span: Span,
    plan: Option<&crate::ir::DdlPlan>,
    source: &str,
) -> StatementFacts {
    let (stmt_kind, action, object_kind) = match kind {
        CommandKind::Call => (
            StatementKind::Call,
            DdlAction::Execute,
            ObjectKind::Procedure,
        ),
        CommandKind::UndropTable => (
            StatementKind::UndropTable,
            DdlAction::Restore,
            // A table, or the materialized view the statement names.
            plan.map_or(ObjectKind::Table, |plan| plan.object_kind),
        ),
        CommandKind::UndropVolume => (
            StatementKind::UndropVolume,
            DdlAction::Restore,
            ObjectKind::Volume,
        ),
        CommandKind::UndropSchema => (
            StatementKind::UndropSchema,
            DdlAction::Restore,
            ObjectKind::Schema,
        ),
        CommandKind::UndropDatabase => (
            StatementKind::UndropDatabase,
            DdlAction::Restore,
            ObjectKind::Database,
        ),
        CommandKind::UndropType => (
            StatementKind::UndropType,
            DdlAction::Restore,
            ObjectKind::PgType,
        ),
        CommandKind::CreateSnapshot => (
            StatementKind::CreateSnapshot,
            DdlAction::Create,
            ObjectKind::Snapshot,
        ),
        CommandKind::CreateClassInstance => (
            StatementKind::CreateClassInstance,
            DdlAction::Create,
            ObjectKind::ClassInstance,
        ),
        // A rename, or a change to the object.
        CommandKind::AlterSnapshot => (
            StatementKind::AlterSnapshot,
            plan.map_or(DdlAction::Alter, |plan| project_ir_ddl_action(plan.action)),
            ObjectKind::Snapshot,
        ),
        CommandKind::DropSnapshot => (
            StatementKind::DropSnapshot,
            DdlAction::Drop,
            ObjectKind::Snapshot,
        ),
        CommandKind::DropObject => (
            StatementKind::DropObject,
            DdlAction::Drop,
            plan.map_or(ObjectKind::Generic, |plan| plan.object_kind),
        ),
        CommandKind::CreateContact => (
            StatementKind::CreateContact,
            DdlAction::Create,
            ObjectKind::Contact,
        ),
        CommandKind::AlterContact => (
            StatementKind::AlterContact,
            plan.map_or(DdlAction::Alter, |plan| project_ir_ddl_action(plan.action)),
            ObjectKind::Contact,
        ),
        CommandKind::DropContact => (
            StatementKind::DropContact,
            DdlAction::Drop,
            ObjectKind::Contact,
        ),
        CommandKind::Analyze => (
            StatementKind::AnalyzeStmt,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::DbxSetTag => (
            StatementKind::DbxSetTag,
            DdlAction::Alter,
            plan.map_or(ObjectKind::Generic, |plan| plan.object_kind),
        ),
        CommandKind::DbxUnsetTag => (
            StatementKind::DbxUnsetTag,
            DdlAction::Alter,
            plan.map_or(ObjectKind::Generic, |plan| plan.object_kind),
        ),
        CommandKind::DbxCreateWidget => (
            StatementKind::DbxCreateWidget,
            DdlAction::Create,
            ObjectKind::Generic,
        ),
        CommandKind::DbxRemoveWidget => (
            StatementKind::DbxRemoveWidget,
            DdlAction::Drop,
            ObjectKind::Generic,
        ),
        CommandKind::DbxCacheSelect => (
            StatementKind::DbxCacheSelect,
            DdlAction::Configure,
            ObjectKind::Generic,
        ),
        CommandKind::DbxClearCache => (
            StatementKind::DbxClearCache,
            DdlAction::Configure,
            ObjectKind::Generic,
        ),
        CommandKind::DbxInsertDirectory => (
            StatementKind::DbxInsertDirectory,
            DdlAction::BulkLoad,
            ObjectKind::Generic,
        ),
        CommandKind::DbxConvertToDelta => (
            StatementKind::DbxConvertToDelta,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::DbxReorg => (
            StatementKind::DbxReorg,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::DbxSync => (
            StatementKind::DbxSync,
            DdlAction::Create,
            plan.map_or(ObjectKind::Table, |plan| plan.object_kind),
        ),
        CommandKind::DbxGenerate => (
            StatementKind::DbxGenerate,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::DbxList(kind) => (
            match kind {
                crate::ast::AstResourceKind::Jar => StatementKind::DbxListJar,
                crate::ast::AstResourceKind::File => StatementKind::DbxListFile,
                crate::ast::AstResourceKind::Archive => StatementKind::DbxListArchive,
            },
            DdlAction::Configure,
            ObjectKind::Generic,
        ),
        CommandKind::DbxCreateBloomFilterIndex => (
            StatementKind::CreateIndex,
            DdlAction::Create,
            ObjectKind::Index,
        ),
        // The kind every dialect's DROP INDEX has.
        CommandKind::DbxDropBloomFilterIndex => (
            StatementKind::PgDropIndex,
            DdlAction::Drop,
            ObjectKind::Index,
        ),
        CommandKind::Refresh => (
            StatementKind::Refresh,
            DdlAction::Refresh,
            plan.map_or(ObjectKind::Generic, |plan| plan.object_kind),
        ),
        CommandKind::DbxCreateRecipient { .. } => (
            StatementKind::DbxCreateRecipient,
            DdlAction::Create,
            ObjectKind::Recipient,
        ),
        CommandKind::DbxAlterRecipient { .. } => (
            StatementKind::DbxAlterRecipient,
            DdlAction::Alter,
            ObjectKind::Recipient,
        ),
        CommandKind::DbxAlterProvider { .. } => (
            StatementKind::DbxAlterProvider,
            DdlAction::Alter,
            ObjectKind::Provider,
        ),
        CommandKind::DbxFsckRepair => (
            StatementKind::DbxFsckRepair,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::DbxRepairPrivileges => (
            StatementKind::DbxRepairPrivileges,
            DdlAction::Maintenance,
            plan.map_or(ObjectKind::Generic, |plan| plan.object_kind),
        ),
        CommandKind::DbxLoadData => (
            StatementKind::DbxLoadData,
            DdlAction::BulkLoad,
            ObjectKind::Table,
        ),
        CommandKind::DbxAdd(kind) => (
            match kind {
                crate::ast::AstResourceKind::Jar => StatementKind::DbxAddJar,
                crate::ast::AstResourceKind::File => StatementKind::DbxAddFile,
                crate::ast::AstResourceKind::Archive => StatementKind::DbxAddArchive,
            },
            DdlAction::Configure,
            ObjectKind::Generic,
        ),
        CommandKind::Cluster => (
            StatementKind::PgCluster,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::OptimizeTable => (
            StatementKind::OptimizeTable,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::CheckTable => (
            StatementKind::CheckTable,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::ChecksumTable => (
            StatementKind::ChecksumTable,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::RepairTable => (
            StatementKind::RepairTable,
            DdlAction::Maintenance,
            ObjectKind::Table,
        ),
        CommandKind::Prepare => (
            StatementKind::PgPrepare,
            DdlAction::Create,
            ObjectKind::Generic,
        ),
        CommandKind::Execute => (
            StatementKind::PgExecute,
            DdlAction::Execute,
            ObjectKind::Generic,
        ),
        CommandKind::Deallocate => (
            StatementKind::PgDeallocate,
            DdlAction::Drop,
            ObjectKind::Generic,
        ),
        CommandKind::CreateVectorIndex => (
            StatementKind::MssqlCreateVectorIndex,
            DdlAction::Create,
            ObjectKind::Index,
        ),
        CommandKind::AlterStream => (
            StatementKind::AlterStream,
            DdlAction::Alter,
            ObjectKind::Stream,
        ),
        CommandKind::AlterReplicationGroup => (
            StatementKind::AlterReplicationGroup,
            DdlAction::Alter,
            ObjectKind::ReplicationGroup,
        ),
        CommandKind::AlterFailoverGroup => (
            StatementKind::AlterFailoverGroup,
            DdlAction::Alter,
            ObjectKind::FailoverGroup,
        ),
        CommandKind::MssqlExec => (
            StatementKind::MssqlExec,
            DdlAction::Execute,
            ObjectKind::Procedure,
        ),
        CommandKind::OpenCursor => (
            StatementKind::OpenCursor,
            DdlAction::ControlFlow,
            ObjectKind::Generic,
        ),
        CommandKind::FetchCursor => (
            StatementKind::FetchCursor,
            DdlAction::ControlFlow,
            ObjectKind::Generic,
        ),
        CommandKind::CloseCursor => (
            StatementKind::CloseCursor,
            DdlAction::ControlFlow,
            ObjectKind::Generic,
        ),
        CommandKind::Listen => (
            StatementKind::PgListen,
            DdlAction::Configure,
            ObjectKind::Generic,
        ),
        CommandKind::Notify => (
            StatementKind::PgNotify,
            DdlAction::Configure,
            ObjectKind::Generic,
        ),
        CommandKind::Unlisten => (
            StatementKind::PgUnlisten,
            DdlAction::Configure,
            ObjectKind::Generic,
        ),
        CommandKind::Savepoint => (
            StatementKind::Savepoint,
            DdlAction::Transaction,
            ObjectKind::Generic,
        ),
        CommandKind::Describe { .. } => (
            StatementKind::Describe,
            DdlAction::Inspect,
            plan.map_or(ObjectKind::Generic, |plan| plan.object_kind),
        ),
    };
    let target = plan
        .and_then(|plan| plan.target.as_ref())
        .map(|target| ObjectRef::new(object_kind, ddl_target_name(target)));
    let mut facts = derive_facts_stmt_kind_only(stmt_kind, span);
    let mut ddl = DdlFacts::bare(action, object_kind, target);
    ddl.also_changes = plan
        .and_then(|plan| plan.renamed_to.as_ref())
        .map(|renamed| ObjectRef::new(object_kind, ddl_target_name(renamed)))
        .into_iter()
        .collect();
    ddl.instance_of = plan
        .and_then(|plan| plan.instance_of.as_ref())
        .map(|class| ObjectRef::new(ObjectKind::Generic, ddl_target_name(class)));
    ddl.options.full_refresh = plan.is_some_and(|plan| plan.options.full_refresh);
    ddl.options.overwrite = plan.is_some_and(|plan| plan.options.overwrite);
    ddl.options.set_disposition(
        plan.map_or_else(CreateDisposition::default, |plan| plan.options.disposition),
    );
    ddl.options.if_exists = plan.is_some_and(|plan| plan.options.if_exists);
    if let CommandKind::Describe {
        table_variant: Some(variant),
    } = kind
    {
        ddl.table = Some(crate::facts::ddl::TableFacts {
            variant: Some(variant),
            ..Default::default()
        });
    }
    if let CommandKind::DbxCreateRecipient { using_id } = kind {
        ddl.recipient = Some(crate::facts::ddl::RecipientFacts {
            using_id,
            actions: Vec::new(),
        });
    }
    let owner_named = |owner: Option<Span>| {
        owner.map(|span| {
            project_grantee(
                &crate::ir::privilege_plan::unqualified_grantee(span),
                source,
            )
        })
    };
    if let CommandKind::DbxAlterRecipient { action, owner } = kind {
        ddl.recipient = Some(crate::facts::ddl::RecipientFacts {
            using_id: false,
            actions: action.into_iter().collect(),
        });
        ddl.new_owner = owner_named(owner);
    }
    if let CommandKind::DbxAlterProvider { action, owner } = kind {
        ddl.provider = Some(crate::facts::ddl::ProviderFacts {
            actions: action.into_iter().collect(),
        });
        ddl.new_owner = owner_named(owner);
    }
    facts.ddl = Some(Box::new(ddl));
    facts
}

/// The DDL facts `plan` names: its action, `object_kind`, and its target as
/// an object of that kind. For a family whose own facts name no object.
pub(crate) fn ddl_of_plan(plan: &crate::ir::DdlPlan, object_kind: ObjectKind) -> DdlFacts {
    let target = plan
        .target
        .as_ref()
        .map(|target| ObjectRef::new(object_kind, ddl_target_name(target)));
    let mut ddl = DdlFacts::bare(project_ir_ddl_action(plan.action), object_kind, target);
    ddl.also_changes = plan
        .renamed_to
        .iter()
        .map(|renamed| ObjectRef::new(object_kind, ddl_target_name(renamed)))
        .collect();
    ddl
}

/// What a synonym stands for. A name of four parts is an object of a linked
/// or remote server.
pub(super) fn synonym_facts(
    synonym: &crate::ir::synonym_plan::SynonymPlan,
) -> crate::facts::ddl::SynonymFacts {
    let referent = Some(&synonym.referent).filter(|referent| !referent.is_empty());
    let written = crate::facts::identity::TextOrigin::Name(synonym.referent_span);
    crate::facts::ddl::SynonymFacts {
        referent: referent.cloned(),
        referent_server_qualified: synonym.referent_part_count >= 4,
        stands_for: referent
            .map(|referent| super::snowflake::qualified_name_to_table_ref(referent, written)),
    }
}

/// The name a DDL target gives an object, as facts name it.
pub(crate) fn ddl_target_name(target: &crate::ir::ddl_plan::DdlTarget) -> TableRef {
    TableRef {
        scope: target.scope,
        ..TableRef::new(
            IdentName::plain_as(target.name.clone(), crate::dialect::NameKind::Relation),
            target
                .schema
                .clone()
                .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            target
                .db
                .clone()
                .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            crate::facts::identity::TextOrigin::Name(target.span),
        )
    }
}

pub fn derive_facts_stmt_kind_only(kind: StatementKind, span: Span) -> StatementFacts {
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(span),
        query: None,
        ddl: None,
        privilege: None,
        policy: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        integration: None,
        policy_attachment: None,
        use_stmt: None,
        pg_copy: None,

        mssql_backup: None,

        mssql_restore: None,
        mssql_dbcc: None,
        mssql_key_management: None,
        mssql_security_policy: None,
        mssql_key_backup: None,
        mssql_assembly: None,
        mssql_add_signature: None,
        mssql_service_master_key: None,
        pg_default_privileges: None,
        comment: None,
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

/// Derive a [`StatementFacts`] for a dynamic-SQL surface statement
/// (top-level Snowflake/BQ/Databricks `EXECUTE IMMEDIATE`, T-SQL
/// `EXEC`/`sp_executesql`, PG/MySQL `PREPARE`). Mirrors
/// [`derive_facts_stmt_kind_only`] but additionally attaches the typed
/// [`DynamicSqlCall`] so DYNSQL-* rules can predicate on argument
/// shape and parameterization at the statement level.
pub fn derive_facts_dynamic_sql_stmt(
    kind: StatementKind,
    span: Span,
    call: DynamicSqlCall,
) -> StatementFacts {
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(span),
        query: None,
        ddl: None,
        privilege: None,
        policy: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        integration: None,
        policy_attachment: None,
        use_stmt: None,
        pg_copy: None,

        mssql_backup: None,

        mssql_restore: None,
        mssql_dbcc: None,
        mssql_key_management: None,
        mssql_security_policy: None,
        mssql_key_backup: None,
        mssql_assembly: None,
        mssql_add_signature: None,
        mssql_service_master_key: None,
        pg_default_privileges: None,
        comment: None,
        handler: None,
        dynamic_sql_calls: vec![call],
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

/// Project a lowered [`crate::ir::dynamic_sql::ExecuteImmediateFromIr`] into
/// the public [`crate::facts::ddl::ExecuteImmediateFromFacts`] recognition
/// carrier. Recognition only — the trust/severity verdict is YAML.
pub fn project_execute_immediate_from(
    ir: &crate::ir::dynamic_sql::ExecuteImmediateFromIr,
) -> crate::facts::ddl::ExecuteImmediateFromFacts {
    use crate::facts::ddl::{EifLocationKind, ExecuteImmediateFromFacts};
    use crate::ir::dynamic_sql::EifLocationKindIr;
    ExecuteImmediateFromFacts {
        location_kind: match ir.location_kind {
            EifLocationKindIr::StagePath => EifLocationKind::StagePath,
            EifLocationKindIr::RelativePath => EifLocationKind::RelativePath,
        },
        location: ir
            .location
            .clone()
            .map(|(location, at)| WrittenText::at(location, at)),
        executes: ir.executes,
        dry_run: ir.dry_run,
        using_keys: ir.using_keys.clone(),
    }
}

/// Build a public [`StatementFacts`] for a Snowflake `EXECUTE IMMEDIATE
/// FROM <file>` statement, attaching the typed
/// [`crate::facts::ddl::ExecuteImmediateFromFacts`].
pub fn derive_facts_execute_immediate_from(
    span: Span,
    eif: crate::facts::ddl::ExecuteImmediateFromFacts,
) -> StatementFacts {
    let mut facts = derive_facts_stmt_kind_only(StatementKind::ExecuteImmediateFrom, span);
    facts.execute_immediate_from = Some(eif);
    facts
}

/// Build a public [`StatementFacts`] for the T-SQL audit DDL
/// statements (`CREATE/ALTER/DROP { SERVER AUDIT [SPECIFICATION] |
/// DATABASE AUDIT SPECIFICATION }`).
pub fn derive_facts_mssql_audit(
    kind: StatementKind,
    span: Span,
    audit: crate::facts::ddl::AuditFacts,
) -> StatementFacts {
    let mut facts = derive_facts_mssql_impersonation(kind, span, None);
    facts.audit = Some(audit);
    facts
}

/// Build a public [`StatementFacts`] for the T-SQL security-object DDL
/// statements (`CREATE/ALTER/DROP { MASTER KEY | SYMMETRIC KEY |
/// ASYMMETRIC KEY | CERTIFICATE | [DATABASE SCOPED] CREDENTIAL }`).
pub fn derive_facts_mssql_security_object(
    kind: StatementKind,
    span: Span,
    security_object: crate::facts::ddl::SecurityObjectFacts,
) -> StatementFacts {
    let mut facts = derive_facts_mssql_impersonation(kind, span, None);
    facts.security_object = Some(security_object);
    facts
}

/// Build a public [`StatementFacts`] for the T-SQL impersonation
/// statements: `EXECUTE AS LOGIN/USER = …` (with typed
/// [`crate::facts::ddl::ImpersonationFacts`]) and `REVERT` (kind only,
/// `impersonation: None`).
pub fn derive_facts_mssql_impersonation(
    kind: StatementKind,
    span: Span,
    impersonation: Option<crate::facts::ddl::ImpersonationFacts>,
) -> StatementFacts {
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(span),
        query: None,
        ddl: None,
        privilege: None,
        policy: None,
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        integration: None,
        policy_attachment: None,
        use_stmt: None,
        pg_copy: None,

        mssql_backup: None,

        mssql_restore: None,
        mssql_dbcc: None,
        mssql_key_management: None,
        mssql_security_policy: None,
        mssql_key_backup: None,
        mssql_assembly: None,
        mssql_add_signature: None,
        mssql_service_master_key: None,
        pg_default_privileges: None,
        comment: None,
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

/// The variables of a `DECLARE`, `variables`, read from `source`.
pub(crate) fn project_declare(
    variables: &[crate::ast::AstDeclaredVariable],
    source: &str,
) -> crate::facts::ddl::DeclareFacts {
    let text = |span: Span| source.get(span.start as usize..span.end as usize);
    crate::facts::ddl::DeclareFacts {
        variables: variables
            .iter()
            .map(|variable| crate::facts::ddl::DeclaredVariableFacts {
                name: IdentName::written_as(
                    text(variable.name.span).unwrap_or(""),
                    variable.name.span,
                    crate::dialect::NameKind::Column,
                ),
                data_type: variable
                    .type_span
                    .and_then(text)
                    .map(|written| written.trim().to_string()),
                default: variable
                    .default_expr
                    .as_deref()
                    .map(|expr| value_shape(expr, source).0),
            })
            .collect(),
        cursor: None,
    }
}

/// The cursor `plan` declares, read from `source`.
pub(crate) fn project_cursor(
    plan: &crate::ir::CursorPlan,
    source: &str,
) -> crate::facts::ddl::DeclareFacts {
    use crate::ast::AstCursorOptionKind as Written;
    use crate::facts::ddl::{
        CursorFacts, CursorHolder, CursorOption, CursorUpdatability, CursorUpdatabilityKind,
    };
    let name = |span: Span, kind: crate::dialect::NameKind| {
        IdentName::written_as(
            source
                .get(span.start as usize..span.end as usize)
                .unwrap_or(""),
            span,
            kind,
        )
    };
    let (held_by, name_kind) = match plan.holder {
        crate::ir::CursorHolder::Name => (CursorHolder::Name, crate::dialect::NameKind::Object),
        crate::ir::CursorHolder::Variable => {
            (CursorHolder::Variable, crate::dialect::NameKind::Column)
        }
    };
    let option = |kind: Written| match kind {
        Written::Insensitive => CursorOption::Insensitive,
        Written::Asensitive => CursorOption::Asensitive,
        Written::Binary => CursorOption::Binary,
        Written::Scroll => CursorOption::Scroll,
        Written::NoScroll => CursorOption::NoScroll,
        Written::Local => CursorOption::Local,
        Written::Global => CursorOption::Global,
        Written::ForwardOnly => CursorOption::ForwardOnly,
        Written::Static => CursorOption::Static,
        Written::Keyset => CursorOption::Keyset,
        Written::Dynamic => CursorOption::Dynamic,
        Written::FastForward => CursorOption::FastForward,
        Written::ReadOnly => CursorOption::ReadOnly,
        Written::ScrollLocks => CursorOption::ScrollLocks,
        Written::Optimistic => CursorOption::Optimistic,
        Written::TypeWarning => CursorOption::TypeWarning,
        Written::WithHold => CursorOption::WithHold,
        Written::WithoutHold => CursorOption::WithoutHold,
    };
    crate::facts::ddl::DeclareFacts {
        variables: Vec::new(),
        cursor: Some(CursorFacts {
            name: name(plan.name, name_kind),
            held_by,
            options: plan.options.iter().map(|o| option(o.kind)).collect(),
            updatability: plan.updatability.as_ref().map(|clause| match clause {
                crate::ir::CursorUpdatabilityPlan::ReadOnly => CursorUpdatability {
                    kind: CursorUpdatabilityKind::ReadOnly,
                    columns: Vec::new(),
                },
                crate::ir::CursorUpdatabilityPlan::Update { columns } => CursorUpdatability {
                    kind: CursorUpdatabilityKind::Update,
                    columns: columns
                        .iter()
                        .map(|&column| name(column, crate::dialect::NameKind::Column))
                        .collect(),
                },
            }),
        }),
    }
}

/// The table variable a T-SQL `DECLARE @t TABLE (…)` makes: its name at
/// `name`, its type the `TABLE` word at `table`.
pub(crate) fn project_declare_table(
    name: Span,
    table: Span,
    source: &str,
) -> crate::facts::ddl::DeclareFacts {
    let text = |span: Span| source.get(span.start as usize..span.end as usize);
    crate::facts::ddl::DeclareFacts {
        variables: vec![crate::facts::ddl::DeclaredVariableFacts {
            name: IdentName::written_as(
                text(name).unwrap_or(""),
                name,
                crate::dialect::NameKind::Column,
            ),
            data_type: text(table).map(|written| written.trim().to_string()),
            default: None,
        }],
        cursor: None,
    }
}
