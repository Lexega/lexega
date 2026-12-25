// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of DDL read from its plan alone.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{DdlFacts, DdlOptions};
use crate::facts::identity::{ObjectKind, ObjectRef, TableRef};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};

// ---------------------------------------------------------------------------
// DDL projected from its plan alone.
// ---------------------------------------------------------------------------

/// The DDL statement kinds whose facts [`derive_facts_from_ddl_plan`]
/// projects from their [`crate::ir::DdlPlan`] alone, in any dialect:
/// domains, extensions, indexes, sequences, synonyms, triggers, rules,
/// publications and subscriptions, statistics objects and the like. Same
/// pattern as [`MssqlDdlKind`] — a narrow enum (rather than the wide
/// [`StatementKind`] taxonomy) lets the projection enumerate every
/// supported kind without a `_ =>` catch-all on a domain enum.
///
/// Callers ([`crate::Engine::analyze_ddl_facts`]) resolve the variant
/// from the originating `AstStmt` and pass it explicitly; the
/// projection then maps to the public `StatementKind` + `DdlAction`
/// exhaustively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DdlPlanKind {
    CreateDomain,
    AlterDomain,
    DropDomain,
    /// `CREATE EXTENSION [IF NOT EXISTS] name [...] [CASCADE]` —
    /// Postgres extension install. CASCADE flows through the shared
    /// flag.
    CreateExtension,
    /// `REINDEX { INDEX | TABLE | SCHEMA | DATABASE | SYSTEM }
    /// [CONCURRENTLY] [name]` — Postgres index rebuild.
    Reindex,
    /// `CREATE [UNIQUE] INDEX [CONCURRENTLY] [IF NOT EXISTS] name ON
    /// table [USING method] (cols)` — general SQL `CREATE INDEX`.
    CreateIndex,
    /// `CREATE SYNONYM name FOR object` — T-SQL object alias.
    CreateSynonym,
    /// `ALTER INDEX [IF EXISTS] name <sub-action>` /
    /// `ALTER INDEX ALL IN TABLESPACE …`.
    AlterIndex,
    /// `DO [LANGUAGE name] $$ ... $$` — Postgres anonymous code block.
    DoBlock,
    /// `CREATE [CONSTRAINT] TRIGGER name { BEFORE | AFTER | INSTEAD
    /// OF } event ON table ...` — Postgres trigger create.
    CreatePgTrigger,
    /// `ALTER TRIGGER name ON table { RENAME TO new_name | [NO]
    /// DEPENDS ON EXTENSION ext }` — Postgres trigger alter.
    AlterPgTrigger,
    /// `DROP TRIGGER`, in every dialect that has triggers. CASCADE flows
    /// through the shared flag.
    DropTrigger,
    /// `CREATE EVENT TRIGGER name ON event … EXECUTE FUNCTION f()` —
    /// Postgres event trigger create.
    CreatePgEventTrigger,
    AlterPgEventTrigger,
    /// `DROP INDEX [CONCURRENTLY] [IF EXISTS] name [, ...] [CASCADE |
    /// RESTRICT]` — Postgres index drop. CASCADE flows through the
    /// shared flag.
    DropPgIndex,
    /// `DROP EXTENSION [IF EXISTS] name [, ...] [CASCADE | RESTRICT]` —
    /// Postgres extension drop. CASCADE flows through the shared flag.
    DropPgExtension,
    /// `ALTER TABLE … {ENABLE|DISABLE} TRIGGER …` — Postgres
    /// per-trigger firing toggle.
    AlterPgTableTriggerState,
    /// `CREATE { ROLE | USER } …` — Postgres role/user creation.
    CreatePgRole,
    /// `ALTER { ROLE | USER } …` — Postgres role/user modification.
    AlterPgRole,
    /// `DROP { ROLE | USER } …` — Postgres role/user drop.
    DropPgRole,
    /// `DISCARD { ALL | PLANS | SEQUENCES | TEMP }` — session-state
    /// reset.
    PgDiscard,
    /// `CREATE RULE …` — Postgres query-rewrite rule.
    CreatePgRule,
    /// `ALTER RULE … RENAME TO …` — Postgres rule rename.
    AlterPgRule,
    /// `DROP RULE …` — Postgres rule drop.
    DropPgRule,
    /// `DROP OWNED BY role [, ...] [CASCADE | RESTRICT]` — mass-drop
    /// every object owned by the listed roles.
    PgDropOwned,
    /// `REASSIGN OWNED BY old [, ...] TO new` — transfers ownership.
    PgReassignOwned,
    /// `CREATE TABLESPACE name LOCATION '…'`.
    PgCreateTablespace,
    /// `ALTER TABLESPACE …`.
    PgAlterTablespace,
    /// `DROP TABLESPACE [IF EXISTS] name`.
    PgDropTablespace,
    /// `CREATE/ALTER/DROP PUBLICATION …` — logical replication
    /// source.
    PgPublication,
    /// `CREATE/ALTER/DROP SUBSCRIPTION …` — logical replication
    /// sink.
    PgSubscription,
    /// `ALTER SYSTEM …` — server-wide configuration write.
    PgAlterSystem,
    /// `LOCK [TABLE] name …` — explicit table-level lock.
    PgLockTable,
    /// `DROP SEQUENCE [IF EXISTS] name [, ...] [CASCADE | RESTRICT]`.
    PgDropSequence,
    /// `DROP TYPE [IF EXISTS] name [, ...] [CASCADE | RESTRICT]`.
    PgDropType,
    /// `CREATE [TEMP[ORARY]] SEQUENCE [IF NOT EXISTS] name [...]` —
    /// cross-dialect sequence creation routed through the PG DDL
    /// dispatch.
    CreateSequence,
    /// `ALTER SEQUENCE [IF EXISTS] name …` — cross-dialect sequence
    /// modification.
    AlterSequence,
    /// `CREATE TYPE name …` — Postgres user-defined type (composite,
    /// enum, range).
    CreateType,
    /// `ALTER TYPE name …` — Postgres user-defined type modification
    /// (rename, add value, owner, etc.).
    AlterType,
    /// `CREATE STATISTICS` — PostgreSQL's and T-SQL's statistics object.
    CreateStatistics,
    /// `ALTER STATISTICS` (PostgreSQL).
    AlterStatistics,
    /// `DROP STATISTICS` — PostgreSQL's and T-SQL's.
    DropStatistics,
    /// `ALTER EXTENSION name { UPDATE | SET SCHEMA | ADD | DROP } …`.
    AlterExtension,
}

/// Build [`StatementFacts`] for a DDL statement from its plan alone,
/// routed by the narrow [`DdlPlanKind`] dispatch.
pub fn derive_facts_from_ddl_plan(
    plan: &crate::ir::DdlPlan,
    kind: DdlPlanKind,
    source: &str,
) -> StatementFacts {
    let stmt_kind = match kind {
        DdlPlanKind::CreateDomain => StatementKind::PgCreateDomain,
        DdlPlanKind::AlterDomain => StatementKind::PgAlterDomain,
        DdlPlanKind::DropDomain => StatementKind::PgDropDomain,
        DdlPlanKind::CreateExtension => StatementKind::PgCreateExtension,
        DdlPlanKind::Reindex => StatementKind::PgReindex,
        DdlPlanKind::CreateIndex => StatementKind::CreateIndex,
        DdlPlanKind::CreateSynonym => StatementKind::CreateSynonym,
        DdlPlanKind::AlterIndex => StatementKind::AlterIndex,
        DdlPlanKind::DoBlock => StatementKind::DoBlock,
        DdlPlanKind::CreatePgTrigger => StatementKind::PgCreateTrigger,
        DdlPlanKind::AlterPgTrigger => StatementKind::PgAlterTrigger,
        DdlPlanKind::DropTrigger => StatementKind::DropTrigger,
        DdlPlanKind::CreatePgEventTrigger => StatementKind::PgCreateEventTrigger,
        DdlPlanKind::AlterPgEventTrigger => StatementKind::PgAlterEventTrigger,
        DdlPlanKind::DropPgIndex => StatementKind::PgDropIndex,
        DdlPlanKind::DropPgExtension => StatementKind::PgDropExtension,
        DdlPlanKind::AlterPgTableTriggerState => StatementKind::PgAlterTableTriggerState,
        DdlPlanKind::CreatePgRole => StatementKind::PgCreateRole,
        DdlPlanKind::AlterPgRole => StatementKind::PgAlterRole,
        DdlPlanKind::DropPgRole => StatementKind::PgDropRole,
        DdlPlanKind::PgDiscard => StatementKind::PgDiscard,
        DdlPlanKind::CreatePgRule => StatementKind::PgCreateRule,
        DdlPlanKind::AlterPgRule => StatementKind::PgAlterRule,
        DdlPlanKind::DropPgRule => StatementKind::PgDropRule,
        DdlPlanKind::PgDropOwned => StatementKind::PgDropOwned,
        DdlPlanKind::PgReassignOwned => StatementKind::PgReassignOwned,
        DdlPlanKind::PgCreateTablespace => StatementKind::PgCreateTablespace,
        DdlPlanKind::PgAlterTablespace => StatementKind::PgAlterTablespace,
        DdlPlanKind::PgDropTablespace => StatementKind::PgDropTablespace,
        DdlPlanKind::PgPublication => StatementKind::PgPublication,
        DdlPlanKind::PgSubscription => StatementKind::PgSubscription,
        DdlPlanKind::PgAlterSystem => StatementKind::PgAlterSystem,
        DdlPlanKind::PgLockTable => StatementKind::PgLockTable,
        DdlPlanKind::PgDropSequence => StatementKind::PgDropSequence,
        DdlPlanKind::PgDropType => StatementKind::PgDropType,
        DdlPlanKind::CreateSequence => StatementKind::CreateSequence,
        DdlPlanKind::AlterSequence => StatementKind::AlterSequence,
        DdlPlanKind::CreateType => StatementKind::PgCreateType,
        DdlPlanKind::AlterType => StatementKind::PgAlterType,
        DdlPlanKind::CreateStatistics => StatementKind::CreateStatistics,
        DdlPlanKind::AlterStatistics => StatementKind::AlterStatistics,
        DdlPlanKind::DropStatistics => StatementKind::DropStatistics,
        DdlPlanKind::AlterExtension => StatementKind::PgAlterExtension,
    };
    let action = project_ir_ddl_action(plan.action);
    // The plan read the target from its text, folding one that names no
    // relation: its name is read from the text again.
    // `ALTER TABLE … TRIGGER` targets the table its triggers are on.
    let target_kind = match kind {
        DdlPlanKind::AlterPgTableTriggerState => ObjectKind::Table,
        DdlPlanKind::CreateDomain
        | DdlPlanKind::AlterDomain
        | DdlPlanKind::DropDomain
        | DdlPlanKind::CreateExtension
        | DdlPlanKind::Reindex
        | DdlPlanKind::CreateIndex
        | DdlPlanKind::CreateSynonym
        | DdlPlanKind::AlterIndex
        | DdlPlanKind::DoBlock
        | DdlPlanKind::CreatePgTrigger
        | DdlPlanKind::AlterPgTrigger
        | DdlPlanKind::DropTrigger
        | DdlPlanKind::CreatePgEventTrigger
        | DdlPlanKind::AlterPgEventTrigger
        | DdlPlanKind::DropPgIndex
        | DdlPlanKind::DropPgExtension
        | DdlPlanKind::CreatePgRole
        | DdlPlanKind::AlterPgRole
        | DdlPlanKind::DropPgRole
        | DdlPlanKind::PgDiscard
        | DdlPlanKind::CreatePgRule
        | DdlPlanKind::AlterPgRule
        | DdlPlanKind::DropPgRule
        | DdlPlanKind::PgDropOwned
        | DdlPlanKind::PgReassignOwned
        | DdlPlanKind::PgCreateTablespace
        | DdlPlanKind::PgAlterTablespace
        | DdlPlanKind::PgDropTablespace
        | DdlPlanKind::PgPublication
        | DdlPlanKind::PgSubscription
        | DdlPlanKind::PgAlterSystem
        | DdlPlanKind::PgLockTable
        | DdlPlanKind::PgDropSequence
        | DdlPlanKind::PgDropType
        | DdlPlanKind::CreateSequence
        | DdlPlanKind::AlterSequence
        | DdlPlanKind::CreateType
        | DdlPlanKind::AlterType
        | DdlPlanKind::CreateStatistics
        | DdlPlanKind::AlterStatistics
        | DdlPlanKind::DropStatistics
        | DdlPlanKind::AlterExtension => plan.object_kind,
    };
    let target = plan
        .target
        .as_ref()
        .map(|t| ObjectRef::new(target_kind, parse_table_ref(t.span, source)));
    let domain = plan
        .domain
        .as_ref()
        .map(|detail| crate::facts::ddl::DomainFacts {
            actions: detail
                .actions
                .iter()
                .copied()
                .map(project_ir_domain_alter_action)
                .collect(),
        });
    let index = plan
        .pg_index
        .as_ref()
        .map(|detail| crate::facts::ddl::IndexFacts {
            action: project_ir_index_alter_action(detail.action),
        });
    let trigger = plan
        .pg_trigger
        .as_ref()
        .map(|detail| crate::facts::ddl::TriggerFacts {
            action: project_ir_trigger_alter_action(detail.action),
            table: detail.table.map(|table| parse_table_ref(table, source)),
        });
    let trigger_state = plan
        .pg_trigger_state
        .as_ref()
        .map(|detail| trigger_state_facts(detail, source));
    let drop_trigger = plan
        .drop_trigger
        .as_ref()
        .and_then(|detail| detail.on.as_ref())
        .map(|on| crate::facts::ddl::DropTriggerFacts {
            on: match on {
                crate::ir::ddl_plan::IrTriggerOn::Table(table) => {
                    crate::facts::ddl::TriggerOnFacts::Table {
                        table: parse_table_ref(table.span, source),
                    }
                }
                crate::ir::ddl_plan::IrTriggerOn::Database => {
                    crate::facts::ddl::TriggerOnFacts::Database
                }
                crate::ir::ddl_plan::IrTriggerOn::Server => {
                    crate::facts::ddl::TriggerOnFacts::Server
                }
            },
        });
    let objects = plan
        .statistics
        .as_ref()
        .map_or(&[][..], |detail| detail.objects.as_slice());
    // The table each statistics object is on, one per object; none where
    // an object's table is not named (`ALTER STATISTICS`).
    let on: Option<Vec<TableRef>> = objects
        .iter()
        .map(|object| object.on.as_ref().map(|t| parse_table_ref(t.span, source)))
        .collect();
    let statistics = on
        .filter(|on| !on.is_empty())
        .map(|on| crate::facts::ddl::StatisticsFacts { on });
    // Each statistics object of a list (`DROP STATISTICS a, b`), as every
    // list's objects are named.
    let listed: Vec<ObjectRef> = objects
        .iter()
        .filter_map(|object| object.statistics.as_ref())
        .map(|t| ObjectRef::new(target_kind, ddl_target_name(t)))
        .collect();
    let new_owner = plan
        .statistics
        .as_ref()
        .and_then(|detail| detail.new_owner)
        .or_else(|| plan.pg_trigger.as_ref().and_then(|detail| detail.new_owner))
        .map(|owner| {
            project_grantee(
                &crate::ir::privilege_plan::unqualified_grantee(owner),
                source,
            )
        });
    let targets = match listed.len() {
        0 | 1 => Vec::new(),
        _ => listed,
    };
    let target = targets.first().cloned().or(target);
    let ddl = DdlFacts {
        targets,
        action,
        object_kind: plan.object_kind,
        target,
        options: DdlOptions {
            if_exists: plan.options.if_exists,
            cascade: plan.options.cascade,
            restrict: plan.options.restrict,
            ..DdlOptions::from_disposition(plan.options.disposition)
        },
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
        new_owner,
        mssql_set_option: None,
        mssql_principal: None,
        principal: None,
        domain,
        type_definition: plan.type_definition.as_ref().map(|definition| {
            crate::facts::ddl::TypeDefinitionFacts {
                properties: definition
                    .properties
                    .iter()
                    .map(project_table_property)
                    .collect(),
            }
        }),
        index,
        trigger,
        trigger_state,
        statistics,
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
        synonym: plan.synonym.as_ref().map(synonym_facts),
        server_configuration: None,
        mysql_load_data: None,
        event: None,
        create_trigger: plan
            .trigger_definition
            .as_deref()
            .map(|definition| trigger_definition_facts(definition, source)),
        drop_trigger,
        view: None,
        external_function: None,
        instance_of: None,
        trigger_body: None,
        also_changes: plan
            .renamed_to
            .iter()
            .map(|t| ObjectRef::new(target_kind, parse_table_ref(t.span, source)))
            .collect(),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: stmt_kind,
        source_span: Some(plan.span),
        query: None,
        ddl: Some(Box::new(ddl)),
        privilege: None,
        policy: None,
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
        algebra: AlgebraFacts::default(),
        script_context: ScriptContext::default(),
        diff: None,
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

/// IR → public curation for `IrDomainAlterAction`.
/// Collapses six IR variants (`SetDefault`, `DropDefault`, `SetNotNull`,
/// `RenameConstraint`, `ValidateConstraint`, `SetSchema`) into
/// `Other`. Promoting one of those distinctions out of `Other` adds a
/// new public variant (additive, semver-minor).
pub(super) fn project_ir_domain_alter_action(
    ir: crate::ir::ddl_plan::IrDomainAlterAction,
) -> crate::facts::ddl::DomainAlterAction {
    use crate::facts::ddl::DomainAlterAction as P;
    use crate::ir::ddl_plan::IrDomainAlterAction as I;
    match ir {
        I::RenameTo => P::RenameTo,
        I::OwnerTo => P::OwnerTo,
        I::DropNotNull => P::DropNotNull,
        I::DropConstraint { cascade } => P::DropConstraint { cascade },
        I::AddConstraint => P::AddConstraint,
        I::SetDefault
        | I::DropDefault
        | I::SetNotNull
        | I::RenameConstraint
        | I::ValidateConstraint
        | I::SetSchema => P::Other,
    }
}

/// IR → public curation for `IrIndexAlterAction`.
/// Collapses every non-rename IR variant (`SetTablespace`,
/// `AttachPartition`, `DependsOnExtension`, `SetParams`, `ResetParams`,
/// `AlterColumnStatistics`, `AllInTablespace`, and the T-SQL
/// `Rebuild`/`Reorganize`/`Disable`/`SetOptions`) into `Other`. Promoting
/// one of those distinctions out of `Other` adds a new public variant
/// (additive, semver-minor).
pub(super) fn project_ir_index_alter_action(
    ir: crate::ir::ddl_plan::IrIndexAlterAction,
) -> crate::facts::ddl::IndexAlterAction {
    use crate::facts::ddl::IndexAlterAction as P;
    use crate::ir::ddl_plan::IrIndexAlterAction as I;
    match ir {
        I::RenameTo => P::RenameTo,
        I::SetTablespace
        | I::AttachPartition
        | I::DependsOnExtension
        | I::SetParams
        | I::ResetParams
        | I::AlterColumnStatistics
        | I::AllInTablespace
        | I::Rebuild
        | I::Reorganize
        | I::Disable
        | I::SetOptions => P::Other,
    }
}

/// IR → public curation for `IrTriggerAlterAction`.
/// Collapses `DependsOnExtension` (the only non-rename `ALTER TRIGGER`
/// shape in Postgres grammar) into `Other`. Promoting that
/// distinction out of `Other` adds a new public variant (additive,
/// semver-minor).
pub(super) fn project_ir_trigger_alter_action(
    ir: crate::ir::ddl_plan::IrTriggerAlterAction,
) -> crate::facts::ddl::TriggerAlterAction {
    use crate::facts::ddl::TriggerAlterAction as P;
    use crate::ir::ddl_plan::IrTriggerAlterAction as I;
    match ir {
        I::RenameTo => P::RenameTo,
        I::DependsOnExtension | I::OwnerTo => P::Other,
    }
}

/// What an `ENABLE` or `DISABLE TRIGGER` says, each trigger it names read from
/// `source`.
pub(super) fn trigger_state_facts(
    detail: &crate::ir::ddl_plan::IrTriggerStateDetail,
    source: &str,
) -> crate::facts::ddl::TriggerStateFacts {
    use crate::facts::ddl::{TriggerScope, TriggersNamed};
    use crate::ir::ddl_plan::{IrTriggerOn, IrTriggersNamed};
    let (which, triggers) = match &detail.triggers {
        IrTriggersNamed::Named(names) => (TriggersNamed::Named, names.as_slice()),
        IrTriggersNamed::All => (TriggersNamed::All, &[][..]),
        IrTriggersNamed::User => (TriggersNamed::User, &[][..]),
    };
    crate::facts::ddl::TriggerStateFacts {
        action: project_ir_trigger_state_action(detail.action),
        which,
        triggers: triggers
            .iter()
            .map(|name| parse_table_ref(*name, source))
            .collect(),
        scope: match detail.on {
            IrTriggerOn::Table(_) => None,
            IrTriggerOn::Database => Some(TriggerScope::Database),
            IrTriggerOn::Server => Some(TriggerScope::Server),
        },
    }
}

/// IR → public curation for `IrTriggerStateAction`.
/// Collapses `EnableAlways` and `EnableReplica` (the
/// session-replication-role modifiers) into `Enable`. Promoting the
/// `Always` / `Replica` distinction out of `Enable` adds a new public
/// variant (additive, semver-minor).
pub(super) fn project_ir_trigger_state_action(
    ir: crate::ir::ddl_plan::IrTriggerStateAction,
) -> crate::facts::ddl::TriggerStateAction {
    use crate::facts::ddl::TriggerStateAction as P;
    use crate::ir::ddl_plan::IrTriggerStateAction as I;
    match ir {
        I::Disable => P::Disable,
        I::Enable | I::EnableAlways | I::EnableReplica => P::Enable,
    }
}
