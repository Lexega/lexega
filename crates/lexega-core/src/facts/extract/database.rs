// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of databases and schemas.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    DatabaseAlterAction, DatabaseAlterActionKind, DatabaseCreateOrigin, DatabaseFacts,
    DatabasePropertiesFacts, DatabasePropertyKey, DdlAction, DdlFacts, DdlOptions,
    SchemaAlterAction, SchemaCreateOrigin, SchemaFacts, SchemaTransferEntity, SchemaTransferFacts,
};
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};
use crate::ir::{
    DatabaseAction, DatabasePlan, IrDatabaseAlterAction, IrDatabaseAlterActionDetail,
    IrDatabaseCreateOrigin, IrDatabaseProperty, IrSchemaAlterAction, IrSchemaCreateOrigin,
    SchemaAction, SchemaPlan,
};

// ---------------------------------------------------------------------------
// Schema projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`SchemaPlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_schema_plan(plan: &SchemaPlan, source: &str) -> StatementFacts {
    with_clone_origin(
        project_schema_statement(plan, source),
        plan.clone_origin.as_ref(),
        ObjectKind::Schema,
        source,
    )
}

/// Project one `IrSchemaCreateOrigin` onto its public mirror. Single
/// boundary point — the public closed enum is curated in
/// `src/facts/ddl.rs::SchemaCreateOrigin`.
pub(super) fn project_schema_create_origin(o: IrSchemaCreateOrigin) -> SchemaCreateOrigin {
    use IrSchemaCreateOrigin as I;
    use SchemaCreateOrigin as P;
    match o {
        I::Standard => P::Standard,
        I::Clone => P::Clone,
    }
}

/// Project one `IrSchemaAlterAction` onto its public mirror. Single
/// boundary point — the public closed enum is curated in
/// `src/facts/ddl.rs::SchemaAlterAction`.
pub(super) fn project_schema_alter_action(a: IrSchemaAlterAction) -> SchemaAlterAction {
    use IrSchemaAlterAction as I;
    use SchemaAlterAction as P;
    match a {
        I::EnableManagedAccess => P::EnableManagedAccess,
        I::DisableManagedAccess => P::DisableManagedAccess,
        I::SwapWith => P::SwapWith,
        I::SetProperties => P::SetProperties,
        I::UnsetProperties => P::UnsetProperties,
        I::SetDbProperties => P::SetDbProperties,
        I::SetManagedLocation => P::SetManagedLocation,
        I::OwnerTo => P::OwnerTo,
        I::PredictiveOptimization => P::PredictiveOptimization,
        I::DefaultCollation => P::DefaultCollation,
        I::RenameTo => P::RenameTo,
        I::SetTag => P::SetTag,
        I::UnsetTag => P::UnsetTag,
        I::SetComment => P::SetComment,
        I::UnsetComment => P::UnsetComment,
        I::SetTags => P::SetTags,
        I::UnsetTags => P::UnsetTags,
        I::Transfer => P::Transfer,
        I::Opaque => P::Opaque,
    }
}

pub(super) fn project_schema_statement(plan: &SchemaPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        SchemaAction::Create => StatementKind::CreateSchema,
        SchemaAction::Alter => StatementKind::AlterSchema,
        SchemaAction::Drop => StatementKind::DropSchema,
    };
    let schema = SchemaFacts {
        managed_access_enabled: plan.managed_access_enabled,
        managed_access_disabled: plan.managed_access_disabled,
        retention_changed: plan.retention_changed,
        data_retention_days: plan.data_retention_days,
        swapped: plan.swapped,
        managed_location_present: plan.managed_location_present,
        location_present: plan.location_present,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_schema_alter_action)
            .collect(),
        create_origin: plan.create_origin.map(project_schema_create_origin),
        drops_contents: plan.action == SchemaAction::Drop
            && (plan.options.cascade
                || (!plan.options.restrict
                    && crate::ir::normalize::dialect_in_force().drop_schema_drops_contents())),
        owner: plan
            .owner
            .map(|owner| span_to_ident_name(owner, source, crate::dialect::NameKind::Principal)),
        transferred: plan.transferred.map(|moved| SchemaTransferFacts {
            entity: match moved.entity {
                crate::ir::SchemaTransferEntity::Object => SchemaTransferEntity::Object,
                crate::ir::SchemaTransferEntity::Type => SchemaTransferEntity::Type,
                crate::ir::SchemaTransferEntity::XmlSchemaCollection => {
                    SchemaTransferEntity::XmlSchemaCollection
                }
            },
            securable: qualified_name_to_table_ref(
                span_slice(moved.securable, source),
                crate::facts::identity::TextOrigin::Name(moved.securable),
            ),
        }),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            SchemaAction::Create => DdlAction::Create,
            SchemaAction::Alter => DdlAction::Alter,
            SchemaAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Schema,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Schema,
                TableRef::new(
                    IdentName::plain_as(t.name.clone(), crate::dialect::NameKind::Relation),
                    t.schema
                        .clone()
                        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                    t.db.clone()
                        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                    crate::facts::identity::TextOrigin::Name(t.span),
                ),
            )
        }),
        options: DdlOptions {
            transient: plan.options.transient,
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
        schema: Some(schema),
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
        new_owner: plan
            .new_owner
            .as_ref()
            .map(|owner| project_grantee(owner, source)),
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
        trigger_body: None,
        also_changes: [&plan.renamed_to, &plan.swapped_with]
            .into_iter()
            .flatten()
            .map(|t| {
                written_object_ref(
                    ObjectKind::Schema,
                    &t.name,
                    t.schema.as_deref(),
                    t.db.as_deref(),
                    t.span,
                )
            })
            .collect(),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(plan.span),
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
        comment: None,
        handler: None,
        dynamic_sql_calls: Vec::new(),
        mssql_exec: None,
        impersonation: None,
        audit: None,
        security_object: None,
        execute_immediate_from: None,
        diff: None,
        // Where the schema's tables' files go: written.
        locations: plan
            .locations
            .iter()
            .filter_map(|span| written_string(*span, source))
            .map(|text| NamedLocation {
                text,
                access: LocationAccess::Written,
            })
            .collect(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Database projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`DatabasePlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_database_plan(plan: &DatabasePlan, source: &str) -> StatementFacts {
    with_clone_origin(
        project_database_statement(plan),
        plan.clone_origin.as_ref(),
        ObjectKind::Database,
        source,
    )
}

/// Project one `IrDatabaseCreateOrigin` onto its public mirror. Single
/// boundary point — the public closed enum is curated in
/// `src/facts/ddl.rs::DatabaseCreateOrigin`.
pub(super) fn project_database_create_origin(o: IrDatabaseCreateOrigin) -> DatabaseCreateOrigin {
    use DatabaseCreateOrigin as P;
    use IrDatabaseCreateOrigin as I;
    match o {
        I::Standard => P::Standard,
        I::Clone => P::Clone,
        I::FromShare => P::FromShare,
        I::FromListing => P::FromListing,
        I::AsReplica => P::AsReplica,
        I::FromBackup => P::FromBackup,
        I::FromDatashare => P::FromDatashare,
        I::Attach => P::Attach,
        I::Snapshot => P::Snapshot,
        I::Copy => P::Copy,
    }
}

/// Project one [`IrDatabaseAlterActionDetail`] onto its public mirror.
/// Single boundary point. The public type
/// [`DatabaseAlterAction`] is a struct (not an enum) with a `kind`
/// discriminator + optional per-kind sub-facts; see
/// `src/facts/ddl.rs::DatabaseAlterAction`.
pub(super) fn project_database_alter_action(
    detail: &IrDatabaseAlterActionDetail,
) -> DatabaseAlterAction {
    DatabaseAlterAction {
        kind: project_database_alter_action_kind(detail.kind),
        properties: detail.properties.as_ref().map(project_database_properties),
    }
}

/// Project the properties a database clause sets onto their public mirror.
pub(super) fn project_database_properties(
    properties: &crate::ir::database_plan::IrDatabaseProperties,
) -> DatabasePropertiesFacts {
    DatabasePropertiesFacts {
        keys: properties
            .keys
            .iter()
            .copied()
            .map(project_database_property_key)
            .collect(),
        switches: properties
            .switches
            .iter()
            .map(|s| crate::facts::ddl::DatabasePropertySwitch {
                key: project_database_property_key(s.key),
                value: match s.value {
                    crate::ir::database_plan::IrDatabaseSwitchValue::On => {
                        crate::facts::ddl::DatabaseSwitchValue::On
                    }
                    crate::ir::database_plan::IrDatabaseSwitchValue::Off => {
                        crate::facts::ddl::DatabaseSwitchValue::Off
                    }
                },
            })
            .collect(),
        data_retention_days: properties.data_retention_days,
    }
}

pub(super) fn project_database_alter_action_kind(
    a: IrDatabaseAlterAction,
) -> DatabaseAlterActionKind {
    use DatabaseAlterActionKind as P;
    use IrDatabaseAlterAction as I;
    match a {
        I::RenameTo => P::RenameTo,
        I::SwapWith => P::SwapWith,
        I::SetProperties => P::SetProperties,
        I::UnsetProperties => P::UnsetProperties,
        I::SetTag => P::SetTag,
        I::UnsetTag => P::UnsetTag,
        I::SetComment => P::SetComment,
        I::UnsetComment => P::UnsetComment,
        I::EnableReplication => P::EnableReplication,
        I::DisableReplication => P::DisableReplication,
        I::EnableFailover => P::EnableFailover,
        I::DisableFailover => P::DisableFailover,
        I::Primary => P::Primary,
        I::Refresh => P::Refresh,
        I::Opaque => P::Opaque,
    }
}

pub(super) fn project_database_property_key(p: IrDatabaseProperty) -> DatabasePropertyKey {
    use DatabasePropertyKey as P;
    use IrDatabaseProperty as I;
    match p {
        I::DataRetentionTimeInDays => P::DataRetentionTimeInDays,
        I::Trustworthy => P::Trustworthy,
        I::Encryption => P::Encryption,
        I::DbChaining => P::DbChaining,
        I::Other => P::Other,
    }
}

pub(super) fn project_database_statement(plan: &DatabasePlan) -> StatementFacts {
    let kind = match plan.action {
        DatabaseAction::Create => StatementKind::CreateDatabase,
        DatabaseAction::Alter => StatementKind::AlterDatabase,
        DatabaseAction::Drop => StatementKind::DropDatabase,
    };
    let database = DatabaseFacts {
        create_origin: plan.create_origin.map(project_database_create_origin),
        actions: plan
            .actions
            .iter()
            .map(project_database_alter_action)
            .collect(),
        properties: plan.properties.as_ref().map(project_database_properties),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            DatabaseAction::Create => DdlAction::Create,
            DatabaseAction::Alter => DdlAction::Alter,
            DatabaseAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Database,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Database,
                TableRef::new(
                    IdentName::plain_as(t.name.clone(), crate::dialect::NameKind::Relation),
                    t.schema
                        .clone()
                        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                    t.db.clone()
                        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                    crate::facts::identity::TextOrigin::Name(t.span),
                ),
            )
        }),
        options: DdlOptions {
            if_exists: plan.options.if_exists,
            transient: plan.options.transient,
            ..DdlOptions::from_disposition(plan.options.disposition)
        },
        stage: None,
        storage_credential: None,
        dynamic_table: None,
        pipe: None,
        task: None,
        database: Some(database),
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
        trigger_body: None,
        also_changes: [&plan.renamed_to, &plan.swapped_with]
            .into_iter()
            .flatten()
            .map(|t| {
                written_object_ref(
                    ObjectKind::Database,
                    &t.name,
                    t.schema.as_deref(),
                    t.db.as_deref(),
                    t.span,
                )
            })
            .collect(),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(plan.span),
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
