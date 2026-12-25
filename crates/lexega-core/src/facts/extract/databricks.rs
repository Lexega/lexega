// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of Databricks objects: Unity Catalog catalogs, volumes, external
//! locations and connections, ABAC policies and Lakeflow flows.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    CatalogAlterAction, CatalogFacts, ConnectionAlterAction, ConnectionFacts, DdlAction, DdlFacts,
    DdlOptions, ExternalLocationAlterAction, ExternalLocationFacts, FlowFacts,
    StorageLocationFacts, VolumeAlterAction, VolumeFacts,
};
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};
use crate::facts::url::UrlFacts;
use crate::ir::span_extract::literal_value_or_name;
use crate::ir::{
    CatalogAction, CatalogPlan, ConnectionAction, ConnectionPlan, ExternalLocationAction,
    ExternalLocationPlan, FlowAction, FlowPlan, IrCatalogAlterAction, IrConnectionAlterAction,
    IrExternalLocationAlterAction, IrStorageLocation, IrVolumeAlterAction, VolumeAction,
    VolumePlan,
};

// ---------------------------------------------------------------------------
// Catalog projection (Databricks Unity Catalog).
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`CatalogPlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data (the action discriminator,
/// `foreign` CREATE flag, typed ALTER action list, and `cascade` /
/// `restrict` DROP flags on `DdlOptions`).
pub fn derive_facts_from_catalog_plan(plan: &CatalogPlan, source: &str) -> StatementFacts {
    project_catalog_statement(plan, source)
}

/// Project one `IrCatalogAlterAction` onto its public mirror. Single
/// boundary point — the public closed enum is curated in
/// `src/facts/ddl.rs::CatalogAlterAction`. The public type is
/// narrower than the IR: `DefaultCollation` and `Options` collapse
/// into [`CatalogAlterAction::Other`]. Exhaustive — no `_ =>` arm.
pub(super) fn project_catalog_alter_action(a: IrCatalogAlterAction) -> CatalogAlterAction {
    use CatalogAlterAction as P;
    use IrCatalogAlterAction as I;
    match a {
        I::OwnerTo => P::OwnerTo,
        I::SetTags => P::SetTags,
        I::UnsetTags => P::UnsetTags,
        I::EnablePredictiveOptimization => P::EnablePredictiveOptimization,
        I::DisablePredictiveOptimization => P::DisablePredictiveOptimization,
        I::InheritPredictiveOptimization => P::InheritPredictiveOptimization,
        I::RetainDropped => P::RetainDropped,
        I::DefaultCollation | I::Options => P::Other,
    }
}

pub(super) fn project_catalog_statement(plan: &CatalogPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        CatalogAction::Create => StatementKind::CreateCatalog,
        CatalogAction::Alter => StatementKind::AlterCatalog,
        CatalogAction::Drop => StatementKind::DropCatalog,
    };
    let catalog = CatalogFacts {
        retain_dropped_days: plan.retain_dropped_days,
        foreign: plan.foreign,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_catalog_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            CatalogAction::Create => DdlAction::Create,
            CatalogAction::Alter => DdlAction::Alter,
            CatalogAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Catalog,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Catalog,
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
        catalog: Some(catalog),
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
        also_changes: Vec::new(),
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
        // Where the catalog's managed tables' files go: written.
        locations: plan
            .managed_location
            .and_then(|span| written_string(span, source))
            .map(|text| NamedLocation {
                text,
                access: LocationAccess::Written,
            })
            .into_iter()
            .collect(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Volume projection (Databricks Unity Catalog).
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`VolumePlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_volume_plan(plan: &VolumePlan, source: &str) -> StatementFacts {
    project_volume_statement(plan, source)
}

/// Project one `IrVolumeAlterAction` onto its public mirror. Single
/// boundary point — the public closed enum is curated in
/// `src/facts/ddl.rs::VolumeAlterAction`. Exhaustive.
pub(super) fn project_volume_alter_action(a: IrVolumeAlterAction) -> VolumeAlterAction {
    use IrVolumeAlterAction as I;
    use VolumeAlterAction as P;
    match a {
        I::RenameTo => P::RenameTo,
        I::OwnerTo => P::OwnerTo,
        I::SetTags => P::SetTags,
        I::UnsetTags => P::UnsetTags,
    }
}

pub(super) fn project_storage_location(loc: &IrStorageLocation) -> StorageLocationFacts {
    StorageLocationFacts {
        provider: loc
            .provider
            .clone()
            .map(|(provider, at)| WrittenText::name(provider, at)),
        has_role_arn: loc.has_role_arn,
        has_external_id: loc.has_external_id,
        encryption_type: loc
            .encryption_type
            .clone()
            .map(|(kind, at)| WrittenText::name(kind, at)),
    }
}

pub(super) fn project_volume_statement(plan: &VolumePlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        VolumeAction::Create => StatementKind::CreateVolume,
        VolumeAction::Alter => StatementKind::AlterVolume,
        VolumeAction::Drop => StatementKind::DropVolume,
    };
    let volume = VolumeFacts {
        is_external: plan.is_external,
        location_present: plan.location_present,
        comment_present: plan.comment_present,
        allow_writes: plan.allow_writes,
        storage_locations: plan
            .storage_locations
            .iter()
            .map(project_storage_location)
            .collect(),
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_volume_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            VolumeAction::Create => DdlAction::Create,
            VolumeAction::Alter => DdlAction::Alter,
            VolumeAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Volume,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Volume,
                TableRef::new(
                    IdentName::plain_as(t.name.clone(), crate::dialect::NameKind::Relation),
                    t.schema
                        .clone()
                        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                    t.catalog
                        .clone()
                        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                    crate::facts::identity::TextOrigin::Name(t.span),
                ),
            )
        }),
        options: DdlOptions {
            if_exists: plan.options.if_exists,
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
        volume: Some(volume),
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
        also_changes: plan
            .renamed_to
            .iter()
            .map(|t| {
                written_object_ref(
                    ObjectKind::Volume,
                    &t.name,
                    t.schema.as_deref(),
                    t.catalog.as_deref(),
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
        // The storage a volume stands for: written.
        locations: plan
            .location
            .into_iter()
            .chain(
                plan.storage_locations
                    .iter()
                    .filter_map(|location| location.base_url),
            )
            .filter_map(|span| written_string(span, source))
            .map(|text| NamedLocation {
                text,
                access: LocationAccess::Written,
            })
            .collect(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// External-location projection (Databricks Unity Catalog).
// ---------------------------------------------------------------------------

pub fn derive_facts_from_external_location_plan(
    plan: &ExternalLocationPlan,
    source: &str,
) -> StatementFacts {
    project_external_location_statement(plan, source)
}

pub(super) fn project_external_location_alter_action(
    a: IrExternalLocationAlterAction,
) -> ExternalLocationAlterAction {
    use ExternalLocationAlterAction as P;
    use IrExternalLocationAlterAction as I;
    match a {
        I::RenameTo => P::RenameTo,
        I::SetUrl => P::SetUrl,
        I::SetStorageCredential => P::SetStorageCredential,
        I::OwnerTo => P::OwnerTo,
    }
}

/// The facts of a Databricks `CREATE POLICY` or `DROP POLICY`.
pub fn derive_facts_from_abac_policy_plan(
    plan: &crate::ir::AbacPolicyPlan,
    source: &str,
) -> StatementFacts {
    use crate::ast::AstAbacSecurableKind as A;
    use crate::facts::ddl::{AbacPolicyFacts, AbacPolicyKind, AbacSecurableKind as S};
    use crate::ir::AbacPolicyKindIr as K;
    let (stmt_kind, action) = match plan.action {
        crate::ir::AbacPolicyAction::Create => (StatementKind::DbxCreatePolicy, DdlAction::Create),
        crate::ir::AbacPolicyAction::Drop => (StatementKind::DbxDropPolicy, DdlAction::Drop),
    };
    let abac_policy = AbacPolicyFacts {
        kind: plan.kind.map(|kind| match kind {
            K::RowFilter => AbacPolicyKind::RowFilter,
            K::ColumnMask => AbacPolicyKind::ColumnMask,
            K::Grant => AbacPolicyKind::Grant,
        }),
        securable: match plan.securable {
            A::Metastore => S::Metastore,
            A::Catalog => S::Catalog,
            A::Schema => S::Schema,
            A::Table => S::Table,
            A::ModelService => S::ModelService,
            A::ModelProviderService => S::ModelProviderService,
            A::McpService => S::McpService,
            A::AgentService => S::AgentService,
            A::Skill => S::Skill,
        },
        securable_name: plan.securable_name.as_ref().map(ddl_target_name),
        function: plan.function.as_ref().map(ddl_target_name),
        principals: plan
            .principals
            .iter()
            .map(|grantee| project_grantee(grantee, source))
            .collect(),
        except: plan
            .except
            .iter()
            .map(|grantee| project_grantee(grantee, source))
            .collect(),
        privileges: plan
            .privileges
            .as_ref()
            .map(|set| project_privilege_set(set).0)
            .unwrap_or_default(),
    };
    let target = ObjectRef::new(
        ObjectKind::AccessPolicy,
        TableRef::new(
            IdentName::written_as(
                literal_value_or_name(slice_span_text(source, plan.name_span)),
                plan.name_span,
                crate::dialect::NameKind::Relation,
            ),
            None,
            None,
            crate::facts::identity::TextOrigin::Name(plan.name_span),
        ),
    );
    let mut facts = derive_facts_stmt_kind_only(stmt_kind, plan.span);
    let mut ddl = DdlFacts::bare(action, ObjectKind::AccessPolicy, Some(target));
    ddl.options.set_disposition(plan.disposition);
    ddl.abac_policy = Some(abac_policy);
    facts.ddl = Some(Box::new(ddl));
    facts
}

pub(super) fn project_external_location_statement(
    plan: &ExternalLocationPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        ExternalLocationAction::Create => StatementKind::CreateExternalLocation,
        ExternalLocationAction::Alter => StatementKind::AlterExternalLocation,
        ExternalLocationAction::Drop => StatementKind::DropExternalLocation,
    };
    let url = plan.url_span.and_then(|span| {
        crate::ir::span_extract::decode_string_literal_text(slice_span_text(source, span))
            .map(|text| (text, span))
    });
    // The path a CREATE or ALTER defines the location over: written.
    let locations: Vec<NamedLocation> = url
        .as_ref()
        .map(|(text, span)| NamedLocation {
            text: crate::facts::identity::WrittenText::at(text.clone(), *span),
            access: LocationAccess::Written,
        })
        .into_iter()
        .collect();
    let external_location = ExternalLocationFacts {
        url: url.map(|(text, span)| UrlFacts::at(text, span)),
        url_present: plan.url_present,
        storage_credential_present: plan.storage_credential_present,
        comment_present: plan.comment_present,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_external_location_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ExternalLocationAction::Create => DdlAction::Create,
            ExternalLocationAction::Alter => DdlAction::Alter,
            ExternalLocationAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::ExternalLocation,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::ExternalLocation,
                parse_table_ref(t.span, source),
            )
        }),
        options: DdlOptions {
            if_exists: plan.options.if_exists,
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
        external_location: Some(external_location),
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
        also_changes: plan
            .renamed_to
            .iter()
            .map(|t| {
                ObjectRef::new(
                    ObjectKind::ExternalLocation,
                    parse_table_ref(t.span, source),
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
        locations,
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Connection projection (Databricks Unity Catalog foreign connection).
// ---------------------------------------------------------------------------

pub fn derive_facts_from_connection_plan(plan: &ConnectionPlan, source: &str) -> StatementFacts {
    project_connection_statement(plan, source)
}

pub(super) fn project_connection_alter_action(a: IrConnectionAlterAction) -> ConnectionAlterAction {
    use ConnectionAlterAction as P;
    use IrConnectionAlterAction as I;
    match a {
        I::OwnerTo => P::OwnerTo,
        I::RenameTo => P::RenameTo,
        I::Options => P::Options,
        I::EnableFailover => P::EnableFailover,
        I::DisableFailover => P::DisableFailover,
        I::Primary => P::Primary,
    }
}

pub(super) fn project_connection_statement(plan: &ConnectionPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        ConnectionAction::Create => StatementKind::CreateConnection,
        ConnectionAction::Alter => StatementKind::AlterConnection,
        ConnectionAction::Drop => StatementKind::DropConnection,
    };
    let connection = ConnectionFacts {
        type_present: plan.type_present,
        options_present: plan.options_present,
        options: plan.settings.iter().map(project_table_property).collect(),
        comment_present: plan.comment_present,
        is_replica: plan.is_replica,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_connection_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ConnectionAction::Create => DdlAction::Create,
            ConnectionAction::Alter => DdlAction::Alter,
            ConnectionAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Connection,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Connection, parse_table_ref(t.span, source))),
        options: DdlOptions {
            if_exists: plan.options.if_exists,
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
        connection: Some(connection),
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
        also_changes: plan
            .renamed_to
            .iter()
            .map(|t| ObjectRef::new(ObjectKind::Connection, parse_table_ref(t.span, source)))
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

// ---------------------------------------------------------------------------
// Flow projection (Databricks Lakeflow CDC pipeline).
// ---------------------------------------------------------------------------

pub fn derive_facts_from_flow_plan(plan: &FlowPlan, _source: &str) -> StatementFacts {
    project_flow_statement(plan)
}

pub(super) fn project_flow(plan: &FlowPlan) -> FlowFacts {
    FlowFacts {
        mode: match plan.mode {
            crate::ir::FlowMode::AutoCdc => crate::facts::ddl::FlowMode::AutoCdc,
            crate::ir::FlowMode::ApplyChanges => crate::facts::ddl::FlowMode::ApplyChanges,
            crate::ir::FlowMode::Insert => crate::facts::ddl::FlowMode::Insert,
        },
        once: plan.once,
        name: plan.name.as_ref().map(ddl_target_name),
        target: plan.target.as_ref().map(ddl_target_name),
        source: plan.source.as_ref().map(ddl_target_name),
        from_snapshot: plan.from_snapshot,
        keys: plan
            .keys
            .iter()
            .map(|(key, span)| {
                IdentName::written_as(key.clone(), *span, crate::dialect::NameKind::Column)
            })
            .collect(),
        sequence_by: plan
            .sequence_by
            .as_ref()
            .map(|(text, span)| crate::facts::identity::WrittenText::at(text.clone(), *span)),
        scd_type: plan.scd_type,
        apply_as_delete: plan.apply_as_delete,
        apply_as_truncate: plan.apply_as_truncate,
        ignore_null_updates: plan.ignore_null_updates,
    }
}

/// What a `CREATE FLOW` or `APPLY CHANGES INTO` reads and writes, as its
/// query facts: a change flow reads the relation it takes its rows from
/// (none for a snapshot query or a stream function) and applies them to its
/// target, matching rows by its keys as a MERGE matches its target's, so
/// the target is read and written. `None` for an insert flow, whose INSERT
/// is a statement of its own.
pub(super) fn flow_query(plan: &FlowPlan) -> Option<crate::facts::query::QueryFacts> {
    use crate::facts::query::{TableAccessKind, TableEvent};
    match plan.mode {
        crate::ir::FlowMode::AutoCdc | crate::ir::FlowMode::ApplyChanges => {}
        crate::ir::FlowMode::Insert => return None,
    }
    let event = |table: &crate::ir::ddl_plan::DdlTarget, access_kind| TableEvent {
        alias: None,
        table: ddl_target_name(table),
        scope_id: crate::facts::identity::ScopeIdentity::OUTER,
        source_span: Some(table.span),
        catalog_tags: Vec::new(),
        row_count: None,
        column_count: None,
        access_kind,
        table_kind: None,
        in_catalog: None,
        searched_as: None,
        temporary: false,
        given_rows: false,
        credential: None,
        time_travel: None,
        changes: None,
        semantic: None,
        sample: None,
        only: false,
        partitions: Vec::new(),
        partition_values: Vec::new(),
        options: Vec::new(),
        streaming: false,
        stage: None,
        resample: None,
    };
    let reads_table: Vec<TableEvent> = plan
        .source
        .iter()
        .map(|source| event(source, TableAccessKind::Read))
        .collect();
    let writes_table: Vec<TableEvent> = plan
        .target
        .iter()
        .map(|target| event(target, TableAccessKind::ReadAndWritten))
        .collect();
    if reads_table.is_empty() && writes_table.is_empty() {
        return None;
    }
    Some(crate::facts::query::QueryFacts {
        tables_used: tables_used(&reads_table, &writes_table),
        reads_table,
        writes_table,
        ..crate::facts::query::QueryFacts::default()
    })
}

pub(super) fn project_flow_statement(plan: &FlowPlan) -> StatementFacts {
    let kind = match plan.action {
        FlowAction::Create => StatementKind::CreateFlow,
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            FlowAction::Create => DdlAction::Create,
        },
        object_kind: ObjectKind::Flow,
        target: plan
            .name
            .as_ref()
            .map(|name| ObjectRef::new(ObjectKind::Flow, ddl_target_name(name))),
        options: DdlOptions {
            ..DdlOptions::from_disposition(plan.disposition)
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
        flow: Some(project_flow(plan)),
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
        also_changes: Vec::new(),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(plan.span),
        query: flow_query(plan),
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
