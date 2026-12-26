// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of Snowflake secrets, shares, tags, file formats, sessions, streams,
//! datashares, tasks, alerts, data metric functions, replication groups,
//! accounts and warehouses.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    AccountFacts, AlertAlterAction, AlertAlterActionKind, AlertBodyFacts, AlertBodyParseStatus,
    AlertCreateOptions, AlertFacts, DataMetricFunctionFacts, DatashareFacts,
    DatashareObjectKindFacts, DatashareObjectRef, DdlAction, DdlFacts, DdlOptions, FileFormatFacts,
    ReplicationFailoverGroupFacts, ReplicationGroupKind, SecretFacts, SessionParameterFacts,
    SettingValueKind, ShareFacts, StreamFacts, TagFacts, TaskAlterAction, TaskAlterActionKind,
    TaskBodyFacts, TaskBodyParseStatus, TaskCreateOptions, TaskExecuteAsClause, TaskFacts,
    TaskOverlapPolicy, WarehouseFacts,
};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::ir::{
    AccountPlan, AlertAction, AlertPlan, DataMetricFunctionAction, DataMetricFunctionPlan,
    DatashareAction, DatashareObjectKind as IrDatashareObjectKind, DatasharePlan, FileFormatAction,
    FileFormatPlan, ReplicationFailoverGroupAction, ReplicationFailoverGroupPlan,
    ReplicationGroupType, SecretAction, SecretPlan, SessionAction, SessionPlan, ShareAction,
    SharePlan, StreamAction, StreamPlan, TagAction, TagAlterActionIr, TagPlan, TagPolicyRefIr,
    TaskAction, TaskPlan, WarehouseAction, WarehousePlan,
};

// ---------------------------------------------------------------------------
// Secret projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`SecretPlan`]. Secret values are never carried (see the plan's
/// least-leak invariant).
pub fn derive_facts_from_secret_plan(plan: &SecretPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        SecretAction::Create => StatementKind::CreateSecret,
        SecretAction::Alter => StatementKind::AlterSecret,
        SecretAction::Drop => StatementKind::DropSecret,
    };
    let secret = SecretFacts {
        secret_type: plan.secret_type.clone(),
        api_authentication: plan.api_authentication.clone(),
        enabled: plan.enabled,
        properties_set: plan.set_property_names.clone(),
        properties_unset: plan.unset_property_names.clone(),
        properties: plan
            .properties
            .iter()
            .map(|property| {
                project_setting(
                    IdentName::written_as(
                        property.name.clone(),
                        property.name_span,
                        crate::dialect::NameKind::Column,
                    ),
                    property.value.as_ref().map(|value| SettingValue {
                        text: value.text.clone(),
                        span: value.span,
                        kind: value.string.then_some(SettingValueKind::String),
                        hours: None,
                    }),
                    false,
                    Vec::new(),
                )
            })
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            SecretAction::Create => DdlAction::Create,
            SecretAction::Alter => DdlAction::Alter,
            SecretAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Secret,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Secret, parse_table_ref(t.span, source))),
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
        secret: Some(secret),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Share projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// An object a share adds or removes, as the facts name it.
pub(super) fn project_share_object(
    object: &crate::ir::share_plan::IrShareObject,
) -> crate::facts::ddl::ShareObjectFacts {
    use crate::ast::{AstShareHistory as H, AstShareObjectKind as K};
    use crate::facts::ddl::{ShareHistory, ShareObjectKind};
    crate::facts::ddl::ShareObjectFacts {
        kind: match object.kind {
            K::Table => ShareObjectKind::Table,
            K::Schema => ShareObjectKind::Schema,
            K::View => ShareObjectKind::View,
            K::MaterializedView => ShareObjectKind::MaterializedView,
            K::Volume => ShareObjectKind::Volume,
            K::Model => ShareObjectKind::Model,
        },
        name: object.name.as_ref().map(ddl_target_name),
        shared_as: object.shared_as.as_ref().map(ddl_target_name),
        partitioned: object.partitioned,
        history: object.history.map(|history| match history {
            H::With => ShareHistory::With,
            H::Without => ShareHistory::Without,
        }),
        source_span: Some(object.span),
    }
}

/// [`SharePlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_share_plan(plan: &SharePlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        ShareAction::Create => StatementKind::CreateShare,
        ShareAction::Alter => StatementKind::AlterShare,
        ShareAction::Drop => StatementKind::DropShare,
    };
    let share = ShareFacts {
        accounts_added: plan.accounts_added.clone(),
        accounts_removed: plan.accounts_removed.clone(),
        accounts_set: plan.accounts_set.clone(),
        had_set_properties: plan.had_set_properties,
        had_unset_properties: plan.had_unset_properties,
        has_unknown_clauses: plan.has_unknown_clauses,
        objects_added: plan
            .objects_added
            .iter()
            .map(project_share_object)
            .collect(),
        objects_removed: plan
            .objects_removed
            .iter()
            .map(project_share_object)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ShareAction::Create => DdlAction::Create,
            ShareAction::Alter => DdlAction::Alter,
            ShareAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Share,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Share, parse_table_ref(t.span, source))),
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
        share: Some(share),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Tag projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`TagPlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_tag_plan(plan: &TagPlan, _source: &str) -> StatementFacts {
    project_tag_statement(plan)
}

pub(super) fn project_tag_statement(plan: &TagPlan) -> StatementFacts {
    let kind = match plan.action {
        TagAction::Create => StatementKind::CreateTag,
        TagAction::Alter => StatementKind::AlterTag,
        TagAction::Drop => StatementKind::DropTag,
        TagAction::Undrop => StatementKind::UndropTag,
    };

    let to_policy_refs = |policies: &[TagPolicyRefIr]| -> Vec<ObjectRef> {
        policies
            .iter()
            .map(|p| {
                ObjectRef::new(
                    ObjectKind::MaskingPolicy,
                    qualified_name_to_table_ref(&p.name, TextOrigin::Name(p.span)),
                )
            })
            .collect()
    };

    let mut tag = TagFacts::default();
    for action in &plan.alter_actions {
        match action {
            TagAlterActionIr::RenameTo { new_name, span } => {
                tag.renamed_to = Some(ObjectRef::new(
                    ObjectKind::Tag,
                    qualified_name_to_table_ref(new_name, TextOrigin::Name(*span)),
                ));
            }
            TagAlterActionIr::SetAllowedValues { values }
            | TagAlterActionIr::AddAllowedValues { values } => {
                tag.allowed_values.extend(
                    values
                        .iter()
                        .map(|(value, at)| WrittenText::at(value.clone(), *at)),
                );
            }
            TagAlterActionIr::DropAllowedValues { values } => {
                tag.allowed_values_removed.extend(
                    values
                        .iter()
                        .map(|(value, at)| WrittenText::at(value.clone(), *at)),
                );
            }
            TagAlterActionIr::UnsetAllowedValues => tag.allowed_values_unset = true,
            TagAlterActionIr::SetPropagate { mode } => tag.propagate = Some(mode.clone()),
            TagAlterActionIr::UnsetPropagate => tag.propagate_unset = true,
            TagAlterActionIr::SetMaskingPolicies { policies, force } => {
                tag.masking_policies_set.extend(to_policy_refs(policies));
                tag.masking_policy_force |= *force;
            }
            TagAlterActionIr::UnsetMaskingPolicies { policies } => {
                tag.masking_policies_unset.extend(to_policy_refs(policies));
            }
            TagAlterActionIr::SetOnConflict
            | TagAlterActionIr::UnsetOnConflict
            | TagAlterActionIr::SetComment
            | TagAlterActionIr::UnsetComment
            | TagAlterActionIr::UnsetDcmProject => {}
        }
    }

    let also_changes: Vec<ObjectRef> = tag.renamed_to.iter().cloned().collect();
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            TagAction::Create | TagAction::Undrop => DdlAction::Create,
            TagAction::Alter => DdlAction::Alter,
            TagAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Tag,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Tag,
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
        tag: Some(tag),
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
        also_changes,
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
// File format projection (CREATE / ALTER / DROP FILE FORMAT).
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered [`FileFormatPlan`].
pub fn derive_facts_from_file_format_plan(plan: &FileFormatPlan, _source: &str) -> StatementFacts {
    project_file_format_statement(plan)
}

pub(super) fn project_file_format_statement(plan: &FileFormatPlan) -> StatementFacts {
    let kind = match plan.action {
        FileFormatAction::Create => StatementKind::CreateFileFormat,
        FileFormatAction::Alter => StatementKind::AlterFileFormat,
        FileFormatAction::Drop => StatementKind::DropFileFormat,
    };

    let file_format = FileFormatFacts {
        format_type: plan.format_type.clone(),
        renamed_to: plan.renamed_to.as_ref().map(|(name, span)| {
            ObjectRef::new(
                ObjectKind::FileFormat,
                qualified_name_to_table_ref(name, TextOrigin::Name(*span)),
            )
        }),
        temporary: plan.options.temporary,
    };

    let also_changes: Vec<ObjectRef> = file_format.renamed_to.iter().cloned().collect();
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            FileFormatAction::Create => DdlAction::Create,
            FileFormatAction::Alter => DdlAction::Alter,
            FileFormatAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::FileFormat,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::FileFormat,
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
        file_format: Some(file_format),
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
        also_changes,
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
// Session projection (ALTER SESSION SET/UNSET).
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` from a lowered [`SessionPlan`]. The typed
/// plan already carries the parameters' names and values.
pub fn derive_facts_from_session_plan(plan: &SessionPlan, _source: &str) -> StatementFacts {
    let kind = match plan.action {
        SessionAction::Set => StatementKind::SetParameter,
        SessionAction::Reset => StatementKind::ResetParameter,
        SessionAction::Show => StatementKind::ShowParameter,
    };
    let mut ddl = DdlFacts::bare(DdlAction::Configure, ObjectKind::Session, None);
    ddl.session_parameter = Some(SessionParameterFacts {
        parameters: plan
            .parameters
            .iter()
            .map(|p| {
                project_setting(
                    IdentName::written_as(
                        p.name.clone(),
                        p.name_span,
                        crate::dialect::NameKind::Column,
                    ),
                    p.value.as_ref().map(|given| SettingValue {
                        text: given.text.clone(),
                        span: given.span,
                        kind: Some(given.kind),
                        hours: None,
                    }),
                    plan.action == SessionAction::Reset,
                    Vec::new(),
                )
            })
            .collect(),
        all: plan.all,
    });
    let mut facts = derive_facts_stmt_kind_only(kind, plan.span);
    facts.ddl = Some(Box::new(ddl));
    facts
}

/// The [`TableRef`] a dotted `[server.]db.schema.name` string names, each
/// part as written: a dot inside quotes separates nothing, and a quoted
/// path is read as its parts where the dialect reads it so (BigQuery).
pub(super) fn qualified_name_to_table_ref(
    raw: &str,
    origin: crate::facts::identity::TextOrigin,
) -> TableRef {
    let parts = crate::ir::lower_ddl::relation_parts_written(raw);
    let named = |part: &str| IdentName::plain_as(part, crate::dialect::NameKind::Relation);
    let mut parts = parts.iter().rev().map(|part| part.as_deref().map(named));
    let name = parts.next().flatten().unwrap_or_else(|| named(raw));
    let schema = parts.next().flatten();
    let database = parts.next().flatten();
    let server = parts.next().flatten();
    TableRef::new(name, schema, database, origin).with_server(server)
}

// ---------------------------------------------------------------------------
// Stream projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`StreamPlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_stream_plan(plan: &StreamPlan, _source: &str) -> StatementFacts {
    project_stream_statement(plan)
}

pub(super) fn project_stream_statement(plan: &StreamPlan) -> StatementFacts {
    let kind = match plan.action {
        StreamAction::Create => StatementKind::CreateStream,
        StreamAction::Drop => StatementKind::DropStream,
    };
    let stream = StreamFacts {
        append_only: plan.create_flags.append_only,
        insert_only: plan.create_flags.insert_only,
        source: plan.source.as_ref().map(|source| {
            use crate::ast::StreamSourceType;
            let kind = match source.kind {
                StreamSourceType::Table | StreamSourceType::EventTable => ObjectKind::Table,
                StreamSourceType::ExternalTable => ObjectKind::ExternalTable,
                StreamSourceType::Stage => ObjectKind::Stage,
                StreamSourceType::DynamicTable => ObjectKind::DynamicTable,
                StreamSourceType::View => ObjectKind::View,
            };
            ObjectRef::new(kind, ddl_target_name(&source.target))
        }),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            StreamAction::Create => DdlAction::Create,
            StreamAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Stream,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Stream,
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
            copy_grants: plan.options.copy_grants,
            clone_source: plan
                .clone_source
                .as_ref()
                .map(|cloned| ObjectRef::new(ObjectKind::Stream, ddl_target_name(cloned))),
            ..DdlOptions::from_disposition(plan.options.disposition)
        },
        stage: None,
        storage_credential: None,
        dynamic_table: None,
        pipe: None,
        task: None,
        database: None,
        warehouse: None,
        stream: Some(stream),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Datashare projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered [`DatasharePlan`].
/// The typed plan already carries the cross-account exposure primitives; the
/// catalog is not consulted. Distinct from the Snowflake SHARE path (which
/// yields `ddl: None`): a datashare surfaces typed `ddl.datashare.*` facts.
pub fn derive_facts_from_datashare_plan(plan: &DatasharePlan, _source: &str) -> StatementFacts {
    project_datashare_statement(plan)
}

pub(super) fn project_datashare_statement(plan: &DatasharePlan) -> StatementFacts {
    let kind = match plan.action {
        DatashareAction::Create => StatementKind::CreateDatashare,
        DatashareAction::Alter => StatementKind::AlterDatashare,
    };

    let mut added_objects = Vec::new();
    let mut removed_objects = Vec::new();
    for change in &plan.object_changes {
        let object_kind = match change.object_kind {
            IrDatashareObjectKind::Table => DatashareObjectKindFacts::Table,
            IrDatashareObjectKind::Schema => DatashareObjectKindFacts::Schema,
        };
        let name = if change.name.is_empty() {
            None
        } else {
            Some(change.name.clone())
        };
        let obj = DatashareObjectRef { object_kind, name };
        if change.added {
            added_objects.push(obj);
        } else {
            removed_objects.push(obj);
        }
    }

    let datashare = DatashareFacts {
        publicly_accessible: plan.publicly_accessible == Some(true),
        publicly_inaccessible: plan.publicly_accessible == Some(false),
        includenew_set: plan.includenew_set,
        added_objects,
        removed_objects,
        has_unknown_clauses: plan.has_unknown_clauses,
    };

    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            DatashareAction::Create => DdlAction::Create,
            DatashareAction::Alter => DdlAction::Alter,
        },
        object_kind: ObjectKind::Datashare,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Datashare,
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
            if_exists: false,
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
        datashare: Some(datashare),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Task projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered [`TaskPlan`].
/// Catalog is not consulted — the typed plan already carries the
/// required structural data.
pub fn derive_facts_from_task_plan(plan: &TaskPlan, source: &str) -> StatementFacts {
    with_clone_origin(
        project_task_statement(plan),
        plan.clone_origin.as_ref(),
        ObjectKind::Task,
        source,
    )
}

pub(super) fn project_task_statement(plan: &TaskPlan) -> StatementFacts {
    let kind = match plan.action {
        TaskAction::Create => StatementKind::CreateTask,
        TaskAction::Alter => StatementKind::AlterTask,
        TaskAction::Drop => StatementKind::DropTask,
        TaskAction::Execute => StatementKind::ExecuteTask,
    };
    let create_options = plan
        .create_options
        .as_ref()
        .map(project_task_create_options);
    let actions: Vec<TaskAlterAction> = plan
        .alter_actions
        .iter()
        .map(project_task_alter_action)
        .collect();
    let task = TaskFacts {
        create_options,
        actions,
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            TaskAction::Create => DdlAction::Create,
            TaskAction::Alter => DdlAction::Alter,
            TaskAction::Drop => DdlAction::Drop,
            TaskAction::Execute => DdlAction::Execute,
        },
        object_kind: ObjectKind::Task,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Task,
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
            ..DdlOptions::from_disposition(plan.options.disposition)
        },
        stage: None,
        storage_credential: None,
        dynamic_table: None,
        pipe: None,
        task: Some(task),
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

pub(super) fn project_task_create_options(
    shape: &crate::ir::TaskCreateOptionsShape,
) -> TaskCreateOptions {
    use crate::ir::TaskBodyParseStatusIr as BodyIr;
    use crate::ir::TaskOverlapPolicyIr as OvIr;
    TaskCreateOptions {
        execute_as: if shape.execute_as_present {
            Some(TaskExecuteAsClause {})
        } else {
            None
        },
        body: TaskBodyFacts {
            parse: match shape.body_parse {
                BodyIr::Parsed => TaskBodyParseStatus::Parsed,
                BodyIr::Unparseable => TaskBodyParseStatus::Unparseable,
            },
        },
        overlap_policy: shape.overlap_policy.map(|v| match v {
            OvIr::NoOverlap => TaskOverlapPolicy::NoOverlap,
            OvIr::AllowChildOverlap => TaskOverlapPolicy::AllowChildOverlap,
            OvIr::AllowAllOverlap => TaskOverlapPolicy::AllowAllOverlap,
        }),
        allow_overlapping_execution: shape.allow_overlapping_execution,
    }
}

pub(super) fn project_task_alter_action(
    shape: &crate::ir::TaskAlterActionShape,
) -> TaskAlterAction {
    use crate::ir::TaskAlterActionKindIr as Ir;
    TaskAlterAction {
        kind: match shape.kind {
            Ir::Resume => TaskAlterActionKind::Resume,
            Ir::Suspend => TaskAlterActionKind::Suspend,
            Ir::AddAfter => TaskAlterActionKind::AddAfter,
            Ir::RemoveAfter => TaskAlterActionKind::RemoveAfter,
            Ir::Set => TaskAlterActionKind::Set,
            Ir::SetTag => TaskAlterActionKind::SetTag,
            Ir::SetFinalize => TaskAlterActionKind::SetFinalize,
            Ir::Unset => TaskAlterActionKind::Unset,
            Ir::UnsetTag => TaskAlterActionKind::UnsetTag,
            Ir::UnsetFinalize => TaskAlterActionKind::UnsetFinalize,
            Ir::ModifyAs => TaskAlterActionKind::ModifyAs,
            Ir::ModifyWhen => TaskAlterActionKind::ModifyWhen,
            Ir::RemoveWhen => TaskAlterActionKind::RemoveWhen,
        },
    }
}

// ---------------------------------------------------------------------------
// Alert projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered [`AlertPlan`].
pub fn derive_facts_from_alert_plan(plan: &AlertPlan, _source: &str) -> StatementFacts {
    let kind = match plan.action {
        AlertAction::Create => StatementKind::CreateAlert,
        AlertAction::Alter => StatementKind::AlterAlert,
        AlertAction::Drop => StatementKind::DropAlert,
    };
    let create_options = plan
        .create_options
        .as_ref()
        .map(project_alert_create_options);
    let actions: Vec<AlertAlterAction> = plan
        .alter_actions
        .iter()
        .map(project_alert_alter_action)
        .collect();
    let alert = AlertFacts {
        create_options,
        actions,
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            AlertAction::Create => DdlAction::Create,
            AlertAction::Alter => DdlAction::Alter,
            AlertAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Alert,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Alert,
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
        alert: Some(alert),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

/// Build a public `StatementFacts` from a lowered [`DataMetricFunctionPlan`].
pub fn derive_facts_from_data_metric_function_plan(
    plan: &DataMetricFunctionPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        DataMetricFunctionAction::Create => StatementKind::CreateDataMetricFunction,
        DataMetricFunctionAction::Drop => StatementKind::DropDataMetricFunction,
    };
    let dmf = DataMetricFunctionFacts {
        secure: plan.is_secure,
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            DataMetricFunctionAction::Create => DdlAction::Create,
            DataMetricFunctionAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::DataMetricFunction,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::DataMetricFunction,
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
        data_metric_function: Some(dmf),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

/// Build a public `StatementFacts` from a lowered
/// [`ReplicationFailoverGroupPlan`].
pub fn derive_facts_from_replication_failover_group_plan(
    plan: &ReplicationFailoverGroupPlan,
    source: &str,
) -> StatementFacts {
    let group_kind = match plan.group_type {
        ReplicationGroupType::Replication => ReplicationGroupKind::Replication,
        ReplicationGroupType::Failover => ReplicationGroupKind::Failover,
    };
    let kind = match (plan.group_type, plan.action) {
        (ReplicationGroupType::Replication, ReplicationFailoverGroupAction::Create) => {
            StatementKind::CreateReplicationGroup
        }
        (ReplicationGroupType::Replication, ReplicationFailoverGroupAction::Drop) => {
            StatementKind::DropReplicationGroup
        }
        (ReplicationGroupType::Failover, ReplicationFailoverGroupAction::Create) => {
            StatementKind::CreateFailoverGroup
        }
        (ReplicationGroupType::Failover, ReplicationFailoverGroupAction::Drop) => {
            StatementKind::DropFailoverGroup
        }
    };
    let group = ReplicationFailoverGroupFacts {
        group_kind,
        allowed_accounts: plan.allowed_accounts.clone(),
        object_types: plan.object_types.clone(),
        allowed_databases: plan.allowed_databases.clone(),
        allowed_shares: plan.allowed_shares.clone(),
        is_replica: plan.is_replica,
        has_replication_schedule: plan.has_replication_schedule,
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ReplicationFailoverGroupAction::Create => DdlAction::Create,
            ReplicationFailoverGroupAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::ReplicationGroup,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::ReplicationGroup,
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
        replication_failover_group: Some(group),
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}

/// Build a public `StatementFacts` from a lowered [`AccountPlan`]
/// (generic `ALTER ACCOUNT SET/UNSET <param>`).
pub fn derive_facts_from_account_plan(plan: &AccountPlan, source: &str) -> StatementFacts {
    let to_param = |unset: bool| {
        move |p: &crate::ir::AccountParameterIr| {
            let key = match p.name_span {
                Some(span) => {
                    IdentName::written_as(p.name.clone(), span, crate::dialect::NameKind::Column)
                }
                None => IdentName::plain_as(p.name.clone(), crate::dialect::NameKind::Column),
            };
            project_setting(
                key,
                // An UNSET or a bare policy word gives no value.
                p.value_span.map(|span| SettingValue {
                    text: p.value.clone(),
                    span,
                    kind: None,
                    hours: None,
                }),
                unset,
                Vec::new(),
            )
        }
    };
    let account = AccountFacts {
        parameters_set: plan.parameters_set.iter().map(to_param(false)).collect(),
        parameters_unset: plan.parameters_unset.iter().map(to_param(true)).collect(),
        renamed_to: plan.renamed_to.map(|span| parse_table_ref(span, source)),
        save_old_url: plan.save_old_url,
        dropped_old_url: plan.dropped_old_url.map(|url| match url {
            crate::ir::AccountUrlIr::Account => crate::facts::ddl::AccountUrl::Account,
            crate::ir::AccountUrlIr::Organization => crate::facts::ddl::AccountUrl::Organization,
        }),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: DdlAction::Alter,
        object_kind: ObjectKind::Account,
        target: plan
            .account_name
            .map(|span| ObjectRef::new(ObjectKind::Account, parse_table_ref(span, source))),
        options: DdlOptions::default(),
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
        account: Some(account),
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
            .map(|span| ObjectRef::new(ObjectKind::Account, parse_table_ref(span, source)))
            .into_iter()
            .collect(),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::AlterAccount,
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

pub(super) fn project_alert_create_options(
    shape: &crate::ir::AlertCreateOptionsShape,
) -> AlertCreateOptions {
    use crate::ir::AlertBodyParseStatusIr as BodyIr;
    AlertCreateOptions {
        warehouse_set: shape.warehouse_present,
        schedule_set: shape.schedule_present,
        has_condition: shape.condition_present,
        action: AlertBodyFacts {
            parse: match shape.action_parse {
                BodyIr::Parsed => AlertBodyParseStatus::Parsed,
                BodyIr::Unparseable => AlertBodyParseStatus::Unparseable,
            },
        },
    }
}

pub(super) fn project_alert_alter_action(
    shape: &crate::ir::AlertAlterActionShape,
) -> AlertAlterAction {
    use crate::ir::AlertAlterActionKindIr as Ir;
    AlertAlterAction {
        kind: match shape.kind {
            Ir::Resume => AlertAlterActionKind::Resume,
            Ir::Suspend => AlertAlterActionKind::Suspend,
            Ir::Set => AlertAlterActionKind::Set,
            Ir::Unset => AlertAlterActionKind::Unset,
            Ir::ModifyCondition => AlertAlterActionKind::ModifyCondition,
            Ir::ModifyAction => AlertAlterActionKind::ModifyAction,
        },
    }
}

// ---------------------------------------------------------------------------
// Warehouse projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`WarehousePlan`]. Catalog is not consulted — the typed plan
/// already carries the required structural data.
pub fn derive_facts_from_warehouse_plan(plan: &WarehousePlan, source: &str) -> StatementFacts {
    project_warehouse_statement(plan, source)
}

pub(super) fn project_warehouse_statement(plan: &WarehousePlan, source: &str) -> StatementFacts {
    let table = |span: &Span| super::parse_table_ref(*span, source);
    let kind = match plan.action {
        WarehouseAction::Create => StatementKind::CreateWarehouse,
        WarehouseAction::Alter => StatementKind::AlterWarehouse,
        WarehouseAction::Drop => StatementKind::DropWarehouse,
    };
    let warehouse = WarehouseFacts {
        large_size: plan.create_flags.large_size,
        snowpark_optimized: plan.create_flags.snowpark_optimized,
        auto_suspend_zero: plan.create_flags.auto_suspend_zero,
        resource_monitor_set: plan.create_flags.resource_monitor_set,
        multi_cluster: plan.create_flags.multi_cluster,
        suspended: plan.alter_flags.suspended,
        resumed: plan.alter_flags.resumed,
        queries_aborted: plan.alter_flags.queries_aborted,
        renamed: plan.alter_flags.renamed,
        set: plan.alter_flags.set,
        set_changes_size: plan.alter_flags.set_changes_size,
        tag_set: plan.alter_flags.tag_set,
        tag_unset: plan.alter_flags.tag_unset,
        interactive: plan.create_flags.interactive,
        tables_added: plan
            .create_flags
            .tables
            .iter()
            .chain(&plan.alter_flags.tables_added)
            .map(table)
            .collect(),
        tables_removed: plan.alter_flags.tables_removed.iter().map(table).collect(),
        fallback_warehouse: plan.create_flags.fallback_warehouse.map(|span| {
            IdentName::written_as(
                span_slice(span, source),
                span,
                crate::dialect::NameKind::Relation,
            )
        }),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            WarehouseAction::Create => DdlAction::Create,
            WarehouseAction::Alter => DdlAction::Alter,
            WarehouseAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Warehouse,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Warehouse,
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
            ..DdlOptions::from_disposition(plan.options.disposition)
        },
        stage: None,
        storage_credential: None,
        dynamic_table: None,
        pipe: None,
        task: None,
        database: None,
        warehouse: Some(warehouse),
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
        also_changes: plan
            .alter_flags
            .renamed_to
            .iter()
            .map(|t| {
                written_object_ref(
                    ObjectKind::Warehouse,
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
