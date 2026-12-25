// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of integrations: API, storage, external access, notification,
//! security and catalog.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{DdlAction, DdlFacts, DdlOptions, SettingFacts};
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, WrittenText};
use crate::facts::integration::{
    ApiIntegrationVariantFacts, CatalogIntegrationVariantFacts,
    ExternalAccessIntegrationVariantFacts, IntegrationFacts, IntegrationKind,
    IntegrationVariantFacts, NotificationIntegrationVariantFacts, SecurityIntegrationVariantFacts,
    StorageIntegrationVariantFacts,
};
use crate::facts::policy::PolicyCommentChange;
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::ir::span_extract::literal_value_or_name;
use crate::ir::{
    ApiIntegrationShape, ExternalAccessIntegrationShape, IntegrationAction, IntegrationKindIr,
    IntegrationPlan, IntegrationPlanVariant, PolicyCommentAction, StorageIntegrationShape,
};

// ---------------------------------------------------------------------------
// Integration projection (API + Storage).
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`IntegrationPlan`].
pub fn derive_facts_from_integration_plan(plan: &IntegrationPlan, source: &str) -> StatementFacts {
    let kind = integration_statement_kind(plan.integration_kind, plan.action);
    let object_kind = match plan.integration_kind {
        IntegrationKindIr::Api => ObjectKind::ApiIntegration,
        IntegrationKindIr::Storage => ObjectKind::StorageIntegration,
        IntegrationKindIr::ExternalAccess => ObjectKind::ExternalAccessIntegration,
        IntegrationKindIr::Notification => ObjectKind::NotificationIntegration,
        IntegrationKindIr::Security => ObjectKind::SecurityIntegration,
        IntegrationKindIr::Catalog => ObjectKind::CatalogIntegration,
    };
    let target = ObjectRef::new(object_kind, parse_table_ref(plan.name_span, source));
    let integration = project_integration_facts(plan, source, target.clone());
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            IntegrationAction::Create => DdlAction::Create,
            IntegrationAction::Alter => DdlAction::Alter,
            IntegrationAction::Drop => DdlAction::Drop,
        },
        object_kind,
        target: Some(target),
        options: DdlOptions {
            if_exists: plan.if_exists,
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
            .renamed_to_name_span
            .map(|span| ObjectRef::new(object_kind, parse_table_ref(span, source)))
            .into_iter()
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
        integration: Some(integration),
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

pub(super) fn integration_statement_kind(
    kind: IntegrationKindIr,
    action: IntegrationAction,
) -> StatementKind {
    match (kind, action) {
        (IntegrationKindIr::Api, IntegrationAction::Create) => StatementKind::CreateApiIntegration,
        (IntegrationKindIr::Api, IntegrationAction::Alter) => StatementKind::AlterApiIntegration,
        (IntegrationKindIr::Api, IntegrationAction::Drop) => StatementKind::DropApiIntegration,
        (IntegrationKindIr::Storage, IntegrationAction::Create) => {
            StatementKind::CreateStorageIntegration
        }
        (IntegrationKindIr::Storage, IntegrationAction::Alter) => {
            StatementKind::AlterStorageIntegration
        }
        (IntegrationKindIr::Storage, IntegrationAction::Drop) => {
            StatementKind::DropStorageIntegration
        }
        (IntegrationKindIr::ExternalAccess, IntegrationAction::Create) => {
            StatementKind::CreateExternalAccessIntegration
        }
        (IntegrationKindIr::ExternalAccess, IntegrationAction::Alter) => {
            StatementKind::AlterExternalAccessIntegration
        }
        (IntegrationKindIr::ExternalAccess, IntegrationAction::Drop) => {
            StatementKind::DropExternalAccessIntegration
        }
        (IntegrationKindIr::Notification, IntegrationAction::Create) => {
            StatementKind::CreateNotificationIntegration
        }
        (IntegrationKindIr::Notification, IntegrationAction::Alter) => {
            StatementKind::AlterNotificationIntegration
        }
        (IntegrationKindIr::Notification, IntegrationAction::Drop) => {
            StatementKind::DropNotificationIntegration
        }
        (IntegrationKindIr::Security, IntegrationAction::Create) => {
            StatementKind::CreateSecurityIntegration
        }
        (IntegrationKindIr::Security, IntegrationAction::Alter) => {
            StatementKind::AlterSecurityIntegration
        }
        (IntegrationKindIr::Security, IntegrationAction::Drop) => {
            StatementKind::DropSecurityIntegration
        }
        (IntegrationKindIr::Catalog, IntegrationAction::Create) => {
            StatementKind::CreateCatalogIntegration
        }
        (IntegrationKindIr::Catalog, IntegrationAction::Alter) => {
            StatementKind::AlterCatalogIntegration
        }
        (IntegrationKindIr::Catalog, IntegrationAction::Drop) => {
            StatementKind::DropCatalogIntegration
        }
    }
}

pub(super) fn project_integration_facts(
    plan: &IntegrationPlan,
    source: &str,
    target: ObjectRef,
) -> IntegrationFacts {
    let action = match plan.action {
        IntegrationAction::Create => DdlAction::Create,
        IntegrationAction::Alter => DdlAction::Alter,
        IntegrationAction::Drop => DdlAction::Drop,
    };
    let kind = match plan.integration_kind {
        IntegrationKindIr::Api => IntegrationKind::Api,
        IntegrationKindIr::Storage => IntegrationKind::Storage,
        IntegrationKindIr::ExternalAccess => IntegrationKind::ExternalAccess,
        IntegrationKindIr::Notification => IntegrationKind::Notification,
        IntegrationKindIr::Security => IntegrationKind::Security,
        IntegrationKindIr::Catalog => IntegrationKind::Catalog,
    };
    let set_tags = plan
        .set_tag_action_spans
        .iter()
        .flat_map(|sp| parse_tag_assignments(*sp, source))
        .collect();
    let unset_tags = plan
        .unset_tag_action_spans
        .iter()
        .flat_map(|sp| parse_tag_keys(*sp, source))
        .collect();
    let comment = match &plan.comment {
        PolicyCommentAction::Unchanged => PolicyCommentChange::Unchanged,
        PolicyCommentAction::Set { value_span } => {
            let text = crate::ir::policy_plan::comment_text_from_value_span(*value_span, source)
                .unwrap_or_else(|| slice_span_text(source, *value_span).trim().to_string());
            PolicyCommentChange::Set { text }
        }
        PolicyCommentAction::Unset => PolicyCommentChange::Unset,
    };
    let variant = match &plan.variant {
        IntegrationPlanVariant::Api(shape) => {
            IntegrationVariantFacts::Api(project_api_integration_shape(shape))
        }
        IntegrationPlanVariant::Storage(shape) => {
            IntegrationVariantFacts::Storage(project_storage_integration_shape(shape))
        }
        IntegrationPlanVariant::ExternalAccess(shape) => IntegrationVariantFacts::ExternalAccess(
            project_external_access_integration_shape(shape),
        ),
        IntegrationPlanVariant::Notification(shape) => {
            IntegrationVariantFacts::Notification(project_notification_integration_shape(shape))
        }
        IntegrationPlanVariant::Security(shape) => {
            IntegrationVariantFacts::Security(project_security_integration_shape(shape))
        }
        IntegrationPlanVariant::Catalog(shape) => {
            IntegrationVariantFacts::Catalog(project_catalog_integration_shape(shape))
        }
        // DROP — produce an empty per-kind variant. Routes via
        // `plan.integration_kind` so the discriminator stays correct.
        IntegrationPlanVariant::DropOnly => match plan.integration_kind {
            IntegrationKindIr::Api => {
                IntegrationVariantFacts::Api(ApiIntegrationVariantFacts::default())
            }
            IntegrationKindIr::Storage => {
                IntegrationVariantFacts::Storage(StorageIntegrationVariantFacts::default())
            }
            IntegrationKindIr::ExternalAccess => IntegrationVariantFacts::ExternalAccess(
                ExternalAccessIntegrationVariantFacts::default(),
            ),
            IntegrationKindIr::Notification => {
                IntegrationVariantFacts::Notification(NotificationIntegrationVariantFacts::default())
            }
            IntegrationKindIr::Security => {
                IntegrationVariantFacts::Security(SecurityIntegrationVariantFacts::default())
            }
            IntegrationKindIr::Catalog => {
                IntegrationVariantFacts::Catalog(CatalogIntegrationVariantFacts::default())
            }
        },
    };
    let renamed_to = plan.renamed_to_name_span.map(|sp| {
        IdentName::written_as(
            slice_span_text(source, sp).trim(),
            sp,
            crate::dialect::NameKind::Relation,
        )
    });
    IntegrationFacts {
        kind,
        action,
        target,
        variant,
        renamed_to,
        set_tags,
        unset_tags,
        comment,
    }
}

pub(super) fn project_api_integration_shape(s: &ApiIntegrationShape) -> ApiIntegrationVariantFacts {
    ApiIntegrationVariantFacts {
        enabled_on_create: s.enabled_on_create,
        has_api_key_on_create: s.has_api_key_on_create,
        has_allowed_prefixes_on_create: s.has_allowed_prefixes_on_create,
        has_blocked_prefixes_on_create: s.has_blocked_prefixes_on_create,
        had_set_enabled_to_true: s.had_set_enabled_to_true,
        had_set_enabled_to_false: s.had_set_enabled_to_false,
        had_set_api_key: s.had_set_api_key,
        had_unset_api_key: s.had_unset_api_key,
        had_set_aws_role: s.had_set_aws_role,
        had_set_azure_ad_application_id: s.had_set_azure_ad_application_id,
        had_set_allowed_prefixes: s.had_set_allowed_prefixes,
        had_set_blocked_prefixes: s.had_set_blocked_prefixes,
        user_authentication: project_integration_properties(&s.user_authentication),
    }
}

pub(super) fn project_storage_integration_shape(
    s: &StorageIntegrationShape,
) -> StorageIntegrationVariantFacts {
    StorageIntegrationVariantFacts {
        enabled_on_create: s.enabled_on_create,
        had_set_enabled_to_true: s.had_set_enabled_to_true,
        had_set_enabled_to_false: s.had_set_enabled_to_false,
        had_set_aws_role: s.had_set_aws_role,
        had_set_azure_tenant: s.had_set_azure_tenant,
        had_set_allowed_locations: s.had_set_allowed_locations,
        had_set_blocked_locations: s.had_set_blocked_locations,
        set_active_location: s
            .set_active_location
            .clone()
            .map(|(text, span)| WrittenText::name(text, span)),
    }
}

pub(super) fn project_external_access_integration_shape(
    s: &ExternalAccessIntegrationShape,
) -> ExternalAccessIntegrationVariantFacts {
    ExternalAccessIntegrationVariantFacts {
        enabled_on_create: s.enabled_on_create,
        had_set_enabled_to_true: s.had_set_enabled_to_true,
        had_set_enabled_to_false: s.had_set_enabled_to_false,
        had_unset_enabled: s.had_unset_enabled,
        had_set_allowed_network_rules: s.had_set_allowed_network_rules,
        had_set_allowed_network_rules_nonempty: s.had_set_allowed_network_rules_nonempty,
        had_unset_allowed_network_rules: s.had_unset_allowed_network_rules,
        had_set_allowed_api_authentication_integrations: s
            .had_set_allowed_api_authentication_integrations,
        had_unset_allowed_api_authentication_integrations: s
            .had_unset_allowed_api_authentication_integrations,
        had_set_allowed_authentication_secrets: s.had_set_allowed_authentication_secrets,
        had_unset_allowed_authentication_secrets: s.had_unset_allowed_authentication_secrets,
        had_rename: s.had_rename,
    }
}

pub(super) fn project_notification_integration_shape(
    s: &crate::ir::NotificationIntegrationShape,
) -> NotificationIntegrationVariantFacts {
    NotificationIntegrationVariantFacts {
        enabled_on_create: s.enabled_on_create,
        had_set_enabled_to_true: s.had_set_enabled_to_true,
        had_set_enabled_to_false: s.had_set_enabled_to_false,
        had_rename: s.had_rename,
    }
}

pub(super) fn project_security_integration_shape(
    s: &crate::ir::SecurityIntegrationShape,
) -> SecurityIntegrationVariantFacts {
    SecurityIntegrationVariantFacts {
        integration_type: s.integration_type.clone(),
        enabled_on_create: s.enabled_on_create,
        had_set_enabled_to_true: s.had_set_enabled_to_true,
        had_set_enabled_to_false: s.had_set_enabled_to_false,
        had_unset_enabled: s.had_unset_enabled,
        set_properties: project_integration_properties(&s.set_properties),
        unset_properties: s
            .unset_properties
            .iter()
            .map(|n| IdentName::plain_as(n.clone(), crate::dialect::NameKind::Column))
            .collect(),
        had_rename: s.had_rename,
    }
}

pub(super) fn project_catalog_integration_shape(
    s: &crate::ir::CatalogIntegrationShape,
) -> CatalogIntegrationVariantFacts {
    CatalogIntegrationVariantFacts {
        catalog_source: s.catalog_source.clone(),
        table_format: s.table_format.clone(),
        enabled_on_create: s.enabled_on_create,
        set_properties: project_integration_properties(&s.set_properties),
    }
}

/// An integration's properties, each with the list its value writes.
pub(super) fn project_integration_properties(
    properties: &[crate::ir::IntegrationPropertyIr],
) -> Vec<SettingFacts> {
    properties
        .iter()
        .map(|p| {
            project_setting(
                IdentName::written_as(
                    p.name.clone(),
                    p.name_span,
                    crate::dialect::NameKind::Column,
                ),
                p.value
                    .clone()
                    .zip(p.value_span)
                    .map(|(text, span)| SettingValue {
                        text: literal_value_or_name(&text),
                        span,
                        kind: None,
                        hours: None,
                    }),
                false,
                project_integration_properties(&p.properties),
            )
        })
        .collect()
}
