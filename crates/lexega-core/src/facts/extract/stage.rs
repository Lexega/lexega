// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of stages, their settings and credentials, `COPY` options, and storage
//! credentials.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    DdlAction, DdlFacts, DdlOptions, SettingFacts, SettingValueKind, StageDdlFacts,
    StorageCredentialAlterAction, StorageCredentialChangeKind, StorageCredentialFacts,
    StorageCredentialKindFacts, StorageCredentialLiteral, StorageCredentialProviderFacts,
    StorageCredentialProviderVariantFacts,
};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};
use crate::ir::span_extract::literal_value_or_name;
use crate::ir::{
    IrStorageCredentialAlterAction, StageAction, StageCredentialValue, StageCredentials, StagePlan,
    StorageCredentialAction, StorageCredentialKindIr, StorageCredentialPlan,
    StorageCredentialProvider, StorageCredentialProviderVariant,
};
use crate::lexer::token::Span;

/// Build a public `StatementFacts` directly from a lowered [`StagePlan`]
/// and the original source text — the catalog is not consulted.
///
/// the `analyze_ddl_facts` pipeline. Produces facts for both
/// `CREATE STAGE` and `ALTER STAGE`; further stage-DDL families plug
/// in here.
pub fn derive_facts_from_stage_plan(plan: &StagePlan, source: &str) -> StatementFacts {
    with_clone_origin(
        project_stage_statement(plan, source),
        plan.clone_origin.as_ref(),
        ObjectKind::Stage,
        source,
    )
}

pub(super) fn project_stage_statement(plan: &StagePlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        StageAction::Create => StatementKind::CreateStage,
        StageAction::Alter => StatementKind::AlterStage,
        StageAction::Drop => StatementKind::DropStage,
        StageAction::CopyToLocation => StatementKind::CopyIntoLocation,
        StageAction::Unload => StatementKind::RedshiftUnload,
        StageAction::Load => StatementKind::RedshiftCopy,
        StageAction::CopyToTable => StatementKind::CopyIntoTable,
    };
    let stage_url = plan
        .url_literal
        .clone()
        .zip(plan.url_span)
        .map(|(url, span)| crate::facts::identity::WrittenText::at(url, span));
    let stage = StageDdlFacts {
        credentials: project_stage_credentials(&plan.credentials, source),
        url_literal: stage_url.clone(),
        url_password_literals: password_literals(&plan.url_password_literals),
        encryption_disabled: plan.encryption_disabled,
        encryption_enabled: plan.encryption_enabled,
        set_tag: plan.set_tag,
        unset_tag: plan.unset_tag,
        set_storage_integration: plan.set_storage_integration,
        unbounded_export: plan.unread_export_unfiltered,
        has_unknown_clauses: plan.has_unknown_clauses,
        copy_options: project_copy_options(&plan.copy_options, source),
        // Populated by the COPY INTO <location> dispatch, which has the
        // catalog / cross-script registry needed to resolve the source's taint.
        exported_columns: Vec::new(),
        path: None,
        source_stage: plan
            .source_stage
            .as_ref()
            .map(|stage| ObjectRef::new(ObjectKind::Stage, ddl_target_name(stage))),
    };
    // COPY INTO LOCATION moves data rather than altering schema; emit
    // `DdlAction::BulkLoad` (the same variant as the inverse
    // `COPY INTO TABLE` direction). Predicates target
    // `kind: copy_into_location` for statement-type filtering, not
    // `ddl.action`, so this stays consistent with rule authoring.
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            StageAction::Create => DdlAction::Create,
            StageAction::Alter => DdlAction::Alter,
            StageAction::Drop => DdlAction::Drop,
            StageAction::CopyToLocation => DdlAction::BulkLoad,
            StageAction::Unload => DdlAction::BulkLoad,
            StageAction::Load => DdlAction::BulkLoad,
            StageAction::CopyToTable => DdlAction::BulkLoad,
        },
        object_kind: ObjectKind::Stage,
        // The stage a CREATE, ALTER or DROP STAGE names or `COPY INTO @stage`
        // unloads to; the table a COPY loads.
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                match plan.action {
                    StageAction::Create
                    | StageAction::Alter
                    | StageAction::Drop
                    | StageAction::CopyToLocation => ObjectKind::Stage,
                    StageAction::Load | StageAction::CopyToTable => ObjectKind::Table,
                    StageAction::Unload => ObjectKind::Generic,
                },
                ddl_target_name(t),
            )
        }),
        options: DdlOptions {
            ..DdlOptions::from_disposition(plan.disposition)
        },
        stage: Some(stage),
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
            .renamed_to
            .iter()
            .map(|t| ObjectRef::new(ObjectKind::Stage, ddl_target_name(t)))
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
        // The URL a stage is defined over or an unload writes to, and the
        // one a load reads from.
        locations: stage_url
            .zip(match plan.action {
                StageAction::Create
                | StageAction::Alter
                | StageAction::CopyToLocation
                | StageAction::Unload => Some(LocationAccess::Written),
                StageAction::Load | StageAction::CopyToTable => Some(LocationAccess::Read),
                // A dropped stage names no URL.
                StageAction::Drop => None,
            })
            .map(|(text, access)| NamedLocation { text, access })
            .into_iter()
            .collect(),
        nested_queries: Vec::new(),
    }
}

/// The text of a setting's value, its kind and where it is written.
pub(crate) struct SettingValue {
    pub(crate) text: String,
    pub(crate) span: Span,
    pub(crate) kind: Option<SettingValueKind>,
    /// The length in hours of the interval literal the value is, where it
    /// is one and its length is fixed.
    pub(crate) hours: Option<f64>,
}

/// The setting `key` names, given `value` (none where the entry writes
/// none) or removed (`unset`), with the `settings` its value lists. The
/// one place a setting's derived values are computed: the value upper-cased,
/// its number, and the hours of a length of time.
pub(crate) fn project_setting(
    key: IdentName,
    value: Option<SettingValue>,
    unset: bool,
    settings: Vec<SettingFacts>,
) -> SettingFacts {
    let Some(value) = value else {
        return SettingFacts {
            key,
            value_literal: None,
            value_normalized: None,
            value_kind: None,
            value_number: None,
            value_hours: None,
            unset,
            settings,
            value_origin: TextOrigin::Plain,
        };
    };
    let reads_number = match value.kind {
        Some(SettingValueKind::String | SettingValueKind::Number) | None => true,
        Some(
            SettingValueKind::Boolean
            | SettingValueKind::Null
            | SettingValueKind::Name
            | SettingValueKind::Other,
        ) => false,
    };
    let value_number = value
        .text
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|number| reads_number && number.is_finite());
    SettingFacts {
        key,
        value_hours: value.hours.or_else(|| hours_of_interval(&value.text)),
        value_number,
        value_normalized: Some(WrittenText::at(value.text.to_ascii_uppercase(), value.span)),
        value_literal: Some(WrittenText::at(value.text, value.span)),
        value_kind: value.kind,
        unset,
        settings,
        value_origin: TextOrigin::Value(value.span),
    }
}

pub(super) fn project_stage_credentials(
    creds: &StageCredentials,
    source: &str,
) -> Vec<SettingFacts> {
    match creds {
        StageCredentials::None | StageCredentials::StorageIntegration { .. } => Vec::new(),
        StageCredentials::Inline { options } => options
            .iter()
            .map(|opt| {
                let raw = slice_span_text(source, opt.name_span);
                project_setting(
                    IdentName::written_as(raw, opt.name_span, crate::dialect::NameKind::Column),
                    match &opt.value {
                        StageCredentialValue::StringLiteral { text, span } => Some(SettingValue {
                            text: text.clone(),
                            span: *span,
                            kind: Some(SettingValueKind::String),
                            hours: None,
                        }),
                        StageCredentialValue::Other { .. } => None,
                    },
                    false,
                    Vec::new(),
                )
            })
            .collect(),
    }
}

/// Project the AST copy options of a COPY INTO statement onto settings. A
/// parenthesized value (e.g. `FILE_FORMAT = (...)`) yields no value: its
/// presence is recognized, its body is not decomposed.
pub(super) fn project_copy_options(
    opts: &[crate::ast::AstCopyOption],
    source: &str,
) -> Vec<SettingFacts> {
    opts.iter()
        .map(|o| {
            // A Databricks key is written as a string (`'force'`).
            let key = IdentName::written_as(
                literal_value_or_name(slice_span_text(source, o.name_span)),
                o.name_span,
                crate::dialect::NameKind::Column,
            );
            // A list's settings are not read one by one.
            let value = match o.value_kind {
                crate::ast::AstSettingValueKind::List => None,
                crate::ast::AstSettingValueKind::String
                | crate::ast::AstSettingValueKind::Number
                | crate::ast::AstSettingValueKind::Boolean(_)
                | crate::ast::AstSettingValueKind::Null
                | crate::ast::AstSettingValueKind::Name
                | crate::ast::AstSettingValueKind::Other => Some(SettingValue {
                    text: literal_value_or_name(slice_span_text(source, o.value_span)),
                    span: o.value_span,
                    kind: Some(crate::ir::session_plan::lower_value_kind(o.value_kind)),
                    hours: None,
                }),
            };
            project_setting(key, value, false, Vec::new())
        })
        .collect()
}

/// Build a public `StatementFacts` directly from a lowered
/// [`StorageCredentialPlan`]. Catalog is not consulted — the typed
/// provider taxonomy already carries all the structural data needed
/// downstream.
pub fn derive_facts_from_storage_credential_plan(
    plan: &StorageCredentialPlan,
    source: &str,
) -> StatementFacts {
    project_storage_credential_statement(plan, source)
}

/// Project one `IrStorageCredentialAlterAction` onto its public mirror.
/// Single boundary point — the public closed enum is curated in
/// `src/facts/ddl.rs::StorageCredentialAlterAction`.
pub(super) fn project_storage_credential_alter_action(
    a: IrStorageCredentialAlterAction,
) -> StorageCredentialAlterAction {
    match a {
        IrStorageCredentialAlterAction::RenameTo => StorageCredentialAlterAction::RenameTo,
        IrStorageCredentialAlterAction::OwnerTo => StorageCredentialAlterAction::OwnerTo,
        IrStorageCredentialAlterAction::SetProvider => StorageCredentialAlterAction::SetProvider,
    }
}

pub(super) fn project_storage_credential_statement(
    plan: &StorageCredentialPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        StorageCredentialAction::Create => StatementKind::CreateStorageCredential,
        StorageCredentialAction::Alter => StatementKind::AlterStorageCredential,
        StorageCredentialAction::Drop => StatementKind::DropStorageCredential,
    };
    let comment = plan.comment_value_span.and_then(|sp| {
        crate::ir::policy_plan::comment_text_from_value_span(sp, source)
            .map(|text| WrittenText::at(text, sp))
    });
    let storage_credential = StorageCredentialFacts {
        action: match plan.action {
            StorageCredentialAction::Create => StorageCredentialChangeKind::Create,
            StorageCredentialAction::Alter => StorageCredentialChangeKind::Alter,
            StorageCredentialAction::Drop => StorageCredentialChangeKind::Drop,
        },
        credential_kind: match plan.credential_kind {
            StorageCredentialKindIr::Storage => StorageCredentialKindFacts::Storage,
            StorageCredentialKindIr::Service => StorageCredentialKindFacts::Service,
            StorageCredentialKindIr::Bare => StorageCredentialKindFacts::Bare,
        },
        if_not_exists: plan.disposition.if_not_exists(),
        provider: plan.provider.as_ref().map(project_provider),
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_storage_credential_alter_action)
            .collect(),
        comment,
        comment_url_password_literals: password_literals(&plan.comment_url_password_literals),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            StorageCredentialAction::Create => DdlAction::Create,
            StorageCredentialAction::Alter => DdlAction::Alter,
            StorageCredentialAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::StorageCredential,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::StorageCredential, ddl_target_name(t))),
        options: DdlOptions {
            if_exists: plan.if_exists,
            cascade: plan.force,
            ..DdlOptions::from_disposition(plan.disposition)
        },
        stage: None,
        storage_credential: Some(storage_credential),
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
            .map(|t| ObjectRef::new(ObjectKind::StorageCredential, ddl_target_name(t)))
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

pub(super) fn project_provider(p: &StorageCredentialProvider) -> StorageCredentialProviderFacts {
    let written =
        |arg: &Option<(String, Span)>| arg.clone().map(|(text, at)| WrittenText::at(text, at));
    let variant = match &p.variant {
        StorageCredentialProviderVariant::AwsIamRole { role_arn } => {
            StorageCredentialProviderVariantFacts::AwsIamRole {
                role_arn: written(role_arn),
            }
        }
        StorageCredentialProviderVariant::AzureManagedIdentity {
            managed_identity_id,
            access_connector_id,
        } => StorageCredentialProviderVariantFacts::AzureManagedIdentity {
            managed_identity_id: written(managed_identity_id),
            access_connector_id: written(access_connector_id),
        },
        StorageCredentialProviderVariant::AzureServicePrincipal {
            directory_id,
            application_id,
            client_secret,
        } => StorageCredentialProviderVariantFacts::AzureServicePrincipal {
            directory_id: written(directory_id),
            application_id: written(application_id),
            client_secret: written(client_secret),
        },
        StorageCredentialProviderVariant::DatabricksGcpServiceAccount => {
            StorageCredentialProviderVariantFacts::DatabricksGcpServiceAccount
        }
        StorageCredentialProviderVariant::CloudflareApiToken {
            account_id,
            access_key_id,
            secret_access_key,
        } => StorageCredentialProviderVariantFacts::CloudflareApiToken {
            account_id: written(account_id),
            access_key_id: written(access_key_id),
            secret_access_key: written(secret_access_key),
        },
    };
    StorageCredentialProviderFacts {
        variant,
        all_literal_values: p
            .all_literal_values
            .iter()
            .map(|(value, at)| StorageCredentialLiteral {
                value: WrittenText::at(value.clone(), *at),
            })
            .collect(),
        url_password_literals: password_literals(&p.url_password_literals),
    }
}

pub(super) fn slice_span_text(source: &str, span: Span) -> &str {
    let start = span.start as usize;
    let end = (span.end as usize).min(source.len());
    if start >= end {
        ""
    } else {
        &source[start..end]
    }
}
