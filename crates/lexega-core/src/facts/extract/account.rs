// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of Snowflake account-level objects: pipes, network rules, resource
//! monitors, compute pools, repositories, external functions, Streamlit apps,
//! services, notebooks, semantic views, Cortex search services, applications,
//! listings, managed and organization accounts, MCP servers.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    ApplicationAlterAction, ApplicationFacts, ApplicationPackageFacts, ComputePoolAlterAction,
    ComputePoolFacts, CortexSearchScope, CortexSearchServiceAlterAction, CortexSearchServiceFacts,
    DdlAction, DdlFacts, DdlOptions, GitRepositoryAlterAction, GitRepositoryFacts,
    ImageRepositoryAlterAction, ImageRepositoryFacts, ListingAlterAction, ListingFacts,
    ManagedAccountFacts, NetworkRuleFacts, NetworkRuleModeInEffect, NetworkRuleModeSource,
    NotebookAlterAction, NotebookFacts, PipeFacts, ResourceMonitorFacts,
    ResourceMonitorTriggerFacts, SemanticViewAlterAction, SemanticViewFacts, ServiceAlterAction,
    ServiceFacts, StageDdlFacts, StreamlitAlterAction, StreamlitFacts,
};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{NamedLocation, StatementFacts, StatementKind};
use crate::facts::url::UrlFacts;
use crate::ir::{
    AccountProvisioningAction, ApplicationAction, ApplicationAlterActionIr, ApplicationPackagePlan,
    ApplicationPlan, ComputePoolAction, ComputePoolAlterActionIr, ComputePoolPlan,
    CortexSearchServiceAction, CortexSearchServiceAlterActionIr, CortexSearchServicePlan,
    GitRepositoryAction, GitRepositoryAlterActionIr, GitRepositoryPlan, ImageRepositoryAction,
    ImageRepositoryAlterActionIr, ImageRepositoryPlan, ListingAction, ListingAlterActionIr,
    ListingPlan, ManagedAccountPlan, NetworkRuleAction, NetworkRuleModeGiven, NetworkRuleModeKnown,
    NetworkRulePlan, NotebookAction, NotebookAlterActionIr, NotebookPlan, OrgAccountPlan,
    PipeAction, PipePlan, ResourceMonitorAction, ResourceMonitorPlan, SemanticViewAction,
    SemanticViewAlterActionIr, SemanticViewPlan, ServiceAction, ServiceAlterActionIr, ServicePlan,
    StageFileCommandPlan, StageFileOperation, StreamlitAction, StreamlitAlterActionIr,
    StreamlitPlan,
};
use crate::lexer::token::Span;

// ---------------------------------------------------------------------------
// Pipe projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`PipePlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_pipe_plan(plan: &PipePlan, _source: &str) -> StatementFacts {
    project_pipe_statement(plan)
}

pub(super) fn project_pipe_statement(plan: &PipePlan) -> StatementFacts {
    let kind = match plan.action {
        PipeAction::Create => StatementKind::CreatePipe,
        PipeAction::Alter => StatementKind::AlterPipe,
        PipeAction::Drop => StatementKind::DropPipe,
    };
    let pipe = PipeFacts {
        auto_ingest_enabled: plan.create_flags.auto_ingest_enabled,
        error_integration_set: plan.create_flags.error_integration_set,
        set: plan.alter_flags.set,
        tag_set: plan.alter_flags.tag_set,
        tag_unset: plan.alter_flags.tag_unset,
        refreshed: plan.alter_flags.refreshed,
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            PipeAction::Create => DdlAction::Create,
            PipeAction::Alter => DdlAction::Alter,
            PipeAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Pipe,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Pipe,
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
        pipe: Some(pipe),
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
// Network-rule projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`NetworkRulePlan`]. `mode` is where the `MODE` of the rule the
/// statement acts on is known from.
pub fn derive_facts_from_network_rule_plan(
    plan: &NetworkRulePlan,
    source: &str,
    mode: &NetworkRuleModeKnown,
) -> StatementFacts {
    let kind = match plan.action {
        NetworkRuleAction::Create => StatementKind::CreateNetworkRule,
        NetworkRuleAction::Alter => StatementKind::AlterNetworkRule,
        NetworkRuleAction::Drop => StatementKind::DropNetworkRule,
    };
    let network_rule = NetworkRuleFacts {
        rule_type: plan.rule_type.clone(),
        mode: plan.mode.clone(),
        mode_in_effect: project_network_rule_mode(mode),
        value_entries: plan
            .value_list
            .iter()
            .map(|(v, at)| {
                let (cidr_prefix, is_private_range, is_zero_route) = classify_ip_entry(v);
                crate::facts::policy::IpListEntry {
                    raw: WrittenText::at(v.clone(), *at),
                    cidr_prefix,
                    is_private_range,
                    is_zero_route,
                }
            })
            .collect(),
        value_list: plan
            .value_list
            .iter()
            .map(|(v, at)| WrittenText::at(v.clone(), *at))
            .collect(),
        value_list_set: plan.had_set_value_list,
        properties_set: plan.set_property_names.clone(),
        properties_unset: plan.unset_property_names.clone(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            NetworkRuleAction::Create => DdlAction::Create,
            NetworkRuleAction::Alter => DdlAction::Alter,
            NetworkRuleAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::NetworkRule,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::NetworkRule, parse_table_ref(t.span, source))),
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
        network_rule: Some(network_rule),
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
// Resource-monitor projection.
// ---------------------------------------------------------------------------

/// The public form of where a network rule's `MODE` is known from.
pub(super) fn project_network_rule_mode(mode: &NetworkRuleModeKnown) -> NetworkRuleModeInEffect {
    let (known_from, mode) = match mode {
        NetworkRuleModeKnown::Given(given) => (
            match given {
                NetworkRuleModeGiven::Written(_) => NetworkRuleModeSource::Written,
                NetworkRuleModeGiven::Default => NetworkRuleModeSource::Default,
            },
            Some(given.mode().to_string()),
        ),
        NetworkRuleModeKnown::Earlier(mode) => {
            (NetworkRuleModeSource::EarlierStatement, Some(mode.clone()))
        }
        NetworkRuleModeKnown::Unknown => (NetworkRuleModeSource::Unknown, None),
    };
    NetworkRuleModeInEffect { known_from, mode }
}

/// Build a public `StatementFacts` directly from a lowered
/// [`ResourceMonitorPlan`].
pub fn derive_facts_from_resource_monitor_plan(
    plan: &ResourceMonitorPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        ResourceMonitorAction::Create => StatementKind::CreateResourceMonitor,
        ResourceMonitorAction::Alter => StatementKind::AlterResourceMonitor,
        ResourceMonitorAction::Drop => StatementKind::DropResourceMonitor,
    };
    // SUSPEND / SUSPEND_IMMEDIATE are the actions that structurally halt
    // compute; a CREATE without one of them defines no automatic cap.
    let has_suspend = plan
        .triggers
        .iter()
        .any(|t| matches!(t.action.as_str(), "SUSPEND" | "SUSPEND_IMMEDIATE"));
    let no_suspend_trigger = matches!(plan.action, ResourceMonitorAction::Create) && !has_suspend;
    let resource_monitor = ResourceMonitorFacts {
        credit_quota_set: plan.credit_quota_set,
        frequency: plan.frequency.clone(),
        notify_users: plan.notify_users.clone(),
        triggers: plan
            .triggers
            .iter()
            .map(|t| ResourceMonitorTriggerFacts {
                threshold: t.threshold.clone(),
                action: t.action.clone(),
            })
            .collect(),
        triggers_changed: plan.triggers_present,
        no_suspend_trigger,
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ResourceMonitorAction::Create => DdlAction::Create,
            ResourceMonitorAction::Alter => DdlAction::Alter,
            ResourceMonitorAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::ResourceMonitor,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::ResourceMonitor, parse_table_ref(t.span, source))),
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
        resource_monitor: Some(resource_monitor),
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
// Compute-pool projection.
// ---------------------------------------------------------------------------

pub(super) fn project_compute_pool_alter_action(
    a: ComputePoolAlterActionIr,
) -> ComputePoolAlterAction {
    use ComputePoolAlterAction as P;
    use ComputePoolAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
        I::Suspend => P::Suspend,
        I::Resume => P::Resume,
        I::StopAll => P::StopAll,
    }
}

/// Build a public `StatementFacts` from a lowered [`ComputePoolPlan`].
pub fn derive_facts_from_compute_pool_plan(plan: &ComputePoolPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        ComputePoolAction::Create => StatementKind::CreateComputePool,
        ComputePoolAction::Alter => StatementKind::AlterComputePool,
        ComputePoolAction::Drop => StatementKind::DropComputePool,
    };
    let compute_pool = ComputePoolFacts {
        instance_family: plan.instance_family.clone(),
        auto_resume: plan.auto_resume,
        min_nodes: plan.min_nodes.clone(),
        max_nodes: plan.max_nodes.clone(),
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_compute_pool_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ComputePoolAction::Create => DdlAction::Create,
            ComputePoolAction::Alter => DdlAction::Alter,
            ComputePoolAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::ComputePool,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::ComputePool, parse_table_ref(t.span, source))),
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
        compute_pool: Some(compute_pool),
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
// Git-repository projection.
// ---------------------------------------------------------------------------

pub(super) fn project_git_repository_alter_action(
    a: GitRepositoryAlterActionIr,
) -> GitRepositoryAlterAction {
    use GitRepositoryAlterAction as P;
    use GitRepositoryAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
        I::Fetch => P::Fetch,
    }
}

/// Build a public `StatementFacts` from a lowered [`GitRepositoryPlan`].
pub fn derive_facts_from_git_repository_plan(
    plan: &GitRepositoryPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        GitRepositoryAction::Create => StatementKind::CreateGitRepository,
        GitRepositoryAction::Alter => StatementKind::AlterGitRepository,
        GitRepositoryAction::Drop => StatementKind::DropGitRepository,
    };
    let git_repository = GitRepositoryFacts {
        api_integration: plan.api_integration.clone(),
        origin: plan
            .origin
            .clone()
            .map(|(origin, at)| WrittenText::at(origin, at)),
        has_git_credentials: plan.has_git_credentials,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_git_repository_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            GitRepositoryAction::Create => DdlAction::Create,
            GitRepositoryAction::Alter => DdlAction::Alter,
            GitRepositoryAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::GitRepository,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::GitRepository, parse_table_ref(t.span, source))),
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
        git_repository: Some(git_repository),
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
// External-function projection.
// ---------------------------------------------------------------------------

/// Build a public [`StatementFacts`] from a lowered [`ExternalFunctionPlan`](crate::ir::external_function_plan::ExternalFunctionPlan).
/// Recognition only — which endpoints are trusted, and at what severity, is YAML.
pub fn derive_facts_from_external_function_plan(
    plan: &crate::ir::ExternalFunctionPlan,
    source: &str,
) -> StatementFacts {
    let external_function = crate::facts::ddl::ExternalFunctionFacts {
        api_integration: plan.api_integration.clone(),
        endpoint_url: plan
            .endpoint_url
            .clone()
            .map(|(url, at)| WrittenText::at(url, at)),
        endpoint_scheme: plan.endpoint_scheme.clone(),
        secure: plan.secure,
        has_headers: plan.has_headers,
        has_context_headers: plan.has_context_headers,
        request_translator: plan.request_translator.clone(),
        response_translator: plan.response_translator.clone(),
    };
    let ddl = DdlFacts {
        instance_of: None,
        targets: Vec::new(),
        action: DdlAction::Create,
        object_kind: ObjectKind::Function,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Function, parse_table_ref(t.span, source))),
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
        external_function: Some(external_function),
        trigger_body: None,
        also_changes: Vec::new(),
    };
    let mut facts = derive_facts_stmt_kind_only(StatementKind::CreateExternalFunction, plan.span);
    facts.ddl = Some(Box::new(ddl));
    facts
}

// ---------------------------------------------------------------------------
// Image-repository projection.
// ---------------------------------------------------------------------------

pub(super) fn project_image_repository_alter_action(
    a: ImageRepositoryAlterActionIr,
) -> ImageRepositoryAlterAction {
    use ImageRepositoryAlterAction as P;
    use ImageRepositoryAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
    }
}

/// Build a public `StatementFacts` from a lowered [`ImageRepositoryPlan`].
pub fn derive_facts_from_image_repository_plan(
    plan: &ImageRepositoryPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        ImageRepositoryAction::Create => StatementKind::CreateImageRepository,
        ImageRepositoryAction::Alter => StatementKind::AlterImageRepository,
        ImageRepositoryAction::Drop => StatementKind::DropImageRepository,
    };
    let image_repository = ImageRepositoryFacts {
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_image_repository_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ImageRepositoryAction::Create => DdlAction::Create,
            ImageRepositoryAction::Alter => DdlAction::Alter,
            ImageRepositoryAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::ImageRepository,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::ImageRepository, parse_table_ref(t.span, source))),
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
        image_repository: Some(image_repository),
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
// Streamlit projection.
// ---------------------------------------------------------------------------

pub(super) fn project_streamlit_alter_action(a: StreamlitAlterActionIr) -> StreamlitAlterAction {
    use StreamlitAlterAction as P;
    use StreamlitAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
    }
}

/// Build a public `StatementFacts` from a lowered [`StreamlitPlan`].
pub fn derive_facts_from_streamlit_plan(plan: &StreamlitPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        StreamlitAction::Create => StatementKind::CreateStreamlit,
        StreamlitAction::Alter => StatementKind::AlterStreamlit,
        StreamlitAction::Drop => StatementKind::DropStreamlit,
    };
    let streamlit = StreamlitFacts {
        has_external_access_integrations: plan.has_external_access_integrations,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_streamlit_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            StreamlitAction::Create => DdlAction::Create,
            StreamlitAction::Alter => DdlAction::Alter,
            StreamlitAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Streamlit,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Streamlit, parse_table_ref(t.span, source))),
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
        streamlit: Some(streamlit),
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
// Service projection.
// ---------------------------------------------------------------------------

pub(super) fn project_service_alter_action(a: ServiceAlterActionIr) -> ServiceAlterAction {
    use ServiceAlterAction as P;
    use ServiceAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
        I::Resume => P::Resume,
        I::Suspend => P::Suspend,
    }
}

/// Build a public `StatementFacts` from a lowered [`ServicePlan`].
pub fn derive_facts_from_service_plan(plan: &ServicePlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        ServiceAction::Create => StatementKind::CreateService,
        ServiceAction::Alter => StatementKind::AlterService,
        ServiceAction::Drop => StatementKind::DropService,
    };
    let service = ServiceFacts {
        in_compute_pool: plan.in_compute_pool.clone(),
        has_external_access_integrations: plan.has_external_access_integrations,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_service_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ServiceAction::Create => DdlAction::Create,
            ServiceAction::Alter => DdlAction::Alter,
            ServiceAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Service,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Service, parse_table_ref(t.span, source))),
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
        service: Some(service),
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
// Notebook projection.
// ---------------------------------------------------------------------------

pub(super) fn project_notebook_alter_action(a: NotebookAlterActionIr) -> NotebookAlterAction {
    use NotebookAlterAction as P;
    use NotebookAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
    }
}

/// Build a public `StatementFacts` from a lowered [`NotebookPlan`].
pub fn derive_facts_from_notebook_plan(plan: &NotebookPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        NotebookAction::Create => StatementKind::CreateNotebook,
        NotebookAction::Alter => StatementKind::AlterNotebook,
        NotebookAction::Drop => StatementKind::DropNotebook,
    };
    let notebook = NotebookFacts {
        has_external_access_integrations: plan.has_external_access_integrations,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_notebook_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            NotebookAction::Create => DdlAction::Create,
            NotebookAction::Alter => DdlAction::Alter,
            NotebookAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Notebook,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Notebook, parse_table_ref(t.span, source))),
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
        notebook: Some(notebook),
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

pub(super) fn project_semantic_view_alter_action(
    a: SemanticViewAlterActionIr,
) -> SemanticViewAlterAction {
    use SemanticViewAlterAction as P;
    use SemanticViewAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
        I::Rename => P::Rename,
    }
}

/// Build a public `StatementFacts` from a lowered [`SemanticViewPlan`].
pub fn derive_facts_from_semantic_view_plan(
    plan: &SemanticViewPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        SemanticViewAction::Create => StatementKind::CreateSemanticView,
        SemanticViewAction::Alter => StatementKind::AlterSemanticView,
        SemanticViewAction::Drop => StatementKind::DropSemanticView,
    };
    let semantic_view = SemanticViewFacts {
        base_tables: plan
            .base_tables
            .iter()
            .map(|t| qualified_name_to_table_ref(&t.name, TextOrigin::Name(t.span)))
            .collect(),
        has_relationships: plan.has_relationships,
        has_facts: plan.has_facts,
        has_dimensions: plan.has_dimensions,
        has_metrics: plan.has_metrics,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_semantic_view_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            SemanticViewAction::Create => DdlAction::Create,
            SemanticViewAction::Alter => DdlAction::Alter,
            SemanticViewAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::SemanticView,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::SemanticView, parse_table_ref(t.span, source))),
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
        replication_failover_group: None,
        account: None,
        semantic_view: Some(semantic_view),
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
            .map(|t| ObjectRef::new(ObjectKind::SemanticView, parse_table_ref(t.span, source)))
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

pub(super) fn project_cortex_search_service_alter_action(
    a: CortexSearchServiceAlterActionIr,
) -> CortexSearchServiceAlterAction {
    use CortexSearchServiceAlterAction as P;
    use CortexSearchServiceAlterActionIr as I;
    let scope_of = |scope: Option<crate::ast::AstCortexSearchScope>| {
        scope.map(|scope| match scope {
            crate::ast::AstCortexSearchScope::Indexing => CortexSearchScope::Indexing,
            crate::ast::AstCortexSearchScope::Serving => CortexSearchScope::Serving,
        })
    };
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
        I::Resume { scope } => P::Resume {
            scope: scope_of(scope),
        },
        I::Suspend { scope } => P::Suspend {
            scope: scope_of(scope),
        },
    }
}

/// Build a public `StatementFacts` from a lowered [`CortexSearchServicePlan`].
pub fn derive_facts_from_cortex_search_service_plan(
    plan: &CortexSearchServicePlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        CortexSearchServiceAction::Create => StatementKind::CreateCortexSearchService,
        CortexSearchServiceAction::Alter => StatementKind::AlterCortexSearchService,
        CortexSearchServiceAction::Drop => StatementKind::DropCortexSearchService,
    };
    let cortex = CortexSearchServiceFacts {
        embedding_model: plan
            .embedding_model
            .clone()
            .map(|(model, at)| WrittenText::name(model, at)),
        has_source_query: plan.has_source_query,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_cortex_search_service_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            CortexSearchServiceAction::Create => DdlAction::Create,
            CortexSearchServiceAction::Alter => DdlAction::Alter,
            CortexSearchServiceAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::CortexSearchService,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::CortexSearchService,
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
        replication_failover_group: None,
        account: None,
        semantic_view: None,
        cortex_search_service: Some(cortex),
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

pub(super) fn project_application_alter_action(
    a: ApplicationAlterActionIr,
) -> ApplicationAlterAction {
    use ApplicationAlterAction as P;
    use ApplicationAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
        I::Other => P::Other,
    }
}

/// Build a public `StatementFacts` from a lowered [`ApplicationPlan`].
pub fn derive_facts_from_application_plan(plan: &ApplicationPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        ApplicationAction::Create => StatementKind::CreateApplication,
        ApplicationAction::Alter => StatementKind::AlterApplication,
        ApplicationAction::Drop => StatementKind::DropApplication,
    };
    let application = ApplicationFacts {
        from_listing: plan.from_listing,
        source_name: plan
            .source_name
            .clone()
            .map(|(name, at)| WrittenText::name(name, at)),
        debug_mode: plan.debug_mode,
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_application_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ApplicationAction::Create => DdlAction::Create,
            ApplicationAction::Alter => DdlAction::Alter,
            ApplicationAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Application,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Application, parse_table_ref(t.span, source))),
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
        replication_failover_group: None,
        account: None,
        semantic_view: None,
        cortex_search_service: None,
        mcp_server: None,
        external_mcp_server: None,
        application: Some(application),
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

/// Build a public `StatementFacts` from a lowered [`ApplicationPackagePlan`].
pub fn derive_facts_from_application_package_plan(
    plan: &ApplicationPackagePlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        ApplicationAction::Create => StatementKind::CreateApplicationPackage,
        ApplicationAction::Alter => StatementKind::AlterApplicationPackage,
        ApplicationAction::Drop => StatementKind::DropApplicationPackage,
    };
    let application_package = ApplicationPackageFacts {
        distribution: plan.distribution.clone(),
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_application_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ApplicationAction::Create => DdlAction::Create,
            ApplicationAction::Alter => DdlAction::Alter,
            ApplicationAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::ApplicationPackage,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::ApplicationPackage,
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
        replication_failover_group: None,
        account: None,
        semantic_view: None,
        cortex_search_service: None,
        mcp_server: None,
        external_mcp_server: None,
        application: None,
        application_package: Some(application_package),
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

pub(super) fn project_listing_alter_action(a: ListingAlterActionIr) -> ListingAlterAction {
    use ListingAlterAction as P;
    use ListingAlterActionIr as I;
    match a {
        I::Set => P::Set,
        I::Unset => P::Unset,
        I::Publish => P::Publish,
        I::Unpublish => P::Unpublish,
        I::Other => P::Other,
    }
}

/// Build a public `StatementFacts` from a lowered [`ListingPlan`].
pub fn derive_facts_from_listing_plan(plan: &ListingPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        ListingAction::Create => StatementKind::CreateListing,
        ListingAction::Alter => StatementKind::AlterListing,
        ListingAction::Drop => StatementKind::DropListing,
    };
    let listing = ListingFacts {
        is_external: plan.is_external,
        publish: plan.publish,
        shared_object: plan
            .shared_object
            .clone()
            .map(|(name, at)| WrittenText::name(name, at)),
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_listing_alter_action)
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ListingAction::Create => DdlAction::Create,
            ListingAction::Alter => DdlAction::Alter,
            ListingAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Listing,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(ObjectKind::Listing, parse_table_ref(t.span, source))),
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
        replication_failover_group: None,
        account: None,
        semantic_view: None,
        cortex_search_service: None,
        mcp_server: None,
        external_mcp_server: None,
        application: None,
        application_package: None,
        listing: Some(listing),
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

/// Build a public `StatementFacts` from a lowered [`ManagedAccountPlan`]. The
/// account's admin credentials are deliberately not carried (least-leak).
pub fn derive_facts_from_managed_account_plan(
    plan: &ManagedAccountPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        AccountProvisioningAction::Create => StatementKind::CreateManagedAccount,
        AccountProvisioningAction::Drop => StatementKind::DropManagedAccount,
    };
    let managed_account = ManagedAccountFacts {
        account_type: plan.account_type.clone(),
    };
    let ddl = account_provisioning_ddl(
        plan.action,
        plan.target.as_ref(),
        &plan.options,
        Some(managed_account),
        source,
    );
    statement_facts_with_ddl(kind, plan.span, Some(ddl))
}

/// Build a public `StatementFacts` from a lowered [`OrgAccountPlan`] (org-level
/// CREATE / DROP ACCOUNT). Recognition only; credentials are not carried.
pub fn derive_facts_from_org_account_plan(plan: &OrgAccountPlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        AccountProvisioningAction::Create => StatementKind::CreateAccount,
        AccountProvisioningAction::Drop => StatementKind::DropAccount,
    };
    let ddl = account_provisioning_ddl(
        plan.action,
        plan.target.as_ref(),
        &plan.options,
        None,
        source,
    );
    statement_facts_with_ddl(kind, plan.span, Some(ddl))
}

/// Build a public `StatementFacts` from a lowered [`StageFileCommandPlan`]:
/// the stage a `PUT`, `GET`, `REMOVE` or `LIST` names as `ddl.target`, the
/// path within it as `ddl.stage.path`, and each path it reads or writes in
/// `locations` (the client's, a volume path, a storage URL). `PUT` and
/// `GET` move files in and out (`bulk_load`, as `COPY` does), `REMOVE`
/// deletes files and keeps the stage (`truncate`), `LIST` reads its listing
/// (`inspect`, as `SHOW` does).
pub fn derive_facts_from_stage_file_command_plan(
    plan: &StageFileCommandPlan,
    source: &str,
) -> StatementFacts {
    let (kind, action) = match plan.operation {
        StageFileOperation::Put => (StatementKind::StagePut, DdlAction::BulkLoad),
        StageFileOperation::Get => (StatementKind::StageGet, DdlAction::BulkLoad),
        StageFileOperation::Remove => (StatementKind::StageRemove, DdlAction::Truncate),
        StageFileOperation::List => (StatementKind::StageList, DdlAction::Inspect),
    };
    let target = plan
        .target
        .as_ref()
        .map(|t| ObjectRef::new(ObjectKind::Stage, ddl_target_name(t)));
    let mut ddl = DdlFacts::bare(action, ObjectKind::Stage, target);
    ddl.stage = Some(StageDdlFacts {
        path: plan.path.and_then(|span| {
            source
                .get(span.start as usize..span.end as usize)
                .map(|text| crate::facts::identity::WrittenText::at(text.to_string(), span))
        }),
        ..StageDdlFacts::default()
    });
    let mut facts = statement_facts_with_ddl(kind, plan.span, Some(ddl));
    // A client's path is written bare (`file:///a.csv`) or as a string.
    facts.locations = plan
        .locations
        .iter()
        .map(|&(span, access)| NamedLocation {
            text: crate::facts::identity::WrittenText::at(
                crate::ir::span_extract::literal_value_or_text(slice_span_text(source, span)),
                span,
            ),
            access,
        })
        .collect();
    facts
}

/// Shared DdlFacts builder for account-provisioning statements.
pub(super) fn account_provisioning_ddl(
    action: AccountProvisioningAction,
    target: Option<&crate::ir::AccountProvisioningTarget>,
    options: &crate::ir::AccountProvisioningOptions,
    managed_account: Option<ManagedAccountFacts>,
    source: &str,
) -> DdlFacts {
    DdlFacts {
        targets: Vec::new(),
        action: match action {
            AccountProvisioningAction::Create => DdlAction::Create,
            AccountProvisioningAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Generic,
        target: target
            .map(|t| ObjectRef::new(ObjectKind::Generic, parse_table_ref(t.span, source))),
        options: DdlOptions {
            if_exists: options.if_exists,
            ..DdlOptions::from_disposition(options.disposition)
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
        managed_account,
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
    }
}

/// Wrap a `DdlFacts` into a `StatementFacts` for a DDL-only statement.
pub(super) fn statement_facts_with_ddl(
    kind: StatementKind,
    span: Span,
    ddl: Option<DdlFacts>,
) -> StatementFacts {
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(span),
        query: None,
        ddl: ddl.map(Box::new),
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

/// Build a public `StatementFacts` from a lowered [`crate::ir::McpServerPlan`].
pub fn derive_facts_from_mcp_server_plan(
    plan: &crate::ir::McpServerPlan,
    source: &str,
) -> StatementFacts {
    use crate::ir::{McpServerAction, McpServerKindIr, McpSpecificationIr};
    let (kind, object_kind) = match (plan.action, plan.kind) {
        (McpServerAction::Create, McpServerKindIr::Hosted) => {
            (StatementKind::CreateMcpServer, ObjectKind::McpServer)
        }
        (McpServerAction::Drop, McpServerKindIr::Hosted) => {
            (StatementKind::DropMcpServer, ObjectKind::McpServer)
        }
        (McpServerAction::Create, McpServerKindIr::External) => (
            StatementKind::CreateExternalMcpServer,
            ObjectKind::ExternalMcpServer,
        ),
        (McpServerAction::Drop, McpServerKindIr::External) => (
            StatementKind::DropExternalMcpServer,
            ObjectKind::ExternalMcpServer,
        ),
    };
    let action = match plan.action {
        McpServerAction::Create => DdlAction::Create,
        McpServerAction::Drop => DdlAction::Drop,
    };
    let target = plan
        .name_span
        .map(|span| ObjectRef::new(object_kind, parse_table_ref(span, source)));
    let mut ddl = DdlFacts::bare(action, object_kind, target);
    ddl.options.set_disposition(plan.disposition);
    ddl.options.if_exists = plan.if_exists;
    match plan.kind {
        McpServerKindIr::Hosted => {
            let mut server = crate::facts::ddl::McpServerFacts::default();
            match (&plan.specification, plan.specification_span) {
                (Some(McpSpecificationIr::Read { tools, selections }), Some(spec)) => {
                    // Every string of the specification is a name or a
                    // kind read out of its text.
                    let written = |text: &Option<String>| {
                        text.clone()
                            .map(|text| WrittenText::of(text, TextOrigin::NameIn(spec)))
                    };
                    server.tools = tools
                        .iter()
                        .map(|tool| crate::facts::ddl::McpToolFacts {
                            name: written(&tool.name),
                            tool_type: written(&tool.tool_type),
                            identifier: tool.identifier.as_deref().map(|name| {
                                qualified_name_to_table_ref(name, TextOrigin::NameIn(spec))
                            }),
                            routine_kind: written(&tool.routine_kind),
                            warehouse: tool.warehouse.as_deref().map(|name| {
                                IdentName::of_as(
                                    name,
                                    TextOrigin::NameIn(spec),
                                    crate::dialect::NameKind::Relation,
                                )
                            }),
                        })
                        .collect();
                    server.tool_selections = selections
                        .iter()
                        .map(|selection| crate::facts::ddl::McpToolSelectionFacts {
                            tool_type: written(&selection.tool_type),
                            selection: written(&selection.selection),
                        })
                        .collect();
                }
                (Some(McpSpecificationIr::Read { .. }), None) => server.specification_unread = true,
                (Some(McpSpecificationIr::Unread), _) => server.specification_unread = true,
                (None, _) => {}
            }
            ddl.mcp_server = Some(server);
        }
        McpServerKindIr::External => {
            let connection = plan.connection.clone().unwrap_or_default();
            ddl.external_mcp_server = Some(crate::facts::ddl::ExternalMcpServerFacts {
                display_name: connection
                    .display_name
                    .map(|(text, span)| WrittenText::at(text, span)),
                url: connection.url.map(|(text, span)| UrlFacts::at(text, span)),
                api_integration: connection
                    .api_integration_span
                    .map(|span| parse_table_ref(span, source)),
            });
        }
    }
    let mut facts = derive_facts_stmt_kind_only(kind, plan.span);
    facts.ddl = Some(Box::new(ddl));
    facts
}
