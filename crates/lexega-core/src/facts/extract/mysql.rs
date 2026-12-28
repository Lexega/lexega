// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of MySQL events, triggers and `LOAD DATA`.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    CreateTriggerFacts, DdlAction, DdlFacts, DdlOptions, DefinerFacts, EventAction,
    EventEnableState as EventEnableStateFacts, EventFacts,
    EventScheduleKind as EventScheduleKindFacts, MysqlLoadDataFacts,
};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{ObjectKind, ObjectRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};
use crate::facts::url::cloud_scheme_of;
use crate::ir::{
    DefinerLowered as IrDefinerLowered, EventAction as IrEventAction, EventPlan, MysqlLoadDataPlan,
    TriggerCreatePlan,
};

// ---------------------------------------------------------------------------
// MySQL CREATE EVENT / ALTER EVENT projection. A scheduled SQL job — surfaced
// with the schedule kind (one-time vs recurring), the completion-preserve
// flag, and the enable state. The DO body is analyzed independently via the
// rule-engine flatten, so dangerous scheduled SQL fires through the corpus.

/// Map a lowered `DEFINER =` clause to its public facts (shared by every
/// routine that carries one — event, trigger, …).
pub(super) fn definer_to_facts(d: &IrDefinerLowered) -> DefinerFacts {
    DefinerFacts {
        explicit: d.explicit,
        user: d.user.clone().map(|(user, at)| WrittenText::name(user, at)),
        host: d.host.clone().map(|(host, at)| WrittenText::name(host, at)),
    }
}

pub fn derive_facts_from_event_plan(plan: &EventPlan, _source: &str) -> StatementFacts {
    project_event_statement(plan)
}

pub(super) fn project_event_statement(plan: &EventPlan) -> StatementFacts {
    use crate::ast::types::{EventEnableState as AstEnable, EventScheduleKind as AstSched};

    let (action, ddl_action, kind) = match plan.action {
        IrEventAction::Create => (
            EventAction::Create,
            DdlAction::Create,
            StatementKind::CreateEvent,
        ),
        IrEventAction::Alter => (
            EventAction::Alter,
            DdlAction::Alter,
            StatementKind::AlterEvent,
        ),
    };
    let schedule_kind = plan.schedule_kind.map(|k| match k {
        AstSched::OneTime => EventScheduleKindFacts::OneTime,
        AstSched::Recurring => EventScheduleKindFacts::Recurring,
    });
    let enable_state = plan.enable_state.map(|e| match e {
        AstEnable::Enable => EventEnableStateFacts::Enable,
        AstEnable::Disable => EventEnableStateFacts::Disable,
        AstEnable::DisableOnSlave => EventEnableStateFacts::DisableOnSlave,
    });
    let definer = plan.definer.as_ref().map(definer_to_facts);
    let event = EventFacts {
        action,
        definer,
        schedule_kind,
        schedule_present: plan.schedule_present,
        on_completion_preserve: plan.on_completion_preserve,
        enable_state,
        rename: plan.rename_present,
        body_present: plan.body_present,
    };
    let target = plan.name.as_ref().map(|name| {
        ObjectRef::new(
            ObjectKind::Generic,
            qualified_name_to_table_ref(name, TextOrigin::Name(plan.name_span)),
        )
    });
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: ddl_action,
        object_kind: ObjectKind::Generic,
        target,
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
        event: Some(event),
        create_trigger: None,
        drop_trigger: None,
        view: None,
        external_function: None,
        instance_of: None,
        trigger_body: None,
        also_changes: plan
            .renamed_to
            .iter()
            .map(|(name, span)| {
                ObjectRef::new(
                    ObjectKind::Generic,
                    qualified_name_to_table_ref(name, TextOrigin::Name(*span)),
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

// ---------------------------------------------------------------------------
// MySQL CREATE TRIGGER projection. An inline-body trigger that runs on a row
// event under the definer's privileges — surfaced with the timing, the event,
// and the definer. The body is analyzed independently via the rule-engine
// flatten, so a trigger that grants / drops on write fires through the corpus.

pub fn derive_facts_from_trigger_create_plan(
    plan: &TriggerCreatePlan,
    source: &str,
) -> StatementFacts {
    let create_trigger = plan.definition.as_ref().map(|definition| {
        let facts = trigger_definition_facts(definition, source);
        CreateTriggerFacts {
            definer: plan.definer.as_ref().map(definer_to_facts),
            body_present: plan.body_present,
            ..facts
        }
    });
    // The statement creates the trigger: it is the DDL object.
    let target = plan.name.as_ref().map(|name| {
        ObjectRef::new(
            ObjectKind::Trigger,
            qualified_name_to_table_ref(name, TextOrigin::Name(plan.name_span)),
        )
    });
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: DdlAction::Create,
        object_kind: ObjectKind::Trigger,
        target,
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
        create_trigger,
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
        kind: StatementKind::CreateMysqlTrigger,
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
// MySQL LOAD DATA INFILE projection. A bulk file-ingestion surface — surfaced
// with the LOCAL modifier (client vs server read) and the (optionally
// cloud-classified) path.

pub fn derive_facts_from_mysql_load_data_plan(
    plan: &MysqlLoadDataPlan,
    _source: &str,
) -> StatementFacts {
    project_mysql_load_data_statement(plan)
}

pub(super) fn project_mysql_load_data_statement(plan: &MysqlLoadDataPlan) -> StatementFacts {
    let cloud_scheme = plan
        .infile_path
        .as_ref()
        .and_then(|(path, _)| cloud_scheme_of(path));
    let mysql_load_data = MysqlLoadDataFacts {
        local: plan.local,
        infile_path: plan
            .infile_path
            .clone()
            .map(|(path, at)| WrittenText::at(path, at)),
        cloud_scheme,
        duplicate_rows: plan.duplicates.map(super::dml::duplicate_handling),
    };
    let target = plan.target_table.as_ref().map(|name| {
        ObjectRef::new(
            ObjectKind::Table,
            qualified_name_to_table_ref(
                name,
                plan.target_table_span
                    .map_or(TextOrigin::Plain, TextOrigin::Name),
            ),
        )
    });
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: DdlAction::BulkLoad,
        object_kind: ObjectKind::Table,
        target,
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
        mysql_load_data: Some(mysql_load_data),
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
        kind: StatementKind::MysqlLoadData,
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
        // The file a load reads.
        locations: plan
            .infile_path
            .clone()
            .map(|(path, at)| NamedLocation {
                text: WrittenText::at(path, at),
                access: LocationAccess::Read,
            })
            .into_iter()
            .collect(),
        nested_queries: Vec::new(),
    }
}
