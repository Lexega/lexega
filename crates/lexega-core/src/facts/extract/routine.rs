// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of functions and procedures: bodies, properties and the dynamic SQL
//! they run.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    DdlAction, DdlFacts, DdlOptions, DynamicSqlArg, DynamicSqlCall, DynamicSqlParameterization,
    DynamicSqlSurface, FunctionAlterAction, FunctionAlterActionKind, FunctionBodyFacts,
    FunctionBodyStatementKind, FunctionFacts, FunctionPropertiesFacts, FunctionPropertyKey,
    ProcedureAlterAction, ProcedureAlterActionKind, ProcedureBodyFacts, ProcedureBodyStatementKind,
    ProcedureExecuteAsMode, ProcedureFacts, ProcedurePropertiesFacts, ProcedurePropertyKey,
};
use crate::facts::handler::{
    HandlerBody, HandlerBodyStatementKind, HandlerCondition, HandlerFacts, HandlerType,
};
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};
use crate::ir::{
    FunctionAction, FunctionPlan, HandlerBodyShapeIr, HandlerBodyStatementKindIr,
    HandlerConditionIr, HandlerPlan, HandlerTypeIr, ProcedureAction, ProcedureAlterActionKindIr,
    ProcedureAlterActionShape, ProcedureBodyShape, ProcedureBodyStatementKindIr, ProcedurePlan,
    ProcedurePropertiesShape, ProcedurePropertyKeyIr,
};

// ---------------------------------------------------------------------------
// Function projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`FunctionPlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_function_plan(
    plan: &FunctionPlan,
    node: crate::ast::NodeId,
    expressions: ExpressionReader<'_>,
) -> StatementFacts {
    project_function_statement(plan, node, expressions)
}

pub(super) fn project_function_statement(
    plan: &FunctionPlan,
    node: crate::ast::NodeId,
    expressions: ExpressionReader<'_>,
) -> StatementFacts {
    let source = expressions.source;
    let kind = match plan.action {
        FunctionAction::Create => StatementKind::CreateFunction,
        FunctionAction::Alter => StatementKind::AlterFunction,
        FunctionAction::AlterRoutine => StatementKind::AlterRoutine,
        FunctionAction::Drop => StatementKind::DropFunction,
        FunctionAction::DropRoutine => StatementKind::DropRoutine,
    };
    let object_kind = match plan.action {
        FunctionAction::Create | FunctionAction::Alter | FunctionAction::Drop => {
            ObjectKind::Function
        }
        FunctionAction::AlterRoutine | FunctionAction::DropRoutine => ObjectKind::Routine,
    };
    let body = plan
        .create_body
        .as_ref()
        .map(|body| project_function_body(body, node, &expressions));
    let actions: Vec<FunctionAlterAction> = plan
        .alter_actions
        .iter()
        .map(project_function_alter_action)
        .collect();
    // The files the function's code is loaded from: each `USING` resource
    // and a MySQL `SONAME` library. A staged import names its stage.
    let locations: Vec<NamedLocation> = plan
        .resources
        .iter()
        .map(|&(_, span)| {
            WrittenText::at(
                crate::ir::span_extract::literal_value_or_text(slice_span_text(source, span)),
                span,
            )
        })
        .chain(
            plan.loadable_library
                .clone()
                .map(|(library, at)| WrittenText::at(library, at)),
        )
        .map(|text| NamedLocation {
            text,
            access: LocationAccess::Read,
        })
        .collect();
    let function = FunctionFacts {
        body,
        actions,
        definer: plan.definer.as_ref().map(definer_to_facts),
        runs_as: plan.runs_as.map(project_execute_as_mode),
        runs_as_user: plan.runs_as.and_then(|mode| execute_as_user(mode, source)),
        loadable_library: plan
            .loadable_library
            .clone()
            .map(|(library, at)| WrittenText::at(library, at)),
        link_symbol: plan
            .link_symbol
            .clone()
            .map(|(symbol, at)| WrittenText::at(symbol, at)),
        language: plan.language.clone(),
        secure: plan.options.secure,
        resources: plan
            .resources
            .iter()
            .map(|&(kind, span)| crate::facts::ddl::LoadedFileFacts {
                kind: loaded_file_kind(kind),
                uri: crate::facts::identity::WrittenText::at(
                    crate::ir::span_extract::literal_value_or_text(slice_span_text(source, span)),
                    span,
                ),
            })
            .chain(staged_imports(&plan.staged))
            .collect(),
        handler: staged_handler(&plan.staged),
        packages: staged_packages(&plan.staged),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            FunctionAction::Create => DdlAction::Create,
            FunctionAction::Alter | FunctionAction::AlterRoutine => DdlAction::Alter,
            FunctionAction::Drop | FunctionAction::DropRoutine => DdlAction::Drop,
        },
        object_kind,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                object_kind,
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
            temporary: plan.options.temporary,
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
        function: Some(function),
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
            .map(|t| {
                written_object_ref(
                    object_kind,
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
        locations,
        nested_queries: expressions.into_nested(),
    }
}

pub(super) fn project_function_body(
    body: &crate::ir::FunctionBodyShape,
    node: crate::ast::NodeId,
    expressions: &ExpressionReader<'_>,
) -> FunctionBodyFacts {
    let source = expressions.source;
    let arguments: Vec<crate::facts::policy::PolicyArgument> = body
        .arguments
        .iter()
        .map(|a| crate::facts::policy::PolicyArgument {
            name: IdentName::written_as(
                slice_span_text(source, a.name_span).trim(),
                a.name_span,
                crate::dialect::NameKind::Column,
            ),
            data_type: classify_catalog_data_type(slice_span_text(source, a.type_span).trim()),
        })
        .collect();
    let parameters: Vec<Span> = body.arguments.iter().map(|a| a.name_span).collect();
    let of = Of {
        node,
        parameters: &parameters,
        table: None,
    };
    let returns = body
        .returns
        .as_deref()
        .map(|returned| expressions.value(returned, of));
    let terminal_returns = returns
        .as_ref()
        .map(project_terminal_returns)
        .unwrap_or_default();
    let arg_count = arguments.len() as u32;
    let terminal_flows = terminal_returns
        .iter()
        .map(|t| classify_mask_terminal_flow(t, arg_count))
        .collect();
    FunctionBodyFacts {
        arguments,
        returns,
        terminal_returns,
        terminal_flows,
        statement_kinds: body
            .statement_kinds
            .iter()
            .map(|k| match k {
                crate::ir::FunctionBodyStatementKindIr::ExecuteImmediate => {
                    FunctionBodyStatementKind::ExecuteImmediate
                }
            })
            .collect(),
        statements_count: body.statements_count,
        dynamic_sql_calls: body
            .dynamic_sql_calls
            .iter()
            .map(project_dynamic_sql_call)
            .collect(),
    }
}

pub(super) fn project_function_alter_action(
    shape: &crate::ir::FunctionAlterActionShape,
) -> FunctionAlterAction {
    use crate::ir::FunctionAlterActionKindIr as Ir;
    FunctionAlterAction {
        kind: match shape.kind {
            Ir::Rename => FunctionAlterActionKind::Rename,
            Ir::SetSecure => FunctionAlterActionKind::SetSecure,
            Ir::UnsetSecure => FunctionAlterActionKind::UnsetSecure,
            Ir::SetProperties => FunctionAlterActionKind::SetProperties,
            Ir::UnsetProperties => FunctionAlterActionKind::UnsetProperties,
            Ir::SetTag => FunctionAlterActionKind::SetTag,
            Ir::UnsetTag => FunctionAlterActionKind::UnsetTag,
            Ir::SetApiIntegration => FunctionAlterActionKind::SetApiIntegration,
            Ir::SetHeaders => FunctionAlterActionKind::SetHeaders,
            Ir::SetContextHeaders => FunctionAlterActionKind::SetContextHeaders,
            Ir::SetMaxBatchRows => FunctionAlterActionKind::SetMaxBatchRows,
            Ir::SetCompression => FunctionAlterActionKind::SetCompression,
            Ir::SetRequestTranslator => FunctionAlterActionKind::SetRequestTranslator,
            Ir::SetResponseTranslator => FunctionAlterActionKind::SetResponseTranslator,
            Ir::OwnerTo => FunctionAlterActionKind::OwnerTo,
            Ir::SetCharacteristics => FunctionAlterActionKind::SetCharacteristics,
            Ir::SetSchema => FunctionAlterActionKind::SetSchema,
            Ir::DependsOnExtension => FunctionAlterActionKind::DependsOnExtension,
            Ir::Unknown => FunctionAlterActionKind::Unknown,
        },
        properties: shape.properties.as_ref().map(project_function_properties),
    }
}

pub(super) fn project_function_properties(
    shape: &crate::ir::FunctionPropertiesShape,
) -> FunctionPropertiesFacts {
    use crate::ir::FunctionPropertyKeyIr as Ir;
    FunctionPropertiesFacts {
        keys: shape
            .keys
            .iter()
            .map(|k| match k {
                Ir::ExternalAccessIntegrations => FunctionPropertyKey::ExternalAccessIntegrations,
                Ir::Secrets => FunctionPropertyKey::Secrets,
                Ir::LogLevel => FunctionPropertyKey::LogLevel,
                Ir::TraceLevel => FunctionPropertyKey::TraceLevel,
                Ir::Comment => FunctionPropertyKey::Comment,
                Ir::Other => FunctionPropertyKey::Other,
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Procedure projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`HandlerPlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_handler_plan(plan: &HandlerPlan, _source: &str) -> StatementFacts {
    project_handler_statement(plan)
}

pub(super) fn project_handler_statement(plan: &HandlerPlan) -> StatementFacts {
    let handler = HandlerFacts {
        handler_type: match plan.handler_type {
            HandlerTypeIr::Simple => HandlerType::Simple,
            HandlerTypeIr::Exit => HandlerType::Exit,
            HandlerTypeIr::Continue => HandlerType::Continue,
        },
        conditions: plan
            .conditions
            .iter()
            .map(|c| match c {
                HandlerConditionIr::SqlException => HandlerCondition::SqlException,
                HandlerConditionIr::SqlWarning => HandlerCondition::SqlWarning,
                HandlerConditionIr::NotFound => HandlerCondition::NotFound,
                HandlerConditionIr::SqlState => HandlerCondition::SqlState,
                HandlerConditionIr::NamedCondition => HandlerCondition::NamedCondition,
            })
            .collect(),
        body: project_handler_body(&plan.body),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: StatementKind::DeclareHandler,
        source_span: Some(plan.span),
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
        handler: Some(handler),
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

pub(super) fn project_handler_body(body: &HandlerBodyShapeIr) -> HandlerBody {
    HandlerBody {
        statement_kinds: body
            .statement_kinds_transitive
            .iter()
            .map(|k| match k {
                HandlerBodyStatementKindIr::Resignal => HandlerBodyStatementKind::Resignal,
                HandlerBodyStatementKindIr::Signal => HandlerBodyStatementKind::Signal,
                HandlerBodyStatementKindIr::GetDiagnostics => {
                    HandlerBodyStatementKind::GetDiagnostics
                }
            })
            .collect(),
    }
}

/// Build a public `StatementFacts` directly from a lowered
/// [`ProcedurePlan`]. Catalog is not consulted — the typed plan
/// already carries the required structural data.
pub fn derive_facts_from_procedure_plan(plan: &ProcedurePlan, source: &str) -> StatementFacts {
    project_procedure_statement(plan, source)
}

pub(super) fn project_procedure_statement(plan: &ProcedurePlan, source: &str) -> StatementFacts {
    let kind = match plan.action {
        ProcedureAction::Create => StatementKind::CreateProcedure,
        ProcedureAction::Alter => StatementKind::AlterProcedure,
        ProcedureAction::Drop => StatementKind::DropProcedure,
    };
    let body = plan
        .create_body
        .as_ref()
        .map(|body| project_procedure_body(body, source));
    let actions: Vec<ProcedureAlterAction> = plan
        .alter_actions
        .iter()
        .map(project_procedure_alter_action)
        .collect();
    let procedure = ProcedureFacts {
        body,
        actions,
        definer: plan.definer.as_ref().map(definer_to_facts),
        runs_as: plan.runs_as.map(project_execute_as_mode),
        runs_as_user: plan.runs_as.and_then(|mode| execute_as_user(mode, source)),
        secure: plan.options.secure,
        resources: staged_imports(&plan.staged).collect(),
        handler: staged_handler(&plan.staged),
        packages: staged_packages(&plan.staged),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            ProcedureAction::Create => DdlAction::Create,
            ProcedureAction::Alter => DdlAction::Alter,
            ProcedureAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::Procedure,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::Procedure,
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
            temporary: plan.options.temporary,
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
        procedure: Some(procedure),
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
            .map(|t| {
                written_object_ref(
                    ObjectKind::Procedure,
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

pub(crate) fn project_procedure_body(
    body: &ProcedureBodyShape,
    source: &str,
) -> ProcedureBodyFacts {
    ProcedureBodyFacts {
        statement_kinds: body
            .statement_kinds
            .iter()
            .map(|k| match k {
                ProcedureBodyStatementKindIr::ExecuteImmediate => {
                    ProcedureBodyStatementKind::ExecuteImmediate
                }
            })
            .collect(),
        statements_count: body.statements_count,
        dynamic_sql_calls: body
            .dynamic_sql_calls
            .iter()
            .map(project_dynamic_sql_call)
            .collect(),
        execute_as_mode: body.execute_as_mode.map(project_execute_as_mode),
        execute_as_user: body
            .execute_as_mode
            .and_then(|mode| execute_as_user(mode, source)),
    }
}

pub(crate) fn project_dynamic_sql_call(
    call: &crate::ir::dynamic_sql::DynamicSqlCallIr,
) -> DynamicSqlCall {
    use crate::facts::ddl::{
        DynamicSqlSplice, DynamicSqlSplicePosition, DynamicSqlSpliceQuoting, TaintWitnessRoleFact,
        TaintWitnessSpanFact,
    };
    use crate::ir::dynamic_sql::TaintWitnessRole;
    use crate::ir::dynamic_sql::{
        DynamicSqlArgIr, DynamicSqlParameterizationIr, DynamicSqlSurfaceIr, HoleQuoting,
        SplicePosition,
    };
    DynamicSqlCall {
        surface: match call.surface {
            DynamicSqlSurfaceIr::ExecuteImmediate => DynamicSqlSurface::ExecuteImmediate,
            DynamicSqlSurfaceIr::MssqlExecDynamic => DynamicSqlSurface::MssqlExecDynamic,
            DynamicSqlSurfaceIr::MssqlSpExecutesql => DynamicSqlSurface::MssqlSpExecutesql,
            DynamicSqlSurfaceIr::Prepare => DynamicSqlSurface::Prepare,
            DynamicSqlSurfaceIr::DblinkExec => DynamicSqlSurface::DblinkExec,
            DynamicSqlSurfaceIr::MssqlExecProcCall => DynamicSqlSurface::MssqlExecProcCall,
            DynamicSqlSurfaceIr::CallProcCall => DynamicSqlSurface::CallProcCall,
            DynamicSqlSurfaceIr::PsqlGexec => DynamicSqlSurface::PsqlGexec,
            DynamicSqlSurfaceIr::RoutineArgument => DynamicSqlSurface::RoutineArgument,
            DynamicSqlSurfaceIr::JobStep => DynamicSqlSurface::JobStep,
            DynamicSqlSurfaceIr::OwnSessionArgument => DynamicSqlSurface::OwnSessionArgument,
        },
        argument: match call.argument {
            DynamicSqlArgIr::Literal => DynamicSqlArg::Literal,
            DynamicSqlArgIr::Variable => DynamicSqlArg::Variable,
            DynamicSqlArgIr::Concat => DynamicSqlArg::Concat,
            DynamicSqlArgIr::ConcatQuoted => DynamicSqlArg::ConcatQuoted,
            DynamicSqlArgIr::Format => DynamicSqlArg::Format,
            DynamicSqlArgIr::FormatQuoted => DynamicSqlArg::FormatQuoted,
            DynamicSqlArgIr::Unknown => DynamicSqlArg::Unknown,
        },
        server: call.server.as_ref().map(|(raw, at)| {
            IdentName::written_as(raw.as_str(), *at, crate::dialect::NameKind::Object)
        }),
        parameterization: match call.parameterization {
            DynamicSqlParameterizationIr::None => DynamicSqlParameterization::None,
            DynamicSqlParameterizationIr::PositionalUsing => {
                DynamicSqlParameterization::PositionalUsing
            }
            DynamicSqlParameterizationIr::NamedParams => DynamicSqlParameterization::NamedParams,
            DynamicSqlParameterizationIr::NotApplicable => {
                DynamicSqlParameterization::NotApplicable
            }
        },
        argument_parameter: call
            .argument_parameter
            .as_deref()
            .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Column)),
        provenance: call
            .provenance
            .iter()
            .map(|w| TaintWitnessSpanFact {
                start: w.span.start,
                end: w.span.end,
                role: match w.role {
                    TaintWitnessRole::Assignment => TaintWitnessRoleFact::Assignment,
                    TaintWitnessRole::CallSite => TaintWitnessRoleFact::CallSite,
                    TaintWitnessRole::Sink => TaintWitnessRoleFact::Sink,
                },
            })
            .collect(),
        taint_splices: call
            .splices
            .iter()
            .filter_map(|s| {
                let quoting = match s.quoting {
                    HoleQuoting::Raw => DynamicSqlSpliceQuoting::Raw,
                    HoleQuoting::IdentQuoter => DynamicSqlSpliceQuoting::IdentifierQuoted,
                    HoleQuoting::LitQuoter => DynamicSqlSpliceQuoting::LiteralQuoted,
                    HoleQuoting::QuotesDoubled(_) => DynamicSqlSpliceQuoting::QuotesDoubled,
                    // A number is no text placed in the SQL, and the script's
                    // own text no value.
                    HoleQuoting::Number | HoleQuoting::OwnText => return None,
                };
                let position = match s.position {
                    SplicePosition::StringLiteral => DynamicSqlSplicePosition::StringLiteral,
                    SplicePosition::Identifier => DynamicSqlSplicePosition::Identifier,
                    SplicePosition::Bare => DynamicSqlSplicePosition::Bare,
                    SplicePosition::Unknown => DynamicSqlSplicePosition::Unknown,
                };
                Some(DynamicSqlSplice { position, quoting })
            })
            .collect(),
    }
}

pub(super) fn project_procedure_alter_action(
    shape: &ProcedureAlterActionShape,
) -> ProcedureAlterAction {
    ProcedureAlterAction {
        kind: match shape.kind {
            ProcedureAlterActionKindIr::Rename => ProcedureAlterActionKind::Rename,
            ProcedureAlterActionKindIr::SetSecure => ProcedureAlterActionKind::SetSecure,
            ProcedureAlterActionKindIr::UnsetSecure => ProcedureAlterActionKind::UnsetSecure,
            ProcedureAlterActionKindIr::SetProperties => ProcedureAlterActionKind::SetProperties,
            ProcedureAlterActionKindIr::UnsetComment => ProcedureAlterActionKind::UnsetComment,
            ProcedureAlterActionKindIr::SetTag => ProcedureAlterActionKind::SetTag,
            ProcedureAlterActionKindIr::UnsetTag => ProcedureAlterActionKind::UnsetTag,
            ProcedureAlterActionKindIr::ExecuteAs => ProcedureAlterActionKind::ExecuteAs,
            ProcedureAlterActionKindIr::OwnerTo => ProcedureAlterActionKind::OwnerTo,
            ProcedureAlterActionKindIr::SetCharacteristics => {
                ProcedureAlterActionKind::SetCharacteristics
            }
            ProcedureAlterActionKindIr::SetSchema => ProcedureAlterActionKind::SetSchema,
            ProcedureAlterActionKindIr::DependsOnExtension => {
                ProcedureAlterActionKind::DependsOnExtension
            }
            ProcedureAlterActionKindIr::Unknown => ProcedureAlterActionKind::Unknown,
        },
        properties: shape.properties.as_ref().map(project_procedure_properties),
        execute_as_mode: shape.execute_as_mode.map(project_execute_as_mode),
    }
}

pub(super) fn project_procedure_properties(
    shape: &ProcedurePropertiesShape,
) -> ProcedurePropertiesFacts {
    ProcedurePropertiesFacts {
        keys: shape
            .keys
            .iter()
            .map(|k| match k {
                ProcedurePropertyKeyIr::ExternalAccessIntegrations => {
                    ProcedurePropertyKey::ExternalAccessIntegrations
                }
                ProcedurePropertyKeyIr::Secrets => ProcedurePropertyKey::Secrets,
                ProcedurePropertyKeyIr::LogLevel => ProcedurePropertyKey::LogLevel,
                ProcedurePropertyKeyIr::TraceLevel => ProcedurePropertyKey::TraceLevel,
                ProcedurePropertyKeyIr::Comment => ProcedurePropertyKey::Comment,
                ProcedurePropertyKeyIr::AutoEventLogging => ProcedurePropertyKey::AutoEventLogging,
                ProcedurePropertyKeyIr::Other => ProcedurePropertyKey::Other,
            })
            .collect(),
    }
}

pub(super) fn project_execute_as_mode(mode: crate::ast::ExecuteAsMode) -> ProcedureExecuteAsMode {
    use crate::ast::ExecuteAsMode as M;
    match mode {
        M::Owner => ProcedureExecuteAsMode::Owner,
        M::Caller => ProcedureExecuteAsMode::Caller,
        M::RestrictedCaller => ProcedureExecuteAsMode::RestrictedCaller,
        M::Creator => ProcedureExecuteAsMode::Creator,
        M::User { .. } => ProcedureExecuteAsMode::User,
    }
}

/// The user an `EXECUTE AS '<user>'` names, as written; none for another
/// mode.
pub(super) fn execute_as_user(mode: crate::ast::ExecuteAsMode, source: &str) -> Option<IdentName> {
    use crate::ast::ExecuteAsMode as M;
    match mode {
        M::User { name_span } => Some(IdentName::written_as(
            crate::ir::span_extract::literal_value_or_text(span_slice(name_span, source)),
            name_span,
            crate::dialect::NameKind::Principal,
        )),
        M::Owner | M::Caller | M::RestrictedCaller | M::Creator => None,
    }
}
