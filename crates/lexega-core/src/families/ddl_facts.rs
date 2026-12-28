// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The facts the DDL families derive for a statement, with the command plan
//! and what the families read a script's statements with ([`DdlReading`]).

use crate::facts::reasoning::ScriptFold;
use crate::families::calls::{
    each_procedure, function_calls_at, routine_calls, split_calls, statement_calls_at, BodyCalls,
};
use crate::families::ddl_family::{ddl_family, DdlFamily, FamilyReader, Stub};
use crate::families::evaluate::StatementFactsSink;
use crate::families::nested_in;
use crate::families::query::{held_query_facts, with_expressions, QueryReading};
use crate::flatten::collect_declare_handlers;
use crate::relations::effects::{procedure_rename, ProcedureRename};
use crate::routines::{documented_routine, documented_routine_named};
use crate::{ast, facts, ir, lexer};

/// Pushes onto `out` the facts `project` makes, in a frame of its own. The
/// facts are large, so [`ddl_statement_facts`] holds none in its frame: the
/// shared nesting budget ([`ir::lower::enter_nested`]) counts the stack from
/// the first frame it guards and leaves 2 MiB for the frames above it.
fn push_facts(
    out: &mut Vec<facts::StatementFacts>,
    project: impl FnOnce() -> facts::StatementFacts,
) {
    out.push(project());
}

/// [`push_facts`] for a projection that makes any number of facts.
fn extend_facts<Made: IntoIterator<Item = facts::StatementFacts>>(
    out: &mut Vec<facts::StatementFacts>,
    project: impl FnOnce() -> Made,
) {
    out.extend(project());
}

/// Whether `stmt`, the query an unload reads, reads a source; one not read
/// as a query may.
fn reads_a_source(stmt: &ast::AstStmt) -> bool {
    if let ast::AstStmt::Query(query) = stmt {
        query.reads_a_source()
    } else {
        true
    }
}

/// The facts the DDL families derive for `stmt`, read with `ddl`, onto
/// `out`: none for a statement no DDL family reads, one for most, and one
/// per sink a call of a routine reaches. `stmt` is read with the function
/// catalog in force at its start; `facts_out` is told of a DDL target no
/// catalog is asked for.
pub(crate) fn ddl_statement_facts(
    stmt: &ast::AstStmt,
    ddl: &DdlReading<'_>,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
    mut facts_out: Option<&mut StatementFactsSink<'_>>,
    out: &mut Vec<facts::StatementFacts>,
    only: Option<FamilyReader>,
) {
    let DdlReading {
        sql,
        placeholders,
        fold,
        functions,
        reasoning,
        query,
        handlers: _,
        routine_calls: _,
    } = *ddl;
    // Dynamic-SQL argument classifier over the whole script: a bare
    // variable argument resolves to the shape it was assigned, so
    // via-variable injection patterns classify as the built shape.
    let dynamic_sql = script_reasoning.dynamic_sql();
    // The texts its variables hold name what `IDENTIFIER($v)` names.
    let _values = fold.enter_statement(stmt.span().start);
    let function_catalog = functions.at(stmt.span().start);
    let nested_before = nested_in(out);
    let family = ddl_family(stmt, sql, placeholders);
    if only.is_some_and(|reader| family.reader() != reader) {
        return;
    }
    // Read alone, the DDL families take the query a statement holds too: the
    // query family's record, which else gives it, does not join theirs.
    let ddl_alone = only == Some(FamilyReader::Ddl);
    if !family.unread().is_empty() {
        if let Some(sink) = facts_out.as_deref_mut() {
            sink.record_read_in_part(stmt.span());
        }
    }
    match family {
        DdlFamily::Stage(plan) => push_facts(out, || {
            let mut facts = facts::extract::derive_facts_from_stage_plan(&plan, sql);
            // A COPY INTO <location> or an UNLOAD: the columns its source
            // unloads out of the warehouse, each classified as the query it
            // reads is.
            if let Some(Ok(src)) = stmt.unloads() {
                let read = held_query_facts(src.query(), query);
                if let Some(stage) = facts.ddl.as_mut().and_then(|d| d.stage.as_mut()) {
                    let filtered = read.as_ref().is_some_and(|read| read.has_where);
                    stage.unbounded_export = reads_a_source(src.query()) && !filtered;
                    stage.exported_columns = read
                        .as_ref()
                        .map(|read| script_reasoning.exported_columns(read))
                        .unwrap_or_default();
                }
                facts.query = read.filter(|_| ddl_alone);
            }
            facts
        }),
        DdlFamily::DynamicTable(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_dynamic_table_plan(&plan, sql)
            });
        }
        // Each plan with the name the statement's existing table carries.
        DdlFamily::Table(plan, existing_name) => {
            if let Some(sink) = facts_out {
                if existing_name
                    .is_some_and(|name| !ir::lower::names_a_catalog_object(name.name_kind))
                {
                    sink.record_uncatalogued_ddl_target(stmt.span());
                }
            }
            push_facts(out, || {
                let mut facts = with_expressions(stmt, query, nested_before, |expressions| {
                    facts::extract::derive_facts_from_table_plan(&plan, expressions)
                });
                // `SELECT … INTO new_table` is a query: its kind is `select`.
                if stmt.into_new_table().is_some() {
                    facts.kind = facts::StatementKind::Select;
                }
                // A column holds no NULL where the dialect implies it of a key
                // or an identity column; a clone with neither `SHALLOW` nor
                // `DEEP` is the dialect's default kind.
                if let Some(table) = facts.ddl.as_mut().and_then(|ddl| ddl.table.as_mut()) {
                    if table.clone == Some(facts::ddl::CloneShape::Standard)
                        && query.meaning.bare_clone == crate::dialect::BareClone::Deep
                    {
                        table.clone = Some(facts::ddl::CloneShape::Deep);
                    }
                    for (fact, column) in table.columns.iter_mut().zip(&plan.attrs.columns) {
                        fact.not_null |= implied_not_null(query.meaning.implied_not_null, column);
                    }
                }
                if plan.action == ir::table_plan::TableAction::Drop {
                    if let Some(ddl) = facts.ddl.as_mut() {
                        drop_effect(&mut ddl.options, query.meaning.drop_table_dependents, true);
                    }
                }
                // A table an earlier statement of the script made temporary; a
                // CREATE states its own. A `TRUNCATE` or a `DROP` of a list acts on
                // temporary tables alone where each it lists is one.
                let start = stmt.span().start;
                let creates = plan.action == ir::table_plan::TableAction::Create;
                let targets = plan.tables();
                let made_temporary = !creates
                    && !targets.is_empty()
                    && targets.iter().all(|target| {
                        let named = crate::context::node_metadata::TableRef {
                            server: None,
                            db: target.db.clone(),
                            schema: target.schema.clone(),
                            name: target.name.clone(),
                            span: None,
                            unknown: None,
                        };
                        target.temporary
                            || query
                                .relations
                                .at(start, fold.reading())
                                .temporary(&named, &fold.session_context_at(start))
                    });
                if made_temporary {
                    if let Some(table) = facts.ddl.as_mut().and_then(|ddl| ddl.table.as_mut()) {
                        table.temporary = true;
                    }
                }
                facts
            });
        }
        DdlFamily::TableMaintenance(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_table_maintenance_plan(&plan, sql)
            });
        }
        // View DDL (cross-dialect CREATE / ALTER / DROP VIEW and
        // ALTER MATERIALIZED VIEW). Same dispatch-filter pattern as
        // `MssqlDdlKind` / `DdlPlanKind` / `BqDdlKind`: the AST variant
        // resolves the [`facts::extract::ViewDdlKind`], `lower_ddl_stmt`
        // produces a generic [`ir::DdlPlan`], and
        // `derive_facts_from_view_ddl_plan` projects to public
        // `StatementFacts`. Drives VIEW-REPLACE / VIEW-CHG / VIEW-DROP
        // / VIEW-CASCADE-DROP.
        DdlFamily::View(kind) => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                push_facts(out, || {
                    let mut facts =
                        facts::extract::derive_facts_from_view_ddl_plan(&plan, kind, sql);
                    if let Some(ddl) = facts.ddl.as_mut().filter(|_| takes_away(kind.action())) {
                        drop_effect(&mut ddl.options, query.meaning.drop_table_dependents, false);
                    }
                    // The view lowers through the generic DdlPlan, so the MySQL
                    // security-context prelude (DEFINER / SQL SECURITY) and the
                    // action of an ALTER are projected straight from the AST here
                    // and attached to `ddl.view`.
                    let Some(ddl) = facts.ddl.as_mut() else {
                        return facts;
                    };
                    match stmt.view_statement() {
                        Some(ast::AstViewStatement::Create(cv)) => {
                            let (view, nested) =
                                with_expressions(stmt, query, nested_before, |expressions| {
                                    let view = facts::extract::project_view_prelude_facts(
                                        cv,
                                        &expressions,
                                    );
                                    (view, expressions.into_nested())
                                });
                            ddl.view = view;
                            facts.nested_queries.extend(nested);
                        }
                        Some(ast::AstViewStatement::Alter(av)) => {
                            let (view, new_owner) =
                                facts::extract::project_alter_view_facts(av, sql);
                            ddl.view = Some(view);
                            ddl.new_owner = new_owner;
                        }
                        Some(ast::AstViewStatement::AlterMaterialized(mv)) => {
                            let (view, new_owner) =
                                facts::extract::project_alter_materialized_view_facts(mv, sql);
                            ddl.view = Some(view);
                            ddl.new_owner = new_owner;
                        }
                        // A drop says all of it in its plan.
                        None => {}
                    }
                    facts
                });
            }
        }
        DdlFamily::Pipe(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_pipe_plan(&plan, sql)
            });
        }
        // Snowflake TAG lifecycle. CREATE / ALTER / UNDROP arrive as
        // typed variants; DROP TAG arrives as a generic `AstStmt::Drop`
        // gated on the object type (same pattern as the view family).
        // Surfaces `ddl.tag.*` facts — masking-policy attach/detach,
        // allowed-value changes, propagation.
        DdlFamily::Tag(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_tag_plan(&plan, sql)
            });
        }
        // Snowflake CREATE / ALTER / DROP FILE FORMAT — surfaces
        // `ddl.file_format.*` facts (recognized type, rename target).
        DdlFamily::FileFormat(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_file_format_plan(&plan, sql)
            });
        }
        // ALTER SESSION SET / UNSET, SET, RESET: `ddl.session_parameter`.
        DdlFamily::Session(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_session_plan(&plan, sql)
            });
        }
        DdlFamily::Stream(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_stream_plan(&plan, sql)
            });
        }
        // Snowflake NETWORK RULE — the destinations/origins that network
        // policies and external-access integrations reference by name
        // (`ddl.network_rule.*`). DROP arrives as a generic Drop gated
        // on the two-word object type.
        DdlFamily::NetworkRule(plan) => {
            let mode = fold.network_rule_mode(&plan, stmt.span());
            push_facts(out, || {
                facts::extract::derive_facts_from_network_rule_plan(&plan, sql, &mode)
            });
        }
        // Snowflake RESOURCE MONITOR — compute cost-governance object
        // (`ddl.resource_monitor.*`). Its triggers decide whether crossing
        // a credit-usage threshold halts compute or merely notifies. DROP
        // arrives as a generic Drop gated on the two-word object type.
        DdlFamily::ResourceMonitor(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_resource_monitor_plan(&plan, sql)
            });
        }
        // Snowflake COMPUTE POOL — Snowpark Container Services compute
        // capacity (`ddl.compute_pool.*`). Its instance family and node
        // counts drive cost; DROP arrives as a generic Drop gated on the
        // two-word object type.
        DdlFamily::ComputePool(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_compute_pool_plan(&plan, sql)
            });
        }
        // Snowflake GIT REPOSITORY — connects Snowflake to an external git
        // remote (`ddl.git_repository.*`); code from it runs via EXECUTE
        // IMMEDIATE FROM. DROP arrives as a generic Drop gated on the
        // two-word object type.
        DdlFamily::GitRepository(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_git_repository_plan(&plan, sql)
            });
        }
        // Snowflake EXTERNAL FUNCTION — a UDF that ships row data to an
        // external HTTPS endpoint via an API integration (`ddl.external_function.*`),
        // a data-egress surface. ALTER/DROP route through the regular function
        // paths; only CREATE carries the egress recognition surface.
        DdlFamily::CreateExternalFunction(s) => {
            let plan = ir::lower_create_external_function_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_external_function_plan(&plan, sql)
            });
        }
        // Snowflake IMAGE REPOSITORY — SPCS container-image registry
        // (`ddl.image_repository.*`). DROP arrives as a generic Drop gated on
        // the two-word object type.
        DdlFamily::ImageRepository(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_image_repository_plan(&plan, sql)
            });
        }
        // Snowflake STREAMLIT — Python-app object (`ddl.streamlit.*`); the
        // recognition surface is EXTERNAL_ACCESS_INTEGRATIONS (egress). DROP
        // arrives as a generic Drop gated on the object type.
        DdlFamily::Streamlit(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_streamlit_plan(&plan, sql)
            });
        }
        // Snowflake SERVICE — SPCS container service (`ddl.service.*`); the
        // recognition surface is the compute-pool binding and
        // EXTERNAL_ACCESS_INTEGRATIONS (egress). DROP arrives as a generic Drop
        // gated on the object type.
        DdlFamily::Service(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_service_plan(&plan, sql)
            });
        }
        // Snowflake NOTEBOOK — code-from-stage object (`ddl.notebook.*`); the
        // recognition surface is EXTERNAL_ACCESS_INTEGRATIONS (egress). DROP
        // arrives as a generic Drop gated on the object type.
        DdlFamily::Notebook(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_notebook_plan(&plan, sql)
            });
        }
        // Snowflake SEMANTIC VIEW — a named model over base tables
        // (`ddl.semantic_view.*`); the recognition surface is the base-table
        // access surface. DROP SEMANTIC VIEW arrives as a generic Drop gated
        // on the object type.
        DdlFamily::SemanticView(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_semantic_view_plan(&plan, sql)
            });
        }
        // Snowflake CORTEX SEARCH SERVICE — AI search index over a source
        // query (`ddl.cortex_search_service.*`); the recognition surface is the
        // embedding model and that a source query is indexed. DROP arrives as a
        // generic Drop gated on the object type.
        DdlFamily::CortexSearchService(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_cortex_search_service_plan(&plan, sql)
            });
        }
        // Snowflake MCP servers, hosted (`ddl.mcp_server.*`, the tools its
        // specification lists) and external (`ddl.external_mcp_server.*`).
        DdlFamily::McpServer(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_mcp_server_plan(&plan, sql)
            });
        }
        // Snowflake Native Apps: APPLICATION PACKAGE (provider container,
        // `ddl.application_package.*`). DROP arrives as a generic Drop gated
        // on the object type.
        DdlFamily::ApplicationPackage(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_application_package_plan(&plan, sql)
            });
        }
        // Snowflake Native Apps: APPLICATION (consumer-installed app,
        // `ddl.application.*`); the recognition surface is the install-source
        // provenance and DEBUG_MODE. DROP arrives as a generic Drop gated on
        // the object type.
        DdlFamily::Application(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_application_plan(&plan, sql)
            });
        }
        // Snowflake LISTING — Marketplace / data-exchange exposure
        // (`ddl.listing.*`); the recognition surface is whether it is external
        // (public) and published. DROP arrives as a generic Drop gated on the
        // object type.
        DdlFamily::Listing(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_listing_plan(&plan, sql)
            });
        }
        // Snowflake MANAGED ACCOUNT — reader account that consumes shares from
        // outside the org (`ddl.managed_account.*`). Admin credentials are
        // never carried.
        DdlFamily::ManagedAccount(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_managed_account_plan(&plan, sql)
            });
        }
        // Snowflake CREATE / DROP ACCOUNT — org-level account provisioning
        // (recognition only). Distinct from ALTER ACCOUNT parameter changes.
        DdlFamily::OrgAccount(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_org_account_plan(&plan, sql)
            });
        }
        // Snowflake client file commands: PUT / GET / REMOVE / LIST. The
        // operation kind is the recognition surface (GET = data egress to the
        // client; REMOVE = stage file deletion).
        DdlFamily::StageFileCommand(s) => {
            let plan = ir::lower_stage_file_command_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_stage_file_command_plan(&plan, sql)
            });
        }
        // Snowflake SECRET — credential-object lifecycle (`ddl.secret.*`).
        // Property names only; secret values are never carried. DROP
        // SECRET arrives as a generic Drop gated on the object type.
        DdlFamily::Secret(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_secret_plan(&plan, sql)
            });
        }
        // Snowflake SHARE — consumer-account changes are the cross-account
        // exposure primitives (`ddl.share.*`). DROP SHARE arrives as a
        // generic Drop gated on the object type. GRANT … TO SHARE flows
        // through the privilege substrate, not here.
        DdlFamily::Share(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_share_plan(&plan, sql)
            });
        }
        // Redshift datashare — dedicated plan path that surfaces typed
        // `ddl.datashare.*` facts.
        DdlFamily::Datashare(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_datashare_plan(&plan, sql)
            });
        }
        DdlFamily::Schema(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_schema_plan(&plan, sql)
            });
        }
        DdlFamily::Catalog(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_catalog_plan(&plan, sql)
            });
        }
        DdlFamily::Use(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_use_plan(&plan, sql)
            });
        }
        DdlFamily::Task(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_task_plan(&plan, sql)
            });
        }
        // Snowflake ALERT — scheduled SQL condition+action run under the
        // owner's role (`ddl.alert.*`). Same risk shape as TASK. DROP
        // ALERT arrives as a generic Drop gated on the object type.
        DdlFamily::Alert(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_alert_plan(&plan, sql)
            });
        }
        // Snowflake DATA METRIC FUNCTION lifecycle (`ddl.data_metric_function`).
        // The table attachment is on the ALTER TABLE side; this is the
        // CREATE/DROP of the function object. DROP arrives as a generic Drop
        // gated on the three-word object type.
        DdlFamily::Dmf(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_data_metric_function_plan(&plan, sql)
            });
        }
        // Snowflake REPLICATION / FAILOVER GROUP (`ddl.replication_failover_group`).
        // ALLOWED_ACCOUNTS is the cross-account egress primitive. DROP arrives
        // as a generic Drop gated on the two-word object type, which also
        // resolves the group kind.
        DdlFamily::ReplGroup(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_replication_failover_group_plan(&plan, sql)
            });
        }
        // Functions, a generic `DROP FUNCTION` among them.
        DdlFamily::Function(plan) => push_facts(out, || {
            function_facts(stmt, plan, query, nested_before, script_reasoning)
        }),
        DdlFamily::CreateFunction(f) => push_facts(out, || {
            function_facts(
                stmt,
                ir::lower_create_function_to_function_plan(
                    f,
                    sql,
                    fold.synonyms(),
                    script_reasoning,
                ),
                query,
                nested_before,
                script_reasoning,
            )
        }),
        DdlFamily::CreateTableFunction(f) => push_facts(out, || {
            function_facts(
                stmt,
                ir::lower_create_table_function_to_function_plan(
                    f,
                    sql,
                    fold.synonyms(),
                    script_reasoning,
                ),
                query,
                nested_before,
                script_reasoning,
            )
        }),
        // Procedures, a generic `DROP PROCEDURE` among them.
        DdlFamily::Procedure(plan) => {
            push_facts(out, || procedure_facts(stmt, plan, sql, script_reasoning))
        }
        DdlFamily::CreateProcedure(p) => push_facts(out, || {
            procedure_facts(
                stmt,
                ir::lower_create_procedure_to_procedure_plan(
                    p,
                    sql,
                    fold.synonyms(),
                    script_reasoning,
                ),
                sql,
                script_reasoning,
            )
        }),
        DdlFamily::Database(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_database_plan(&plan, sql)
            });
        }
        DdlFamily::Warehouse(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_warehouse_plan(&plan, sql)
            });
        }
        DdlFamily::StorageCredential(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_storage_credential_plan(&plan, sql)
            });
        }
        DdlFamily::Volume(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_volume_plan(&plan, sql)
            });
        }
        DdlFamily::ExternalLocation(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_external_location_plan(&plan, sql)
            });
        }
        DdlFamily::AbacPolicy(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_abac_policy_plan(&plan, sql)
            });
        }
        DdlFamily::Connection(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_connection_plan(&plan, sql)
            });
        }
        DdlFamily::MssqlCreateExternalDataSource(s) => {
            let plan = ir::lower_create_external_data_source_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_external_data_source_plan(&plan, sql)
            });
        }
        DdlFamily::MssqlAlterExternalDataSource(s) => {
            let plan = ir::lower_alter_external_data_source_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_external_data_source_plan(&plan, sql)
            });
        }
        DdlFamily::ForeignServer(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_foreign_server_plan(&plan, sql)
            });
        }
        DdlFamily::MssqlAlterServerConfiguration(s) => {
            let plan = ir::lower_mssql_alter_server_configuration_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_server_configuration_plan(&plan, sql)
            });
        }
        DdlFamily::MysqlLoadData(s) => {
            let plan = ir::lower_mysql_load_data_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_mysql_load_data_plan(&plan, sql)
            });
        }
        DdlFamily::Event(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_event_plan(&plan, sql)
            });
            // The DO body was flattened in as later entries, each read on
            // its own.
        }
        DdlFamily::CreateMysqlTrigger(s) => {
            let plan = ir::lower_create_mysql_trigger_to_plan(s, sql);
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_from_trigger_create_plan(&plan, sql);
                // Its body is projected as a T-SQL trigger's is.
                let mut body = ir::procedure_plan::project_mysql_trigger_body(
                    s,
                    sql,
                    fold.synonyms(),
                    script_reasoning,
                );
                if let (Some(shape), Some(body_stmt)) = (body.as_mut(), s.body_stmt.as_deref()) {
                    shape
                        .dynamic_sql_calls
                        .extend(script_reasoning.inter_procedural_calls(body_stmt, &[]));
                }
                if let Some(ddl) = facts.ddl.as_mut() {
                    ddl.trigger_body = body
                        .as_ref()
                        .map(|body| facts::extract::project_procedure_body(body, sql));
                }
                facts
            });
            // The trigger body was flattened in as later entries, each read on
            // its own.
        }
        // T-SQL `CREATE` / `ALTER` / `CREATE OR ALTER TRIGGER`; its body was
        // flattened in as later entries, and is projected as a procedure's
        // body is, inter-procedural findings included.
        DdlFamily::CreateMssqlTrigger(s) => {
            let plan = ir::lower_ddl::lower_mssql_trigger_definition(s, sql);
            let or_alter = matches!(s.verb, ast::AstDefinitionVerb::CreateOrAlter);
            let mut body = ir::procedure_plan::project_mssql_trigger_body(
                s,
                sql,
                fold.synonyms(),
                script_reasoning,
            );
            if let Some(shape) = body.as_mut() {
                for body_stmt in &s.body {
                    shape
                        .dynamic_sql_calls
                        .extend(script_reasoning.inter_procedural_calls(body_stmt, &[]));
                }
            }
            extend_facts(out, || {
                facts::extract::derive_facts_from_mssql_trigger_plan(
                    &plan,
                    or_alter,
                    body.as_ref(),
                    sql,
                )
            });
        }
        DdlFamily::CreateForeignTable(s) => {
            let plan = ir::lower_create_foreign_table_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_foreign_table_plan(&plan, sql)
            });
        }
        DdlFamily::ImportForeignSchema(s) => {
            let plan = ir::lower_import_foreign_schema_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_import_foreign_schema_plan(&plan, sql)
            });
        }
        DdlFamily::UserMapping(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_user_mapping_plan(&plan, sql)
            });
        }
        DdlFamily::Flow(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_flow_plan(&plan, sql)
            });
        }
        // Tag the dialect-of-origin at the AST-variant match site —
        // each `AstStmt::*Policy` variant is constructed by exactly
        // one dialect's parser, so the variant itself carries the
        // dialect. The IR plan stays dialect-clean; the tag is
        // recovered here and threaded into the projection. Same
        // pattern as `DdlPlanKind` / `MssqlDdlKind` for DDL statements.
        DdlFamily::Policy(plan, origin) => {
            push_facts(out, || {
                with_expressions(stmt, query, nested_before, |expressions| {
                    facts::extract::derive_facts_from_policy_plan(&plan, origin, expressions)
                })
            });
        }
        DdlFamily::Integration(plan) => {
            push_facts(out, || {
                facts::extract::derive_facts_from_integration_plan(&plan, sql)
            });
        }
        // Postgres DOMAIN DDL (CREATE / ALTER / DROP DOMAIN). The
        // DdlPlan covers many statement kinds; we filter to the PG
        // family here via the narrow [`facts::extract::DdlPlanKind`]
        // enum so the downstream projection avoids a `_ =>` catch-all
        // on the wide public `StatementKind` taxonomy.
        DdlFamily::Plan(kind) => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                push_facts(out, || {
                    facts::extract::derive_facts_from_ddl_plan(&plan, kind, sql)
                });
            }
        }
        // T-SQL BACKUP (data-protection utility — target Database/Log +
        // destination Disk/Url/Tape). Top-level `StatementFacts.mssql_backup`
        // (parallel to `pg_copy`) since BACKUP is not DDL. Drives
        // MSSQL-BACKUP-TO-URL / INFO-MSSQL-BACKUP.
        DdlFamily::MssqlBackup(s) => {
            let plan = ir::lower_backup_to_backup_plan(s, sql);
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_from_backup_plan(&plan, sql);
                facts.ddl =
                    command_plan(stmt, sql, placeholders, function_catalog, query, reasoning).map(
                        |plan| {
                            Box::new(facts::extract::ddl_of_plan(
                                &plan,
                                facts::ObjectKind::Database,
                            ))
                        },
                    );
                facts
            });
        }
        // T-SQL DBCC (database console / maintenance command). Top-level
        // `StatementFacts.mssql_dbcc` (parallel to `mssql_backup`) since DBCC is
        // not DDL. The command verb is the recognition primitive; which command
        // is dangerous is a YAML verdict. Drives MSSQL-DBCC-SENSITIVE /
        // INFO-MSSQL-DBCC.
        DdlFamily::MssqlDbcc(s) => {
            let plan = ir::lower_dbcc_to_dbcc_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_dbcc_plan(&plan, sql)
            });
        }
        // T-SQL encryption-key activation (OPEN/CLOSE { MASTER | SYMMETRIC }
        // KEY). Top-level `StatementFacts.mssql_key_management` (parallel to
        // `mssql_dbcc`) since key activation is a session context switch, not
        // DDL. Verb + key kind + inline-password presence are the recognition
        // primitives; severity is a YAML verdict. Drives
        // MSSQL-KEY-OPEN-INLINE-PASSWORD / MSSQL-OPEN-MASTER-KEY /
        // INFO-MSSQL-KEY-MANAGEMENT.
        DdlFamily::MssqlKeyManagement(s) => {
            let plan = ir::lower_key_management_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_key_management_plan(&plan, sql)
            });
        }
        // T-SQL Row-Level Security (CREATE/ALTER SECURITY POLICY). Top-level
        // `StatementFacts.mssql_security_policy`. Verb + STATE + filter/block
        // predicate presence are the recognition primitives; the disabled-
        // control verdict is a YAML rule. Drives MSSQL-RLS-POLICY-DISABLED /
        // MSSQL-RLS-POLICY-CREATED-DISABLED / INFO-MSSQL-SECURITY-POLICY.
        DdlFamily::MssqlSecurityPolicy(s) => {
            let plan = ir::lower_security_policy_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_security_policy_plan(&plan, sql)
            });
        }
        // T-SQL key-material protection (BACKUP/RESTORE { SERVICE MASTER KEY |
        // MASTER KEY | CERTIFICATE | ASYMMETRIC KEY }). Top-level
        // `StatementFacts.mssql_key_backup`. Verb + key object + inline-password
        // presence are the recognition primitives; the root-key export/restore
        // and credential verdicts are YAML rules. Drives MSSQL-MASTER-KEY-EXPORT
        // / MSSQL-MASTER-KEY-RESTORE / MSSQL-KEY-BACKUP-INLINE-PASSWORD /
        // INFO-MSSQL-KEY-BACKUP.
        DdlFamily::MssqlKeyBackup(s) => {
            let plan = ir::lower_key_backup_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_key_backup_plan(&plan, sql)
            });
        }
        // T-SQL CLR assembly (CREATE/ALTER ASSEMBLY). Top-level
        // `StatementFacts.mssql_assembly`. Verb + permission set +
        // filesystem-source flag are the recognition primitives; the UNSAFE /
        // EXTERNAL_ACCESS verdict is a YAML rule. Drives MSSQL-CLR-ASSEMBLY-UNSAFE
        // / MSSQL-CLR-ASSEMBLY-EXTERNAL-ACCESS / INFO-MSSQL-CLR-ASSEMBLY.
        DdlFamily::MssqlAssembly(s) => {
            let plan = ir::lower_assembly_to_plan(s);
            push_facts(out, || {
                facts::extract::derive_facts_from_assembly_plan(&plan, sql)
            });
        }
        // T-SQL module signing (ADD [COUNTER] SIGNATURE). Top-level
        // `StatementFacts.mssql_add_signature`. Counter + signer kind +
        // inline-password presence are the recognition primitives; the
        // privilege-delegation / credential verdict is a YAML rule. Drives
        // MSSQL-MODULE-SIGNATURE-ADDED / MSSQL-SIGNATURE-INLINE-PASSWORD.
        DdlFamily::MssqlAddSignature(s) => {
            let plan = ir::lower_add_signature_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_add_signature_plan(&plan, sql)
            });
        }
        // T-SQL Service Master Key rotation (ALTER SERVICE MASTER KEY). Top-level
        // `StatementFacts.mssql_service_master_key`. Operation + force +
        // inline-password presence are the recognition primitives; the re-key /
        // data-loss / credential verdicts are YAML rules. Drives
        // MSSQL-SERVICE-MASTER-KEY-REGENERATE / -FORCE-REGENERATE /
        // -INLINE-PASSWORD / INFO-MSSQL-SERVICE-MASTER-KEY.
        DdlFamily::MssqlAlterServiceMasterKey(s) => {
            let plan = ir::lower_service_master_key_to_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_service_master_key_plan(&plan, sql)
            });
        }
        // PostgreSQL ALTER DEFAULT PRIVILEGES (default-grant policy on future
        // objects). Top-level `StatementFacts.pg_default_privileges`. Action +
        // object class + privileges + grantees + role/schema scope are the
        // recognition primitives; the default-to-PUBLIC / global-scope verdicts
        // are YAML rules. Drives PG-DEFAULT-PRIV-* / INFO-PG-DEFAULT-PRIVILEGES.
        DdlFamily::PgAlterDefaultPrivileges(s) => {
            let plan = ir::lower_pg_default_privileges_to_plan(s);
            push_facts(out, || {
                facts::extract::derive_facts_from_pg_default_privileges_plan(&plan, sql)
            });
        }
        // T-SQL RESTORE (data-protection utility — target Database/Log +
        // source Disk/Url/Tape). Top-level `StatementFacts.mssql_restore`
        // (parallel to `mssql_backup`) since RESTORE is not DDL. Drives
        // MSSQL-RESTORE-FROM-URL / MSSQL-RESTORE-REPLACE / INFO-MSSQL-RESTORE.
        DdlFamily::MssqlRestore(s) => {
            let plan = ir::lower_restore_db_to_plan(s, sql);
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_from_restore_plan(&plan, sql);
                facts.ddl =
                    command_plan(stmt, sql, placeholders, function_catalog, query, reasoning).map(
                        |plan| {
                            Box::new(facts::extract::ddl_of_plan(
                                &plan,
                                facts::ObjectKind::Database,
                            ))
                        },
                    );
                facts
            });
        }
        // PG COPY (data-movement utility — direction FROM/TO + target
        // File/Program/Stdin/Stdout). Sits at the top level of
        // `StatementFacts` (parallel to `use_stmt`) since COPY is not
        // DDL. Drives PG-COPY-FROM / PG-COPY-TO / PG-COPY-PROGRAM.
        DdlFamily::PgCopy(s) => {
            let plan = ir::lower_pg_copy_to_pg_copy_plan(s, sql);
            push_facts(out, || {
                facts::extract::derive_facts_from_pg_copy_plan(&plan, sql)
            });
        }
        // BigQuery DDL (EXPORT DATA / LOAD DATA / ASSERT / MODEL /
        // SNAPSHOT TABLE / SEARCH INDEX / VECTOR INDEX). Same filter
        // pattern as the PG and MSSQL blocks: narrow
        // [`facts::extract::BqDdlKind`] enum picks the variant from the
        // AST, [`crate::ir::lower_ddl_stmt`] produces a generic
        // [`crate::ir::DdlPlan`], and
        // [`facts::extract::derive_facts_from_bq_ddl_plan`] projects to
        // public `StatementFacts` exhaustively.
        DdlFamily::Bq(kind) => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                push_facts(out, || {
                    let mut facts = facts::extract::derive_facts_from_bq_ddl_plan(&plan, kind, sql);
                    // The query an export writes out, or a model is trained on.
                    let held = if let ast::AstStmt::BqExportData(export) = stmt {
                        Some(&*export.query)
                    } else if let ast::AstStmt::BqCreateModel(model) = stmt {
                        model.query.as_deref()
                    } else {
                        None
                    };
                    if let Some(held) = held.filter(|_| ddl_alone) {
                        facts.query = held_query_facts(held, query);
                    }
                    facts
                });
            }
        }
        // MSSQL DDL (T-SQL Bulk Insert / External Model / Login / User /
        // SET option). The DdlPlan covers many statement kinds; we filter
        // to the MSSQL family here via the narrow
        // [`facts::extract::MssqlDdlKind`] enum so the downstream
        // projection avoids a `_ =>` catch-all on the wide public
        // `StatementKind` taxonomy.
        DdlFamily::Mssql(kind) => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                push_facts(out, || {
                    facts::extract::derive_facts_from_mssql_ddl_plan(&plan, kind, sql)
                });
            }
        }
        // CREATE / ALTER / DROP { USER | ROLE | LOGIN } —
        // dialect-neutral principal substrate. A T-SQL login or a user made
        // from one is the `Mssql` family's, so the `kind:
        // mssql_create_login` / `mssql_create_user` YAML predicates keep
        // firing. The neutral path projects the
        // `principal_options` typed bag (kind + password_literal +
        // mysql_host) under `ddl.principal.*`.
        DdlFamily::Principal => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                push_facts(out, || {
                    facts::extract::derive_facts_from_principal_plan(&plan, sql)
                });
            }
        }
        // `COMMENT ON <target-kind> <name>` — cross-dialect metadata
        // statement. Drives INFO-COMMENT-CHG (predicates `kind: comment`)
        // and the Databricks Unity Catalog target-specific variants
        // INFO-DBX-CAT/VOL/CONN-COMMENT-CHG (predicate
        // `comment.target_kind: catalog | volume | connection`).
        DdlFamily::CommentOn(c) => {
            push_facts(out, || facts::extract::derive_facts_from_comment_on(c, sql));
        }
        // SHOW <objects> — metadata introspection. Lowers to a generic
        // DDL plan carrying the typed `show` recognition sibling; the
        // facts projection exposes it under `ddl.show.*`.
        DdlFamily::Show => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                extend_facts(out, || facts::extract::derive_facts_from_show_plan(&plan));
            }
        }
        DdlFamily::ExecuteImmediate(span) => {
            let calls = statement_calls_at(stmt, ddl, dynamic_sql);
            let (runs, _) = split_calls(calls.as_deref());
            for call_ir in runs {
                let call = facts::extract::project_dynamic_sql_call(call_ir);
                push_facts(out, || {
                    facts::extract::derive_facts_dynamic_sql_stmt(
                        facts::StatementKind::ExecuteImmediate,
                        *span,
                        call,
                    )
                });
            }
        }
        DdlFamily::ExecuteImmediateFrom(e) => {
            // Snowflake `EXECUTE IMMEDIATE FROM <stage_file>` — executes SQL
            // loaded from a stage file (external/file-based code execution).
            // Distinct surface from inline `EXECUTE IMMEDIATE <expr>`: the
            // recognition primitive is the file location + whether it runs,
            // not an injected string shape.
            let eif_ir = ir::dynamic_sql::lower_execute_immediate_from(e, sql);
            let eif_facts = facts::extract::project_execute_immediate_from(&eif_ir);
            push_facts(out, || {
                facts::extract::derive_facts_execute_immediate_from(e.span, eif_facts)
            });
        }
        DdlFamily::PgPrepare(p) => {
            let calls = statement_calls_at(stmt, ddl, dynamic_sql);
            let (runs, _) = split_calls(calls.as_deref());
            // Top-level `PREPARE`. PG form (`PREPARE … AS <stmt>`)
            // carries a parsed body and is not itself a dynamic-SQL
            // surface (the AS branch executes a known statement). MySQL
            // form (`PREPARE … FROM <expr>`) IS a dynamic-SQL surface
            // — classify the FROM expression's shape and attach.
            push_facts(out, || {
                let mut facts = match runs.first() {
                    Some(c) => facts::extract::derive_facts_dynamic_sql_stmt(
                        facts::StatementKind::PgPrepare,
                        p.span,
                        facts::extract::project_dynamic_sql_call(c),
                    ),
                    None => facts::extract::derive_facts_stmt_kind_only(
                        facts::StatementKind::PgPrepare,
                        p.span,
                    ),
                };
                // The prepared statement it names.
                let plan =
                    command_plan(stmt, sql, placeholders, function_catalog, query, reasoning);
                facts.ddl = facts::extract::derive_facts_from_command(
                    facts::extract::CommandKind::Prepare,
                    p.span,
                    plan.as_ref(),
                    sql,
                )
                .ddl;
                facts
            });
        }
        // T-SQL impersonation statements — `EXECUTE AS LOGIN/USER = …`
        // and `REVERT`. Typed facts drive the MSSQL-EXECAS-* rules.
        DdlFamily::MssqlExecuteAs(e) => {
            let raw = sql
                .get(e.principal_span.start as usize..e.principal_span.end as usize)
                .unwrap_or("");
            // A string literal's value; a bare @variable as written.
            let inner = ir::span_extract::literal_value_or_text(raw);
            let impersonation = facts::ddl::ImpersonationFacts {
                principal_kind: impersonation_principal_kind(e.principal_kind),
                principal: facts::identity::IdentName::written_as(
                    inner,
                    e.principal_span,
                    crate::dialect::NameKind::Principal,
                ),
                no_revert: e.no_revert,
            };
            push_facts(out, || {
                facts::extract::derive_facts_mssql_impersonation(
                    facts::StatementKind::MssqlExecuteAs,
                    e.span,
                    Some(impersonation),
                )
            });
        }
        DdlFamily::MssqlRevert(span) => {
            push_facts(out, || {
                facts::extract::derive_facts_mssql_impersonation(
                    facts::StatementKind::MssqlRevert,
                    *span,
                    None,
                )
            });
        }
        // T-SQL `SETUSER ['username']` — the legacy, database-scoped equivalent
        // of `EXECUTE AS USER`. Reuses the shared `ImpersonationFacts` carrier
        // (principal kind is always User); a bare `SETUSER` is the revert form
        // (no principal). Drives MSSQL-SETUSER-IMPERSONATION / INFO-MSSQL-SETUSER.
        DdlFamily::MssqlSetuser(s) => {
            let impersonation = s.principal_span.map(|p| {
                let raw = sql.get(p.start as usize..p.end as usize).unwrap_or("");
                let inner = ir::span_extract::literal_value_or_text(raw);
                facts::ddl::ImpersonationFacts {
                    principal_kind: facts::ddl::ImpersonationPrincipalKind::User,
                    principal: facts::identity::IdentName::written_as(
                        inner,
                        p,
                        crate::dialect::NameKind::Principal,
                    ),
                    no_revert: false,
                }
            });
            push_facts(out, || {
                facts::extract::derive_facts_mssql_impersonation(
                    facts::StatementKind::MssqlSetuser,
                    s.span,
                    impersonation,
                )
            });
        }
        DdlFamily::MssqlAuditDdl(a) => {
            let kind = match a.action {
                ast::types::AstMssqlAuditAction::Create => facts::StatementKind::MssqlCreateAudit,
                ast::types::AstMssqlAuditAction::Alter => facts::StatementKind::MssqlAlterAudit,
                ast::types::AstMssqlAuditAction::Drop => facts::StatementKind::MssqlDropAudit,
            };
            let name = sql
                .get(a.name_span.start as usize..a.name_span.end as usize)
                .unwrap_or("");
            let audit = facts::ddl::AuditFacts {
                scope: match a.scope {
                    ast::types::AstMssqlAuditScope::ServerAudit => {
                        facts::ddl::AuditScope::ServerAudit
                    }
                    ast::types::AstMssqlAuditScope::ServerAuditSpecification => {
                        facts::ddl::AuditScope::ServerAuditSpecification
                    }
                    ast::types::AstMssqlAuditScope::DatabaseAuditSpecification => {
                        facts::ddl::AuditScope::DatabaseAuditSpecification
                    }
                },
                name: facts::identity::IdentName::plain_as(
                    name,
                    crate::dialect::NameKind::Relation,
                ),
                state: a.state.map(|s| match s {
                    ast::types::AstMssqlAuditState::On => facts::ddl::DatabaseSwitchValue::On,
                    ast::types::AstMssqlAuditState::Off => facts::ddl::DatabaseSwitchValue::Off,
                }),
            };
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_mssql_audit(kind, a.span, audit);
                facts.ddl =
                    command_plan(stmt, sql, placeholders, function_catalog, query, reasoning).map(
                        |plan| {
                            Box::new(facts::extract::ddl_of_plan(
                                &plan,
                                facts::ObjectKind::Generic,
                            ))
                        },
                    );
                facts
            });
        }
        DdlFamily::MssqlEventDdl(e) => {
            let kind = match e.kind {
                ast::types::AstMssqlEventDdlKind::CreateSession => {
                    facts::StatementKind::MssqlCreateEventSession
                }
                ast::types::AstMssqlEventDdlKind::AlterSession => {
                    facts::StatementKind::MssqlAlterEventSession
                }
                ast::types::AstMssqlEventDdlKind::CreateNotification => {
                    facts::StatementKind::MssqlCreateEventNotification
                }
            };
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_stmt_kind_only(kind, e.span);
                facts.ddl =
                    command_plan(stmt, sql, placeholders, function_catalog, query, reasoning).map(
                        |plan| {
                            Box::new(facts::extract::ddl_of_plan(
                                &plan,
                                facts::ObjectKind::Generic,
                            ))
                        },
                    );
                facts
            });
        }
        DdlFamily::MssqlSecurityObjectDdl(s) => {
            let kind = match s.action {
                ast::types::AstMssqlAuditAction::Create => {
                    facts::StatementKind::MssqlCreateSecurityObject
                }
                ast::types::AstMssqlAuditAction::Alter => {
                    facts::StatementKind::MssqlAlterSecurityObject
                }
                ast::types::AstMssqlAuditAction::Drop => {
                    facts::StatementKind::MssqlDropSecurityObject
                }
            };
            let slice = |sp: lexer::token::Span| {
                sql.get(sp.start as usize..sp.end as usize)
                    .unwrap_or("")
                    .to_string()
            };
            let security_object = facts::ddl::SecurityObjectFacts {
                kind: match s.object {
                    ast::types::AstMssqlSecurityObjectKind::MasterKey => {
                        facts::ddl::SecurityObjectKind::MasterKey
                    }
                    ast::types::AstMssqlSecurityObjectKind::DatabaseEncryptionKey => {
                        facts::ddl::SecurityObjectKind::DatabaseEncryptionKey
                    }
                    ast::types::AstMssqlSecurityObjectKind::SymmetricKey => {
                        facts::ddl::SecurityObjectKind::SymmetricKey
                    }
                    ast::types::AstMssqlSecurityObjectKind::AsymmetricKey => {
                        facts::ddl::SecurityObjectKind::AsymmetricKey
                    }
                    ast::types::AstMssqlSecurityObjectKind::Certificate => {
                        facts::ddl::SecurityObjectKind::Certificate
                    }
                    ast::types::AstMssqlSecurityObjectKind::Credential => {
                        facts::ddl::SecurityObjectKind::Credential
                    }
                },
                name: s.name_span.map(|sp| {
                    facts::identity::IdentName::written_as(
                        slice(sp),
                        sp,
                        crate::dialect::NameKind::Relation,
                    )
                }),
                database_scoped: s.database_scoped,
                password_literal: s.password_literal.map(slice),
                secret_literal: s.secret_literal.map(slice),
            };
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_mssql_security_object(
                    kind,
                    s.span,
                    security_object,
                );
                facts.ddl =
                    command_plan(stmt, sql, placeholders, function_catalog, query, reasoning).map(
                        |plan| {
                            Box::new(facts::extract::ddl_of_plan(
                                &plan,
                                facts::ObjectKind::Generic,
                            ))
                        },
                    );
                facts
            });
        }
        DdlFamily::MssqlExec(e) => {
            let calls = statement_calls_at(stmt, ddl, dynamic_sql);
            // `EXEC @p` is a call of each procedure the variable may name,
            // each with facts of its own.
            for (held, calls) in each_procedure(calls.as_deref()) {
                let (runs, reached_calls) = split_calls(calls);
                // Distinguish dynamic-SQL surfaces (`EXEC(@sql)` and
                // `EXEC sp_executesql ...`) from ordinary stored-procedure
                // calls (`EXEC proc_name args`). Also capture the typed
                // `mssql_exec` facts (lowercased procedure_name + args_text)
                // so rules like MSSQL-XP-CMDSHELL can predicate on the
                // specific procedure being invoked.
                // Base name part only (`xp_cmdshell` in `master.dbo.xp_cmdshell`),
                // quote-stripped via the central normalizer, then lowercased per
                // the facts contract — qualified and bracket-quoted invocations
                // must match the same rule predicate.
                let written_name = || {
                    e.called_base_name_span().map(|s| {
                        crate::dialect::normalize_identifier_as(
                            sql.get(s.start as usize..s.end as usize).unwrap_or(""),
                            crate::dialect::NameKind::Routine,
                        )
                        .to_ascii_lowercase()
                    })
                };
                let procedure_name_lower = match held {
                    Some(parts) => parts.last().map(|name| name.as_str().to_ascii_lowercase()),
                    None => written_name(),
                };
                let args_text_lower = e.args_span.map(|s| {
                    facts::identity::WrittenText::at(
                        sql.get(s.start as usize..s.end as usize)
                            .unwrap_or("")
                            .to_ascii_lowercase(),
                        s,
                    )
                });
                // Text not read has no typed argument.
                let args = e.args.as_deref().unwrap_or_default();
                // `EXEC (…) AS { LOGIN | USER } = '…'`: the text runs as that
                // principal, an impersonation as `EXECUTE AS` is.
                let impersonation = e.run_as.map(|run_as| {
                    let raw = ir::utils::slice_span(sql, run_as.principal_span).unwrap_or("");
                    facts::ddl::ImpersonationFacts {
                        principal_kind: impersonation_principal_kind(run_as.principal_kind),
                        principal: facts::identity::IdentName::written_as(
                            ir::span_extract::literal_value_or_text(raw),
                            run_as.principal_span,
                            crate::dialect::NameKind::Principal,
                        ),
                        no_revert: false,
                    }
                });
                let routine = match held {
                    Some(parts) => documented_routine_named(parts),
                    None => documented_routine(sql, e.called_name_span()),
                };
                let command_passwords = ddl.fold.command_passwords();
                let mssql_exec_facts = Some(facts::ddl::MssqlExecFacts {
                    procedure_name: procedure_name_lower.clone(),
                    args_text: args_text_lower,
                    args: facts::extract::project_call_arguments(
                        args,
                        sql,
                        routine,
                        command_passwords,
                    ),
                });
                // An `EXEC` of a procedure names it as a `CALL` does, with its
                // arguments; `EXEC (@sql)` calls none.
                let procedure = e.called_name_span().map(|_| {
                    let plan =
                        command_plan(stmt, sql, placeholders, function_catalog, query, reasoning);
                    let mut ddl = facts::extract::derive_facts_from_command(
                        facts::extract::CommandKind::MssqlExec,
                        e.span,
                        plan.as_ref(),
                        sql,
                    )
                    .ddl;
                    // `EXEC sp_rename` of a table renames it as `RENAME TABLE` does,
                    // of a column as `ALTER TABLE … RENAME COLUMN` does.
                    let renames = procedure_rename(e, sql).and_then(|rename| match rename {
                        ProcedureRename::Table { from, to } => Some(facts::ddl::TableFacts {
                            renamed: true,
                            renames: vec![facts::ddl::TableRenamePair {
                                from: facts::extract::ddl_target_name(&from),
                                to: facts::extract::ddl_target_name(&to),
                            }],
                            ..facts::ddl::TableFacts::default()
                        }),
                        ProcedureRename::Column { table, from, to } => {
                            let name = |name: String| {
                                facts::identity::IdentName::of_as(
                                    name,
                                    facts::identity::TextOrigin::NameIn(e.span),
                                    crate::dialect::NameKind::Column,
                                )
                            };
                            Some(facts::ddl::TableFacts {
                                renamed_columns: vec![facts::ddl::ColumnRenamePair {
                                    from: name(from),
                                    to: name(to),
                                    table: Some(facts::extract::ddl_target_name(&table)),
                                }],
                                ..facts::ddl::TableFacts::default()
                            })
                        }
                        ProcedureRename::Unread { .. } => None,
                    });
                    if let (Some(ddl), Some(renames)) = (ddl.as_mut(), renames) {
                        ddl.table = Some(renames);
                    }
                    let call = facts::ddl::CallFacts {
                        arguments: facts::extract::project_call_arguments(
                            args,
                            sql,
                            routine,
                            command_passwords,
                        ),
                    };
                    (ddl, call)
                });
                let named = |mut facts: facts::StatementFacts| {
                    if let Some((ddl, call)) = &procedure {
                        facts.ddl = ddl.clone();
                        facts.call = Some(call.clone());
                    }
                    facts.impersonation = impersonation.clone();
                    facts
                };

                // `EXEC (…)` and `EXEC sp_executesql …` run SQL text; any other
                // `EXEC` calls a procedure.
                for call_ir in runs {
                    push_facts(out, || {
                        let call = facts::extract::project_dynamic_sql_call(call_ir);
                        let mut facts = facts::extract::derive_facts_dynamic_sql_stmt(
                            facts::StatementKind::MssqlExec,
                            e.span,
                            call,
                        );
                        facts.mssql_exec = mssql_exec_facts.clone();
                        named(facts)
                    });
                }
                if runs.is_empty() {
                    // Ordinary EXEC <proc_name> — no dynamic SQL at the
                    // call itself, but the callee's body may pass an
                    // argument on to a sink. Emit one row per sink it
                    // reaches, each carrying its provenance chain. Always
                    // also surface `mssql_exec` facts so procedure-name-keyed
                    // rules (xp_cmdshell, …) fire.
                    for call_ir in reached_calls {
                        push_facts(out, || {
                            let call = facts::extract::project_dynamic_sql_call(call_ir);
                            let mut facts = facts::extract::derive_facts_dynamic_sql_stmt(
                                facts::StatementKind::MssqlExec,
                                e.span,
                                call,
                            );
                            facts.mssql_exec = mssql_exec_facts.clone();
                            named(facts)
                        });
                    }
                    push_facts(out, || {
                        let mut facts = facts::extract::derive_facts_stmt_kind_only(
                            facts::StatementKind::MssqlExec,
                            e.span,
                        );
                        facts.mssql_exec = mssql_exec_facts;
                        named(facts)
                    });
                }
            }
        }
        DdlFamily::Call(span, name, args) => {
            // A call is one record whether or not the reasoning provider
            // reports a sink its callee reaches.
            let calls = statement_calls_at(stmt, ddl, dynamic_sql);
            let (_, reached_calls) = split_calls(calls.as_deref());
            for call_ir in reached_calls {
                push_facts(out, || {
                    let call = facts::extract::project_dynamic_sql_call(call_ir);
                    facts::extract::derive_facts_dynamic_sql_stmt(
                        facts::StatementKind::Call,
                        *span,
                        call,
                    )
                });
            }
            let plan = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning);
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_from_command(
                    facts::extract::CommandKind::Call,
                    stmt.span(),
                    plan.as_ref(),
                    sql,
                );
                facts.call = Some(facts::ddl::CallFacts {
                    arguments: facts::extract::project_call_arguments(
                        args,
                        sql,
                        documented_routine(sql, Some(*name)),
                        ddl.fold.command_passwords(),
                    ),
                });
                facts
            });
        }
        // The variables a DECLARE makes.
        DdlFamily::Declare(variables) => {
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_stmt_kind_only(
                    facts::StatementKind::Declare,
                    stmt.span(),
                );
                facts.declare = Some(facts::extract::project_declare(variables, sql));
                facts
            });
        }
        // The cursor a cursor declaration declares; its query's facts are
        // the query reading's.
        DdlFamily::Cursor(plan) => {
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_stmt_kind_only(
                    facts::StatementKind::DeclareCursor,
                    stmt.span(),
                );
                facts.declare = Some(facts::extract::project_cursor(&plan, sql));
                facts
            });
        }
        DdlFamily::DeclareTable(name, table) => {
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_stmt_kind_only(
                    facts::StatementKind::DeclareTable,
                    stmt.span(),
                );
                facts.declare = Some(facts::extract::project_declare_table(
                    name.span, *table, sql,
                ));
                facts
            });
        }
        DdlFamily::Stub(Stub::KindOnly(kind, span)) => {
            push_facts(out, || {
                facts::extract::derive_facts_stmt_kind_only(kind, span)
            });
        }
        DdlFamily::Stub(Stub::Command(kind)) => {
            let plan = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning);
            push_facts(out, || {
                let mut facts = facts::extract::derive_facts_from_command(
                    kind,
                    stmt.span(),
                    plan.as_ref(),
                    sql,
                );
                if let Some(ddl) = facts.ddl.as_mut() {
                    ddl.resources = facts::extract::command_resources(stmt, sql);
                }
                facts.locations = facts::extract::command_locations(stmt, sql);
                facts
            });
        }
        // A grantee of unstated kind is the principal the script creates
        // of its name before the statement, where it shows one; a
        // permission written with no `ON`, and MySQL's `ON *`, is on the
        // database the script's `USE` names: the session's schema where
        // the dialect's database is the schema. With a catalog, the
        // reasoning provider answers what the grant reaches.
        DdlFamily::Privilege(mut plan) => {
            let at = stmt.span().start;
            plan.settle_grantees(|name, namespace| {
                fold.created_principal_at(sql, name, at, namespace)
            });
            let session = fold.session_context_at(at);
            plan.settle_current_database(match query.meaning.database_level {
                crate::dialect::DatabaseLevel::Schema => session.schema.as_deref(),
                crate::dialect::DatabaseLevel::AboveSchema
                | crate::dialect::DatabaseLevel::NotStated => session.db.as_deref(),
            });
            push_facts(out, || {
                privilege_plan_facts(&plan, sql, query.catalog, reasoning)
            })
        }
        // Each handler but those in an exception handler, a loop's query or
        // an `INSERT … EXEC`.
        DdlFamily::Handler(h) => {
            if ddl.handlers.contains(&h.node_id) {
                let plan = ir::lower_declare_handler_to_handler_plan(h, sql);
                push_facts(out, || {
                    facts::extract::derive_facts_from_handler_plan(&plan, sql)
                });
            }
        }
        DdlFamily::AlterUser(u) => push_facts(out, || alter_user_facts(u, sql)),
        DdlFamily::AlterAccount(a) => extend_facts(out, || alter_account_facts(a, sql)),
        DdlFamily::Query | DdlFamily::Unparsed | DdlFamily::Unread => {}
    }
}

/// Whether a statement of `action` leaves its object no longer there.
fn takes_away(action: facts::ddl::DdlAction) -> bool {
    match action.effect() {
        facts::ddl::DdlEffect::TakesAway => true,
        facts::ddl::DdlEffect::Makes
        | facts::ddl::DdlEffect::Changes
        | facts::ddl::DdlEffect::PutsBack
        | facts::ddl::DdlEffect::Uses => false,
    }
}

/// Onto the record of `stmt` among `families` and `query`, what the functions
/// its expressions call run of their arguments.
pub(crate) fn attach_function_calls(
    stmt: &ast::AstStmt,
    ddl: &DdlReading<'_>,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
    families: &mut [facts::StatementFacts],
    query: &mut Option<facts::StatementFacts>,
) {
    let calls = function_calls_at(stmt, ddl, script_reasoning.dynamic_sql());
    if calls.is_empty() {
        return;
    }
    let Some(record) = families.first_mut().or(query.as_mut()) else {
        return;
    };
    record
        .dynamic_sql_calls
        .extend(calls.iter().map(facts::extract::project_dynamic_sql_call));
}

/// The facts of a function `plan`, the plan of `stmt`: the sinks a
/// function's body reaches in the routines it calls are its body's, as a
/// procedure's are.
fn function_facts(
    stmt: &ast::AstStmt,
    mut plan: ir::FunctionPlan,
    query: &QueryReading<'_>,
    nested_before: usize,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
) -> facts::StatementFacts {
    let routine = stmt.routine().zip(plan.create_body.as_mut());
    if let Some((routine, shape)) = routine {
        let block = routine.body.and_then(|body| body.stmt.as_deref());
        let block = ir::procedure_plan::parsed_body(block);
        for body in block.into_iter().chain(routine.statements) {
            shape
                .dynamic_sql_calls
                .extend(script_reasoning.inter_procedural_calls(body, routine.params));
        }
    }
    with_expressions(stmt, query, nested_before, |expressions| {
        facts::extract::derive_facts_from_function_plan(&plan, stmt.node_id(), expressions)
    })
}

/// The facts of a procedure `plan`, the plan of `stmt`, with the
/// inter-procedural calls its body makes in its dynamic-SQL calls, so the
/// DYNSQL family's `ddl.procedure.body.dynamic_sql_calls.exists` predicate
/// fires on multi-procedure laundering chains.
fn procedure_facts(
    stmt: &ast::AstStmt,
    mut plan: ir::ProcedurePlan,
    sql: &str,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
) -> facts::StatementFacts {
    let routine = stmt.routine().zip(plan.create_body.as_mut());
    if let Some((routine, shape)) = routine {
        for body in routine.body_statements() {
            shape
                .dynamic_sql_calls
                .extend(script_reasoning.inter_procedural_calls(body, routine.params));
        }
    }
    facts::extract::derive_facts_from_procedure_plan(&plan, sql)
}

/// The impersonation facts' kind of a principal T-SQL's `EXECUTE AS` or
/// `EXEC (…) AS` names.
fn impersonation_principal_kind(
    kind: ast::types::AstImpersonationPrincipalKind,
) -> facts::ddl::ImpersonationPrincipalKind {
    match kind {
        ast::types::AstImpersonationPrincipalKind::Login => {
            facts::ddl::ImpersonationPrincipalKind::Login
        }
        ast::types::AstImpersonationPrincipalKind::User => {
            facts::ddl::ImpersonationPrincipalKind::User
        }
    }
}

/// The facts of a privilege `plan`, read from the script `sql`. With a
/// `catalog`, the reasoning provider answers what the grant reaches.
pub(crate) fn privilege_plan_facts(
    plan: &ir::privilege_plan::PrivilegePlan,
    sql: &str,
    catalog: Option<&crate::catalog::CatalogIndex>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> facts::StatementFacts {
    match catalog {
        Some(_) => {
            facts::extract::derive_facts_from_privilege_plan_with_reasoning(plan, sql, reasoning)
        }
        None => facts::extract::derive_facts_from_privilege_plan(plan, sql),
    }
}

/// The policies an `ALTER USER` attaches or detaches.
pub(crate) fn alter_user_facts(
    alter: &ast::types::AstAlterUser,
    sql: &str,
) -> facts::StatementFacts {
    facts::extract::derive_facts_from_policy_attachment_plan(
        &ir::PolicyAttachmentPlan::from_alter_user(alter),
        sql,
    )
}

/// An `ALTER ACCOUNT` that attaches a policy, else one that sets or unsets
/// an account parameter; none for another.
pub(crate) fn alter_account_facts(
    alter: &ast::types::AstAlterAccount,
    sql: &str,
) -> Option<facts::StatementFacts> {
    match ir::PolicyAttachmentPlan::from_alter_account(alter) {
        Some(plan) => Some(facts::extract::derive_facts_from_policy_attachment_plan(
            &plan, sql,
        )),
        None => ir::lower_alter_account_params_to_plan(alter, sql)
            .map(|plan| facts::extract::derive_facts_from_account_plan(&plan, sql)),
    }
}

/// The DDL plan of `stmt`, a statement of the script `sql`, lowered with no
/// session state.
fn command_plan(
    stmt: &ast::AstStmt,
    sql: &str,
    placeholders: &[lexer::token::Span],
    function_catalog: &ir::FunctionCatalog,
    query: &QueryReading<'_>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Option<ir::DdlPlan> {
    let session = ir::types::SessionContext::default();
    let inputs = ir::IrLowerInputs {
        source: sql,
        placeholder_spans: placeholders,
        holes: query.holes,
        strict: ir::StrictMode::Permissive,
        func_catalog: function_catalog,
        session: &session,
        meaning: query.meaning,
        catalog: None,
        model_catalog: None,
        reasoning,
        flatten_body_into: None,
    };
    ir::lower_ddl_stmt(stmt, &inputs)
}

/// Whether `column` holds no NULL without `NOT NULL` written, as `implied`
/// states it of the dialect.
fn implied_not_null(
    implied: crate::dialect::ImpliedNotNull,
    column: &ir::table_plan::TableColumnIr,
) -> bool {
    use crate::dialect::ImpliedNotNull as I;
    match implied {
        I::KeyAndIdentity => column.primary_key || column.identity,
        I::Key => column.primary_key,
        I::NoColumn | I::NotStated => false,
    }
}

/// `options` of a drop as what the drop does to the objects that depend on
/// what it drops, `dependents` as the dialect states it: `cascade` set where
/// they are dropped with it; both cleared where the dialect reads neither
/// keyword. A table's drop takes the dialect's default; a view's only its
/// keywords.
fn drop_effect(
    options: &mut facts::DdlOptions,
    dependents: crate::dialect::DropTableDependents,
    table: bool,
) {
    use crate::dialect::DropTableDependents as D;
    match dependents {
        D::DroppedUnlessRestrict if table && !options.restrict => options.cascade = true,
        D::RestrictedUnlessCascade if table && !options.cascade => options.restrict = true,
        D::KeywordsIgnored => {
            options.cascade = false;
            options.restrict = false;
        }
        D::DroppedUnlessRestrict | D::RestrictedUnlessCascade | D::AsWritten | D::NotStated => {}
    }
}

/// What the DDL families read the statements of a script with.
pub(crate) struct DdlReading<'a> {
    pub(super) sql: &'a str,
    /// The placeholder spans `sql` was parsed with.
    placeholders: &'a [lexer::token::Span],
    pub(super) fold: &'a dyn ScriptFold,
    /// The script's function catalogs, in the dialect it was parsed in.
    functions: &'a ir::ScriptFunctions,
    reasoning: &'a dyn facts::reasoning::Reasoning,
    /// What reads the query a statement holds, as the query family reads
    /// a statement where the query starts.
    query: &'a QueryReading<'a>,
    /// The `DECLARE … HANDLER` statements read as handlers: every one but
    /// those in an exception handler, a loop's query or an `INSERT … EXEC`.
    handlers: std::collections::HashSet<ast::NodeId>,
    /// The dynamic-SQL calls each statement in a procedure, function or
    /// trigger body makes, by the statement's span: its arguments read as
    /// that body assigns its variables, as the routine's own facts read them.
    pub(super) routine_calls: std::collections::HashMap<(u32, u32), BodyCalls>,
}

impl<'a> DdlReading<'a> {
    pub(crate) fn new(
        script: &ast::AstScript,
        sql: &'a str,
        placeholders: &'a [lexer::token::Span],
        fold: &'a dyn ScriptFold,
        functions: &'a ir::ScriptFunctions,
        reasoning: &'a dyn facts::reasoning::Reasoning,
        query: &'a QueryReading<'a>,
        script_reasoning: &dyn facts::reasoning::ScriptReasoning,
    ) -> Self {
        let mut handlers = Vec::new();
        for stmt in &script.stmts {
            collect_declare_handlers(stmt, &mut handlers);
        }
        DdlReading {
            sql,
            placeholders,
            fold,
            functions,
            reasoning,
            query,
            handlers: handlers.into_iter().map(|h| h.node_id).collect(),
            routine_calls: routine_calls(script, sql, fold, script_reasoning),
        }
    }
}
