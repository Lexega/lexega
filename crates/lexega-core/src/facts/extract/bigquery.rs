// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of BigQuery statements: `EXPORT DATA`, `LOAD DATA`, `ASSERT`, models.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{DdlAction, DdlFacts, DdlOptions, SettingValueKind};
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::facts::url::cloud_scheme_of;

// ---------------------------------------------------------------------------
// BigQuery DDL projection (EXPORT DATA / LOAD DATA / ASSERT / MODEL /
// SNAPSHOT TABLE / SEARCH INDEX / VECTOR INDEX).
// ---------------------------------------------------------------------------

/// Narrow closed enum naming the BigQuery DDL statement kinds that
/// [`derive_facts_from_bq_ddl_plan`] dispatches on. Same pattern as
/// [`MssqlDdlKind`] / [`DdlPlanKind`] — authoring this as a separate enum
/// (rather than matching the wide [`StatementKind`] taxonomy) lets the
/// projection enumerate every supported kind without a `_ =>` catch-all
/// on a domain enum.
///
/// Callers ([`crate::Engine::analyze_ddl_facts`]) resolve the variant
/// from the originating `AstStmt` and pass it explicitly; the
/// projection then maps to the public `StatementKind` + `DdlAction`
/// exhaustively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BqDdlKind {
    /// `EXPORT DATA OPTIONS(uri=…) AS SELECT …` — query results to GCS/S3/Azure.
    ExportData,
    /// `LOAD DATA INTO target FROM FILES(…)` — analog of `COPY INTO <table>`.
    LoadData,
    /// `ASSERT expr [AS description]` — runtime data-quality check.
    Assert,
    /// `CREATE MODEL [IF NOT EXISTS] name [TRANSFORM(…)] [OPTIONS(…)]
    /// [AS query | REMOTE WITH CONNECTION …]` — BQML training / definition.
    CreateModel,
    /// `ALTER MODEL [IF EXISTS] name SET OPTIONS(…)`.
    AlterModel,
    /// `DROP MODEL [IF EXISTS] name`.
    DropModel,
    /// `EXPORT MODEL name OPTIONS(URI=…)` — BQML artifact export.
    ExportModel,
    /// `CREATE SNAPSHOT TABLE name CLONE source [FOR SYSTEM_TIME AS OF …]`.
    CreateSnapshotTable,
    /// `DROP SNAPSHOT TABLE name` — span-only AST (no per-element detail).
    DropSnapshotTable,
    /// `CREATE SEARCH INDEX name ON table(cols) [OPTIONS(…)]`.
    CreateSearchIndex,
    /// `DROP SEARCH INDEX name ON table`.
    DropSearchIndex,
    /// `CREATE VECTOR INDEX name ON table(col) [OPTIONS(…)]`.
    CreateVectorIndex,
    /// `ALTER VECTOR INDEX …` — span-only AST (no per-element detail).
    AlterVectorIndex,
    /// `DROP VECTOR INDEX name [ON table]`.
    DropVectorIndex,
    /// `CREATE [OR REPLACE] EXTERNAL TABLE …` — cross-dialect statement
    /// (BigQuery, Snowflake, Redshift, SQL Server, Databricks). Routed
    /// through `BqDdlKind`; `bq_options` holds its options and storage
    /// clauses, `None` where it writes none.
    CreateExternalTable,
    /// `CREATE EXTERNAL SCHEMA … FROM { DATA CATALOG | HIVE METASTORE | … }`
    /// (Redshift Spectrum / federated). Routes the IAM_ROLE arn + URI/DATABASE
    /// literals through the same `bq_options` literal harvest.
    CreateExternalSchema,
}

/// The kind of an `ASSERT` in the dialect in force: BigQuery's own
/// statement in BigQuery, the generic assertion in every other dialect.
pub(super) fn assert_statement_kind() -> StatementKind {
    use crate::ir::CatalogDialect as D;
    match D::from_dialect_name(crate::ir::normalize::dialect_in_force().name()) {
        D::BigQuery => StatementKind::BqAssert,
        D::Default
        | D::Snowflake
        | D::PostgreSql
        | D::Databricks
        | D::MySql
        | D::MsSql
        | D::Redshift => StatementKind::Assert,
    }
}

/// Build [`StatementFacts`] for a BigQuery DDL statement, routed by
/// the narrow [`BqDdlKind`] dispatch.
pub fn derive_facts_from_bq_ddl_plan(
    plan: &crate::ir::DdlPlan,
    kind: BqDdlKind,
    source: &str,
) -> StatementFacts {
    let stmt_kind = match kind {
        BqDdlKind::ExportData => StatementKind::BqExportData,
        BqDdlKind::LoadData => StatementKind::BqLoadData,
        BqDdlKind::Assert => assert_statement_kind(),
        BqDdlKind::CreateModel => StatementKind::BqCreateModel,
        BqDdlKind::AlterModel => StatementKind::BqAlterModel,
        BqDdlKind::DropModel => StatementKind::BqDropModel,
        BqDdlKind::ExportModel => StatementKind::BqExportModel,
        BqDdlKind::CreateSnapshotTable => StatementKind::BqCreateSnapshotTable,
        BqDdlKind::DropSnapshotTable => StatementKind::BqDropSnapshotTable,
        BqDdlKind::CreateSearchIndex => StatementKind::BqCreateSearchIndex,
        BqDdlKind::DropSearchIndex => StatementKind::BqDropSearchIndex,
        BqDdlKind::CreateVectorIndex => StatementKind::BqCreateVectorIndex,
        BqDdlKind::AlterVectorIndex => StatementKind::BqAlterVectorIndex,
        BqDdlKind::DropVectorIndex => StatementKind::BqDropVectorIndex,
        BqDdlKind::CreateExternalTable => StatementKind::CreateExternalTable,
        BqDdlKind::CreateExternalSchema => StatementKind::CreateExternalSchema,
    };
    let action = match kind {
        BqDdlKind::ExportData | BqDdlKind::LoadData | BqDdlKind::ExportModel => DdlAction::BulkLoad,
        BqDdlKind::Assert => DdlAction::ControlFlow,
        BqDdlKind::CreateModel
        | BqDdlKind::CreateSnapshotTable
        | BqDdlKind::CreateSearchIndex
        | BqDdlKind::CreateVectorIndex
        | BqDdlKind::CreateExternalTable
        | BqDdlKind::CreateExternalSchema => DdlAction::Create,
        BqDdlKind::AlterModel | BqDdlKind::AlterVectorIndex => DdlAction::Alter,
        BqDdlKind::DropModel
        | BqDdlKind::DropSnapshotTable
        | BqDdlKind::DropSearchIndex
        | BqDdlKind::DropVectorIndex => DdlAction::Drop,
    };
    // An external or snapshot table a statement creates is a table a later
    // statement reads; the other objects of the family keep the generic kind.
    let object_kind = match kind {
        BqDdlKind::CreateExternalTable => ObjectKind::ExternalTable,
        BqDdlKind::CreateSnapshotTable => ObjectKind::Table,
        BqDdlKind::ExportData
        | BqDdlKind::LoadData
        | BqDdlKind::Assert
        | BqDdlKind::CreateModel
        | BqDdlKind::AlterModel
        | BqDdlKind::DropModel
        | BqDdlKind::ExportModel
        | BqDdlKind::DropSnapshotTable
        | BqDdlKind::CreateSearchIndex
        | BqDdlKind::DropSearchIndex
        | BqDdlKind::CreateVectorIndex
        | BqDdlKind::AlterVectorIndex
        | BqDdlKind::DropVectorIndex
        | BqDdlKind::CreateExternalSchema => ObjectKind::Generic,
    };
    // A snapshot table keeps the parts the parser read, as written; any
    // other target the plan read from its text, folding one that names no
    // relation, so its name is read from the text again.
    let target = plan.target.as_ref().map(|t| {
        ObjectRef::new(
            object_kind,
            match kind {
                BqDdlKind::CreateSnapshotTable => TableRef::new(
                    IdentName::plain_as(t.name.clone(), crate::dialect::NameKind::Relation),
                    t.schema
                        .clone()
                        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                    t.db.clone()
                        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
                    crate::facts::identity::TextOrigin::Name(t.span),
                ),
                BqDdlKind::ExportData
                | BqDdlKind::LoadData
                | BqDdlKind::Assert
                | BqDdlKind::CreateModel
                | BqDdlKind::AlterModel
                | BqDdlKind::DropModel
                | BqDdlKind::ExportModel
                | BqDdlKind::DropSnapshotTable
                | BqDdlKind::CreateSearchIndex
                | BqDdlKind::DropSearchIndex
                | BqDdlKind::CreateVectorIndex
                | BqDdlKind::AlterVectorIndex
                | BqDdlKind::DropVectorIndex
                | BqDdlKind::CreateExternalTable
                | BqDdlKind::CreateExternalSchema => parse_table_ref(t.span, source),
            },
        )
    });
    let bq_assert = plan
        .bq_assert
        .as_ref()
        .map(|detail| crate::facts::ddl::BqAssertFacts {
            description: detail
                .description
                .as_ref()
                .map(|d| WrittenText::at(d.text.clone(), d.span)),
        });
    // BqAssert's predicate can carry subqueries (`(SELECT … FROM t) > 0`
    // / `EXISTS (SELECT … FROM t)` / etc.). The IR-side lowerer collected
    // the union of subquery `tables_read` onto
    // `IrBqAssertDetail::inner_reads_table`. Surface them as the assert
    // statement's `query.reads_table` so the metrics collector counts the
    // referenced tables and rule predicates over `query.reads_table` see
    // them. Empty `inner_reads_table` yields `query: None` so existing
    // BQ-* DDL rules predicating on `kind: bq_assert` stay unaffected.
    let bq_assert_query = plan.bq_assert.as_ref().and_then(|detail| {
        if detail.inner_reads_table.is_empty() {
            None
        } else {
            let reads_table: Vec<crate::facts::query::TableEvent> = detail
                .inner_reads_table
                .iter()
                .map(|t| crate::facts::query::TableEvent {
                    alias: None,
                    table: project_metadata_table_ref(t, t.span),
                    scope_id: crate::facts::identity::ScopeIdentity::OUTER,
                    source_span: t.span,
                    catalog_tags: Vec::new(),
                    row_count: None,
                    column_count: None,
                    access_kind: crate::facts::query::TableAccessKind::Read,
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
                })
                .collect();
            Some(crate::facts::query::QueryFacts {
                tables_used: tables_used(&reads_table, &[]),
                reads_table,
                ..crate::facts::query::QueryFacts::default()
            })
        }
    });
    let bq_create_model =
        plan.bq_create_model
            .as_ref()
            .map(|detail| crate::facts::ddl::BqCreateModelFacts {
                remote_connection: detail
                    .remote_connection
                    .as_ref()
                    .map(|r| WrittenText::name(r.connection_text.clone(), r.span)),
                body: detail.body.as_ref().map(project_ir_bq_query_body),
            });
    let bq_export_data =
        plan.bq_export_data
            .as_ref()
            .map(|detail| crate::facts::ddl::BqExportDataFacts {
                body: detail.body.as_ref().map(project_ir_bq_query_body),
            });
    let bq_options = plan.bq_options.as_ref().map(project_ir_bq_options);
    let ddl = DdlFacts {
        targets: Vec::new(),
        action,
        object_kind,
        target,
        options: DdlOptions {
            if_exists: plan.options.if_exists,
            copy_grants: plan.options.copy_grants,
            copy_tags: plan.options.copy_tags,
            copy_comments: plan.options.copy_comments,
            private: plan.options.private,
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
        bq_assert,
        bq_create_model,
        bq_export_data,
        bq_options,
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
        kind: stmt_kind,
        source_span: Some(plan.span),
        query: bq_assert_query,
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

/// IR → public projection for [`crate::ir::ddl_plan::IrBqQueryBody`].
/// Shared by the BqExportData and BqCreateModel projections. The IR
/// keeps a wrapper struct per filter clause to absorb future internal
/// additions; the public surface flattens to `Option<String>` because
/// rules today only predicate on clause existence / future content
/// patterns — no current rule discriminates on per-clause wrapper
/// fields, so the public stays narrower than the IR.
pub(super) fn project_ir_bq_query_body(
    ir: &crate::ir::ddl_plan::IrBqQueryBody,
) -> crate::facts::ddl::BqQueryBodyFacts {
    let project_clause =
        |c: &Option<crate::ir::ddl_plan::IrBqFilterClause>| -> Option<WrittenText> {
            c.as_ref()
                .map(|cc| WrittenText::at(cc.text.clone(), cc.span))
        };
    crate::facts::ddl::BqQueryBodyFacts {
        where_clause: project_clause(&ir.where_clause),
        having_clause: project_clause(&ir.having_clause),
        qualify_clause: project_clause(&ir.qualify_clause),
    }
}

/// IR → public projection for [`crate::ir::ddl_plan::IrBqOptionsDetail`].
/// Boundary curation: IR keeps raw key text; the public side normalizes via
/// [`IdentName`] (dialect-aware fold). Literal values are wrapped in
/// [`crate::facts::ddl::BqLiteralValue`] with a typed
/// [`crate::facts::ddl::CloudVendor`] classification when the literal's
/// URI scheme is recognized — the same canonical cloud-vendor taxonomy
/// derives from credential-mechanism variants.
pub(super) fn project_ir_bq_options(
    ir: &crate::ir::ddl_plan::IrBqOptionsDetail,
) -> crate::facts::ddl::BqOptionsFacts {
    crate::facts::ddl::BqOptionsFacts {
        options: ir
            .options
            .iter()
            .map(|p| {
                project_setting(
                    IdentName::plain_as(p.key_raw.clone(), crate::dialect::NameKind::Column),
                    Some(SettingValue {
                        text: p.value_literal.clone(),
                        span: p.value_span,
                        kind: Some(SettingValueKind::String),
                        hours: None,
                    }),
                    false,
                    Vec::new(),
                )
            })
            .collect(),
        all_literal_values: ir
            .all_literal_values
            .iter()
            .map(|v| crate::facts::ddl::BqLiteralValue {
                value: WrittenText::at(v.value.clone(), v.span),
                cloud_scheme: cloud_scheme_of(&v.value),
                url_password_literals: password_literals(&v.url_password_literals),
            })
            .collect(),
    }
}
