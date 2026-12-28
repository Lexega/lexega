// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of `CREATE TABLE` and `ALTER TABLE`, dynamic tables and table
//! maintenance: columns, constraints, governance, partitions, table options, and
//! a clone's source.

use super::*;
use crate::ast::{AstExpr, AstWritten};
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    BackupMode, CacheOptions, CloneShape, CreateTableKind, DdlAction, DdlFacts, DdlOptions,
    DistStyle, DynamicTableFacts, RepairMode, RepairOptions, SettingFacts, SortKeySpec,
    TableAlterAction, TableFacts, TableMaintenanceFacts, TableMaintenanceKind, TableRenamePair,
    VacuumOptions,
};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};
use crate::facts::url::UrlFacts;
use crate::ir::span_extract::literal_value_or_text;
use crate::ir::{
    DynamicTableAction, DynamicTablePlan, IrBackupMode, IrCloneShape, IrCreateTableKind,
    IrDistStyle, IrSortKeySpec, IrTableAlterAction, TableAction,
    TableMaintenanceKind as IrTableMaintenanceKind, TableMaintenancePlan, TablePlan,
};
use crate::lexer::token::Span;

// ---------------------------------------------------------------------------
// Dynamic-table projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`DynamicTablePlan`]. Catalog is not consulted — the typed plan
/// already carries the required structural data.
pub fn derive_facts_from_dynamic_table_plan(
    plan: &DynamicTablePlan,
    source: &str,
) -> StatementFacts {
    with_clone_origin(
        project_dynamic_table_statement(plan, source),
        plan.clone_origin.as_ref(),
        ObjectKind::DynamicTable,
        source,
    )
}

pub(super) fn project_dynamic_table_statement(
    plan: &DynamicTablePlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.action {
        DynamicTableAction::Create => StatementKind::CreateDynamicTable,
        DynamicTableAction::Alter => StatementKind::AlterDynamicTable,
        DynamicTableAction::Drop => StatementKind::DropDynamicTable,
    };
    let dynamic_table = DynamicTableFacts {
        query_unparseable: plan.query_unparseable,
        suspended: plan.alter_flags.suspended,
        resumed: plan.alter_flags.resumed,
        renamed: plan.alter_flags.renamed,
        swapped: plan.alter_flags.swapped,
        tag_set: plan.alter_flags.tag_set,
        tag_unset: plan.alter_flags.tag_unset,
        row_access_policy_added: plan.alter_flags.row_access_policy_added,
        row_access_policy_removed: plan.alter_flags.row_access_policy_removed,
        masking_policy_added: plan.alter_flags.masking_policy_added,
        masking_policy_removed: plan.alter_flags.masking_policy_removed,
        cluster_by: plan
            .cluster_by
            .iter()
            .chain(&plan.alter_flags.cluster_by)
            .map(|&span| written_span(span, source))
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            DynamicTableAction::Create => DdlAction::Create,
            DynamicTableAction::Alter => DdlAction::Alter,
            DynamicTableAction::Drop => DdlAction::Drop,
        },
        object_kind: ObjectKind::DynamicTable,
        target: plan.target.as_ref().map(|t| {
            ObjectRef::new(
                ObjectKind::DynamicTable,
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
            cascade: plan.options.cascade,
            restrict: plan.options.restrict,
            copy_grants: plan.options.copy_grants,
            ..DdlOptions::from_disposition(plan.options.disposition)
        },
        stage: None,
        storage_credential: None,
        dynamic_table: Some(dynamic_table),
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
        also_changes: [&plan.alter_flags.renamed_to, &plan.alter_flags.swapped_with]
            .into_iter()
            .flatten()
            .map(|t| {
                written_object_ref(
                    ObjectKind::DynamicTable,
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

// ---------------------------------------------------------------------------
// Table projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`TablePlan`]. Catalog is not consulted — the typed plan already
/// carries the required structural data.
pub fn derive_facts_from_table_plan(
    plan: &TablePlan,
    expressions: ExpressionReader<'_>,
) -> StatementFacts {
    let source = expressions.source;
    let mut facts = with_clone_origin(
        project_table_statement(plan, expressions),
        plan.clone_origin.as_ref(),
        ObjectKind::Table,
        source,
    );
    if let (Some(like), Some(ddl)) = (plan.like_source, facts.ddl.as_mut()) {
        ddl.options.like_source = Some(ObjectRef::new(
            ObjectKind::Table,
            parse_table_ref(like, source),
        ));
    }
    facts
}

/// Each file a routine's `IMPORTS` names, as a file it loads: a path is a
/// value.
pub(super) fn staged_imports(
    staged: &crate::ir::StagedCode,
) -> impl Iterator<Item = crate::facts::ddl::LoadedFileFacts> + '_ {
    staged
        .imports
        .iter()
        .map(|(uri, at)| crate::facts::ddl::LoadedFileFacts {
            kind: crate::facts::ddl::LoadedFileKind::Import,
            uri: WrittenText::at(uri.clone(), *at),
        })
}

/// A routine's `HANDLER`: the name of code that runs.
pub(super) fn staged_handler(staged: &crate::ir::StagedCode) -> Option<WrittenText> {
    staged
        .handler
        .as_ref()
        .map(|(handler, at)| WrittenText::name(handler.clone(), *at))
}

/// A routine's `PACKAGES`, each a package's name.
pub(super) fn staged_packages(staged: &crate::ir::StagedCode) -> Vec<WrittenText> {
    staged
        .packages
        .iter()
        .map(|(package, at)| WrittenText::name(package.clone(), *at))
        .collect()
}

/// The kind of a file a statement loads, as facts name it.
/// The files a Databricks `ADD { JAR | FILE | ARCHIVE }` statement `stmt`
/// loads; none for any other statement.
pub(crate) fn command_resources(
    stmt: &crate::ast::AstStmt,
    source: &str,
) -> Vec<crate::facts::ddl::LoadedFileFacts> {
    let command = match stmt.command() {
        Some(crate::ast::AstCommand::Databricks(command)) => command,
        Some(crate::ast::AstCommand::Refresh(_)) | None => return Vec::new(),
    };
    let crate::ast::AstDbxCommandKind::AddResource { kind, paths } = &command.kind else {
        return Vec::new();
    };
    paths
        .iter()
        .map(|&span| crate::facts::ddl::LoadedFileFacts {
            kind: loaded_file_kind(*kind),
            uri: crate::facts::identity::WrittenText::at(
                crate::ir::span_extract::literal_value_or_text(slice_span_text(source, span)),
                span,
            ),
        })
        .collect()
}

/// The storage locations a Databricks command `stmt` names: the path a
/// `REFRESH` reads anew, each file an
/// `ADD` loads and the path a `LOAD DATA` reads, and the directory an
/// `INSERT OVERWRITE DIRECTORY` writes (after `DIRECTORY`, or its
/// `OPTIONS (path …)`); none for any other statement. A `LIST` names
/// resources the session added, no storage.
pub(crate) fn command_locations(stmt: &crate::ast::AstStmt, source: &str) -> Vec<NamedLocation> {
    use crate::ast::AstDbxCommandKind as K;
    let command = match stmt.command() {
        Some(crate::ast::AstCommand::Databricks(command)) => command,
        // `REFRESH '<path>'` reads the files there anew.
        Some(crate::ast::AstCommand::Refresh(refresh)) => {
            let path = refresh.path.into_iter();
            return path
                .map(|span| named_location(span, LocationAccess::Read, source))
                .collect();
        }
        None => return Vec::new(),
    };
    let (spans, access): (Vec<Span>, LocationAccess) = match &command.kind {
        K::AddResource { paths, .. } => (paths.clone(), LocationAccess::Read),
        K::LoadData { path, .. } => (vec![*path], LocationAccess::Read),
        K::InsertDirectory { path, options, .. } => (
            path.or_else(|| crate::ir::span_extract::property_value_span(options, "path", source))
                .into_iter()
                .collect(),
            LocationAccess::Written,
        ),
        K::Tag { .. }
        | K::CreateWidget { .. }
        | K::RemoveWidget { .. }
        | K::CacheSelect { .. }
        | K::ClearCache
        | K::ConvertToDelta { .. }
        | K::Reorg { .. }
        | K::Sync { .. }
        | K::Generate { .. }
        | K::CreateBloomFilterIndex { .. }
        | K::DropBloomFilterIndex { .. }
        | K::CreateRecipient { .. }
        | K::AlterRecipient { .. }
        | K::AlterProvider { .. }
        | K::Analyze { .. }
        | K::FsckRepair { .. }
        | K::RepairPrivileges { .. }
        | K::CreatePolicy { .. }
        | K::DropPolicy { .. }
        | K::ListResources { .. } => return Vec::new(),
    };
    spans
        .into_iter()
        .map(|span| named_location(span, access, source))
        .collect()
}

/// The storage location the text at `span` names.
fn named_location(span: Span, access: LocationAccess, source: &str) -> NamedLocation {
    NamedLocation {
        text: crate::facts::identity::WrittenText::at(
            crate::ir::span_extract::literal_value_or_text(slice_span_text(source, span)),
            span,
        ),
        access,
    }
}

pub(super) fn loaded_file_kind(
    kind: crate::ast::AstResourceKind,
) -> crate::facts::ddl::LoadedFileKind {
    use crate::ast::AstResourceKind as A;
    use crate::facts::ddl::LoadedFileKind as K;
    match kind {
        A::Jar => K::Jar,
        A::File => K::File,
        A::Archive => K::Archive,
    }
}

/// The text written at `span`, as a fact string.
pub(super) fn written_span(span: Span, source: &str) -> crate::facts::identity::WrittenText {
    crate::facts::identity::WrittenText::at(slice_span_text(source, span).to_string(), span)
}

/// The URL the string literal written at `span` holds.
pub(super) fn written_url(span: Span, source: &str) -> Option<UrlFacts> {
    crate::ir::span_extract::decode_string_literal_text(slice_span_text(source, span))
        .map(|text| UrlFacts::at(text, span))
}

/// The value of the string literal written at `span`, as a fact string.
pub(super) fn written_string(
    span: Span,
    source: &str,
) -> Option<crate::facts::identity::WrittenText> {
    crate::ir::span_extract::decode_string_literal_text(slice_span_text(source, span))
        .map(|text| crate::facts::identity::WrittenText::at(text, span))
}

/// Project one `IrTableAlterAction` onto its public mirror. Single
/// boundary point — the public closed enum is curated in
/// `src/facts/ddl.rs::TableAlterAction`.
pub(super) fn project_table_alter_action(a: IrTableAlterAction) -> TableAlterAction {
    match a {
        IrTableAlterAction::SetTblProperties => TableAlterAction::SetTblProperties,
        IrTableAlterAction::UnsetTblProperties => TableAlterAction::UnsetTblProperties,
        IrTableAlterAction::ClusterBy { disabled } => TableAlterAction::ClusterBy { disabled },
        IrTableAlterAction::SetJoinPolicy => TableAlterAction::SetJoinPolicy,
        IrTableAlterAction::SetAggregationPolicy => TableAlterAction::SetAggregationPolicy,
        IrTableAlterAction::AddDataMetricFunction => TableAlterAction::AddDataMetricFunction,
        IrTableAlterAction::DropDataMetricFunction => TableAlterAction::DropDataMetricFunction,
        IrTableAlterAction::RowLevelSecurity { mode } => {
            use crate::facts::ddl::RowLevelSecurityMode as F;
            use crate::ir::table_plan::IrRowLevelSecurityMode as M;
            let mode = match mode {
                M::Enable => F::Enable,
                M::Disable => F::Disable,
                M::Force => F::Force,
                M::NoForce => F::NoForce,
            };
            TableAlterAction::RowLevelSecurity { mode }
        }
        IrTableAlterAction::SwapWith => TableAlterAction::SwapWith,
        IrTableAlterAction::RefreshFiles => TableAlterAction::RefreshFiles,
        IrTableAlterAction::Refresh => TableAlterAction::Refresh,
        IrTableAlterAction::SuspendRefresh => TableAlterAction::SuspendRefresh,
        IrTableAlterAction::ResumeRefresh => TableAlterAction::ResumeRefresh,
        IrTableAlterAction::AddFiles => TableAlterAction::AddFiles,
        IrTableAlterAction::RemoveFiles => TableAlterAction::RemoveFiles,
    }
}

pub(super) fn project_clone_shape(s: IrCloneShape) -> CloneShape {
    match s {
        IrCloneShape::Shallow => CloneShape::Shallow,
        IrCloneShape::Deep => CloneShape::Deep,
        IrCloneShape::Standard => CloneShape::Standard,
    }
}

pub(super) fn project_create_table_kind(k: IrCreateTableKind) -> CreateTableKind {
    match k {
        IrCreateTableKind::Iceberg => CreateTableKind::Iceberg,
        IrCreateTableKind::Hybrid => CreateTableKind::Hybrid,
        IrCreateTableKind::Event => CreateTableKind::Event,
        IrCreateTableKind::Interactive => CreateTableKind::Interactive,
        IrCreateTableKind::FileTable => CreateTableKind::FileTable,
        IrCreateTableKind::Node => CreateTableKind::Node,
        IrCreateTableKind::Edge => CreateTableKind::Edge,
    }
}

/// A partition's bound: each value a string's text, or as written.
pub(super) fn project_partition_bound(
    bound: &crate::ast::AstPartitionBound,
    source: &str,
) -> crate::facts::ddl::PartitionBoundFacts {
    use crate::ast::AstPartitionBound as B;
    use crate::facts::ddl::PartitionBoundFacts as F;
    let values = |spans: &[Span]| -> Vec<crate::facts::identity::WrittenText> {
        spans
            .iter()
            .map(|&span| written_string(span, source).unwrap_or_else(|| written_span(span, source)))
            .collect()
    };
    let number = |span: Option<Span>| span.and_then(|span| written_number(span, source));
    match bound {
        B::Default => F::Default,
        B::In(listed) => F::In {
            values: values(listed),
        },
        B::Range { from, to } => F::Range {
            from: values(from),
            to: values(to),
        },
        B::Hash { modulus, remainder } => F::Hash {
            modulus: number(*modulus),
            remainder: number(*remainder),
        },
        B::LessThan(listed) => F::LessThan {
            values: values(listed),
        },
    }
}

/// What a Databricks metric view's YAML body defines; empty where the body
/// is no YAML document.
pub(super) fn project_metric_view(
    metrics: &crate::ast::AstViewMetrics,
    source: &str,
) -> crate::facts::ddl::MetricViewFacts {
    use crate::facts::ddl::{MetricFieldFacts, MetricViewFacts};
    let yaml = metrics
        .language
        .is_none_or(|language| slice_span_text(source, language).eq_ignore_ascii_case("YAML"));
    let document = metrics.body.filter(|_| yaml).and_then(|body| {
        let text = written_string(body, source)?;
        let document: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text.text).ok()?;
        Some((body, document))
    });
    let Some((body, document)) = document else {
        return MetricViewFacts::default();
    };
    let fields = |key: &str| -> Vec<MetricFieldFacts> {
        document
            .get(key)
            .and_then(serde_yaml_ng::Value::as_sequence)
            .map(|items| {
                items
                    .iter()
                    .map(|item| MetricFieldFacts {
                        name: yaml_text(item.get("name"), body),
                        expr: yaml_text(item.get("expr"), body),
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut dimensions = fields("fields");
    dimensions.extend(fields("dimensions"));
    MetricViewFacts {
        source: yaml_text(document.get("source"), body),
        filter: yaml_text(document.get("filter"), body),
        joins: metric_joins(document.get("joins"), body),
        dimensions,
        measures: fields("measures"),
    }
}

/// The joins a metric view's YAML lists at `joins`, each with its own.
pub(super) fn metric_joins(
    joins: Option<&serde_yaml_ng::Value>,
    body: Span,
) -> Vec<crate::facts::ddl::MetricJoinFacts> {
    joins
        .and_then(serde_yaml_ng::Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .map(|item| crate::facts::ddl::MetricJoinFacts {
                    name: yaml_text(item.get("name"), body),
                    source: yaml_text(item.get("source"), body),
                    on: yaml_text(item.get("on"), body),
                    joins: metric_joins(item.get("joins"), body),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The text of a YAML scalar, written in the string at `body`.
pub(super) fn yaml_text(
    value: Option<&serde_yaml_ng::Value>,
    body: Span,
) -> Option<crate::facts::identity::WrittenText> {
    let value = value?;
    let text = value
        .as_str()
        .map(str::to_string)
        .or_else(|| value.as_i64().map(|number| number.to_string()))
        .or_else(|| value.as_f64().map(|number| number.to_string()))
        .or_else(|| value.as_bool().map(|flag| flag.to_string()))?;
    Some(crate::facts::identity::WrittenText::at(text, body))
}

/// A string's text, or what is written there.
pub(super) fn written_value(span: Span, source: &str) -> crate::facts::identity::WrittenText {
    written_string(span, source).unwrap_or_else(|| written_span(span, source))
}

/// The entries of a property list, as a table's properties are.
pub(super) fn project_properties(
    entries: &[crate::ast::AstTableProperty],
    source: &str,
) -> Vec<SettingFacts> {
    entries
        .iter()
        .map(|entry| {
            project_table_property(&crate::ir::table_plan::table_property(
                source,
                entry.key_span,
                entry.value.as_ref(),
                entry.value_span,
                false,
            ))
        })
        .collect()
}

/// Hive's `ROW FORMAT …`.
pub(super) fn project_row_format(
    format: &crate::ast::AstRowFormat,
    source: &str,
) -> crate::facts::ddl::RowFormatFacts {
    use crate::ast::AstDelimiterKind as A;
    use crate::facts::ddl::{DelimiterKind as K, RowFormatFacts as F};
    match format {
        crate::ast::AstRowFormat::Delimited(delimiters) => F::Delimited {
            delimiters: delimiters
                .iter()
                .map(|delimiter| crate::facts::ddl::DelimiterFacts {
                    separates: match delimiter.kind {
                        A::Fields => K::Fields,
                        A::Escape => K::Escape,
                        A::CollectionItems => K::CollectionItems,
                        A::MapKeys => K::MapKeys,
                        A::Lines => K::Lines,
                        A::Null => K::Null,
                    },
                    value: written_value(delimiter.value, source),
                })
                .collect(),
        },
        crate::ast::AstRowFormat::Serde { class, properties } => F::Serde {
            class: written_value(*class, source),
            properties: project_properties(properties, source),
        },
    }
}

/// Hive's `STORED AS …` or `STORED BY …`.
pub(super) fn project_stored_as(
    stored: &crate::ast::AstStoredAs,
    source: &str,
) -> crate::facts::ddl::StoredAsFacts {
    use crate::facts::ddl::StoredAsFacts as F;
    match stored {
        crate::ast::AstStoredAs::Format(format) => F::Format {
            format: IdentName::written_as(
                slice_span_text(source, *format),
                *format,
                crate::dialect::NameKind::Column,
            ),
        },
        crate::ast::AstStoredAs::InputOutput { input, output } => F::InputOutput {
            input: written_value(*input, source),
            output: written_value(*output, source),
        },
        crate::ast::AstStoredAs::Handler { class, properties } => F::Handler {
            class: written_value(*class, source),
            properties: project_properties(properties, source),
        },
    }
}

/// The whole number written at `span`.
pub(super) fn written_number(span: Span, source: &str) -> Option<u64> {
    slice_span_text(source, span).parse().ok()
}

pub(super) fn project_generated_period(
    period: crate::ast::AstGeneratedPeriod,
) -> crate::facts::ddl::GeneratedPeriod {
    use crate::ast::AstGeneratedPeriod as A;
    use crate::facts::ddl::GeneratedPeriod as G;
    match period {
        A::RowStart => G::RowStart,
        A::RowEnd => G::RowEnd,
        A::TransactionIdStart => G::TransactionIdStart,
        A::TransactionIdEnd => G::TransactionIdEnd,
        A::SequenceNumberStart => G::SequenceNumberStart,
        A::SequenceNumberEnd => G::SequenceNumberEnd,
    }
}

pub(super) fn project_dist_style(s: IrDistStyle) -> DistStyle {
    match s {
        IrDistStyle::Even => DistStyle::Even,
        IrDistStyle::Key => DistStyle::Key,
        IrDistStyle::All => DistStyle::All,
        IrDistStyle::Auto => DistStyle::Auto,
    }
}

pub(super) fn project_sort_key_spec(s: IrSortKeySpec) -> SortKeySpec {
    match s {
        IrSortKeySpec::Compound => SortKeySpec::Compound,
        IrSortKeySpec::Interleaved => SortKeySpec::Interleaved,
        IrSortKeySpec::Auto => SortKeySpec::Auto,
    }
}

pub(super) fn project_backup_mode(s: IrBackupMode) -> BackupMode {
    match s {
        IrBackupMode::Yes => BackupMode::Yes,
        IrBackupMode::No => BackupMode::No,
    }
}

/// The object of `kind` a plan names `name`, qualified by `schema` and `db`
/// where written, at `span`.
pub(super) fn written_object_ref(
    kind: ObjectKind,
    name: &str,
    schema: Option<&str>,
    db: Option<&str>,
    span: Span,
) -> ObjectRef {
    ObjectRef::new(
        kind,
        TableRef::new(
            IdentName::plain_as(name.to_string(), crate::dialect::NameKind::Relation),
            schema.map(|part| {
                IdentName::plain_as(part.to_string(), crate::dialect::NameKind::Relation)
            }),
            db.map(|part| {
                IdentName::plain_as(part.to_string(), crate::dialect::NameKind::Relation)
            }),
            crate::facts::identity::TextOrigin::Name(span),
        ),
    )
}

pub(super) fn table_target_to_ref(t: &crate::ir::table_plan::TableTarget) -> TableRef {
    // A temporary table's name is in the dialect's namespace for them.
    let scope = match t.temporary {
        true => crate::ir::ddl_plan::NameScope::Temporary,
        false => crate::ir::ddl_plan::NameScope::Catalog,
    };
    TableRef {
        scope,
        ..TableRef::new(
            IdentName::plain_as(t.name.clone(), crate::dialect::NameKind::Relation),
            t.schema
                .clone()
                .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            t.db.clone()
                .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            crate::facts::identity::TextOrigin::Name(t.span),
        )
    }
}

/// The public form of a pipeline expectation of the statement `node_id`
/// names: a table's or a materialized view's.
pub(super) fn project_expectation(
    expectation: &crate::ir::table_plan::IrExpectation,
    of: Of<'_>,
    expressions: &ExpressionReader<'_>,
) -> crate::facts::ddl::ExpectationFacts {
    crate::facts::ddl::ExpectationFacts {
        name: IdentName::written_as(
            expectation.name.clone(),
            expectation.name_span,
            crate::dialect::NameKind::Column,
        ),
        on_violation: match expectation.on_violation {
            crate::ast::AstExpectationAction::Warn => crate::facts::ddl::ExpectationAction::Warn,
            crate::ast::AstExpectationAction::DropRow => {
                crate::facts::ddl::ExpectationAction::DropRow
            }
            crate::ast::AstExpectationAction::FailUpdate => {
                crate::facts::ddl::ExpectationAction::FailUpdate
            }
        },
        condition: expectation
            .condition
            .as_ref()
            .map(|condition| expressions.condition(condition, of)),
        source_span: Some(expectation.span),
    }
}

/// The governance an object is created with, in public form.
pub(super) struct GovernanceFacts {
    pub(super) row_access_policy: Option<crate::facts::ddl::PolicyUseFacts>,
    pub(super) aggregation_policy: Option<crate::facts::ddl::PolicyUseFacts>,
    pub(super) join_policy: Option<crate::facts::ddl::PolicyUseFacts>,
    pub(super) tags: Vec<crate::facts::ddl::TagValueFacts>,
    pub(super) contacts: Vec<crate::facts::ddl::ContactFacts>,
    labels: Vec<crate::facts::ddl::TagValueFacts>,
}

/// The public form of what `governance` declares.
pub(super) fn project_governance(
    governance: &crate::ir::table_plan::GovernanceIr,
    source: &str,
) -> GovernanceFacts {
    let policy = |declared: &Option<(crate::ast::AstObjectRef, Vec<Span>)>| {
        declared
            .as_ref()
            .map(|(name, columns)| project_policy_use(name, columns, source))
    };
    let mut tags: Vec<crate::facts::ddl::TagValueFacts> = governance
        .tags
        .iter()
        .map(|tag| project_tag(tag, source))
        .collect();
    tags.extend(
        option_value(&governance.options, "tags", source)
            .map(|value| option_pairs(value, source))
            .unwrap_or_default(),
    );
    GovernanceFacts {
        row_access_policy: policy(&governance.row_access),
        aggregation_policy: policy(&governance.aggregation),
        join_policy: policy(&governance.join),
        tags,
        contacts: governance
            .contacts
            .iter()
            .map(|contact| crate::facts::ddl::ContactFacts {
                purpose: span_to_ident_name(
                    contact.purpose,
                    source,
                    crate::dialect::NameKind::Object,
                ),
                contact: table_target_to_ref(&crate::ir::table_plan::target_from_name(
                    source,
                    &contact.contact,
                )),
            })
            .collect(),
        labels: option_value(&governance.options, "labels", source)
            .map(|value| option_pairs(value, source))
            .unwrap_or_default(),
    }
}

/// The public form of the policy `name` names, given `columns`.
pub(super) fn project_policy_use(
    name: &crate::ast::AstObjectRef,
    columns: &[Span],
    source: &str,
) -> crate::facts::ddl::PolicyUseFacts {
    crate::facts::ddl::PolicyUseFacts {
        policy: table_target_to_ref(&crate::ir::table_plan::target_from_name(source, name)),
        columns: columns
            .iter()
            .map(|&column| span_to_ident_name(column, source, crate::dialect::NameKind::Column))
            .collect(),
    }
}

/// The public form of a Snowflake tag set with its value.
pub(super) fn project_tag(
    tag: &crate::ast::AstTagRef,
    source: &str,
) -> crate::facts::ddl::TagValueFacts {
    crate::facts::ddl::TagValueFacts {
        name: written_span(tag.name.span, source),
        tag: Some(table_target_to_ref(
            &crate::ir::table_plan::target_from_name(source, &tag.name),
        )),
        value: tag.value.and_then(|value| written_string(value, source)),
    }
}

/// The expression the entry of `options` whose key is `key` sets.
pub(super) fn option_value<'o>(
    options: &'o [crate::ast::AstTableProperty],
    key: &str,
    source: &str,
) -> Option<&'o AstExpr> {
    options
        .iter()
        .find(|entry| slice_span_text(source, entry.key_span).eq_ignore_ascii_case(key))
        .and_then(|entry| entry.value.as_ref())
}

/// The text the string `expr` writes, without its quotes; `None` for any other
/// expression.
pub(super) fn string_value(
    expr: &AstExpr,
    source: &str,
) -> Option<crate::facts::identity::WrittenText> {
    let strings = match expr.written()? {
        AstWritten::Literal(literal) => literal.strings(),
        AstWritten::Name(_) | AstWritten::Variable => &[],
    };
    let [first, .., last] = strings else {
        return written_string(*strings.first()?, source);
    };
    let text = crate::ir::span_extract::joined_string_literal_value(strings, source)?;
    let at = Span {
        start: first.start,
        end: last.end,
    };
    Some(crate::facts::identity::WrittenText::at(text, at))
}

/// Each string of a BigQuery list `['…', …]`.
pub(super) fn option_strings(
    expr: &AstExpr,
    source: &str,
) -> Vec<crate::facts::identity::WrittenText> {
    let listed = expr.array_elements().unwrap_or_default().iter();
    listed
        .filter_map(|element| string_value(element, source))
        .collect()
}

/// Each pair of a BigQuery list `[('key', 'value'), STRUCT('key', 'value'),
/// …]`.
pub(super) fn option_pairs(expr: &AstExpr, source: &str) -> Vec<crate::facts::ddl::TagValueFacts> {
    let listed = expr.array_elements().unwrap_or_default().iter();
    listed
        .filter_map(|element| {
            let pair = element
                .row_elements(source)
                .or_else(|| element.struct_elements(source))?;
            let [key, value] = pair.as_slice() else {
                return None;
            };
            Some(crate::facts::ddl::TagValueFacts {
                name: string_value(key, source)?,
                tag: None,
                value: string_value(value, source),
            })
        })
        .collect()
}

/// BigQuery's `privacy_policy = '{"<kind>_policy": {…}}'`, in public form.
pub(super) fn project_privacy_policy(
    options: &[crate::ast::AstTableProperty],
    source: &str,
) -> Option<crate::facts::ddl::PrivacyPolicyFacts> {
    let written = string_value(option_value(options, "privacy_policy", source)?, source)?;
    let document: serde_json::Value = serde_json::from_str(&written.text).ok()?;
    let (key, body) = document.as_object()?.iter().next()?;
    let kind = key.strip_suffix("_policy").unwrap_or(key);
    Some(crate::facts::ddl::PrivacyPolicyFacts {
        kind: crate::facts::identity::WrittenText::plain(kind),
        threshold: body.get("threshold").and_then(serde_json::Value::as_f64),
        privacy_unit_column: body
            .get("privacy_unit_column")
            .and_then(serde_json::Value::as_str)
            .map(|column| {
                IdentName::plain_as(column.to_string(), crate::dialect::NameKind::Column)
            }),
    })
}

/// The remote table of a MySQL `CONNECTION = 'scheme://user[:password]@host
/// [:port]/database/table'` or `'server/table'`. The password is not kept.
pub(super) fn project_connection(
    options: &[crate::ast::AstTableProperty],
    source: &str,
) -> Option<crate::facts::ddl::RemoteConnectionFacts> {
    let entry = options
        .iter()
        .find(|entry| slice_span_text(source, entry.key_span).eq_ignore_ascii_case("CONNECTION"))?;
    let span = entry.value_span?;
    let written = string_value(entry.value.as_ref()?, source)?;
    let part = |text: &str| {
        (!text.is_empty()).then(|| crate::facts::identity::WrittenText::at(text.to_string(), span))
    };
    let Some((_, address)) = written.text.split_once("://") else {
        let (server, table) = written.text.split_once('/')?;
        return Some(crate::facts::ddl::RemoteConnectionFacts {
            server: part(server),
            database: None,
            table: part(table),
            user: None,
        });
    };
    let (authority, path) = address.split_once('/').unwrap_or((address, ""));
    let (user, host) = match authority.rsplit_once('@') {
        Some((credentials, host)) => (credentials.split(':').next().and_then(part), host),
        None => (None, authority),
    };
    let mut path = path.split('/');
    Some(crate::facts::ddl::RemoteConnectionFacts {
        server: host.split(':').next().and_then(part),
        database: path.next().and_then(part),
        table: path.next().and_then(part),
        user,
    })
}

/// The governance a column is declared with, in public form.
pub(super) struct ColumnGovernanceFacts {
    pub(super) mask_using: Vec<crate::facts::ddl::MaskArgumentFacts>,
    pub(super) projection_policy: Option<TableRef>,
    pub(super) tags: Vec<crate::facts::ddl::TagValueFacts>,
    pub(super) data_policies: Vec<crate::facts::identity::WrittenText>,
    pub(super) masked_with: Option<crate::facts::identity::WrittenText>,
    pub(super) encryption: Option<crate::facts::ddl::ColumnEncryptionFacts>,
    pub(super) hidden: bool,
}

/// The public form of what a column's `governance` declares.
pub(super) fn project_column_governance(
    governance: &crate::ir::table_plan::ColumnGovernanceIr,
    source: &str,
) -> ColumnGovernanceFacts {
    let mut tags: Vec<crate::facts::ddl::TagValueFacts> = governance
        .tags
        .iter()
        .map(|tag| project_tag(tag, source))
        .collect();
    tags.extend(
        option_value(&governance.options, "data_governance_tags", source)
            .map(|value| option_pairs(value, source))
            .unwrap_or_default(),
    );
    ColumnGovernanceFacts {
        mask_using: governance
            .mask_using
            .iter()
            .map(|&argument| match written_string(argument, source) {
                Some(constant) => crate::facts::ddl::MaskArgumentFacts {
                    column: None,
                    constant: Some(constant),
                },
                None => crate::facts::ddl::MaskArgumentFacts {
                    column: Some(span_to_ident_name(
                        argument,
                        source,
                        crate::dialect::NameKind::Column,
                    )),
                    constant: None,
                },
            })
            .collect(),
        projection_policy: governance.projection_policy.as_ref().map(|policy| {
            table_target_to_ref(&crate::ir::table_plan::target_from_name(source, policy))
        }),
        tags,
        data_policies: option_value(&governance.options, "data_policies", source)
            .map(|value| option_strings(value, source))
            .unwrap_or_default(),
        masked_with: governance
            .masked_with
            .and_then(|function| written_string(function, source)),
        encryption: project_column_encryption(&governance.encryption, source),
        hidden: governance.hidden,
    }
}

/// SQL Server's `ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = k, ENCRYPTION_TYPE =
/// t, ALGORITHM = 'a')`, in public form; `None` where none is written.
pub(super) fn project_column_encryption(
    entries: &[crate::ast::AstTableProperty],
    source: &str,
) -> Option<crate::facts::ddl::ColumnEncryptionFacts> {
    if entries.is_empty() {
        return None;
    }
    let value = |key: &str| {
        entries
            .iter()
            .find(|entry| slice_span_text(source, entry.key_span).eq_ignore_ascii_case(key))
            .and_then(|entry| entry.value_span)
    };
    Some(crate::facts::ddl::ColumnEncryptionFacts {
        key: value("COLUMN_ENCRYPTION_KEY")
            .map(|span| span_to_ident_name(span, source, crate::dialect::NameKind::Object)),
        kind: value("ENCRYPTION_TYPE").and_then(|span| {
            let written = slice_span_text(source, span);
            if written.eq_ignore_ascii_case("DETERMINISTIC") {
                Some(crate::facts::ddl::ColumnEncryptionKind::Deterministic)
            } else if written.eq_ignore_ascii_case("RANDOMIZED") {
                Some(crate::facts::ddl::ColumnEncryptionKind::Randomized)
            } else {
                None
            }
        }),
        algorithm: value("ALGORITHM")
            .map(|span| written_string(span, source).unwrap_or_else(|| written_span(span, source))),
    })
}

/// The public form of a constraint a table, or a materialized view's column
/// list, declares, in the statement its expressions are `of`.
pub(super) fn project_constraint(
    constraint: &crate::ir::table_plan::IrConstraint,
    of: Of<'_>,
    expressions: &ExpressionReader<'_>,
) -> crate::facts::ddl::TableConstraintFacts {
    let source = expressions.source;
    use crate::ast::AstConstraintKind as K;
    use crate::facts::ddl::ConstraintKind;
    let details = &constraint.details;
    let column = |span: Span| span_to_ident_name(span, source, crate::dialect::NameKind::Column);
    let object = |span: Span| span_to_ident_name(span, source, crate::dialect::NameKind::Object);
    let expr = |written: &AstExpr| expressions.condition(written, of);
    // A list it writes, else the column it is declared on.
    let listed_or_own = |listed: &[Span]| -> Vec<IdentName> {
        if listed.is_empty() {
            constraint.column.into_iter().map(column).collect()
        } else {
            listed.iter().copied().map(column).collect()
        }
    };
    let crate::ast::AstConstraintState {
        enforced,
        deferrable,
        initially_deferred,
        rely,
        enabled,
        validated,
        not_for_replication,
        no_inherit,
        comment,
    } = details.state;
    let mut facts = crate::facts::ddl::TableConstraintFacts {
        name: details.name.map(object),
        kind: ConstraintKind::PrimaryKey,
        columns: Vec::new(),
        references: None,
        condition: None,
        value: None,
        exclusions: Vec::new(),
        connection: None,
        index_method: None,
        clustered: None,
        nulls_distinct: None,
        timeseries: None,
        enforced,
        deferrable,
        initially_deferred,
        rely,
        enabled,
        validated,
        not_for_replication,
        no_inherit,
        comment: comment.and_then(|span| written_string(span, source)),
        source_span: Some(details.span),
    };
    let key = |facts: &mut crate::facts::ddl::TableConstraintFacts,
               kind,
               columns: &[Span],
               index: &crate::ast::AstKeyIndex| {
        facts.kind = kind;
        facts.columns = listed_or_own(columns);
        facts.index_method = index.method.map(object);
        facts.clustered = index.clustered;
        facts.nulls_distinct = index.nulls_distinct;
        facts.timeseries = index.timeseries.map(column);
    };
    match &details.kind {
        K::PrimaryKey { columns, index } => {
            key(&mut facts, ConstraintKind::PrimaryKey, columns, index)
        }
        K::Unique { columns, index } => key(&mut facts, ConstraintKind::Unique, columns, index),
        K::ForeignKey {
            columns,
            references_table,
            references_columns,
            match_kind,
            on_delete,
            on_update,
        } => {
            facts.kind = ConstraintKind::ForeignKey;
            facts.columns = listed_or_own(columns);
            facts.references = Some(crate::facts::ddl::ForeignKeyFacts {
                table: table_target_to_ref(&crate::ir::table_plan::target_from_name(
                    source,
                    references_table,
                )),
                columns: references_columns.iter().copied().map(column).collect(),
                match_kind: match_kind.map(project_foreign_key_match),
                on_delete: on_delete
                    .as_ref()
                    .map(|action| project_referential_action(action.kind)),
                on_delete_set_columns: on_delete
                    .iter()
                    .flat_map(|action| action.columns.iter().copied().map(column))
                    .collect(),
                on_update: on_update
                    .as_ref()
                    .map(|action| project_referential_action(action.kind)),
            });
        }
        K::Check { condition } => {
            facts.kind = ConstraintKind::Check;
            facts.columns = listed_or_own(&[]);
            facts.condition = condition.as_deref().map(expr);
        }
        K::Exclude {
            method,
            elements,
            predicate,
        } => {
            facts.kind = ConstraintKind::Exclude;
            facts.index_method = method.map(object);
            facts.exclusions = elements
                .iter()
                .map(|element| crate::facts::ddl::ExclusionFacts {
                    expr: Some(expr(&element.expr)),
                    operator: written_span(element.operator, source),
                })
                .collect();
            facts.condition = predicate.as_deref().map(expr);
        }
        K::NotNull { column: named } => {
            facts.kind = ConstraintKind::NotNull;
            facts.columns = listed_or_own(named.as_slice());
        }
        K::Default {
            value,
            column: named,
        } => {
            facts.kind = ConstraintKind::Default;
            facts.columns = listed_or_own(named.as_slice());
            facts.value = value.as_deref().map(expr);
        }
        K::Connection { edges, on_delete } => {
            facts.kind = ConstraintKind::Connection;
            let node = |name: &crate::ast::AstObjectRef| {
                table_target_to_ref(&crate::ir::table_plan::target_from_name(source, name))
            };
            facts.connection = Some(crate::facts::ddl::EdgeConstraintFacts {
                edges: edges
                    .iter()
                    .map(|edge| crate::facts::ddl::EdgeConnectionFacts {
                        from: node(&edge.from),
                        to: node(&edge.to),
                    })
                    .collect(),
                on_delete: on_delete
                    .as_ref()
                    .map(|action| project_referential_action(action.kind)),
            });
        }
        // A pipeline expectation is published as one, and no constraint
        // list holds it; it is a condition the rows must meet.
        K::Expect { condition, .. } => {
            facts.kind = ConstraintKind::Check;
            facts.condition = condition.as_deref().map(expr);
        }
    }
    facts
}

pub(super) fn project_foreign_key_match(
    kind: crate::ast::AstForeignKeyMatch,
) -> crate::facts::ddl::ForeignKeyMatch {
    match kind {
        crate::ast::AstForeignKeyMatch::Full => crate::facts::ddl::ForeignKeyMatch::Full,
        crate::ast::AstForeignKeyMatch::Partial => crate::facts::ddl::ForeignKeyMatch::Partial,
        crate::ast::AstForeignKeyMatch::Simple => crate::facts::ddl::ForeignKeyMatch::Simple,
    }
}

pub(super) fn project_referential_action(
    kind: crate::ast::AstReferentialActionKind,
) -> crate::facts::ddl::ReferentialAction {
    use crate::ast::AstReferentialActionKind as A;
    use crate::facts::ddl::ReferentialAction as R;
    match kind {
        A::Cascade => R::Cascade,
        A::SetNull => R::SetNull,
        A::SetDefault => R::SetDefault,
        A::Restrict => R::Restrict,
        A::NoAction => R::NoAction,
    }
}

/// The public form of a table property the plan holds.
pub(crate) fn project_table_property(
    property: &crate::ir::table_plan::IrTableProperty,
) -> SettingFacts {
    let value = property.value.as_ref();
    // A key is a name where the grammar reads one: given a value, or
    // unset. A string a list writes with no value is no key.
    let origin = match property.unset || value.is_some() {
        true => TextOrigin::Name(property.key_span),
        false => TextOrigin::Value(property.key_span),
    };
    project_setting(
        IdentName::of_as(
            property.key.clone(),
            origin,
            crate::dialect::NameKind::Column,
        ),
        value.and_then(|value| {
            Some(SettingValue {
                text: value.text.clone()?,
                span: value.span,
                kind: Some(value.kind),
                hours: value.hours,
            })
        }),
        property.unset,
        Vec::new(),
    )
}

/// Project a grant's end onto its public mirror: the interval or the
/// timestamp as written, and an interval's length in hours.
pub(super) fn project_grant_expiration(
    expiration: crate::ast::AstGrantExpiration,
    source: &str,
) -> crate::facts::privilege::GrantExpiration {
    use crate::ast::AstGrantExpiration as A;
    use crate::facts::privilege::GrantExpiration as G;
    let written = |span: Span| {
        crate::facts::identity::WrittenText::at(
            crate::ir::span_extract::literal_value_or_text(slice_span_text(source, span)),
            span,
        )
    };
    match expiration {
        A::ForInterval { interval } => {
            let interval = written(interval);
            let hours = hours_of_interval(interval.as_str());
            G::ForInterval { interval, hours }
        }
        A::Until { timestamp } => G::Until {
            timestamp: written(timestamp),
        },
    }
}

/// The length in hours of the time `text` writes: `[interval] <n> <unit>`
/// repeated ([`interval_value`]). `None` for any other text, and for a
/// length of months or years, which is not fixed.
pub(crate) fn hours_of_interval(text: &str) -> Option<f64> {
    let text = text.trim();
    let rest = match text.split_once(char::is_whitespace) {
        Some((first, rest)) if first.eq_ignore_ascii_case("interval") => rest,
        Some(_) | None => text,
    };
    interval_value(rest, None, None).as_ref().and_then(hours_of)
}

/// The length in hours of `interval`; `None` where it counts months or
/// years, whose length is not fixed.
pub(crate) fn hours_of(interval: &crate::facts::literal::IntervalValue) -> Option<f64> {
    (interval.years == 0 && interval.months == 0).then(|| {
        f64::from(interval.days) * 24.0
            + f64::from(interval.hours)
            + f64::from(interval.minutes) / 60.0
            + f64::from(interval.seconds) / 3_600.0
            + f64::from(interval.microseconds) / 3_600_000_000.0
    })
}

/// The length an interval writes: its `value` (a string's text, its quotes
/// off, or a count) under its qualifier, the unit `leading` and the unit
/// after `TO`, `trailing`. With no qualifier, `<n> <unit>` repeated (`4
/// hours`, `1 day 2 hours`); with one unit, a count of it (`'5' DAY`, `5
/// DAY`); with two, the fields from the first to the last written as the
/// standard does (`'0-0 0 4:0:0' YEAR TO SECOND`, `'4:30' HOUR TO
/// MINUTE`). `None` for any other text.
pub(crate) fn interval_value(
    value: &str,
    leading: Option<&str>,
    trailing: Option<&str>,
) -> Option<crate::facts::literal::IntervalValue> {
    // A unit's place: months it counts, or microseconds.
    #[derive(Clone, Copy)]
    enum Unit {
        Months(i64),
        Micros(i64),
    }
    const FIELDS: [&str; 6] = ["YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND"];
    let unit_of = |word: &str| -> Option<Unit> {
        let word = word.to_ascii_uppercase();
        let word = word.strip_suffix('S').unwrap_or(&word);
        Some(match word {
            "YEAR" => Unit::Months(12),
            "QUARTER" => Unit::Months(3),
            "MONTH" => Unit::Months(1),
            "WEEK" => Unit::Micros(7 * 86_400_000_000),
            "DAY" => Unit::Micros(86_400_000_000),
            "HOUR" => Unit::Micros(3_600_000_000),
            "MINUTE" => Unit::Micros(60_000_000),
            "SECOND" => Unit::Micros(1_000_000),
            "MILLISECOND" => Unit::Micros(1_000),
            "MICROSECOND" => Unit::Micros(1),
            _ => return None,
        })
    };
    let mut months: i64 = 0;
    let mut micros: f64 = 0.0;
    let mut add = |count: f64, unit: Unit| -> Option<()> {
        match unit {
            // A month is no fixed length: only whole ones are counted.
            Unit::Months(per) => {
                (count.fract() == 0.0).then_some(())?;
                months += (count as i64).checked_mul(per)?;
            }
            Unit::Micros(per) => micros += count * per as f64,
        }
        Some(())
    };
    let value = value.trim();
    match (leading, trailing) {
        (None, _) => {
            let mut words = value.split_whitespace();
            let mut terms = 0;
            while let Some(count) = words.next() {
                let count: f64 = count.parse().ok()?;
                add(count, unit_of(words.next()?)?)?;
                terms += 1;
            }
            (terms > 0).then_some(())?;
        }
        (Some(unit), None) => add(value.parse().ok()?, unit_of(unit)?)?,
        (Some(first), Some(last)) => {
            let position = |word: &str| {
                let word = word.to_ascii_uppercase();
                FIELDS.iter().position(|field| *field == word)
            };
            let (first, last) = (position(first)?, position(last)?);
            (first <= last).then_some(())?;
            let (sign, digits) = match value.strip_prefix('-') {
                Some(rest) => (-1.0, rest),
                None => (1.0, value),
            };
            let parts: Vec<&str> = digits
                .split(|c: char| c == '-' || c == ':' || c.is_whitespace())
                .filter(|part| !part.is_empty())
                .collect();
            (parts.len() == last - first + 1).then_some(())?;
            for (field, part) in FIELDS[first..=last].iter().zip(parts) {
                add(sign * part.parse::<f64>().ok()?, unit_of(field)?)?;
            }
        }
    }
    let micros = micros.round();
    (micros.is_finite() && micros.abs() < i64::MAX as f64).then_some(())?;
    let micros = micros as i64;
    let part = |n: i64| i32::try_from(n).ok();
    Some(crate::facts::literal::IntervalValue {
        years: part(months / 12)?,
        months: part(months % 12)?,
        days: part(micros / 86_400_000_000)?,
        hours: part(micros % 86_400_000_000 / 3_600_000_000)?,
        minutes: part(micros % 3_600_000_000 / 60_000_000)?,
        seconds: part(micros % 60_000_000 / 1_000_000)?,
        microseconds: part(micros % 1_000_000)?,
    })
}

/// The length the interval literal whose parts are written at `value`,
/// `leading` and `trailing` in `source` writes ([`interval_value`]).
pub(crate) fn interval_literal_value(
    source: &str,
    value: Span,
    leading: Option<Span>,
    trailing: Option<Span>,
) -> Option<crate::facts::literal::IntervalValue> {
    let text = |span: Span| source.get(span.start as usize..span.end as usize);
    interval_value(
        &literal_value_or_text(text(value)?),
        leading.and_then(text),
        trailing.and_then(text),
    )
}

pub(super) fn project_table_statement(
    plan: &TablePlan,
    expressions: ExpressionReader<'_>,
) -> StatementFacts {
    let source = expressions.source;
    let of = Of::statement(plan.node_id);
    let location = plan
        .attrs
        .location
        .and_then(|span| written_url(span, source));
    let kind = match (plan.action, &plan.clone_origin) {
        (TableAction::Create, Some(_)) => StatementKind::CloneTable,
        (TableAction::Create, None) => StatementKind::CreateTable,
        (TableAction::Alter, _) => StatementKind::AlterTable,
        (TableAction::Drop, _) => StatementKind::DropTable,
        (TableAction::Truncate, _) => StatementKind::Truncate,
        (TableAction::Rename, _) => StatementKind::RenameTable,
        (TableAction::DropAllRowAccessPolicies, _) => StatementKind::DropAllRowAccessPolicies,
    };
    let governance = project_governance(&plan.attrs.governance, source);
    let table = TableFacts {
        row_access_policy: governance.row_access_policy,
        aggregation_policy: governance.aggregation_policy,
        join_policy: governance.join_policy,
        tags: governance.tags,
        contacts: governance.contacts,
        labels: governance.labels,
        connection: project_connection(&plan.attrs.governance.options, source),
        default_collation: plan
            .attrs
            .default_collation
            .or_else(|| {
                plan.attrs.governance.options.iter().find_map(|entry| {
                    let key = slice_span_text(source, entry.key_span);
                    [
                        "COLLATE",
                        "DEFAULT_DDL_COLLATION",
                        "ICEBERG_DEFAULT_DDL_COLLATION",
                    ]
                    .iter()
                    .any(|written| key.eq_ignore_ascii_case(written))
                    .then_some(entry.value_span)
                    .flatten()
                })
            })
            .map(|span| collation_text(span, source)),
        temporary: plan.options.temporary
            || (!plan.tables().is_empty() && plan.tables().iter().all(|table| table.temporary)),
        unlogged: plan.options.unlogged,
        on_commit: plan.attrs.on_commit.map(|on_commit| match on_commit {
            crate::ast::AstOnCommit::PreserveRows => {
                crate::facts::ddl::OnCommitAction::PreserveRows
            }
            crate::ast::AstOnCommit::DeleteRows => crate::facts::ddl::OnCommitAction::DeleteRows,
            crate::ast::AstOnCommit::Drop => crate::facts::ddl::OnCommitAction::Drop,
        }),
        with_no_data: plan.attrs.with_no_data,
        history_table: plan.attrs.history_table.as_ref().map(table_target_to_ref),
        history_retention: plan
            .attrs
            .history_retention
            .map(|span| written_span(span, source)),
        rows_moved_remote: plan.attrs.rows_moved_remote,
        row_retention: plan.attrs.row_retention.map(|(column, period)| {
            crate::facts::ddl::RowRetentionFacts {
                column: span_to_ident_name(column, source, crate::dialect::NameKind::Column),
                period: period.map(|span| written_span(span, source)),
            }
        }),
        ignore_duplicate_keys: plan.attrs.ignore_duplicate_keys,
        durability: plan.attrs.durability,
        storage_lifecycle_policy: plan
            .attrs
            .storage_lifecycle_policy
            .as_ref()
            .map(table_target_to_ref),
        column_added: plan.alter_flags.column_added,
        added_columns: plan
            .alter_flags
            .added_columns
            .iter()
            .map(|name| span_to_ident_name(*name, source, crate::dialect::NameKind::Column))
            .collect(),
        column_dropped: plan.alter_flags.column_dropped,
        dropped_columns: plan
            .alter_flags
            .dropped_columns
            .iter()
            .map(|name| span_to_ident_name(*name, source, crate::dialect::NameKind::Column))
            .collect(),
        renamed_columns: plan
            .alter_flags
            .renamed_columns
            .iter()
            .map(|(from, to)| crate::facts::ddl::ColumnRenamePair {
                from: span_to_ident_name(*from, source, crate::dialect::NameKind::Column),
                to: span_to_ident_name(*to, source, crate::dialect::NameKind::Column),
                table: None,
            })
            .collect(),
        not_null_dropped: plan.alter_flags.not_null_dropped,
        columns_replaced: plan.alter_flags.columns_replaced,
        location_set: plan.alter_flags.location_set,
        history_truncated: plan.alter_flags.history_truncated,
        appended_from: plan
            .alter_flags
            .appended_from
            .as_ref()
            .map(table_target_to_ref),
        trigger_states: plan
            .alter_flags
            .trigger_states
            .iter()
            .map(|detail| super::ddl::trigger_state_facts(detail, source))
            .collect(),
        comment: plan
            .attrs
            .comment
            .and_then(|span| written_string(span, source)),
        location: location.clone(),
        location_credential: plan.attrs.location_credential.map(|span| {
            IdentName::written_as(
                slice_span_text(source, span),
                span,
                crate::dialect::NameKind::Relation,
            )
        }),
        data_source: plan.attrs.data_source.map(|span| {
            IdentName::written_as(
                slice_span_text(source, span),
                span,
                crate::dialect::NameKind::Column,
            )
        }),
        cluster_by: plan
            .attrs
            .cluster_by
            .iter()
            .map(|&span| written_span(span, source))
            .collect(),
        partition_by: plan
            .attrs
            .partition_by
            .iter()
            .map(|&span| written_span(span, source))
            .collect(),
        inherits: plan
            .attrs
            .inherits
            .iter()
            .map(table_target_to_ref)
            .collect(),
        of_type: plan.attrs.of_type.as_ref().map(table_target_to_ref),
        partition_of: plan.attrs.partition_of.as_ref().map(|parent| {
            crate::facts::ddl::PartitionOfFacts {
                parent: table_target_to_ref(parent),
                bound: plan
                    .attrs
                    .partition_bound
                    .as_ref()
                    .map(|bound| project_partition_bound(bound, source)),
            }
        }),
        union_of: plan
            .attrs
            .union_of
            .iter()
            .map(table_target_to_ref)
            .collect(),
        partition_count: plan
            .attrs
            .partition_layout
            .as_ref()
            .and_then(|layout| written_number(layout.count?, source)),
        subpartition_by: plan
            .attrs
            .partition_layout
            .iter()
            .flat_map(|layout| &layout.subpartition_keys)
            .map(|&span| written_span(span, source))
            .collect(),
        subpartition_count: plan
            .attrs
            .partition_layout
            .as_ref()
            .and_then(|layout| written_number(layout.subpartition_count?, source)),
        partitions: plan
            .attrs
            .partition_layout
            .iter()
            .flat_map(|layout| &layout.partitions)
            .map(|partition| crate::facts::ddl::PartitionFacts {
                name: span_to_ident_name(partition.name, source, crate::dialect::NameKind::Object),
                bound: partition
                    .bound
                    .as_ref()
                    .map(|bound| project_partition_bound(bound, source)),
            })
            .collect(),
        start_transaction: plan.attrs.start_transaction,
        periods: plan
            .attrs
            .periods
            .iter()
            .map(|period| crate::facts::ddl::PeriodFacts {
                name: span_to_ident_name(period.name, source, crate::dialect::NameKind::Object),
                start: period.columns.map(|(start, _)| {
                    span_to_ident_name(start, source, crate::dialect::NameKind::Column)
                }),
                end: period.columns.map(|(_, end)| {
                    span_to_ident_name(end, source, crate::dialect::NameKind::Column)
                }),
            })
            .collect(),
        global_temporary: plan.attrs.global_temporary,
        replace_without_create: plan.attrs.replace_without_create,
        external: plan.attrs.external,
        read_only: plan.attrs.read_only,
        from_template: plan.attrs.from_template,
        bucketing: plan.attrs.bucketing.as_ref().map(|bucketing| {
            crate::facts::ddl::BucketingFacts {
                columns: bucketing
                    .columns
                    .iter()
                    .map(|&span| span_to_ident_name(span, source, crate::dialect::NameKind::Column))
                    .collect(),
                sorted_by: bucketing
                    .sorted_by
                    .iter()
                    .map(|sort| crate::facts::ddl::BucketSortFacts {
                        column: span_to_ident_name(
                            sort.column,
                            source,
                            crate::dialect::NameKind::Column,
                        ),
                        descending: sort.descending,
                    })
                    .collect(),
                buckets: written_number(bucketing.buckets, source),
            }
        }),
        row_format: plan
            .attrs
            .row_format
            .as_ref()
            .map(|format| project_row_format(format, source)),
        stored_as: plan
            .attrs
            .stored_as
            .as_ref()
            .map(|stored| project_stored_as(stored, source)),
        like_options: plan
            .attrs
            .like_options
            .iter()
            .map(|option| crate::facts::ddl::LikeOptionFacts {
                including: option.including,
                property: slice_span_text(source, option.property).to_ascii_uppercase(),
            })
            .collect(),
        columns: plan
            .attrs
            .columns
            .iter()
            .map(|column| {
                let governance = project_column_governance(&column.governance, source);
                crate::facts::ddl::TableColumnFacts {
                    name: span_to_ident_name(column.name, source, crate::dialect::NameKind::Column),
                    data_type: column
                        .data_type_read
                        .as_ref()
                        .map(|read| data_type_of(read, source))
                        .or_else(|| {
                            column.data_type.map(|span| {
                                classify_catalog_data_type(slice_span_text(source, span).trim())
                            })
                        }),
                    not_null: column.not_null,
                    has_default: column.default,
                    generated: column.generated,
                    identity: column.identity,
                    mask: column.mask.as_ref().map(table_target_to_ref),
                    comment: column.comment.and_then(|span| written_string(span, source)),
                    mask_using: governance.mask_using,
                    projection_policy: governance.projection_policy,
                    tags: governance.tags,
                    data_policies: governance.data_policies,
                    masked_with: governance.masked_with,
                    encryption: governance.encryption,
                    hidden: governance.hidden,
                    default_value: column
                        .default_value
                        .as_ref()
                        .map(|written| expressions.condition(written, of)),
                    generation: column
                        .generation
                        .as_ref()
                        .map(|written| expressions.condition(written, of)),
                    collation: column.collation.map(|span| collation_text(span, source)),
                    identity_generation: column
                        .identity_generation
                        .map(project_identity_generation),
                    identity_not_for_replication: column.identity_not_for_replication,
                    generated_period: column.generated_period.map(project_generated_period),
                    options: project_column_options(&column.governance.options, source),
                }
            })
            .collect(),
        renamed: plan.alter_flags.renamed,
        row_access_policy_added: plan.alter_flags.row_access_policy_added,
        row_access_policy_removed: plan.alter_flags.row_access_policy_removed,
        masking_policy_added: plan.alter_flags.masking_policy_added,
        masking_policy_removed: plan.alter_flags.masking_policy_removed,
        aggregation_policy_removed: plan.alter_flags.aggregation_policy_removed,
        privacy_policy_added: plan
            .alter_flags
            .privacy_policy_added
            .as_ref()
            .map(table_target_to_ref),
        privacy_policy_dropped: plan
            .alter_flags
            .privacy_policy_dropped
            .as_ref()
            .map(table_target_to_ref),
        storage_lifecycle_policy_removed: plan.alter_flags.storage_lifecycle_policy_removed,
        tag_set: plan.alter_flags.tag_set,
        tag_unset: plan.alter_flags.tag_unset,
        drop_all_row_access_policies: matches!(plan.action, TableAction::DropAllRowAccessPolicies),
        actions: plan
            .actions
            .iter()
            .copied()
            .map(project_table_alter_action)
            .collect(),
        clone: plan.clone.map(project_clone_shape),
        dist_style: plan.physical.dist_style.map(project_dist_style),
        dist_key_present: plan.physical.dist_key_present,
        sort_key: plan.physical.sort_key.map(project_sort_key_spec),
        backup: plan.physical.backup.map(project_backup_mode),
        variant: plan.kind.map(project_create_table_kind),
        data_retention_days: plan.data_retention_days,
        properties: plan.properties.iter().map(project_table_property).collect(),
        source_options: plan
            .source_options
            .iter()
            .map(project_table_property)
            .collect(),
        expectations: plan
            .expectations
            .iter()
            .map(|expectation| project_expectation(expectation, of, &expressions))
            .collect(),
        constraints: plan
            .attrs
            .constraints
            .iter()
            .map(|constraint| project_constraint(constraint, of, &expressions))
            .collect(),
        renames: plan
            .renames
            .iter()
            .map(|p| TableRenamePair {
                from: table_target_to_ref(&p.from),
                to: table_target_to_ref(&p.to),
            })
            .collect(),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            TableAction::Create => DdlAction::Create,
            TableAction::Alter => DdlAction::Alter,
            TableAction::Drop => DdlAction::Drop,
            TableAction::Truncate => DdlAction::Truncate,
            TableAction::Rename => DdlAction::Rename,
            // Top-level `DROP ALL ROW ACCESS POLICIES <table>` is a
            // policy-detach action; surfaces as `DdlAction::Drop` in
            // the public DDL action axis (predicates that need to
            // distinguish use `kind: drop_all_row_access_policies`).
            TableAction::DropAllRowAccessPolicies => DdlAction::Drop,
        },
        object_kind: plan.object_kind,
        target: plan
            .target
            .as_ref()
            .map(|t| ObjectRef::new(plan.object_kind, table_target_to_ref(t))),
        options: DdlOptions {
            if_exists: plan.options.if_exists,
            temporary: plan.options.temporary,
            volatile: plan.options.volatile,
            transient: plan.options.transient,
            scoped: plan.options.scoped,
            cascade: plan.options.cascade,
            restrict: plan.options.restrict,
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
        table: Some(table),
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
        flow: plan.attrs.flow.as_ref().map(project_flow),
        new_owner: plan
            .attrs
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
        // The table's new name, the table a swap exchanges it with, the
        // table an append empties, and each name a MySQL `RENAME TABLE`
        // gives.
        also_changes: [
            &plan.alter_flags.renamed_to,
            &plan.alter_flags.swapped_with,
            &plan.alter_flags.appended_from,
        ]
        .into_iter()
        .flatten()
        .chain(plan.renames.iter().map(|pair| &pair.to))
        .map(|table| ObjectRef::new(plan.object_kind, table_target_to_ref(table)))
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
        // Where the table's files are, or a partition's, and the path a
        // data source's `OPTIONS (path '…')` gives: written.
        locations: location
            .as_ref()
            .map(|url| url.text.clone())
            .into_iter()
            .chain(
                plan.alter_flags
                    .locations
                    .iter()
                    .filter_map(|span| written_string(*span, source)),
            )
            .chain(
                plan.source_options
                    .iter()
                    .filter(|option| option.key.eq_ignore_ascii_case("path"))
                    .filter_map(|option| option.value.as_ref())
                    .filter(|value| value.kind == crate::facts::ddl::SettingValueKind::String)
                    .filter_map(|value| {
                        value
                            .text
                            .clone()
                            .map(|text| WrittenText::at(text, value.span))
                    }),
            )
            .map(|text| NamedLocation {
                text,
                access: LocationAccess::Written,
            })
            .collect(),
        nested_queries: expressions.into_nested(),
    }
}

// ---------------------------------------------------------------------------
// Table-maintenance projection (Databricks / Delta / SparkSQL).
// ---------------------------------------------------------------------------

/// Project a [`TableMaintenancePlan`] onto public [`StatementFacts`].
/// Catalog is not consulted — the plan already carries the required
/// structural data.
pub fn derive_facts_from_table_maintenance_plan(
    plan: &TableMaintenancePlan,
    _source: &str,
) -> StatementFacts {
    let kind = match plan.kind {
        IrTableMaintenanceKind::Vacuum => StatementKind::DbxVacuum,
        IrTableMaintenanceKind::Optimize => StatementKind::DbxOptimize,
        IrTableMaintenanceKind::Restore => StatementKind::DbxRestore,
        IrTableMaintenanceKind::DescribeHistory => StatementKind::DbxDescribeHistory,
        IrTableMaintenanceKind::RepairTable => StatementKind::DbxRepairTable,
        IrTableMaintenanceKind::CacheTable => StatementKind::DbxCacheTable,
        IrTableMaintenanceKind::UncacheTable => StatementKind::DbxUncacheTable,
    };
    let public_kind = match plan.kind {
        IrTableMaintenanceKind::Vacuum => TableMaintenanceKind::Vacuum,
        IrTableMaintenanceKind::Optimize => TableMaintenanceKind::Optimize,
        IrTableMaintenanceKind::Restore => TableMaintenanceKind::Restore,
        IrTableMaintenanceKind::DescribeHistory => TableMaintenanceKind::DescribeHistory,
        IrTableMaintenanceKind::RepairTable => TableMaintenanceKind::RepairTable,
        IrTableMaintenanceKind::CacheTable => TableMaintenanceKind::CacheTable,
        IrTableMaintenanceKind::UncacheTable => TableMaintenanceKind::UncacheTable,
    };
    let target_ref = plan.target.as_ref().map(|t| {
        TableRef::new(
            IdentName::plain_as(t.name.clone(), crate::dialect::NameKind::Relation),
            t.schema
                .clone()
                .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            t.db.clone()
                .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
            crate::facts::identity::TextOrigin::Name(t.span),
        )
    });
    let maintenance = TableMaintenanceFacts {
        kind: public_kind,
        target: target_ref.clone(),
        vacuum: plan.vacuum.map(|v| VacuumOptions {
            retain_hours: v.retain_hours,
            dry_run: v.dry_run,
        }),
        cache: plan.cache.map(|c| CacheOptions { lazy: c.lazy }),
        repair: plan.repair.map(|r| RepairOptions {
            mode: r.mode.map(project_repair_mode),
        }),
    };
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: DdlAction::Maintenance,
        object_kind: ObjectKind::Table,
        target: target_ref.map(|name| ObjectRef::new(ObjectKind::Table, name)),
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
        table_maintenance: Some(maintenance),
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

pub(super) fn project_repair_mode(m: crate::ast::types::RepairPartitionsMode) -> RepairMode {
    use crate::ast::types::RepairPartitionsMode as A;
    match m {
        A::Add => RepairMode::Add,
        A::Drop => RepairMode::Drop,
        A::Sync => RepairMode::Sync,
        A::SyncMetadata => RepairMode::SyncMetadata,
    }
}

/// `facts` with the source a `CLONE` copies and its point in time set on
/// their DDL options, where `origin` gives them.
pub(super) fn with_clone_origin(
    mut facts: StatementFacts,
    origin: Option<&crate::ir::CloneOrigin>,
    kind: ObjectKind,
    source: &str,
) -> StatementFacts {
    if let (Some(origin), Some(ddl)) = (origin, facts.ddl.as_mut()) {
        apply_clone_origin(&mut ddl.options, origin, kind, source);
    }
    facts
}

/// Set the clone `options` state: the source a `CLONE` copies, an object of
/// `kind`, and the point in time it copies it at.
pub(super) fn apply_clone_origin(
    options: &mut DdlOptions,
    origin: &crate::ir::CloneOrigin,
    kind: ObjectKind,
    source: &str,
) {
    options.clone_source = Some(ObjectRef::new(kind, parse_table_ref(origin.source, source)));
    options.at_or_before = origin.time_travel.as_ref().map(|time_travel| {
        project_time_travel(
            time_travel.position,
            time_travel.point,
            time_travel.range,
            &time_travel.literals,
        )
    });
}

/// A point or period of a table's history, from its form and each value's
/// literal in the order written.
pub(super) fn project_time_travel(
    position: Option<crate::ir::plan::TimePosition>,
    point: Option<crate::ir::plan::TimePoint>,
    range: Option<crate::ir::plan::TimeRange>,
    literals: &[Option<(String, Span)>],
) -> crate::facts::ddl::TimeTravelClause {
    use crate::facts::ddl::{TimeTravelPoint, TimeTravelPosition, TimeTravelRange};
    use crate::ir::plan::{TimePoint, TimePosition, TimeRange};
    let literal = |at: usize| {
        literals
            .get(at)
            .cloned()
            .flatten()
            .map(|(text, span)| WrittenText::at(text, span))
    };
    // A period's two values are its bounds; a point's one value is the point.
    let period = match range {
        Some(TimeRange::FromTo | TimeRange::Between | TimeRange::ContainedIn) => true,
        Some(TimeRange::AsOf | TimeRange::All) | None => false,
    };
    crate::facts::ddl::TimeTravelClause {
        position: position.map(|position| match position {
            TimePosition::At => TimeTravelPosition::At,
            TimePosition::Before => TimeTravelPosition::Before,
        }),
        point: point.map(|point| match point {
            TimePoint::Timestamp => TimeTravelPoint::Timestamp,
            TimePoint::Offset => TimeTravelPoint::Offset,
            TimePoint::Statement => TimeTravelPoint::Statement,
            TimePoint::Stream => TimeTravelPoint::Stream,
            TimePoint::Version => TimeTravelPoint::Version,
            TimePoint::VersionTag => TimeTravelPoint::VersionTag,
            TimePoint::VersionRef => TimeTravelPoint::VersionRef,
        }),
        range: range.map(|range| match range {
            TimeRange::AsOf => TimeTravelRange::AsOf,
            TimeRange::FromTo => TimeTravelRange::FromTo,
            TimeRange::Between => TimeTravelRange::Between,
            TimeRange::ContainedIn => TimeTravelRange::ContainedIn,
            TimeRange::All => TimeTravelRange::All,
        }),
        value_literal: if period { None } else { literal(0) },
        start_literal: if period { literal(0) } else { None },
        end_literal: if period { literal(1) } else { None },
    }
}
