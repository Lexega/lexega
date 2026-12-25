// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The single fact-extraction entry point.

mod account;
mod bigquery;
mod command;
mod database;
mod databricks;
mod ddl;
mod dml;
mod expression;
mod external;
mod integration;
mod mssql;
mod mysql;
mod policy;
mod postgres;
mod principal;
mod privilege;
mod query;
mod query_parts;
mod routine;
mod snowflake;
mod stage;
mod table;
mod view;
mod walker;

pub use self::account::*;
pub use self::bigquery::*;
pub use self::command::*;
pub use self::database::*;
pub use self::databricks::*;
pub use self::ddl::*;
pub(crate) use self::dml::*;
pub use self::expression::ExpressionReader;
use self::expression::Of;
pub use self::external::*;
pub use self::integration::*;
pub use self::mssql::*;
pub use self::mysql::*;
pub use self::policy::*;
pub use self::postgres::*;
pub use self::principal::*;
pub use self::privilege::*;
pub use self::query::*;
pub use self::query_parts::*;
pub use self::routine::*;
pub use self::snowflake::*;
pub use self::stage::*;
pub use self::table::*;
pub use self::view::*;
use self::walker::*;

use super::algebra::AlgebraFacts;
use super::ddl::{DdlAction, DdlFacts, DdlOptions};
use super::identity::TextOrigin;
use super::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use super::script_context::ScriptContext;
use super::statement::{LocationAccess, NamedLocation, StatementFacts, StatementKind};
use crate::ir::ProcedureBodyShape;
use crate::lexer::token::Span;
use std::error::Error;
use std::fmt;

/// Catalog and IR-side context required by fact extraction. Wraps the
/// existing IR catalog plumbing without re-exposing IR types in the
/// public surface.
pub struct CatalogCtx<'a> {
    /// Catalog index for tag / row-count / column-count lookups.
    pub catalog: Option<&'a crate::ir::IndexedCatalogContext>,
    /// What lowering learned of the tables the statement reads, from the
    /// catalog where one is attached and from the relations the script's
    /// statements made: what reasoning reads, and the columns lowering
    /// found ambiguous. `catalog` where `None`.
    pub known: Option<&'a crate::ir::IndexedCatalogContext>,
    /// Function catalog for temporal / deterministic / aggregate flags.
    pub function_catalog: &'a crate::ir::FunctionCatalog,
    /// Source text for span resolution.
    pub source: &'a str,
    /// Plan-derived `NodeId → TableRef` map for resolving the
    /// `binding.origin.table_node` of every scan-bound column to its
    /// authoritative table identity. Built once per statement by
    /// [`crate::ir::expression_fact::build_scan_index`]; threaded
    /// alongside `catalog` so column-identity resolution is
    /// independent of whether an external catalog is attached
    /// (catalog augments with the `in_catalog` bit, but the table
    /// identity itself is IR-derived). `None` for
    /// callers that don't construct one (e.g. plan-less DDL
    /// projections); column-identity resolution silently falls back
    /// to the catalog cache in that case.
    pub scan_index: Option<&'a crate::ir::expression_fact::ScanIndex>,
    /// Semantic analyses the projection consults.
    pub reasoning: &'a dyn super::reasoning::Reasoning,
    /// The placeholder spans `source` was parsed with: where a render or a
    /// substitution wrote text for a value it could not resolve. A
    /// credential value overlapping one is no literal. Empty for text
    /// parsed without any.
    pub placeholders: &'a [Span],
    /// Whether to state the columns of the relation the statement returns
    /// or makes ([`super::query::QueryFacts::output_columns`]), which
    /// comparing two versions of a statement reads. Off elsewhere: the
    /// analyses they need are not run for nothing.
    pub output_columns: bool,
    /// The column each parameter of the policy or function whose expression
    /// is read is, in order: a read of one is the parameter's.
    pub parameters: &'a [crate::ir::ColumnId],
    /// How many nested queries the readings of the statement before this one
    /// found.
    pub nested_before: usize,
}

impl<'a> CatalogCtx<'a> {
    /// What lowering learned of the tables the statement reads: `known`, else
    /// the catalog's.
    fn tables(&self) -> Option<&'a crate::ir::IndexedCatalogContext> {
        self.known.or(self.catalog)
    }
}

/// Typed error for fact-extraction failures.
/// `Debug` is unconditional because `std::error::Error` requires it as
/// a supertrait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactsError {
    /// No fact projection exists for this statement.
    Unimplemented(String),
    /// IR-side state could not produce a typed projection.
    Opaque(String),
}

impl fmt::Display for FactsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unimplemented(msg) => write!(f, "facts derivation unimplemented: {}", msg),
            Self::Opaque(msg) => write!(f, "facts derivation opaque: {}", msg),
        }
    }
}

impl Error for FactsError {}

/// Project a lower-time `INTO OUTFILE / DUMPFILE` file-export target
/// onto the public `QueryFacts.file_exports` surface of `facts`, and the
/// file as a location the statement writes. No-op when the statement has
/// no file target or no query. The file target binds the whole statement,
/// not any relational scope, so it rides
/// [`crate::ir::statement_facts::StatementFacts`] rather than the plan
/// walk.
pub fn project_file_export_into(
    facts: &mut StatementFacts,
    file_export: Option<&crate::ir::statement_facts::FileExportFact>,
) {
    let (Some(export), Some(query)) = (file_export, facts.query.as_mut()) else {
        return;
    };
    let kind = match export.kind {
        crate::ir::statement_facts::FileExportKind::Outfile => {
            crate::facts::query::FileExportTargetKind::Outfile
        }
        crate::ir::statement_facts::FileExportKind::Dumpfile => {
            crate::facts::query::FileExportTargetKind::Dumpfile
        }
    };
    query
        .file_exports
        .push(crate::facts::query::FileExportFacts {
            kind,
            file_path: WrittenText::at(export.file_path.clone(), export.file_span),
        });
    let path = crate::ir::span_extract::decode_string_literal_text(&export.file_path)
        .unwrap_or_else(|| export.file_path.clone());
    facts.locations.push(NamedLocation {
        text: WrittenText::at(path, export.file_span),
        access: LocationAccess::Written,
    });
}

/// Build a minimal [`StatementFacts`] carrier for a DDL plan whose
/// typed `(action, object)` projects to a known
/// [`StatementKind`]. The carrier is intentionally sparse — `kind` and
/// `source_span` are populated, every other family slot
/// (`query`/`ddl`/`privilege`/…) is `None`. The diff dispatcher
/// attaches the `diff` slot at projection time; the rule engine
/// evaluates against `diff.events.kind: statement_kind_changed` and
/// the read-set-driven `table_added` / `table_removed` events without
/// needing the per-family DDL projections (those continue to flow
/// through the dedicated `analyze_<family>_facts` entry points).
/// Project the IR-side [`crate::ir::ddl_plan::DdlAction`] onto the public
/// facts [`DdlAction`]: each verb its counterpart, an export a bulk load.
pub fn project_ir_ddl_action(action: crate::ir::ddl_plan::DdlAction) -> DdlAction {
    use crate::ir::ddl_plan::DdlAction as I;
    match action {
        I::Create => DdlAction::Create,
        I::Alter => DdlAction::Alter,
        I::Drop => DdlAction::Drop,
        I::Rename => DdlAction::Rename,
        I::Truncate => DdlAction::Truncate,
        I::Comment => DdlAction::Comment,
        I::Refresh => DdlAction::Refresh,
        I::Grant => DdlAction::Grant,
        I::Revoke => DdlAction::Revoke,
        I::Execute => DdlAction::Execute,
        I::Configure => DdlAction::Configure,
        I::Inspect => DdlAction::Inspect,
        I::Maintenance => DdlAction::Maintenance,
        I::Lock => DdlAction::Lock,
        I::ControlFlow => DdlAction::ControlFlow,
        I::Transaction => DdlAction::Transaction,
        I::BulkLoad => DdlAction::BulkLoad,
        // Rules read an export as the bulk move it is.
        I::Export => DdlAction::BulkLoad,
        I::Backup => DdlAction::Backup,
        I::Restore => DdlAction::Restore,
    }
}

/// Project a `SHOW` [`crate::ir::DdlPlan`] to public [`StatementFacts`]
/// (`kind = show`, populated `ddl.show`). `None` if the plan carries no
/// recognized statement kind. Generic DDL projection — the typed
/// recognition rides the `show` sibling.
pub(crate) fn derive_facts_from_show_plan(plan: &crate::ir::DdlPlan) -> Option<StatementFacts> {
    let kind = plan.statement_kind()?;
    let mut facts = minimal_ddl_statement(kind, plan);
    // The object the statement shows, of its kind.
    if let Some(ddl) = facts.ddl.as_mut() {
        ddl.object_kind = plan.object_kind;
        if let Some(target) = ddl.target.as_mut() {
            target.kind = plan.object_kind;
        }
    }
    Some(facts)
}

/// Project a T-SQL trigger's definition plan to public [`StatementFacts`]:
/// kind `create_trigger` or `alter_trigger` with `ddl.action`, the trigger
/// as `ddl.target`, `or_alter` for `CREATE OR ALTER` (published as a
/// creation as a procedure's is), and its `body` as `ddl.trigger_body`.
pub(crate) fn derive_facts_from_mssql_trigger_plan(
    plan: &crate::ir::DdlPlan,
    or_alter: bool,
    body: Option<&ProcedureBodyShape>,
    source: &str,
) -> Option<StatementFacts> {
    let kind = plan.statement_kind()?;
    let mut facts = minimal_ddl_statement(kind, plan);
    if let Some(ddl) = facts.ddl.as_mut() {
        ddl.object_kind = ObjectKind::Trigger;
        if let Some(target) = ddl.target.as_mut() {
            target.kind = ObjectKind::Trigger;
        }
        ddl.options.or_alter = or_alter;
        ddl.trigger_body = body.map(|body| project_procedure_body(body, source));
        ddl.create_trigger = plan.trigger_definition.as_deref().map(|definition| {
            crate::facts::ddl::CreateTriggerFacts {
                body_present: true,
                ..trigger_definition_facts(definition, source)
            }
        });
    }
    Some(facts)
}

/// What a trigger's definition says, but for its definer and its body.
pub(crate) fn trigger_definition_facts(
    definition: &crate::ir::ddl_plan::IrTriggerDefinition,
    source: &str,
) -> crate::facts::ddl::CreateTriggerFacts {
    use crate::catalog::HookTiming;
    use crate::facts::ddl::{
        CreateTriggerFacts, TriggerEvent, TriggerForEach, TriggerScope, TriggerTiming,
    };
    use crate::ir::ddl_plan::IrTriggerOn;
    let named = |spans: &[Span], kind| {
        spans
            .iter()
            .filter_map(|span| crate::ir::utils::slice_span(source, *span))
            .map(|name| IdentName::plain_as(name, kind))
            .collect::<Vec<_>>()
    };
    let (table, scope) = match &definition.on {
        IrTriggerOn::Table(table) => (Some(parse_table_ref(table.span, source)), None),
        IrTriggerOn::Database => (None, Some(TriggerScope::Database)),
        IrTriggerOn::Server => (None, Some(TriggerScope::Server)),
    };
    let fires = definition.events;
    let events: Vec<TriggerEvent> = [
        (fires.insert, TriggerEvent::Insert),
        (fires.update, TriggerEvent::Update),
        (fires.delete, TriggerEvent::Delete),
        (fires.truncate, TriggerEvent::Truncate),
    ]
    .into_iter()
    .filter_map(|(fires, event)| fires.then_some(event))
    .collect();
    CreateTriggerFacts {
        timing: definition.timing.map(|timing| match timing {
            HookTiming::Before => TriggerTiming::Before,
            HookTiming::After => TriggerTiming::After,
            HookTiming::InsteadOf => TriggerTiming::InsteadOf,
        }),
        event: match events.as_slice() {
            [event] => Some(*event),
            [] | [_, _, ..] => None,
        },
        events,
        update_columns: named(&definition.update_columns, crate::dialect::NameKind::Column),
        for_each: definition.per_row.map(|per_row| match per_row {
            true => TriggerForEach::Row,
            false => TriggerForEach::Statement,
        }),
        definer: None,
        body_present: false,
        table,
        scope,
        named_events: named(&definition.named_events, crate::dialect::NameKind::Relation),
    }
}

pub(crate) fn minimal_ddl_statement(
    kind: StatementKind,
    plan: &crate::ir::DdlPlan,
) -> StatementFacts {
    // Generic DDL statements without a richer dedicated facts projection still
    // surface their recognition options (OR REPLACE, IF [NOT] EXISTS,
    // CASCADE / RESTRICT) so rules can predicate on them — e.g.
    // `CREATE OR REPLACE STAGE` / `EXTERNAL TABLE`.
    let target = plan.target.as_ref().map(|t| {
        ObjectRef::new(
            ObjectKind::Generic,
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
    });
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: project_ir_ddl_action(plan.action),
        object_kind: ObjectKind::Generic,
        target,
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
        show: plan.show.as_ref().map(|sh| crate::facts::ddl::ShowFacts {
            object_class: sh.object_class.clone(),
            terse: sh.terse,
            history: sh.history,
            grants: sh
                .grants
                .as_ref()
                .map(|g| crate::facts::ddl::ShowGrantsFacts {
                    future: g.future,
                    relation: g.relation.clone(),
                    on_account: g.on_account,
                    target_kind: g.target_kind.clone(),
                    // Normalize the principal/target name so rule predicates
                    // match it case-insensitively (unquoted folds to upper;
                    // quoted identifiers keep their case), matching how the
                    // privilege facts expose `*.normalized` names.
                    name: g.name.as_ref().map(|n| {
                        crate::ir::normalize::normalize_identifier_as(
                            n,
                            crate::dialect::NameKind::Principal,
                        )
                    }),
                }),
            scope: sh
                .scope
                .as_ref()
                .map(|sc| crate::facts::ddl::ShowScopeFacts {
                    kind: sc.kind.clone(),
                    name: sc.name.clone(),
                }),
        }),
        synonym: plan.synonym.as_ref().map(synonym_facts),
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
// Span / identifier helpers.
// ---------------------------------------------------------------------------

pub fn span_slice(span: Span, source: &str) -> &str {
    let start = span.start as usize;
    let end = span.end as usize;
    if start <= end && end <= source.len() {
        &source[start..end]
    } else {
        ""
    }
}

/// The principal a grantee names, its whole written name: a role, user or
/// login (`'app'@'10.0.%'`, `"user:ana@example.com"`) is one name, a dot
/// in it included.
fn principal_name(span: Span, source: &str) -> IdentName {
    IdentName::written_as(
        span_slice(span, source).trim(),
        span,
        crate::dialect::NameKind::Principal,
    )
    .written_at(span)
}

fn span_to_ident_name(span: Span, source: &str, kind: crate::dialect::NameKind) -> IdentName {
    // For grantee names we take the last component (most-specific) so
    // the `IdentName` carries a single-segment identity. Multi-component
    // grantee names (e.g., `DATABASE ROLE db.dbr`) preserve their full
    // qualifier in `target.name.canonical` instead.
    let raw = span_slice(span, source).trim();
    let name = match crate::ir::lower_ddl::split_qualified(raw).pop() {
        Some(last) => IdentName::written_as(last, span, kind),
        None => IdentName::written_as(raw, span, kind),
    };
    name.written_at(span)
}

fn parse_table_ref(span: Span, source: &str) -> TableRef {
    qualified_name_to_table_ref(span_slice(span, source).trim(), TextOrigin::Name(span))
}
