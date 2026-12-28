// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of `CREATE`, `ALTER` and `DROP VIEW` across dialects.

use super::*;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{
    DdlAction, DdlFacts, DdlOptions, SettingFacts, ViewAlterActionKind, ViewCheckOption, ViewFacts,
    ViewSqlSecurity,
};
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, PrincipalRef, TableRef};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::ir::span_extract::literal_value_or_name;
use crate::lexer::token::Span;

// ---------------------------------------------------------------------------
// View DDL projection (cross-dialect CREATE / ALTER / DROP VIEW and
// CREATE / ALTER MATERIALIZED VIEW). Same dispatch pattern as
// [`DdlPlanKind`] / [`MssqlDdlKind`] / [`BqDdlKind`]: the caller
// ([`crate::Engine::analyze_ddl_facts`]) resolves the variant from the
// originating `AstStmt`, the projection maps it to a public
// `StatementKind` + `DdlAction`, and the rule corpus predicates against
// the resulting `kind` / `ddl.options.or_replace` / `ddl.options.cascade`.
// ---------------------------------------------------------------------------

/// Project the `CREATE VIEW` clauses into the public [`ViewFacts`]
/// carrier: the column list, the MySQL prelude (`DEFINER` + `SQL
/// SECURITY`), the PostgreSQL `WITH (...)` option list
/// (`security_invoker`, `security_barrier`, `check_option`), Snowflake's
/// `SECURE`, a data source, expectations, properties and policies.
/// Returns `None` when no such clause is present, so `ddl.view` stays
/// absent. The view lifecycle otherwise lowers
/// through the generic `DdlPlan`, so this is projected directly from the AST
/// at the dispatch site.
pub fn project_view_prelude_facts(
    view: &crate::ast::AstCreateView,
    expressions: &ExpressionReader<'_>,
) -> Option<ViewFacts> {
    let source = expressions.source;
    let of = Of::statement(view.node_id);
    let columns = project_view_columns(&view.columns, source);
    let definer = view
        .definer
        .as_ref()
        .map(|d| definer_to_facts(&crate::ir::lower_definer(d, source)));
    let sql_security = view.sql_security.as_ref().map(|s| match s.mode {
        crate::ast::ViewSqlSecurityMode::Definer => ViewSqlSecurity::Definer,
        crate::ast::ViewSqlSecurityMode::Invoker => ViewSqlSecurity::Invoker,
    });

    let PgViewOptions {
        security_invoker,
        security_barrier,
        mut check_option,
    } = pg_view_options(&view.with_options, source);
    // Trailing `WITH [CASCADED|LOCAL] CHECK OPTION` (bare form is CASCADED).
    if let Some(mode) = view.with_check_option_mode {
        check_option = Some(match mode {
            crate::ast::AstViewCheckOptionMode::Local => ViewCheckOption::Local,
            crate::ast::AstViewCheckOptionMode::Cascaded
            | crate::ast::AstViewCheckOptionMode::Default => ViewCheckOption::Cascaded,
        });
    }

    let secure = view.secure_span.is_some();
    let interactive = view.interactive_span.is_some();
    // A temporary view's data source, or the format a materialized view
    // stores its rows in.
    let data_source = view
        .source
        .as_deref()
        .map(|data| data.name)
        .or(view.storage_format)
        .map(|name| {
            IdentName::written_as(
                slice_span_text(source, name),
                name,
                crate::dialect::NameKind::Column,
            )
        });
    let source_options: Vec<SettingFacts> = view
        .source
        .as_deref()
        .map(|data| data.options.as_slice())
        .unwrap_or_default()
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
        .collect();
    // A materialized view's pipeline expectations and constraints, read as
    // a table's are.
    let expectations: Vec<crate::facts::ddl::ExpectationFacts> = view
        .constraints
        .iter()
        .filter_map(|constraint| crate::ir::table_plan::expectation_of(constraint, source))
        .map(|expectation| project_expectation(&expectation, of, expressions))
        .collect();
    let constraints: Vec<crate::facts::ddl::TableConstraintFacts> =
        crate::ir::table_plan::declared_constraints(&[], &view.constraints)
            .iter()
            .map(|constraint| project_constraint(constraint, of, expressions))
            .collect();
    // The policies, tags, contacts and metric functions it is created with.
    let governance =
        project_governance(&crate::ir::table_plan::GovernanceIr::of_view(view), source);
    let data_metric_functions: Vec<crate::facts::ddl::MetricFunctionFacts> = view
        .data_metric_functions
        .iter()
        .map(|metric| crate::facts::ddl::MetricFunctionFacts {
            function: table_target_to_ref(&crate::ir::table_plan::target_from_name(
                source,
                &metric.function,
            )),
            columns: metric
                .columns
                .iter()
                .map(|&column| span_to_ident_name(column, source, crate::dialect::NameKind::Column))
                .collect(),
        })
        .collect();
    let encrypted = view
        .attributes
        .contains(&crate::ast::AstViewAttribute::Encryption);
    let schema_binding = if view
        .attributes
        .contains(&crate::ast::AstViewAttribute::SchemaBinding)
    {
        Some(crate::facts::ddl::SchemaBinding::Bound)
    } else if view.with_no_schema_binding_span.is_some() {
        Some(crate::facts::ddl::SchemaBinding::Unbound)
    } else {
        None
    };
    let privacy_policy = project_privacy_policy(&view.properties, source);
    let default_collation = view
        .default_collation
        .map(|span| collation_text(span, source));
    let global_temporary = view.global_temporary_span.is_some();
    let schema_mode = view.schema_mode.map(|mode| match mode {
        crate::ast::AstViewSchemaMode::Binding => crate::facts::ddl::ViewSchemaMode::Binding,
        crate::ast::AstViewSchemaMode::Compensation => {
            crate::facts::ddl::ViewSchemaMode::Compensation
        }
        crate::ast::AstViewSchemaMode::TypeEvolution => {
            crate::facts::ddl::ViewSchemaMode::TypeEvolution
        }
        crate::ast::AstViewSchemaMode::Evolution => crate::facts::ddl::ViewSchemaMode::Evolution,
    });
    let nocopy = view.nocopy_span.is_some();
    let replica_of = view.replica_of.as_deref().and_then(|replica| {
        if let crate::ast::AstTableSource::Named(name) = &replica.source {
            Some(table_target_to_ref(
                &crate::ir::table_plan::target_from_name(source, name),
            ))
        } else {
            None
        }
    });
    let metric = view
        .metrics
        .as_ref()
        .map(|metrics| project_metric_view(metrics, source));
    let temporary =
        view.temp_kind_span.is_some() || crate::ir::table_plan::names_a_temporary_table(&view.name);
    let comment = view.comment.and_then(|span| written_string(span, source));
    let location = view.location.and_then(|span| written_url(span, source));
    let cluster_by: Vec<_> = view
        .cluster_keys
        .iter()
        .map(|&span| written_span(span, source))
        .collect();
    let partition_by: Vec<_> = view
        .partition_keys
        .iter()
        .map(|&span| written_span(span, source))
        .collect();
    let physical = crate::ir::table_plan::TablePhysicalAttrs::written(
        view.dist_style,
        view.dist_key_present,
        view.sort_key,
        view.backup,
    );
    // A policy declared with the view is attached as an ALTER attaches one.
    let row_access_policy_added = view.row_access_policy.is_some();
    let masking_policy_added = view
        .columns
        .iter()
        .any(|column| column.masking_policy.is_some() || column.projection_policy.is_some());
    let properties: Vec<SettingFacts> = view
        .tblproperties
        .iter()
        .chain(&view.properties)
        .map(|entry| {
            project_table_property(&crate::ir::table_plan::table_property(
                source,
                entry.key_span,
                entry.value.as_ref(),
                entry.value_span,
                false,
            ))
        })
        .collect();
    if columns.is_empty()
        && definer.is_none()
        && sql_security.is_none()
        && security_invoker.is_none()
        && security_barrier.is_none()
        && check_option.is_none()
        && !secure
        && !interactive
        && data_source.is_none()
        && expectations.is_empty()
        && constraints.is_empty()
        && governance.row_access_policy.is_none()
        && governance.aggregation_policy.is_none()
        && governance.join_policy.is_none()
        && governance.tags.is_empty()
        && governance.contacts.is_empty()
        && data_metric_functions.is_empty()
        && !encrypted
        && schema_binding.is_none()
        && privacy_policy.is_none()
        && default_collation.is_none()
        && !temporary
        && !global_temporary
        && schema_mode.is_none()
        && !nocopy
        && replica_of.is_none()
        && metric.is_none()
        && comment.is_none()
        && location.is_none()
        && cluster_by.is_empty()
        && partition_by.is_empty()
        && physical.dist_style.is_none()
        && !physical.dist_key_present
        && physical.sort_key.is_none()
        && physical.backup.is_none()
        && properties.is_empty()
        && !row_access_policy_added
        && !masking_policy_added
        && !view.with_no_data
    {
        return None;
    }
    Some(ViewFacts {
        columns,
        definer,
        sql_security,
        security_invoker,
        security_barrier,
        check_option,
        secure,
        interactive,
        data_source,
        source_options,
        expectations,
        constraints,
        row_access_policy: governance.row_access_policy,
        aggregation_policy: governance.aggregation_policy,
        join_policy: governance.join_policy,
        tags: governance.tags,
        contacts: governance.contacts,
        data_metric_functions,
        encrypted,
        schema_binding,
        privacy_policy,
        temporary,
        global_temporary,
        schema_mode,
        nocopy,
        replica_of,
        metric,
        comment,
        location,
        cluster_by,
        partition_by,
        dist_style: physical.dist_style.map(project_dist_style),
        dist_key_present: physical.dist_key_present,
        sort_key: physical.sort_key.map(project_sort_key_spec),
        backup: physical.backup.map(project_backup_mode),
        default_collation,
        properties,
        row_access_policy_added,
        masking_policy_added,
        with_no_data: view.with_no_data,
        ..ViewFacts::default()
    })
}

/// The columns a view's column list names, as facts give a table's: the
/// name, and the type, `NOT NULL`, comment and masking policy (Snowflake's
/// `MASKING POLICY`, Databricks' `MASK`) the list writes for each.
pub(super) fn project_view_columns(
    columns: &[crate::ast::AstCreateViewColumn],
    source: &str,
) -> Vec<crate::facts::ddl::TableColumnFacts> {
    columns
        .iter()
        .map(|column| {
            let governance = project_column_governance(
                &crate::ir::table_plan::ColumnGovernanceIr {
                    mask_using: column.masking_policy_using.clone(),
                    projection_policy: column.projection_policy.clone(),
                    tags: column.tags.clone(),
                    options: column.options.clone(),
                    masked_with: None,
                    encryption: Vec::new(),
                    hidden: false,
                },
                source,
            );
            crate::facts::ddl::TableColumnFacts {
                name: span_to_ident_name(
                    column.name_span,
                    source,
                    crate::dialect::NameKind::Column,
                ),
                data_type: column
                    .data_type_read
                    .as_ref()
                    .map(|read| data_type_of(read, source))
                    .or_else(|| {
                        column.data_type.map(|span| {
                            classify_catalog_data_type(slice_span_text(source, span).trim())
                        })
                    }),
                not_null: column.not_null.is_some(),
                has_default: false,
                generated: false,
                identity: false,
                mask: column.masking_policy.as_ref().map(|policy| {
                    table_target_to_ref(&crate::ir::table_plan::target_from_name(source, policy))
                }),
                comment: column.comment.and_then(|span| written_string(span, source)),
                mask_using: governance.mask_using,
                projection_policy: governance.projection_policy,
                tags: governance.tags,
                data_policies: governance.data_policies,
                masked_with: governance.masked_with,
                encryption: governance.encryption,
                hidden: governance.hidden,
                default_value: None,
                generation: None,
                collation: None,
                identity_generation: None,
                identity_not_for_replication: false,
                generated_period: None,
                options: project_column_options(&column.options, source),
            }
        })
        .collect()
}

/// A collation as written: a string's text, or a name without its quotes.
pub(super) fn collation_text(span: Span, source: &str) -> crate::facts::identity::WrittenText {
    written_string(span, source).unwrap_or_else(|| {
        let written = slice_span_text(source, span)
            .trim_matches(|c| matches!(c, '"' | '`' | '[' | ']'))
            .to_string();
        crate::facts::identity::WrittenText::at(written, span)
    })
}

pub(super) fn project_identity_generation(
    generation: crate::ast::AstIdentityGeneration,
) -> crate::facts::ddl::IdentityGeneration {
    match generation {
        crate::ast::AstIdentityGeneration::Always => crate::facts::ddl::IdentityGeneration::Always,
        crate::ast::AstIdentityGeneration::ByDefault => {
            crate::facts::ddl::IdentityGeneration::ByDefault
        }
    }
}

/// The entries of a column's `OPTIONS (…)`, in public form.
pub(super) fn project_column_options(
    options: &[crate::ast::AstTableProperty],
    source: &str,
) -> Vec<SettingFacts> {
    options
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

/// What PostgreSQL's view options set: `security_invoker`,
/// `security_barrier` and `check_option`.
pub(super) struct PgViewOptions {
    security_invoker: Option<bool>,
    security_barrier: Option<bool>,
    check_option: Option<ViewCheckOption>,
}

/// [`PgViewOptions`] of the options of a `CREATE VIEW … WITH ( … )` or an
/// `ALTER VIEW … SET ( … )`; the last of an option wins.
pub(super) fn pg_view_options(
    options: &[crate::ast::AstObjectProperty],
    source: &str,
) -> PgViewOptions {
    let mut read = PgViewOptions {
        security_invoker: None,
        security_barrier: None,
        check_option: None,
    };
    for prop in options {
        let name = slice_span_text(source, prop.name_span);
        let value = prop.value_span.map(|s| slice_span_text(source, s));
        if name.eq_ignore_ascii_case("security_invoker") {
            read.security_invoker = pg_option_bool(value);
        } else if name.eq_ignore_ascii_case("security_barrier") {
            read.security_barrier = pg_option_bool(value);
        } else if name.eq_ignore_ascii_case("check_option") {
            let v = value.map(literal_value_or_name).unwrap_or_default();
            read.check_option = if v.eq_ignore_ascii_case("local") {
                Some(ViewCheckOption::Local)
            } else if v.eq_ignore_ascii_case("cascaded") {
                Some(ViewCheckOption::Cascaded)
            } else {
                None
            };
        }
    }
    read
}

/// The owner an `ALTER [MATERIALIZED] VIEW … [SET] OWNER TO` names at
/// `principal`, read as the dialect reads a grantee written with no keyword.
pub(super) fn view_new_owner(principal: Span, source: &str) -> PrincipalRef {
    project_grantee(
        &crate::ir::privilege_plan::unqualified_grantee(principal),
        source,
    )
}

/// Project the action an `ALTER VIEW` performs into [`ViewFacts`]: its
/// kind, and the policy attach / detach flags `ALTER TABLE` publishes in
/// [`TableFacts`]. Every action of the statement reaches `action`. With it,
/// the principal an `OWNER TO` makes the view's owner.
pub(crate) fn project_alter_view_facts(
    view: &crate::ast::AstAlterView,
    source: &str,
) -> (ViewFacts, Option<PrincipalRef>) {
    use crate::ast::AstAlterViewActionKind as K;
    use ViewAlterActionKind as A;
    let mut facts = ViewFacts {
        // MySQL's `DEFINER` and `SQL SECURITY` before `VIEW`.
        definer: view
            .definer
            .as_ref()
            .map(|d| definer_to_facts(&crate::ir::lower_definer(d, source))),
        sql_security: view.sql_security.as_ref().map(|s| match s.mode {
            crate::ast::ViewSqlSecurityMode::Definer => ViewSqlSecurity::Definer,
            crate::ast::ViewSqlSecurityMode::Invoker => ViewSqlSecurity::Invoker,
        }),
        ..ViewFacts::default()
    };
    let mut new_owner = None;
    let action = match &view.action.kind {
        K::OwnerTo { principal } => {
            new_owner = Some(view_new_owner(*principal, source));
            A::OwnerTo
        }
        K::AddRowAccessPolicy { .. } => {
            facts.row_access_policy_added = true;
            A::AddRowAccessPolicy
        }
        K::DropRowAccessPolicy { .. } => {
            facts.row_access_policy_removed = true;
            A::DropRowAccessPolicy
        }
        K::DropAllRowAccessPolicies { .. } => {
            facts.row_access_policy_removed = true;
            facts.drop_all_row_access_policies = true;
            A::DropAllRowAccessPolicies
        }
        K::UnsetAggregationPolicy { .. } => {
            facts.aggregation_policy_removed = true;
            A::UnsetAggregationPolicy
        }
        K::UnsetJoinPolicy { .. } => {
            facts.aggregation_policy_removed = true;
            A::UnsetJoinPolicy
        }
        K::AlterColumn {
            masking_policy,
            projection_policy,
            policy_unset,
            ..
        } => {
            facts.masking_policy_added = masking_policy.is_some() || projection_policy.is_some();
            facts.masking_policy_removed = policy_unset.is_some();
            A::AlterColumn
        }
        K::SetOptions { options, .. } => {
            let set = pg_view_options(options, source);
            facts.security_invoker = set.security_invoker;
            facts.security_barrier = set.security_barrier;
            facts.check_option = set.check_option;
            A::SetOptions
        }
        K::AlterColumnSetOptions { .. } => A::SetColumnOptions,
        K::RenameTo { .. } => A::Rename,
        K::RenameColumn { .. } => A::RenameColumn,
        K::SetSecure { .. } => A::SetSecure,
        K::UnsetSecure { .. } => A::UnsetSecure,
        K::SetComment { .. } => A::SetComment,
        K::UnsetComment { .. } => A::UnsetComment,
        K::SetChangeTracking { .. } => A::SetChangeTracking,
        K::SetTag { .. } => A::SetTag,
        K::UnsetTag { .. } => A::UnsetTag,
        K::SetAggregationPolicy { .. } => A::SetAggregationPolicy,
        K::SetJoinPolicy { .. } => A::SetJoinPolicy,
        K::AddColumn { .. } => A::AddColumn,
        K::DataMetricFunction { .. } => A::DataMetricFunction,
        K::Definition(definition) => {
            facts.columns = project_view_columns(&definition.columns, source);
            A::Definition
        }
        K::SetTblProperties { properties, .. } => {
            facts.properties = view_properties(properties, source);
            A::SetTblProperties
        }
        K::UnsetTblProperties { keys, .. } => {
            facts.properties = view_properties_unset(keys, source);
            A::UnsetTblProperties
        }
        K::OpaqueRemainder { .. } => A::Unknown,
    };
    facts.action = Some(action);
    (facts, new_owner)
}

/// `entries`, a `TBLPROPERTIES (…)` list's, as facts give a table's
/// properties.
pub(super) fn view_properties(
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

/// `keys`, an `UNSET TBLPROPERTIES (…)` list's, as facts give a table's
/// properties removed.
pub(super) fn view_properties_unset(keys: &[Span], source: &str) -> Vec<SettingFacts> {
    keys.iter()
        .map(|key| {
            project_table_property(&crate::ir::table_plan::table_property(
                source, *key, None, None, true,
            ))
        })
        .collect()
}

/// [`project_alter_view_facts`] for `ALTER MATERIALIZED VIEW`.
pub(crate) fn project_alter_materialized_view_facts(
    view: &crate::ast::AstAlterMaterializedView,
    source: &str,
) -> (ViewFacts, Option<PrincipalRef>) {
    use crate::ast::AstAlterMaterializedViewActionKind as K;
    use ViewAlterActionKind as A;
    let mut facts = ViewFacts::default();
    let mut new_owner = None;
    let action = match &view.action.kind {
        K::OwnerTo { principal } => {
            new_owner = Some(view_new_owner(*principal, source));
            A::OwnerTo
        }
        K::AddRowAccessPolicy { .. } => {
            facts.row_access_policy_added = true;
            A::AddRowAccessPolicy
        }
        K::DropRowAccessPolicy { .. } => {
            facts.row_access_policy_removed = true;
            A::DropRowAccessPolicy
        }
        K::DropAllRowAccessPolicies { .. } => {
            facts.row_access_policy_removed = true;
            facts.drop_all_row_access_policies = true;
            A::DropAllRowAccessPolicies
        }
        K::AlterColumn {
            masking_policy,
            projection_policy,
            policy_unset,
            ..
        } => {
            facts.masking_policy_added = masking_policy.is_some() || projection_policy.is_some();
            facts.masking_policy_removed = policy_unset.is_some();
            A::AlterColumn
        }
        K::SetOptions { .. } => A::SetOptions,
        K::RenameColumn { .. } => A::RenameColumn,
        K::RenameTo { .. } => A::Rename,
        K::SetSecure { .. } => A::SetSecure,
        K::UnsetSecure { .. } => A::UnsetSecure,
        K::SetComment { .. } => A::SetComment,
        K::UnsetComment { .. } => A::UnsetComment,
        K::SetTag { .. } => A::SetTag,
        K::UnsetTag { .. } => A::UnsetTag,
        K::SetTblProperties { properties, .. } => {
            facts.properties = view_properties(properties, source);
            A::SetTblProperties
        }
        K::UnsetTblProperties { keys, .. } => {
            facts.properties = view_properties_unset(keys, source);
            A::UnsetTblProperties
        }
        K::OpaqueRemainder { .. } => A::Unknown,
    };
    facts.action = Some(action);
    (facts, new_owner)
}

/// Normalize a PostgreSQL boolean option literal (`true`/`false`, `on`/`off`,
/// `yes`/`no`, `1`/`0`, optionally quoted). A bare option with no `= value`
/// enables it, per PostgreSQL option semantics. Unrecognized spellings stay
/// unset rather than guessing.
pub(super) fn pg_option_bool(value: Option<&str>) -> Option<bool> {
    let Some(raw) = value else {
        return Some(true);
    };
    let v = literal_value_or_name(raw);
    if v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("on")
        || v.eq_ignore_ascii_case("yes")
        || v == "1"
    {
        Some(true)
    } else if v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("off")
        || v.eq_ignore_ascii_case("no")
        || v == "0"
    {
        Some(false)
    } else {
        None
    }
}

/// Narrow closed enum naming the VIEW lifecycle statements that
/// [`derive_facts_from_view_ddl_plan`] dispatches on. The variant is
/// resolved from the `AstStmt` at the dispatch site (a CREATE VIEW is
/// `AstStmt::CreateView`, a DROP VIEW arrives via the generic
/// `AstStmt::Drop` filtered by `classify_drop_object == ObjectKind::View`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViewDdlKind {
    CreateView,
    AlterView,
    DropView,
    CreateMaterializedView,
    AlterMaterializedView,
    DropMaterializedView,
}

impl ViewDdlKind {
    /// What the statement does to the view.
    pub(crate) fn action(self) -> DdlAction {
        match self {
            ViewDdlKind::CreateView | ViewDdlKind::CreateMaterializedView => DdlAction::Create,
            ViewDdlKind::AlterView | ViewDdlKind::AlterMaterializedView => DdlAction::Alter,
            ViewDdlKind::DropView | ViewDdlKind::DropMaterializedView => DdlAction::Drop,
        }
    }
}

/// Build a public `StatementFacts` for a view-lifecycle statement. The caller selects the [`ViewDdlKind`]
/// from the originating `AstStmt` variant. The projection exposes the
/// structural inputs the VIEW-* rules compose against — namely
/// `ddl.options.or_replace` and `ddl.options.cascade`.
pub fn derive_facts_from_view_ddl_plan(
    plan: &crate::ir::DdlPlan,
    kind: ViewDdlKind,
    source: &str,
) -> StatementFacts {
    let stmt_kind = match kind {
        ViewDdlKind::CreateView => StatementKind::CreateView,
        ViewDdlKind::AlterView => StatementKind::AlterView,
        ViewDdlKind::DropView => StatementKind::DropView,
        ViewDdlKind::CreateMaterializedView => StatementKind::CreateMaterializedView,
        ViewDdlKind::AlterMaterializedView => StatementKind::AlterMaterializedView,
        ViewDdlKind::DropMaterializedView => StatementKind::DropMaterializedView,
    };
    let action = kind.action();
    let object_kind = match kind {
        ViewDdlKind::CreateMaterializedView
        | ViewDdlKind::AlterMaterializedView
        | ViewDdlKind::DropMaterializedView => ObjectKind::MaterializedView,
        ViewDdlKind::CreateView | ViewDdlKind::AlterView | ViewDdlKind::DropView => {
            ObjectKind::View
        }
    };
    let target = plan.target.as_ref().map(|t| {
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
    });
    let ddl = DdlFacts {
        targets: Vec::new(),
        action,
        object_kind,
        target,
        options: DdlOptions {
            if_exists: plan.options.if_exists,
            temporary: plan.options.temporary,
            volatile: plan.options.volatile,
            recursive: plan.options.recursive,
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
            .map(|t| ObjectRef::new(object_kind, ddl_target_name(t)))
            .collect(),
    };
    StatementFacts {
        declare: None,
        call: None,
        kind: stmt_kind,
        source_span: Some(plan.span),
        query: None,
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
        locations: named_locations(&plan.locations, source),
        nested_queries: Vec::new(),
    }
}
