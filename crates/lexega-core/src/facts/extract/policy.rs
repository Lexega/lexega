// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of policies: `CREATE` / `ALTER` / `DROP` of each kind, the shape of
//! each policy's body, and policy attachments.

use super::*;
use crate::ast::{AstExpr, AstLiteral, AstWritten};
use crate::context::node_metadata::IdentKey;
use crate::dialect::CastOverLength;
use crate::facts::algebra::AlgebraFacts;
use crate::facts::catalog::CatalogTag;
use crate::facts::ddl::{DdlAction, DdlFacts, DdlOptions};
use crate::facts::expr::{
    BinaryOp, BinaryOpExpr, CastExpr, Expr, FuncCallExpr, LogicalChainExpr, LogicalChainOp,
    NamedArgument, NestedQueries, ParameterKind, ParameterRef, SubqueryExpr, SubqueryKind, UnaryOp,
    UnaryOpExpr,
};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{ColumnRef, IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::literal::{DataType, DataTypeKind, LiteralValue};
use crate::facts::policy::{
    AggregationPolicyFacts, AuthenticationPolicyFacts, IpListEntry, JoinPolicyFacts,
    MaskTerminalFlow, MaskingPolicyFacts, NetworkPolicyFacts, PasswordPolicyComplexityClass,
    PasswordPolicyFacts, PasswordPolicyField, PolicyBodySemantics, PolicyCommentChange,
    PolicyDefaultResult, PolicyFacts, PolicyKind, PolicyPredicate, PolicyVariantFacts,
    ProjectionPolicyFacts, RowAccessPolicyFacts, SessionPolicyFacts, SessionPolicyField,
};
use crate::facts::policy_attachment::{
    PolicyAttachmentFacts, PolicyAttachmentPrincipalKind, PolicyAttachmentTargetKind,
    PolicyAttachmentVerb,
};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::ir::catalog::{names_dialects_function_in, ArgumentEvaluation, ChosenArguments};
use crate::ir::normalize::dialect_in_force;
use crate::ir::policy_attachment_plan::{
    PolicyAttachmentPlan, PolicyAttachmentPrincipal as IrPolicyAttachmentPrincipal,
    PolicyAttachmentTarget as IrPolicyAttachmentTarget,
    PolicyAttachmentVerb as IrPolicyAttachmentVerb,
};
use crate::ir::span_extract::{
    literal_value_or_name, literal_value_or_text, string_literal_text, string_literal_value,
};
use crate::ir::{
    AggregationPolicyShape, AuthenticationPolicyShape, MaskingPolicyShape, NetworkPolicyShape,
    PasswordPolicyFieldIr, PasswordPolicyShape, PgPolicyCommandIr, PgPolicyPermissivenessIr,
    PolicyAction, PolicyCommentAction, PolicyKindIr, PolicyPlan, PolicyPlanVariant,
    ProjectionPolicyShape, RowAccessPolicyShape, SessionPolicyFieldIr, SessionPolicyShape,
};
use crate::lexer::token::Span;

// ---------------------------------------------------------------------------
// Policy-attachment projection.
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`PolicyAttachmentPlan`]. Catalog is not consulted — the closed-enum
/// AST already carries the full structural data the AUTHPOL-attachment
/// rules need.
///
/// Standalone entry point used by the `analyze_policy_attachment_facts`
/// pipeline.
pub fn derive_facts_from_policy_attachment_plan(
    plan: &PolicyAttachmentPlan,
    source: &str,
) -> StatementFacts {
    project_policy_attachment_statement(plan, source)
}

pub(super) fn project_policy_attachment_statement(
    plan: &PolicyAttachmentPlan,
    source: &str,
) -> StatementFacts {
    let kind = match plan.principal {
        IrPolicyAttachmentPrincipal::User { .. } => StatementKind::AlterUser,
        IrPolicyAttachmentPrincipal::Account => StatementKind::AlterAccount,
    };
    let attachment = project_policy_attachment_facts(plan, source);
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(plan.span),
        query: None,
        ddl: None,
        privilege: None,
        policy: None,
        integration: None,
        policy_attachment: Some(attachment),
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

pub(super) fn project_policy_attachment_facts(
    plan: &PolicyAttachmentPlan,
    source: &str,
) -> PolicyAttachmentFacts {
    let verb = match plan.verb {
        IrPolicyAttachmentVerb::Set => PolicyAttachmentVerb::Set,
        IrPolicyAttachmentVerb::Unset => PolicyAttachmentVerb::Unset,
    };
    let (principal_kind, principal_name) = match &plan.principal {
        IrPolicyAttachmentPrincipal::User { name_span } => (
            PolicyAttachmentPrincipalKind::User,
            Some(span_to_ident_name(
                *name_span,
                source,
                crate::dialect::NameKind::Principal,
            )),
        ),
        IrPolicyAttachmentPrincipal::Account => (PolicyAttachmentPrincipalKind::Account, None),
    };
    let (target_kind, policy) = match &plan.target {
        IrPolicyAttachmentTarget::AuthenticationPolicy { policy_name_span } => (
            PolicyAttachmentTargetKind::AuthenticationPolicy,
            policy_name_span.map(|sp| parse_table_ref(sp, source)),
        ),
    };
    PolicyAttachmentFacts {
        verb,
        principal_kind,
        principal_name,
        target_kind,
        policy,
    }
}

// ---------------------------------------------------------------------------
// Policy DDL dialect-origin tag.
// ---------------------------------------------------------------------------

/// Dialect-of-origin discriminator for [`crate::ir::PolicyPlan`].
///
/// Most policy DDL statements (CREATE/ALTER/DROP MASKING / NETWORK /
/// SESSION / PASSWORD / AUTHENTICATION / AGGREGATION / PROJECTION /
/// ROW ACCESS POLICY) project 1:1 from `PolicyKindIr` to a single
/// `StatementKind`. Row-access policy is the exception: PostgreSQL
/// `CREATE/ALTER/DROP POLICY name ON table` and Snowflake / BigQuery
/// `CREATE/ALTER/DROP ROW ACCESS POLICY name` both share
/// `PolicyKindIr::RowAccess` in the IR (correctly — they are the same
/// concept) but project to **different** `StatementKind`s
/// (`Pg{Create,Alter,Drop}Policy` vs `{Create,Alter,Drop}RowAccessPolicy`)
/// so the right family of rules fires.
///
/// The IR plan itself stays dialect-clean. The dialect is
/// recovered at the `analyze_ddl_facts` dispatch site (which knows the
/// dialect via the originating `AstStmt` variant — `CreatePgPolicy` is
/// constructed only by the PG parser) and passed explicitly to
/// [`derive_facts_from_policy_plan`]. Same pattern as [`DdlPlanKind`] /
/// [`MssqlDdlKind`] for DDL statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyDialectOrigin {
    /// Snowflake / BigQuery policy DDL. The default for every policy
    /// kind except PG row-level security.
    Standard,
    /// PostgreSQL `CREATE/ALTER/DROP POLICY name ON table` row-level
    /// security. Routes through `PolicyKindIr::RowAccess` in the IR
    /// but projects to `Pg{Create,Alter,Drop}Policy` StatementKind.
    Postgres,
}

// ---------------------------------------------------------------------------
// Policy projection (CREATE / ALTER / DROP <policy-kind> POLICY).
// ---------------------------------------------------------------------------

/// Build a public `StatementFacts` directly from a lowered
/// [`PolicyPlan`].
/// catalog is not consulted; the typed plan carries everything the
/// public schema needs.
///
/// `origin` carries the dialect of origin (built at the
/// `analyze_ddl_facts` dispatch site from the originating `AstStmt`
/// variant — see [`PolicyDialectOrigin`]). Only used by row-access
/// policy projection, where PG and Snowflake / BigQuery share the same
/// `PolicyKindIr::RowAccess` but map to different `StatementKind`s.
pub fn derive_facts_from_policy_plan(
    plan: &PolicyPlan,
    origin: PolicyDialectOrigin,
    expressions: ExpressionReader<'_>,
) -> StatementFacts {
    let source = expressions.source;
    let kind = match origin {
        PolicyDialectOrigin::Postgres => match plan.action {
            PolicyAction::Create => StatementKind::PgCreatePolicy,
            PolicyAction::Alter => StatementKind::PgAlterPolicy,
            PolicyAction::Drop => StatementKind::PgDropPolicy,
        },
        PolicyDialectOrigin::Standard => policy_statement_kind(plan.policy_kind, plan.action),
    };
    let cascade = match &plan.variant {
        PolicyPlanVariant::DropOnly { cascade, .. } => *cascade,
        PolicyPlanVariant::Password(_)
        | PolicyPlanVariant::Session(_)
        | PolicyPlanVariant::Network(_)
        | PolicyPlanVariant::Authentication(_)
        | PolicyPlanVariant::Aggregation(_)
        | PolicyPlanVariant::Projection(_)
        | PolicyPlanVariant::JoinPolicy(_)
        | PolicyPlanVariant::Masking(_)
        | PolicyPlanVariant::RowAccess(_) => false,
    };
    let policy = project_policy_facts(plan, &expressions);
    let ddl = DdlFacts {
        targets: Vec::new(),
        action: match plan.action {
            PolicyAction::Create => DdlAction::Create,
            PolicyAction::Alter => DdlAction::Alter,
            PolicyAction::Drop => DdlAction::Drop,
        },
        object_kind: policy_kind_to_object_kind(plan.policy_kind),
        target: Some(policy_target(plan, source)),
        options: DdlOptions {
            if_exists: plan.if_exists,
            cascade,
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
            .renamed_to_span
            .map(|span| {
                ObjectRef::new(
                    policy_kind_to_object_kind(plan.policy_kind),
                    parse_table_ref(span, source),
                )
            })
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
        policy: Some(Box::new(policy)),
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
        nested_queries: expressions.into_nested(),
    }
}

pub(super) fn policy_statement_kind(kind: PolicyKindIr, action: PolicyAction) -> StatementKind {
    use PolicyKindIr as K;
    match (kind, action) {
        (K::Masking, PolicyAction::Create) => StatementKind::CreateMaskingPolicy,
        (K::Masking, PolicyAction::Alter) => StatementKind::AlterMaskingPolicy,
        (K::Masking, PolicyAction::Drop) => StatementKind::DropMaskingPolicy,
        (K::RowAccess, PolicyAction::Create) => StatementKind::CreateRowAccessPolicy,
        (K::RowAccess, PolicyAction::Alter) => StatementKind::AlterRowAccessPolicy,
        (K::RowAccess, PolicyAction::Drop) => StatementKind::DropRowAccessPolicy,
        (K::Network, PolicyAction::Create) => StatementKind::CreateNetworkPolicy,
        (K::Network, PolicyAction::Alter) => StatementKind::AlterNetworkPolicy,
        (K::Network, PolicyAction::Drop) => StatementKind::DropNetworkPolicy,
        (K::Session, PolicyAction::Create) => StatementKind::CreateSessionPolicy,
        (K::Session, PolicyAction::Alter) => StatementKind::AlterSessionPolicy,
        (K::Session, PolicyAction::Drop) => StatementKind::DropSessionPolicy,
        (K::Password, PolicyAction::Create) => StatementKind::CreatePasswordPolicy,
        (K::Password, PolicyAction::Alter) => StatementKind::AlterPasswordPolicy,
        (K::Password, PolicyAction::Drop) => StatementKind::DropPasswordPolicy,
        (K::Aggregation, PolicyAction::Create) => StatementKind::CreateAggregationPolicy,
        (K::Aggregation, PolicyAction::Alter) => StatementKind::AlterAggregationPolicy,
        (K::Aggregation, PolicyAction::Drop) => StatementKind::DropAggregationPolicy,
        (K::Projection, PolicyAction::Create) => StatementKind::CreateProjectionPolicy,
        (K::Projection, PolicyAction::Alter) => StatementKind::AlterProjectionPolicy,
        (K::Projection, PolicyAction::Drop) => StatementKind::DropProjectionPolicy,
        (K::JoinPolicy, PolicyAction::Create) => StatementKind::CreateJoinPolicy,
        (K::JoinPolicy, PolicyAction::Alter) => StatementKind::AlterJoinPolicy,
        (K::JoinPolicy, PolicyAction::Drop) => StatementKind::DropJoinPolicy,
        (K::Authentication, PolicyAction::Create) => StatementKind::CreateAuthenticationPolicy,
        (K::Authentication, PolicyAction::Alter) => StatementKind::AlterAuthenticationPolicy,
        (K::Authentication, PolicyAction::Drop) => StatementKind::DropAuthenticationPolicy,
    }
}

pub(super) fn policy_kind_to_object_kind(kind: PolicyKindIr) -> ObjectKind {
    match kind {
        PolicyKindIr::Masking => ObjectKind::MaskingPolicy,
        PolicyKindIr::RowAccess => ObjectKind::RowAccessPolicy,
        PolicyKindIr::Network => ObjectKind::NetworkPolicy,
        PolicyKindIr::Session => ObjectKind::SessionPolicy,
        PolicyKindIr::Password => ObjectKind::PasswordPolicy,
        PolicyKindIr::Aggregation => ObjectKind::AggregationPolicy,
        PolicyKindIr::Projection => ObjectKind::ProjectionPolicy,
        PolicyKindIr::JoinPolicy => ObjectKind::JoinPolicy,
        PolicyKindIr::Authentication => ObjectKind::AuthenticationPolicy,
    }
}

pub(super) fn ir_policy_kind_to_facts(kind: PolicyKindIr) -> PolicyKind {
    match kind {
        PolicyKindIr::Masking => PolicyKind::Masking,
        PolicyKindIr::RowAccess => PolicyKind::RowAccess,
        PolicyKindIr::Network => PolicyKind::Network,
        PolicyKindIr::Session => PolicyKind::Session,
        PolicyKindIr::Password => PolicyKind::Password,
        PolicyKindIr::Aggregation => PolicyKind::Aggregation,
        PolicyKindIr::Projection => PolicyKind::Projection,
        PolicyKindIr::JoinPolicy => PolicyKind::JoinPolicy,
        PolicyKindIr::Authentication => PolicyKind::Authentication,
    }
}

pub(super) fn policy_target(plan: &PolicyPlan, source: &str) -> ObjectRef {
    ObjectRef::new(
        policy_kind_to_object_kind(plan.policy_kind),
        parse_table_ref(plan.policy_name_span, source),
    )
}

pub(super) fn project_policy_facts(
    plan: &PolicyPlan,
    expressions: &ExpressionReader<'_>,
) -> PolicyFacts {
    let source = expressions.source;
    let action = match plan.action {
        PolicyAction::Create => DdlAction::Create,
        PolicyAction::Alter => DdlAction::Alter,
        PolicyAction::Drop => DdlAction::Drop,
    };
    let renamed_to = plan.renamed_to_span.map(|sp| {
        IdentName::written_as(
            slice_span_text(source, sp).trim(),
            sp,
            crate::dialect::NameKind::Relation,
        )
    });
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
            // Best-effort: if the value isn't a quoted string literal,
            // fall back to the trimmed raw text rather than dropping the
            // value — rules predicate on `kind: set` regardless.
            let text = crate::ir::policy_plan::comment_text_from_value_span(*value_span, source)
                .unwrap_or_else(|| slice_span_text(source, *value_span).trim().to_string());
            PolicyCommentChange::Set { text }
        }
        PolicyCommentAction::Unset => PolicyCommentChange::Unset,
    };
    let variant = project_policy_variant(plan, expressions);

    PolicyFacts {
        kind: ir_policy_kind_to_facts(plan.policy_kind),
        action,
        target: policy_target(plan, source),
        body_semantics: PolicyBodySemantics::Opaque {
            reason: crate::facts::policy::PolicyBodyOpaqueReason::UnparsedExpression,
        },
        variant,
        renamed_to,
        set_tags,
        unset_tags,
        comment,
    }
}

pub(super) fn project_policy_variant(
    plan: &PolicyPlan,
    expressions: &ExpressionReader<'_>,
) -> PolicyVariantFacts {
    let source = expressions.source;
    match &plan.variant {
        PolicyPlanVariant::Password(shape) => {
            PolicyVariantFacts::Password(project_password_shape(shape))
        }
        PolicyPlanVariant::Session(shape) => {
            PolicyVariantFacts::Session(project_session_shape(shape))
        }
        PolicyPlanVariant::Network(shape) => {
            PolicyVariantFacts::Network(project_network_shape(shape, source))
        }
        PolicyPlanVariant::Authentication(shape) => {
            PolicyVariantFacts::Authentication(project_auth_shape(shape, source))
        }
        PolicyPlanVariant::Aggregation(shape) => PolicyVariantFacts::Aggregation(
            project_aggregation_shape(shape, plan.node_id, expressions),
        ),
        PolicyPlanVariant::Projection(shape) => PolicyVariantFacts::Projection(
            project_projection_shape(shape, plan.node_id, expressions),
        ),
        PolicyPlanVariant::JoinPolicy(shape) => {
            PolicyVariantFacts::JoinPolicy(project_join_shape(shape, plan.node_id, expressions))
        }
        PolicyPlanVariant::Masking(shape) => {
            PolicyVariantFacts::Masking(project_masking_shape(shape, plan.node_id, expressions))
        }
        PolicyPlanVariant::RowAccess(shape) => PolicyVariantFacts::RowAccess(
            project_row_access_shape(shape, plan.node_id, expressions),
        ),
        // DROP statements have no per-kind body. Project to the empty
        // facts for the corresponding kind; the kind comes from
        // `plan.policy_kind` since `DropOnly` carries no payload.
        PolicyPlanVariant::DropOnly { .. } => match plan.policy_kind {
            PolicyKindIr::Password => PolicyVariantFacts::Password(PasswordPolicyFacts::default()),
            PolicyKindIr::Session => PolicyVariantFacts::Session(SessionPolicyFacts::default()),
            PolicyKindIr::Network => PolicyVariantFacts::Network(NetworkPolicyFacts::default()),
            PolicyKindIr::Authentication => {
                PolicyVariantFacts::Authentication(AuthenticationPolicyFacts::default())
            }
            PolicyKindIr::Aggregation => {
                PolicyVariantFacts::Aggregation(AggregationPolicyFacts::default())
            }
            PolicyKindIr::Projection => {
                PolicyVariantFacts::Projection(ProjectionPolicyFacts::default())
            }
            PolicyKindIr::JoinPolicy => PolicyVariantFacts::JoinPolicy(JoinPolicyFacts::default()),
            PolicyKindIr::Masking => PolicyVariantFacts::Masking(MaskingPolicyFacts::default()),
            PolicyKindIr::RowAccess => {
                PolicyVariantFacts::RowAccess(RowAccessPolicyFacts::default())
            }
        },
    }
}

pub(super) fn project_aggregation_shape(
    s: &AggregationPolicyShape,
    node: crate::ast::NodeId,
    expressions: &ExpressionReader<'_>,
) -> AggregationPolicyFacts {
    let results = constraint_results(s.body.as_deref(), node, expressions, |name, settings| {
        if is_named(name, "NO_AGGREGATION_CONSTRAINT") {
            Says::only(PolicyDefaultResult::Permits)
        } else if is_named(name, "AGGREGATION_CONSTRAINT") {
            Says {
                group_size: group_size(written_setting(settings, "MIN_GROUP_SIZE")),
                ..Says::only(PolicyDefaultResult::Restricts)
            }
        } else {
            Says::only(PolicyDefaultResult::NotKnown)
        }
    });
    AggregationPolicyFacts {
        arguments: Vec::new(),
        min_group_size: results
            .iter()
            .filter_map(|result| result.says.group_size)
            .min(),
        default_result: default_result(&results),
        has_no_aggregation_constraint: permits_by_default(&results),
        has_conditional_body: is_conditional(&results),
        had_body_change: s.had_body_change,
    }
}

pub(super) fn project_projection_shape(
    s: &ProjectionPolicyShape,
    node: crate::ast::NodeId,
    expressions: &ExpressionReader<'_>,
) -> ProjectionPolicyFacts {
    let results = constraint_results(s.body.as_deref(), node, expressions, |name, settings| {
        if !is_named(name, "PROJECTION_CONSTRAINT") {
            return Says::only(PolicyDefaultResult::NotKnown);
        }
        let enforcement = match written_setting(settings, "ENFORCEMENT") {
            WrittenValue::Text(text) => Some(!text.trim().eq_ignore_ascii_case("NONE")),
            WrittenValue::Truth(_)
            | WrittenValue::Whole(_)
            | WrittenValue::Null
            | WrittenValue::Another
            | WrittenValue::NotKnown => None,
        };
        let allow = truth_setting(settings, "ALLOW");
        let does = match (allow, enforcement) {
            (Some(true), _) | (_, Some(false)) => PolicyDefaultResult::Permits,
            (Some(false), Some(true) | None) => PolicyDefaultResult::Restricts,
            (None, Some(true) | None) => PolicyDefaultResult::NotKnown,
        };
        Says {
            allows: allow == Some(true),
            enforces: enforcement == Some(true),
            ..Says::only(does)
        }
    });
    ProjectionPolicyFacts {
        arguments: Vec::new(),
        has_allow_list: results.iter().any(|result| result.says.allows),
        default_result: default_result(&results),
        has_enforcement_disabled: permits_by_default(&results),
        has_enforcement_enabled: results.iter().any(|result| result.says.enforces),
        has_conditional_body: is_conditional(&results),
        had_body_change: s.had_body_change,
    }
}

pub(super) fn project_join_shape(
    s: &crate::ir::JoinPolicyShape,
    node: crate::ast::NodeId,
    expressions: &ExpressionReader<'_>,
) -> JoinPolicyFacts {
    let results = constraint_results(s.body.as_deref(), node, expressions, |name, settings| {
        let required = is_named(name, "JOIN_CONSTRAINT")
            .then(|| truth_setting(settings, "JOIN_REQUIRED"))
            .flatten();
        Says::only(match required {
            Some(true) => PolicyDefaultResult::Restricts,
            Some(false) => PolicyDefaultResult::Permits,
            None => PolicyDefaultResult::NotKnown,
        })
    });
    JoinPolicyFacts {
        has_join_required: results
            .iter()
            .any(|result| result.says.does == PolicyDefaultResult::Restricts),
        default_result: default_result(&results),
        has_join_not_required: permits_by_default(&results),
        has_conditional_body: is_conditional(&results),
        had_body_change: s.had_body_change,
    }
}

pub(super) fn project_masking_shape(
    s: &MaskingPolicyShape,
    node: crate::ast::NodeId,
    expressions: &ExpressionReader<'_>,
) -> MaskingPolicyFacts {
    let source = expressions.source;
    let arguments: Vec<crate::facts::policy::PolicyArgument> = s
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
    let parameters: Vec<Span> = s.arguments.iter().map(|a| a.name_span).collect();
    let of = Of {
        node,
        parameters: &parameters,
        table: None,
    };
    let body = s.body.as_deref().map(|body| expressions.value(body, of));
    let (body_terminal_returns, body_terminal_flows) =
        returned_values(body.as_ref(), &arguments, expressions);
    MaskingPolicyFacts {
        arguments,
        exempt_other_policies: s.exempt_other_policies,
        body,
        body_terminal_returns,
        body_terminal_flows,
        ..MaskingPolicyFacts::default()
    }
}

pub(super) fn project_row_access_shape(
    s: &RowAccessPolicyShape,
    node: crate::ast::NodeId,
    expressions: &ExpressionReader<'_>,
) -> RowAccessPolicyFacts {
    let source = expressions.source;
    let arguments: Vec<crate::facts::policy::PolicyArgument> = s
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
    let parameters: Vec<Span> = s.arguments.iter().map(|a| a.name_span).collect();
    let of = Of {
        node,
        parameters: &parameters,
        table: s.on_table_span,
    };
    // Structural projection of the policy body. The body is lowered
    // through the IR predicate algebra; any sub-expression the IR
    // proves equivalent to a boolean literal surfaces as
    // `Expr::Literal(Bool { value })` so rules that compose over
    // `body_terminal_returns` see the same structural primitive
    // regardless of whether the SQL spelled the constant directly
    // (`-> TRUE`) or through a foldable predicate (`USING (1 = 1)`,
    // `CASE WHEN … THEN TRUE ELSE TRUE END`, etc.). The IR does the
    // folding; the projection surfaces the folded shape.
    let body = s
        .body
        .as_deref()
        .map(|body| expressions.condition(body, of));
    let (body_terminal_returns, _) = returned_values(body.as_ref(), &arguments, expressions);
    let using_predicate = s
        .using
        .as_deref()
        .map(|using| project_pg_policy_predicate(expressions.condition(using, of), expressions));
    let check_predicate = s
        .check
        .as_deref()
        .map(|check| project_pg_policy_predicate(expressions.condition(check, of), expressions));
    let permissiveness = s.permissiveness.map(project_pg_permissiveness_to_facts);
    let command = s.command.map(project_pg_command_to_facts);
    let applies_to = s
        .roles
        .iter()
        .filter_map(|span| source.get(span.start as usize..span.end as usize))
        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Principal))
        .collect();
    RowAccessPolicyFacts {
        arguments,
        body,
        body_terminal_returns,
        using_predicate,
        check_predicate,
        permissiveness,
        command,
        applies_to,
        ..RowAccessPolicyFacts::default()
    }
}

/// A `USING` or `WITH CHECK` whose condition is `body`.
pub(super) fn project_pg_policy_predicate(
    body: Expr,
    expressions: &ExpressionReader<'_>,
) -> PolicyPredicate {
    let (body_terminal_returns, _) = returned_values(Some(&body), &[], expressions);
    PolicyPredicate {
        body,
        // `body_semantics` is retained for schema compatibility but
        // every rule consuming it has migrated to compose against
        // `body_terminal_returns`. Set to `Opaque` until the field
        // can be removed in a coordinated schema-version bump.
        body_semantics: PolicyBodySemantics::Opaque {
            reason: crate::facts::policy::PolicyBodyOpaqueReason::UnparsedExpression,
        },
        body_terminal_returns,
    }
}

pub(super) fn project_pg_permissiveness_to_facts(
    p: PgPolicyPermissivenessIr,
) -> crate::facts::policy::PgPolicyPermissiveness {
    use crate::facts::policy::PgPolicyPermissiveness as P;
    match p {
        PgPolicyPermissivenessIr::Permissive => P::Permissive,
        PgPolicyPermissivenessIr::Restrictive => P::Restrictive,
    }
}

pub(super) fn project_pg_command_to_facts(
    c: PgPolicyCommandIr,
) -> crate::facts::policy::PgPolicyCommand {
    use crate::facts::policy::PgPolicyCommand as C;
    match c {
        PgPolicyCommandIr::All => C::All,
        PgPolicyCommandIr::Select => C::Select,
        PgPolicyCommandIr::Insert => C::Insert,
        PgPolicyCommandIr::Update => C::Update,
        PgPolicyCommandIr::Delete => C::Delete,
    }
}

// ---------------------------------------------------------------------------
// The values a policy's body, or a function's, returns.
// ---------------------------------------------------------------------------

/// When a body returns a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReturnedWhen {
    /// Where a condition of the body holds.
    Condition,
    /// Where none does: what everyone its conditions do not name receives.
    Default,
    /// By how the body's values compare, or which of them is NULL.
    NotTold,
}

impl ReturnedWhen {
    /// Of a value returned `inner` within a value returned `self`.
    fn then(self, inner: Self) -> Self {
        match (self, inner) {
            (Self::Condition, _) | (_, Self::Condition) => Self::Condition,
            (Self::NotTold, _) | (_, Self::NotTold) => Self::NotTold,
            (Self::Default, Self::Default) => Self::Default,
        }
    }

    /// Whether only those a condition names receive the value.
    fn needs_condition(self) -> bool {
        match self {
            Self::Condition => true,
            Self::Default | Self::NotTold => false,
        }
    }
}

/// A value a body can return.
#[derive(Debug, Clone)]
pub(super) struct Returned<'e> {
    /// `None`: NULL, which nothing in the body writes.
    value: Option<&'e Expr>,
    pub(super) when: ReturnedWhen,
    /// The casts the value passes, the innermost last.
    casts: Vec<&'e CastExpr>,
    /// The parameter that is NULL wherever the value is returned.
    null_parameter: Option<u32>,
}

impl<'e> Returned<'e> {
    /// The value alone, as the facts list it.
    fn expr(&self) -> Expr {
        match self.value {
            Some(value) => value.clone(),
            // Which no literal writes.
            None => Expr::Literal {
                literal: LiteralValue::Null,
                origin: TextOrigin::Plain,
            },
        }
    }

    /// The same place, giving `value` where `when` says.
    fn giving(&self, value: Option<&'e Expr>, when: ReturnedWhen) -> Self {
        Self {
            value,
            when: self.when.then(when),
            ..self.clone()
        }
    }

    fn null_where(mut self, parameter: Option<u32>) -> Self {
        self.null_parameter = self.null_parameter.or(parameter);
        self
    }
}

/// What a value is beside the parameters of the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kept {
    /// The parameter at this position, unchanged.
    Parameter(u32),
    /// Another value than any parameter: a constant, or what an operator or
    /// a function of the database's own makes of one.
    Other,
    /// Not known: a user's function gives it, or a query of a table.
    NotKnown,
}

/// Tells the values a body returns, and which are its parameters.
pub(super) struct BodyReader<'r> {
    pub(super) functions: &'r crate::ir::FunctionCatalog,
    /// The queries the expressions read hold.
    pub(super) nested: &'r NestedQueries,
    pub(super) arguments: &'r [crate::facts::policy::PolicyArgument],
    pub(super) cast_over_length: CastOverLength,
}

impl<'r> BodyReader<'r> {
    /// Every value `body` can return, in the order written.
    pub(super) fn returned<'e>(&'e self, body: &'e Expr) -> Vec<Returned<'e>> {
        let mut out = Vec::new();
        let at = Returned {
            value: Some(body),
            when: ReturnedWhen::Default,
            casts: Vec::new(),
            null_parameter: None,
        };
        self.collect(body, at, &mut out);
        out
    }

    /// [`BodyReader::returned`] of `expr`, returned as `at` says.
    fn collect<'e>(&'e self, expr: &'e Expr, at: Returned<'e>, out: &mut Vec<Returned<'e>>) {
        match expr {
            Expr::Cast { cast } => {
                let mut at = at;
                at.casts.push(cast);
                self.collect(&cast.expr, at, out);
            }
            Expr::Case { case } => {
                let mut rest = at;
                for branch in &case.branches {
                    // `CASE x WHEN y`: a comparison of the two.
                    let condition = case.operand.is_none().then_some(&branch.condition);
                    let Some(left) = self.collect_branch(condition, &branch.result, rest, out)
                    else {
                        return;
                    };
                    rest = left;
                }
                match &case.else_branch {
                    Some(other) => self.collect(other, rest, out),
                    None => out.push(rest.giving(None, ReturnedWhen::Default)),
                }
            }
            Expr::FuncCall { func_call } => match self.evaluation(func_call) {
                Some(evaluation) => self.collect_chosen(evaluation, expr, func_call, at, out),
                None => out.push(at.giving(Some(expr), ReturnedWhen::Default)),
            },
            Expr::Subquery { subquery } => match self.one_value(subquery) {
                Some(value) => self.collect(value, at, out),
                None => out.push(at.giving(Some(expr), ReturnedWhen::Default)),
            },
            // A value of its own.
            Expr::Column { .. }
            | Expr::Literal { .. }
            | Expr::BinaryOp { .. }
            | Expr::LogicalChain { .. }
            | Expr::OperatorChain { .. }
            | Expr::UnaryOp { .. }
            | Expr::Tuple { .. }
            | Expr::InList { .. }
            | Expr::QuantifiedCmp { .. }
            | Expr::Star { .. }
            | Expr::Collection { .. }
            | Expr::OuterColumn { .. }
            | Expr::Parameter { .. }
            | Expr::Window { .. }
            | Expr::FieldAccess { .. }
            | Expr::IndexAccess { .. }
            | Expr::SliceAccess { .. }
            | Expr::FullTextSearch { .. }
            | Expr::Opaque { .. } => out.push(at.giving(Some(expr), ReturnedWhen::Default)),
        }
    }

    /// Adds what `result` returns where `condition` holds (`None`: one that
    /// is not written as a condition), and gives where the values after it
    /// stand: `None` where it always holds, so that none is reached.
    fn collect_branch<'e>(
        &'e self,
        condition: Option<&'e Expr>,
        result: &'e Expr,
        rest: Returned<'e>,
        out: &mut Vec<Returned<'e>>,
    ) -> Option<Returned<'e>> {
        match condition.and_then(written_truth) {
            Some(true) => {
                self.collect(result, rest, out);
                None
            }
            Some(false) => Some(rest),
            None => {
                let null = |holds| condition.and_then(|condition| null_parameter(condition, holds));
                let met = rest
                    .giving(rest.value, ReturnedWhen::Condition)
                    .null_where(null(true));
                self.collect(result, met, out);
                Some(rest.null_where(null(false)))
            }
        }
    }

    /// Adds what `call`, written as `expr`, returns: a function whose value
    /// is one of its arguments, as `evaluation` says.
    fn collect_chosen<'e>(
        &'e self,
        evaluation: ArgumentEvaluation,
        expr: &'e Expr,
        call: &'e FuncCallExpr,
        at: Returned<'e>,
        out: &mut Vec<Returned<'e>>,
    ) {
        let leaf = |at: Returned<'e>| at.giving(Some(expr), ReturnedWhen::Default);
        let not_told = |at: &Returned<'e>| at.giving(at.value, ReturnedWhen::NotTold);
        let conditional = |at: &Returned<'e>| at.giving(at.value, ReturnedWhen::Condition);
        match evaluation.chooses {
            ChosenArguments::FirstNotNull => {
                let mut reached: Vec<&Expr> = Vec::new();
                for argument in call.args.iter().filter(|one| !is_null_literal(one)) {
                    reached.push(argument);
                    // No argument after it is reached.
                    if is_literal(argument) {
                        break;
                    }
                }
                match reached.as_slice() {
                    [] => out.push(at.giving(None, ReturnedWhen::Default)),
                    [one] => self.collect(one, at, out),
                    [_, _, ..] => {
                        let mut each = not_told(&at);
                        for argument in reached {
                            self.collect(argument, each.clone(), out);
                            each = each.null_where(written_parameter(argument));
                        }
                    }
                }
            }
            ChosenArguments::ByValue => {
                for argument in &call.args {
                    self.collect(argument, not_told(&at), out);
                }
            }
            ChosenArguments::ByCondition => match call.args.as_slice() {
                [condition, result, other] => {
                    if let Some(rest) = self.collect_branch(Some(condition), result, at, out) {
                        self.collect(other, rest, out);
                    }
                }
                [] | [_] | [_, _] | [_, _, _, _, ..] => out.push(leaf(at)),
            },
            ChosenArguments::ByNotNull => match call.args.as_slice() {
                [tested, _, other] if is_null_literal(tested) => self.collect(other, at, out),
                [tested, result, _] if is_literal(tested) => self.collect(result, at, out),
                [tested, result, other] => {
                    self.collect(result, conditional(&at), out);
                    self.collect(other, at.null_where(written_parameter(tested)), out);
                }
                [] | [_] | [_, _] | [_, _, _, _, ..] => out.push(leaf(at)),
            },
            ChosenArguments::ByPlace => {
                for argument in call.args.iter().skip(1) {
                    self.collect(argument, conditional(&at), out);
                }
                out.push(at.giving(None, ReturnedWhen::Default));
            }
            ChosenArguments::FirstOrNull => {
                for argument in call.args.iter().take(1) {
                    self.collect(argument, not_told(&at), out);
                }
                out.push(at.giving(None, ReturnedWhen::NotTold));
            }
            ChosenArguments::Results => {
                let arguments = call.args.iter().map(Some).collect();
                let Some(mut results) = evaluation.chosen(arguments) else {
                    return out.push(leaf(at));
                };
                // `DECODE(expr, search, result, …, default)`.
                let default = match call.args.len().is_multiple_of(2) {
                    true => results.pop(),
                    false => None,
                };
                for result in results {
                    self.collect(result, conditional(&at), out);
                }
                match default {
                    Some(default) => self.collect(default, at, out),
                    None => out.push(at.giving(None, ReturnedWhen::Default)),
                }
            }
        }
    }

    /// How a call evaluates its arguments, where its value is one of them.
    fn evaluation(&self, call: &FuncCallExpr) -> Option<ArgumentEvaluation> {
        let by_position =
            call.schema.is_none() && call.named_args.is_empty() && call.stages.is_empty();
        let name = IdentKey::new_as(&call.name.raw, crate::dialect::NameKind::Routine);
        self.functions
            .evaluation(&name)
            .filter(|evaluation| by_position && call.args.len() >= evaluation.least)
    }

    /// The value of a query that reads nothing: `(SELECT x)` is `x`.
    fn one_value(&self, subquery: &SubqueryExpr) -> Option<&Expr> {
        match subquery.kind {
            SubqueryKind::Scalar => self.nested.one_value_of(subquery.inner_facts),
            SubqueryKind::Exists
            | SubqueryKind::NotExists
            | SubqueryKind::InSubquery
            | SubqueryKind::NotInSubquery
            | SubqueryKind::Lateral
            | SubqueryKind::Any
            | SubqueryKind::All
            | SubqueryKind::FunctionInput => None,
        }
    }

    /// Whether `returned` is a parameter of the body, unchanged. Of a value
    /// that is one parameter and is returned only where another is NULL, what
    /// it is for the earlier: a mask's first is the column masked.
    pub(super) fn flow(&self, returned: &Returned<'_>) -> MaskTerminalFlow {
        let for_null = returned.null_parameter;
        match (self.kept_value(returned), for_null) {
            (Kept::Parameter(kept), Some(null)) if null < kept => {
                MaskTerminalFlow::ForNull { arg_position: null }
            }
            (Kept::Parameter(arg_position), _) => MaskTerminalFlow::Identity { arg_position },
            (Kept::Other | Kept::NotKnown, Some(arg_position)) => {
                MaskTerminalFlow::ForNull { arg_position }
            }
            (Kept::Other, None) => MaskTerminalFlow::Altered,
            (Kept::NotKnown, None) => MaskTerminalFlow::NotKnown,
        }
    }

    fn kept_value(&self, returned: &Returned<'_>) -> Kept {
        let value = returned
            .value
            .map_or(Kept::Other, |value| self.kept_leaf(value));
        let inner_first = returned.casts.iter().rev();
        inner_first.fold(value, |kept, cast| match kept {
            Kept::Parameter(position) => self.kept_through(cast, position),
            Kept::Other | Kept::NotKnown => kept,
        })
    }

    /// What `expr`, a part of a value, is: that of the values it can give
    /// where they are all alike.
    fn kept(&self, expr: &Expr) -> Kept {
        let returned = self.returned(expr);
        let mut each = returned.iter().map(|one| self.kept_value(one));
        let first = each.next().unwrap_or(Kept::NotKnown);
        match each.all(|one| one == first) {
            true => first,
            false => Kept::NotKnown,
        }
    }

    /// What a value [`BodyReader::returned`] gives is, before its casts.
    fn kept_leaf(&self, value: &Expr) -> Kept {
        match value {
            Expr::Parameter { parameter } => match (parameter.kind, parameter.position) {
                (ParameterKind::ProcArg, Some(position)) => Kept::Parameter(position),
                (ParameterKind::ProcArg, None) => Kept::NotKnown,
                (ParameterKind::Bind | ParameterKind::Variable | ParameterKind::SessionVar, _) => {
                    Kept::Other
                }
            },
            Expr::Literal { .. } => Kept::Other,
            Expr::BinaryOp { binary_op } => match binary_op.op.joins_text() {
                true => self.kept_joined([binary_op.left.as_ref(), binary_op.right.as_ref()]),
                false => Kept::Other,
            },
            Expr::OperatorChain { operator_chain } => {
                match operator_chain.operators.iter().all(BinaryOp::joins_text) {
                    true => self.kept_joined(&operator_chain.operands),
                    false => Kept::Other,
                }
            }
            Expr::UnaryOp { unary_op } => match unary_op.op {
                UnaryOp::Plus => self.kept(&unary_op.operand),
                UnaryOp::Not
                | UnaryOp::Negate
                | UnaryOp::IsNull
                | UnaryOp::IsNotNull
                | UnaryOp::IsTrue
                | UnaryOp::IsFalse
                | UnaryOp::IsUnknown
                | UnaryOp::IsNotUnknown => Kept::Other,
                // The parent row's value.
                UnaryOp::Prior => Kept::NotKnown,
            },
            Expr::FuncCall { func_call } => self.kept_call(func_call),
            // True or false.
            Expr::LogicalChain { .. }
            | Expr::InList { .. }
            | Expr::QuantifiedCmp { .. }
            | Expr::FullTextSearch { .. } => Kept::Other,
            // A part of a value, or values put together.
            Expr::FieldAccess { .. }
            | Expr::IndexAccess { .. }
            | Expr::SliceAccess { .. }
            | Expr::Tuple { .. }
            | Expr::Collection { .. } => Kept::Other,
            Expr::Subquery { subquery } => match subquery.kind {
                SubqueryKind::Exists
                | SubqueryKind::NotExists
                | SubqueryKind::InSubquery
                | SubqueryKind::NotInSubquery
                | SubqueryKind::Any
                | SubqueryKind::All => Kept::Other,
                SubqueryKind::Scalar | SubqueryKind::Lateral | SubqueryKind::FunctionInput => {
                    Kept::NotKnown
                }
            },
            // A name that is no parameter the statement declares, a value of
            // other rows, and text that is not read.
            Expr::Column { .. }
            | Expr::OuterColumn { .. }
            | Expr::Star { .. }
            | Expr::Window { .. }
            | Expr::Opaque { .. } => Kept::NotKnown,
            // Read as the values they give.
            Expr::Case { .. } | Expr::Cast { .. } => Kept::NotKnown,
        }
    }

    /// What `operands`, written one after another, are.
    fn kept_joined<'e>(&self, operands: impl IntoIterator<Item = &'e Expr>) -> Kept {
        let written: Vec<&Expr> = operands
            .into_iter()
            .filter(|operand| !is_empty_string_literal(operand))
            .collect();
        match written.as_slice() {
            [] => Kept::Other,
            [one] => self.kept(one),
            [_, _, ..] if written.iter().any(|operand| is_literal(operand)) => Kept::Other,
            [_, _, ..] => {
                match written
                    .iter()
                    .all(|operand| self.kept(operand) == Kept::Other)
                {
                    true => Kept::Other,
                    false => Kept::NotKnown,
                }
            }
        }
    }

    /// What a call is that gives none of its arguments as they are, unless
    /// it is written so that it does.
    fn kept_call(&self, call: &FuncCallExpr) -> Kept {
        let named = |names: &[&str]| {
            call.schema.is_none()
                && names
                    .iter()
                    .any(|name| call.name.normalized.eq_ignore_ascii_case(name))
        };
        if named(&["concat"]) {
            return self.kept_joined(&call.args);
        }
        // A slice as long as the value.
        if named(&["substr", "substring"]) {
            if let [text, from, length @ ..] = call.args.as_slice() {
                let kept = self.kept(text);
                let whole = is_integer_literal(from, 1)
                    && match length {
                        [] => true,
                        [length] => self.is_length_of(length, kept),
                        [_, _, ..] => false,
                    };
                if whole {
                    return kept;
                }
            }
        }
        if named(&["left", "right"]) {
            if let [text, length] = call.args.as_slice() {
                let kept = self.kept(text);
                if self.is_length_of(length, kept) {
                    return kept;
                }
            }
        }
        // The value as text, as a cast to text gives it.
        if named(&["to_varchar", "to_char"]) {
            if let [value] = call.args.as_slice() {
                return self.kept(value);
            }
        }
        let path = [IdentKey::new_as(
            &call.name.raw,
            crate::dialect::NameKind::Routine,
        )];
        let own = call.catalog_resolved
            || (call.schema.is_none()
                && names_dialects_function_in(&path, dialect_in_force().as_ref(), self.functions));
        // A user's function given nothing gives no parameter back.
        match own || (call.args.is_empty() && call.named_args.is_empty()) {
            true => Kept::Other,
            false => Kept::NotKnown,
        }
    }

    /// Whether `expr` is the length of the parameter `of`.
    fn is_length_of(&self, expr: &Expr, of: Kept) -> bool {
        let call = match shape(expr) {
            Shape::Call(call) => call,
            Shape::Literal(_)
            | Shape::Parameter(_)
            | Shape::Column(_)
            | Shape::Cast(_)
            | Shape::Binary(_)
            | Shape::Unary(_)
            | Shape::Chain(_)
            | Shape::Other => return false,
        };
        let measures = [
            "length",
            "len",
            "char_length",
            "character_length",
            "datalength",
        ]
        .iter()
        .any(|name| call.name.normalized.eq_ignore_ascii_case(name));
        match (of, call.args.as_slice()) {
            (Kept::Parameter(_), [text]) => measures && self.kept(text) == of,
            (Kept::Parameter(_) | Kept::Other | Kept::NotKnown, _) => false,
        }
    }

    /// What `cast` makes of the parameter at `position`.
    fn kept_through(&self, cast: &CastExpr, position: u32) -> Kept {
        let dialect = dialect_in_force();
        let key = |of: &DataType| crate::routines::type_key(&of.raw, dialect.as_ref());
        let from = usize::try_from(position)
            .ok()
            .and_then(|at| self.arguments.get(at))
            .map(|argument| &argument.data_type);
        let to = &cast.target_type;
        let to_key = key(to);
        let same = Kept::Parameter(position);
        if from.is_some_and(|from| key(from) == to_key) {
            return same;
        }
        let to_numbers = crate::routines::type_key_numbers(&to_key);
        let from_numbers = from.and_then(|from| crate::routines::type_key_numbers(&key(from)));
        match (from.map(type_family), type_family(to)) {
            (from_family, TypeFamily::Text) => {
                let to_length = to_numbers.as_deref().and_then(<[u64]>::first).copied();
                let from_length = from_numbers.as_deref().and_then(<[u64]>::first).copied();
                let holds_all = match (to_length, from_length) {
                    (Some(u64::MAX), _) => true,
                    (Some(to), Some(from)) => from_family == Some(TypeFamily::Text) && to >= from,
                    (Some(_), None) | (None, _) => false,
                };
                match (self.cast_over_length, to_length) {
                    _ if holds_all => same,
                    (CastOverLength::Refused, _) => same,
                    (CastOverLength::CutWithoutLengthToo, None) => Kept::NotKnown,
                    (CastOverLength::Cut | CastOverLength::NotStated, None) => same,
                    (CastOverLength::Cut | CastOverLength::CutWithoutLengthToo, Some(_)) => {
                        Kept::Other
                    }
                    (CastOverLength::NotStated, Some(_)) => Kept::NotKnown,
                }
            }
            // A number with fewer digits after the point is rounded; one with
            // too many before it fails.
            (Some(TypeFamily::Exact), TypeFamily::Exact) => {
                match (from_numbers.as_deref(), to_numbers.as_deref()) {
                    (Some([_, from]), Some([_, to])) if to >= from => same,
                    (Some([_, _]), Some([_, _])) => Kept::Other,
                    (_, _) => Kept::NotKnown,
                }
            }
            (_, TypeFamily::Any) => same,
            (_, TypeFamily::Exact | TypeFamily::Other) => Kept::NotKnown,
        }
    }
}

/// Every value `body` can return, and beside each whether it is one of
/// `arguments`, its parameters, unchanged.
pub(super) fn returned_values(
    body: Option<&Expr>,
    arguments: &[crate::facts::policy::PolicyArgument],
    expressions: &ExpressionReader<'_>,
) -> (Vec<Expr>, Vec<MaskTerminalFlow>) {
    let Some(body) = body else {
        return (Vec::new(), Vec::new());
    };
    expressions.with_body(arguments, |reader| {
        reader
            .returned(body)
            .iter()
            .map(|returned| (returned.expr(), reader.flow(returned)))
            .unzip()
    })
}

/// The types of a family hold the same values but for their size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeFamily {
    Text,
    /// A number that is not rounded to a power of two.
    Exact,
    /// A value of any type.
    Any,
    /// One of its own.
    Other,
}

fn type_family(of: &DataType) -> TypeFamily {
    match &of.kind {
        DataTypeKind::Char
        | DataTypeKind::Varchar
        | DataTypeKind::Text
        | DataTypeKind::NChar
        | DataTypeKind::NVarchar
        | DataTypeKind::Clob => TypeFamily::Text,
        DataTypeKind::TinyInt
        | DataTypeKind::SmallInt
        | DataTypeKind::Integer
        | DataTypeKind::BigInt
        | DataTypeKind::Numeric
        | DataTypeKind::Decimal => TypeFamily::Exact,
        DataTypeKind::Variant => TypeFamily::Any,
        DataTypeKind::Boolean
        | DataTypeKind::Real
        | DataTypeKind::Double
        | DataTypeKind::Binary
        | DataTypeKind::Varbinary
        | DataTypeKind::Blob
        | DataTypeKind::Bytes
        | DataTypeKind::Date
        | DataTypeKind::Time
        | DataTypeKind::Timestamp
        | DataTypeKind::TimestampTz
        | DataTypeKind::TimestampLtz
        | DataTypeKind::TimestampNtz
        | DataTypeKind::Interval
        | DataTypeKind::Array
        | DataTypeKind::Map
        | DataTypeKind::Object
        | DataTypeKind::Struct
        | DataTypeKind::Json
        | DataTypeKind::Jsonb
        | DataTypeKind::Uuid
        | DataTypeKind::Geography
        | DataTypeKind::Geometry
        | DataTypeKind::Vector
        | DataTypeKind::Xml
        | DataTypeKind::Inet
        | DataTypeKind::Cidr
        | DataTypeKind::MacAddr
        | DataTypeKind::Other(_) => TypeFamily::Other,
    }
}

/// An expression by the shapes a setting, a condition and a constraint are
/// written in.
enum Shape<'e> {
    Literal(&'e LiteralValue),
    Parameter(&'e ParameterRef),
    Column(&'e ColumnRef),
    Cast(&'e CastExpr),
    Call(&'e FuncCallExpr),
    Binary(&'e BinaryOpExpr),
    Unary(&'e UnaryOpExpr),
    Chain(&'e LogicalChainExpr),
    /// Another.
    Other,
}

fn shape(expr: &Expr) -> Shape<'_> {
    match expr {
        Expr::Literal { literal, .. } => Shape::Literal(literal),
        Expr::Parameter { parameter } => Shape::Parameter(parameter),
        Expr::Column { column } => Shape::Column(column),
        Expr::Cast { cast } => Shape::Cast(cast),
        Expr::FuncCall { func_call } => Shape::Call(func_call),
        Expr::BinaryOp { binary_op } => Shape::Binary(binary_op),
        Expr::UnaryOp { unary_op } => Shape::Unary(unary_op),
        Expr::LogicalChain { logical_chain } => Shape::Chain(logical_chain),
        Expr::OperatorChain { .. }
        | Expr::Case { .. }
        | Expr::Tuple { .. }
        | Expr::InList { .. }
        | Expr::Subquery { .. }
        | Expr::QuantifiedCmp { .. }
        | Expr::Star { .. }
        | Expr::Collection { .. }
        | Expr::OuterColumn { .. }
        | Expr::Window { .. }
        | Expr::FieldAccess { .. }
        | Expr::IndexAccess { .. }
        | Expr::SliceAccess { .. }
        | Expr::FullTextSearch { .. }
        | Expr::Opaque { .. } => Shape::Other,
    }
}

/// What a setting or a condition written as a literal says.
#[derive(Debug, Clone, Copy, PartialEq)]
enum WrittenValue<'e> {
    Truth(bool),
    Whole(i64),
    Text(&'e str),
    Null,
    /// A literal of another type.
    Another,
    /// No literal.
    NotKnown,
}

fn written_value(expr: &Expr) -> WrittenValue<'_> {
    let literal = match shape(expr) {
        Shape::Literal(literal) => literal,
        Shape::Parameter(_)
        | Shape::Column(_)
        | Shape::Cast(_)
        | Shape::Call(_)
        | Shape::Binary(_)
        | Shape::Unary(_)
        | Shape::Chain(_)
        | Shape::Other => return WrittenValue::NotKnown,
    };
    match literal {
        LiteralValue::Bool { value } => WrittenValue::Truth(*value),
        LiteralValue::Integer { value } => WrittenValue::Whole(*value),
        LiteralValue::String { value } => WrittenValue::Text(value),
        LiteralValue::Null => WrittenValue::Null,
        LiteralValue::Default
        | LiteralValue::Decimal { .. }
        | LiteralValue::Float { .. }
        | LiteralValue::Date { .. }
        | LiteralValue::Time { .. }
        | LiteralValue::Timestamp { .. }
        | LiteralValue::Interval(_)
        | LiteralValue::Bytes { .. }
        | LiteralValue::Array { .. }
        | LiteralValue::Object { .. }
        | LiteralValue::Other { .. } => WrittenValue::Another,
    }
}

/// Whether a condition written as a constant is met.
fn written_truth(condition: &Expr) -> Option<bool> {
    match written_value(condition) {
        WrittenValue::Truth(met) => Some(met),
        WrittenValue::Null => Some(false),
        WrittenValue::Whole(_)
        | WrittenValue::Text(_)
        | WrittenValue::Another
        | WrittenValue::NotKnown => None,
    }
}

/// Whether `expr` is a literal that is not NULL.
fn is_literal(expr: &Expr) -> bool {
    match written_value(expr) {
        WrittenValue::Truth(_)
        | WrittenValue::Whole(_)
        | WrittenValue::Text(_)
        | WrittenValue::Another => true,
        WrittenValue::Null | WrittenValue::NotKnown => false,
    }
}

fn is_null_literal(expr: &Expr) -> bool {
    written_value(expr) == WrittenValue::Null
}

/// `true` iff `expr` is the literal empty string `''`.
fn is_empty_string_literal(expr: &Expr) -> bool {
    written_value(expr) == WrittenValue::Text("")
}

/// `true` iff `expr` is the integer literal `n`.
fn is_integer_literal(expr: &Expr, n: i64) -> bool {
    written_value(expr) == WrittenValue::Whole(n)
}

/// The parameter `expr` names, or casts: NULL where the parameter is, and
/// nowhere else.
fn written_parameter(expr: &Expr) -> Option<u32> {
    match shape(expr) {
        Shape::Parameter(parameter) => match parameter.kind {
            ParameterKind::ProcArg => parameter.position,
            ParameterKind::Bind | ParameterKind::Variable | ParameterKind::SessionVar => None,
        },
        Shape::Cast(cast) => match cast.cast_kind.null_on_failure() {
            true => None,
            false => written_parameter(&cast.expr),
        },
        Shape::Literal(_)
        | Shape::Column(_)
        | Shape::Call(_)
        | Shape::Binary(_)
        | Shape::Unary(_)
        | Shape::Chain(_)
        | Shape::Other => None,
    }
}

/// The parameter that is NULL wherever `condition` is met, by `met`, or is
/// not.
fn null_parameter(condition: &Expr, met: bool) -> Option<u32> {
    match shape(condition) {
        Shape::Unary(unary) => match unary.op {
            UnaryOp::IsNull => met.then(|| written_parameter(&unary.operand)).flatten(),
            UnaryOp::IsNotNull => (!met).then(|| written_parameter(&unary.operand)).flatten(),
            // `NOT x` that is not met can be NULL, as `x` is.
            UnaryOp::Not => (met || is_never_null(&unary.operand))
                .then(|| null_parameter(&unary.operand, !met))
                .flatten(),
            UnaryOp::Negate
            | UnaryOp::Plus
            | UnaryOp::IsTrue
            | UnaryOp::IsFalse
            | UnaryOp::IsUnknown
            | UnaryOp::IsNotUnknown
            | UnaryOp::Prior => None,
        },
        // Every operand of an `AND` that is met is, and none of an `OR` that
        // is not.
        Shape::Chain(chain) => {
            let each = match chain.op {
                LogicalChainOp::And => met,
                LogicalChainOp::Or => !met,
            };
            each.then(|| {
                let mut operands = chain.operands.iter();
                operands.find_map(|operand| null_parameter(operand, met))
            })
            .flatten()
        }
        Shape::Literal(_)
        | Shape::Parameter(_)
        | Shape::Column(_)
        | Shape::Cast(_)
        | Shape::Call(_)
        | Shape::Binary(_)
        | Shape::Other => None,
    }
}

/// Whether a condition is true or false whatever its values are.
fn is_never_null(condition: &Expr) -> bool {
    match shape(condition) {
        Shape::Unary(unary) => match unary.op {
            UnaryOp::IsNull
            | UnaryOp::IsNotNull
            | UnaryOp::IsTrue
            | UnaryOp::IsFalse
            | UnaryOp::IsUnknown
            | UnaryOp::IsNotUnknown => true,
            UnaryOp::Not => is_never_null(&unary.operand),
            UnaryOp::Negate | UnaryOp::Plus | UnaryOp::Prior => false,
        },
        Shape::Chain(chain) => chain.operands.iter().all(is_never_null),
        Shape::Literal(_)
        | Shape::Parameter(_)
        | Shape::Column(_)
        | Shape::Cast(_)
        | Shape::Call(_)
        | Shape::Binary(_)
        | Shape::Other => false,
    }
}

/// What a value of an aggregation, projection or join policy's body writes.
enum WrittenConstraint<'e> {
    /// `AGGREGATION_CONSTRAINT(MIN_GROUP_SIZE => 5)`, and a name alone.
    Call {
        name: &'e IdentName,
        settings: &'e [NamedArgument],
    },
    /// `MIN_GROUP_SIZE = 5`.
    GroupSize(&'e Expr),
    Null,
    /// Another expression.
    NotKnown,
}

fn written_constraint<'e>(returned: &Returned<'e>) -> WrittenConstraint<'e> {
    let Some(value) = returned.value else {
        return WrittenConstraint::Null;
    };
    match shape(value) {
        Shape::Call(call) => WrittenConstraint::Call {
            name: &call.name,
            settings: &call.named_args,
        },
        Shape::Column(column) => WrittenConstraint::Call {
            name: &column.name,
            settings: &[],
        },
        // Only `=` writes a setting.
        Shape::Binary(binary) => match shape(&binary.left) {
            Shape::Column(column)
                if binary.op == BinaryOp::Eq && is_named(&column.name, "MIN_GROUP_SIZE") =>
            {
                WrittenConstraint::GroupSize(&binary.right)
            }
            Shape::Column(_)
            | Shape::Literal(_)
            | Shape::Parameter(_)
            | Shape::Cast(_)
            | Shape::Call(_)
            | Shape::Binary(_)
            | Shape::Unary(_)
            | Shape::Chain(_)
            | Shape::Other => WrittenConstraint::NotKnown,
        },
        Shape::Literal(_) if is_null_literal(value) => WrittenConstraint::Null,
        Shape::Literal(_)
        | Shape::Parameter(_)
        | Shape::Cast(_)
        | Shape::Unary(_)
        | Shape::Chain(_)
        | Shape::Other => WrittenConstraint::NotKnown,
    }
}

fn is_named(name: &IdentName, word: &str) -> bool {
    name.normalized.eq_ignore_ascii_case(word)
}

/// What the setting `name` of a constraint is written as.
fn written_setting<'e>(settings: &'e [NamedArgument], name: &str) -> WrittenValue<'e> {
    settings
        .iter()
        .find(|setting| is_named(&setting.name, name))
        .map_or(WrittenValue::NotKnown, |setting| {
            written_value(&setting.value)
        })
}

/// A value a constraint policy's body can return.
struct ConstraintResult {
    when: ReturnedWhen,
    says: Says,
}

/// What a value of a constraint policy's body says.
struct Says {
    does: PolicyDefaultResult,
    /// `MIN_GROUP_SIZE`.
    group_size: Option<u32>,
    /// `ALLOW => TRUE`.
    allows: bool,
    /// An `ENFORCEMENT` other than `NONE`.
    enforces: bool,
}

impl Says {
    fn only(does: PolicyDefaultResult) -> Self {
        Self {
            does,
            group_size: None,
            allows: false,
            enforces: false,
        }
    }
}

/// What the default result of a body giving `results` does; `None` where the
/// statement gives no body.
fn default_result(results: &[ConstraintResult]) -> Option<PolicyDefaultResult> {
    let mut defaults = results
        .iter()
        .filter(|result| !result.when.needs_condition())
        .map(|result| result.says.does);
    let first = defaults.next()?;
    Some(match defaults.all(|one| one == first) {
        true => first,
        false => PolicyDefaultResult::NotKnown,
    })
}

/// Whether the default result is no constraint, or NULL.
fn permits_by_default(results: &[ConstraintResult]) -> bool {
    match default_result(results) {
        Some(PolicyDefaultResult::Permits | PolicyDefaultResult::IsNull) => true,
        Some(PolicyDefaultResult::Restricts | PolicyDefaultResult::NotKnown) | None => false,
    }
}

fn is_conditional(results: &[ConstraintResult]) -> bool {
    results.iter().any(|result| result.when.needs_condition())
}

/// Whether the setting `name` is written `TRUE` or `FALSE`.
fn truth_setting(settings: &[NamedArgument], name: &str) -> Option<bool> {
    match written_setting(settings, name) {
        WrittenValue::Truth(truth) => Some(truth),
        WrittenValue::Whole(_)
        | WrittenValue::Text(_)
        | WrittenValue::Null
        | WrittenValue::Another
        | WrittenValue::NotKnown => None,
    }
}

/// What each value of `body`, a constraint policy's, says: `of_call` reads
/// the call of a constraint function, by its name and its settings.
fn constraint_results(
    body: Option<&AstExpr>,
    node: crate::ast::NodeId,
    expressions: &ExpressionReader<'_>,
    of_call: impl Fn(&IdentName, &[NamedArgument]) -> Says,
) -> Vec<ConstraintResult> {
    let Some(body) = body else {
        return Vec::new();
    };
    let body = expressions.value(body, Of::statement(node));
    expressions.with_body(&[], |reader| {
        reader
            .returned(&body)
            .iter()
            .map(|returned| ConstraintResult {
                when: returned.when,
                says: match written_constraint(returned) {
                    WrittenConstraint::Call { name, settings } => of_call(name, settings),
                    WrittenConstraint::GroupSize(size) => Says {
                        group_size: group_size(written_value(size)),
                        ..Says::only(PolicyDefaultResult::Restricts)
                    },
                    WrittenConstraint::Null => Says::only(PolicyDefaultResult::IsNull),
                    WrittenConstraint::NotKnown => Says::only(PolicyDefaultResult::NotKnown),
                },
            })
            .collect()
    })
}

fn group_size(written: WrittenValue<'_>) -> Option<u32> {
    match written {
        WrittenValue::Whole(size) => u32::try_from(size).ok(),
        WrittenValue::Truth(_)
        | WrittenValue::Text(_)
        | WrittenValue::Null
        | WrittenValue::Another
        | WrittenValue::NotKnown => None,
    }
}

pub(super) fn project_auth_shape(
    s: &AuthenticationPolicyShape,
    source: &str,
) -> AuthenticationPolicyFacts {
    use crate::facts::policy::{AuthMethod, MfaEnrollmentLevel};
    let authentication_methods = s
        .authentication_method_spans
        .iter()
        .filter_map(|sp| {
            let value = literal_value_or_text(slice_span_text(source, *sp));
            match value.to_ascii_uppercase().as_str() {
                "PASSWORD" => Some(AuthMethod::Password),
                "SAML" => Some(AuthMethod::Saml),
                "OAUTH" => Some(AuthMethod::Oauth),
                "KEYPAIR" => Some(AuthMethod::KeyPair),
                "PROGRAMMATIC_ACCESS_TOKEN" => Some(AuthMethod::ProgrammaticAccessToken),
                "ALL" => Some(AuthMethod::All),
                _ => None,
            }
        })
        .collect();
    let mfa_enrollment = s
        .mfa_enrollment_value_span
        .map(|sp| literal_value_or_text(slice_span_text(source, sp)).to_ascii_uppercase())
        .map_or(MfaEnrollmentLevel::Optional, |value| match value.as_str() {
            "REQUIRED" => MfaEnrollmentLevel::Required,
            "REQUIRED_PASSWORD_ONLY" => MfaEnrollmentLevel::RequiredPasswordOnly,
            _ => MfaEnrollmentLevel::Optional,
        });
    AuthenticationPolicyFacts {
        authentication_methods,
        mfa_enrollment,
        mfa_required: s.mfa_required,
        had_methods_change: s.had_methods_change,
        had_mfa_change: s.had_mfa_change,
        had_client_types_change: s.had_client_types_change,
        had_security_integrations_change: s.had_security_integrations_change,
        ..AuthenticationPolicyFacts::default()
    }
}

/// Structural recognition of an IPv4 allow/block entry: the CIDR prefix
/// length, whether the base address is in an RFC 1918 / loopback private
/// range, and whether it is the all-addresses route (a `/0` prefix, i.e.
/// `0.0.0.0/0`). Pure recognition — the danger verdict is YAML.
pub(super) fn classify_ip_entry(raw: &str) -> (Option<u32>, Option<bool>, bool) {
    let (addr, cidr_prefix) = match raw.split_once('/') {
        Some((a, p)) => (a.trim(), p.trim().parse::<u32>().ok()),
        None => (raw.trim(), None),
    };
    let is_zero_route = cidr_prefix == Some(0);
    let octets: Option<[u32; 4]> = {
        let parts: Vec<&str> = addr.split('.').collect();
        if parts.len() == 4 {
            let mut o = [0u32; 4];
            let mut ok = true;
            for (i, part) in parts.iter().enumerate() {
                match part.parse::<u32>() {
                    Ok(v) if v <= 255 => o[i] = v,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                Some(o)
            } else {
                None
            }
        } else {
            None
        }
    };
    let is_private_range = octets.map(|o| {
        o[0] == 10
            || (o[0] == 172 && (16..=31).contains(&o[1]))
            || (o[0] == 192 && o[1] == 168)
            || o[0] == 127
    });
    (cidr_prefix, is_private_range, is_zero_route)
}

pub(super) fn project_network_shape(s: &NetworkPolicyShape, source: &str) -> NetworkPolicyFacts {
    let to_ip_entries = |spans: &[Span]| -> Vec<IpListEntry> {
        spans
            .iter()
            .map(|sp| {
                let raw = literal_value_or_text(slice_span_text(source, *sp).trim());
                let (cidr_prefix, is_private_range, is_zero_route) = classify_ip_entry(&raw);
                IpListEntry {
                    raw: WrittenText::at(raw, *sp),
                    cidr_prefix,
                    is_private_range,
                    is_zero_route,
                }
            })
            .collect()
    };
    let to_object_refs = |spans: &[Span]| -> Vec<ObjectRef> {
        spans
            .iter()
            .map(|sp| {
                let raw = literal_value_or_text(slice_span_text(source, *sp).trim());
                ObjectRef::new(
                    ObjectKind::NetworkRule,
                    TableRef::new(
                        IdentName::plain_as(raw, crate::dialect::NameKind::Relation),
                        None,
                        None,
                        crate::facts::identity::TextOrigin::Name(*sp),
                    ),
                )
            })
            .collect()
    };
    use crate::facts::policy::{NetworkPolicyProperty, NetworkPolicyPropertyKind as P};
    use crate::ir::policy_plan::NetworkPolicyPropertyKindIr as Pi;
    let properties = s
        .properties
        .iter()
        .map(|p| NetworkPolicyProperty {
            kind: match p {
                Pi::AllowedIpList => P::AllowedIpList,
                Pi::BlockedIpList => P::BlockedIpList,
                Pi::AllowedNetworkRules => P::AllowedNetworkRules,
                Pi::BlockedNetworkRules => P::BlockedNetworkRules,
                Pi::Comment => P::Comment,
            },
        })
        .collect();
    NetworkPolicyFacts {
        allowed_ip_lists: to_ip_entries(&s.allowed_ip_value_spans),
        blocked_ip_lists: to_ip_entries(&s.blocked_ip_value_spans),
        allowed_network_rules: to_object_refs(&s.allowed_rule_value_spans),
        blocked_network_rules: to_object_refs(&s.blocked_rule_value_spans),
        properties,
        had_set_action: s.had_set_action,
        had_add_action: s.had_add_action,
        had_remove_action: s.had_remove_action,
    }
}

/// Project an `EXEC <proc>` call's typed argument list into
/// [`CallArgumentFacts`] — the recognition primitive rules predicate on.
/// Dialect-neutral: records each argument's (optional) named-parameter
/// name, the parameter it is given to where `routine`, the routine the
/// dialect documents that the call names, says, the typed shape of its
/// value, and what `passwords` says it writes of one.
pub(crate) fn project_call_arguments(
    args: &[crate::ast::AstCallArg],
    source: &str,
    routine: Option<&crate::dialect::SystemRoutine>,
    passwords: &crate::secrets::CommandPasswords,
) -> Vec<crate::facts::ddl::CallArgumentFacts> {
    use crate::facts::ddl::CallArgumentFacts;
    let written_names: Vec<Option<&str>> = args
        .iter()
        .map(|arg| {
            arg.name
                .as_ref()
                .map(|id| span_slice(id.span, source).trim_start_matches('@'))
        })
        .collect();
    let documented = routine.map(|routine| {
        let written: Vec<crate::dialect::WrittenArgument<'_>> = args
            .iter()
            .zip(&written_names)
            .map(|(arg, name)| crate::dialect::WrittenArgument {
                name: *name,
                value: crate::dialect::WrittenValue::of(&arg.value),
                // Which parameter an argument is given to reads no text.
                text: None,
            })
            .collect();
        routine.parameters_given(&written)
    });
    args.iter()
        .zip(written_names)
        .enumerate()
        .map(|(position, (arg, written_name))| {
            let name = written_name.map(str::to_ascii_lowercase);
            let parameter = match &documented {
                Some(documented) => documented
                    .get(position)
                    .copied()
                    .flatten()
                    .map(str::to_ascii_lowercase),
                None => name.clone(),
            };
            let (value_kind, value_literal, value_number) = value_shape(&arg.value, source);
            let at = arg.value.span();
            let command_password_literals = passwords
                .of_argument(at)
                .iter()
                .filter_map(|password| password.value.clone())
                .map(|value| crate::facts::key_management::PasswordLiteral { value })
                .collect();
            CallArgumentFacts {
                name,
                parameter,
                position: u32::try_from(position).unwrap_or(u32::MAX),
                value_kind,
                value_literal,
                value_number,
                command_password_literals,
                value_origin: crate::facts::identity::TextOrigin::Value(at),
            }
        })
        .collect()
}

/// The shape of the value `expr` writes, with a string literal's decoded
/// text, lowercased, and an integer literal's number.
pub(crate) fn value_shape(
    expr: &AstExpr,
    source: &str,
) -> (
    crate::facts::ddl::ValueKind,
    Option<crate::facts::identity::WrittenText>,
    Option<f64>,
) {
    use crate::facts::ddl::ValueKind;
    let literal = match expr.written() {
        Some(AstWritten::Literal(literal)) => literal,
        Some(AstWritten::Name(_) | AstWritten::Variable) => {
            return (ValueKind::Variable, None, None)
        }
        None => return (ValueKind::Other, None, None),
    };
    match literal {
        AstLiteral::String { .. } | AstLiteral::Adjacent { .. } => {
            let text = string_literal_text(literal, source)
                .map(|text| WrittenText::at(text.to_ascii_lowercase(), literal.span()));
            (ValueKind::StringLiteral, text, None)
        }
        AstLiteral::Number { span } => (
            ValueKind::Number,
            None,
            source
                .get(span.start as usize..span.end as usize)
                .and_then(|raw| raw.trim().parse::<f64>().ok())
                .filter(|number| number.is_finite()),
        ),
        AstLiteral::Money { .. } => (ValueKind::Number, None, None),
        AstLiteral::Null { .. } => (ValueKind::Null, None, None),
        // A text that is not all written, a truth value and a length of time
        // are none of the kinds.
        AstLiteral::StringWithJinja { .. }
        | AstLiteral::Boolean { .. }
        | AstLiteral::Interval { .. } => (ValueKind::Other, None, None),
    }
}

pub(super) fn project_session_shape(s: &SessionPolicyShape) -> SessionPolicyFacts {
    let roles = |roles: &Option<Vec<(String, Span)>>| {
        roles.as_ref().map(|roles| {
            roles
                .iter()
                .map(|(role, span)| {
                    IdentName::written_as(
                        literal_value_or_name(role),
                        *span,
                        crate::dialect::NameKind::Principal,
                    )
                })
                .collect()
        })
    };
    SessionPolicyFacts {
        session_idle_timeout_mins: s.session_idle_timeout_mins,
        session_ui_idle_timeout_mins: s.session_ui_idle_timeout_mins,
        session_max_lifespan_mins: s.session_max_lifespan_mins,
        session_ui_max_lifespan_mins: s.session_ui_max_lifespan_mins,
        allowed_secondary_roles: roles(&s.allowed_secondary_roles),
        blocked_secondary_roles: roles(&s.blocked_secondary_roles),
        agent_restricted_session_scope: s
            .agent_restricted_session_scope
            .clone()
            .map(|(text, span)| WrittenText::at(text, span)),
        unset_fields: s
            .unset_fields
            .iter()
            .map(|f| match f {
                SessionPolicyFieldIr::SessionIdleTimeoutMins => {
                    SessionPolicyField::SessionIdleTimeoutMins
                }
                SessionPolicyFieldIr::SessionUiIdleTimeoutMins => {
                    SessionPolicyField::SessionUiIdleTimeoutMins
                }
                SessionPolicyFieldIr::SessionMaxLifespanMins => {
                    SessionPolicyField::SessionMaxLifespanMins
                }
                SessionPolicyFieldIr::SessionUiMaxLifespanMins => {
                    SessionPolicyField::SessionUiMaxLifespanMins
                }
                SessionPolicyFieldIr::AllowedSecondaryRoles => {
                    SessionPolicyField::AllowedSecondaryRoles
                }
                SessionPolicyFieldIr::BlockedSecondaryRoles => {
                    SessionPolicyField::BlockedSecondaryRoles
                }
                SessionPolicyFieldIr::AgentRestrictedSessionScope => {
                    SessionPolicyField::AgentRestrictedSessionScope
                }
            })
            .collect(),
    }
}

pub(super) fn project_password_shape(s: &PasswordPolicyShape) -> PasswordPolicyFacts {
    let mut complexity_classes = Vec::new();
    if s.min_upper_case_chars.is_some_and(|v| v > 0) {
        complexity_classes.push(PasswordPolicyComplexityClass::Upper);
    }
    if s.min_lower_case_chars.is_some_and(|v| v > 0) {
        complexity_classes.push(PasswordPolicyComplexityClass::Lower);
    }
    if s.min_numeric_chars.is_some_and(|v| v > 0) {
        complexity_classes.push(PasswordPolicyComplexityClass::Numeric);
    }
    if s.min_special_chars.is_some_and(|v| v > 0) {
        complexity_classes.push(PasswordPolicyComplexityClass::Special);
    }

    PasswordPolicyFacts {
        min_length: s.min_length,
        max_length: s.max_length,
        min_upper_case_chars: s.min_upper_case_chars,
        min_lower_case_chars: s.min_lower_case_chars,
        min_numeric_chars: s.min_numeric_chars,
        min_special_chars: s.min_special_chars,
        min_age_days: s.min_age_days,
        max_age_days: s.max_age_days,
        max_retries: s.max_retries,
        lockout_time_mins: s.lockout_time_mins,
        history: s.history,
        unset_fields: s
            .unset_fields
            .iter()
            .map(|f| match f {
                PasswordPolicyFieldIr::MinLength => PasswordPolicyField::MinLength,
                PasswordPolicyFieldIr::MaxLength => PasswordPolicyField::MaxLength,
                PasswordPolicyFieldIr::MinUpperCaseChars => PasswordPolicyField::MinUpperCaseChars,
                PasswordPolicyFieldIr::MinLowerCaseChars => PasswordPolicyField::MinLowerCaseChars,
                PasswordPolicyFieldIr::MinNumericChars => PasswordPolicyField::MinNumericChars,
                PasswordPolicyFieldIr::MinSpecialChars => PasswordPolicyField::MinSpecialChars,
                PasswordPolicyFieldIr::MinAgeDays => PasswordPolicyField::MinAgeDays,
                PasswordPolicyFieldIr::MaxAgeDays => PasswordPolicyField::MaxAgeDays,
                PasswordPolicyFieldIr::MaxRetries => PasswordPolicyField::MaxRetries,
                PasswordPolicyFieldIr::LockoutTimeMins => PasswordPolicyField::LockoutTimeMins,
                PasswordPolicyFieldIr::History => PasswordPolicyField::History,
            })
            .collect(),
        complexity_classes,
    }
}

/// The `<key> = <value>` assignments of a SET TAG action written at
/// `span`, split at each comma outside a string.
pub(super) fn parse_tag_assignments(span: Span, source: &str) -> Vec<CatalogTag> {
    let text = slice_span_text(source, span);
    let mut assignments = Vec::new();
    let mut from = 0usize;
    let mut quoted = false;
    for (at, ch) in text.char_indices() {
        match ch {
            '\'' => quoted = !quoted,
            ',' if !quoted => {
                assignments.extend(parse_one_tag_assignment(&text[from..at], span.start, from));
                from = at + 1;
            }
            _ => {}
        }
    }
    assignments.extend(parse_one_tag_assignment(&text[from..], span.start, from));
    assignments
}

/// One `<key> = <value>` assignment, `chunk`, written `from` bytes after
/// `base`.
pub(super) fn parse_one_tag_assignment(chunk: &str, base: u32, from: usize) -> Option<CatalogTag> {
    let (key, value) = chunk.split_once('=')?;
    let key_str = key.trim();
    if key_str.is_empty() {
        return None;
    }
    // Where the text of `part`, a part of `chunk`, is written, its
    // surrounding space left out.
    let written = |part: &str, at: usize| {
        let start = base as usize + from + at + (part.len() - part.trim_start().len());
        Span {
            start: start as u32,
            end: (start + part.trim().len()) as u32,
        }
    };
    let key_at = written(key, 0);
    let value_at = written(value, key.len() + 1);
    let value_unquoted = string_literal_value(value).or_else(|| {
        let text = value.trim();
        (!text.is_empty()).then(|| text.to_string())
    });
    Some(CatalogTag {
        key: IdentName::written_as(key_str, key_at, crate::dialect::NameKind::Relation),
        value: value_unquoted.map(|value| WrittenText::at(value, value_at)),
    })
}

/// Parse `key1 [, key2]` from an UNSET TAG action's `tags_span`.
pub(super) fn parse_tag_keys(span: Span, source: &str) -> Vec<IdentName> {
    slice_span_text(source, span)
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation))
        .collect()
}
