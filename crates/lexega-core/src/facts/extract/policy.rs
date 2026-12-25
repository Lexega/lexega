// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of policies: `CREATE` / `ALTER` / `DROP` of each kind, the shape of
//! each policy's body, and policy attachments.

use super::*;
use crate::ast::{AstExpr, AstLiteral};
use crate::facts::algebra::AlgebraFacts;
use crate::facts::catalog::CatalogTag;
use crate::facts::ddl::{DdlAction, DdlFacts, DdlOptions};
use crate::facts::expr::{BinaryOp, Expr, FuncCallExpr, ParameterKind};
use crate::facts::identity::TextOrigin;
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, TableRef, WrittenText};
use crate::facts::literal::LiteralValue;
use crate::facts::policy::{
    AggregationPolicyFacts, AuthenticationPolicyFacts, IpListEntry, JoinPolicyFacts,
    MaskTerminalFlow, MaskingPolicyFacts, NetworkPolicyFacts, PasswordPolicyComplexityClass,
    PasswordPolicyFacts, PasswordPolicyField, PolicyBodySemantics, PolicyCommentChange,
    PolicyFacts, PolicyKind, PolicyPredicate, PolicyVariantFacts, ProjectionPolicyFacts,
    RowAccessPolicyFacts, SessionPolicyFacts, SessionPolicyField,
};
use crate::facts::policy_attachment::{
    PolicyAttachmentFacts, PolicyAttachmentPrincipalKind, PolicyAttachmentTargetKind,
    PolicyAttachmentVerb,
};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::ir::policy_attachment_plan::{
    PolicyAttachmentPlan, PolicyAttachmentPrincipal as IrPolicyAttachmentPrincipal,
    PolicyAttachmentTarget as IrPolicyAttachmentTarget,
    PolicyAttachmentVerb as IrPolicyAttachmentVerb,
};
use crate::ir::span_extract::{literal_value_or_name, literal_value_or_text, string_literal_value};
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
        PolicyPlanVariant::Aggregation(shape) => {
            PolicyVariantFacts::Aggregation(project_aggregation_shape(shape))
        }
        PolicyPlanVariant::Projection(shape) => {
            PolicyVariantFacts::Projection(project_projection_shape(shape))
        }
        PolicyPlanVariant::JoinPolicy(shape) => {
            PolicyVariantFacts::JoinPolicy(project_join_shape(shape))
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

pub(super) fn project_aggregation_shape(s: &AggregationPolicyShape) -> AggregationPolicyFacts {
    AggregationPolicyFacts {
        arguments: Vec::new(),
        min_group_size: s.min_group_size,
        has_no_aggregation_constraint: s.has_no_aggregation_constraint,
        has_conditional_body: s.has_conditional_body,
        had_body_change: s.had_body_change,
    }
}

pub(super) fn project_projection_shape(s: &ProjectionPolicyShape) -> ProjectionPolicyFacts {
    ProjectionPolicyFacts {
        arguments: Vec::new(),
        has_allow_list: s.has_allow_list,
        has_enforcement_disabled: s.has_enforcement_disabled,
        has_enforcement_enabled: s.has_enforcement_enabled,
        has_conditional_body: s.has_conditional_body,
        had_body_change: s.had_body_change,
    }
}

pub(super) fn project_join_shape(s: &crate::ir::JoinPolicyShape) -> JoinPolicyFacts {
    JoinPolicyFacts {
        has_join_required: s.has_join_required,
        has_join_not_required: s.has_join_not_required,
        has_conditional_body: s.has_conditional_body,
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
    let body_terminal_returns = body
        .as_ref()
        .map(project_terminal_returns)
        .unwrap_or_default();
    let arg_count = arguments.len() as u32;
    let body_terminal_flows = body_terminal_returns
        .iter()
        .map(|t| classify_mask_terminal_flow(t, arg_count))
        .collect();
    MaskingPolicyFacts {
        arguments,
        exempt_other_policies: s.exempt_other_policies,
        body,
        body_terminal_returns,
        body_terminal_flows,
        ..MaskingPolicyFacts::default()
    }
}

/// Classify a masking-body terminal return by its information flow from the
/// policy's input arguments: `Identity { arg_position }` when the return is
/// provably that argument's value unchanged, else `Altered`. RECOGNITION
/// only — the no-op-masking verdict stays in YAML (`MASK-ALLOW-ALL`).
pub(super) fn classify_mask_terminal_flow(expr: &Expr, arg_count: u32) -> MaskTerminalFlow {
    for position in 0..arg_count {
        if expr_is_identity_on(expr, position) {
            return MaskTerminalFlow::Identity {
                arg_position: position,
            };
        }
    }
    MaskTerminalFlow::Altered
}

/// `true` iff `expr` provably evaluates, for ALL inputs, to the value of the
/// proc-argument at `position` unchanged. Recurses through information-
/// preserving shapes so it composes (`SUBSTR(val || '', 1, LENGTH(val))`
/// resolves to identity). Conservative: any shape not provably an identity
/// (a hash, a partial slice, a constant) is not identity.
pub(super) fn expr_is_identity_on(expr: &Expr, position: u32) -> bool {
    if let Expr::Parameter { parameter } = expr {
        return parameter.kind == ParameterKind::ProcArg && parameter.position == Some(position);
    }
    // A cast strips for the purposes of "what value flows" (mirrors the
    // cast see-through already applied when collecting terminal returns).
    if let Expr::Cast { cast } = expr {
        return expr_is_identity_on(&cast.expr, position);
    }
    // `x || ''` / `'' || x`: concat with an empty-string literal yields x.
    if let Expr::BinaryOp { binary_op } = expr {
        if binary_op.op == BinaryOp::Concat {
            return (is_empty_string_literal(&binary_op.right)
                && expr_is_identity_on(&binary_op.left, position))
                || (is_empty_string_literal(&binary_op.left)
                    && expr_is_identity_on(&binary_op.right, position));
        }
        return false;
    }
    if let Expr::FuncCall { func_call } = expr {
        return func_is_identity_on(func_call, position);
    }
    false
}

/// Identity recognition for the function-call wrappers a no-op mask reaches
/// for. Names matched case-insensitively (the normalized form folds
/// per-dialect).
pub(super) fn func_is_identity_on(fc: &FuncCallExpr, position: u32) -> bool {
    let fname = |n: &str| fc.name.normalized.eq_ignore_ascii_case(n);

    // CONCAT(…): identity iff exactly one argument is identity-on-position
    // and every other argument is an empty-string literal.
    if fname("concat") {
        let mut saw_identity = false;
        for a in &fc.args {
            if is_empty_string_literal(a) {
                continue;
            }
            if !saw_identity && expr_is_identity_on(a, position) {
                saw_identity = true;
            } else {
                return false;
            }
        }
        return saw_identity;
    }

    // COALESCE/NVL/IFNULL/ISNULL(…): identity iff every argument is identity
    // on the same position — the result is that input regardless of NULLs.
    if fname("coalesce") || fname("nvl") || fname("ifnull") || fname("isnull") {
        return !fc.args.is_empty() && fc.args.iter().all(|a| expr_is_identity_on(a, position));
    }

    // SUBSTR/SUBSTRING(x, 1) / SUBSTR(x, 1, LENGTH(x)): a full-length slice
    // from position 1 returns x unchanged.
    if fname("substr") || fname("substring") {
        let Some(arg0) = fc.args.first() else {
            return false;
        };
        if !expr_is_identity_on(arg0, position) {
            return false;
        }
        if !matches!(fc.args.get(1), Some(e) if is_integer_literal(e, 1)) {
            return false;
        }
        return match fc.args.len() {
            2 => true,
            3 => is_full_length_of(&fc.args[2], position),
            _ => false,
        };
    }

    false
}

/// `true` iff `expr` is a length builtin (`LENGTH`/`LEN`/`CHAR_LENGTH`/
/// `CHARACTER_LENGTH`/`DATALENGTH`) over a single argument that is itself
/// identity-on-`position` — i.e. it computes the full length of that input.
pub(super) fn is_full_length_of(expr: &Expr, position: u32) -> bool {
    let Expr::FuncCall { func_call } = expr else {
        return false;
    };
    let is_len_builtin = [
        "length",
        "len",
        "char_length",
        "character_length",
        "datalength",
    ]
    .iter()
    .any(|f| func_call.name.normalized.eq_ignore_ascii_case(f));
    is_len_builtin && func_call.args.len() == 1 && expr_is_identity_on(&func_call.args[0], position)
}

/// `true` iff `expr` is the literal empty string `''`.
pub(super) fn is_empty_string_literal(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Literal {
            literal: LiteralValue::String { value },
            ..
        } if value.is_empty()
    )
}

/// `true` iff `expr` is the integer literal `n`.
pub(super) fn is_integer_literal(expr: &Expr, n: i64) -> bool {
    matches!(
        expr,
        Expr::Literal {
            literal: LiteralValue::Integer { value },
            ..
        } if *value == n
    )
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
    let body_terminal_returns = body
        .as_ref()
        .map(project_terminal_returns)
        .unwrap_or_default();
    let using_predicate = s
        .using
        .as_deref()
        .map(|using| project_pg_policy_predicate(expressions.condition(using, of)));
    let check_predicate = s
        .check
        .as_deref()
        .map(|check| project_pg_policy_predicate(expressions.condition(check, of)));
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
pub(super) fn project_pg_policy_predicate(body: Expr) -> PolicyPredicate {
    let body_terminal_returns = project_terminal_returns(&body);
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

/// Walk a public [`Expr`] tree and produce the set of expressions that
/// every code path can yield as a final value. Transparent through
/// `Cast` (every cast strips for the purposes of "what does this
/// return"), and fans out the result of each `Case` branch and `else`.
/// All other shapes are themselves a terminal return.
pub(super) fn project_terminal_returns(expr: &Expr) -> Vec<Expr> {
    let mut out = Vec::new();
    collect_terminal_returns(expr, &mut out);
    out
}

pub(super) fn collect_terminal_returns(expr: &Expr, out: &mut Vec<Expr>) {
    match expr {
        Expr::Cast { cast } => collect_terminal_returns(&cast.expr, out),
        Expr::Case { case } => {
            for b in &case.branches {
                collect_terminal_returns(&b.result, out);
            }
            match &case.else_branch {
                Some(else_b) => collect_terminal_returns(else_b, out),
                // `CASE WHEN … END` with no ELSE returns NULL on the
                // fall-through path. Surface that as a terminal return
                // so a rule predicating "every terminal is X" correctly
                // sees the NULL as a counter-example.
                // The NULL a CASE with no ELSE returns, which no literal writes.
                None => out.push(Expr::Literal {
                    literal: LiteralValue::Null,
                    origin: TextOrigin::Plain,
                }),
            }
        }
        other => out.push(other.clone()),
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
    match expr {
        AstExpr::Literal {
            literal: AstLiteral::String { span },
            ..
        } => {
            let raw = source
                .get(span.start as usize..span.end as usize)
                .unwrap_or("");
            (
                ValueKind::StringLiteral,
                Some(crate::facts::identity::WrittenText::at(
                    literal_value_or_text(raw).to_ascii_lowercase(),
                    *span,
                )),
                None,
            )
        }
        AstExpr::Literal {
            literal: AstLiteral::Number { span },
            ..
        } => (
            ValueKind::Number,
            None,
            source
                .get(span.start as usize..span.end as usize)
                .and_then(|raw| raw.trim().parse::<f64>().ok())
                .filter(|number| number.is_finite()),
        ),
        AstExpr::Literal {
            literal: AstLiteral::Money { .. },
            ..
        } => (ValueKind::Number, None, None),
        AstExpr::Literal {
            literal: AstLiteral::Null { .. },
            ..
        } => (ValueKind::Null, None, None),
        AstExpr::Ident { .. } | AstExpr::Placeholder { .. } => (ValueKind::Variable, None, None),
        _ => (ValueKind::Other, None, None),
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
