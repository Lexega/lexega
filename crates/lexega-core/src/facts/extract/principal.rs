// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of users, roles and logins: their sources, kinds and options.

use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::{DdlAction, DdlFacts, DdlOptions};
use crate::facts::identity::{IdentName, ObjectRef, TableRef, WrittenText};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};

pub(super) fn project_ir_principal_source(
    s: crate::ir::ddl_plan::MssqlPrincipalSourceIr,
) -> crate::facts::ddl::MssqlPrincipalSource {
    use crate::facts::ddl::MssqlPrincipalSource as P;
    use crate::ir::ddl_plan::MssqlPrincipalSourceIr as I;
    match s {
        I::FromExternalProvider => P::FromExternalProvider,
        I::WithPassword => P::WithPassword,
        I::FromCertificate => P::FromCertificate,
        I::FromAsymmetricKey => P::FromAsymmetricKey,
        I::FromWindows => P::FromWindows,
        I::ForLogin => P::ForLogin,
        I::WithoutLogin => P::WithoutLogin,
        I::Unparsed => P::Unparsed,
    }
}

pub(super) fn project_ir_principal_kind(
    k: crate::ir::ddl_plan::PrincipalKindIr,
) -> crate::facts::ddl::PrincipalKindFacts {
    use crate::facts::ddl::PrincipalKindFacts as F;
    use crate::ir::ddl_plan::PrincipalKindIr as I;
    match k {
        I::User => F::User,
        I::Role => F::Role,
        I::Login => F::Login,
        I::Group => F::Group,
        I::ApplicationRole => F::ApplicationRole,
        I::DatabaseRole => F::DatabaseRole,
    }
}

pub(super) fn project_principal_options(
    options: &crate::ir::ddl_plan::PrincipalOptionsIr,
) -> crate::facts::ddl::PrincipalFacts {
    use crate::facts::ddl::{
        PrincipalEnabledStateFacts, PrincipalMembershipAction, PrincipalMembershipFacts,
    };
    use crate::ir::ddl_plan::{PrincipalEnabledStateIr, PrincipalMembershipActionIr};
    crate::facts::ddl::PrincipalFacts {
        kind: project_ir_principal_kind(options.principal_kind),
        password_literal: options.password_literal.clone(),
        password_set: options.password_set,
        mysql_host: options
            .mysql_host
            .clone()
            .map(|(host, at)| WrittenText::name(host, at)),
        server_scope: options.server_scope,
        membership: options
            .membership
            .as_ref()
            .map(|m| PrincipalMembershipFacts {
                action: match m.action {
                    PrincipalMembershipActionIr::AddMember => PrincipalMembershipAction::AddMember,
                    PrincipalMembershipActionIr::DropMember => {
                        PrincipalMembershipAction::DropMember
                    }
                },
                member: IdentName::plain_as(m.member.clone(), crate::dialect::NameKind::Principal),
            }),
        enabled_state: options.enabled_state.map(|s| match s {
            PrincipalEnabledStateIr::Enable => PrincipalEnabledStateFacts::Enable,
            PrincipalEnabledStateIr::Disable => PrincipalEnabledStateFacts::Disable,
        }),
        role_attributes: options
            .role_attributes
            .iter()
            .map(|a| crate::facts::ddl::RoleAttributeFacts {
                kind: project_ir_role_attribute_kind(a.kind),
                negated: a.negated,
            })
            .collect(),
        snowflake_user: options
            .snowflake_user
            .as_ref()
            .map(project_snowflake_user_facts),
        mssql_login: options
            .mssql_login
            .map(|m| crate::facts::ddl::MssqlLoginFacts {
                check_policy: m.check_policy,
                check_expiration: m.check_expiration,
            }),
    }
}

pub(super) fn project_snowflake_user_facts(
    s: &crate::ir::ddl_plan::SnowflakeUserOptionsIr,
) -> crate::facts::ddl::SnowflakeUserFacts {
    use crate::facts::ddl::SecondaryRolesModeFacts;
    use crate::ir::ddl_plan::SecondaryRolesModeIr;
    crate::facts::ddl::SnowflakeUserFacts {
        default_role: s
            .default_role
            .clone()
            .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Principal)),
        default_secondary_roles: s.default_secondary_roles.map(|m| match m {
            SecondaryRolesModeIr::All => SecondaryRolesModeFacts::All,
            SecondaryRolesModeIr::None => SecondaryRolesModeFacts::None,
        }),
        must_change_password: s.must_change_password,
        disabled: s.disabled,
        user_type: s
            .user_type
            .clone()
            .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Column)),
        mins_to_bypass_mfa: s.mins_to_bypass_mfa,
        days_to_expiry: s.days_to_expiry,
        mins_to_unlock: s.mins_to_unlock,
        rsa_public_key_set: s.rsa_public_key_set,
        rsa_public_key_2_set: s.rsa_public_key_2_set,
        network_policy: s
            .network_policy
            .clone()
            .map(|s| IdentName::plain_as(s, crate::dialect::NameKind::Relation)),
        network_policy_unset: s.network_policy_unset,
    }
}

pub(super) fn project_ir_role_attribute_kind(
    k: crate::ir::ddl_plan::RoleAttributeKindIr,
) -> crate::facts::ddl::RoleAttributeKindFacts {
    use crate::facts::ddl::RoleAttributeKindFacts as F;
    use crate::ir::ddl_plan::RoleAttributeKindIr as I;
    match k {
        I::Superuser => F::Superuser,
        I::CreateDb => F::CreateDb,
        I::CreateRole => F::CreateRole,
        I::Login => F::Login,
        I::Inherit => F::Inherit,
        I::Replication => F::Replication,
        I::BypassRls => F::BypassRls,
    }
}

/// Build public [`StatementFacts`] from a dialect-neutral
/// `CREATE / ALTER / DROP { USER | ROLE | LOGIN }` [`DdlPlan`](crate::ir::ddl_plan::DdlPlan). Picks
/// the `StatementKind` via [`crate::ir::DdlPlan::statement_kind`]
/// (which maps `(action, DatabaseUser|Role|Login)` to the matching
/// public variant) and projects `principal_options` to
/// `ddl.principal`. Used by the lib-side dispatch for non-MSSQL
/// principal statements; MSSQL principals route through
/// [`derive_facts_from_mssql_ddl_plan`](super::derive_facts_from_mssql_ddl_plan) to preserve the existing
/// `mssql_create_login` / `mssql_create_user` YAML kind dispatch.
pub fn derive_facts_from_principal_plan(
    plan: &crate::ir::DdlPlan,
    _source: &str,
) -> StatementFacts {
    let stmt_kind = plan.statement_kind().unwrap_or(StatementKind::CreateRole);
    // `object_kind` is the structured fact set at lowering. MSSQL `LOGIN`
    // collapses to `Generic` (its rules discriminate via
    // `ddl.principal.kind: login` / `kind: mssql_create_login`).
    let object_kind = plan.object_kind;
    let action = match plan.action {
        crate::ir::ddl_plan::DdlAction::Create => DdlAction::Create,
        crate::ir::ddl_plan::DdlAction::Alter => DdlAction::Alter,
        crate::ir::ddl_plan::DdlAction::Drop => DdlAction::Drop,
        _ => DdlAction::Create,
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
    let mssql_principal =
        plan.mssql_principal_source
            .map(|source| crate::facts::ddl::MssqlPrincipalFacts {
                source: project_ir_principal_source(source),
            });
    let principal = plan
        .principal_options
        .as_ref()
        .map(project_principal_options);
    let ddl = DdlFacts {
        targets: Vec::new(),
        action,
        object_kind,
        target,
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
        mssql_principal,
        principal,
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
        locations: Vec::new(),
        nested_queries: Vec::new(),
    }
}
