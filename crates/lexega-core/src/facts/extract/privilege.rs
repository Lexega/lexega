// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Facts of `GRANT`, `REVOKE` and `DENY`: privileges, targets and grantees.

use super::*;
use crate::ast::{AstGrantOption, AstObjectKind, AstPrivilegeKind, AstRoleOptionKind};
use crate::facts::algebra::AlgebraFacts;
use crate::facts::ddl::CreateTableKind;
use crate::facts::identity::{IdentName, ObjectKind, ObjectRef, PrincipalKind, PrincipalRef};
use crate::facts::privilege::{
    Privilege, PrivilegeChangeKind, PrivilegeFacts, RevokedOption, RoleOption, RoleOptionKind,
};
use crate::facts::script_context::ScriptContext;
use crate::facts::statement::{StatementFacts, StatementKind};
use crate::ir::{
    LevelDatabase, PrivilegeAction, PrivilegeGrantee, PrivilegeObject, PrivilegeObjectScope,
    PrivilegePlan, PrivilegeSet, PrivilegeShape,
};
use crate::lexer::token::Span;

// ---------------------------------------------------------------------------
// Privilege projection.
// ---------------------------------------------------------------------------

pub fn project_privilege_statement(plan: &PrivilegePlan, ctx: &CatalogCtx<'_>) -> StatementFacts {
    let kind = match plan.action {
        PrivilegeAction::Grant => StatementKind::Grant,
        PrivilegeAction::Revoke => StatementKind::Revoke,
        PrivilegeAction::Deny => StatementKind::Deny,
        PrivilegeAction::OwnershipTransfer => StatementKind::AlterAuthorization,
    };
    let privilege = project_privilege_facts(plan, ctx);
    StatementFacts {
        declare: None,
        call: None,
        kind,
        source_span: Some(plan.span),
        query: None,
        ddl: None,
        privilege: Some(privilege),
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

pub(super) fn project_privilege_facts(
    plan: &PrivilegePlan,
    ctx: &CatalogCtx<'_>,
) -> PrivilegeFacts {
    let kind = match plan.action {
        PrivilegeAction::Grant => PrivilegeChangeKind::Grant,
        PrivilegeAction::Revoke => PrivilegeChangeKind::Revoke,
        PrivilegeAction::Deny => PrivilegeChangeKind::Deny,
        PrivilegeAction::OwnershipTransfer => PrivilegeChangeKind::OwnershipTransfer,
    };

    let deny_cascade = plan.options.deny_cascade;
    let as_principal = plan
        .options
        .grantor
        .as_ref()
        .map(|grantor| project_grantee(grantor, ctx.source));
    let role_options: Vec<RoleOption> = plan
        .options
        .role_options
        .iter()
        .map(|option| RoleOption {
            option: role_option_kind(option.kind),
            value: option.value,
        })
        .collect();
    let revoked_option = plan.options.option_for.map(|option| match option {
        AstGrantOption::Grant => RevokedOption::Grant,
        AstGrantOption::Role(AstRoleOptionKind::Admin) => RevokedOption::Admin,
        AstGrantOption::Role(AstRoleOptionKind::Inherit) => RevokedOption::Inherit,
        AstGrantOption::Role(AstRoleOptionKind::Set) => RevokedOption::Set,
    });

    match &plan.shape {
        PrivilegeShape::Privilege {
            privileges,
            objects,
            grantees,
        } => {
            let (privs, all_privileges) = project_privilege_set(privileges);
            // `target` is the first object, `targets` every one (PostgreSQL
            // `ON TABLE a, b`). Empty `objects` (MSSQL `GRANT CONTROL
            // SERVER`) yields neither.
            let first = objects
                .first()
                .map(|obj| project_object_target(obj, ctx.source));
            let ProjectedTarget {
                target,
                on_future,
                on_all,
                on_default,
                plural_kind: target_plural_kind,
                table_variant,
            } = first.unwrap_or(ProjectedTarget {
                target: None,
                on_future: false,
                on_all: false,
                on_default: false,
                plural_kind: None,
                table_variant: None,
            });
            let targets: Vec<ObjectRef> = objects
                .iter()
                .filter_map(|obj| project_object_target(obj, ctx.source).target)
                .collect();
            PrivilegeFacts {
                targets,
                kind,
                privileges: privs,
                target,
                grantees: grantees
                    .iter()
                    .map(|g| project_grantee(g, ctx.source))
                    .collect(),
                with_grant_option: plan.options.with_grant_option,
                role_options,
                revoked_option,
                expiration: plan
                    .options
                    .expiration
                    .map(|e| project_grant_expiration(e, ctx.source)),
                reset_expiration: plan.options.reset_expiration,
                on_future,
                on_all,
                on_default,
                all_privileges,
                copy_current_grants: false,
                cascade: false,
                as_principal,
                role_grant_impact: None,
                role_grant_impacts: Vec::new(),
                object_grant_impact: None,
                target_plural_kind,
                table_variant,
            }
        }
        PrivilegeShape::Role {
            role_name_span,
            grantee,
        } => PrivilegeFacts {
            targets: Vec::new(),
            kind,
            privileges: Vec::new(),
            target: Some(role_target(*role_name_span, ctx.source)),
            grantees: vec![project_grantee(grantee, ctx.source)],
            with_grant_option: plan.options.with_grant_option,
            role_options,
            revoked_option,
            expiration: plan
                .options
                .expiration
                .map(|e| project_grant_expiration(e, ctx.source)),
            reset_expiration: plan.options.reset_expiration,
            on_future: false,
            on_all: false,
            on_default: false,
            all_privileges: false,
            copy_current_grants: false,
            cascade: false,
            as_principal,
            role_grant_impact: None,
            role_grant_impacts: Vec::new(),
            object_grant_impact: None,
            target_plural_kind: None,
            table_variant: None,
        },
        PrivilegeShape::Membership { roles, grantees } => {
            let targets: Vec<ObjectRef> = roles
                .iter()
                .map(|&role| role_target(role, ctx.source))
                .collect();
            PrivilegeFacts {
                target: targets.first().cloned(),
                targets,
                kind,
                privileges: Vec::new(),
                grantees: grantees
                    .iter()
                    .map(|g| project_grantee(g, ctx.source))
                    .collect(),
                with_grant_option: false,
                role_options,
                revoked_option,
                expiration: plan
                    .options
                    .expiration
                    .map(|e| project_grant_expiration(e, ctx.source)),
                reset_expiration: plan.options.reset_expiration,
                on_future: false,
                on_all: false,
                on_default: false,
                all_privileges: false,
                copy_current_grants: false,
                cascade: false,
                as_principal,
                role_grant_impact: None,
                role_grant_impacts: Vec::new(),
                object_grant_impact: None,
                target_plural_kind: None,
                table_variant: None,
            }
        }
        PrivilegeShape::DatabaseRole {
            role_name_span,
            grantee,
        } => PrivilegeFacts {
            targets: Vec::new(),
            kind,
            privileges: Vec::new(),
            target: Some(database_role_target(*role_name_span, ctx.source)),
            grantees: vec![project_grantee(grantee, ctx.source)],
            with_grant_option: plan.options.with_grant_option,
            role_options,
            revoked_option,
            expiration: plan
                .options
                .expiration
                .map(|e| project_grant_expiration(e, ctx.source)),
            reset_expiration: plan.options.reset_expiration,
            on_future: false,
            on_all: false,
            on_default: false,
            all_privileges: false,
            copy_current_grants: false,
            cascade: false,
            as_principal,
            role_grant_impact: None,
            role_grant_impacts: Vec::new(),
            object_grant_impact: None,
            target_plural_kind: None,
            table_variant: None,
        },
        PrivilegeShape::Ownership {
            object,
            grantee,
            disposition,
        } => {
            let ProjectedTarget {
                target,
                on_future,
                on_all,
                on_default,
                plural_kind: target_plural_kind,
                table_variant,
            } = project_object_target(object, ctx.source);
            PrivilegeFacts {
                targets: Vec::new(),
                kind,
                privileges: vec![Privilege::Ownership],
                target,
                grantees: vec![project_grantee(grantee, ctx.source)],
                with_grant_option: false,
                role_options,
                revoked_option,
                expiration: plan
                    .options
                    .expiration
                    .map(|e| project_grant_expiration(e, ctx.source)),
                reset_expiration: plan.options.reset_expiration,
                on_future,
                on_all,
                on_default,
                all_privileges: false,
                copy_current_grants: matches!(
                    disposition,
                    Some(crate::ast::AstOwnershipDisposition::Copy)
                ),
                cascade: false,
                as_principal,
                role_grant_impact: None,
                role_grant_impacts: Vec::new(),
                object_grant_impact: None,
                target_plural_kind,

                table_variant,
            }
        }
        PrivilegeShape::Unparsed { .. } => PrivilegeFacts {
            targets: Vec::new(),
            kind,
            privileges: Vec::new(),
            target: None,
            grantees: Vec::new(),
            with_grant_option: false,
            role_options,
            revoked_option,
            expiration: plan
                .options
                .expiration
                .map(|e| project_grant_expiration(e, ctx.source)),
            reset_expiration: plan.options.reset_expiration,
            on_future: false,
            on_all: false,
            on_default: false,
            all_privileges: false,
            copy_current_grants: false,
            cascade: false,
            as_principal,
            role_grant_impact: None,
            role_grant_impacts: Vec::new(),
            object_grant_impact: None,
            target_plural_kind: None,
            table_variant: None,
        },
        PrivilegeShape::Deny {
            privileges,
            object,
            grantees,
        } => {
            let (privs, all_privileges) = project_privilege_set(privileges);
            let projected = object
                .as_ref()
                .map(|object| project_object_target(object, ctx.source));
            let table_variant = projected.as_ref().and_then(|p| p.table_variant);
            let target = projected.and_then(|p| p.target);
            PrivilegeFacts {
                targets: Vec::new(),
                kind,
                privileges: privs,
                target,
                grantees: grantees
                    .iter()
                    .map(|g| project_grantee(g, ctx.source))
                    .collect(),
                with_grant_option: false,
                role_options,
                revoked_option,
                expiration: plan
                    .options
                    .expiration
                    .map(|e| project_grant_expiration(e, ctx.source)),
                reset_expiration: plan.options.reset_expiration,
                on_future: false,
                on_all: false,
                on_default: false,
                all_privileges,
                copy_current_grants: false,
                cascade: deny_cascade,
                as_principal,
                role_grant_impact: None,
                role_grant_impacts: Vec::new(),
                object_grant_impact: None,
                target_plural_kind: None,
                table_variant,
            }
        }
    }
}

pub(super) fn project_privilege_set(set: &PrivilegeSet) -> (Vec<Privilege>, bool) {
    match set {
        PrivilegeSet::All { .. } => (vec![Privilege::All], true),
        PrivilegeSet::Listed { privileges } => (
            privileges.iter().map(project_ast_privilege_kind).collect(),
            false,
        ),
    }
}

pub(super) fn project_ast_privilege_kind(kind: &AstPrivilegeKind) -> Privilege {
    use AstPrivilegeKind as A;
    match kind {
        A::Select => Privilege::Select,
        A::Insert => Privilege::Insert,
        A::Update => Privilege::Update,
        A::Delete => Privilege::Delete,
        A::Truncate => Privilege::Truncate,
        A::References => Privilege::References,
        A::Modify => Privilege::Modify,
        A::Monitor => Privilege::Monitor,
        A::Operate => Privilege::Operate,
        A::Usage => Privilege::Usage,
        A::Apply => Privilege::Apply,
        A::Execute => Privilege::Execute,
        A::Read => Privilege::Read,
        A::Write => Privilege::Write,
        A::Ownership => Privilege::Ownership,
        A::ManageGrants => Privilege::ManageGrants,
        A::ApplyMaskingPolicy => Privilege::ApplyMaskingPolicy,
        A::ApplyRowAccessPolicy => Privilege::ApplyRowAccessPolicy,
        A::ApplyTag => Privilege::ApplyTag,
        A::ApplyAggregationPolicy => Privilege::ApplyAggregationPolicy,
        A::ApplyProjectionPolicy => Privilege::ApplyProjectionPolicy,
        A::ImportShare => Privilege::ImportShare,
        A::ImportedPrivileges => Privilege::ImportedPrivileges,
        A::CreateTable => Privilege::CreateTable,
        A::CreateView => Privilege::CreateView,
        A::CreateSchema => Privilege::CreateSchema,
        A::CreateDatabase => Privilege::CreateDatabase,
        A::CreateRole => Privilege::CreateRole,
        A::CreateUser => Privilege::CreateUser,
        A::CreateFunction => Privilege::CreateFunction,
        A::CreateProcedure => Privilege::CreateProcedure,
        A::CreateMaskingPolicy => Privilege::CreateMaskingPolicy,
        A::CreateRowAccessPolicy => Privilege::CreateRowAccessPolicy,
        A::CreateNetworkPolicy => Privilege::CreateNetworkPolicy,
        A::CreateSessionPolicy => Privilege::CreateSessionPolicy,
        A::CreatePasswordPolicy => Privilege::CreatePasswordPolicy,
        A::CreateStage => Privilege::CreateStage,
        A::CreateWarehouse => Privilege::CreateWarehouse,
        A::CreateTask => Privilege::CreateTask,
        A::CreatePipe => Privilege::CreatePipe,
        A::CreateExternalTable => Privilege::CreateExternalTable,
        A::Create => Privilege::Create,
        A::Manage => Privilege::Manage,
        A::ExternalUseLocation => Privilege::ExternalUseLocation,
        A::ExternalUseSchema => Privilege::ExternalUseSchema,
        A::ReadFiles => Privilege::ReadFiles,
        A::WriteFiles => Privilege::WriteFiles,
        A::CreateStorageCredential => Privilege::CreateStorageCredential,
        A::CreateExternalLocation => Privilege::CreateExternalLocation,
        A::SetSharePermission => Privilege::SetSharePermission,
        A::Browse => Privilege::Browse,
        A::Access => Privilege::Access,
        A::CreateCatalog => Privilege::CreateCatalog,
        A::CreateConnection => Privilege::CreateConnection,
        A::CreateServiceCredential => Privilege::CreateServiceCredential,
        A::ManageAllowlist => Privilege::ManageAllowlist,
        A::Other { lexemes } => Privilege::Other(IdentName::plain_as(
            lexemes.join(" "),
            crate::dialect::NameKind::Column,
        )),
    }
}

/// What a grant names of the object it is on.
pub(super) struct ProjectedTarget {
    target: Option<ObjectRef>,
    on_future: bool,
    on_all: bool,
    on_default: bool,
    /// The kind of each object `ALL` or `FUTURE` names.
    plural_kind: Option<ObjectKind>,
    /// The kind of table the grant names (`ICEBERG TABLE`, `EVENT TABLES`).
    table_variant: Option<CreateTableKind>,
}

pub(super) fn project_object_target(obj: &PrivilegeObject, source: &str) -> ProjectedTarget {
    let none = |target: Option<ObjectRef>| ProjectedTarget {
        target,
        on_future: false,
        on_all: false,
        on_default: false,
        plural_kind: None,
        table_variant: None,
    };
    match obj {
        PrivilegeObject::Account | PrivilegeObject::Metastore => none(None),
        // A securable with no name: its kind, and an empty name.
        PrivilegeObject::Nameless(securable) => none(Some(ObjectRef::new(
            match securable {
                crate::ast::AstNamelessSecurable::AnyFile => ObjectKind::AnyFile,
                crate::ast::AstNamelessSecurable::AnonymousFunction => {
                    ObjectKind::AnonymousFunction
                }
            },
            qualified_name_to_table_ref("", crate::facts::identity::TextOrigin::Plain),
        ))),
        PrivilegeObject::Single {
            kind, name_span, ..
        } => {
            let (kind, table_variant) = project_object_kind(kind);
            ProjectedTarget {
                table_variant,
                ..none(Some(ObjectRef::new(
                    kind,
                    parse_table_ref(*name_span, source),
                )))
            }
        }
        PrivilegeObject::AllInScope { scope, kind } => {
            let (plural_kind, table_variant) = project_plural_object_kind(kind);
            ProjectedTarget {
                on_all: true,
                plural_kind,
                table_variant,
                ..none(Some(scope_target(scope, source)))
            }
        }
        PrivilegeObject::FutureInScope { scope, kind } => {
            let (plural_kind, table_variant) = project_plural_object_kind(kind);
            ProjectedTarget {
                on_future: true,
                plural_kind,
                table_variant,
                ..none(Some(scope_target(scope, source)))
            }
        }
        // Every object of the kind, in no scope: no object is named.
        PrivilegeObject::All { kind } => {
            let (plural_kind, table_variant) = project_plural_object_kind(kind);
            ProjectedTarget {
                on_all: true,
                plural_kind,
                table_variant,
                ..none(None)
            }
        }
        // The default object of the kind: no object is named.
        PrivilegeObject::Default { .. } => ProjectedTarget {
            on_default: true,
            ..none(None)
        },
        // The database the statement runs in: named by the script's `USE`,
        // else with no name.
        PrivilegeObject::CurrentDatabase { name } => none(Some(current_database(name.as_deref()))),
        // Every object in the database, those created later included.
        PrivilegeObject::DatabaseLevel { database } => ProjectedTarget {
            on_all: true,
            on_future: true,
            ..none(Some(match database {
                LevelDatabase::Named { name_span } => {
                    ObjectRef::new(ObjectKind::Database, parse_table_ref(*name_span, source))
                }
                LevelDatabase::Current { name } => current_database(name.as_deref()),
            }))
        },
    }
}

/// The database a statement runs in, by the name the script's `USE` before
/// it gives, else with no name.
pub(super) fn current_database(name: Option<&str>) -> ObjectRef {
    ObjectRef::new(
        ObjectKind::Database,
        qualified_name_to_table_ref(
            name.unwrap_or(""),
            crate::facts::identity::TextOrigin::Plain,
        ),
    )
}

pub(super) fn scope_target(scope: &PrivilegeObjectScope, source: &str) -> ObjectRef {
    match scope {
        PrivilegeObjectScope::Database { name_span } => {
            ObjectRef::new(ObjectKind::Database, parse_table_ref(*name_span, source))
        }
        PrivilegeObjectScope::Schema { name_span } => {
            ObjectRef::new(ObjectKind::Schema, parse_table_ref(*name_span, source))
        }
        PrivilegeObjectScope::Catalog { name_span } => {
            ObjectRef::new(ObjectKind::Catalog, parse_table_ref(*name_span, source))
        }
    }
}

pub(super) fn role_target(name_span: Span, source: &str) -> ObjectRef {
    ObjectRef::new(ObjectKind::Role, parse_table_ref(name_span, source))
}

pub(super) fn database_role_target(name_span: Span, source: &str) -> ObjectRef {
    // `ObjectKind` does not yet have a dedicated `DatabaseRole` variant;
    // project to the closest sibling `Role` and let downstream rules
    // disambiguate via the qualified `name` (`<db>.<role>`).
    ObjectRef::new(ObjectKind::Role, parse_table_ref(name_span, source))
}

/// The kind of the object a grant names, and the kind of table it is
/// where its words say (`ICEBERG TABLE`).
pub(super) fn project_object_kind(kind: &AstObjectKind) -> (ObjectKind, Option<CreateTableKind>) {
    (ObjectKind::from(kind), table_variant(kind))
}

/// The kind of table `kind` names beyond a plain one, where facts carry it.
pub(crate) fn table_variant(kind: &AstObjectKind) -> Option<CreateTableKind> {
    [
        (AstObjectKind::IcebergTable, CreateTableKind::Iceberg),
        (AstObjectKind::HybridTable, CreateTableKind::Hybrid),
        (AstObjectKind::EventTable, CreateTableKind::Event),
        (
            AstObjectKind::InteractiveTable,
            CreateTableKind::Interactive,
        ),
    ]
    .into_iter()
    .find_map(|(named, variant)| (named == *kind).then_some(variant))
}

/// The singular [`ObjectKind`] of the `<plural>` in `GRANT … ON {ALL |
/// FUTURE} <plural> IN <scope>`, or of the objects of a bare `ON ALL`, for
/// `PrivilegeFacts.target_plural_kind`. `None` for a kind of no kind of its
/// own in facts, so rules predicate only on recognised forms rather than a
/// `Generic` fallback.
pub(super) fn project_plural_object_kind(
    kind: &AstObjectKind,
) -> (Option<ObjectKind>, Option<CreateTableKind>) {
    let projected = ObjectKind::from(kind);
    if projected == ObjectKind::Generic {
        return (None, None);
    }
    (Some(projected), table_variant(kind))
}

pub(super) fn project_grantee(grantee: &PrivilegeGrantee, source: &str) -> PrincipalRef {
    match grantee {
        PrivilegeGrantee::Role { name_span } => PrincipalRef {
            kind: PrincipalKind::Role,
            name: principal_name(*name_span, source),
            source_span: Some(*name_span),
            application_package: false,
        },
        PrivilegeGrantee::User { name_span } => PrincipalRef {
            kind: PrincipalKind::User,
            name: principal_name(*name_span, source),
            source_span: Some(*name_span),
            application_package: false,
        },
        PrivilegeGrantee::Share {
            name_span,
            application_package,
        } => PrincipalRef {
            kind: PrincipalKind::Share,
            name: principal_name(*name_span, source),
            source_span: Some(*name_span),
            application_package: *application_package,
        },
        PrivilegeGrantee::DatabaseRole { name_span } => PrincipalRef {
            kind: PrincipalKind::Other(IdentName::plain_as(
                "database_role",
                crate::dialect::NameKind::Column,
            )),
            name: span_to_ident_name(*name_span, source, crate::dialect::NameKind::Principal),
            source_span: Some(*name_span),
            application_package: false,
        },
        PrivilegeGrantee::Application { name_span } => PrincipalRef {
            kind: PrincipalKind::Application,
            name: principal_name(*name_span, source),
            source_span: Some(*name_span),
            application_package: false,
        },
        PrivilegeGrantee::ApplicationRole { name_span } => PrincipalRef {
            kind: PrincipalKind::ApplicationRole,
            name: span_to_ident_name(*name_span, source, crate::dialect::NameKind::Principal),
            source_span: Some(*name_span),
            application_package: false,
        },
        PrivilegeGrantee::Group { name_span } => PrincipalRef {
            kind: PrincipalKind::Group,
            name: principal_name(*name_span, source),
            source_span: Some(*name_span),
            application_package: false,
        },
        PrivilegeGrantee::Principal { name_span } => {
            let name = principal_name(*name_span, source);
            PrincipalRef {
                kind: databricks_principal_kind(&name.normalized),
                name,
                source_span: Some(*name_span),
                application_package: false,
            }
        }
        PrivilegeGrantee::Recipient { name_span } => PrincipalRef {
            kind: PrincipalKind::Recipient,
            name: principal_name(*name_span, source),
            source_span: Some(*name_span),
            application_package: false,
        },
        PrivilegeGrantee::Unstated { name_span } | PrivilegeGrantee::Account { name_span } => {
            PrincipalRef {
                kind: PrincipalKind::Unknown,
                name: principal_name(*name_span, source),
                source_span: Some(*name_span),
                application_package: false,
            }
        }
        PrivilegeGrantee::Login { name_span } => PrincipalRef {
            kind: PrincipalKind::Login,
            name: principal_name(*name_span, source),
            source_span: Some(*name_span),
            application_package: false,
        },
        PrivilegeGrantee::SchemaOwner { keyword_span } => PrincipalRef {
            kind: PrincipalKind::Other(IdentName::plain_as(
                "schema_owner",
                crate::dialect::NameKind::Column,
            )),
            name: span_to_ident_name(*keyword_span, source, crate::dialect::NameKind::Principal),
            source_span: Some(*keyword_span),
            application_package: false,
        },
    }
}

/// What a Databricks principal is, by how its name is written: a user is
/// named by an e-mail address, a service principal by its application id (a
/// UUID), and a group by any other name.
pub(super) fn databricks_principal_kind(name: &str) -> PrincipalKind {
    let is_uuid = {
        let parts: Vec<&str> = name.split('-').collect();
        parts.iter().map(|part| part.len()).eq([8, 4, 4, 4, 12])
            && parts
                .iter()
                .all(|part| part.chars().all(|c| c.is_ascii_hexdigit()))
    };
    if name.contains('@') {
        PrincipalKind::User
    } else if is_uuid {
        PrincipalKind::ServicePrincipal
    } else {
        PrincipalKind::Group
    }
}

/// Build a public `StatementFacts` directly from a lowered
/// [`PrivilegePlan`] and the original source text — the catalog is
/// not consulted (privilege projection is fully closed-enum-driven).
///
/// For callers that only need privilege-shaped facts (e.g. the
/// `analyze_privilege_facts` entry point).
pub fn derive_facts_from_privilege_plan(plan: &PrivilegePlan, source: &str) -> StatementFacts {
    let func_catalog = crate::ir::FunctionCatalog::empty();
    // Privilege projection reads the plan alone; no analysis is consulted.
    let ctx = CatalogCtx {
        catalog: None,
        known: None,
        function_catalog: &func_catalog,
        source,
        scan_index: None,
        reasoning: &crate::facts::reasoning::RecognitionOnly,
        placeholders: &[],
        output_columns: false,
        parameters: &[],
        nested_before: 0,
    };
    project_privilege_statement(plan, &ctx)
}

/// [`derive_facts_from_privilege_plan`] plus the reach the reasoning
/// provider reports for the grant: `privilege.role_grant_impact` and
/// `privilege.object_grant_impact` when the statement is a `GRANT ROLE
/// <parent> TO ROLE <child>` or object-level GRANT whose role-hierarchy
/// traversal yields non-zero privilege inheritance.
pub fn derive_facts_from_privilege_plan_with_reasoning(
    plan: &PrivilegePlan,
    source: &str,
    reasoning: &dyn crate::facts::reasoning::Reasoning,
) -> StatementFacts {
    let mut facts = derive_facts_from_privilege_plan(plan, source);
    let impacts = reasoning.grant_impacts(plan, source);
    if let Some(p) = facts.privilege.as_mut() {
        let mut widest: Option<&crate::facts::privilege::RoleGrantImpactFacts> = None;
        for impact in &impacts.roles {
            let most = widest.map(|widest| widest.inherited_privileges);
            if most.is_none_or(|most| impact.inherited_privileges > most) {
                widest = Some(impact);
            }
        }
        p.role_grant_impact = widest.cloned();
        p.role_grant_impacts = impacts.roles;
        p.object_grant_impact = impacts.object;
    }
    facts
}

/// The public kind of a role grant's option.
pub(super) fn role_option_kind(kind: AstRoleOptionKind) -> RoleOptionKind {
    match kind {
        AstRoleOptionKind::Admin => RoleOptionKind::Admin,
        AstRoleOptionKind::Inherit => RoleOptionKind::Inherit,
        AstRoleOptionKind::Set => RoleOptionKind::Set,
    }
}
