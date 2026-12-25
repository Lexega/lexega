// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side privilege carrier for `GRANT` / `REVOKE` statements.
//!
//! Sibling-tier fact (analogous to
//! [`super::policy_facts::PolicyStatementFacts`]) lowered beside the
//! statement plan when the statement is a typed [`AstGrant`] /
//! [`AstRevoke`].
//!
//! The shape mirrors the public-facing
//! [`crate::facts::privilege::PrivilegeFacts`] but reuses the AST-side
//! closed enums ([`crate::ast::AstObjectKind`],
//! [`crate::ast::AstPrivilegeKind`], [`crate::ast::AstObjectKind`])
//! as the typed leaf surface — the parser is the only legitimate
//! text→typed conversion site, so re-projecting them at the IR layer
//! would be redundant.
//! Fact extraction projects these closed enums to the public
//! `Privilege` / `ObjectKind` / `PrincipalKind` taxonomy.

use crate::ast::{
    AstCascadeMode, AstDeny, AstGrant, AstGrantObject, AstGrantOption, AstGrantShape, AstGrantee,
    AstGrantor, AstImpliedSecurable, AstObjectKind, AstObjectScope, AstOwnershipDisposition,
    AstPrivilegeKind, AstRevoke, AstRevokeShape, AstRoleMembership, AstRoleOption, NodeId,
};
use crate::lexer::token::Span;

/// Typed projection of `GRANT` / `REVOKE` for downstream IR consumers.
#[derive(Debug, Clone)]
pub struct PrivilegePlan {
    pub action: PrivilegeAction,
    pub shape: PrivilegeShape,
    pub options: PrivilegeOptions,
    pub node_id: NodeId,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrivilegeAction {
    Grant,
    Revoke,
    /// MSSQL `DENY` — explicit privilege denial. Overrides any existing
    /// GRANT and blocks access. Drives the DNY-* rule family.
    Deny,
    /// T-SQL `ALTER AUTHORIZATION` — ownership transfer of a securable.
    /// Distinct from `Grant` so statement identity stays honest in the
    /// public `kind` fact; always paired with [`PrivilegeShape::Ownership`].
    OwnershipTransfer,
}

/// Top-level shape of the privilege change.
#[derive(Debug, Clone)]
pub enum PrivilegeShape {
    /// `GRANT/REVOKE <privilege list> [ON <object>[, <object>...]] TO/FROM <grantee>[, ...]`.
    ///
    /// `objects` cardinality encodes the source shape:
    /// - **empty** — a T-SQL server permission (`GRANT CONTROL SERVER TO
    ///   ...`) with no `ON` clause; a T-SQL database permission with none
    ///   is on [`PrivilegeObject::CurrentDatabase`].
    /// - **single** — standard form across Snowflake / Databricks / MSSQL /
    ///   MySQL / BigQuery.
    /// - **multi** — PostgreSQL `ON TABLE t1, t2, t3` multi-object form.
    ///
    /// `grantees` carries one element on Snowflake/Databricks and multiple
    /// on MSSQL / BigQuery / MySQL.
    Privilege {
        privileges: PrivilegeSet,
        objects: Vec<PrivilegeObject>,
        grantees: Vec<PrivilegeGrantee>,
    },
    /// `GRANT/REVOKE ROLE <name> TO/FROM <grantee>`
    Role {
        role_name_span: Span,
        grantee: PrivilegeGrantee,
    },
    /// `GRANT/REVOKE <role> [, …] TO/FROM <grantee> [, …]`: role membership
    /// written without `ROLE`.
    Membership {
        roles: Vec<Span>,
        grantees: Vec<PrivilegeGrantee>,
    },
    /// `GRANT/REVOKE DATABASE ROLE <name> TO/FROM <grantee>`
    DatabaseRole {
        role_name_span: Span,
        grantee: PrivilegeGrantee,
    },
    /// `GRANT OWNERSHIP ON <object> TO <grantee> [COPY|REVOKE CURRENT GRANTS]`.
    /// Always paired with `PrivilegeAction::Grant` (OWNERSHIP cannot be
    /// revoked per Snowflake semantics — it is transferred).
    Ownership {
        object: PrivilegeObject,
        grantee: PrivilegeGrantee,
        disposition: Option<AstOwnershipDisposition>,
    },
    /// AST-side parsing fell through to the span-only `Unparsed`
    /// placeholder — the body could not be lifted into typed shapes.
    /// IR consumers can detect this and skip typed predicates.
    Unparsed { body_span: Span },
    /// MSSQL `DENY <privs> [ON <object>] TO <p1>[, p2, ...]
    /// [CASCADE] [AS <principal>]`. Distinct from `Privilege` because
    /// DENY admits multiple grantees in a single statement, an optional
    /// (rather than required) object clause, and the DENY-specific
    /// `CASCADE` / `AS` modifiers. The latter two are carried on
    /// [`PrivilegeOptions`].
    Deny {
        privileges: PrivilegeSet,
        object: Option<PrivilegeObject>,
        grantees: Vec<PrivilegeGrantee>,
    },
}

/// The privilege list — either `ALL [PRIVILEGES]` or a named list.
#[derive(Debug, Clone)]
pub enum PrivilegeSet {
    /// `ALL` or `ALL PRIVILEGES` (the boolean records whether the
    /// `PRIVILEGES` keyword was spelled).
    All { privileges_keyword: bool },
    /// Named privileges in source order.
    Listed { privileges: Vec<AstPrivilegeKind> },
}

/// What the privilege change operates on.
#[derive(Debug, Clone)]
pub enum PrivilegeObject {
    /// `ON ACCOUNT` — global-tier privileges.
    Account,
    /// `ON METASTORE` — Databricks Unity Catalog metastore-tier singleton.
    Metastore,
    /// `ON ANY FILE`, `ON ANONYMOUS FUNCTION`: a securable with no name.
    Nameless(crate::ast::AstNamelessSecurable),
    /// `ON <object_kind> <name>[(<arg-types>)]`.
    Single {
        kind: AstObjectKind,
        name_span: Span,
        /// `Some` exactly when the object is FUNCTION / PROCEDURE /
        /// DATA METRIC FUNCTION and the source spelled an arg-type
        /// list (possibly empty `()`).
        function_signature_present: bool,
        /// SQL Server's class written before `::` that no kind types.
        class: Option<crate::ast::AstSecurableClass>,
    },
    /// `ON ALL <plural> IN { DATABASE <db> | SCHEMA <sch> }`: `kind` is the
    /// kind the plural names.
    AllInScope {
        kind: AstObjectKind,
        scope: PrivilegeObjectScope,
    },
    /// `ON FUTURE <plural> IN { DATABASE <db> | SCHEMA <sch> }`.
    FutureInScope {
        kind: AstObjectKind,
        scope: PrivilegeObjectScope,
    },
    /// `ON ALL` with no scope: every object of the kind.
    All { kind: AstObjectKind },
    /// `ON DEFAULT`: the default object of the kind.
    Default { kind: AstObjectKind },
    /// No `ON`: the database the statement runs in (a T-SQL database
    /// permission), by the name the script's `USE` before it gives
    /// ([`PrivilegePlan::settle_current_database`]).
    CurrentDatabase { name: Option<String> },
    /// MySQL's `ON db.*` and `ON *`: the privileges at a database's level,
    /// on every object in it, those created in it later included.
    DatabaseLevel { database: LevelDatabase },
}

/// The database a database-level grant is on
/// ([`PrivilegeObject::DatabaseLevel`]).
#[derive(Debug, Clone)]
pub enum LevelDatabase {
    /// The database named before `.*`.
    Named { name_span: Span },
    /// `*`: the database the statement runs in, by the name the script's
    /// `USE` before it gives ([`PrivilegePlan::settle_current_database`]).
    Current { name: Option<String> },
}

#[derive(Debug, Clone)]
pub enum PrivilegeObjectScope {
    Database { name_span: Span },
    Schema { name_span: Span },
    Catalog { name_span: Span },
}

/// A principal a statement creates, or the dialect holds built in
/// ([`PrivilegePlan::settle_grantees`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreatedPrincipal {
    User,
    Role,
    ApplicationRole,
    /// A SQL Server login.
    Login,
    /// A SQL Server server role.
    ServerRole,
}

impl CreatedPrincipal {
    /// The namespace the principal's name is in.
    pub fn namespace(self) -> PrincipalNamespace {
        match self {
            Self::User | Self::Role | Self::ApplicationRole => PrincipalNamespace::Database,
            Self::Login | Self::ServerRole => PrincipalNamespace::Server,
        }
    }
}

/// Where a principal's name is: SQL Server keeps database principals
/// (users, roles, application roles) apart from server principals (logins,
/// server roles), so a user and a login may share a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalNamespace {
    Database,
    Server,
}

/// The level at which a T-SQL securable of a class no kind types holds its
/// permissions, as "Securables" lists the scopes: the server's ("The
/// **server** securable scope contains … Availability group, Endpoint, Login,
/// Server role"), else a database's (its database and schema scopes: an
/// application role, an assembly, an asymmetric key, a certificate, a
/// contract, a full-text catalog or stoplist, a message type, a remote
/// service binding, a route, a search property list, a service, a symmetric
/// key, a type, an XML schema collection; and a database scoped
/// credential).
pub fn securable_level(class: crate::ast::AstSecurableClass) -> PrincipalNamespace {
    use crate::ast::AstSecurableClass as C;
    match class {
        C::AvailabilityGroup | C::Endpoint | C::Login | C::ServerRole => PrincipalNamespace::Server,
        C::ApplicationRole
        | C::Assembly
        | C::AsymmetricKey
        | C::Certificate
        | C::Contract
        | C::DatabaseScopedCredential
        | C::FulltextCatalog
        | C::FulltextStoplist
        | C::MessageType
        | C::RemoteServiceBinding
        | C::Route
        | C::SearchPropertyList
        | C::Service
        | C::SymmetricKey
        | C::Type
        | C::XmlSchemaCollection => PrincipalNamespace::Database,
    }
}

impl PrivilegeObject {
    /// The level at which it holds its permissions, where its class is one
    /// no kind types ([`securable_level`]); `None` for any other object.
    pub fn class_level(&self) -> Option<PrincipalNamespace> {
        match self {
            PrivilegeObject::Single { class, .. } => class.map(securable_level),
            PrivilegeObject::Account
            | PrivilegeObject::Metastore
            | PrivilegeObject::Nameless(_)
            | PrivilegeObject::AllInScope { .. }
            | PrivilegeObject::FutureInScope { .. }
            | PrivilegeObject::All { .. }
            | PrivilegeObject::Default { .. }
            | PrivilegeObject::CurrentDatabase { .. }
            | PrivilegeObject::DatabaseLevel { .. } => None,
        }
    }
}

impl PrivilegePlan {
    /// Gives each grantee of unstated kind, and the principal `AS` names,
    /// the kind `created` answers for its name in the namespace the
    /// statement's securable puts it: database principals for a statement
    /// on a schema, a database, a user, a role or a schema object, or a
    /// database permission written with no `ON`, and for the new owner of
    /// one of those but a database; server principals for a server
    /// permission and for the new owner of a database, a login. A grantee
    /// of a statement on another securable may be either and keeps its kind
    /// unknown.
    pub fn settle_grantees(
        &mut self,
        created: impl Fn(Span, PrincipalNamespace) -> Option<CreatedPrincipal>,
    ) {
        let in_database = |object: &PrivilegeObject| match object {
            PrivilegeObject::Single { kind, .. } => {
                matches!(
                    kind,
                    AstObjectKind::Schema
                        | AstObjectKind::Database
                        | AstObjectKind::User
                        | AstObjectKind::Role
                        | AstObjectKind::SchemaObject
                ) || object.class_level() == Some(PrincipalNamespace::Database)
            }
            PrivilegeObject::CurrentDatabase { .. } => true,
            PrivilegeObject::Account
            | PrivilegeObject::Metastore
            | PrivilegeObject::Nameless(_)
            | PrivilegeObject::AllInScope { .. }
            | PrivilegeObject::FutureInScope { .. }
            | PrivilegeObject::All { .. }
            | PrivilegeObject::Default { .. }
            | PrivilegeObject::DatabaseLevel { .. } => false,
        };
        // A server permission is written with no `ON`.
        let (namespace, grantees): (Option<PrincipalNamespace>, Vec<&mut PrivilegeGrantee>) =
            match &mut self.shape {
                PrivilegeShape::Privilege {
                    objects, grantees, ..
                } => match objects.as_slice() {
                    [object] if in_database(object) => (
                        Some(PrincipalNamespace::Database),
                        grantees.iter_mut().collect(),
                    ),
                    [object] if object.class_level() == Some(PrincipalNamespace::Server) => (
                        Some(PrincipalNamespace::Server),
                        grantees.iter_mut().collect(),
                    ),
                    [] => (
                        Some(PrincipalNamespace::Server),
                        grantees.iter_mut().collect(),
                    ),
                    [_] | [_, _, ..] => (None, Vec::new()),
                },
                PrivilegeShape::Deny {
                    object, grantees, ..
                } => match object {
                    Some(object) if in_database(object) => (
                        Some(PrincipalNamespace::Database),
                        grantees.iter_mut().collect(),
                    ),
                    Some(object) if object.class_level() == Some(PrincipalNamespace::Server) => (
                        Some(PrincipalNamespace::Server),
                        grantees.iter_mut().collect(),
                    ),
                    None => (
                        Some(PrincipalNamespace::Server),
                        grantees.iter_mut().collect(),
                    ),
                    Some(_) => (None, Vec::new()),
                },
                PrivilegeShape::Ownership {
                    object, grantee, ..
                } => {
                    let of_database = matches!(
                        object,
                        PrivilegeObject::Single {
                            kind: AstObjectKind::Database,
                            ..
                        } | PrivilegeObject::CurrentDatabase { .. }
                    );
                    if of_database {
                        (Some(PrincipalNamespace::Server), vec![grantee])
                    } else if in_database(object) {
                        (Some(PrincipalNamespace::Database), vec![grantee])
                    } else {
                        (None, Vec::new())
                    }
                }
                PrivilegeShape::Role { grantee, .. }
                | PrivilegeShape::DatabaseRole { grantee, .. } => {
                    (Some(PrincipalNamespace::Database), vec![grantee])
                }
                PrivilegeShape::Membership { grantees, .. } => (
                    Some(PrincipalNamespace::Database),
                    grantees.iter_mut().collect(),
                ),
                PrivilegeShape::Unparsed { .. } => (None, Vec::new()),
            };
        let Some(namespace) = namespace else {
            return;
        };
        let settle = |grantee: &mut PrivilegeGrantee| {
            let name_span = match *grantee {
                PrivilegeGrantee::Unstated { name_span } => name_span,
                // A grantee of a stated kind keeps it.
                PrivilegeGrantee::Role { .. }
                | PrivilegeGrantee::User { .. }
                | PrivilegeGrantee::Share { .. }
                | PrivilegeGrantee::DatabaseRole { .. }
                | PrivilegeGrantee::Application { .. }
                | PrivilegeGrantee::ApplicationRole { .. }
                | PrivilegeGrantee::Recipient { .. }
                | PrivilegeGrantee::Principal { .. }
                | PrivilegeGrantee::Group { .. }
                | PrivilegeGrantee::Login { .. }
                | PrivilegeGrantee::Account { .. }
                | PrivilegeGrantee::SchemaOwner { .. } => return,
            };
            *grantee = match created(name_span, namespace) {
                Some(CreatedPrincipal::User) => PrivilegeGrantee::User { name_span },
                Some(CreatedPrincipal::Role | CreatedPrincipal::ServerRole) => {
                    PrivilegeGrantee::Role { name_span }
                }
                Some(CreatedPrincipal::ApplicationRole) => {
                    PrivilegeGrantee::ApplicationRole { name_span }
                }
                Some(CreatedPrincipal::Login) => PrivilegeGrantee::Login { name_span },
                None => PrivilegeGrantee::Unstated { name_span },
            };
        };
        grantees.into_iter().for_each(&settle);
        if let Some(grantor) = self.options.grantor.as_mut() {
            settle(grantor);
        }
    }

    /// Names the database a permission written with no `ON` is on: `name`,
    /// the database the script's `USE` before the statement gives, as
    /// written.
    pub fn settle_current_database(&mut self, name: Option<&str>) {
        let objects: Vec<&mut PrivilegeObject> = match &mut self.shape {
            PrivilegeShape::Privilege { objects, .. } => objects.iter_mut().collect(),
            PrivilegeShape::Deny { object, .. } => object.iter_mut().collect(),
            PrivilegeShape::Ownership { object, .. } => vec![object],
            PrivilegeShape::Role { .. }
            | PrivilegeShape::Membership { .. }
            | PrivilegeShape::DatabaseRole { .. }
            | PrivilegeShape::Unparsed { .. } => Vec::new(),
        };
        for object in objects {
            match object {
                PrivilegeObject::CurrentDatabase { name: held }
                | PrivilegeObject::DatabaseLevel {
                    database: LevelDatabase::Current { name: held },
                } => *held = name.map(str::to_string),
                PrivilegeObject::Account
                | PrivilegeObject::Metastore
                | PrivilegeObject::Nameless(_)
                | PrivilegeObject::Single { .. }
                | PrivilegeObject::AllInScope { .. }
                | PrivilegeObject::FutureInScope { .. }
                | PrivilegeObject::All { .. }
                | PrivilegeObject::Default { .. }
                | PrivilegeObject::DatabaseLevel {
                    database: LevelDatabase::Named { .. },
                } => {}
            }
        }
    }
}

/// The object a permission written with no `ON` is on, as its names say:
/// none for a server permission, else the database the statement runs in.
fn implied_object(implied: Option<AstImpliedSecurable>) -> Option<PrivilegeObject> {
    match implied? {
        AstImpliedSecurable::Server => None,
        AstImpliedSecurable::CurrentDatabase => {
            Some(PrivilegeObject::CurrentDatabase { name: None })
        }
    }
}

#[derive(Debug, Clone)]
pub enum PrivilegeGrantee {
    Role {
        name_span: Span,
    },
    User {
        name_span: Span,
    },
    Share {
        name_span: Span,
        /// The share is an application package's, which the name names.
        application_package: bool,
    },
    DatabaseRole {
        name_span: Span,
    },
    Application {
        name_span: Span,
    },
    ApplicationRole {
        name_span: Span,
    },
    /// Databricks `RECIPIENT <name>`.
    Recipient {
        name_span: Span,
    },
    /// A principal named with no keyword where the dialect tells a user, a
    /// group and a service principal apart by the name (Databricks).
    Principal {
        name_span: Span,
    },
    /// `GROUP <name>` — Redshift permission group. Kept distinct from
    /// `Role` so role-targeted policy never misfires on a group.
    Group {
        name_span: Span,
    },
    /// A principal named with no keyword where the dialect writes a user, a
    /// role and an application role alike (SQL Server): its kind is what
    /// the script shows ([`PrivilegePlan::settle_grantees`]), else unknown.
    Unstated {
        name_span: Span,
    },
    /// A SQL Server login: a principal of unstated kind the script or run
    /// shows to be one ([`PrivilegePlan::settle_grantees`]).
    Login {
        name_span: Span,
    },
    /// A MySQL account, a user or a role: the statement does not say which.
    Account {
        name_span: Span,
    },
    /// T-SQL `ALTER AUTHORIZATION ... TO SCHEMA OWNER` — ownership
    /// reverts to the containing schema's owner (no principal name).
    SchemaOwner {
        keyword_span: Span,
    },
}

/// Optional clauses (some are GRANT-only, some REVOKE-only, some
/// DENY-only).
#[derive(Debug, Clone, Default)]
pub struct PrivilegeOptions {
    /// `WITH GRANT OPTION` — GRANT only.
    pub with_grant_option: bool,
    /// `<option> OPTION FOR`: the REVOKE removes only that option — REVOKE
    /// only.
    pub option_for: Option<AstGrantOption>,
    /// `RESTRICT` / `CASCADE` — REVOKE only.
    pub cascade_mode: Option<AstCascadeMode>,
    /// `CASCADE` keyword present — DENY only.
    pub deny_cascade: bool,
    /// The principal the statement acts for: T-SQL and MySQL `AS
    /// <principal>`, PostgreSQL `GRANTED BY <role>`, named as a grantee
    /// written with no keyword is.
    pub grantor: Option<PrivilegeGrantee>,
    /// A role grant's `WITH <option> [, …]` — GRANT only.
    pub role_options: Vec<AstRoleOption>,
    /// Snowflake `FOR INTERVAL` / `UNTIL`: when a grant of a role to a
    /// user ends — GRANT only.
    pub expiration: Option<crate::ast::AstGrantExpiration>,
    /// Snowflake `RESET EXPIRATION` — GRANT only.
    pub reset_expiration: bool,
}

// ---------------------------------------------------------------------------
// Lowering: AstGrant / AstRevoke → PrivilegePlan.
// ---------------------------------------------------------------------------

/// Project a typed `AstGrant` into the IR-side `PrivilegePlan`.
pub fn lower_grant_to_privilege_plan(g: &AstGrant) -> PrivilegePlan {
    let (shape, options) = match &g.shape {
        AstGrantShape::Privilege(body) => {
            let shape = PrivilegeShape::Privilege {
                privileges: lower_privilege_list(&body.privileges),
                objects: body
                    .objects
                    .iter()
                    .map(lower_grant_object)
                    .chain(implied_object(body.implied_securable))
                    .collect(),
                grantees: body.grantees.iter().map(lower_grantee).collect(),
            };
            let options = PrivilegeOptions {
                with_grant_option: body.with_grant_option.is_some(),
                grantor: lower_grantor(&body.grantor),
                ..PrivilegeOptions::default()
            };
            (shape, options)
        }
        AstGrantShape::Role(body) => (
            PrivilegeShape::Role {
                role_name_span: body.role_name_span,
                grantee: lower_grantee(&body.grantee),
            },
            role_grant_options(body),
        ),
        AstGrantShape::DatabaseRole(body) => (
            PrivilegeShape::DatabaseRole {
                role_name_span: body.role_name_span,
                grantee: lower_grantee(&body.grantee),
            },
            role_grant_options(body),
        ),
        AstGrantShape::Ownership(body) => (
            PrivilegeShape::Ownership {
                object: lower_grant_object(&body.object),
                grantee: lower_grantee(&body.grantee),
                disposition: body.disposition,
            },
            PrivilegeOptions::default(),
        ),
        AstGrantShape::Membership(m) => (
            membership_shape(m),
            PrivilegeOptions {
                role_options: m.options.clone(),
                grantor: lower_grantor(&m.grantor),
                ..PrivilegeOptions::default()
            },
        ),
        AstGrantShape::Unparsed { body } => (
            PrivilegeShape::Unparsed {
                body_span: body.span,
            },
            PrivilegeOptions::default(),
        ),
    };

    PrivilegePlan {
        action: PrivilegeAction::Grant,
        shape,
        options,
        node_id: g.node_id,
        span: g.span,
    }
}

/// A role membership grant or revoke: its roles and grantees.
fn membership_shape(m: &AstRoleMembership) -> PrivilegeShape {
    PrivilegeShape::Membership {
        roles: m.roles.clone(),
        grantees: m.grantees.iter().map(lower_grantee).collect(),
    }
}

/// The principal a grantor clause names.
fn lower_grantor(grantor: &Option<AstGrantor>) -> Option<PrivilegeGrantee> {
    grantor
        .as_ref()
        .map(|g| unqualified_grantee(g.principal_name_span))
}

/// The options a `GRANT [DATABASE | APPLICATION] ROLE` writes after its
/// grantee.
fn role_grant_options(body: &crate::ast::AstRoleGrantBody) -> PrivilegeOptions {
    PrivilegeOptions {
        with_grant_option: body.grant_option.is_some(),
        role_options: body.options.clone(),
        expiration: body.expiration,
        reset_expiration: body.reset_expiration.is_some(),
        ..PrivilegeOptions::default()
    }
}

/// Project a typed `AstRevoke` into the IR-side `PrivilegePlan`.
pub fn lower_revoke_to_privilege_plan(r: &AstRevoke) -> PrivilegePlan {
    let shape = match &r.shape {
        AstRevokeShape::Privilege(body) => PrivilegeShape::Privilege {
            privileges: lower_privilege_list(&body.privileges),
            objects: body
                .objects
                .iter()
                .map(lower_grant_object)
                .chain(implied_object(body.implied_securable))
                .collect(),
            grantees: body.grantees.iter().map(lower_grantee).collect(),
        },
        AstRevokeShape::Role(body) => PrivilegeShape::Role {
            role_name_span: body.role_name_span,
            grantee: lower_grantee(&body.grantee),
        },
        AstRevokeShape::DatabaseRole(body) => PrivilegeShape::DatabaseRole {
            role_name_span: body.role_name_span,
            grantee: lower_grantee(&body.grantee),
        },
        AstRevokeShape::Membership(m) => membership_shape(m),
        AstRevokeShape::Unparsed { body } => PrivilegeShape::Unparsed {
            body_span: body.span,
        },
    };

    let options = PrivilegeOptions {
        with_grant_option: false,
        option_for: r.option_for.map(|o| o.option),
        cascade_mode: r.cascade_mode,
        deny_cascade: false,
        role_options: Vec::new(),
        expiration: None,
        reset_expiration: false,
        grantor: match &r.shape {
            AstRevokeShape::Privilege(body) => lower_grantor(&body.grantor),
            AstRevokeShape::Membership(m) => lower_grantor(&m.grantor),
            AstRevokeShape::Role(_)
            | AstRevokeShape::DatabaseRole(_)
            | AstRevokeShape::Unparsed { .. } => None,
        },
    };

    PrivilegePlan {
        action: PrivilegeAction::Revoke,
        shape,
        options,
        node_id: r.node_id,
        span: r.span,
    }
}

// ---------------------------------------------------------------------------
// Sub-folds.
// ---------------------------------------------------------------------------

pub(crate) fn lower_privilege_list(list: &crate::ast::AstPrivilegeList) -> PrivilegeSet {
    if let Some(all) = &list.all {
        PrivilegeSet::All {
            privileges_keyword: all.privileges_keyword,
        }
    } else {
        PrivilegeSet::Listed {
            privileges: list.privileges.iter().map(|p| p.kind.clone()).collect(),
        }
    }
}

fn lower_grant_object(obj: &AstGrantObject) -> PrivilegeObject {
    match obj {
        AstGrantObject::Account { .. } => PrivilegeObject::Account,
        AstGrantObject::Metastore { .. } => PrivilegeObject::Metastore,
        AstGrantObject::Nameless { securable, .. } => PrivilegeObject::Nameless(*securable),
        AstGrantObject::Single {
            object_kind,
            name_span,
            function_signature,
            class,
            ..
        } => PrivilegeObject::Single {
            kind: object_kind.clone(),
            name_span: *name_span,
            function_signature_present: function_signature.is_some(),
            class: *class,
        },
        AstGrantObject::AllInScope { kind, scope, .. } => PrivilegeObject::AllInScope {
            kind: kind.clone(),
            scope: lower_object_scope(scope),
        },
        AstGrantObject::FutureInScope { kind, scope, .. } => PrivilegeObject::FutureInScope {
            kind: kind.clone(),
            scope: lower_object_scope(scope),
        },
        AstGrantObject::All { kind, .. } => PrivilegeObject::All { kind: kind.clone() },
        AstGrantObject::Default { kind, .. } => PrivilegeObject::Default { kind: kind.clone() },
        AstGrantObject::DatabaseLevel { database, .. } => PrivilegeObject::DatabaseLevel {
            database: match database {
                Some(name_span) => LevelDatabase::Named {
                    name_span: *name_span,
                },
                None => LevelDatabase::Current { name: None },
            },
        },
    }
}

fn lower_object_scope(scope: &AstObjectScope) -> PrivilegeObjectScope {
    match scope {
        AstObjectScope::Database { name_span, .. } => PrivilegeObjectScope::Database {
            name_span: *name_span,
        },
        AstObjectScope::Schema { name_span, .. } => PrivilegeObjectScope::Schema {
            name_span: *name_span,
        },
        AstObjectScope::Catalog { name_span, .. } => PrivilegeObjectScope::Catalog {
            name_span: *name_span,
        },
    }
}

/// Project a typed `AstDeny` into the IR-side `PrivilegePlan`. Maps to
/// the dedicated `PrivilegeShape::Deny` variant so the multiple-
/// grantees / optional-object / cascade / as-principal shape stays
/// distinct from `PrivilegeShape::Privilege`.
pub fn lower_deny_to_privilege_plan(d: &AstDeny) -> PrivilegePlan {
    let privileges = lower_privilege_list(&d.privileges);
    let object = d
        .object_span
        .as_ref()
        .map(|on| match &on.object {
            Some(object) => lower_grant_object(object),
            // An ON clause whose securable did not parse names some
            // securable, unnamed.
            None => PrivilegeObject::Account,
        })
        .or_else(|| implied_object(d.implied_securable));
    let grantees = d.grantees.iter().map(lower_grantee).collect();
    let options = PrivilegeOptions {
        with_grant_option: false,
        option_for: None,
        cascade_mode: None,
        deny_cascade: d.cascade.is_some(),
        grantor: lower_grantor(&d.grantor),
        role_options: Vec::new(),
        expiration: None,
        reset_expiration: false,
    };
    PrivilegePlan {
        action: PrivilegeAction::Deny,
        shape: PrivilegeShape::Deny {
            privileges,
            object,
            grantees,
        },
        options,
        node_id: d.node_id,
        span: d.span,
    }
}

/// Project a typed `AstAlterAuthorization` into the IR-side
/// `PrivilegePlan`. T-SQL ownership transfer maps onto the existing
/// `Ownership` shape (the construct is semantically `GRANT OWNERSHIP`)
/// under the dedicated `OwnershipTransfer` action so the public
/// statement kind stays `alter_authorization`.
pub fn lower_alter_authorization_to_privilege_plan(
    a: &crate::ast::types::AstAlterAuthorization,
) -> PrivilegePlan {
    let grantee = match &a.new_owner {
        // T-SQL gives ownership to a user, a role or a login; the statement
        // does not say which.
        crate::ast::types::AstAuthorizationOwner::Principal { name_span } => {
            PrivilegeGrantee::Unstated {
                name_span: *name_span,
            }
        }
        crate::ast::types::AstAuthorizationOwner::SchemaOwner { keyword_span } => {
            PrivilegeGrantee::SchemaOwner {
                keyword_span: *keyword_span,
            }
        }
    };
    PrivilegePlan {
        action: PrivilegeAction::OwnershipTransfer,
        shape: PrivilegeShape::Ownership {
            object: lower_grant_object(&a.object),
            grantee,
            disposition: None,
        },
        options: PrivilegeOptions::default(),
        node_id: a.node_id,
        span: a.span,
    }
}

pub(crate) fn lower_grantee(g: &AstGrantee) -> PrivilegeGrantee {
    match g {
        AstGrantee::Role { name_span, .. } => PrivilegeGrantee::Role {
            name_span: *name_span,
        },
        AstGrantee::User { name_span, .. } => PrivilegeGrantee::User {
            name_span: *name_span,
        },
        AstGrantee::Share {
            name_span,
            application_package,
            ..
        } => PrivilegeGrantee::Share {
            name_span: *name_span,
            application_package: *application_package,
        },
        AstGrantee::DatabaseRole { name_span, .. } => PrivilegeGrantee::DatabaseRole {
            name_span: *name_span,
        },
        AstGrantee::Application { name_span, .. } => PrivilegeGrantee::Application {
            name_span: *name_span,
        },
        AstGrantee::ApplicationRole { name_span, .. } => PrivilegeGrantee::ApplicationRole {
            name_span: *name_span,
        },
        AstGrantee::Group { name_span, .. } => PrivilegeGrantee::Group {
            name_span: *name_span,
        },
        AstGrantee::Unqualified { name_span } => unqualified_grantee(*name_span),
        AstGrantee::Recipient { name_span, .. } => PrivilegeGrantee::Recipient {
            name_span: *name_span,
        },
    }
}

/// The principal named at `name_span` with no keyword, as the dialect in
/// force reads such a name.
pub(crate) fn unqualified_grantee(name_span: Span) -> PrivilegeGrantee {
    match crate::ir::normalize::dialect_in_force().unqualified_grantee() {
        crate::dialect::UnqualifiedGrantee::Role => PrivilegeGrantee::Role { name_span },
        crate::dialect::UnqualifiedGrantee::User => PrivilegeGrantee::User { name_span },
        crate::dialect::UnqualifiedGrantee::Principal => PrivilegeGrantee::Principal { name_span },
        crate::dialect::UnqualifiedGrantee::Unstated => PrivilegeGrantee::Unstated { name_span },
        crate::dialect::UnqualifiedGrantee::Account => PrivilegeGrantee::Account { name_span },
    }
}
