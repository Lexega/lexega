// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Users, roles, logins and the options they are created with.

use super::*;
use crate::lexer::Span;

// ============================================================================
// Dialect-neutral principal substrate
// ============================================================================
//
// `CREATE / ALTER / DROP { USER | ROLE | LOGIN }` across every supported
// dialect lowers into these three variants. User / Role / Login are
// distinct objects in essentially every dialect (Snowflake: separate
// USER and ROLE; MSSQL: LOGIN + USER + ROLE; PG: fused ROLE with
// LOGIN/NOLOGIN flag) — the `PrincipalKind` discriminator carries that
// distinction so consumers dispatch on the kind instead of the dialect.
//
// `CreatePrincipalOptions` is the typed option bag: dialect-specific
// clauses ride as additive `Option<...>` fields (`password_literal`,
// `mssql_source`, ...). The parser is the single text→typed conversion
// site — downstream consumers read the typed fields rather than
// re-tokenising spans.

/// `CREATE { USER | ROLE | LOGIN }` — dialect-neutral.
#[derive(Debug, Clone)]
pub struct AstCreatePrincipal {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the `CREATE { USER | ROLE | LOGIN }` keywords.
    pub keyword_span: Span,
    /// Which kind of principal this statement creates.
    pub principal_kind: PrincipalKind,
    /// T-SQL `SERVER ROLE` (vs database `ROLE`). Only meaningful for
    /// `principal_kind == Role`.
    pub server_scope: bool,
    /// Span of the principal name identifier. For MySQL `'user'@'host'`
    /// this is the inner user literal; the host literal rides in
    /// `options.mysql_host`.
    pub name_span: Span,
    /// The others of the list (MySQL `CREATE USER a, b`, `CREATE ROLE r, s`).
    pub more_names: Vec<Span>,
    /// `IF NOT EXISTS` clause present (Snowflake / MySQL).
    pub if_not_exists: bool,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub options: CreatePrincipalOptions,
}

/// `ALTER { USER | ROLE | LOGIN }` — dialect-neutral.
///
/// Excludes the narrow Snowflake `ALTER USER … { SET | UNSET } AUTHENTICATION
/// POLICY` slice, which is parsed into [`AstAlterUser`] for the policy
/// attachment surface.
#[derive(Debug, Clone)]
pub struct AstAlterPrincipal {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the `ALTER { USER | ROLE | LOGIN }` keywords.
    pub keyword_span: Span,
    /// Which kind of principal this statement targets.
    pub principal_kind: PrincipalKind,
    pub name_span: Span,
    /// The others of the list (MySQL `ALTER USER a, b`).
    pub more_names: Vec<Span>,
    pub if_exists: bool,
    /// T-SQL `SERVER ROLE` (vs database `ROLE`). Only meaningful for
    /// `principal_kind == Role`.
    pub server_scope: bool,
    /// T-SQL `ADD MEMBER <p>` / `DROP MEMBER <p>` membership clause.
    pub membership: Option<AstPrincipalMembership>,
    /// The new name: `RENAME TO <name>`, T-SQL `WITH NAME = <name>`.
    pub renamed_to: Option<Span>,
    pub options: CreatePrincipalOptions,
}

/// A statement that creates, changes or drops a user, a role or a login
/// ([`crate::ast::AstStmt::principal`]).
#[derive(Debug, Clone, Copy)]
pub enum AstPrincipalStatement<'a> {
    Create(&'a AstCreatePrincipal),
    Alter(&'a AstAlterPrincipal),
    Drop(&'a AstDropPrincipal),
}

impl<'a> AstPrincipalStatement<'a> {
    /// The principals it is about, each by its name as written.
    pub(super) fn names(self) -> Vec<crate::ast::AstListedObject<'a>> {
        let (first, others) = match self {
            AstPrincipalStatement::Create(create) => (Some(create.name_span), &create.more_names),
            AstPrincipalStatement::Alter(alter) => (Some(alter.name_span), &alter.more_names),
            AstPrincipalStatement::Drop(drop) => (None, &drop.names),
        };
        let names = first.into_iter().chain(others.iter().copied());
        names.map(crate::ast::AstListedObject::Name).collect()
    }
}

/// T-SQL `ALTER [SERVER] ROLE … { ADD | DROP } MEMBER <principal>`.
#[derive(Debug, Clone, Copy)]
pub struct AstPrincipalMembership {
    pub kind: AstPrincipalMembershipKind,
    /// Span of the member principal name.
    pub member_span: Span,
}

/// Whether the membership clause adds or removes the member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstPrincipalMembershipKind {
    AddMember,
    DropMember,
}

/// T-SQL `ALTER LOGIN <name> { ENABLE | DISABLE }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstPrincipalEnabledState {
    Enable,
    Disable,
}

/// `DROP { USER | ROLE | LOGIN }` — dialect-neutral.
#[derive(Debug, Clone)]
pub struct AstDropPrincipal {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the `DROP { USER | ROLE | LOGIN }` keywords.
    pub keyword_span: Span,
    /// Which kind of principal this statement targets.
    pub principal_kind: PrincipalKind,
    /// T-SQL `SERVER ROLE` (vs database `ROLE`). Only meaningful for
    /// `principal_kind == Role`.
    pub server_scope: bool,
    pub if_exists: bool,
    /// Comma-separated principal name spans.
    pub names: Vec<Span>,
}

/// Closed enum: which kind of database principal a `CREATE / ALTER /
/// DROP` statement acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalKind {
    /// A database user / authenticated account.
    /// Snowflake `USER`, PG `USER` / `ROLE … LOGIN`, MSSQL database `USER`,
    /// MySQL `USER`.
    User,
    /// A permission grouping. Snowflake `ROLE`, PG `ROLE` (without
    /// `LOGIN`), MSSQL database `ROLE`.
    Role,
    /// MSSQL server-level `LOGIN` (separate from MSSQL database `USER`).
    Login,
    /// A Redshift permission `GROUP` (`CREATE/ALTER/DROP GROUP`). Distinct
    /// from `Role`: Redshift groups are the legacy membership primitive,
    /// semantically separate from RBAC roles, so they must not collapse to
    /// `Role` (a consumer looking for roles would otherwise see groups).
    Group,
    /// MSSQL `APPLICATION ROLE` — a database-level principal activated
    /// with a password (`sp_setapprole`). Distinct from `Role`: it has
    /// no members and carries its own password.
    ApplicationRole,
    /// Snowflake `DATABASE ROLE` — a role scoped to a single database,
    /// named `<db>.<role>`. Distinct from account-level `Role`: it cannot
    /// be granted directly to users and lives inside one database.
    DatabaseRole,
}

/// Typed option bag for `CREATE` / `ALTER` principal. All fields are
/// optional; the parser populates whichever clauses are present.
/// Additive growth: new dialect-specific clauses become new fields.
#[derive(Debug, Clone, Default)]
pub struct CreatePrincipalOptions {
    /// Span of the password literal value content (inner, no surrounding
    /// quotes). Populated for any dialect form that takes a password
    /// literal:
    /// - Snowflake `PASSWORD = '<lit>'`
    /// - PG `[ENCRYPTED] PASSWORD '<lit>'`
    /// - MSSQL `WITH PASSWORD = '<lit>'`
    /// - MySQL `IDENTIFIED [WITH plugin] BY '<lit>'`
    pub password_literal: Option<Span>,
    /// A clause that sets the password is written (`PASSWORD = …`,
    /// `[ENCRYPTED] PASSWORD '…'`, `IDENTIFIED [WITH plugin] BY '…'`,
    /// `IDENTIFIED BY RANDOM PASSWORD`), whatever its value; `PASSWORD NULL`,
    /// `PASSWORD POLICY` and `IDENTIFIED WITH plugin [AS 'hash']` are not.
    pub password_set: bool,
    /// MSSQL-specific source classification (`FROM EXTERNAL PROVIDER`,
    /// `FOR LOGIN`, `WITHOUT LOGIN`, `WITH PASSWORD`, …). `None` for
    /// non-MSSQL dialects.
    pub mssql_source: Option<AstMssqlPrincipalSource>,
    /// MySQL `'user'@'host'` host literal span (content only, no
    /// quotes). `None` for non-MySQL or unqualified MySQL principals.
    pub mysql_host: Option<Span>,
    /// T-SQL `ENABLE` / `DISABLE` action in the options body
    /// (`ALTER LOGIN sa DISABLE`).
    pub enabled_state: Option<AstPrincipalEnabledState>,
    /// Span of the remaining options body (everything after the name
    /// and any typed-captured fields). Permissive fallback for clauses
    /// the parser hasn't typed yet. `None` means nothing was left to
    /// consume.
    pub trailing_span: Option<Span>,
    /// PG `CREATE/ALTER ROLE` attribute keywords recognized in the
    /// options body (`SUPERUSER`, `LOGIN`, `BYPASSRLS`, their `NO…`
    /// negations, …), in source order. Empty for dialects/forms that
    /// carry none.
    pub role_attributes: Vec<AstRoleAttribute>,
    /// Snowflake `CREATE/ALTER USER` governance object-properties
    /// recognized in the options body (`DEFAULT_ROLE`, `TYPE`,
    /// `MINS_TO_BYPASS_MFA`, …). `None` when none are present (every
    /// non-Snowflake form, and Snowflake forms carrying none of the
    /// recognized properties).
    pub snowflake_user: Option<AstSnowflakeUserOptions>,
    /// T-SQL `CREATE/ALTER LOGIN` password-policy options recognized in
    /// the options body (`CHECK_POLICY`, `CHECK_EXPIRATION`). `None`
    /// when none are present.
    pub mssql_login: Option<AstMssqlLoginOptions>,
}

/// Snowflake `CREATE/ALTER USER` governance-bearing object properties.
/// Pure recognition: each field records the value *as written*; the
/// danger verdict (which default role is privileged, which `TYPE` is
/// deprecated, what bypass window is too long) is the consumer's.
/// Value-bearing fields hold the value span; structural fields are
/// resolved at parse time.
#[derive(Debug, Clone, Default)]
pub struct AstSnowflakeUserOptions {
    /// `DEFAULT_ROLE = <role>` — primary role active on login. Value span.
    pub default_role: Option<Span>,
    /// `DEFAULT_SECONDARY_ROLES = ('ALL')` / `()` — secondary-role scope.
    pub default_secondary_roles: Option<AstSecondaryRolesMode>,
    /// `MUST_CHANGE_PASSWORD = { TRUE | FALSE }`. Value span.
    pub must_change_password: Option<Span>,
    /// `DISABLED = { TRUE | FALSE }`. Value span.
    pub disabled: Option<Span>,
    /// `TYPE = { PERSON | SERVICE | LEGACY_SERVICE }`. Value span.
    pub user_type: Option<Span>,
    /// `MINS_TO_BYPASS_MFA = <n>` — minutes the user may bypass MFA.
    /// Numeric value span.
    pub mins_to_bypass_mfa: Option<Span>,
    /// `DAYS_TO_EXPIRY = <n>` — days until the user status expires.
    /// Numeric value span.
    pub days_to_expiry: Option<Span>,
    /// `MINS_TO_UNLOCK = <n>` — minutes until a temporary lock clears.
    /// Numeric value span.
    pub mins_to_unlock: Option<Span>,
    /// `RSA_PUBLIC_KEY = '<key>'` present — key-pair authentication.
    /// Presence only; the public key value is not captured.
    pub rsa_public_key_set: bool,
    /// `RSA_PUBLIC_KEY_2 = '<key>'` present — second (rotation) key.
    pub rsa_public_key_2_set: bool,
    /// `NETWORK_POLICY = <name>` — the bound network policy.
    pub network_policy: Option<AstObjectRef>,
    /// `UNSET NETWORK_POLICY` — the user's network policy is removed.
    pub network_policy_unset: bool,
    /// `SET PASSWORD POLICY <name>` — the attached password policy.
    pub password_policy: Option<AstObjectRef>,
    /// `SET SESSION POLICY <name>` — the attached session policy.
    pub session_policy: Option<AstObjectRef>,
}

impl AstSnowflakeUserOptions {
    /// Whether any option other than the attached password and session
    /// policies is written.
    pub fn has_property(&self) -> bool {
        let Self {
            default_role,
            default_secondary_roles,
            must_change_password,
            disabled,
            user_type,
            mins_to_bypass_mfa,
            days_to_expiry,
            mins_to_unlock,
            rsa_public_key_set,
            rsa_public_key_2_set,
            network_policy,
            network_policy_unset,
            password_policy: _,
            session_policy: _,
        } = self;
        default_role.is_some()
            || default_secondary_roles.is_some()
            || must_change_password.is_some()
            || disabled.is_some()
            || user_type.is_some()
            || mins_to_bypass_mfa.is_some()
            || days_to_expiry.is_some()
            || mins_to_unlock.is_some()
            || *rsa_public_key_set
            || *rsa_public_key_2_set
            || network_policy.is_some()
            || *network_policy_unset
    }
}

/// T-SQL `CREATE/ALTER LOGIN` password-policy options. Pure recognition:
/// each field records the `ON`/`OFF` value span *as written*; the danger
/// verdict (whether `OFF` is acceptable) is the consumer's.
#[derive(Debug, Clone, Default)]
pub struct AstMssqlLoginOptions {
    /// `CHECK_POLICY = { ON | OFF }` — Windows password-policy
    /// enforcement (complexity, lockout) for the login. Value span.
    pub check_policy: Option<Span>,
    /// `CHECK_EXPIRATION = { ON | OFF }` — password-expiration
    /// enforcement for the login. Value span.
    pub check_expiration: Option<Span>,
}

/// Snowflake `DEFAULT_SECONDARY_ROLES` scope: `('ALL')` activates every
/// granted role; `()` activates none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSecondaryRolesMode {
    /// `('ALL')` — all granted roles active as secondary roles.
    All,
    /// `()` — no secondary roles active.
    None,
}

/// One recognized PG `CREATE/ALTER ROLE` capability keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstRoleAttribute {
    pub kind: AstRoleAttributeKind,
    /// True for the `NO…` form (`NOSUPERUSER`, `NOLOGIN`, …).
    pub negated: bool,
    pub span: Span,
}

/// PG role capability keyword (the `NO…` prefix is carried by
/// [`AstRoleAttribute::negated`], not as separate variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstRoleAttributeKind {
    /// `SUPERUSER` / `NOSUPERUSER`
    Superuser,
    /// `CREATEDB` / `NOCREATEDB`
    CreateDb,
    /// `CREATEROLE` / `NOCREATEROLE`
    CreateRole,
    /// `LOGIN` / `NOLOGIN`
    Login,
    /// `INHERIT` / `NOINHERIT`
    Inherit,
    /// `REPLICATION` / `NOREPLICATION`
    Replication,
    /// `BYPASSRLS` / `NOBYPASSRLS`
    BypassRls,
}
