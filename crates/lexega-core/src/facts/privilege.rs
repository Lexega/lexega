// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Privilege change facts: GRANT / REVOKE / DENY with typed privileges,
//! grantees, and target objects.

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use super::identity::{IdentName, ObjectRef, PrincipalRef};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct PrivilegeFacts {
    pub kind: PrivilegeChangeKind,
    pub privileges: Vec<Privilege>,
    /// The object the privileges are on; for a list (`GRANT SELECT ON a,
    /// b`), the first of `targets`. Omitted for `GRANT … ON FUTURE …`
    /// without an explicit target. A SQL Server permission written with no
    /// `ON` is on what its name says: a server permission (`CONTROL
    /// SERVER`, `ALTER ANY LOGIN`) has no target; any other (`CONTROL`,
    /// `ALTER ANY USER`) is on the database the statement runs in, kind
    /// `database`, named as the script's last `USE` before it names it, or
    /// with an empty name where no `USE` does.
    pub target: Option<ObjectRef>,
    /// Every object the privileges are on, in the order written: `target`
    /// alone, or each object of a list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<ObjectRef>,
    pub grantees: Vec<PrincipalRef>,
    /// `WITH GRANT OPTION`: the grantee can grant the privileges, or the
    /// role (Snowflake `GRANT ROLE … TO ROLE … WITH GRANT OPTION`), to
    /// others.
    pub with_grant_option: bool,
    /// The options a role grant gives the grantee, in the order written:
    /// `GRANT analyst TO bob WITH ADMIN OPTION` gives `admin`, and `WITH
    /// INHERIT FALSE, SET TRUE` gives `inherit` false and `set` true.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_options: Vec<RoleOption>,
    /// The option a REVOKE removes when it removes only an option, and the
    /// grantee keeps the privilege or role: `grant` for `REVOKE GRANT
    /// OPTION FOR SELECT ON t FROM bob`, `admin` for `REVOKE ADMIN OPTION
    /// FOR analyst FROM bob`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_option: Option<RevokedOption>,
    /// When a grant of a role to a user ends (Snowflake `FOR INTERVAL` or
    /// `UNTIL`). Omitted for a grant that does not end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration: Option<GrantExpiration>,
    /// Snowflake `RESET EXPIRATION`: the grant ends when this statement
    /// says, even where an earlier grant of the role to the user would
    /// have lasted longer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reset_expiration: bool,
    pub on_future: bool,
    pub on_all: bool,
    /// `ON DEFAULT`: the privileges are on the default object of the kind,
    /// Redshift's default IAM role.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub on_default: bool,
    pub all_privileges: bool,
    pub copy_current_grants: bool,
    /// `DENY ... CASCADE` flag — propagates the denial through any
    /// principals that received the privilege via the target principal.
    /// T-SQL only; always `false` for GRANT / REVOKE.
    #[serde(default)]
    pub cascade: bool,
    /// The principal the statement acts for: T-SQL `GRANT`, `REVOKE` or
    /// `DENY … AS <principal>`, MySQL `GRANT … AS <user>`, or the role
    /// PostgreSQL `GRANTED BY <role>` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_principal: Option<PrincipalRef>,
    /// Effective-access impact of giving a role a role (`GRANT ROLE <parent>
    /// TO ROLE <child>`, PostgreSQL and MySQL `GRANT <parent> TO <child>`),
    /// computed from the catalog's grant graph; of several, the one that
    /// brings the most privileges. Omitted for other grants, where it brings
    /// none, and when no catalog is attached.
    pub role_grant_impact: Option<RoleGrantImpactFacts>,
    /// `role_grant_impact` for each role given to each grantee, in the order
    /// written (`GRANT a, b TO c`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_grant_impacts: Vec<RoleGrantImpactFacts>,
    /// Effective-access impact of giving roles a privilege on an object or
    /// its ownership (`GRANT <privs> ON <object> TO ROLE <r>`), computed from
    /// the catalog's grant graph downstream of the grantees. Omitted for
    /// role-to-role grants, grantees that are no roles or that the graph
    /// does not hold, or when no catalog is attached.
    pub object_grant_impact: Option<ObjectGrantImpactFacts>,
    /// For `GRANT … ON {ALL | FUTURE} <plural> IN <scope>`, the
    /// singular object kind that the grant operates on (`Tables` →
    /// `Table`, `Schemas` → `Schema`, …). `target.kind` separately
    /// carries the scope kind (Database / Schema / Catalog). Omitted
    /// for single-object grants and unmapped plurals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_plural_kind: Option<super::identity::ObjectKind>,
    /// The kind of table the privileges are on, where the grant names one:
    /// `ICEBERG TABLE`, `HYBRID TABLE` or `EVENT TABLE`, or their plurals
    /// after `ALL` or `FUTURE`. The object's kind is still `table`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_variant: Option<super::ddl::CreateTableKind>,
}

/// One option a role grant gives the grantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct RoleOption {
    pub option: RoleOptionKind,
    /// False where the grant writes `FALSE`; true for `TRUE` and `OPTION`.
    pub value: bool,
}

/// What a role grant lets the grantee do with the role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RoleOptionKind {
    /// `ADMIN`: grant the role to others.
    Admin,
    /// `INHERIT`: hold the role's privileges without switching to it.
    Inherit,
    /// `SET`: switch to the role with `SET ROLE`.
    Set,
}

/// The option a REVOKE removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RevokedOption {
    /// `GRANT OPTION FOR`: granting the privileges or role to others.
    Grant,
    /// `ADMIN OPTION FOR`.
    Admin,
    /// `INHERIT OPTION FOR`.
    Inherit,
    /// `SET OPTION FOR`.
    Set,
}

/// When a grant of a role to a user ends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantExpiration {
    /// `FOR INTERVAL '<n unit>'`: the grant ends that long after it is made.
    ForInterval {
        /// The interval as written, quotes removed.
        interval: super::identity::WrittenText,
        /// Its length in hours, where it is a number of minutes, hours or
        /// days.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hours: Option<f64>,
    },
    /// `UNTIL '<timestamp>'`: the grant ends at that time.
    Until {
        /// The timestamp as written, quotes removed.
        timestamp: super::identity::WrittenText,
    },
}

/// Effective-access expansion produced by a `GRANT ROLE <parent> TO
/// ROLE <child>`. Populated when a catalog is attached and the grant
/// graph contains role-hierarchy and object-privilege edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct RoleGrantImpactFacts {
    /// Role being granted (privilege source). Privileges flow from this
    /// role to the grantee.
    pub parent_role: IdentName,
    /// Role receiving the grant.
    pub child_role: IdentName,
    /// Privileges the child inherits as a direct result of this grant.
    pub inherited_privileges: u64,
    /// Downstream roles (transitive children of `child_role`) that gain
    /// access via this grant.
    pub downstream_roles: u64,
    /// Users who gain effective access via this grant.
    pub affected_users: u64,
}

/// Effective-access expansion produced by an object-privilege grant or an
/// ownership transfer. Computed from the catalog's grant graph downstream
/// of the grantee roles and surfaces the "how broad are the grantees?" axis
/// (the privilege list and target object are already on the parent
/// `privilege` fact).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub struct ObjectGrantImpactFacts {
    /// The role receiving the object privilege; of several, the one that
    /// reaches the most users.
    pub grantee_role: IdentName,
    /// Distinct roles that effectively hold the granted privilege after
    /// this statement: the grantee roles plus all transitive downstream
    /// roles in the role hierarchy.
    pub total_roles_with_access: u64,
    /// Distinct users who effectively gain the granted privilege — the
    /// transitive user count of the grantee roles.
    pub affected_users: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(rename = "PrivilegeChangeType"))]
pub enum PrivilegeChangeKind {
    Grant,
    Revoke,
    Deny,
    /// SQL Server `ALTER AUTHORIZATION` — ownership transfer of a
    /// securable. The privilege list always contains `ownership`.
    OwnershipTransfer,
}

/// A SQL privilege. `Other(IdentName)` covers dialect-specific
/// privileges not listed below.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Privilege {
    // ───────────── Data-level ─────────────
    Select,
    Insert,
    Update,
    Delete,
    Truncate,
    References,
    Trigger,

    // ───────────── Definition-level ─────────────
    Create,
    CreateTable,
    CreateView,
    CreateSchema,
    CreateDatabase,
    CreateRole,
    CreateUser,
    CreateFunction,
    CreateProcedure,
    CreateMaskingPolicy,
    CreateRowAccessPolicy,
    CreateNetworkPolicy,
    CreateSessionPolicy,
    CreatePasswordPolicy,
    CreateStage,
    CreateWarehouse,
    CreateTask,
    CreatePipe,
    CreateExternalTable,

    // ───────────── Schema / object-level ─────────────
    Modify,
    Monitor,
    Operate,
    Usage,
    Apply,
    Execute,
    Read,
    Write,

    // ───────────── Snowflake-special ─────────────
    Ownership,
    ManageGrants,
    ApplyMaskingPolicy,
    ApplyRowAccessPolicy,
    ApplyTag,
    ApplyAggregationPolicy,
    ApplyProjectionPolicy,
    ImportShare,
    ImportedPrivileges,

    // ───────────── PG-specific ─────────────
    Connect,
    TemporaryTable,
    ForeignServer,

    // ───────────── Databricks Unity Catalog ─────────────
    /// `MANAGE` — broad administrative privilege on a UC object.
    Manage,
    /// `EXTERNAL USE LOCATION` — temporary-credential vending for
    /// external engines on an external location.
    ExternalUseLocation,
    /// `EXTERNAL USE SCHEMA` — temporary-credential vending for
    /// external engines on a schema (Iceberg REST).
    ExternalUseSchema,
    /// `READ FILES` — direct reads from cloud object storage backing
    /// an external location.
    ReadFiles,
    /// `WRITE FILES` — direct writes to cloud object storage backing
    /// an external location.
    WriteFiles,
    /// `CREATE STORAGE CREDENTIAL` — metastore-tier privilege.
    CreateStorageCredential,
    /// `CREATE EXTERNAL LOCATION` — metastore-tier privilege.
    CreateExternalLocation,
    /// `SET SHARE PERMISSION` — Delta Sharing administrative privilege.
    SetSharePermission,
    /// `BROWSE` — an object's metadata, none of its data.
    Browse,
    /// `ACCESS` — use of a service credential.
    Access,
    /// `CREATE CATALOG` — catalogs created in the metastore.
    CreateCatalog,
    /// `CREATE CONNECTION` — connections to external systems created in
    /// the metastore.
    CreateConnection,
    /// `CREATE SERVICE CREDENTIAL` — credentials for external cloud
    /// services created in the metastore.
    CreateServiceCredential,
    /// `MANAGE ALLOWLIST` — which libraries and init scripts may run.
    ManageAllowlist,

    /// `ALL` / `ALL PRIVILEGES`.
    All,

    /// Dialect-specific privilege. Predicates can match against
    /// `kind: other` + `other.raw: { matches: ... }`.
    Other(IdentName),
}
