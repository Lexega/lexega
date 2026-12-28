// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GRANT`, `REVOKE` and `DENY`, the privileges and grantees they name, and the
//! kinds of object a statement names.

use super::*;
use crate::lexer::Span;

// ============================================================================
// GRANT / REVOKE
// ============================================================================

/// A statement that says who may do what, or who owns what
/// ([`crate::ast::AstStmt::privilege`]).
#[derive(Debug, Clone, Copy)]
pub enum AstPrivilegeStatement<'a> {
    Grant(&'a AstGrant),
    Revoke(&'a AstRevoke),
    Deny(&'a AstDeny),
    AlterAuthorization(&'a AstAlterAuthorization),
}

/// `GRANT ...` statement.
#[derive(Debug, Clone)]
pub struct AstGrant {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the leading `GRANT` keyword.
    pub keyword_span: Span,
    pub shape: AstGrantShape,
}

/// `DENY ...` statement — MSSQL T-SQL.
///
/// MSSQL grammar:
/// ```text
/// DENY { ALL [ PRIVILEGES ] | <permission> [ ,...n ] }
///   [ ON [ <class>:: ] securable ]
///   TO <principal> [ ,...n ]
///   [ CASCADE ] [ AS <principal> ]
/// ```
///
/// The securable is kept typed as a GRANT's object is.
#[derive(Debug, Clone)]
pub struct AstDeny {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the leading `DENY` keyword.
    pub keyword_span: Span,
    /// Comma-separated privilege list (or `ALL [PRIVILEGES]`).
    pub privileges: AstPrivilegeList,
    /// `ON [class::]securable` clause: everything between the trailing `ON`
    /// and the next clause (`TO`), and the securable typed.
    pub object_span: Option<AstDenyObject>,
    /// The securable a permission written with no `ON` is on.
    pub implied_securable: Option<AstImpliedSecurable>,
    /// One or more `TO <principal>` targets.
    pub grantees: Vec<AstGrantee>,
    /// `CASCADE` keyword span (post-grantees).
    pub cascade: Option<Span>,
    /// `AS <principal>` delegation clause.
    pub grantor: Option<AstGrantor>,
}

/// `ON [class::]securable` clause within a DENY. `keyword_span` covers the
/// `ON` token, `target_span` the securable expression up to the next clause
/// boundary, `object` the securable typed as a GRANT types it (absent where
/// no name follows the class).
#[derive(Debug, Clone)]
pub struct AstDenyObject {
    pub keyword_span: Span,
    pub target_span: Span,
    pub object: Option<AstGrantObject>,
}

/// The principal a GRANT, REVOKE or DENY acts for: T-SQL and MySQL `AS
/// <principal>`, PostgreSQL `GRANTED BY <role>`. `keyword_span` covers
/// `AS` or `GRANTED BY`.
#[derive(Debug, Clone)]
pub struct AstGrantor {
    pub keyword_span: Span,
    pub principal_name_span: Span,
}

/// T-SQL `ALTER AUTHORIZATION ON [ <class>:: ] <securable> TO
/// { <principal> | SCHEMA OWNER }` — ownership transfer of a securable.
#[derive(Debug, Clone)]
pub struct AstAlterAuthorization {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the `ALTER AUTHORIZATION` keywords.
    pub keyword_span: Span,
    /// The `[class::]securable` after `ON`, reusing the grant-object
    /// shape (class lexeme preserved on `AstObjectKind::Other`).
    pub object: AstGrantObject,
    /// The new owner after `TO`.
    pub new_owner: AstAuthorizationOwner,
}

/// New-owner clause of `ALTER AUTHORIZATION`.
#[derive(Debug, Clone)]
pub enum AstAuthorizationOwner {
    /// `TO <principal_name>`.
    Principal { name_span: Span },
    /// `TO SCHEMA OWNER` — ownership reverts to the containing schema's
    /// owner.
    SchemaOwner { keyword_span: Span },
}

/// `REVOKE ...` statement.
#[derive(Debug, Clone)]
pub struct AstRevoke {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the leading `REVOKE` keyword.
    pub keyword_span: Span,
    /// `{GRANT | ADMIN | INHERIT | SET} OPTION FOR`: only that option is
    /// removed, not the privilege or the role.
    pub option_for: Option<AstOptionFor>,
    pub shape: AstRevokeShape,
    /// Trailing `RESTRICT` / `CASCADE` modifier.
    pub cascade_mode: Option<AstCascadeMode>,
}

/// Top-level GRANT shape.
#[derive(Debug, Clone)]
pub enum AstGrantShape {
    /// `GRANT <privilege list> ON <object> TO <grantee> [WITH GRANT OPTION]`
    Privilege(AstPrivilegeGrantBody),
    /// `GRANT ROLE <name> TO <grantee>`, `GRANT APPLICATION ROLE <app.name>
    /// TO <grantee>`
    Role(AstRoleGrantBody),
    /// `GRANT DATABASE ROLE <db.name> TO <grantee>`
    DatabaseRole(AstRoleGrantBody),
    /// `GRANT OWNERSHIP ON <object> TO <role|database role> [COPY|REVOKE CURRENT GRANTS]`
    Ownership(AstOwnershipGrantBody),
    /// `GRANT <role> [, …] TO <grantee> [, …] [WITH ADMIN OPTION]`: role
    /// membership, written without `ROLE` and `ON`.
    Membership(AstRoleMembership),
    /// Span-only fallback — the body span is captured here when the
    /// typed parse fails.
    Unparsed { body: UnreadText },
}

/// A role membership `GRANT` or `REVOKE`: `GRANT <role> [, …] TO <grantee>
/// [, …] [WITH <option> [, …]] [GRANTED BY <role>]`, `REVOKE [<option>
/// OPTION FOR] <role> [, …] FROM <grantee> [, …] [GRANTED BY <role>]`.
#[derive(Debug, Clone)]
pub struct AstRoleMembership {
    /// The roles granted or revoked, one name each.
    pub roles: Vec<Span>,
    pub grantees: Vec<AstGrantee>,
    /// A GRANT's `WITH <option> [, …]`, each option in the order written.
    pub options: Vec<AstRoleOption>,
    /// `GRANTED BY <role>`.
    pub grantor: Option<AstGrantor>,
    /// Text after the grantees that is none of the clauses above, kept as
    /// written.
    pub unread: Option<UnreadText>,
}

/// Top-level REVOKE shape.
#[derive(Debug, Clone)]
pub enum AstRevokeShape {
    /// `REVOKE <privilege list> ON <object> FROM <grantee>`
    Privilege(AstPrivilegeRevokeBody),
    /// `REVOKE ROLE <name> FROM <grantee>`, `REVOKE APPLICATION ROLE
    /// <app.name> FROM <grantee>`
    Role(AstRoleGrantBody),
    /// `REVOKE DATABASE ROLE <db.name> FROM <grantee>`
    DatabaseRole(AstRoleGrantBody),
    /// `REVOKE <role> [, …] FROM <grantee> [, …]`: role membership,
    /// written without `ROLE` and `ON`.
    Membership(AstRoleMembership),
    /// Span-only fallback — see `AstGrantShape::Unparsed`.
    Unparsed { body: UnreadText },
}

/// Privilege-form body shared between `GRANT <priv>` and `REVOKE <priv>`.
/// `with_grant_option` is GRANT-only; REVOKE carries `grant_option_for`
/// on the parent `AstRevoke`.
///
/// `objects` cardinality encodes the dialect shape:
/// - **empty** — a T-SQL permission whose source omits the `ON ...` clause
///   (`GRANT CONTROL SERVER TO ...`, `GRANT CONTROL TO ...`), on the
///   securable `implied_securable` says.
/// - **single** — Snowflake / Databricks / MySQL / BigQuery / MSSQL
///   standard form. `GRANT SELECT ON FUTURE TABLES IN DATABASE foo`
///   is *one* `AstGrantObject::FutureInScope`, not many.
/// - **multi** — PostgreSQL multi-object syntax
///   (`GRANT SELECT ON TABLE t1, t2, t3 TO u`). Reserved for the
///   PostgreSQL grant parser.
///
/// `grantees` is a `Vec` to model dialects whose grammar admits multiple
/// principals in a single statement (MSSQL `TO p1, p2, p3`; BigQuery
/// `TO "user:a@x.com", "group:g@x.com"`). Snowflake / Databricks emit a
/// single-element vec.
#[derive(Debug, Clone)]
pub struct AstPrivilegeGrantBody {
    pub privileges: AstPrivilegeList,
    pub objects: Vec<AstGrantObject>,
    /// The securable a T-SQL permission written with no `ON` is on.
    pub implied_securable: Option<AstImpliedSecurable>,
    pub grantees: Vec<AstGrantee>,
    /// `WITH GRANT OPTION` trailing clause span.
    pub with_grant_option: Option<Span>,
    /// T-SQL trailing `AS <principal>`, or PostgreSQL `GRANTED BY <role>`.
    pub grantor: Option<AstGrantor>,
    /// Redshift `ASSUMEROLE`'s `FOR { ALL | COPY | UNLOAD | EXTERNAL
    /// FUNCTION | CREATE MODEL } [, …]`.
    pub for_operations: Option<Span>,
}

/// `REVOKE <privilege list> ON <object> FROM <grantee>`. See
/// [`AstPrivilegeGrantBody`] for the `objects: Vec` / `grantees: Vec`
/// dialect rationale.
#[derive(Debug, Clone)]
pub struct AstPrivilegeRevokeBody {
    pub privileges: AstPrivilegeList,
    pub objects: Vec<AstGrantObject>,
    /// The securable a T-SQL permission written with no `ON` is on.
    pub implied_securable: Option<AstImpliedSecurable>,
    pub grantees: Vec<AstGrantee>,
    /// T-SQL trailing `AS <principal>`, or PostgreSQL `GRANTED BY <role>`.
    pub grantor: Option<AstGrantor>,
    /// Redshift `ASSUMEROLE`'s `FOR …` list; see `AstPrivilegeGrantBody`.
    pub for_operations: Option<Span>,
}

/// The securable a `GRANT`, `REVOKE` or `DENY` written with no `ON` is on.
/// In T-SQL, as SQL Server's permission names say: a server permission
/// (`CONTROL SERVER`, `ALTER ANY LOGIN`, `IMPERSONATE ANY LOGIN`, …, the
/// list "GRANT Server Permissions" gives) is on the server; any other is a
/// database permission, on the database the statement runs in. A Redshift
/// system permission (`CREATE USER`, `IGNORE RLS`, …, granted `TO ROLE`)
/// is on the cluster: the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstImpliedSecurable {
    Server,
    CurrentDatabase,
}

/// `GRANT/REVOKE [DATABASE] ROLE <name> TO/FROM <grantee>`.
#[derive(Debug, Clone)]
pub struct AstRoleGrantBody {
    /// Span of the `ROLE` / `DATABASE ROLE` / `APPLICATION ROLE` keyword(s).
    pub role_keyword_span: Span,
    /// Qualified role name span.
    pub role_name_span: Span,
    pub grantee: AstGrantee,
    /// Snowflake `WITH GRANT OPTION`: the grantee role can grant the role
    /// to other roles.
    pub grant_option: Option<Span>,
    /// Redshift `WITH ADMIN OPTION`, each option of the `WITH` list in the
    /// order written.
    pub options: Vec<AstRoleOption>,
    /// Snowflake `FOR INTERVAL '<n unit>'` or `UNTIL '<timestamp>'`: when
    /// the grant of the role to a user ends.
    pub expiration: Option<AstGrantExpiration>,
    /// Snowflake `RESET EXPIRATION`: the grant's end is set to this
    /// statement's, not the later of the two.
    pub reset_expiration: Option<Span>,
}

/// What a role grant lets the grantee do with the role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstRoleOptionKind {
    /// `ADMIN`: grant the role to others.
    Admin,
    /// `INHERIT`: hold the role's privileges without switching to it.
    Inherit,
    /// `SET`: switch to the role with `SET ROLE`.
    Set,
}

/// One option of a role grant's `WITH` list: `ADMIN OPTION`, `INHERIT
/// FALSE`. `value` is false for `FALSE`, true for `TRUE` and `OPTION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstRoleOption {
    pub kind: AstRoleOptionKind,
    pub value: bool,
    pub span: Span,
}

/// The option a REVOKE's `<option> OPTION FOR` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstGrantOption {
    /// `GRANT OPTION FOR`: the grantee keeps the privilege but can no
    /// longer grant it.
    Grant,
    /// `ADMIN`, `INHERIT` or `SET OPTION FOR`: that option of a role
    /// grant.
    Role(AstRoleOptionKind),
}

/// A REVOKE's `<option> OPTION FOR`; `span` covers the three words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstOptionFor {
    pub option: AstGrantOption,
    pub span: Span,
}

/// When a grant of a role ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstGrantExpiration {
    /// `FOR INTERVAL '<n unit>'`: the string literal.
    ForInterval { interval: Span },
    /// `UNTIL '<timestamp>'`: the string literal.
    Until { timestamp: Span },
}

/// `GRANT OWNERSHIP ON <object> TO <role|db-role> [COPY|REVOKE CURRENT GRANTS]`.
#[derive(Debug, Clone)]
pub struct AstOwnershipGrantBody {
    pub object: AstGrantObject,
    pub grantee: AstGrantee,
    pub disposition: Option<AstOwnershipDisposition>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstOwnershipDisposition {
    /// `COPY CURRENT GRANTS`
    Copy,
    /// `REVOKE CURRENT GRANTS`
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstCascadeMode {
    Restrict,
    Cascade,
}

/// A securable a GRANT or REVOKE names by its words alone
/// ([`AstGrantObject::Nameless`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstNamelessSecurable {
    /// `ANY FILE`: reading and writing storage paths directly.
    AnyFile,
    /// `ANONYMOUS FUNCTION`: running functions not stored in the catalog.
    AnonymousFunction,
}

/// What the GRANT/REVOKE operates on.
#[derive(Debug, Clone)]
pub enum AstGrantObject {
    /// `ON ACCOUNT` (global privileges).
    Account { keyword_span: Span },
    /// `ON METASTORE` (Databricks Unity Catalog metastore-tier singleton).
    Metastore { keyword_span: Span },
    /// A securable written by its words alone, with no name: Databricks'
    /// `ON ANY FILE` and `ON ANONYMOUS FUNCTION`. `keyword_span` covers
    /// the words.
    Nameless {
        securable: AstNamelessSecurable,
        keyword_span: Span,
    },
    /// `ON [<object_type>] <name>[(<arg-types>)]`.
    Single {
        object_kind: AstObjectKind,
        /// The object type as written; `None` where the grammar gives the
        /// kind: a name with no type before it (a table in PostgreSQL,
        /// Redshift and MySQL; an `OBJECT` in T-SQL), each later name of a
        /// list (`ON TABLE a, b`), an IAM role of Redshift's `ASSUMEROLE`,
        /// the account of MySQL's `PROXY`.
        kind_span: Option<Span>,
        name_span: Span,
        /// `(<arg-types>)` for FUNCTION / PROCEDURE / DATA METRIC FUNCTION.
        function_signature: Option<AstFunctionSignature>,
        /// SQL Server's class of the securable; `None` for a class
        /// [`AstSecurableClass`] does not list, and in other dialects.
        class: Option<AstSecurableClass>,
    },
    /// `ON ALL <plural> IN { DATABASE | SCHEMA } <scope>`: `kind` is the
    /// kind the plural names (`TABLES` → `Table`).
    AllInScope {
        kind: AstObjectKind,
        /// The plural as written.
        kind_span: Span,
        scope: AstObjectScope,
    },
    /// MySQL's `ON [<object_type>] db.*` and `ON *`: privileges held at a
    /// database's level, on every object in it, those created in it later
    /// included. `kind` is the object type, a table where none is written.
    DatabaseLevel {
        kind: AstObjectKind,
        /// The object type as written.
        kind_span: Option<Span>,
        /// The database's name, before `.*`; `None` for `*`, the database
        /// the statement runs in.
        database: Option<Span>,
    },
    /// `ON FUTURE <plural> IN { DATABASE | SCHEMA } <scope>`.
    FutureInScope {
        kind: AstObjectKind,
        kind_span: Span,
        scope: AstObjectScope,
    },
    /// `ON ALL` with no plural or scope: every object of `kind`, the kind
    /// the privilege is on (Redshift's `ASSUMEROLE ON ALL`: every IAM role).
    All {
        kind: AstObjectKind,
        keyword_span: Span,
    },
    /// `ON DEFAULT`: the default object of `kind`, the kind the privilege is
    /// on (Redshift's `ASSUMEROLE ON default`: the cluster's default IAM
    /// role).
    Default {
        kind: AstObjectKind,
        keyword_span: Span,
    },
}

#[derive(Debug, Clone)]
pub enum AstObjectScope {
    /// `IN DATABASE <name>`
    Database { name_span: Span, keyword_span: Span },
    /// `IN SCHEMA <name>`
    Schema { name_span: Span, keyword_span: Span },
    /// `IN CATALOG <name>` — Databricks Unity Catalog top-level
    /// namespace, used in `GRANT … ON {ALL | FUTURE} SCHEMAS IN
    /// CATALOG <name>` shapes.
    Catalog { name_span: Span, keyword_span: Span },
}

/// Function/procedure argument-type list (`(NUMBER, VARCHAR)`).
#[derive(Debug, Clone)]
pub struct AstFunctionSignature {
    pub lparen_span: Span,
    pub rparen_span: Span,
    pub args: Vec<AstFunctionArgType>,
}

/// One argument type in a function/procedure signature.
#[derive(Debug, Clone)]
pub struct AstFunctionArgType {
    /// Span of the data-type token(s).
    pub span: Span,
}

/// A class of SQL Server securable (`LOGIN::`, `SERVER ROLE::`,
/// `CERTIFICATE::`), as the parser's class table reads the words before
/// `::`; `Object` where none is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSecurableClass {
    ApplicationRole,
    Assembly,
    AsymmetricKey,
    AvailabilityGroup,
    Certificate,
    Contract,
    Database,
    DatabaseScopedCredential,
    Endpoint,
    ExternalLanguage,
    ExternalLibrary,
    FulltextCatalog,
    FulltextStoplist,
    Login,
    MessageType,
    Object,
    RemoteServiceBinding,
    Role,
    Route,
    Schema,
    SearchPropertyList,
    ServerRole,
    Service,
    SymmetricKey,
    Type,
    User,
    XmlSchemaCollection,
}

/// Closed enum of object kinds recognized in GRANT/REVOKE on Snowflake.
/// Kinds Snowflake supports but this enum does not yet enumerate
/// (e.g. `IcebergTable`, `HybridTable`, `ExternalVolume`) project to
/// `ObjectKind::Generic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstObjectKind {
    Table,
    View,
    MaterializedView,
    DynamicTable,
    ExternalTable,
    IcebergTable,
    HybridTable,
    Schema,
    Database,
    Warehouse,
    User,
    Role,
    Share,
    Application,
    ApplicationPackage,
    Account,
    Integration,
    ResourceMonitor,
    ComputePool,
    ExternalVolume,
    /// An AWS IAM role, by its ARN: what Redshift's `GRANT ASSUMEROLE ON
    /// '<role arn>'` grants the use of.
    IamRole,
    /// T-SQL's `OBJECT` class: a table, view, procedure, function or other
    /// object a schema holds (`ON OBJECT::dbo.t`, and `ON dbo.t`, where no
    /// class is written).
    SchemaObject,
    Connection,
    FailoverGroup,
    ReplicationGroup,
    Stage,
    FileFormat,
    Function,
    Procedure,
    /// PostgreSQL's routine: a function, a procedure or an aggregate
    /// (`DROP ROUTINE`, `GRANT … ON ROUTINE`).
    Routine,
    DataMetricFunction,
    Sequence,
    /// A T-SQL synonym: another name for an object (`CREATE SYNONYM`).
    Synonym,
    Stream,
    Task,
    Pipe,
    Tag,
    Secret,
    Service,
    Streamlit,
    Alert,
    NetworkRule,
    SemanticView,
    MaskingPolicy,
    RowAccessPolicy,
    AggregationPolicy,
    AuthenticationPolicy,
    PasswordPolicy,
    NetworkPolicy,
    SessionPolicy,
    ProjectionPolicy,
    /// Databricks Unity Catalog top-level namespace (`ON CATALOG <name>`).
    Catalog,
    /// Databricks Unity Catalog volume (`ON VOLUME <name>`).
    Volume,
    /// Databricks Unity Catalog external location (`ON EXTERNAL LOCATION <name>`).
    ExternalLocation,
    /// Databricks Unity Catalog storage credential (`ON STORAGE CREDENTIAL <name>`).
    StorageCredential,
    /// Databricks Unity Catalog service credential (`ON SERVICE CREDENTIAL <name>`).
    ServiceCredential,
    /// Databricks Unity Catalog metastore (`ON METASTORE`).
    Metastore,
    /// `DATA EXCHANGE LISTING`.
    Listing,
    /// `NOTEBOOK`.
    Notebook,
    /// `WORKSPACE`.
    Workspace,
    /// `AGENT`.
    Agent,
    /// `CORTEX EXTENSION`.
    CortexExtension,
    /// `CORTEX SEARCH SERVICE`.
    CortexSearchService,
    /// `DATASET`.
    Dataset,
    /// `DBT PROJECT`.
    DbtProject,
    /// `DCM PROJECT`.
    DcmProject,
    /// `EVENT TABLE`.
    EventTable,
    /// `EXPERIMENT`.
    Experiment,
    /// `GATEWAY`.
    Gateway,
    /// `GIT REPOSITORY`.
    GitRepository,
    /// `IMAGE REPOSITORY`.
    ImageRepository,
    /// `INTERACTIVE TABLE`.
    InteractiveTable,
    /// `JOIN POLICY`.
    JoinPolicy,
    /// `MAINTENANCE POLICY`.
    MaintenancePolicy,
    /// `MCP SERVER`.
    McpServer,
    /// `EXTERNAL MCP SERVER`.
    ExternalMcpServer,
    /// `MODEL`.
    Model,
    /// `MODEL MONITOR`.
    ModelMonitor,
    /// `ONLINE FEATURE TABLE`.
    OnlineFeatureTable,
    /// `PACKAGES POLICY`.
    PackagesPolicy,
    /// `PRIVACY POLICY`.
    PrivacyPolicy,
    /// `RESTRICTED SESSION SCOPE`.
    RestrictedSessionScope,
    /// `SNAPSHOT`.
    Snapshot,
    /// An instance of a class, which its words name (Snowflake
    /// `SNOWFLAKE.ML.FORECAST`).
    ClassInstance,
    /// `SNAPSHOT POLICY`.
    SnapshotPolicy,
    /// `SNAPSHOT SET`.
    SnapshotSet,
    /// `STORAGE LIFECYCLE POLICY`.
    StorageLifecyclePolicy,
    /// `APPLICATION SERVICE`.
    ApplicationService,
    /// `ARTIFACT REPOSITORY`.
    ArtifactRepository,
    /// `CONTACT`.
    Contact,
    /// `ORGANIZATION PROFILE`.
    OrganizationProfile,
    /// `TABLE FUNCTION`: a function that returns a table (BigQuery).
    TableFunction,
    /// `MANAGED ACCOUNT` (Snowflake reader account).
    ManagedAccount,
    /// `SECURITY INTEGRATION`.
    SecurityIntegration,
    /// `CATALOG INTEGRATION`.
    CatalogIntegration,
    /// `TRIGGER`.
    Trigger,
    /// `INDEX`.
    Index,
    /// `TYPE` (PostgreSQL user-defined type).
    Type,
    /// `DOMAIN` (PostgreSQL).
    Domain,
    /// `EXTENSION` (PostgreSQL).
    Extension,
    /// `STATISTICS`: a statistics object (PostgreSQL, T-SQL).
    Statistics,
    /// `PUBLICATION` (PostgreSQL logical replication).
    Publication,
    /// `SUBSCRIPTION` (PostgreSQL logical replication).
    Subscription,
    /// `RULE` (PostgreSQL rewrite rule).
    Rule,
    /// `TABLESPACE`.
    Tablespace,
    /// `VARIABLE` or `VAR` (a session variable).
    Variable,
    /// `COLUMN`, a tag's (Databricks `SET TAG ON COLUMN`).
    Column,
    /// `EXTERNAL METADATA` (Databricks).
    ExternalMetadata,
    /// `STREAMING TABLE` (Databricks).
    StreamingTable,
    /// `FOREIGN CATALOG` (Databricks Lakehouse Federation).
    ForeignCatalog,
    /// `FOREIGN SCHEMA` (Databricks Lakehouse Federation).
    ForeignSchema,
    /// `FOREIGN TABLE`.
    ForeignTable,
    /// `MODEL SERVICE` (Databricks).
    ModelService,
    /// `MODEL PROVIDER SERVICE` (Databricks).
    ModelProviderService,
    /// `MCP SERVICE` (Databricks).
    McpService,
    /// `AGENT SERVICE` (Databricks).
    AgentService,
    /// `SKILL` (Databricks).
    Skill,
    /// `PROVIDER` (Databricks Delta Sharing).
    Provider,
    /// `RECIPIENT` (Databricks Delta Sharing).
    Recipient,
    /// `CREDENTIAL` (Databricks).
    Credential,
    /// Object kind not enumerated above. Carries the source lexemes so
    /// downstream projection can normalize to `Privilege::Other` /
    /// `ObjectKind::Generic` without losing the spelling.
    Other {
        lexemes: Vec<String>,
    },
}

impl AstObjectKind {
    /// A principal: a user or role a statement names as the object it acts
    /// on (`GRANT … ON USER u`, T-SQL `USER::u`), named as a principal is.
    pub fn is_principal(&self) -> bool {
        match self {
            AstObjectKind::User | AstObjectKind::Role => true,
            AstObjectKind::Table
            | AstObjectKind::View
            | AstObjectKind::MaterializedView
            | AstObjectKind::DynamicTable
            | AstObjectKind::ExternalTable
            | AstObjectKind::IcebergTable
            | AstObjectKind::HybridTable
            | AstObjectKind::Schema
            | AstObjectKind::Database
            | AstObjectKind::Warehouse
            | AstObjectKind::Share
            | AstObjectKind::Application
            | AstObjectKind::ApplicationPackage
            | AstObjectKind::Account
            | AstObjectKind::Integration
            | AstObjectKind::ResourceMonitor
            | AstObjectKind::ComputePool
            | AstObjectKind::ExternalVolume
            | AstObjectKind::IamRole
            | AstObjectKind::SchemaObject
            | AstObjectKind::Connection
            | AstObjectKind::FailoverGroup
            | AstObjectKind::ReplicationGroup
            | AstObjectKind::Stage
            | AstObjectKind::FileFormat
            | AstObjectKind::Function
            | AstObjectKind::Procedure
            | AstObjectKind::Routine
            | AstObjectKind::DataMetricFunction
            | AstObjectKind::Sequence
            | AstObjectKind::Synonym
            | AstObjectKind::Stream
            | AstObjectKind::Task
            | AstObjectKind::Pipe
            | AstObjectKind::Tag
            | AstObjectKind::Secret
            | AstObjectKind::Service
            | AstObjectKind::Streamlit
            | AstObjectKind::Alert
            | AstObjectKind::NetworkRule
            | AstObjectKind::SemanticView
            | AstObjectKind::MaskingPolicy
            | AstObjectKind::RowAccessPolicy
            | AstObjectKind::AggregationPolicy
            | AstObjectKind::AuthenticationPolicy
            | AstObjectKind::PasswordPolicy
            | AstObjectKind::NetworkPolicy
            | AstObjectKind::SessionPolicy
            | AstObjectKind::ProjectionPolicy
            | AstObjectKind::Catalog
            | AstObjectKind::Volume
            | AstObjectKind::ExternalLocation
            | AstObjectKind::StorageCredential
            | AstObjectKind::ServiceCredential
            | AstObjectKind::Metastore
            | AstObjectKind::Listing
            | AstObjectKind::Notebook
            | AstObjectKind::Workspace
            | AstObjectKind::Agent
            | AstObjectKind::CortexExtension
            | AstObjectKind::CortexSearchService
            | AstObjectKind::Dataset
            | AstObjectKind::DbtProject
            | AstObjectKind::DcmProject
            | AstObjectKind::EventTable
            | AstObjectKind::Experiment
            | AstObjectKind::Gateway
            | AstObjectKind::GitRepository
            | AstObjectKind::ImageRepository
            | AstObjectKind::InteractiveTable
            | AstObjectKind::JoinPolicy
            | AstObjectKind::MaintenancePolicy
            | AstObjectKind::McpServer
            | AstObjectKind::ExternalMcpServer
            | AstObjectKind::Model
            | AstObjectKind::ModelMonitor
            | AstObjectKind::OnlineFeatureTable
            | AstObjectKind::PackagesPolicy
            | AstObjectKind::PrivacyPolicy
            | AstObjectKind::RestrictedSessionScope
            | AstObjectKind::Snapshot
            | AstObjectKind::ClassInstance
            | AstObjectKind::SnapshotPolicy
            | AstObjectKind::SnapshotSet
            | AstObjectKind::StorageLifecyclePolicy
            | AstObjectKind::ApplicationService
            | AstObjectKind::ArtifactRepository
            | AstObjectKind::Contact
            | AstObjectKind::OrganizationProfile
            | AstObjectKind::TableFunction
            | AstObjectKind::ManagedAccount
            | AstObjectKind::SecurityIntegration
            | AstObjectKind::CatalogIntegration
            | AstObjectKind::Trigger
            | AstObjectKind::Index
            | AstObjectKind::Type
            | AstObjectKind::Domain
            | AstObjectKind::Extension
            | AstObjectKind::Statistics
            | AstObjectKind::Publication
            | AstObjectKind::Subscription
            | AstObjectKind::Rule
            | AstObjectKind::Tablespace
            | AstObjectKind::Variable
            | AstObjectKind::Column
            | AstObjectKind::ExternalMetadata
            | AstObjectKind::StreamingTable
            | AstObjectKind::ForeignCatalog
            | AstObjectKind::ForeignSchema
            | AstObjectKind::ForeignTable
            | AstObjectKind::ModelService
            | AstObjectKind::ModelProviderService
            | AstObjectKind::McpService
            | AstObjectKind::AgentService
            | AstObjectKind::Skill
            | AstObjectKind::Provider
            | AstObjectKind::Recipient
            | AstObjectKind::Credential
            | AstObjectKind::Other { .. } => false,
        }
    }

    /// A routine a call runs: a procedure or a function (PostgreSQL's
    /// `ROUTINE`, a table function, a data metric function).
    pub fn is_routine(&self) -> bool {
        match self {
            AstObjectKind::Function
            | AstObjectKind::Procedure
            | AstObjectKind::Routine
            | AstObjectKind::DataMetricFunction
            | AstObjectKind::TableFunction => true,
            AstObjectKind::User
            | AstObjectKind::Role
            | AstObjectKind::Table
            | AstObjectKind::View
            | AstObjectKind::MaterializedView
            | AstObjectKind::DynamicTable
            | AstObjectKind::ExternalTable
            | AstObjectKind::IcebergTable
            | AstObjectKind::HybridTable
            | AstObjectKind::Schema
            | AstObjectKind::Database
            | AstObjectKind::Warehouse
            | AstObjectKind::Share
            | AstObjectKind::Application
            | AstObjectKind::ApplicationPackage
            | AstObjectKind::Account
            | AstObjectKind::Integration
            | AstObjectKind::ResourceMonitor
            | AstObjectKind::ComputePool
            | AstObjectKind::ExternalVolume
            | AstObjectKind::IamRole
            | AstObjectKind::SchemaObject
            | AstObjectKind::Connection
            | AstObjectKind::FailoverGroup
            | AstObjectKind::ReplicationGroup
            | AstObjectKind::Stage
            | AstObjectKind::FileFormat
            | AstObjectKind::Sequence
            | AstObjectKind::Synonym
            | AstObjectKind::Stream
            | AstObjectKind::Task
            | AstObjectKind::Pipe
            | AstObjectKind::Tag
            | AstObjectKind::Secret
            | AstObjectKind::Service
            | AstObjectKind::Streamlit
            | AstObjectKind::Alert
            | AstObjectKind::NetworkRule
            | AstObjectKind::SemanticView
            | AstObjectKind::MaskingPolicy
            | AstObjectKind::RowAccessPolicy
            | AstObjectKind::AggregationPolicy
            | AstObjectKind::AuthenticationPolicy
            | AstObjectKind::PasswordPolicy
            | AstObjectKind::NetworkPolicy
            | AstObjectKind::SessionPolicy
            | AstObjectKind::ProjectionPolicy
            | AstObjectKind::Catalog
            | AstObjectKind::Volume
            | AstObjectKind::ExternalLocation
            | AstObjectKind::StorageCredential
            | AstObjectKind::ServiceCredential
            | AstObjectKind::Metastore
            | AstObjectKind::Listing
            | AstObjectKind::Notebook
            | AstObjectKind::Workspace
            | AstObjectKind::Agent
            | AstObjectKind::CortexExtension
            | AstObjectKind::CortexSearchService
            | AstObjectKind::Dataset
            | AstObjectKind::DbtProject
            | AstObjectKind::DcmProject
            | AstObjectKind::EventTable
            | AstObjectKind::Experiment
            | AstObjectKind::Gateway
            | AstObjectKind::GitRepository
            | AstObjectKind::ImageRepository
            | AstObjectKind::InteractiveTable
            | AstObjectKind::JoinPolicy
            | AstObjectKind::MaintenancePolicy
            | AstObjectKind::McpServer
            | AstObjectKind::ExternalMcpServer
            | AstObjectKind::Model
            | AstObjectKind::ModelMonitor
            | AstObjectKind::OnlineFeatureTable
            | AstObjectKind::PackagesPolicy
            | AstObjectKind::PrivacyPolicy
            | AstObjectKind::RestrictedSessionScope
            | AstObjectKind::Snapshot
            | AstObjectKind::ClassInstance
            | AstObjectKind::SnapshotPolicy
            | AstObjectKind::SnapshotSet
            | AstObjectKind::StorageLifecyclePolicy
            | AstObjectKind::ApplicationService
            | AstObjectKind::ArtifactRepository
            | AstObjectKind::Contact
            | AstObjectKind::OrganizationProfile
            | AstObjectKind::ManagedAccount
            | AstObjectKind::SecurityIntegration
            | AstObjectKind::CatalogIntegration
            | AstObjectKind::Trigger
            | AstObjectKind::Index
            | AstObjectKind::Type
            | AstObjectKind::Domain
            | AstObjectKind::Extension
            | AstObjectKind::Statistics
            | AstObjectKind::Publication
            | AstObjectKind::Subscription
            | AstObjectKind::Rule
            | AstObjectKind::Tablespace
            | AstObjectKind::Variable
            | AstObjectKind::Column
            | AstObjectKind::ExternalMetadata
            | AstObjectKind::StreamingTable
            | AstObjectKind::ForeignCatalog
            | AstObjectKind::ForeignSchema
            | AstObjectKind::ForeignTable
            | AstObjectKind::ModelService
            | AstObjectKind::ModelProviderService
            | AstObjectKind::McpService
            | AstObjectKind::AgentService
            | AstObjectKind::Skill
            | AstObjectKind::Provider
            | AstObjectKind::Recipient
            | AstObjectKind::Credential
            | AstObjectKind::Other { .. } => false,
        }
    }

    /// Whether a `DROP` of this kind may name a procedure, whose argument
    /// list with no `IN` or `OUT` may count the `OUT` ones: PostgreSQL's
    /// `DROP ROUTINE` reads it as `DROP PROCEDURE` does, `DROP FUNCTION` does
    /// not.
    pub fn may_name_a_procedure(&self) -> bool {
        match self {
            AstObjectKind::Procedure | AstObjectKind::Routine => true,
            AstObjectKind::Function
            | AstObjectKind::DataMetricFunction
            | AstObjectKind::TableFunction
            | AstObjectKind::User
            | AstObjectKind::Role
            | AstObjectKind::Table
            | AstObjectKind::View
            | AstObjectKind::MaterializedView
            | AstObjectKind::DynamicTable
            | AstObjectKind::ExternalTable
            | AstObjectKind::IcebergTable
            | AstObjectKind::HybridTable
            | AstObjectKind::Schema
            | AstObjectKind::Database
            | AstObjectKind::Warehouse
            | AstObjectKind::Share
            | AstObjectKind::Application
            | AstObjectKind::ApplicationPackage
            | AstObjectKind::Account
            | AstObjectKind::Integration
            | AstObjectKind::ResourceMonitor
            | AstObjectKind::ComputePool
            | AstObjectKind::ExternalVolume
            | AstObjectKind::IamRole
            | AstObjectKind::SchemaObject
            | AstObjectKind::Connection
            | AstObjectKind::FailoverGroup
            | AstObjectKind::ReplicationGroup
            | AstObjectKind::Stage
            | AstObjectKind::FileFormat
            | AstObjectKind::Sequence
            | AstObjectKind::Synonym
            | AstObjectKind::Stream
            | AstObjectKind::Task
            | AstObjectKind::Pipe
            | AstObjectKind::Tag
            | AstObjectKind::Secret
            | AstObjectKind::Service
            | AstObjectKind::Streamlit
            | AstObjectKind::Alert
            | AstObjectKind::NetworkRule
            | AstObjectKind::SemanticView
            | AstObjectKind::MaskingPolicy
            | AstObjectKind::RowAccessPolicy
            | AstObjectKind::AggregationPolicy
            | AstObjectKind::AuthenticationPolicy
            | AstObjectKind::PasswordPolicy
            | AstObjectKind::NetworkPolicy
            | AstObjectKind::SessionPolicy
            | AstObjectKind::ProjectionPolicy
            | AstObjectKind::Catalog
            | AstObjectKind::Volume
            | AstObjectKind::ExternalLocation
            | AstObjectKind::StorageCredential
            | AstObjectKind::ServiceCredential
            | AstObjectKind::Metastore
            | AstObjectKind::Listing
            | AstObjectKind::Notebook
            | AstObjectKind::Workspace
            | AstObjectKind::Agent
            | AstObjectKind::CortexExtension
            | AstObjectKind::CortexSearchService
            | AstObjectKind::Dataset
            | AstObjectKind::DbtProject
            | AstObjectKind::DcmProject
            | AstObjectKind::EventTable
            | AstObjectKind::Experiment
            | AstObjectKind::Gateway
            | AstObjectKind::GitRepository
            | AstObjectKind::ImageRepository
            | AstObjectKind::InteractiveTable
            | AstObjectKind::JoinPolicy
            | AstObjectKind::MaintenancePolicy
            | AstObjectKind::McpServer
            | AstObjectKind::ExternalMcpServer
            | AstObjectKind::Model
            | AstObjectKind::ModelMonitor
            | AstObjectKind::OnlineFeatureTable
            | AstObjectKind::PackagesPolicy
            | AstObjectKind::PrivacyPolicy
            | AstObjectKind::RestrictedSessionScope
            | AstObjectKind::Snapshot
            | AstObjectKind::ClassInstance
            | AstObjectKind::SnapshotPolicy
            | AstObjectKind::SnapshotSet
            | AstObjectKind::StorageLifecyclePolicy
            | AstObjectKind::ApplicationService
            | AstObjectKind::ArtifactRepository
            | AstObjectKind::Contact
            | AstObjectKind::OrganizationProfile
            | AstObjectKind::ManagedAccount
            | AstObjectKind::SecurityIntegration
            | AstObjectKind::CatalogIntegration
            | AstObjectKind::Trigger
            | AstObjectKind::Index
            | AstObjectKind::Type
            | AstObjectKind::Domain
            | AstObjectKind::Extension
            | AstObjectKind::Statistics
            | AstObjectKind::Publication
            | AstObjectKind::Subscription
            | AstObjectKind::Rule
            | AstObjectKind::Tablespace
            | AstObjectKind::Variable
            | AstObjectKind::Column
            | AstObjectKind::ExternalMetadata
            | AstObjectKind::StreamingTable
            | AstObjectKind::ForeignCatalog
            | AstObjectKind::ForeignSchema
            | AstObjectKind::ForeignTable
            | AstObjectKind::ModelService
            | AstObjectKind::ModelProviderService
            | AstObjectKind::McpService
            | AstObjectKind::AgentService
            | AstObjectKind::Skill
            | AstObjectKind::Provider
            | AstObjectKind::Recipient
            | AstObjectKind::Credential
            | AstObjectKind::Other { .. } => false,
        }
    }
}

/// `TO <grantee>` / `FROM <grantee>`.
#[derive(Debug, Clone)]
pub enum AstGrantee {
    /// `[ROLE] <name>` — role keyword optional in privilege grammar.
    Role {
        name_span: Span,
        role_keyword_span: Option<Span>,
    },
    /// `USER <name>`
    User { name_span: Span, keyword_span: Span },
    /// `SHARE <name>`, or `SHARE IN APPLICATION PACKAGE <name>`: the share
    /// of the package named, `keyword_span` over every word before the name.
    Share {
        name_span: Span,
        keyword_span: Span,
        application_package: bool,
    },
    /// `DATABASE ROLE <db.name>` (qualified)
    DatabaseRole { name_span: Span, keyword_span: Span },
    /// `APPLICATION <name>`
    Application { name_span: Span, keyword_span: Span },
    /// `APPLICATION ROLE <app.name>`
    ApplicationRole { name_span: Span, keyword_span: Span },
    /// `GROUP <name>` — Redshift permission group grantee (also a
    /// deprecated PG noise-word form). Distinct from `Role`: Redshift
    /// groups are the legacy membership primitive, so they must not
    /// collapse to `Role`.
    Group { name_span: Span, keyword_span: Span },
    /// A grantee written with no keyword (`TO bob`, ``TO `data-eng` ``,
    /// MySQL's `TO 'bob'@'%'` with its host): what it names is the
    /// dialect's to say ([`crate::dialect::Dialect::unqualified_grantee`]).
    Unqualified { name_span: Span },
    /// Databricks `RECIPIENT <name>`: a Delta Sharing recipient, outside
    /// the account.
    Recipient { name_span: Span, keyword_span: Span },
}

/// Privilege list on a GRANT/REVOKE statement.
#[derive(Debug, Clone)]
pub struct AstPrivilegeList {
    /// Present when the source spelled `ALL` or `ALL PRIVILEGES`. When
    /// `Some`, `privileges` is empty.
    pub all: Option<AstAllPrivileges>,
    pub privileges: Vec<AstPrivilege>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstAllPrivileges {
    /// Whether `PRIVILEGES` was spelled out after `ALL`.
    pub privileges_keyword: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstPrivilege {
    pub kind: AstPrivilegeKind,
    pub span: Span,
}

/// Closed enum of recognized Snowflake privilege names. Privileges not
/// enumerated below land in `Other` with the source lexeme(s) preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstPrivilegeKind {
    // Data-level
    Select,
    Insert,
    Update,
    Delete,
    Truncate,
    References,
    // Schema/object-level
    Modify,
    Monitor,
    Operate,
    Usage,
    Apply,
    Execute,
    Read,
    Write,
    // Snowflake-special single-word
    Ownership,
    ManageGrants,
    ApplyMaskingPolicy,
    ApplyRowAccessPolicy,
    ApplyTag,
    ApplyAggregationPolicy,
    ApplyProjectionPolicy,
    ImportShare,
    ImportedPrivileges,
    // CREATE <object>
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
    /// Bare `CREATE` (without an object suffix) — covers privileges
    /// downstream models as `Privilege::Create`.
    Create,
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
    /// `CREATE STORAGE CREDENTIAL` — metastore-tier privilege to
    /// create UC storage credentials.
    CreateStorageCredential,
    /// `CREATE EXTERNAL LOCATION` — metastore-tier privilege to map
    /// cloud paths into UC.
    CreateExternalLocation,
    /// `SET SHARE PERMISSION` — Delta Sharing administrative privilege.
    SetSharePermission,
    /// `BROWSE` — an object's metadata, none of its data.
    Browse,
    /// `ACCESS` — use of a service credential.
    Access,
    /// `CREATE CATALOG` — metastore-tier privilege to create catalogs.
    CreateCatalog,
    /// `CREATE CONNECTION` — metastore-tier privilege to create
    /// connections to external systems.
    CreateConnection,
    /// `CREATE SERVICE CREDENTIAL` — metastore-tier privilege to create
    /// credentials for external cloud services.
    CreateServiceCredential,
    /// `MANAGE ALLOWLIST` — metastore-tier privilege over which libraries
    /// and init scripts may run.
    ManageAllowlist,
    /// Privilege name not enumerated above. Carries the source
    /// lexeme(s) so downstream projection normalizes to
    /// `Privilege::Other(IdentName)`.
    Other {
        lexemes: Vec<String>,
    },
}

/// A statement does not take an object of this kind where it names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindNotTaken;

impl std::fmt::Display for KindNotTaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the statement does not take this kind of object here")
    }
}

impl std::error::Error for KindNotTaken {}

/// The kind of `table` that `kind` is, where it is one.
pub(super) fn narrow_kind<T: Copy>(
    table: &[(AstObjectKind, T)],
    kind: &AstObjectKind,
) -> Result<T, KindNotTaken> {
    table
        .iter()
        .find_map(|(named, narrow)| (named == kind).then_some(*narrow))
        .ok_or(KindNotTaken)
}

/// The kinds a Databricks `SET TAG ON` takes, each a kind's words name:
/// `DATABASE` is a schema and `PROCEDURE` a function there.
pub(super) const TAG_SECURABLES: &[(AstObjectKind, AstTagSecurable)] = &[
    (AstObjectKind::Catalog, AstTagSecurable::Catalog),
    (AstObjectKind::Schema, AstTagSecurable::Schema),
    (AstObjectKind::Database, AstTagSecurable::Schema),
    (AstObjectKind::Table, AstTagSecurable::Table),
    (AstObjectKind::View, AstTagSecurable::View),
    (AstObjectKind::Column, AstTagSecurable::Column),
    (AstObjectKind::Function, AstTagSecurable::Function),
    (AstObjectKind::Procedure, AstTagSecurable::Function),
    (AstObjectKind::Volume, AstTagSecurable::Volume),
    (AstObjectKind::Secret, AstTagSecurable::Secret),
    (
        AstObjectKind::ExternalMetadata,
        AstTagSecurable::ExternalMetadata,
    ),
];

impl TryFrom<&AstObjectKind> for AstTagSecurable {
    type Error = KindNotTaken;

    fn try_from(kind: &AstObjectKind) -> Result<Self, Self::Error> {
        narrow_kind(TAG_SECURABLES, kind)
    }
}

impl From<AstTagSecurable> for AstObjectKind {
    fn from(securable: AstTagSecurable) -> Self {
        match securable {
            AstTagSecurable::Catalog => AstObjectKind::Catalog,
            AstTagSecurable::Schema => AstObjectKind::Schema,
            AstTagSecurable::Table => AstObjectKind::Table,
            AstTagSecurable::View => AstObjectKind::View,
            AstTagSecurable::Column => AstObjectKind::Column,
            AstTagSecurable::Function => AstObjectKind::Function,
            AstTagSecurable::Volume => AstObjectKind::Volume,
            AstTagSecurable::Secret => AstObjectKind::Secret,
            AstTagSecurable::ExternalMetadata => AstObjectKind::ExternalMetadata,
        }
    }
}

/// The kinds a Databricks policy is defined on.
pub(super) const ABAC_SECURABLES: &[(AstObjectKind, AstAbacSecurableKind)] = &[
    (AstObjectKind::Metastore, AstAbacSecurableKind::Metastore),
    (AstObjectKind::Catalog, AstAbacSecurableKind::Catalog),
    (AstObjectKind::Schema, AstAbacSecurableKind::Schema),
    (AstObjectKind::Table, AstAbacSecurableKind::Table),
    (
        AstObjectKind::ModelService,
        AstAbacSecurableKind::ModelService,
    ),
    (
        AstObjectKind::ModelProviderService,
        AstAbacSecurableKind::ModelProviderService,
    ),
    (AstObjectKind::McpService, AstAbacSecurableKind::McpService),
    (
        AstObjectKind::AgentService,
        AstAbacSecurableKind::AgentService,
    ),
    (AstObjectKind::Skill, AstAbacSecurableKind::Skill),
];

impl TryFrom<&AstObjectKind> for AstAbacSecurableKind {
    type Error = KindNotTaken;

    fn try_from(kind: &AstObjectKind) -> Result<Self, Self::Error> {
        narrow_kind(ABAC_SECURABLES, kind)
    }
}

impl From<AstAbacSecurableKind> for AstObjectKind {
    fn from(securable: AstAbacSecurableKind) -> Self {
        match securable {
            AstAbacSecurableKind::Metastore => AstObjectKind::Metastore,
            AstAbacSecurableKind::Catalog => AstObjectKind::Catalog,
            AstAbacSecurableKind::Schema => AstObjectKind::Schema,
            AstAbacSecurableKind::Table => AstObjectKind::Table,
            AstAbacSecurableKind::ModelService => AstObjectKind::ModelService,
            AstAbacSecurableKind::ModelProviderService => AstObjectKind::ModelProviderService,
            AstAbacSecurableKind::McpService => AstObjectKind::McpService,
            AstAbacSecurableKind::AgentService => AstObjectKind::AgentService,
            AstAbacSecurableKind::Skill => AstObjectKind::Skill,
        }
    }
}

/// The kinds a Databricks `REFRESH` refreshes by name.
pub(super) const REFRESH_OBJECTS: &[(AstObjectKind, AstRefreshObject)] = &[
    (
        AstObjectKind::MaterializedView,
        AstRefreshObject::MaterializedView,
    ),
    (
        AstObjectKind::StreamingTable,
        AstRefreshObject::StreamingTable,
    ),
    (
        AstObjectKind::ForeignCatalog,
        AstRefreshObject::ForeignCatalog,
    ),
    (
        AstObjectKind::ForeignSchema,
        AstRefreshObject::ForeignSchema,
    ),
    (AstObjectKind::ForeignTable, AstRefreshObject::ForeignTable),
    (AstObjectKind::Table, AstRefreshObject::Table),
    (AstObjectKind::Function, AstRefreshObject::Function),
];

impl TryFrom<&AstObjectKind> for AstRefreshObject {
    type Error = KindNotTaken;

    fn try_from(kind: &AstObjectKind) -> Result<Self, Self::Error> {
        narrow_kind(REFRESH_OBJECTS, kind)
    }
}

impl AstRefreshObject {
    /// The kind of the object refreshed by name; none for a path.
    pub fn object_kind(self) -> Option<AstObjectKind> {
        match self {
            AstRefreshObject::MaterializedView => Some(AstObjectKind::MaterializedView),
            AstRefreshObject::StreamingTable => Some(AstObjectKind::StreamingTable),
            AstRefreshObject::ForeignCatalog => Some(AstObjectKind::ForeignCatalog),
            AstRefreshObject::ForeignSchema => Some(AstObjectKind::ForeignSchema),
            AstRefreshObject::ForeignTable => Some(AstObjectKind::ForeignTable),
            AstRefreshObject::Table => Some(AstObjectKind::Table),
            AstRefreshObject::Function => Some(AstObjectKind::Function),
            AstRefreshObject::Path => None,
        }
    }
}

/// What a `REFRESH` refreshes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstRefreshObject {
    MaterializedView,
    StreamingTable,
    ForeignCatalog,
    ForeignSchema,
    ForeignTable,
    /// `REFRESH TABLE`: the cached data and metadata of a table.
    Table,
    Function,
    /// `REFRESH '<path>'`: the cached data of files at a path.
    Path,
}

/// The object a Databricks `SET TAG ON` / `UNSET TAG ON` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstTagSecurable {
    Catalog,
    Schema,
    Table,
    View,
    Column,
    Function,
    Volume,
    Secret,
    ExternalMetadata,
}
