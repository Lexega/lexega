// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Snowflake account-level objects: integrations, shares, network rules,
//! resource monitors, compute pools, repositories, services, applications,
//! listings, alerts, secrets and replication groups.

use super::*;
use crate::lexer::Span;

// ============================================================================
// API INTEGRATION - External API and Git Repository Integration
// ============================================================================

/// CREATE API INTEGRATION statement.
///
/// Creates an API integration for external services or Git repositories.
/// API integrations enable:
/// - External functions via cloud API gateways (AWS, Azure, Google)
/// - Git repository integration for Snowflake features
/// - Authentication and authorization for external services
///
/// Provider types:
/// - aws_api_gateway, aws_private_api_gateway, aws_gov_api_gateway, aws_gov_private_api_gateway
/// - azure_api_management
/// - google_api_gateway
/// - git_https_api
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] API INTEGRATION [IF NOT EXISTS] name
///   API_PROVIDER = <provider>  -- Unquoted identifier
///   <provider_specific_props>  -- AWS: API_AWS_ROLE_ARN, Azure: AZURE_TENANT_ID/AZURE_AD_APPLICATION_ID, Google: GOOGLE_AUDIENCE
///   API_ALLOWED_PREFIXES = ('url1' [, 'url2', ...])
///   [API_BLOCKED_PREFIXES = ('url1' [, 'url2', ...])]
///   [API_KEY = 'string']
///   [ENABLED = TRUE | FALSE]
///   [COMMENT = 'string']
///   -- Git-specific properties:
///   [ALLOWED_AUTHENTICATION_SECRETS = (secret_names) | all | none]
///   [API_USER_AUTHENTICATION = (TYPE = snowflake_github_app)]
///   [TLS_TRUSTED_CERTIFICATES = (secret_names)]
///   [USE_PRIVATELINK_ENDPOINT = TRUE | FALSE]
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateApiIntegration {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE API INTEGRATION statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateApiIntegrationId>,

    // Keyword spans (for semantic tracking)
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub api_span: Span, // "API" is Identifier, not Keyword!
    pub integration_span: Span,

    /// Span covering the integration name identifier
    pub integration_name_span: Span,

    /// API_PROVIDER = <provider_value>
    /// Provider is an unquoted identifier: aws_api_gateway, azure_api_management, google_api_gateway, git_https_api
    pub api_provider_span: Option<Span>,

    /// AWS-specific: API_AWS_ROLE_ARN = 'arn:...'
    pub api_aws_role_arn_span: Option<Span>,

    /// Azure-specific: AZURE_TENANT_ID = 'uuid'
    pub azure_tenant_id_span: Option<Span>,

    /// Azure-specific: AZURE_AD_APPLICATION_ID = 'uuid'
    pub azure_ad_application_id_span: Option<Span>,

    /// Google-specific: GOOGLE_AUDIENCE = 'url'
    pub google_audience_span: Option<Span>,

    /// API_ALLOWED_PREFIXES = ('url1', 'url2', ...)
    pub api_allowed_prefixes_span: Option<Span>,

    /// API_BLOCKED_PREFIXES = ('url1', 'url2', ...)
    pub api_blocked_prefixes_span: Option<Span>,

    /// API_KEY = 'string'
    pub api_key_span: Option<Span>,

    /// ENABLED = TRUE | FALSE
    pub enabled_span: Option<Span>,

    /// COMMENT = 'string'
    pub comment_span: Option<Span>,

    // Git-specific properties
    /// ALLOWED_AUTHENTICATION_SECRETS = (secret_names) | all | none
    /// Note: "all" is Keyword(All), "none" is Identifier
    pub allowed_authentication_secrets_span: Option<Span>,

    /// API_USER_AUTHENTICATION = (TYPE = snowflake_github_app)
    pub api_user_authentication_span: Option<Span>,

    /// The properties of `API_USER_AUTHENTICATION = ( … )`: `TYPE`, and
    /// the OAuth client and endpoints (`OAUTH_CLIENT_ID`, …).
    pub api_user_authentication: Vec<AstObjectProperty>,

    /// TLS_TRUSTED_CERTIFICATES = (secret_names)
    pub tls_trusted_certificates_span: Option<Span>,

    /// USE_PRIVATELINK_ENDPOINT = TRUE | FALSE
    pub use_privatelink_endpoint_span: Option<Span>,

    /// Unknown properties not recognized by parser (defensive design).
    ///
    /// When Snowflake adds new API integration properties, they are preserved here
    /// instead of causing parse errors. The formatter emits them unchanged,
    /// ensuring semantic preservation even when syntax is unrecognized.
    pub extras: Vec<AstUnknownClause>,
}

/// ALTER API INTEGRATION statement.
///
/// Modifies an existing API integration.
///
/// Syntax variants:
/// - `ALTER [API] INTEGRATION [IF EXISTS] name SET <properties>`
/// - `ALTER [API] INTEGRATION name SET TAG tag_name = 'value' [, ...]`
/// - `ALTER [API] INTEGRATION name UNSET TAG tag_name [, ...]`
/// - `ALTER [API] INTEGRATION [IF EXISTS] name UNSET <properties>`
#[derive(Debug, Clone)]
pub struct AstAlterApiIntegration {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER API INTEGRATION statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxAlterApiIntegrationStmtId>,

    pub alter_span: Span,
    pub api_span: Option<Span>, // Optional "API" keyword (can be omitted)
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,

    /// Span covering the entire action clause (SET/UNSET/SET TAG/UNSET TAG)
    pub action_span: Span,

    /// The action(s) being performed (SET, UNSET, SET TAG, UNSET TAG)
    pub actions: Vec<AstAlterApiIntegrationAction>,
}

/// ALTER API INTEGRATION action.
#[derive(Debug, Clone)]
pub struct AstAlterApiIntegrationAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxAlterApiIntegrationActionId>,
    pub kind: AstAlterApiIntegrationActionKind,
}

/// ALTER API INTEGRATION action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterApiIntegrationActionKind {
    /// SET API_AWS_ROLE_ARN = 'value'
    SetApiAwsRoleArn {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET AZURE_AD_APPLICATION_ID = 'value'
    SetAzureAdApplicationId {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET API_KEY = 'value'
    SetApiKey {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET ENABLED = TRUE | FALSE
    SetEnabled {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET API_ALLOWED_PREFIXES = ('url1', ...)
    SetApiAllowedPrefixes {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET API_BLOCKED_PREFIXES = ('url1', ...)
    SetApiBlockedPrefixes {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET ALLOWED_AUTHENTICATION_SECRETS = (secrets) | all | none
    SetAllowedAuthenticationSecrets {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET COMMENT = 'value'
    SetComment {
        set_span: Option<Span>,
        comment_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET <property> = <value>` for a property outside the recognized set.
    /// `SET API_USER_AUTHENTICATION = ( <property> = <value> … )`: the
    /// properties, read as CREATE reads them.
    SetUserAuthentication {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        /// The parentheses and what they hold.
        value_span: Span,
        properties: Vec<AstObjectProperty>,
    },
    /// Recognized structurally (property + value spans) without asserting which
    /// known property it is — an unknown property must never be reported as a
    /// specific one such as API_KEY.
    SetOther {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET TAG tag_name = 'value' [, ...]
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        tags_span: Span, // Covers all tag assignments
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET API_KEY
    UnsetApiKey {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET ENABLED
    UnsetEnabled {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET API_BLOCKED_PREFIXES
    UnsetApiBlockedPrefixes {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Span,
    },

    /// UNSET TAG tag_name [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        tags_span: Span, // Covers all tag names
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
}

/// DROP API INTEGRATION statement.
///
/// Removes an API integration from the account.
///
/// Syntax: `DROP [API] INTEGRATION [IF EXISTS] name`
#[derive(Debug, Clone)]
pub struct AstDropApiIntegration {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP API INTEGRATION statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropApiIntegrationId>,

    // Keyword spans
    pub drop_span: Span,
    pub api_span: Option<Span>, // Optional "API" keyword
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the integration name
    pub integration_name_span: Span,
}

// ============================================================================
// NOTIFICATION INTEGRATION - Snowflake messaging-bus integration
// ============================================================================
//
// Mirrors the API / Storage / External-Access integration AST shape: a
// small set of typed property spans plus an `extras` slot for
// unrecognized clauses, so consumers can read `enabled`, `provider`,
// `direction`, etc. without re-shaping the AST.

/// CREATE NOTIFICATION INTEGRATION statement.
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] NOTIFICATION INTEGRATION [IF NOT EXISTS]
///   <name> [ENABLED = ...] [TYPE = ...] [DIRECTION = ...]
///   [NOTIFICATION_PROVIDER = ...] [<provider-specific props>]
///   [COMMENT = ...]
/// ```
///
/// Token reference:
/// - `NOTIFICATION` is `Keyword::Notification`
/// - `INTEGRATION` is `Keyword::Integration`
/// - `TYPE` is `Keyword::Type`
/// - `COMMENT` is `Keyword::Comment`
/// - All other property names (`ENABLED`, `DIRECTION`,
///   `NOTIFICATION_PROVIDER`, `AWS_SNS_TOPIC_ARN`, …) are unquoted
///   `Identifier` tokens.
#[derive(Debug, Clone)]
pub struct AstCreateNotificationIntegration {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE NOTIFICATION INTEGRATION statement
    pub span: Span,

    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub notification_span: Span,
    pub integration_span: Span,

    /// Span covering the integration name (possibly qualified).
    pub integration_name_span: Span,

    /// `ENABLED = TRUE | FALSE`
    pub enabled_span: Option<Span>,
    /// `TYPE = QUEUE | EMAIL | WEBHOOK`
    pub type_span: Option<Span>,
    /// `DIRECTION = INBOUND | OUTBOUND`
    pub direction_span: Option<Span>,
    /// `NOTIFICATION_PROVIDER = AWS_SNS | AZURE_EVENT_GRID | GCP_PUBSUB`
    pub notification_provider_span: Option<Span>,
    /// `COMMENT = '...'`
    pub comment_span: Option<Span>,

    /// Every property, in the order written: the ones above and the
    /// provider's (`AWS_SNS_TOPIC_ARN`, `WEBHOOK_URL`, `ALLOWED_RECIPIENTS`, …).
    pub properties: Vec<AstObjectProperty>,
}

/// ALTER NOTIFICATION INTEGRATION statement.
///
/// Syntax variants:
/// - `ALTER NOTIFICATION INTEGRATION [IF EXISTS] <name> SET <property>`
/// - `ALTER NOTIFICATION INTEGRATION <name> UNSET <property>`
/// - `ALTER NOTIFICATION INTEGRATION <name> SET TAG t1 = '...' [, ...]`
/// - `ALTER NOTIFICATION INTEGRATION <name> UNSET TAG t1 [, ...]`
/// - `ALTER NOTIFICATION INTEGRATION <name> RENAME TO <new_name>`
#[derive(Debug, Clone)]
pub struct AstAlterNotificationIntegration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,

    pub alter_span: Span,
    pub notification_span: Span,
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,

    pub actions: Vec<AstAlterNotificationIntegrationAction>,
}

#[derive(Debug, Clone)]
pub struct AstAlterNotificationIntegrationAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstAlterNotificationIntegrationActionKind,
}

#[derive(Debug, Clone)]
pub enum AstAlterNotificationIntegrationActionKind {
    /// `SET ENABLED = TRUE | FALSE`
    SetEnabled {
        set_span: Span,
        property_span: Span,
        eq_span: Span,
        value_span: Span,
    },
    /// `UNSET ENABLED`
    UnsetEnabled {
        unset_span: Span,
        property_span: Span,
    },
    /// `SET COMMENT = '...'`
    SetComment {
        set_span: Span,
        comment_span: Span,
        eq_span: Span,
        value_span: Span,
    },
    /// `UNSET COMMENT`
    UnsetComment {
        unset_span: Span,
        comment_span: Span,
    },
    /// `SET TAG <name> = '<value>' [, …]`
    SetTag {
        set_span: Span,
        tag_span: Span,
        /// Span over the comma-separated tag assignments.
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// `UNSET TAG <name> [, …]`
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// `RENAME TO <new_name>`
    Rename {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// `SET <unknown_property> = <value>` — generic property setter
    /// preserved for forward compatibility. Exposes the property-name
    /// span so consumers can read the name text.
    SetOther {
        set_span: Span,
        property_span: Span,
        eq_span: Span,
        value_span: Span,
    },
    /// `UNSET <unknown_property>` — generic.
    UnsetOther {
        unset_span: Span,
        property_span: Span,
    },
}

/// CREATE SHARE statement (Snowflake).
///
/// Syntax: `CREATE [OR REPLACE] SHARE [IF NOT EXISTS] <name> [COMMENT = '<text>']`
///
/// SHARE creates a data-sharing object that consumer accounts can mount.
/// The accounts list is bound separately via `ALTER SHARE … ADD ACCOUNTS = …`
/// (see [`AstAlterShare`]).
#[derive(Debug, Clone)]
pub struct AstCreateShare {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub share_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    pub comment_span: Option<Span>,
}

/// ALTER SHARE statement (Snowflake).
///
/// Syntax variants:
/// - `ALTER SHARE [IF EXISTS] <name> ADD ACCOUNTS = <account_list>`
/// - `ALTER SHARE [IF EXISTS] <name> REMOVE ACCOUNTS = <account_list>`
/// - `ALTER SHARE [IF EXISTS] <name> SET ACCOUNTS = <account_list>`
/// - `ALTER SHARE [IF EXISTS] <name> SET <property> = <value>`
/// - `ALTER SHARE [IF EXISTS] <name> UNSET <property>`
#[derive(Debug, Clone)]
pub struct AstAlterShare {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub share_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstAlterShareAction,
}

#[derive(Debug, Clone)]
pub struct AstAlterShareAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstAlterShareActionKind,
}

#[derive(Debug, Clone)]
pub enum AstAlterShareActionKind {
    /// ADD ACCOUNTS = <account_list>
    AddAccounts {
        add_span: Span,
        accounts_span: Span,
        account_list_span: Span,
    },
    /// REMOVE ACCOUNTS = <account_list>
    RemoveAccounts {
        remove_span: Span,
        accounts_span: Span,
        account_list_span: Span,
    },
    /// SET ACCOUNTS = <account_list>
    SetAccounts {
        set_span: Span,
        accounts_span: Span,
        account_list_span: Span,
    },
    /// `SET <property> = <value> [, ...]` (generic catch-all)
    Set {
        set_span: Span,
        properties_span: Span,
    },
    /// `UNSET <property> [, ...]`
    Unset {
        unset_span: Span,
        properties_span: Span,
    },
    /// Databricks `ADD [<object kind>] name [COMMENT '…'] [PARTITION (…)]
    /// [AS alias] [WITH HISTORY | WITHOUT HISTORY]`: a table where no kind
    /// is written.
    AddObject {
        add_span: Span,
        kind: AstShareObjectKind,
        /// The kind's words; `None` for a table written without `TABLE`.
        kind_span: Option<Span>,
        object: AstObjectRef,
        /// The string of `COMMENT '…'`.
        comment: Option<Span>,
        /// `PARTITION (…)`, from the word through its `)`: the rows of the
        /// table the share holds.
        partition: Option<Span>,
        /// The name `AS` gives the object in the share.
        shared_as: Option<AstObjectRef>,
        /// `WITH HISTORY` or `WITHOUT HISTORY`.
        history: Option<AstShareHistory>,
        /// The text after what was read, to the statement's end.
        unread: Option<UnreadText>,
    },
    /// Databricks `REMOVE <object kind> name`
    RemoveObject {
        remove_span: Span,
        kind: AstShareObjectKind,
        /// The kind's words; `None` for a table written without `TABLE`.
        kind_span: Option<Span>,
        object: AstObjectRef,
    },
    /// Databricks `[SET] OWNER TO principal`.
    OwnerTo { principal: Span },
    /// Unrecognized action (defensive)
    Unknown(AstUnknownClause),
}

/// What a Databricks `ALTER SHARE … ADD | REMOVE` adds or removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstShareObjectKind {
    Table,
    Schema,
    View,
    MaterializedView,
    Volume,
    Model,
}

/// Whether a table a Databricks share adds is shared with its history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstShareHistory {
    /// `WITH HISTORY`: recipients read earlier versions too.
    With,
    /// `WITHOUT HISTORY`.
    Without,
}

/// CREATE DATASHARE statement (Amazon Redshift).
///
/// `CREATE DATASHARE <name> [SET PUBLICACCESSIBLE [=] TRUE|FALSE] [MANAGEDBY …]`
///
/// A datashare is the cross-account/-cluster data-sharing object; producer
/// clusters add tables/schemas to it (via [`AstAlterDatashare`]) and grant
/// USAGE to consumer namespaces or AWS accounts. Distinct from the Snowflake
/// SHARE object — the cross-account exposure semantics differ, so it is
/// a distinct node.
#[derive(Debug, Clone)]
pub struct AstCreateDatashare {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub datashare_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `SET PUBLICACCESSIBLE [=] TRUE|FALSE` on the CREATE form — Some(value) when present.
    pub publicly_accessible: Option<bool>,
}

/// ALTER DATASHARE statement (Amazon Redshift).
///
/// Syntax variants:
/// - `ALTER DATASHARE <name> ADD { TABLE | SCHEMA } <object>`
/// - `ALTER DATASHARE <name> REMOVE { TABLE | SCHEMA } <object>`
/// - `ALTER DATASHARE <name> SET PUBLICACCESSIBLE [=] TRUE|FALSE`
/// - `ALTER DATASHARE <name> SET INCLUDENEW [=] TRUE|FALSE FOR SCHEMA <schema>`
#[derive(Debug, Clone)]
pub struct AstAlterDatashare {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub datashare_span: Span,
    pub name_span: Span,
    pub action: AstAlterDatashareAction,
}

#[derive(Debug, Clone)]
pub struct AstAlterDatashareAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstAlterDatashareActionKind,
}

/// Object kind referenced by an ADD/REMOVE datashare action. Closed enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstDatashareObjectKind {
    /// `ADD/REMOVE TABLE <name>`
    Table,
    /// `ADD/REMOVE SCHEMA <name>`
    Schema,
}

#[derive(Debug, Clone)]
pub enum AstAlterDatashareActionKind {
    /// `ADD { TABLE | SCHEMA } <object>`
    AddObject {
        add_span: Span,
        object_kind: AstDatashareObjectKind,
        object_kind_span: Span,
        name_span: Span,
    },
    /// `REMOVE { TABLE | SCHEMA } <object>`
    RemoveObject {
        remove_span: Span,
        object_kind: AstDatashareObjectKind,
        object_kind_span: Span,
        name_span: Span,
    },
    /// SET PUBLICACCESSIBLE [=] TRUE|FALSE
    SetPublicAccessible {
        set_span: Span,
        property_span: Span,
        value_span: Span,
        value: bool,
    },
    /// `SET INCLUDENEW [=] TRUE|FALSE FOR SCHEMA <schema>`
    SetIncludeNew {
        set_span: Span,
        property_span: Span,
        value_span: Span,
        value: bool,
        schema_span: Option<Span>,
    },
    /// `SET <other property> …` (generic catch-all)
    SetProperty {
        set_span: Span,
        properties_span: Span,
    },
    /// Unrecognized action (defensive)
    Unknown(AstUnknownClause),
}

/// CREATE SECURITY INTEGRATION statement (Snowflake).
///
/// Syntax: `CREATE [OR REPLACE] SECURITY INTEGRATION [IF NOT EXISTS] <name>
///   TYPE = <type>
///   ENABLED = TRUE|FALSE
///   <type_specific_properties>
///   [COMMENT = '<text>']`
///
/// `TYPE` is OAUTH | EXTERNAL_OAUTH | SAML2 | SCIM and is the discriminant
/// for the type-specific property set (OAUTH_CLIENT, OAUTH_REDIRECT_URI,
/// SAML2_ISSUER, etc.). `TYPE` and `ENABLED` are typed slots because they
/// are universal and security-critical (consumers need them without
/// parsing the body). The remaining properties are captured as
/// an opaque `properties_span` for forward compatibility.
#[derive(Debug, Clone)]
pub struct AstCreateSecurityIntegration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub security_span: Span,
    pub integration_span: Span,
    pub name_span: Span,
    /// Every `<name> [= <value>]` property in declaration order,
    /// including TYPE / ENABLED / COMMENT (which also keep their
    /// dedicated spans below).
    pub properties: Vec<AstObjectProperty>,
    /// `TYPE = <value>` — span covers keyword through value.
    pub type_span: Option<Span>,
    /// `TYPE = <value>` — span covers just the value (e.g. `OAUTH`).
    pub type_value_span: Option<Span>,
    /// `ENABLED = TRUE|FALSE` — span covers keyword through value.
    pub enabled_span: Option<Span>,
    /// `ENABLED = TRUE|FALSE` — span covers just the value.
    pub enabled_value_span: Option<Span>,
    /// `COMMENT = '<text>'` — span covers keyword through value.
    pub comment_span: Option<Span>,
    /// Span covering all post-name property tokens except TYPE / ENABLED /
    /// COMMENT (which have their own typed slots). Empty if no other
    /// properties. Treated as opaque for downstream analysis.
    pub properties_span: Option<Span>,
}

/// CREATE CATALOG INTEGRATION statement (Snowflake): a connection to an
/// external Apache Iceberg catalog.
///
/// ```text
/// CREATE [OR REPLACE] CATALOG INTEGRATION [IF NOT EXISTS] <name>
///   CATALOG_SOURCE = { GLUE | ICEBERG_REST | OBJECT_STORE | POLARIS | … }
///   TABLE_FORMAT = { ICEBERG | DELTA }
///   [ REST_CONFIG = ( … ) ] [ REST_AUTHENTICATION = ( … ) ]
///   ENABLED = { TRUE | FALSE } [ REFRESH_INTERVAL_SECONDS = <n> ] [ COMMENT = '…' ]
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateCatalogIntegration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub catalog_span: Span,
    pub integration_span: Span,
    pub name_span: Span,
    /// Every property in declaration order; a list such as
    /// `REST_AUTHENTICATION = ( … )` keeps its own properties.
    pub properties: Vec<AstObjectProperty>,
}

/// ALTER CATALOG INTEGRATION statement (Snowflake):
/// `ALTER CATALOG INTEGRATION [IF EXISTS] <name> SET <property> = <value> …`.
#[derive(Debug, Clone)]
pub struct AstAlterCatalogIntegration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub catalog_span: Span,
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub set_span: Span,
    /// The properties `SET` writes, as [`AstCreateCatalogIntegration::properties`].
    pub properties: Vec<AstObjectProperty>,
}

/// CREATE MCP SERVER statement (Snowflake): an MCP server Snowflake hosts,
/// whose tools a YAML specification lists.
///
/// ```text
/// CREATE [OR REPLACE] MCP SERVER [IF NOT EXISTS] <name>
///   FROM SPECIFICATION $$<specification_yaml>$$
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateMcpServer {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// The specification string, quotes included.
    pub specification_span: Span,
    /// The specification's text, its quoting removed; `None` where the
    /// string cannot be decoded.
    pub specification: Option<String>,
}

/// CREATE EXTERNAL MCP SERVER statement (Snowflake): a connection to an MCP
/// server outside Snowflake, reached through an API integration.
///
/// ```text
/// CREATE EXTERNAL MCP SERVER <name>
///   WITH DISPLAY_NAME = '…' URL = '…' API_INTEGRATION = <integration>
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateExternalMcpServer {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub external_span: Span,
    pub name_span: Span,
    pub with_span: Option<Span>,
    /// `DISPLAY_NAME`, `URL`, `API_INTEGRATION` and any other property, in
    /// declaration order.
    pub properties: Vec<AstObjectProperty>,
}

/// ALTER SECURITY INTEGRATION statement (Snowflake).
///
/// Syntax: `ALTER SECURITY INTEGRATION [IF EXISTS] <name> { SET | UNSET } <props>`
#[derive(Debug, Clone)]
pub struct AstAlterSecurityIntegration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub security_span: Span,
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstAlterSecurityIntegrationAction,
}

#[derive(Debug, Clone)]
pub struct AstAlterSecurityIntegrationAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstAlterSecurityIntegrationActionKind,
}

/// One entry of a parenthesized property list (`TBLPROPERTIES (…)`):
/// `'key' = value`, `key = value`, `key value`, or a key alone.
#[derive(Debug, Clone)]
pub struct AstTableProperty {
    /// The entry, from its key through its value.
    pub span: Span,
    /// The key as written: a string, or a name with its dotted parts.
    pub key_span: Span,
    /// The value, read as an expression. `None` for a key alone and for a
    /// value that is not one expression.
    pub value: Option<AstExpr>,
    /// The value as written, whatever its shape (`4M`, `LAST`). `None` for a
    /// key alone.
    pub value_span: Option<Span>,
    /// The entries of the list a value's switch is written with (T-SQL
    /// `SYSTEM_VERSIONING = ON (HISTORY_TABLE = h)`), in order; empty for
    /// any other value.
    pub options: Vec<AstTableProperty>,
    /// That switch, the word the list follows (`ON`).
    pub switch: Option<Span>,
}

/// One `<name> [= <value>]` property in a security-integration body.
/// `value_span` is `None` when the property appears without `=`.
#[derive(Debug, Clone)]
pub struct AstObjectProperty {
    pub name_span: Span,
    pub value_span: Option<Span>,
    /// The properties of a value written as a list of them, `( <name> =
    /// <value> … )`; empty for any other value.
    pub properties: Vec<AstObjectProperty>,
    /// Each value of a value written as a list of values, `( <value>, … )`;
    /// empty for any other value.
    pub items: Vec<Span>,
}

impl AstObjectProperty {
    /// The name and the value of `entry`, an entry of a property list.
    pub(crate) fn of_entry(entry: &AstTableProperty) -> Self {
        Self {
            name_span: entry.key_span,
            value_span: entry.value_span,
            properties: Vec::new(),
            items: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum AstAlterSecurityIntegrationActionKind {
    /// `SET <property> = <value> [, ...]`
    Set {
        set_span: Span,
        properties_span: Span,
        /// Parsed `<name> = <value>` pairs within the SET body.
        properties: Vec<AstObjectProperty>,
    },
    /// `UNSET <property> [, ...]`
    Unset {
        unset_span: Span,
        properties_span: Span,
        /// Spans of the property names being unset.
        property_name_spans: Vec<Span>,
    },
    /// RENAME TO <new_name>
    Rename {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// Unrecognized action (defensive)
    Unknown(AstUnknownClause),
}

/// CREATE NETWORK RULE statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] NETWORK RULE [IF NOT EXISTS] <name>
///   TYPE = {IPV4 | IPV6 | AWSVPCEID | AZURELINKID | GCPPSCID | HOST_PORT | PRIVATE_HOST_PORT | COMPUTE_POOL}
///   VALUE_LIST = ('<v>' [, ...])
///   MODE = {INGRESS | INTERNAL_STAGE | SNOWFLAKE_MANAGED_STORAGE_VOLUME | EGRESS}
///   [COMMENT = '<string>']
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateNetworkRule {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub network_span: Span,
    pub rule_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// Every `<name> [= <value>]` property in declaration order.
    pub properties: Vec<AstObjectProperty>,
    /// `TYPE = <value>` — span covers just the value.
    pub type_value_span: Option<Span>,
    /// `MODE = <value>` — span covers just the value.
    pub mode_value_span: Option<Span>,
    /// `VALUE_LIST = (…)` — span covers the parenthesized list.
    pub value_list_span: Option<Span>,
    /// `COMMENT = '<text>'` — span covers keyword through value.
    pub comment_span: Option<Span>,
}

/// ALTER NETWORK RULE statement (Snowflake).
///
/// Syntax: `ALTER NETWORK RULE [IF EXISTS] <name> { SET <props> | UNSET <prop> [, …] }`
#[derive(Debug, Clone)]
pub struct AstAlterNetworkRule {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub network_span: Span,
    pub rule_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstAlterNetworkRuleAction,
}

#[derive(Debug, Clone)]
pub struct AstAlterNetworkRuleAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstAlterNetworkRuleActionKind,
}

#[derive(Debug, Clone)]
pub enum AstAlterNetworkRuleActionKind {
    /// `SET <property> = <value> [...]`
    Set {
        set_span: Span,
        properties: Vec<AstObjectProperty>,
    },
    /// `UNSET <property> [, ...]`
    Unset {
        unset_span: Span,
        property_name_spans: Vec<Span>,
    },
}

/// CREATE RESOURCE MONITOR statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] RESOURCE MONITOR [IF NOT EXISTS] <name> WITH
///   [CREDIT_QUOTA = <num>] [FREQUENCY = {MONTHLY|DAILY|WEEKLY|YEARLY|NEVER}]
///   [START_TIMESTAMP = {<ts>|IMMEDIATELY}] [END_TIMESTAMP = <ts>]
///   [NOTIFY_USERS = (<user> [, ...])]
///   [TRIGGERS ON <pct> PERCENT DO {SUSPEND|SUSPEND_IMMEDIATE|NOTIFY} [...]]
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateResourceMonitor {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub resource_span: Span,
    pub monitor_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `WITH` keyword span (optional in Snowflake's grammar).
    pub with_span: Option<Span>,
    /// Every `<name> [= <value>]` property before the TRIGGERS clause.
    pub properties: Vec<AstObjectProperty>,
    /// `CREDIT_QUOTA = <value>` — span covers just the value.
    pub credit_quota_span: Option<Span>,
    /// `FREQUENCY = <value>` — span covers just the value.
    pub frequency_value_span: Option<Span>,
    /// `NOTIFY_USERS = (…)` — span covers the parenthesized list.
    pub notify_users_span: Option<Span>,
    /// `TRIGGERS ON <pct> PERCENT DO <action>` definitions in order.
    pub triggers: Vec<AstResourceMonitorTrigger>,
}

/// A single `ON <pct> PERCENT DO <action>` resource-monitor trigger.
#[derive(Debug, Clone)]
pub struct AstResourceMonitorTrigger {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub on_span: Span,
    /// The `<pct>` numeric literal span.
    pub threshold_span: Span,
    pub percent_span: Span,
    pub do_span: Span,
    /// `{SUSPEND | SUSPEND_IMMEDIATE | NOTIFY}` action span.
    pub action_span: Span,
}

/// ALTER RESOURCE MONITOR statement (Snowflake).
///
/// Syntax: `ALTER RESOURCE MONITOR [IF EXISTS] <name> SET <props> [TRIGGERS …]`.
/// Snowflake exposes only a `SET` action for resource monitors.
#[derive(Debug, Clone)]
pub struct AstAlterResourceMonitor {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub resource_span: Span,
    pub monitor_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub set_span: Span,
    pub properties: Vec<AstObjectProperty>,
    pub credit_quota_span: Option<Span>,
    pub frequency_value_span: Option<Span>,
    pub notify_users_span: Option<Span>,
    pub triggers: Vec<AstResourceMonitorTrigger>,
    /// A `TRIGGERS` clause was present in the SET body.
    pub triggers_present: bool,
}

/// CREATE COMPUTE POOL statement (Snowflake / Snowpark Container Services).
///
/// Syntax:
/// ```text
/// CREATE COMPUTE POOL [IF NOT EXISTS] <name>
///   MIN_NODES = <n> MAX_NODES = <n> INSTANCE_FAMILY = <family>
///   [AUTO_RESUME = {TRUE|FALSE}] [AUTO_SUSPEND_SECS = <n>]
///   [INITIALLY_SUSPENDED = {TRUE|FALSE}] [COMMENT = '<text>']
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateComputePool {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub compute_span: Span,
    pub pool_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// Every `<name> = <value>` property in the bag.
    pub properties: Vec<AstObjectProperty>,
    /// `INSTANCE_FAMILY = <family>` value span.
    pub instance_family_span: Option<Span>,
    /// `AUTO_RESUME = {TRUE|FALSE}` value span.
    pub auto_resume_span: Option<Span>,
    /// `MIN_NODES = <n>` value span.
    pub min_nodes_span: Option<Span>,
    /// `MAX_NODES = <n>` value span.
    pub max_nodes_span: Option<Span>,
}

/// The action clause of an `ALTER COMPUTE POOL` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstComputePoolAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
    /// `SUSPEND`
    Suspend,
    /// `RESUME`
    Resume,
    /// `STOP ALL`
    StopAll,
}

/// ALTER COMPUTE POOL statement (Snowflake).
///
/// Syntax:
/// ```text
/// ALTER COMPUTE POOL [IF EXISTS] <name>
///   { SET <props> | UNSET <props> | SUSPEND | RESUME | STOP ALL }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterComputePool {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub compute_span: Span,
    pub pool_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstComputePoolAction,
    /// Properties supplied to a `SET` action (empty otherwise).
    pub properties: Vec<AstObjectProperty>,
    /// `INSTANCE_FAMILY = <family>` value span (SET only).
    pub instance_family_span: Option<Span>,
    /// `AUTO_RESUME = {TRUE|FALSE}` value span (SET only).
    pub auto_resume_span: Option<Span>,
}

/// CREATE GIT REPOSITORY statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] GIT REPOSITORY [IF NOT EXISTS] <name>
///   API_INTEGRATION = <integration> ORIGIN = '<url>'
///   [GIT_CREDENTIALS = <secret>] [COMMENT = '<text>']
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateGitRepository {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub git_span: Span,
    pub repository_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// Every `<name> = <value>` property in the bag.
    pub properties: Vec<AstObjectProperty>,
    /// `API_INTEGRATION = <integration>` value span.
    pub api_integration_span: Option<Span>,
    /// `ORIGIN = '<url>'` value span — the external git remote.
    pub origin_span: Option<Span>,
    /// `GIT_CREDENTIALS = <secret>` value span (a secret reference).
    pub git_credentials_span: Option<Span>,
}

/// The action clause of an `ALTER GIT REPOSITORY` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstGitRepositoryAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
    /// `FETCH` — re-pull the latest content from the external origin.
    Fetch,
}

/// ALTER GIT REPOSITORY statement (Snowflake).
///
/// Syntax:
/// ```text
/// ALTER GIT REPOSITORY [IF EXISTS] <name>
///   { SET <props> | UNSET <props> | FETCH }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterGitRepository {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub git_span: Span,
    pub repository_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstGitRepositoryAction,
    /// Properties supplied to a `SET` action (empty otherwise).
    pub properties: Vec<AstObjectProperty>,
    /// `API_INTEGRATION = <integration>` value span (SET only).
    pub api_integration_span: Option<Span>,
    /// `GIT_CREDENTIALS = <secret>` value span (SET only).
    pub git_credentials_span: Option<Span>,
}

/// CREATE IMAGE REPOSITORY statement (Snowflake Snowpark Container Services).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] IMAGE REPOSITORY [IF NOT EXISTS] <name>
///   [COMMENT = '<text>'] [[WITH] TAG (...)]
/// ```
///
/// An image repository is an OCI registry that container services pull images
/// from. It has no governance value-slots (only COMMENT / TAG); recognition is
/// its existence and whether it replaces an existing registry (`or_clause`).
#[derive(Debug, Clone)]
pub struct AstCreateImageRepository {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub image_span: Span,
    pub repository_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// Every `<name> = <value>` property in the bag (COMMENT / TAG).
    pub properties: Vec<AstObjectProperty>,
}

/// The action clause of an `ALTER IMAGE REPOSITORY` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstImageRepositoryAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
}

/// ALTER IMAGE REPOSITORY statement (Snowflake).
///
/// Syntax: `ALTER IMAGE REPOSITORY [IF EXISTS] <name> { SET <props> | UNSET <props> }`
#[derive(Debug, Clone)]
pub struct AstAlterImageRepository {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub image_span: Span,
    pub repository_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstImageRepositoryAction,
    /// Properties supplied to a `SET` action (empty otherwise).
    pub properties: Vec<AstObjectProperty>,
}

/// CREATE STREAMLIT statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] STREAMLIT [IF NOT EXISTS] <name>
///   ROOT_LOCATION = '<stage_path>' MAIN_FILE = '<file>'
///   [QUERY_WAREHOUSE = <wh>] [EXTERNAL_ACCESS_INTEGRATIONS = (...)] ...
/// ```
///
/// A Streamlit object runs a Python app from a stage location. The
/// recognition surface is whether it declares EXTERNAL_ACCESS_INTEGRATIONS
/// (network egress); the rest of the bag is free-form name=value.
#[derive(Debug, Clone)]
pub struct AstCreateStreamlit {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub streamlit_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// Every `<name> = <value>` property in the bag.
    pub properties: Vec<AstObjectProperty>,
    /// `EXTERNAL_ACCESS_INTEGRATIONS = (...)` value span when present.
    pub external_access_integrations_span: Option<Span>,
}

/// The action clause of an `ALTER STREAMLIT` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstStreamlitAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
}

/// ALTER STREAMLIT statement (Snowflake).
///
/// Syntax: `ALTER STREAMLIT [IF EXISTS] <name> { SET <props> | UNSET <props> }`
#[derive(Debug, Clone)]
pub struct AstAlterStreamlit {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub streamlit_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstStreamlitAction,
    /// Properties supplied to a `SET` action (empty otherwise).
    pub properties: Vec<AstObjectProperty>,
    /// `EXTERNAL_ACCESS_INTEGRATIONS = (...)` value span (SET only).
    pub external_access_integrations_span: Option<Span>,
}

/// CREATE SERVICE statement (Snowflake Snowpark Container Services).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] SERVICE [IF NOT EXISTS] <name>
///   IN COMPUTE POOL <pool>
///   { FROM SPECIFICATION <$$…$$ | '…'> | FROM @<stage> SPECIFICATION_FILE = … }
///   [EXTERNAL_ACCESS_INTEGRATIONS = (...)] [AUTO_RESUME = …] [MIN_INSTANCES = …] …
/// ```
///
/// A service runs container workloads on a compute pool. The inline
/// `FROM SPECIFICATION $$…$$` body is YAML — captured for span coverage but not
/// analyzed (it is not SQL). Governance recognition: the compute-pool binding
/// and whether it declares EXTERNAL_ACCESS_INTEGRATIONS (network egress).
#[derive(Debug, Clone)]
pub struct AstCreateService {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub service_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// The `<pool>` name in `IN COMPUTE POOL <pool>` when present.
    pub compute_pool_span: Option<Span>,
    /// Trailing `<name> = <value>` properties (after the FROM clause).
    pub properties: Vec<AstObjectProperty>,
    /// `EXTERNAL_ACCESS_INTEGRATIONS = (...)` value span when present.
    pub external_access_integrations_span: Option<Span>,
}

/// The action clause of an `ALTER SERVICE` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstServiceAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
    /// `RESUME` — starts the service (resumes billing).
    Resume,
    /// `SUSPEND` — stops the service.
    Suspend,
}

/// ALTER SERVICE statement (Snowflake).
///
/// Syntax:
/// ```text
/// ALTER SERVICE [IF EXISTS] <name>
///   { SET <props> | UNSET <props> | RESUME | SUSPEND }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterService {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub service_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstServiceAction,
    /// Properties supplied to a `SET` action (empty otherwise).
    pub properties: Vec<AstObjectProperty>,
    /// `EXTERNAL_ACCESS_INTEGRATIONS = (...)` value span (SET only).
    pub external_access_integrations_span: Option<Span>,
}

/// CREATE NOTEBOOK statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] NOTEBOOK [IF NOT EXISTS] <name>
///   [FROM '<stage_path>'] [MAIN_FILE = '<file>'] [QUERY_WAREHOUSE = <wh>]
///   [EXTERNAL_ACCESS_INTEGRATIONS = (...)] [COMMENT = '<text>'] …
/// ```
///
/// A notebook runs code from a stage location. The optional `FROM '<path>'`
/// clause has no `$$` body, so it is absorbed by the trailing property walk.
/// Governance recognition: whether it declares EXTERNAL_ACCESS_INTEGRATIONS
/// (network egress).
#[derive(Debug, Clone)]
pub struct AstCreateNotebook {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub notebook_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// Every `<name> [= <value>]` property in the bag (incl. the absorbed
    /// `FROM '<path>'` clause).
    pub properties: Vec<AstObjectProperty>,
    /// `EXTERNAL_ACCESS_INTEGRATIONS = (...)` value span when present.
    pub external_access_integrations_span: Option<Span>,
}

/// The action clause of an `ALTER NOTEBOOK` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstNotebookAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
}

/// ALTER NOTEBOOK statement (Snowflake).
///
/// Syntax: `ALTER NOTEBOOK [IF EXISTS] <name> { SET <props> | UNSET <props> }`
#[derive(Debug, Clone)]
pub struct AstAlterNotebook {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub notebook_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstNotebookAction,
    /// Properties supplied to a `SET` action (empty otherwise).
    pub properties: Vec<AstObjectProperty>,
    /// `EXTERNAL_ACCESS_INTEGRATIONS = (...)` value span (SET only).
    pub external_access_integrations_span: Option<Span>,
}

/// CREATE SNAPSHOT statement (Snowflake): a copy of a service's block
/// storage volume.
///
/// Syntax: `CREATE [OR REPLACE] SNAPSHOT [IF NOT EXISTS] <name> FROM SERVICE
/// <service> VOLUME "<volume>" INSTANCE <n> [COMMENT = '<text>'] [[WITH] TAG
/// (…)]`
#[derive(Debug, Clone)]
pub struct AstCreateSnapshot {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub snapshot_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// The service whose volume is copied, after `FROM SERVICE`.
    pub service_span: Option<Span>,
    /// The volume, after `VOLUME`.
    pub volume_span: Option<Span>,
    /// The service instance, after `INSTANCE`.
    pub instance_span: Option<Span>,
    /// Every `<name> [= <value>]` property after the clauses above.
    pub properties: Vec<AstObjectProperty>,
}

/// An instance of a class made (Snowflake): `CREATE [OR REPLACE]
/// SNOWFLAKE.ML.FORECAST [IF NOT EXISTS] m (INPUT_DATA => TABLE(v), …)`. A
/// class on the search path may be named by its last part alone.
#[derive(Debug, Clone)]
pub struct AstCreateClassInstance {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub class: AstObjectRef,
    pub if_not_exists_span: Option<Span>,
    pub name: AstObjectRef,
    /// What its constructor is passed; `Err` where one does not parse.
    pub args: Result<Vec<crate::ast::AstCallArg>, UnreadText>,
}

impl HoldsUnread for AstCreateClassInstance {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Err(unread) = &self.args {
            unread.push_unread(out);
        }
    }
}

/// CREATE CONTACT statement (Snowflake): whom to reach about an object.
///
/// Syntax: `CREATE [OR REPLACE] CONTACT [IF NOT EXISTS] <name> [SET] { USERS
/// = ( '<user>' [, …] ) | EMAIL_DISTRIBUTION_LIST = '<email>' | URL =
/// '<url>' } [COMMENT = '<text>']`
#[derive(Debug, Clone)]
pub struct AstCreateContact {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub contact_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `SET`, where written before the properties.
    pub set_span: Option<Span>,
    pub properties: Vec<AstObjectProperty>,
}

/// What an `ALTER` of a Snowflake object read as a property bag does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstNamedObjectAlterAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
    /// `RENAME TO <new_name>`
    RenameTo { new_name_span: Span },
}

/// `ALTER SNAPSHOT` or `ALTER CONTACT` (Snowflake): `ALTER <kind> [IF EXISTS]
/// <name> { SET <props> | UNSET <props> | RENAME TO <new_name> }`.
#[derive(Debug, Clone)]
pub struct AstAlterNamedObject {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    /// The object's kind word: `SNAPSHOT`, `CONTACT`.
    pub kind_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstNamedObjectAlterAction,
    /// The properties a `SET` or an `UNSET` names (empty otherwise).
    pub properties: Vec<AstObjectProperty>,
}

/// One entry of a CREATE SEMANTIC VIEW `TABLES (...)` block: a logical table
/// the model is built over and the physical table it references.
#[derive(Debug, Clone, Copy)]
pub struct AstSemanticViewTable {
    /// The logical-table name as written before any `AS`.
    pub alias_span: Span,
    /// The physical (referenced) table. Equals `alias_span` when the entry is a
    /// bare table reference with no `AS`.
    pub physical_span: Span,
}

/// CREATE SEMANTIC VIEW statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] SEMANTIC VIEW [IF NOT EXISTS] <name>
///   TABLES ( <logical_table> [, ...] )
///   [ RELATIONSHIPS (...) ] [ FACTS (...) ]
///   [ DIMENSIONS (...) ] [ METRICS (...) ]
///   [ COMMENT = '...' ] [ [WITH] EXTENSION (...) ]
/// ```
///
/// The TABLES block is decomposed into the base-table access surface; the
/// RELATIONSHIPS / FACTS / DIMENSIONS / METRICS blocks are captured as opaque
/// balanced-paren spans (presence is what is recognized; their inner
/// expressions are not analyzed). Trailing properties are absorbed to the
/// statement terminator.
#[derive(Debug, Clone)]
pub struct AstCreateSemanticView {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// The base-table access surface (TABLES block entries).
    pub tables: Vec<AstSemanticViewTable>,
    /// `RELATIONSHIPS (...)` block span when present (opaque).
    pub relationships_span: Option<Span>,
    /// `FACTS (...)` block span when present (opaque).
    pub facts_span: Option<Span>,
    /// `DIMENSIONS (...)` block span when present (opaque).
    pub dimensions_span: Option<Span>,
    /// `METRICS (...)` block span when present (opaque).
    pub metrics_span: Option<Span>,
}

/// The action clause of an `ALTER SEMANTIC VIEW` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSemanticViewAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
    /// `RENAME TO <name>`
    Rename { new_name_span: Span },
}

/// ALTER SEMANTIC VIEW statement (Snowflake).
///
/// Syntax:
/// ```text
/// ALTER SEMANTIC VIEW [IF EXISTS] <name>
///   { SET <props> | UNSET <props> | RENAME TO <name> }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterSemanticView {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstSemanticViewAction,
}

/// CREATE CORTEX SEARCH SERVICE statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] CORTEX SEARCH SERVICE [IF NOT EXISTS] <name>
///   ON <col> [ATTRIBUTES <col> [, ...]] WAREHOUSE = <wh>
///   TARGET_LAG = '<lag>' [EMBEDDING_MODEL = '<model>'] [COMMENT = '<text>']
///   AS <query>
/// ```
///
/// The leading ON/ATTRIBUTES clauses and the WAREHOUSE/TARGET_LAG/COMMENT
/// properties are absorbed by the property walk; the governable EMBEDDING_MODEL
/// value is pulled out by name. The `AS <query>` body is captured as an opaque
/// span (recognized, not analyzed) so the inner SELECT is not fragmented into a
/// mis-analyzed standalone statement.
#[derive(Debug, Clone)]
pub struct AstCreateCortexSearchService {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `EMBEDDING_MODEL = '<model>'` value span when present.
    pub embedding_model_span: Option<Span>,
    /// The query the service indexes (`AS <query>`); its text where it is
    /// not one query.
    pub query: Option<Result<Box<AstStmt>, UnreadText>>,
}

impl HoldsUnread for AstCreateCortexSearchService {
    fn push_unread(&self, out: &mut Vec<Span>) {
        if let Some(query) = &self.query {
            push_query_unread(query, out);
        }
    }
}

/// The action clause of an `ALTER CORTEX SEARCH SERVICE` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstCortexSearchServiceAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
    /// `RESUME [INDEXING | SERVING]`
    Resume { scope: Option<AstCortexSearchScope> },
    /// `SUSPEND [INDEXING | SERVING]`
    Suspend { scope: Option<AstCortexSearchScope> },
}

/// The layer of a Cortex Search service a `SUSPEND` or `RESUME` names;
/// with none written, both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AstCortexSearchScope {
    /// `INDEXING`: the refreshes that keep the index up to date.
    Indexing,
    /// `SERVING`: the queries the service answers.
    Serving,
}

/// ALTER CORTEX SEARCH SERVICE statement (Snowflake).
///
/// Syntax:
/// ```text
/// ALTER CORTEX SEARCH SERVICE [IF EXISTS] <name>
///   { SET <props> | UNSET <props> | RESUME | SUSPEND }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterCortexSearchService {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstCortexSearchServiceAction,
    /// `SET EMBEDDING_MODEL = '<model>'` value span (SET only).
    pub embedding_model_span: Option<Span>,
}

/// CREATE APPLICATION statement (Snowflake Native Apps — consumer install).
///
/// Syntax:
/// ```text
/// CREATE APPLICATION <name>
///   FROM { APPLICATION PACKAGE <pkg> | LISTING <listing> }
///   [ USING '<path>' ] [ DEBUG_MODE = { TRUE | FALSE } ] [ COMMENT = '...' ]
/// ```
///
/// Installs a provider's application code into the account. The FROM source is
/// the supply-chain provenance (a LISTING is external marketplace code); the
/// USING/DEBUG_MODE/COMMENT properties are absorbed by the property walk.
#[derive(Debug, Clone)]
pub struct AstCreateApplication {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// The app was installed `FROM LISTING` (external marketplace) rather than
    /// `FROM APPLICATION PACKAGE`.
    pub from_listing: bool,
    /// The source package / listing name span when a FROM clause is present.
    pub source_name_span: Option<Span>,
    /// `DEBUG_MODE = <value>` value span when present.
    pub debug_mode_span: Option<Span>,
}

/// The action clause of an `ALTER APPLICATION` / `ALTER APPLICATION PACKAGE`
/// statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstApplicationAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
    /// Any other recognized alter form (UPGRADE, ADD VERSION, …), consumed to
    /// the statement terminator.
    Other,
}

/// ALTER APPLICATION statement (Snowflake Native Apps).
///
/// Syntax:
/// ```text
/// ALTER APPLICATION [IF EXISTS] <name>
///   { SET <props> | UNSET <props> | UPGRADE ... | ... }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterApplication {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstApplicationAction,
    /// `SET DEBUG_MODE = <value>` value span (SET only).
    pub debug_mode_span: Option<Span>,
}

/// CREATE APPLICATION PACKAGE statement (Snowflake Native Apps — provider
/// container that bundles the app for distribution).
///
/// Syntax:
/// ```text
/// CREATE APPLICATION PACKAGE [IF NOT EXISTS] <name>
///   [ COMMENT = '...' ] [ DISTRIBUTION = { INTERNAL | EXTERNAL } ] ...
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateApplicationPackage {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `DISTRIBUTION = <value>` value span when present.
    pub distribution_span: Option<Span>,
}

/// ALTER APPLICATION PACKAGE statement (Snowflake Native Apps).
///
/// Syntax:
/// ```text
/// ALTER APPLICATION PACKAGE [IF EXISTS] <name>
///   { SET <props> | UNSET <props> | ADD VERSION ... | ... }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterApplicationPackage {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstApplicationAction,
    /// `SET DISTRIBUTION = <value>` value span (SET only).
    pub distribution_span: Option<Span>,
}

/// CREATE LISTING statement (Snowflake Marketplace / data exchange).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] [EXTERNAL] LISTING [IF NOT EXISTS] <name>
///   [ { SHARE <share> | APPLICATION PACKAGE <pkg> } ]
///   [ AS { '<manifest>' | $$ <manifest> $$ } ]
///   [ PUBLISH = { TRUE | FALSE } ] [ REVIEW = ... ] [ COMMENT = '...' ]
/// ```
///
/// EXTERNAL publishes the listing to the public Snowflake Marketplace (data
/// leaves the org); PUBLISH makes it live. The AS manifest body is consumed
/// (recognized, not analyzed) so a `$$` YAML body does not fragment.
#[derive(Debug, Clone)]
pub struct AstCreateListing {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `EXTERNAL` — published to the public Marketplace (vs an internal data
    /// exchange listing).
    pub is_external: bool,
    /// The shared object name (`SHARE <share>` / `APPLICATION PACKAGE <pkg>`) —
    /// what the listing exposes.
    pub shared_object_span: Option<Span>,
    /// `PUBLISH = <value>` value span when present.
    pub publish_span: Option<Span>,
}

/// The action clause of an `ALTER LISTING` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstListingAction {
    /// `SET <props>`
    Set,
    /// `UNSET <props>`
    Unset,
    /// `PUBLISH`: the listing becomes discoverable.
    Publish,
    /// `UNPUBLISH`: new consumers no longer discover the listing.
    Unpublish,
    /// Any other recognized alter form (`REVIEW`, `ADD VERSION`,
    /// `AS <manifest>`, `RENAME`, …), consumed to the statement terminator.
    Other,
}

/// ALTER LISTING statement (Snowflake Marketplace).
///
/// Syntax:
/// ```text
/// ALTER LISTING [IF EXISTS] <name>
///   { SET <props> | UNSET <props> | PUBLISH | UNPUBLISH
///   | AS <manifest> [ PUBLISH = … ] [ … ] | ... }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterListing {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstListingAction,
    /// The value span of the `PUBLISH = <value>` written after `SET` or
    /// after `AS <manifest>`.
    pub publish_span: Option<Span>,
}

/// CREATE MANAGED ACCOUNT statement (Snowflake reader account).
///
/// Syntax:
/// ```text
/// CREATE MANAGED ACCOUNT <name>
///   ADMIN_NAME = <user> ADMIN_PASSWORD = '<pw>' TYPE = READER [COMMENT = '...']
/// ```
///
/// A managed (reader) account consumes shares without being a Snowflake
/// customer — a data-egress-to-outsiders surface. The credential properties are
/// parsed but the secret value is never captured; only the TYPE value is
/// surfaced.
#[derive(Debug, Clone)]
pub struct AstCreateManagedAccount {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `TYPE = <value>` value span when present (normally `READER`).
    pub account_type_span: Option<Span>,
}

/// Snowflake client file-transfer command (PUT / GET / REMOVE / LIST).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstStageFileCommandKind {
    /// `PUT file://<local> @<stage>` — upload a local file to a stage.
    Put,
    /// `GET @<stage> file://<local>` — download stage files to the client.
    Get,
    /// `REMOVE @<stage>` (alias `RM`) — delete files from a stage.
    Remove,
    /// `LIST @<stage>` (alias `LS`) — list files in a stage.
    List,
}

/// A client file command: `PUT`, `GET`, `REMOVE` (`RM`) or `LIST` (`LS`).
/// Snowflake writes the files as a stage (`PUT file:///a.csv @s`, `GET @s
/// file:///out/`); Databricks writes them as a volume path or storage URL
/// (`PUT '/tmp/a.csv' INTO '/Volumes/c/s/v/a.csv' OVERWRITE`, `GET '…' TO
/// '…'`, `LIST 's3://b/d' WITH (CREDENTIAL c) LIMIT 10`).
#[derive(Debug, Clone)]
pub struct AstStageFileCommand {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstStageFileCommandKind,
    /// Where the files are on the platform.
    pub files: Option<AstStageFiles>,
    /// The client's path: the file `PUT` uploads, the directory `GET`
    /// writes to. An unquoted `file://…`, or a string.
    pub local_path: Option<Span>,
    /// `NAME = value` options (`PARALLEL = 4`, `PATTERN = '.*csv'`).
    pub options: Vec<AstCopyOption>,
    /// A bare `OVERWRITE`.
    pub overwrite_span: Option<Span>,
    /// The credential of `WITH (CREDENTIAL name)`.
    pub credential: Option<AstObjectRef>,
    /// The value of `LIMIT n`.
    pub limit_span: Option<Span>,
    /// What follows that no reader of the statement takes.
    pub unread: Option<UnreadText>,
}

/// Where the files of a client file command are on the platform.
#[derive(Debug, Clone)]
pub enum AstStageFiles {
    /// A stage: `@name[/path]`, `@~[/path]` or `@%table[/path]`, bare or in
    /// a string (`'@"my stage"/a b'`). `stage` is the named stage, `None`
    /// for a user or table stage.
    Stage {
        span: Span,
        stage: Option<AstStageRef>,
    },
    /// A volume path or storage URL, written as a string.
    Path { span: Span },
}

/// Whose files a stage reference names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum StageOwner {
    /// A stage of its own: `@s`.
    Named,
    /// A table: `@%t`.
    Table,
    /// The user: `@~`.
    User,
}

impl AstStageRef {
    /// Whose stage it is, as its name's kind says.
    pub fn owner(&self) -> StageOwner {
        match self.name.name_kind {
            AstTableNameKind::TableStage => StageOwner::Table,
            AstTableNameKind::UserStage => StageOwner::User,
            AstTableNameKind::Stage
            | AstTableNameKind::Catalog
            | AstTableNameKind::LocalTemp
            | AstTableNameKind::GlobalTemp
            | AstTableNameKind::TableVariable
            | AstTableNameKind::Rowset
            | AstTableNameKind::Templated
            | AstTableNameKind::Location
            | AstTableNameKind::StatementResult => StageOwner::Named,
        }
    }
}

/// A Snowflake stage reference `@name[/path]`, `@%table[/path]` or
/// `@~[/path]`.
#[derive(Debug, Clone)]
pub struct AstStageRef {
    /// The stage's name, without its `@`, as the shared reader reads an
    /// object name; its name kind is [`AstTableNameKind::Stage`]. For a
    /// table's own stage the table's name ([`AstTableNameKind::TableStage`]);
    /// for the user's, the `@~` ([`AstTableNameKind::UserStage`]).
    pub name: AstObjectRef,
    /// The path written against the name, from its `/`.
    pub path: Option<Span>,
}

/// Snowflake `CREATE [OR REPLACE] [SECURE] EXTERNAL FUNCTION <name> (<args>)
///   RETURNS <type> [modifiers] API_INTEGRATION = <int> [HEADERS …]
///   [CONTEXT_HEADERS …] [REQUEST_TRANSLATOR …] [RESPONSE_TRANSLATOR …]
///   AS '<url>'`.
///
/// An external function ships row data to an arbitrary external HTTPS endpoint
/// (the `AS '<url>'` proxy/resource) through an API integration — a data-egress
/// surface. The endpoint URL, API integration, SECURE flag, and the request/
/// response translators are the recognition surface; which endpoints are
/// trusted is the consumer's policy.
#[derive(Debug, Clone)]
pub struct AstCreateExternalFunction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// `SECURE` span when present.
    pub secure_span: Option<Span>,
    /// The (possibly qualified) function name.
    pub name_span: Span,
    /// `API_INTEGRATION = <name>` value span — the integration authorizing
    /// the outbound call. Required by Snowflake; `None` if malformed.
    pub api_integration_span: Option<Span>,
    /// `AS '<url>'` endpoint span (the proxy/resource URL — the egress target).
    pub endpoint_url_span: Option<Span>,
    /// `HEADERS = ( … )` clause span when present (custom request headers can
    /// carry secrets).
    pub headers_span: Option<Span>,
    /// `CONTEXT_HEADERS = ( … )` clause span when present.
    pub context_headers_span: Option<Span>,
    /// `REQUEST_TRANSLATOR = <udf>` value span when present.
    pub request_translator_span: Option<Span>,
    /// `RESPONSE_TRANSLATOR = <udf>` value span when present.
    pub response_translator_span: Option<Span>,
}

/// The file-location argument of `EXECUTE IMMEDIATE FROM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstEifLocationKind {
    /// `@[<namespace>.]<stage>/<path>/<file>` — an absolute stage path.
    StagePath,
    /// A quoted (`'…'` / `$$…$$`) relative path resolved against the
    /// executing file's stage (`./file.sql`, `../file.sql`).
    RelativePath,
}

/// Snowflake `EXECUTE IMMEDIATE FROM <file_location>
///   [ USING ( <key> => <value> [, …] ) ] [ DRY_RUN = { TRUE | FALSE } ]`.
///
/// Executes SQL loaded from a stage file. The file location (stage path vs
/// relative path) and the `DRY_RUN` flag are the recognition surface; which
/// stages are trusted is the consumer's policy.
#[derive(Debug, Clone)]
pub struct AstExecuteImmediateFrom {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the EXECUTE keyword.
    pub execute_span: Span,
    /// Span covering the IMMEDIATE keyword.
    pub immediate_span: Span,
    /// Span covering the FROM keyword.
    pub from_span: Span,
    /// Whether the location is a stage path (`@…`) or a relative path.
    pub location_kind: AstEifLocationKind,
    /// Span of the file-location argument (the `@…` run or the quoted path).
    pub location_span: Span,
    /// Span covering the USING keyword, when present.
    pub using_span: Option<Span>,
    /// Spans of the USING template-variable keys (`<key>` in `<key> => <value>`).
    pub using_keys: Vec<Span>,
    /// `DRY_RUN = TRUE | FALSE` value when present; `None` when the clause
    /// is absent (defaults to executing).
    pub dry_run: Option<bool>,
    /// Span covering the DRY_RUN keyword, when present.
    pub dry_run_span: Option<Span>,
}

/// CREATE ACCOUNT statement (Snowflake org-level account provisioning).
///
/// Syntax:
/// ```text
/// CREATE ACCOUNT <name> ADMIN_NAME = <user>
///   { ADMIN_PASSWORD = '<pw>' | ADMIN_RSA_PUBLIC_KEY = '<key>' }
///   [FIRST_NAME = ...] [EMAIL = ...] EDITION = <edition> [...]
/// ```
///
/// Provisions a new account in the organization. The credential properties are
/// parsed but never captured; recognition is the statement itself.
#[derive(Debug, Clone)]
pub struct AstCreateAccount {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
}

/// CREATE ALERT statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] ALERT [IF NOT EXISTS] <name>
///   [WAREHOUSE = <wh>] SCHEDULE = '<schedule>' [COMMENT = '<text>']
///   IF (EXISTS ( <condition_query> ))
///   THEN <action_statement>
/// ```
///
/// The condition query and action statement are recursively parsed so they
/// are recognized as part of the alert (not fragmented into mis-analyzed
/// standalone statements). Mirrors the TASK body model.
#[derive(Debug, Clone)]
pub struct AstCreateAlert {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub alert_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `<name> [= <value>]` properties before the IF clause.
    pub properties: Vec<AstObjectProperty>,
    /// `WAREHOUSE = <value>` — span covers just the value.
    pub warehouse_span: Option<Span>,
    /// `SCHEDULE = <value>` — span covers just the value.
    pub schedule_span: Option<Span>,
    /// `COMMENT = <value>` — span covers just the value.
    pub comment_span: Option<Span>,
    /// `IF` keyword span.
    pub if_span: Option<Span>,
    /// `( EXISTS ( <statement> ) )` condition span (balanced parens).
    pub condition_span: Option<Span>,
    /// The statement the condition's `EXISTS ( … )` holds (a SELECT, SHOW or
    /// CALL), or the condition's text, unread, where it did not read.
    pub condition: Option<Result<Box<AstStmt>, UnreadText>>,
    /// `THEN` keyword span.
    pub then_span: Option<Span>,
    /// The action SQL after THEN: `Ok` when parsed, `Err(span)` when the
    /// body could not be parsed, `None` when absent.
    pub action: Option<Result<Box<AstStmt>, UnreadText>>,
}

/// ALTER ALERT statement (Snowflake).
///
/// Syntax:
/// ```text
/// ALTER ALERT [IF EXISTS] <name>
///   { RESUME | SUSPEND | SET <props> | UNSET <props>
///   | MODIFY CONDITION EXISTS ( <query> ) | MODIFY ACTION <statement> }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterAlert {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub alert_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstAlterAlertAction,
}

#[derive(Debug, Clone)]
pub struct AstAlterAlertAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstAlterAlertActionKind,
}

#[derive(Debug, Clone)]
pub enum AstAlterAlertActionKind {
    /// RESUME
    Resume { resume_span: Span },
    /// SUSPEND
    Suspend { suspend_span: Span },
    /// `SET <property> = <value> [...]`
    Set {
        set_span: Span,
        properties: Vec<AstObjectProperty>,
    },
    /// `UNSET <property> [, ...]`
    Unset {
        unset_span: Span,
        property_name_spans: Vec<Span>,
    },
    /// `MODIFY CONDITION EXISTS ( <statement> )`
    ModifyCondition {
        modify_span: Span,
        condition_span: Span,
        /// The statement the `EXISTS ( … )` holds (a SELECT, SHOW or CALL), or
        /// the condition's text, unread, where it did not read.
        condition: Result<Box<AstStmt>, UnreadText>,
    },
    /// MODIFY ACTION <action_statement>
    ModifyAction {
        modify_span: Span,
        action_span: Span,
        body: Result<Box<AstStmt>, UnreadText>,
    },
}

impl AstAlterAlertActionKind {
    /// The condition it gives, where that is read.
    pub fn condition(&self) -> Option<&AstStmt> {
        match self {
            Self::ModifyCondition { condition, .. } => condition.as_deref().ok(),
            Self::Resume { .. }
            | Self::Suspend { .. }
            | Self::Set { .. }
            | Self::Unset { .. }
            | Self::ModifyAction { .. } => None,
        }
    }
}

/// CREATE DATA METRIC FUNCTION statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] [SECURE] DATA METRIC FUNCTION [IF NOT EXISTS]
///   <name> (<arg> TABLE(<col> <type>) [, ...]) RETURNS NUMBER [[NOT] NULL]
///   [LANGUAGE SQL] [COMMENT = '<string>'] AS '<expression>'
/// ```
///
/// The body is a query, or one expression, over the arguments: each is a
/// table of the columns it lists.
#[derive(Debug, Clone)]
pub struct AstCreateDataMetricFunction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// `SECURE` modifier — hides the function definition.
    pub secure_span: Option<Span>,
    /// `DATA` / `METRIC` are Identifier tokens; `FUNCTION` is a Keyword.
    pub data_span: Span,
    pub metric_span: Span,
    pub function_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// The `(<arg> TABLE(...))` argument list (balanced-paren span).
    pub params_span: Span,
    /// The arguments, in the order written.
    pub params: Vec<AstProcedureParam>,
    /// `COMMENT = '<text>'` value span.
    pub comment_span: Option<Span>,
    /// What follows `AS`, where it is written.
    pub body: Option<AstRoutineBody>,
}

/// CREATE SECRET statement (Snowflake).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] SECRET [IF NOT EXISTS] <name>
///   TYPE = {OAUTH2 | PASSWORD | GENERIC_STRING | SYMMETRIC_KEY | CLOUD_PROVIDER_TOKEN}
///   <type_specific_properties> [COMMENT = '<string>']
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateSecret {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub secret_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// Every `<name> [= <value>]` property in declaration order,
    /// including TYPE / COMMENT (which also keep dedicated spans below).
    pub properties: Vec<AstObjectProperty>,
    /// `TYPE = <value>` — span covers just the value (e.g. `OAUTH2`).
    pub type_value_span: Option<Span>,
    /// `COMMENT = '<text>'` — span covers keyword through value.
    pub comment_span: Option<Span>,
}

/// ALTER SECRET statement (Snowflake).
///
/// Syntax: `ALTER SECRET [IF EXISTS] <name> { SET <props> | UNSET COMMENT }`
#[derive(Debug, Clone)]
pub struct AstAlterSecret {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub secret_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstAlterSecretAction,
}

#[derive(Debug, Clone)]
pub struct AstAlterSecretAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstAlterSecretActionKind,
}

#[derive(Debug, Clone)]
pub enum AstAlterSecretActionKind {
    /// `SET <property> = <value> [...]`
    Set {
        set_span: Span,
        /// Parsed `<name> = <value>` pairs within the SET body.
        properties: Vec<AstObjectProperty>,
    },
    /// `UNSET <property> [, ...]`
    Unset {
        unset_span: Span,
        /// Spans of the property names being unset.
        property_name_spans: Vec<Span>,
    },
}

/// ALTER REPLICATION GROUP statement (Snowflake).
///
/// Syntax variants:
/// - `ALTER REPLICATION GROUP [IF EXISTS] <name> SET <property> = <value>`
/// - `ALTER REPLICATION GROUP [IF EXISTS] <name> ADD <list> TO ALLOWED_DATABASES`
/// - `ALTER REPLICATION GROUP [IF EXISTS] <name> REMOVE <list> FROM ALLOWED_DATABASES`
#[derive(Debug, Clone)]
pub struct AstAlterReplicationGroup {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub replication_span: Span,
    pub group_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstReplicationFailoverGroupAction,
}

/// ALTER FAILOVER GROUP statement (Snowflake).
///
/// Same syntactic shape as ALTER REPLICATION GROUP; kept as a separate
/// AstStmt variant so consumers can tell the two surfaces apart.
#[derive(Debug, Clone)]
pub struct AstAlterFailoverGroup {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub failover_span: Span,
    pub group_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstReplicationFailoverGroupAction,
}

/// Shared action shape for ALTER REPLICATION GROUP and ALTER FAILOVER GROUP.
#[derive(Debug, Clone)]
pub struct AstReplicationFailoverGroupAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstReplicationFailoverGroupActionKind,
}

#[derive(Debug, Clone)]
pub enum AstReplicationFailoverGroupActionKind {
    /// `SET <property> = <value> [, ...]`
    Set {
        set_span: Span,
        properties_span: Span,
    },
    /// `UNSET <property> [, ...]`
    Unset {
        unset_span: Span,
        properties_span: Span,
    },
    /// `ADD <list> TO ALLOWED_DATABASES` (or ALLOWED_INTEGRATION_TYPES, etc.)
    AddTo {
        add_span: Span,
        list_span: Span,
        to_span: Span,
        target_span: Span,
    },
    /// `REMOVE <list> FROM ALLOWED_DATABASES` (or other allowed-* list)
    RemoveFrom {
        remove_span: Span,
        list_span: Span,
        from_span: Span,
        target_span: Span,
    },
    /// `MOVE DATABASES <list> TO REPLICATION GROUP <name>`
    Move { move_span: Span, body_span: Span },
    /// `REFRESH`: a secondary group copies the primary's objects now.
    Refresh { refresh_span: Span },
    /// `SUSPEND [IMMEDIATE]`: a secondary group stops its scheduled
    /// refreshes; `IMMEDIATE` also cancels one in progress.
    Suspend {
        suspend_span: Span,
        immediate_span: Option<Span>,
    },
    /// `RESUME`: a secondary group starts its scheduled refreshes again.
    Resume { resume_span: Span },
    /// `PRIMARY`: a secondary failover group becomes the primary.
    Primary { primary_span: Span },
    /// `RENAME TO <new_name>`
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
    /// Unrecognized action (defensive)
    Unknown(AstUnknownClause),
}

/// CREATE REPLICATION GROUP / CREATE FAILOVER GROUP statement (Snowflake).
/// Span-only; the two group types share an identical CREATE grammar, so one
/// AST variant carries both with `group_type_span` as the discriminator.
///
/// Primary form: `CREATE {REPLICATION|FAILOVER} GROUP [IF NOT EXISTS] <name>
///   OBJECT_TYPES = … [ALLOWED_DATABASES = …] [ALLOWED_SHARES = …]
///   ALLOWED_ACCOUNTS = <org>.<acct> [, …] [IGNORE EDITION CHECK]
///   [REPLICATION_SCHEDULE = '…'] …`
/// Secondary form: `… <name> AS REPLICA OF <org>.<acct>.<group>`.
///
/// `ALLOWED_ACCOUNTS` is the cross-account egress primitive (which accounts
/// may replicate this data).
#[derive(Debug, Clone)]
pub struct AstCreateReplicationFailoverGroup {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// `REPLICATION` or `FAILOVER` (Identifier) — the group-type discriminator.
    pub group_type_span: Span,
    pub group_keyword_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub name_span: Span,
    /// `AS REPLICA OF <source>` secondary form — the source group span.
    /// Presence marks this as a secondary (replica) group.
    pub replica_source_span: Option<Span>,
    /// `OBJECT_TYPES = <list>` value span.
    pub object_types_span: Option<Span>,
    /// `ALLOWED_DATABASES = <list>` value span.
    pub allowed_databases_span: Option<Span>,
    /// `ALLOWED_SHARES = <list>` value span.
    pub allowed_shares_span: Option<Span>,
    /// `ALLOWED_ACCOUNTS = <org.acct list>` value span — the egress targets.
    pub allowed_accounts_span: Option<Span>,
    /// `REPLICATION_SCHEDULE = '<schedule>'` value span.
    pub replication_schedule_span: Option<Span>,
}

/// DROP NOTIFICATION INTEGRATION statement.
///
/// Syntax: `DROP NOTIFICATION INTEGRATION [IF EXISTS] <name>`
#[derive(Debug, Clone)]
pub struct AstDropNotificationIntegration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,

    pub drop_span: Span,
    pub notification_span: Span,
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,

    pub integration_name_span: Span,
}

// ============================================================================
// STORAGE INTEGRATION - Cloud storage access configuration
// ============================================================================

/// CREATE STORAGE INTEGRATION statement.
///
/// Creates a storage integration that stores cloud provider credentials and
/// access configuration for external stages. Supported providers: S3, GCS, Azure.
///
/// Storage integrations enable:
/// - Secure credential management without hardcoding in stage definitions
/// - Centralized access control via allowed/blocked location lists
/// - Private connectivity options (PrivateLink) for enhanced security
///
/// Syntax: CREATE [OR REPLACE] STORAGE INTEGRATION [IF NOT EXISTS] name
///         TYPE = EXTERNAL_STAGE
///         STORAGE_PROVIDER = 'S3' | 'S3GOV' | 'S3CHINA' | 'GCS' | 'AZURE'
///         <cloud_provider_params>
///         ENABLED = TRUE | FALSE
///         STORAGE_ALLOWED_LOCATIONS = ('url' [, 'url' ...])
///         [STORAGE_BLOCKED_LOCATIONS = ('url' [, 'url' ...])]
///         [COMMENT = 'string']
///
/// Cloud provider params:
/// - AWS: `STORAGE_AWS_ROLE_ARN, [STORAGE_AWS_EXTERNAL_ID], [STORAGE_AWS_OBJECT_ACL], [USE_PRIVATELINK_ENDPOINT]`
/// - Azure: `AZURE_TENANT_ID, [USE_PRIVATELINK_ENDPOINT]`
/// - GCS: (no additional required params)
#[derive(Debug, Clone)]
pub struct AstCreateStorageIntegration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxCreateStorageIntegrationId>,

    // Keyword spans
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub storage_span: Span,
    pub integration_span: Span,

    pub integration_name_span: Span,

    // Required property spans (cover "PROP = value")
    pub type_span: Option<Span>,
    pub storage_provider_span: Option<Span>,
    pub enabled_span: Option<Span>,
    pub storage_allowed_locations_span: Option<Span>,

    // Optional property spans
    pub storage_blocked_locations_span: Option<Span>,
    pub comment_span: Option<Span>,

    // AWS-specific property spans
    pub storage_aws_role_arn_span: Option<Span>,
    pub storage_aws_external_id_span: Option<Span>,
    pub storage_aws_object_acl_span: Option<Span>,

    // Azure-specific property spans
    pub azure_tenant_id_span: Option<Span>,

    // Common optional property spans
    pub use_privatelink_endpoint_span: Option<Span>,
}

/// ALTER STORAGE INTEGRATION statement.
///
/// Modifies properties of an existing storage integration.
///
/// Syntax:
/// ```text
/// ALTER [STORAGE] INTEGRATION [IF EXISTS] name SET ...
/// ALTER [STORAGE] INTEGRATION [IF EXISTS] name SET TAG ...
/// ALTER [STORAGE] INTEGRATION name UNSET TAG ...
/// ALTER [STORAGE] INTEGRATION [IF EXISTS] name UNSET ...
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterStorageIntegration {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxAlterStorageIntegrationStmtId>,
    pub alter_span: Span,
    pub storage_span: Option<Span>, // Optional STORAGE keyword
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action_span: Span,
    pub actions: Vec<AstAlterStorageIntegrationAction>,
}

#[derive(Debug, Clone)]
pub struct AstAlterStorageIntegrationAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxAlterStorageIntegrationActionId>,
    pub kind: AstAlterStorageIntegrationActionKind,
}

#[derive(Debug, Clone)]
pub enum AstAlterStorageIntegrationActionKind {
    /// SET ENABLED = TRUE|FALSE
    SetEnabled {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// UNSET ENABLED
    UnsetEnabled {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// SET STORAGE_ALLOWED_LOCATIONS = (...)
    SetStorageAllowedLocations {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET STORAGE_BLOCKED_LOCATIONS = (...)
    SetStorageBlockedLocations {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// UNSET STORAGE_BLOCKED_LOCATIONS
    UnsetStorageBlockedLocations {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// SET STORAGE_AWS_ROLE_ARN = '...'
    SetAwsRoleArn {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET STORAGE_AWS_EXTERNAL_ID = '...'
    SetAwsExternalId {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET STORAGE_AWS_OBJECT_ACL = '...'
    SetAwsObjectAcl {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET AZURE_TENANT_ID = '...'
    SetAzureTenantId {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET USE_PRIVATELINK_ENDPOINT = TRUE|FALSE
    SetUsePrivatelinkEndpoint {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET ACTIVE = '<storage_location_name>': the location a
    /// multi-location storage integration uses.
    SetActive {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET COMMENT = '...'
    SetComment {
        set_span: Option<Span>,
        comment_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Span,
    },

    /// SET TAG tag_name = 'tag_value' [, ...]
    SetTag {
        set_span: Option<Span>,
        tag_span: Span,
        tags_value_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET TAG tag_name [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Span,
        tag_names_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
}

/// DROP INTEGRATION (STORAGE) statement.
///
/// Removes a storage integration from the account.
/// Note: Can use either "DROP STORAGE INTEGRATION" or "DROP INTEGRATION" syntax.
///
/// Syntax: `DROP [STORAGE] INTEGRATION [IF EXISTS] name`
#[derive(Debug, Clone)]
pub struct AstDropStorageIntegration {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire `DROP [STORAGE] INTEGRATION` statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropStorageIntegrationId>,

    // Keyword spans
    pub drop_span: Span,
    pub storage_span: Option<Span>, // Optional STORAGE keyword
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the integration name
    pub integration_name_span: Span,
}

// ============================================================================
// EXTERNAL ACCESS INTEGRATION - Network egress control
// ============================================================================

/// CREATE EXTERNAL ACCESS INTEGRATION statement.
///
/// Controls network egress from Snowflake to external endpoints.
/// This is a security-critical statement that allows UDFs/procedures
/// to make outbound network requests.
///
/// Syntax:
/// ```sql
/// CREATE [OR REPLACE] EXTERNAL ACCESS INTEGRATION <name>
///   ALLOWED_NETWORK_RULES = ( <rule_name> [ , ... ] )
///   [ ALLOWED_API_AUTHENTICATION_INTEGRATIONS = ( { <name> [ , ... ] | none } ) ]
///   [ ALLOWED_AUTHENTICATION_SECRETS = ( { <name> [ , ... ] | all | none } ) ]
///   ENABLED = { TRUE | FALSE }
///   [ COMMENT = '<string>' ]
/// ```
///
/// Token notes:
/// - EXTERNAL is Identifier, NOT Keyword
/// - All property names (ALLOWED_NETWORK_RULES, ENABLED, etc.) are Identifiers
/// - ALL is Keyword(All), NONE is Identifier
/// - TRUE/FALSE are Literal(Boolean)
#[derive(Debug, Clone)]
pub struct AstCreateExternalAccessIntegration {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE EXTERNAL ACCESS INTEGRATION statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateExternalAccessIntegrationId>,

    // Keyword spans
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    /// "EXTERNAL" is Identifier, not Keyword
    pub external_span: Span,
    pub access_span: Span,
    pub integration_span: Span,

    /// Span covering the integration name identifier
    pub integration_name_span: Span,

    /// ALLOWED_NETWORK_RULES = ( rule_name, ... )
    /// Required for CREATE statement
    pub allowed_network_rules_span: Option<Span>,
    /// The network rules `ALLOWED_NETWORK_RULES = (name, …)` lists.
    pub allowed_network_rules: Vec<AstObjectRef>,

    /// ALLOWED_API_AUTHENTICATION_INTEGRATIONS = ( name | none )
    pub allowed_api_authentication_integrations_span: Option<Span>,
    /// The integrations the property lists; empty for `NONE` or an empty list.
    pub allowed_api_authentication_integrations: Vec<AstObjectRef>,

    /// ALLOWED_AUTHENTICATION_SECRETS = ( name | all | none )
    pub allowed_authentication_secrets_span: Option<Span>,
    /// The secrets the property lists; empty for `ALL`, `NONE` or an empty list.
    pub allowed_authentication_secrets: Vec<AstObjectRef>,

    /// ENABLED = TRUE | FALSE
    /// Required for CREATE statement
    pub enabled_span: Option<Span>,

    /// COMMENT = 'string'
    pub comment_span: Option<Span>,

    /// Unknown properties not recognized by parser (defensive design)
    pub extras: Vec<AstUnknownClause>,
}

/// ALTER EXTERNAL ACCESS INTEGRATION statement.
///
/// Modifies an existing external access integration.
///
/// Syntax variants:
/// - `ALTER EXTERNAL ACCESS INTEGRATION [IF EXISTS] <name> SET <properties>`
/// - `ALTER EXTERNAL ACCESS INTEGRATION [IF EXISTS] <name> UNSET <properties>`
/// - `ALTER EXTERNAL ACCESS INTEGRATION <name> SET TAG <tag_name> = '<value>' [, ...]`
/// - `ALTER EXTERNAL ACCESS INTEGRATION <name> UNSET TAG <tag_name> [, ...]`
#[derive(Debug, Clone)]
pub struct AstAlterExternalAccessIntegration {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER EXTERNAL ACCESS INTEGRATION statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxAlterExternalAccessIntegrationStmtId>,

    pub alter_span: Span,
    /// "EXTERNAL" is Identifier, not Keyword
    pub external_span: Span,
    pub access_span: Span,
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,

    /// Span covering the entire action clause (SET/UNSET/SET TAG/UNSET TAG)
    pub action_span: Span,

    /// The action(s) being performed
    pub actions: Vec<AstAlterExternalAccessIntegrationAction>,
}

/// ALTER EXTERNAL ACCESS INTEGRATION action.
#[derive(Debug, Clone)]
pub struct AstAlterExternalAccessIntegrationAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxAlterExternalAccessIntegrationActionId>,
    pub kind: AstAlterExternalAccessIntegrationActionKind,
}

/// ALTER EXTERNAL ACCESS INTEGRATION action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterExternalAccessIntegrationActionKind {
    /// SET ALLOWED_NETWORK_RULES = ( rule_name, ... )
    SetAllowedNetworkRules {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
        /// The network rules listed.
        rules: Vec<AstObjectRef>,
    },

    /// SET ALLOWED_API_AUTHENTICATION_INTEGRATIONS = ( name | none )
    SetAllowedApiAuthenticationIntegrations {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
        /// The integrations listed; empty for `NONE` or an empty list.
        integrations: Vec<AstObjectRef>,
    },

    /// SET ALLOWED_AUTHENTICATION_SECRETS = ( name | all | none )
    SetAllowedAuthenticationSecrets {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
        /// The secrets listed; empty for `ALL`, `NONE` or an empty list.
        secrets: Vec<AstObjectRef>,
    },

    /// SET ENABLED = TRUE | FALSE
    SetEnabled {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET COMMENT = 'value'
    SetComment {
        set_span: Option<Span>,
        comment_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET TAG tag_name = 'value' [, ...]
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET ALLOWED_NETWORK_RULES
    UnsetAllowedNetworkRules {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET ALLOWED_API_AUTHENTICATION_INTEGRATIONS
    UnsetAllowedApiAuthenticationIntegrations {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET ALLOWED_AUTHENTICATION_SECRETS
    UnsetAllowedAuthenticationSecrets {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET ENABLED
    UnsetEnabled {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Span,
    },

    /// UNSET TAG tag_name [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// RENAME TO new_name
    Rename {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },
}

/// DROP EXTERNAL ACCESS INTEGRATION statement.
///
/// Removes an external access integration from the account.
///
/// Syntax: `DROP [EXTERNAL ACCESS] INTEGRATION [IF EXISTS] <name>`
#[derive(Debug, Clone)]
pub struct AstDropExternalAccessIntegration {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP EXTERNAL ACCESS INTEGRATION statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropExternalAccessIntegrationId>,

    // Keyword spans
    pub drop_span: Span,
    /// "EXTERNAL" is Identifier, not Keyword
    pub external_span: Option<Span>, // Optional - can be just "DROP INTEGRATION"
    pub access_span: Option<Span>, // Optional
    pub integration_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the integration name
    pub integration_name_span: Span,
}
