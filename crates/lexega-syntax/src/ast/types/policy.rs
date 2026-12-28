// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Row access, masking, network, session, authentication, join, password,
//! aggregation and projection policies, and the `ALTER USER` / `ALTER ACCOUNT`
//! forms that attach them.

use super::*;
use crate::lexer::Span;

/// CREATE ROW ACCESS POLICY statement.
///
/// Supports both Snowflake and BigQuery syntax (permissive parsing):
///
/// Snowflake: CREATE [OR REPLACE] ROW ACCESS POLICY name AS (arg type, ...) RETURNS BOOLEAN -> body_expr [COMMENT = '...']
/// BigQuery:  CREATE [OR REPLACE] ROW ACCESS POLICY [IF NOT EXISTS] name ON table [GRANT TO (grantees)] FILTER USING (expr)
///
/// The parser detects the variant by token presence (ON → BigQuery, AS → Snowflake).
#[derive(Debug, Clone)]
pub struct AstCreateRowAccessPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE ROW ACCESS POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateRowAccessPolicyId>,

    // Keyword spans (for semantic tracking and governance)
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub row_span: Span,
    pub access_span: Span,
    pub policy_span: Span,

    /// Span covering the policy name identifier
    pub policy_name_span: Span,

    // ---- BigQuery-specific fields (None for Snowflake) ----
    /// IF NOT EXISTS span (BigQuery only)
    pub if_not_exists_span: Option<Span>,

    /// ON keyword span (BigQuery: ON table_name)
    pub on_table_span: Option<Span>,

    /// Span covering the table name in ON clause (BigQuery: project.dataset.table)
    pub table_name_span: Option<Span>,

    /// GRANT TO keyword span (BigQuery: GRANT TO (...))
    pub grant_to_span: Option<Span>,

    /// Grantee identifier spans inside GRANT TO (...) (BigQuery)
    pub grantee_spans: Vec<Span>,

    /// Span covering entire GRANT TO (...) clause including parens (BigQuery)
    pub grant_to_clause_span: Option<Span>,

    /// FILTER USING keyword span (BigQuery: FILTER USING (...))
    pub filter_using_span: Option<Span>,

    /// Span covering entire FILTER USING (...) clause including parens (BigQuery)
    pub filter_using_clause_span: Option<Span>,

    /// Parsed filter expression (BigQuery)
    pub filter_expr: Option<Box<AstExpr>>,

    // ---- Snowflake-specific fields (None for BigQuery) ----
    /// AS keyword span (Snowflake only)
    pub as_span: Option<Span>,

    /// Signature: (arg_name data_type, ...) (Snowflake only)
    /// Span covering the entire signature including parentheses
    pub signature_span: Option<Span>,

    /// RETURNS BOOLEAN span (Snowflake only, optional in older syntax)
    pub returns_span: Option<Span>,

    /// Arrow operator span (->) (Snowflake only)
    pub arrow_span: Option<Span>,

    /// Body expression span (Snowflake: boolean predicate)
    pub body_expr_span: Option<Span>,

    /// Optional COMMENT clause span (Snowflake only)
    pub comment_span: Option<Span>,

    // Parsed semantic structures (Snowflake)
    /// Parsed policy parameters from signature (Snowflake only)
    pub parameters: Vec<AstPolicyParameter>,

    /// Parsed body expression (Snowflake: boolean predicate)
    pub body: Option<Box<AstExpr>>,
}

/// A single parameter in a ROW ACCESS POLICY signature.
///
/// Example: `user_id INTEGER` in `AS (user_id INTEGER, dept VARCHAR)`
#[derive(Debug, Clone)]
pub struct AstPolicyParameter {
    pub node_id: crate::ast::NodeId,
    /// Span covering the full parameter declaration
    pub span: Span,
    /// Span covering the parameter name
    pub name_span: Span,
    /// Span covering the data type
    pub type_span: Span,
}

// ============================================================================
// ALTER ROW ACCESS POLICY
// ============================================================================

/// ALTER ROW ACCESS POLICY statement.
///
/// Modifies properties of an existing row access policy.
/// Includes governance-critical operations like tag management, body updates,
/// and comment management.
#[derive(Debug, Clone)]
pub struct AstAlterRowAccessPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER ROW ACCESS POLICY statement.
    pub span: Span,
    /// Optional typed-syntax node id for this statement.
    pub syntax_id: Option<crate::syntax::SyntaxAlterRowAccessPolicyStmtId>,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the ROW keyword.
    pub row_span: Span,
    /// Span covering the ACCESS keyword.
    pub access_span: Span,
    /// Span covering the POLICY keyword.
    pub policy_span: Span,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// Span covering the policy name.
    pub name_span: Span,
    /// Span covering the action (everything after the policy name).
    pub action_span: Span,
    /// Parsed action.
    pub action: AstAlterRowAccessPolicyAction,
}

/// One ALTER ROW ACCESS POLICY action.
#[derive(Debug, Clone)]
pub struct AstAlterRowAccessPolicyAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action.
    pub span: Span,
    /// Optional typed-syntax node id for this action.
    pub syntax_id: Option<crate::syntax::SyntaxAlterRowAccessPolicyActionId>,
    pub kind: AstAlterRowAccessPolicyActionKind,
}

/// ALTER ROW ACCESS POLICY action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterRowAccessPolicyActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    /// `SET BODY -> <expression>`
    SetBody {
        set_span: Option<Span>,
        body_span: Option<Span>,
        arrow_span: Option<Span>,
        /// The body expression span
        expression_span: Span,
        /// Parsed body expression
        body: Box<AstExpr>,
    },

    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag assignments as spans (covers "tag = 'value'" pairs)
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag names to unset (comma-separated spans)
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// `SET COMMENT = '<string>'`
    SetComment {
        set_span: Option<Span>,
        comment_span: Option<Span>,
        eq_span: Option<Span>,
        /// Comment value span (the string literal)
        comment_value_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Option<Span>,
    },
}

/// DROP ROW ACCESS POLICY statement.
///
/// Supports both Snowflake and BigQuery syntax:
///
/// Snowflake: `DROP ROW ACCESS POLICY [ IF EXISTS ] <name>`
/// BigQuery:  `DROP ROW ACCESS POLICY [ IF EXISTS ] <name> ON <table>`
#[derive(Debug, Clone)]
pub struct AstDropRowAccessPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP ROW ACCESS POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropRowAccessPolicyId>,

    // Keyword spans
    pub drop_span: Span,
    pub row_span: Span,
    pub access_span: Span,
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name (may be qualified)
    pub policy_name_span: Span,

    // ---- BigQuery-specific fields (None for Snowflake) ----
    /// ON keyword span (BigQuery: ON table_name)
    pub on_table_span: Option<Span>,

    /// Span covering the table name in ON clause (BigQuery)
    pub table_name_span: Option<Span>,
}

/// DROP ALL ROW ACCESS POLICIES statement (BigQuery).
///
/// Syntax: `DROP ALL ROW ACCESS POLICIES ON <table>`
///
/// Note: POLICIES is an Identifier token (not a Keyword), unlike POLICY.
#[derive(Debug, Clone)]
pub struct AstDropAllRowAccessPolicies {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropAllRowAccessPoliciesId>,

    // Keyword spans
    pub drop_span: Span,
    pub all_span: Span,
    pub row_span: Span,
    pub access_span: Span,
    /// POLICIES is an Identifier token
    pub policies_span: Span,

    /// ON keyword span
    pub on_span: Span,

    /// Span covering the table name (may be qualified: project.dataset.table)
    pub table_name_span: Span,
}

// ============================================================================
// MASKING POLICY
// ============================================================================

/// Syntax: CREATE [OR REPLACE] MASKING POLICY [IF NOT EXISTS] name AS (arg type, ...) RETURNS type -> body_expr [COMMENT = '...'] [EXEMPT_OTHER_POLICIES = TRUE|FALSE]
#[derive(Debug, Clone)]
pub struct AstCreateMaskingPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE MASKING POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateMaskingPolicyId>,

    // Keyword spans (for semantic tracking and governance)
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub masking_span: Span,
    pub policy_span: Span,

    /// Span covering the policy name identifier
    pub policy_name_span: Span,

    /// AS keyword span (REQUIRED for MASKING POLICY, unlike ROW ACCESS POLICY)
    pub as_span: Span,

    /// Signature: (arg_name data_type, ...)
    /// Span covering the entire signature including parentheses
    pub signature_span: Span,

    /// `RETURNS <type>` span
    pub returns_span: Span,

    /// Return type span (must match first parameter type)
    pub return_type_span: Span,

    /// Arrow operator span (->)
    pub arrow_span: Span,

    /// Body expression span (the masking expression)
    pub body_expr_span: Span,

    /// Optional COMMENT clause span
    pub comment_span: Option<Span>,

    /// Optional EXEMPT_OTHER_POLICIES clause span
    pub exempt_other_policies_span: Option<Span>,

    // Parsed semantic structures
    /// Parsed policy parameters from signature
    /// First parameter = column to mask
    /// Additional parameters = conditional columns
    pub parameters: Vec<AstPolicyParameter>,

    /// Parsed body expression (masking expression)
    pub body: Box<AstExpr>,

    /// EXEMPT_OTHER_POLICIES value if specified
    pub exempt_other_policies_value: Option<bool>,
}

/// ALTER MASKING POLICY statement.
#[derive(Debug, Clone)]
pub struct AstAlterMaskingPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER MASKING POLICY statement.
    pub span: Span,
    /// Optional typed-syntax node id for this statement.
    pub syntax_id: Option<crate::syntax::SyntaxAlterMaskingPolicyStmtId>,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the MASKING keyword.
    pub masking_span: Span,
    /// Span covering the POLICY keyword.
    pub policy_span: Span,
    /// Optional span covering IF EXISTS.
    pub if_exists_span: Option<Span>,
    /// Span covering the policy name.
    pub name_span: Span,
    /// Span covering the action (everything after the policy name).
    pub action_span: Span,
    /// Parsed action.
    pub action: AstAlterMaskingPolicyAction,
}

/// One ALTER MASKING POLICY action.
#[derive(Debug, Clone)]
pub struct AstAlterMaskingPolicyAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action.
    pub span: Span,
    /// Optional typed-syntax node id for this action.
    pub syntax_id: Option<crate::syntax::SyntaxAlterMaskingPolicyActionId>,
    pub kind: AstAlterMaskingPolicyActionKind,
}

/// ALTER MASKING POLICY action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterMaskingPolicyActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    /// `SET BODY -> <expression>`
    /// Note: Unlike ROW ACCESS POLICY, this does NOT restate the signature
    SetBody {
        set_span: Option<Span>,
        body_span: Option<Span>,
        arrow_span: Option<Span>,
        /// The body expression span
        expression_span: Span,
        /// Parsed body expression
        body: Box<AstExpr>,
    },

    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag assignments as spans (covers "tag = 'value'" pairs)
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag names to unset (comma-separated spans)
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// `SET COMMENT = '<string>'`
    SetComment {
        set_span: Option<Span>,
        comment_span: Option<Span>,
        eq_span: Option<Span>,
        /// Comment value span (the string literal)
        comment_value_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Option<Span>,
    },
}

/// DROP MASKING POLICY statement.
///
/// Syntax: `DROP MASKING POLICY <name>`
/// NOTE: IF EXISTS is NOT supported per Snowflake documentation
#[derive(Debug, Clone)]
pub struct AstDropMaskingPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP MASKING POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropMaskingPolicyId>,

    // Keyword spans
    pub drop_span: Span,
    pub masking_span: Span, // MASKING is Identifier!
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name (may be qualified)
    pub policy_name_span: Span,
}

// ============================================================================
// Network Policy Statements
// ============================================================================

/// CREATE [OR REPLACE] NETWORK POLICY [IF NOT EXISTS] name
///   [ALLOWED_NETWORK_RULE_LIST = (...)]
///   [BLOCKED_NETWORK_RULE_LIST = (...)]
///   [ALLOWED_IP_LIST = (...)]
///   [BLOCKED_IP_LIST = (...)]
///   [COMMENT = '...']
#[derive(Debug, Clone)]
pub struct AstCreateNetworkPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE NETWORK POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateNetworkPolicyId>,

    // Keyword spans (for semantic tracking and governance)
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub network_span: Span, // NETWORK is Identifier, not Keyword!
    pub policy_span: Span,
    pub if_not_exists_span: Option<Span>,

    /// Span covering the policy name identifier
    pub policy_name_span: Span,

    /// Policy properties (ALLOWED_IP_LIST, BLOCKED_IP_LIST, etc.)
    pub properties: Vec<AstNetworkPolicyProperty>,

    /// Unknown/future properties (defensive design for Snowflake additions)
    pub extras: Vec<AstUnknownClause>,
}

/// `ALTER NETWORK POLICY [IF EXISTS] name <action>`
#[derive(Debug, Clone)]
pub struct AstAlterNetworkPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER NETWORK POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxAlterNetworkPolicyId>,

    // Keyword spans
    pub alter_span: Span,
    pub network_span: Span, // NETWORK is Identifier!
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name
    pub name_span: Span,

    /// Span covering the action (everything after the policy name)
    pub action_span: Span,

    /// Parsed action
    pub action: AstAlterNetworkPolicyAction,
}

/// One ALTER NETWORK POLICY action
#[derive(Debug, Clone)]
pub struct AstAlterNetworkPolicyAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action
    pub span: Span,
    /// Optional typed-syntax node id for this action
    pub syntax_id: Option<crate::syntax::SyntaxAlterNetworkPolicyActionId>,
    pub kind: AstAlterNetworkPolicyActionKind,
}

/// ALTER NETWORK POLICY action kinds
#[derive(Debug, Clone)]
pub enum AstAlterNetworkPolicyActionKind {
    /// SET properties (replaces existing values)
    /// SET ALLOWED_IP_LIST = (...) [BLOCKED_IP_LIST = (...)] [COMMENT = '...']
    Set {
        set_span: Span,
        /// Properties being set
        properties: Vec<AstNetworkPolicyProperty>,
        /// Unknown properties (defensive)
        extras: Vec<AstUnknownClause>,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Span,
        comment_span: Span,
    },

    /// ADD ALLOWED_NETWORK_RULE_LIST = 'rule' | BLOCKED_NETWORK_RULE_LIST = 'rule'
    /// (PREVIEW feature - additive, not replacing)
    Add {
        add_span: Span, // ADD is Identifier!
        property: AstNetworkPolicyProperty,
    },

    /// REMOVE ALLOWED_NETWORK_RULE_LIST = 'rule' | BLOCKED_NETWORK_RULE_LIST = 'rule'
    /// (PREVIEW feature)
    Remove {
        remove_span: Span, // REMOVE is Identifier!
        property: AstNetworkPolicyProperty,
    },

    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name_span: Span,
    },

    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Span,
        tag_span: Span,
        /// Tag assignments as spans (covers "tag = 'value'" pairs)
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Span,
        tag_span: Span,
        /// Tag names to unset (comma-separated spans)
        names_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
}

/// Network policy property (for CREATE and ALTER SET)
#[derive(Debug, Clone)]
pub struct AstNetworkPolicyProperty {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstNetworkPolicyPropertyKind,
}

/// Network policy property kinds
#[derive(Debug, Clone)]
pub enum AstNetworkPolicyPropertyKind {
    /// ALLOWED_IP_LIST = ('192.168.1.0/24', '10.0.0.1', ...)
    AllowedIpList {
        property_name_span: Span,
        eq_span: Span,
        /// Span covering the entire list including parentheses
        list_span: Span,
        /// TokenId for the opening paren of the IP list
        lparen_token: Option<crate::cst::TokenId>,
        /// TokenId for the closing paren of the IP list
        rparen_token: Option<crate::cst::TokenId>,
        /// Individual IP address/CIDR string literal spans
        values: Vec<Span>,
    },

    /// BLOCKED_IP_LIST = ('172.16.0.0/12', ...)
    BlockedIpList {
        property_name_span: Span,
        eq_span: Span,
        list_span: Span,
        /// TokenId for the opening paren of the IP list
        lparen_token: Option<crate::cst::TokenId>,
        /// TokenId for the closing paren of the IP list
        rparen_token: Option<crate::cst::TokenId>,
        values: Vec<Span>,
    },

    /// ALLOWED_NETWORK_RULE_LIST = ('rule1', 'rule2', ...)
    AllowedNetworkRuleList {
        property_name_span: Span,
        eq_span: Span,
        list_span: Span,
        /// TokenId for the opening paren of the rule list
        lparen_token: Option<crate::cst::TokenId>,
        /// TokenId for the closing paren of the rule list
        rparen_token: Option<crate::cst::TokenId>,
        /// Network rule name spans (string literals)
        rules: Vec<Span>,
    },

    /// BLOCKED_NETWORK_RULE_LIST = ('rule3', ...)
    BlockedNetworkRuleList {
        property_name_span: Span,
        eq_span: Span,
        list_span: Span,
        /// TokenId for the opening paren of the rule list
        lparen_token: Option<crate::cst::TokenId>,
        /// TokenId for the closing paren of the rule list
        rparen_token: Option<crate::cst::TokenId>,
        rules: Vec<Span>,
    },

    /// COMMENT = 'comment text'
    Comment {
        property_name_span: Span,
        eq_span: Span,
        comment_span: Span,
    },
}

/// DROP NETWORK POLICY [IF EXISTS] name
#[derive(Debug, Clone)]
pub struct AstDropNetworkPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP NETWORK POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropNetworkPolicyId>,

    // Keyword spans
    pub drop_span: Span,
    pub network_span: Span, // NETWORK is Identifier!
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name
    pub policy_name_span: Span,
}

// ============================================================================
// SESSION POLICY - Enterprise Edition feature
// ============================================================================

/// CREATE SESSION POLICY statement.
///
/// Defines idle session timeout periods and secondary role restrictions.
/// SESSION POLICY is an Enterprise Edition feature that controls:
/// - Session idle timeout for Snowflake clients (SESSION_IDLE_TIMEOUT_MINS)
/// - Session idle timeout for Snowsight (SESSION_UI_IDLE_TIMEOUT_MINS)
/// - Allowed secondary roles (ALLOWED_SECONDARY_ROLES)
/// - Blocked secondary roles (BLOCKED_SECONDARY_ROLES)
#[derive(Debug, Clone)]
pub struct AstCreateSessionPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE SESSION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateSessionPolicyId>,

    // Keyword spans (for semantic tracking and governance)
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub session_span: Span, // SESSION is a keyword
    pub policy_span: Span,

    /// Span covering the policy name identifier
    pub policy_name_span: Span,

    /// Decomposed properties (name = value triples).
    /// Replaces individual `Option<Span>` fields for each property,
    /// enabling alignment and clean value extraction.
    pub properties: Vec<CreatePolicyProperty>,

    /// The roles `ALLOWED_SECONDARY_ROLES = ( … )` lists, each a span.
    pub allowed_secondary_roles: Option<Vec<Span>>,
    /// The roles `BLOCKED_SECONDARY_ROLES = ( … )` lists, each a span.
    pub blocked_secondary_roles: Option<Vec<Span>>,
    /// The text of `AGENT_RESTRICTED_SESSION_SCOPE = '…'`, its quoting
    /// removed.
    pub agent_restricted_session_scope: Option<String>,

    /// Unknown properties not recognized by parser (defensive design).
    ///
    /// When Snowflake adds new SESSION POLICY properties, they are preserved here
    /// instead of causing parse errors. The formatter emits them unchanged,
    /// ensuring semantic preservation even when syntax is unrecognized.
    pub extras: Vec<AstUnknownClause>,
}

/// `ALTER SESSION { SET <param> = <value> [, ...] | UNSET <param> [, ...] }`
/// (Snowflake). Mutates parameters of the current session; distinct from
/// [`AstAlterSessionPolicy`], which alters a named session-policy object.
#[derive(Debug, Clone)]
pub struct AstAlterSession {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER SESSION statement.
    pub span: Span,
    /// Span covering the ALTER keyword.
    pub alter_span: Span,
    /// Span covering the SESSION identifier.
    pub session_span: Span,
    /// The SET or UNSET action.
    pub action: AstAlterSessionAction,
}

/// The action of an [`AstAlterSession`] statement.
#[derive(Debug, Clone)]
pub enum AstAlterSessionAction {
    /// `SET <param> = <value> [, <param> = <value> ...]`
    Set {
        set_span: Span,
        params: Vec<AstSessionSetParam>,
    },
    /// `UNSET <param> [, <param> ...]`
    Unset {
        unset_span: Span,
        params: Vec<AstSessionUnsetParam>,
    },
}

/// One `<param> = <value>` assignment in `ALTER SESSION SET`.
#[derive(Debug, Clone)]
pub struct AstSessionSetParam {
    /// Span covering the parameter name.
    pub name_span: Span,
    /// Span covering the `=` operator, if present.
    pub eq_span: Option<Span>,
    /// Span covering the value token.
    pub value_span: Span,
    /// Literal kind of the value, captured from the lexer token (no
    /// downstream text re-classification).
    pub value_kind: AstSettingValueKind,
    /// The parameter, where it is one named by kind.
    pub parameter: AstSessionParameter,
}

/// One bare `<param>` name in `ALTER SESSION UNSET`.
#[derive(Debug, Clone)]
pub struct AstSessionUnsetParam {
    /// Span covering the parameter name.
    pub name_span: Span,
    /// The parameter, where it is one named by kind.
    pub parameter: AstSessionParameter,
}

/// A session parameter named by kind (Snowflake).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSessionParameter {
    /// `TRANSACTION_ABORT_ON_ERROR`: what an error does to an open
    /// transaction.
    TransactionAbortOnError,
    /// Any other parameter.
    Other,
}

/// The lexical kind of a value a setting is given (`ALTER SESSION SET`,
/// `SET`, a COPY option).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSettingValueKind {
    String,
    Number,
    /// `TRUE` or `FALSE`, and which.
    Boolean(bool),
    Null,
    /// A bare word (`ON_ERROR = CONTINUE`).
    Name,
    /// A parenthesized list (`FILE_FORMAT = ( TYPE = CSV )`).
    List,
    /// Any other value.
    Other,
}

/// ALTER SESSION POLICY statement.
///
/// Modifies properties of an existing session policy.
/// Includes governance-critical operations like timeout modifications
/// and secondary role restrictions.
#[derive(Debug, Clone)]
pub struct AstAlterSessionPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER SESSION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxAlterSessionPolicyStmtId>,
    /// Span covering the ALTER keyword
    pub alter_span: Span,
    /// Span covering the SESSION keyword
    pub session_span: Span,
    /// Span covering the POLICY keyword
    pub policy_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the policy name
    pub name_span: Span,
    /// Span covering the action (everything after the policy name)
    pub action_span: Span,
    /// Parsed actions (SET/UNSET can include multiple properties)
    pub actions: Vec<AstAlterSessionPolicyAction>,
}

/// One ALTER SESSION POLICY action.
#[derive(Debug, Clone)]
pub struct AstAlterSessionPolicyAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action
    pub span: Span,
    /// Optional typed-syntax node id for this action
    pub syntax_id: Option<crate::syntax::SyntaxAlterSessionPolicyActionId>,
    pub kind: AstAlterSessionPolicyActionKind,
}

/// ALTER SESSION POLICY action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterSessionPolicyActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    /// `SET SESSION_IDLE_TIMEOUT_MINS = <integer>` and the other settings
    /// a number of minutes gives.
    SetMinutes {
        minutes: AstSessionPolicyMinutes,
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET AGENT_RESTRICTED_SESSION_SCOPE = { '<scope>' | $$ <yaml> $$ }`
    SetAgentRestrictedSessionScope {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        /// The string, quotes included.
        value_span: Span,
        /// The string's text, its quoting removed.
        value: Option<String>,
    },

    /// SET ALLOWED_SECONDARY_ROLES = (...)
    SetAllowedSecondaryRoles {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        roles_spec_span: Span,
        lparen_token: Option<crate::cst::TokenId>,
        rparen_token: Option<crate::cst::TokenId>,
        /// Individual role name spans
        values: Vec<Span>,
    },

    /// SET BLOCKED_SECONDARY_ROLES = (...)
    SetBlockedSecondaryRoles {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        roles_spec_span: Span,
        lparen_token: Option<crate::cst::TokenId>,
        rparen_token: Option<crate::cst::TokenId>,
        /// Individual role name spans
        values: Vec<Span>,
    },

    /// `SET COMMENT = '<string>'`
    SetComment {
        set_span: Option<Span>,
        comment_span: Option<Span>,
        eq_span: Option<Span>,
        comment_value_span: Span,
    },

    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag assignments as spans (covers "tag = 'value'" pairs)
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// `UNSET SESSION_IDLE_TIMEOUT_MINS` and the other settings.
    UnsetSetting {
        setting: AstSessionPolicySetting,
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Option<Span>,
    },

    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag names to unset (comma-separated spans)
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
}

/// A session policy setting a number of minutes gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSessionPolicyMinutes {
    /// `SESSION_IDLE_TIMEOUT_MINS`
    IdleTimeout,
    /// `SESSION_UI_IDLE_TIMEOUT_MINS`
    UiIdleTimeout,
    /// `SESSION_MAX_LIFESPAN_MINS`
    MaxLifespan,
    /// `SESSION_UI_MAX_LIFESPAN_MINS`
    UiMaxLifespan,
}

impl AstSessionPolicyMinutes {
    /// The setting a property name, upper-cased, names.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "SESSION_IDLE_TIMEOUT_MINS" => Some(Self::IdleTimeout),
            "SESSION_UI_IDLE_TIMEOUT_MINS" => Some(Self::UiIdleTimeout),
            "SESSION_MAX_LIFESPAN_MINS" => Some(Self::MaxLifespan),
            "SESSION_UI_MAX_LIFESPAN_MINS" => Some(Self::UiMaxLifespan),
            _ => None,
        }
    }
}

/// A session policy setting `UNSET` removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSessionPolicySetting {
    Minutes(AstSessionPolicyMinutes),
    /// `ALLOWED_SECONDARY_ROLES`
    AllowedSecondaryRoles,
    /// `BLOCKED_SECONDARY_ROLES`
    BlockedSecondaryRoles,
    /// `AGENT_RESTRICTED_SESSION_SCOPE`
    AgentRestrictedSessionScope,
}

impl AstSessionPolicySetting {
    /// The setting a property name, upper-cased, names.
    pub fn from_name(name: &str) -> Option<Self> {
        AstSessionPolicyMinutes::from_name(name)
            .map(Self::Minutes)
            .or(match name {
                "ALLOWED_SECONDARY_ROLES" => Some(Self::AllowedSecondaryRoles),
                "BLOCKED_SECONDARY_ROLES" => Some(Self::BlockedSecondaryRoles),
                "AGENT_RESTRICTED_SESSION_SCOPE" => Some(Self::AgentRestrictedSessionScope),
                _ => None,
            })
    }
}

/// DROP SESSION POLICY statement.
#[derive(Debug, Clone)]
pub struct AstDropSessionPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP SESSION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropSessionPolicyId>,

    // Keyword spans
    pub drop_span: Span,
    pub session_span: Span,
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name
    pub policy_name_span: Span,
}

// ============================================================================
// AUTHENTICATION POLICY - Account-Level Authentication Controls
// ============================================================================

/// CREATE AUTHENTICATION POLICY statement.
///
/// Creates an authentication policy that controls user authentication methods.
/// Authentication policies enforce:
/// - Allowed authentication methods (PASSWORD, KEYPAIR, SAML, OAUTH, etc.)
/// - Client types (DRIVERS, SNOWFLAKE_UI, SNOWSQL, SNOWPARK_STREAMLIT, etc.)
/// - MFA enrollment requirements (ENFORCED_REQUIRED, ENFORCED_NOT_REQUIRED, NOT_ENFORCED)
/// - MFA policy settings (allowed methods, external authentication enforcement)
/// - PAT (Personal Access Token) policy settings
/// - Workload identity policy settings
/// - Security integration restrictions
///
/// Syntax: CREATE [OR REPLACE] AUTHENTICATION POLICY [IF NOT EXISTS] name
///         [AUTHENTICATION_METHODS = (method [, ...])]
///         [CLIENT_TYPES = (type [, ...])]
///         [CLIENT_POLICY = (driver = (MINIMUM_VERSION = 'version'))]
///         [MFA_ENROLLMENT = enum_value]
///         [MFA_POLICY = (settings)]
///         [PAT_POLICY = (settings)]
///         [WORKLOAD_IDENTITY_POLICY = (settings)]
///         [SECURITY_INTEGRATIONS = (integration [, ...]) | SECURITY_INTEGRATIONS = all | none]
///         [COMMENT = 'string']
#[derive(Debug, Clone)]
pub struct AstCreateAuthenticationPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE AUTHENTICATION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateAuthenticationPolicyId>,

    // Keyword spans (for semantic tracking and governance)
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub authentication_span: Span, // AUTHENTICATION is an Identifier
    pub policy_span: Span,

    /// Span covering the policy name identifier
    pub policy_name_span: Span,

    /// AUTHENTICATION_METHODS = (...)
    pub authentication_methods_span: Option<Span>,
    /// The span of each method `AUTHENTICATION_METHODS = (…)` lists, quotes
    /// included; empty where the property is absent or lists none.
    pub authentication_method_spans: Vec<Span>,

    /// CLIENT_TYPES = (...)
    pub client_types_span: Option<Span>,

    /// CLIENT_POLICY = (...)
    pub client_policy_span: Option<Span>,

    /// MFA_ENROLLMENT = enum_value
    pub mfa_enrollment_span: Option<Span>,
    /// The value of `MFA_ENROLLMENT = value`.
    pub mfa_enrollment_value_span: Option<Span>,

    /// MFA_POLICY = (...)
    pub mfa_policy_span: Option<Span>,

    /// PAT_POLICY = (...)
    pub pat_policy_span: Option<Span>,

    /// WORKLOAD_IDENTITY_POLICY = (...)
    pub workload_identity_policy_span: Option<Span>,

    /// SECURITY_INTEGRATIONS = (...) | all | none
    pub security_integrations_span: Option<Span>,
    /// The integrations `SECURITY_INTEGRATIONS = (name, …)` lists; empty
    /// for `ALL`, `NONE` or an empty list.
    pub security_integrations: Vec<AstObjectRef>,

    /// COMMENT = 'string'
    pub comment_span: Option<Span>,

    /// Unknown properties not recognized by parser (defensive design).
    ///
    /// When Snowflake adds new AUTHENTICATION POLICY properties, they are preserved here
    /// instead of causing parse errors. The formatter emits them unchanged,
    /// ensuring semantic preservation even when syntax is unrecognized.
    pub extras: Vec<AstUnknownClause>,
}

/// ALTER AUTHENTICATION POLICY statement.
///
/// Modifies properties of an existing authentication policy.
/// Includes governance-critical operations like authentication method changes,
/// MFA requirements, and security integration modifications.
#[derive(Debug, Clone)]
pub struct AstAlterAuthenticationPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER AUTHENTICATION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxAlterAuthenticationPolicyStmtId>,
    /// Span covering the ALTER keyword
    pub alter_span: Span,
    /// Span covering the AUTHENTICATION identifier
    pub authentication_span: Span,
    /// Span covering the POLICY keyword
    pub policy_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the policy name
    pub name_span: Span,
    /// Span covering the action (everything after the policy name)
    pub action_span: Span,
    /// Parsed action
    pub action: AstAlterAuthenticationPolicyAction,
}

/// One ALTER AUTHENTICATION POLICY action.
#[derive(Debug, Clone)]
pub struct AstAlterAuthenticationPolicyAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action
    pub span: Span,
    /// Optional typed-syntax node id for this action
    pub syntax_id: Option<crate::syntax::SyntaxAlterAuthenticationPolicyActionId>,
    pub kind: AstAlterAuthenticationPolicyActionKind,
}

/// ALTER AUTHENTICATION POLICY action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterAuthenticationPolicyActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    /// SET AUTHENTICATION_METHODS = (...)
    SetAuthenticationMethods {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET CLIENT_TYPES = (...)
    SetClientTypes {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET CLIENT_POLICY = (...)
    SetClientPolicy {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET MFA_ENROLLMENT = enum_value
    SetMfaEnrollment {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET MFA_POLICY = (...)
    SetMfaPolicy {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET PAT_POLICY = (...)
    SetPatPolicy {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET WORKLOAD_IDENTITY_POLICY = (...)
    SetWorkloadIdentityPolicy {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// SET SECURITY_INTEGRATIONS = (...) | all | none
    SetSecurityIntegrations {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
        /// The integrations listed; empty for `ALL`, `NONE` or an empty list.
        integrations: Vec<AstObjectRef>,
    },

    /// `SET COMMENT = '<string>'`
    SetComment {
        set_span: Option<Span>,
        property_span: Option<Span>,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// UNSET AUTHENTICATION_METHODS
    UnsetAuthenticationMethods {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET CLIENT_TYPES
    UnsetClientTypes {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET CLIENT_POLICY
    UnsetClientPolicy {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET MFA_ENROLLMENT
    UnsetMfaEnrollment {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET MFA_POLICY
    UnsetMfaPolicy {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PAT_POLICY
    UnsetPatPolicy {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET WORKLOAD_IDENTITY_POLICY
    UnsetWorkloadIdentityPolicy {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET SECURITY_INTEGRATIONS
    UnsetSecurityIntegrations {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        property_span: Option<Span>,
    },
}

// ============================================================================
// ALTER USER / ALTER ACCOUNT — narrow AUTHENTICATION POLICY attachment slice
// ============================================================================
//
// These typed nodes cover ONLY the principal-attachment forms:
//   ALTER USER [IF EXISTS] <name> { SET | UNSET } AUTHENTICATION POLICY [= <policy>]
//   ALTER ACCOUNT          { SET | UNSET } AUTHENTICATION POLICY [= <policy>]
// All other ALTER USER actions continue to route to AlterPrincipal; other
// ALTER ACCOUNT actions fall through to the generic statement path.

/// ALTER USER statement scoped to AUTHENTICATION POLICY attach/detach.
#[derive(Debug, Clone)]
pub struct AstAlterUser {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER USER statement
    pub span: Span,
    /// Span of the ALTER keyword
    pub alter_span: Span,
    /// Span of the USER identifier
    pub user_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the user name (single-component identifier)
    pub user_name_span: Span,
    /// Parsed action
    pub action: AstAlterUserAction,
}

/// One ALTER USER action.
#[derive(Debug, Clone)]
pub struct AstAlterUserAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action (SET ... or UNSET ...)
    pub span: Span,
    pub kind: AstAlterUserActionKind,
}

/// ALTER USER action kinds (closed enum).
///
/// Only the AUTHENTICATION POLICY attachment forms are typed here.
#[derive(Debug, Clone)]
pub enum AstAlterUserActionKind {
    /// SET AUTHENTICATION POLICY [=] <policy_name>
    SetAuthenticationPolicy {
        set_span: Span,
        authentication_span: Span,
        policy_span: Span,
        /// Canonical Snowflake syntax has no `=`; present only when written.
        eq_span: Option<Span>,
        policy_name_span: Span,
    },
    /// UNSET AUTHENTICATION POLICY
    UnsetAuthenticationPolicy {
        unset_span: Span,
        authentication_span: Span,
        policy_span: Span,
    },
}

/// ALTER ACCOUNT statement scoped to AUTHENTICATION POLICY attach/detach.
#[derive(Debug, Clone)]
pub struct AstAlterAccount {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER ACCOUNT statement
    pub span: Span,
    /// Span of the ALTER keyword
    pub alter_span: Span,
    /// Span of the ACCOUNT identifier
    pub account_span: Span,
    /// The account an organization administrator alters (`ALTER ACCOUNT
    /// acct_1 SET EDITION = …`); `None` for the current account.
    pub account_name: Option<AstObjectRef>,
    /// Parsed action
    pub action: AstAlterAccountAction,
}

/// One ALTER ACCOUNT action.
#[derive(Debug, Clone)]
pub struct AstAlterAccountAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action (SET ... or UNSET ...)
    pub span: Span,
    pub kind: AstAlterAccountActionKind,
}

/// ALTER ACCOUNT action kinds (closed enum).
///
/// The AUTHENTICATION POLICY attachment forms are typed structurally; other
/// SET/UNSET property forms (NETWORK_POLICY, DATA_RETENTION_TIME_IN_DAYS,
/// etc.) carry a generic properties span.
#[derive(Debug, Clone)]
pub enum AstAlterAccountActionKind {
    /// SET AUTHENTICATION POLICY [=] <policy_name>
    SetAuthenticationPolicy {
        set_span: Span,
        authentication_span: Span,
        policy_span: Span,
        /// Canonical Snowflake syntax has no `=`; present only when written.
        eq_span: Option<Span>,
        policy_name_span: Span,
    },
    /// UNSET AUTHENTICATION POLICY
    UnsetAuthenticationPolicy {
        unset_span: Span,
        authentication_span: Span,
        policy_span: Span,
    },
    /// `SET {PASSWORD | SESSION | PACKAGES} POLICY <policy_name>`
    SetPolicy {
        kind: AstAccountPolicyKind,
        policy: AstObjectRef,
    },
    /// `SET <property> = <value> [, ...]` (e.g. NETWORK_POLICY = 'pol',
    /// PERIODIC_DATA_REKEYING = FALSE, DATA_RETENTION_TIME_IN_DAYS = 0)
    Set {
        set_span: Span,
        properties_span: Span,
        /// Typed `<name> = <value>` pairs in declaration order.
        properties: Vec<AstObjectProperty>,
    },
    /// `UNSET <property> [, ...]`
    Unset {
        unset_span: Span,
        properties_span: Span,
        /// Spans of the unset property names.
        property_name_spans: Vec<Span>,
    },
    /// `RENAME TO <new_name> [SAVE_OLD_URL = { TRUE | FALSE }]`
    RenameTo {
        rename_span: Span,
        new_name: AstObjectRef,
        /// The `SAVE_OLD_URL` value.
        save_old_url: Option<Span>,
    },
    /// `DROP OLD [ORGANIZATION] URL`
    DropOldUrl {
        drop_span: Span,
        /// `ORGANIZATION`, where the organization URL is dropped.
        organization_span: Option<Span>,
    },
}

/// Which policy `ALTER ACCOUNT SET … POLICY` attaches. Closed enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstAccountPolicyKind {
    /// `PASSWORD POLICY`
    Password,
    /// `SESSION POLICY`
    Session,
    /// `PACKAGES POLICY`
    Packages,
}

/// DROP AUTHENTICATION POLICY statement.
///
/// Removes an authentication policy from the account.
/// This is a governance-critical operation (SNW-AUTHPOL-DROP).
///
/// Syntax: DROP AUTHENTICATION POLICY [IF EXISTS] name
#[derive(Debug, Clone)]
pub struct AstDropAuthenticationPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP AUTHENTICATION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropAuthenticationPolicyId>,

    // Keyword spans
    pub drop_span: Span,
    pub authentication_span: Span, // AUTHENTICATION is an Identifier
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name
    pub policy_name_span: Span,
}

/// CREATE JOIN POLICY statement (Snowflake). Ninth policy kind; structurally
/// identical to PROJECTION POLICY. Span-only (no CST layer).
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] JOIN POLICY [IF NOT EXISTS] <name>
///   AS () RETURNS JOIN_CONSTRAINT -> <body> [COMMENT = '<string>']
/// ```
/// Body: `JOIN_CONSTRAINT(JOIN_REQUIRED => <boolean>)`.
#[derive(Debug, Clone)]
pub struct AstCreateJoinPolicy {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    /// `JOIN` is an Identifier token here, not a Keyword.
    pub join_span: Span,
    pub policy_span: Span,
    pub if_not_exists_span: Option<Span>,
    pub policy_name_span: Span,
    /// Parsed body expression (the `JOIN_CONSTRAINT(...)` call or CASE).
    pub body_expr: Option<Box<AstExpr>>,
    /// `COMMENT = '<text>'` value span.
    pub comment_span: Option<Span>,
}

/// ALTER JOIN POLICY statement (Snowflake).
///
/// Syntax:
/// ```text
/// ALTER JOIN POLICY [IF EXISTS] <name>
///   { RENAME TO <new> | SET BODY -> <expr> | SET|UNSET COMMENT
///   | SET|UNSET TAG ... }
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterJoinPolicy {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub alter_span: Span,
    pub join_span: Span,
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,
    pub name_span: Span,
    pub action: AstAlterJoinPolicyAction,
}

#[derive(Debug, Clone)]
pub struct AstAlterJoinPolicyAction {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstAlterJoinPolicyActionKind,
}

#[derive(Debug, Clone)]
pub enum AstAlterJoinPolicyActionKind {
    /// RENAME TO <new_name>
    RenameTo { new_name_span: Span },
    /// `SET BODY -> <expression>`
    SetBody {
        expression_span: Span,
        body_expr: Option<Box<AstExpr>>,
    },
    /// `SET COMMENT = '<text>'`
    SetComment { comment_value_span: Span },
    /// UNSET COMMENT
    UnsetComment,
    /// `SET TAG <key> = '<value>' [, ...]`
    SetTag {
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
    /// `UNSET TAG <key> [, ...]`
    UnsetTag {
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
}

/// DROP JOIN POLICY statement (Snowflake).
///
/// Syntax: `DROP JOIN POLICY [IF EXISTS] <name>`
#[derive(Debug, Clone)]
pub struct AstDropJoinPolicy {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub drop_span: Span,
    pub join_span: Span,
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,
    pub policy_name_span: Span,
}

// ============================================================================
// PASSWORD POLICY - Enterprise Edition feature
// ============================================================================

/// CREATE PASSWORD POLICY statement.
///
/// Defines password complexity requirements and expiration rules.
/// PASSWORD POLICY is an Enterprise Edition feature that controls:
/// - Password length requirements (PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH)
/// - Character requirements (PASSWORD_MIN_UPPER_CASE_CHARS, PASSWORD_MIN_LOWER_CASE_CHARS, etc.)
/// - Password age (PASSWORD_MIN_AGE_DAYS, PASSWORD_MAX_AGE_DAYS)
/// - Account lockout (PASSWORD_MAX_RETRIES, PASSWORD_LOCKOUT_TIME_MINS)
/// - Password history (PASSWORD_HISTORY)
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] PASSWORD POLICY [IF NOT EXISTS] name
///   [PASSWORD_MIN_LENGTH = <integer>]
///   [PASSWORD_MAX_LENGTH = <integer>]
///   [PASSWORD_MIN_UPPER_CASE_CHARS = <integer>]
///   [PASSWORD_MIN_LOWER_CASE_CHARS = <integer>]
///   [PASSWORD_MIN_NUMERIC_CHARS = <integer>]
///   [PASSWORD_MIN_SPECIAL_CHARS = <integer>]
///   [PASSWORD_MIN_AGE_DAYS = <integer>]
///   [PASSWORD_MAX_AGE_DAYS = <integer>]
///   [PASSWORD_MAX_RETRIES = <integer>]
///   [PASSWORD_LOCKOUT_TIME_MINS = <integer>]
///   [PASSWORD_HISTORY = <integer>]
///   [COMMENT = '<string>']
/// ```
#[derive(Debug, Clone)]
pub struct AstCreatePasswordPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE PASSWORD POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreatePasswordPolicyId>,

    // Keyword spans (for semantic tracking and governance)
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub password_span: Span, // PASSWORD is Identifier, not Keyword!
    pub policy_span: Span,

    /// Span covering the policy name identifier
    pub policy_name_span: Span,

    /// Decomposed properties (name = value triples).
    /// Replaces individual `Option<Span>` fields for each property,
    /// enabling alignment and clean value extraction.
    pub properties: Vec<CreatePolicyProperty>,

    /// Unknown properties not recognized by parser (defensive design).
    ///
    /// When Snowflake adds new PASSWORD POLICY properties, they are preserved here
    /// instead of causing parse errors. The formatter emits them unchanged,
    /// ensuring semantic preservation even when syntax is unrecognized.
    pub extras: Vec<AstUnknownClause>,
}

/// ALTER PASSWORD POLICY statement.
///
/// Modifies properties of an existing password policy.
/// Includes governance-critical operations like changing password requirements,
/// lockout settings, and expiration rules.
#[derive(Debug, Clone)]
pub struct AstAlterPasswordPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER PASSWORD POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxAlterPasswordPolicyStmtId>,
    /// Span covering the ALTER keyword
    pub alter_span: Span,
    /// Span covering the PASSWORD keyword (Identifier!)
    pub password_span: Span,
    /// Span covering the POLICY keyword
    pub policy_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the policy name
    pub name_span: Span,
    /// Span covering the action (everything after the policy name)
    pub action_span: Span,
    /// Parsed actions (can have multiple SET/UNSET clauses)
    pub actions: Vec<AstAlterPasswordPolicyAction>,
}

/// One ALTER PASSWORD POLICY action.
#[derive(Debug, Clone)]
pub struct AstAlterPasswordPolicyAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action
    pub span: Span,
    /// Optional typed-syntax node id for this action
    pub syntax_id: Option<crate::syntax::SyntaxAlterPasswordPolicyActionId>,
    pub kind: AstAlterPasswordPolicyActionKind,
}

/// ALTER PASSWORD POLICY action kinds.
///
/// Supports 12+ SET actions (one per property), 12+ UNSET actions,
/// RENAME TO, SET TAG, and UNSET TAG.
#[derive(Debug, Clone)]
pub enum AstAlterPasswordPolicyActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    // ========================================================================
    // SET actions (one per property)
    // ========================================================================
    /// `SET PASSWORD_MIN_LENGTH = <integer>`
    SetPasswordMinLength {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_MAX_LENGTH = <integer>`
    SetPasswordMaxLength {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_MIN_UPPER_CASE_CHARS = <integer>`
    SetPasswordMinUpperCaseChars {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_MIN_LOWER_CASE_CHARS = <integer>`
    SetPasswordMinLowerCaseChars {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_MIN_NUMERIC_CHARS = <integer>`
    SetPasswordMinNumericChars {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_MIN_SPECIAL_CHARS = <integer>`
    SetPasswordMinSpecialChars {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_MIN_AGE_DAYS = <integer>`
    SetPasswordMinAgeDays {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_MAX_AGE_DAYS = <integer>`
    SetPasswordMaxAgeDays {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_MAX_RETRIES = <integer>`
    SetPasswordMaxRetries {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_LOCKOUT_TIME_MINS = <integer>`
    SetPasswordLockoutTimeMins {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET PASSWORD_HISTORY = <integer>`
    SetPasswordHistory {
        set_span: Option<Span>,
        property_span: Span,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// `SET COMMENT = '<string>'`
    SetComment {
        set_span: Option<Span>,
        comment_span: Option<Span>,
        eq_span: Option<Span>,
        comment_value_span: Span,
    },

    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag assignments as spans (covers "tag = 'value'" pairs)
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    // ========================================================================
    // UNSET actions (one per property)
    // ========================================================================
    /// UNSET PASSWORD_MIN_LENGTH
    UnsetPasswordMinLength {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_MAX_LENGTH
    UnsetPasswordMaxLength {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_MIN_UPPER_CASE_CHARS
    UnsetPasswordMinUpperCaseChars {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_MIN_LOWER_CASE_CHARS
    UnsetPasswordMinLowerCaseChars {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_MIN_NUMERIC_CHARS
    UnsetPasswordMinNumericChars {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_MIN_SPECIAL_CHARS
    UnsetPasswordMinSpecialChars {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_MIN_AGE_DAYS
    UnsetPasswordMinAgeDays {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_MAX_AGE_DAYS
    UnsetPasswordMaxAgeDays {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_MAX_RETRIES
    UnsetPasswordMaxRetries {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_LOCKOUT_TIME_MINS
    UnsetPasswordLockoutTimeMins {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET PASSWORD_HISTORY
    UnsetPasswordHistory {
        unset_span: Option<Span>,
        property_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Option<Span>,
    },

    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag names to unset (comma-separated spans)
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
}

/// What an `ALTER PASSWORD POLICY` action does, by the shape it is written in
/// ([`AstAlterPasswordPolicyActionKind::change`]).
#[derive(Debug, Clone, Copy)]
pub enum AstPasswordPolicyChange<'a> {
    /// `RENAME TO <name>`.
    Rename {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },
    /// `SET <property> = <value>`, a comment included; `SET` is left out of
    /// each after the first.
    Set {
        set_span: Option<Span>,
        property_span: Option<Span>,
        eq_span: Option<Span>,
        value_span: Span,
    },
    /// `UNSET <property>`, a comment included.
    Unset {
        unset_span: Option<Span>,
        property_span: Option<Span>,
    },
    /// `SET TAG <tag> = '<value>' [, …]`.
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        assignments_span: Span,
        tags: &'a [AstTagRef],
    },
    /// `UNSET TAG <tag> [, …]`.
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        tags_span: Span,
        tags: &'a [AstTagRef],
    },
}

impl AstAlterPasswordPolicyActionKind {
    /// What the action does, and where its words are.
    pub fn change(&self) -> AstPasswordPolicyChange<'_> {
        match self {
            Self::RenameTo {
                rename_span,
                to_span,
                new_name_span,
            } => AstPasswordPolicyChange::Rename {
                rename_span: *rename_span,
                to_span: *to_span,
                new_name_span: *new_name_span,
            },
            Self::SetPasswordMinLength {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordMaxLength {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordMinUpperCaseChars {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordMinLowerCaseChars {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordMinNumericChars {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordMinSpecialChars {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordMinAgeDays {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordMaxAgeDays {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordMaxRetries {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordLockoutTimeMins {
                set_span,
                property_span,
                eq_span,
                value_span,
            }
            | Self::SetPasswordHistory {
                set_span,
                property_span,
                eq_span,
                value_span,
            } => AstPasswordPolicyChange::Set {
                set_span: *set_span,
                property_span: Some(*property_span),
                eq_span: *eq_span,
                value_span: *value_span,
            },
            Self::SetComment {
                set_span,
                comment_span,
                eq_span,
                comment_value_span,
            } => AstPasswordPolicyChange::Set {
                set_span: *set_span,
                property_span: *comment_span,
                eq_span: *eq_span,
                value_span: *comment_value_span,
            },
            Self::UnsetPasswordMinLength {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordMaxLength {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordMinUpperCaseChars {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordMinLowerCaseChars {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordMinNumericChars {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordMinSpecialChars {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordMinAgeDays {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordMaxAgeDays {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordMaxRetries {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordLockoutTimeMins {
                unset_span,
                property_span,
            }
            | Self::UnsetPasswordHistory {
                unset_span,
                property_span,
            } => AstPasswordPolicyChange::Unset {
                unset_span: *unset_span,
                property_span: Some(*property_span),
            },
            Self::UnsetComment {
                unset_span,
                comment_span,
            } => AstPasswordPolicyChange::Unset {
                unset_span: *unset_span,
                property_span: *comment_span,
            },
            Self::SetTag {
                set_span,
                tag_span,
                assignments_span,
                tags,
            } => AstPasswordPolicyChange::SetTag {
                set_span: *set_span,
                tag_span: *tag_span,
                assignments_span: *assignments_span,
                tags,
            },
            Self::UnsetTag {
                unset_span,
                tag_span,
                tags_span,
                tags,
            } => AstPasswordPolicyChange::UnsetTag {
                unset_span: *unset_span,
                tag_span: *tag_span,
                tags_span: *tags_span,
                tags,
            },
        }
    }

    /// Returns true if this action is a SET property (not TAG).
    pub fn is_set_property(&self) -> bool {
        match self.change() {
            AstPasswordPolicyChange::Set { .. } => true,
            AstPasswordPolicyChange::Rename { .. }
            | AstPasswordPolicyChange::Unset { .. }
            | AstPasswordPolicyChange::SetTag { .. }
            | AstPasswordPolicyChange::UnsetTag { .. } => false,
        }
    }

    /// Returns true if this action is an UNSET property (not TAG).
    pub fn is_unset_property(&self) -> bool {
        match self.change() {
            AstPasswordPolicyChange::Unset { .. } => true,
            AstPasswordPolicyChange::Rename { .. }
            | AstPasswordPolicyChange::Set { .. }
            | AstPasswordPolicyChange::SetTag { .. }
            | AstPasswordPolicyChange::UnsetTag { .. } => false,
        }
    }
}

/// DROP PASSWORD POLICY statement.
#[derive(Debug, Clone)]
pub struct AstDropPasswordPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP PASSWORD POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropPasswordPolicyId>,

    // Keyword spans
    pub drop_span: Span,
    pub password_span: Span, // PASSWORD is Identifier!
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name
    pub policy_name_span: Span,
}

// ============================================================================
// AGGREGATION POLICY statements
// ============================================================================

/// CREATE AGGREGATION POLICY statement.
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] AGGREGATION POLICY [IF NOT EXISTS] <name>
///   AS () RETURNS AGGREGATION_CONSTRAINT -> <body>
///   [COMMENT = '<string>']
/// ```
///
/// Aggregation policies enforce differential privacy by requiring query results
/// to be aggregated with a minimum group size, preventing individual record exposure.
#[derive(Debug, Clone)]
pub struct AstCreateAggregationPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE AGGREGATION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateAggregationPolicyId>,

    // Keyword spans
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub aggregation_span: Span, // AGGREGATION is Identifier!
    pub policy_span: Span,

    /// Span covering the policy name (may be qualified: db.schema.name)
    pub policy_name_span: Span,

    /// Span covering "AS ()" signature
    pub as_signature_span: Span,

    /// Span covering "RETURNS AGGREGATION_CONSTRAINT"
    pub returns_span: Span,

    /// Span covering the body expression (after ->)
    pub body_span: Span,

    /// Parsed body expression (for semantic analysis via CST)
    /// The body can be:
    /// - Function call: AGGREGATION_CONSTRAINT(MIN_GROUP_SIZE => 5)
    /// - Function call: NO_AGGREGATION_CONSTRAINT()
    /// - CASE expression: CASE WHEN ... THEN ... ELSE ... END
    pub body: Option<Box<AstExpr>>,

    /// Span covering COMMENT = 'value' if present
    pub comment_span: Option<Span>,

    /// Defensive design for future Snowflake additions
    pub extras: Vec<AstUnknownClause>,
}

/// ALTER AGGREGATION POLICY statement.
///
/// Syntax variants:
/// - `ALTER AGGREGATION POLICY [IF EXISTS] <name> RENAME TO <new_name>`
/// - `ALTER AGGREGATION POLICY [IF EXISTS] <name> SET BODY -> <expression>`
/// - `ALTER AGGREGATION POLICY [IF EXISTS] <name> SET COMMENT = '<string>'`
/// - `ALTER AGGREGATION POLICY [IF EXISTS] <name> UNSET COMMENT`
/// - `ALTER AGGREGATION POLICY <name> SET TAG <tag> = '<value>' [, ...]`
/// - `ALTER AGGREGATION POLICY <name> UNSET TAG <tag> [, ...]`
#[derive(Debug, Clone)]
pub struct AstAlterAggregationPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER AGGREGATION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxAlterAggregationPolicyStmtId>,

    // Keyword spans
    pub alter_span: Span,
    pub aggregation_span: Span, // AGGREGATION is Identifier!
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name
    pub name_span: Span,

    /// Span covering the action portion of the statement
    pub action_span: Span,

    /// The action(s) to perform
    pub actions: Vec<AstAlterAggregationPolicyAction>,
}

/// A single action within an ALTER AGGREGATION POLICY statement.
#[derive(Debug, Clone)]
pub struct AstAlterAggregationPolicyAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering this action
    pub span: Span,
    /// Optional typed-syntax node id for this action
    pub syntax_id: Option<crate::syntax::SyntaxAlterAggregationPolicyActionId>,
    /// The kind of action
    pub kind: AstAlterAggregationPolicyActionKind,
}

/// The kind of action in an ALTER AGGREGATION POLICY statement.
#[derive(Debug, Clone)]
pub enum AstAlterAggregationPolicyActionKind {
    /// RENAME TO <new_name>
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    /// `SET BODY -> <expression>`
    SetBody {
        set_span: Option<Span>,
        body_span: Option<Span>,
        arrow_span: Option<Span>,
        /// Span covering the body expression
        expression_span: Span,
        /// Parsed body expression (for semantic analysis via CST)
        expression: Option<Box<AstExpr>>,
    },

    /// `SET COMMENT = '<string>'`
    SetComment {
        set_span: Option<Span>,
        comment_span: Option<Span>,
        eq_span: Option<Span>,
        value_span: Span,
    },

    /// UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Option<Span>,
    },

    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        /// Span covering tag assignments (comma-separated)
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        /// Span covering tag names to unset
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },
}

/// DROP AGGREGATION POLICY statement.
///
/// Syntax: `DROP AGGREGATION POLICY <name>`
/// NOTE: IF EXISTS is NOT supported per Snowflake documentation
#[derive(Debug, Clone)]
pub struct AstDropAggregationPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP AGGREGATION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropAggregationPolicyId>,

    // Keyword spans
    pub drop_span: Span,
    pub aggregation_span: Span, // AGGREGATION is Identifier!
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name (may be qualified)
    pub policy_name_span: Span,
}

// ============================================================================
// PROJECTION POLICY - Enterprise Edition feature
// ============================================================================

/// CREATE PROJECTION POLICY statement.
///
/// Defines column projection restrictions based on role/conditions.
/// PROJECTION POLICY is an Enterprise Edition feature that controls:
/// - Whether columns can be projected (appear in SELECT results)
/// - Enforcement style: FAIL (reject query) or NULLIFY (return NULL)
/// - Role-based or conditional projection logic
///
/// Unique syntax characteristics:
/// - Function-style body with arrow operator: `AS () RETURNS PROJECTION_CONSTRAINT -> <body>`
/// - Body is a SQL expression (can be CASE, function calls, etc.)
/// - PROJECTION_CONSTRAINT is both type name and function name
/// - Named parameters with fat arrow: ALLOW => true, ENFORCEMENT => 'FAIL'
///
/// Syntax:
/// ```text
/// CREATE [OR REPLACE] PROJECTION POLICY [IF NOT EXISTS] name
///   AS () RETURNS PROJECTION_CONSTRAINT -> <body_expression>
///   [COMMENT = '<string>']
/// ```
///
/// Example: CREATE PROJECTION POLICY analyst_only AS ()
///          RETURNS PROJECTION_CONSTRAINT ->
///            CASE
///              WHEN CURRENT_ROLE() = 'ANALYST'
///                THEN PROJECTION_CONSTRAINT(ALLOW => true)
///              ELSE PROJECTION_CONSTRAINT(ALLOW => false, ENFORCEMENT => 'NULLIFY')
///            END;
#[derive(Debug, Clone)]
pub struct AstCreateProjectionPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire CREATE PROJECTION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxCreateProjectionPolicyId>,

    // Keyword spans (for semantic tracking and governance)
    pub create_span: Span,
    /// The `OR <word>` clause, where written.
    pub or_clause: Option<AstOrClause>,
    pub if_not_exists_span: Option<Span>,
    pub projection_span: Span, // PROJECTION is Identifier, not Keyword!
    pub policy_span: Span,

    /// Span covering the policy name identifier
    pub policy_name_span: Span,

    /// Span covering AS ()
    pub as_span: Option<Span>,
    pub empty_params_span: Option<Span>, // The () part

    /// Span covering RETURNS PROJECTION_CONSTRAINT
    pub returns_span: Option<Span>,
    pub return_type_span: Option<Span>, // PROJECTION_CONSTRAINT identifier

    /// Span covering the arrow operator ->
    pub arrow_span: Option<Span>,

    /// Span covering the entire body expression (after ->)
    /// Body can be: direct PROJECTION_CONSTRAINT(...) call or CASE expression
    pub body_span: Span,

    /// Optional parsed body expression (if parser delegates to expression parser)
    /// Body is a SQL expression that must call PROJECTION_CONSTRAINT function
    pub body_expr: Option<Box<AstExpr>>,

    /// COMMENT = 'string'
    pub comment_span: Option<Span>,

    /// Unknown clauses not recognized by parser (defensive design).
    /// PROJECTION POLICY has fixed syntax, but this allows graceful handling
    /// of future Snowflake additions without breaking existing code.
    pub extras: Vec<AstUnknownClause>,
}

/// ALTER PROJECTION POLICY statement.
///
/// Modifies properties of an existing projection policy.
/// Includes governance-critical operations like body changes and policy renames.
///
/// Syntax variants:
/// - RENAME TO: `ALTER PROJECTION POLICY [IF EXISTS] name RENAME TO new_name`
/// - SET BODY: `ALTER PROJECTION POLICY [IF EXISTS] name SET BODY -> <expression>`
/// - SET TAG: `ALTER PROJECTION POLICY name SET TAG tag = 'value' [, ...]`
/// - UNSET TAG: `ALTER PROJECTION POLICY name UNSET TAG tag [, ...]`
/// - SET COMMENT: `ALTER PROJECTION POLICY [IF EXISTS] name SET COMMENT = 'string'`
/// - UNSET COMMENT: `ALTER PROJECTION POLICY [IF EXISTS] name UNSET COMMENT`
#[derive(Debug, Clone)]
pub struct AstAlterProjectionPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire ALTER PROJECTION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxAlterProjectionPolicyStmtId>,
    /// Span covering the ALTER keyword
    pub alter_span: Span,
    /// Span covering the PROJECTION identifier (not a keyword!)
    pub projection_span: Span,
    /// Span covering the POLICY keyword
    pub policy_span: Span,
    /// Optional span covering IF EXISTS
    pub if_exists_span: Option<Span>,
    /// Span covering the policy name
    pub name_span: Span,
    /// Span covering the action (everything after the policy name)
    pub action_span: Span,
    /// Parsed action
    pub action: AstAlterProjectionPolicyAction,
}

/// One ALTER PROJECTION POLICY action.
#[derive(Debug, Clone)]
pub struct AstAlterProjectionPolicyAction {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire action
    pub span: Span,
    /// Optional typed-syntax node id for this action
    pub syntax_id: Option<crate::syntax::SyntaxAlterProjectionPolicyActionId>,
    pub kind: AstAlterProjectionPolicyActionKind,
}

/// ALTER PROJECTION POLICY action kinds.
#[derive(Debug, Clone)]
pub enum AstAlterProjectionPolicyActionKind {
    /// RENAME TO <new_name>
    /// Supports IF EXISTS: ALTER PROJECTION POLICY [ IF EXISTS ] name RENAME TO new_name
    RenameTo {
        rename_span: Option<Span>,
        to_span: Option<Span>,
        new_name_span: Span,
    },

    /// `SET BODY -> <expression>`
    /// Body is a SQL expression that must call PROJECTION_CONSTRAINT function
    /// Supports IF EXISTS: ALTER PROJECTION POLICY [ IF EXISTS ] name SET BODY -> expr
    SetBody {
        set_span: Option<Span>,
        body_span: Option<Span>,
        arrow_span: Option<Span>,
        /// Span covering the entire body expression (after ->)
        expression_span: Span,
        /// Optional parsed body expression
        body_expr: Option<Box<AstExpr>>,
    },

    /// `SET TAG <tag_name> = '<value>' [, ...]`
    SetTag {
        set_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag assignments as spans (covers "tag = 'value'" pairs)
        assignments_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// UNSET TAG <tag_name> [, ...]
    UnsetTag {
        unset_span: Option<Span>,
        tag_span: Option<Span>,
        /// Tag names to unset (comma-separated spans)
        tags_span: Span,
        /// The tags, each name read as an object name.
        tags: Vec<AstTagRef>,
    },

    /// `SET COMMENT = '<string>'`
    /// Supports IF EXISTS: ALTER PROJECTION POLICY [ IF EXISTS ] name SET COMMENT = 'value'
    SetComment {
        set_span: Option<Span>,
        comment_span: Option<Span>,
        eq_span: Option<Span>,
        comment_value_span: Span,
    },

    /// UNSET COMMENT
    /// Supports IF EXISTS: ALTER PROJECTION POLICY [ IF EXISTS ] name UNSET COMMENT
    UnsetComment {
        unset_span: Option<Span>,
        comment_span: Option<Span>,
    },
}

/// DROP PROJECTION POLICY statement.
///
/// Removes a projection policy from the schema.
/// Note: Snowflake DROP PROJECTION POLICY does NOT support IF EXISTS.
///
/// Syntax: DROP PROJECTION POLICY name
#[derive(Debug, Clone)]
pub struct AstDropProjectionPolicy {
    pub node_id: crate::ast::NodeId,
    /// Span covering the entire DROP PROJECTION POLICY statement
    pub span: Span,
    /// Optional typed-syntax node id for this statement
    pub syntax_id: Option<crate::syntax::SyntaxDropProjectionPolicyId>,

    // Keyword spans
    pub drop_span: Span,
    pub projection_span: Span, // PROJECTION is Identifier, not Keyword!
    pub policy_span: Span,
    pub if_exists_span: Option<Span>,

    /// Span covering the policy name (may be qualified: db.schema.policy)
    pub policy_name_span: Span,
}
