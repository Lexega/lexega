// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! PostgreSQL statements: `SET`, extensions, row-level security policies,
//! domains, indexes, prepared statements, `COPY`, `REFRESH`, `LISTEN` and
//! `NOTIFY`, dropped sequences and types, and default privileges.

use super::*;
use crate::lexer::Span;

/// PostgreSQL `DROP SEQUENCE` statement.
///
/// ```sql
/// DROP SEQUENCE [IF EXISTS] name [, ...] [CASCADE | RESTRICT]
/// ```
#[derive(Debug, Clone)]
pub struct AstPgDropSequence {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists: bool,
    pub sequence_names: Vec<Span>,
    pub cascade_restrict: Option<PgCascadeRestrict>,
}

/// PostgreSQL `DROP TYPE` statement.
///
/// ```sql
/// DROP TYPE [IF EXISTS] name [, ...] [CASCADE | RESTRICT]
/// ```
#[derive(Debug, Clone)]
pub struct AstPgDropType {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub if_exists: bool,
    pub type_names: Vec<Span>,
    pub cascade_restrict: Option<PgCascadeRestrict>,
}

/// PostgreSQL `SET` / `RESET` session-configuration statement.
///
/// ```sql
/// SET [SESSION | LOCAL] ROLE { role | NONE | DEFAULT }
/// SET [SESSION | LOCAL] SESSION AUTHORIZATION { user | DEFAULT }
/// SET [SESSION | LOCAL] search_path TO ...
/// SET [SESSION | LOCAL] config_parameter { TO | = } value [, ...]
/// RESET { ROLE | SESSION AUTHORIZATION | search_path | parameter | ALL }
/// ```
///
/// Typed `kind` discriminator lets PG-ROLE-SET predicate on the
/// `SetRole` / `SetSessionAuthorization` variants without text
/// scanning. The PG-SESSION-* family composes against the remaining
/// variants.
#[derive(Debug, Clone)]
pub struct AstPgSet {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: PgSetKind,
    /// How long the setting lasts: `SET LOCAL` to the end of the
    /// transaction, any other form for the session.
    pub scope: PgSetScope,
    /// Each schema `SET search_path TO …` names, as written, in order (the
    /// string of `SET SCHEMA 'value'`); empty for `TO DEFAULT` and for every
    /// other form.
    pub search_path: Vec<Span>,
    /// The parameter set, reset or shown, as written (`ROLE`, `SESSION
    /// AUTHORIZATION`, `search_path`, `TIME ZONE`, `statement_timeout`,
    /// `spark.sql.ansi.enabled`). None where every parameter is reset or
    /// shown.
    pub parameter: Option<Span>,
    /// The value after `=` or `TO`, or after a parameter written without
    /// either (`SET TIME ZONE 'UTC'`, `SET ROLE admin`).
    pub value: Option<AstSettingValue>,
}

/// How long a `SET` lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgSetScope {
    /// `SET` or `SET SESSION`, and every `RESET`: the session.
    Session,
    /// `SET LOCAL`: the transaction it runs in.
    Local,
}

/// A value a `SET` gives a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstSettingValue {
    pub span: Span,
    /// The kind of the value's one token; `Other` for a value of several.
    pub kind: AstSettingValueKind,
}

/// Closed enum of `SET` / `RESET` statement variants, 1:1 with PG
/// grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgSetKind {
    /// `SET [SESSION | LOCAL] ROLE …` — changes the current role for
    /// permission checks.
    SetRole,
    /// `SET [SESSION | LOCAL] SESSION AUTHORIZATION …` — impersonates
    /// another database user.
    SetSessionAuthorization,
    /// `SET [SESSION | LOCAL] search_path TO …`, and its alias `SET SCHEMA
    /// 'value'` — modifies object resolution scope.
    SetSearchPath,
    /// `SET [SESSION | LOCAL] <other_config> { TO | = } …` — every other
    /// parameter.
    SetParameter,
    /// `RESET ROLE`.
    ResetRole,
    /// `RESET SESSION AUTHORIZATION`.
    ResetSessionAuthorization,
    /// `RESET search_path`.
    ResetSearchPath,
    /// `RESET <other_config>` — catch-all for non-role / non-search_path
    /// RESETs.
    ResetParameter,
    /// `RESET ALL`, or Databricks' `RESET` alone.
    ResetAll,
    /// Databricks `SET`, `SET -v` (every parameter) and `SET <key>` (one):
    /// the values shown, none changed.
    ShowParameter,
}

/// PostgreSQL DROP EXTENSION statement.
///
/// ```sql
/// DROP EXTENSION [IF EXISTS] name [, ...] [CASCADE | RESTRICT]
/// ```
///
/// Distinct from the generic `DROP <object>` path because PG accepts
/// a comma-separated extension list. Cascade flows through
/// [`PgCascadeRestrict`] — same shape `AstDropDomain` /
/// `AstPgDropIndex` use.
/// PostgreSQL `ALTER EXTENSION name { UPDATE [ TO new_version ] | SET
/// SCHEMA new_schema | ADD member_object | DROP member_object }`.
#[derive(Debug, Clone)]
pub struct AstPgAlterExtension {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The extension's name.
    pub name: Span,
    pub action: AstAlterExtensionAction,
}

/// What an `ALTER EXTENSION` does.
#[derive(Debug, Clone)]
pub enum AstAlterExtensionAction {
    /// `UPDATE [ TO new_version ]`: the extension brought to a version,
    /// the latest where none is written.
    Update { to: Option<Span> },
    /// `SET SCHEMA new_schema`: the extension's objects moved there.
    SetSchema { schema: Span },
    /// `ADD member_object`: an existing object made a member of the
    /// extension.
    Add(AstExtensionMember),
    /// `DROP member_object`: an object no longer a member of the extension;
    /// the object itself is kept.
    Drop(AstExtensionMember),
}

/// The object `ALTER EXTENSION … ADD | DROP` names, written as `COMMENT ON`
/// writes its object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstExtensionMember {
    /// The object's kind as written (`TABLE`, `FOREIGN DATA WRAPPER`,
    /// `FUNCTION`).
    pub kind: Span,
    /// The object as written after its kind: its name and its signature
    /// (`f(integer)`), or the text in place of a name (`(text AS int4)`).
    pub object: Span,
    /// The object's name; `None` for an operator, a cast, a transform and a
    /// type not written as a name.
    pub name: Option<Span>,
}

#[derive(Debug, Clone)]
pub struct AstPgDropExtension {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True if `IF EXISTS` clause present.
    pub if_exists: bool,
    /// Comma-separated extension name spans. PG grammar permits one
    /// or more names.
    pub extension_names: Vec<Span>,
    /// `CASCADE` or `RESTRICT` suffix, if present.
    pub cascade_restrict: Option<PgCascadeRestrict>,
}

/// PostgreSQL DROP INDEX statement.
///
/// ```sql
/// DROP INDEX [CONCURRENTLY] [IF EXISTS] name [, ...] [CASCADE | RESTRICT]
/// ```
///
/// Distinct from the generic `DROP <object>` path because PG syntax
/// permits a `CONCURRENTLY` modifier (locking semantics that no other
/// dialect honors here) and accepts a comma-separated list of index
/// names. Cascade flows through [`PgCascadeRestrict`] — same shape
/// `AstDropDomain` uses.
#[derive(Debug, Clone)]
pub struct AstPgDropIndex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// True if `CONCURRENTLY` keyword present.
    pub concurrently: bool,
    /// True if `IF EXISTS` clause present.
    pub if_exists: bool,
    /// Comma-separated index name spans. Each span covers the
    /// (optionally schema-qualified) index identifier. PG grammar
    /// permits one or more names.
    pub index_names: Vec<Span>,
    /// MySQL `ON tbl_name` target table, if present (`DROP INDEX idx ON t`).
    pub on_table_span: Option<Span>,
    /// `CASCADE` or `RESTRICT` suffix, if present.
    pub cascade_restrict: Option<PgCascadeRestrict>,
}

/// `DROP TRIGGER`, in every dialect that has triggers:
///
/// ```sql
/// DROP TRIGGER [IF EXISTS] name [, ...] [ON { table | DATABASE | ALL SERVER }]
///     [CASCADE | RESTRICT]
/// DROP EVENT TRIGGER [IF EXISTS] name [CASCADE | RESTRICT]
/// ```
///
/// MySQL and T-SQL drop a trigger by its name, `[schema.]name`; T-SQL takes
/// a list, and `ON DATABASE` or `ON ALL SERVER` for a DDL or logon trigger.
/// PostgreSQL names the table the trigger is on, and takes `CASCADE` or
/// `RESTRICT`; its event trigger is the database's.
#[derive(Debug, Clone)]
pub struct AstDropTrigger {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxDropTriggerStmtId>,
    /// `DROP EVENT TRIGGER`.
    pub event: bool,
    pub if_exists: bool,
    /// Each trigger name, in the order written.
    pub trigger_names: Vec<Span>,
    /// What `ON` names, where it is written.
    pub on: Option<AstTriggerOn>,
    pub cascade_mode: Option<AstCascadeMode>,
}

/// What a `DROP TRIGGER`'s `ON` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstTriggerOn {
    /// `ON <table>`: the table the trigger is on.
    Table(Span),
    /// `ON DATABASE`: a DDL trigger of the database the statement runs in.
    Database,
    /// `ON ALL SERVER`: a DDL or logon trigger of the server.
    AllServer,
}

// =============================================================================
// PostgreSQL Row-Level Security (RLS) POLICY Statements
// =============================================================================

/// The command a policy applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgPolicyCommand {
    All,
    Select,
    Insert,
    Update,
    Delete,
}

/// PERMISSIVE or RESTRICTIVE policy type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgPolicyPermissiveness {
    Permissive,
    Restrictive,
}

/// A role target in the TO clause (can be a name, PUBLIC, CURRENT_USER, etc.).
#[derive(Debug, Clone)]
pub struct PgPolicyRole {
    pub span: Span,
}

/// CREATE POLICY statement (PostgreSQL).
///
/// ```sql
/// CREATE POLICY name ON table_name
///     [ AS { PERMISSIVE | RESTRICTIVE } ]
///     [ FOR { ALL | SELECT | INSERT | UPDATE | DELETE } ]
///     [ TO { role_name | PUBLIC | CURRENT_USER | ... } [, ...] ]
///     [ USING ( using_expression ) ]
///     [ WITH CHECK ( check_expression ) ]
/// ```
#[derive(Debug, Clone)]
pub struct AstCreatePgPolicy {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxCreatePgPolicyStmtId>,
    /// Policy name
    pub policy_name: Span,
    /// Table name (possibly schema-qualified)
    pub table_name: Span,
    /// AS PERMISSIVE or AS RESTRICTIVE
    pub permissiveness: Option<(PgPolicyPermissiveness, Span)>,
    /// FOR command
    pub command: Option<(PgPolicyCommand, Span)>,
    /// FOR keyword span
    pub for_span: Option<Span>,
    /// TO role list
    pub roles: Vec<PgPolicyRole>,
    /// TO keyword span
    pub to_span: Option<Span>,
    /// USING expression
    pub using_expr: Option<Box<AstExpr>>,
    /// USING keyword + parens span (USING(...))
    pub using_span: Option<Span>,
    /// WITH CHECK expression
    pub check_expr: Option<Box<AstExpr>>,
    /// WITH CHECK keyword + parens span
    pub with_check_span: Option<Span>,
}

/// ALTER POLICY action kind.
#[derive(Debug, Clone)]
pub enum AlterPgPolicyAction {
    /// ALTER POLICY name ON table RENAME TO new_name
    Rename {
        rename_span: Span,
        to_span: Span,
        new_name: Span,
    },
    /// ALTER POLICY name ON table [TO ...] [USING (...)] [WITH CHECK (...)]
    Modify {
        roles: Vec<PgPolicyRole>,
        to_span: Option<Span>,
        using_expr: Option<Box<AstExpr>>,
        using_span: Option<Span>,
        check_expr: Option<Box<AstExpr>>,
        with_check_span: Option<Span>,
    },
}

/// ALTER POLICY statement (PostgreSQL).
///
/// ```sql
/// ALTER POLICY name ON table_name RENAME TO new_name
/// ALTER POLICY name ON table_name
///     [ TO { role_name | PUBLIC | ... } [, ...] ]
///     [ USING ( expr ) ]
///     [ WITH CHECK ( expr ) ]
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterPgPolicy {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxAlterPgPolicyStmtId>,
    /// Policy name
    pub policy_name: Span,
    /// Table name (possibly schema-qualified)
    pub table_name: Span,
    /// The action
    pub action: AlterPgPolicyAction,
}

/// DROP POLICY statement (PostgreSQL).
///
/// ```sql
/// DROP POLICY [ IF EXISTS ] name ON table_name [ CASCADE | RESTRICT ]
/// ```
#[derive(Debug, Clone)]
pub struct AstDropPgPolicy {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxDropPgPolicyStmtId>,
    /// True if IF EXISTS present
    pub if_exists: bool,
    /// Policy name
    pub policy_name: Span,
    /// Table name (possibly schema-qualified)
    pub table_name: Span,
    /// CASCADE or RESTRICT
    pub cascade_restrict: Option<PgCascadeRestrict>,
}

// =============================================================================
// PostgreSQL DOMAIN Statements
// =============================================================================

/// A single constraint within a CREATE DOMAIN or ALTER DOMAIN ADD CONSTRAINT.
///
/// Covers: [CONSTRAINT name] { NOT NULL | NULL | CHECK (expression) }
#[derive(Debug, Clone)]
pub struct DomainConstraint {
    /// Full span of this constraint (from CONSTRAINT keyword or NOT/NULL/CHECK to end)
    pub span: Span,
    /// Optional constraint name: `CONSTRAINT <name>`
    pub constraint_name: Option<Span>,
    /// The kind of constraint
    pub kind: DomainConstraintKind,
}

/// The kind of domain constraint.
#[derive(Debug, Clone)]
pub enum DomainConstraintKind {
    /// NOT NULL
    NotNull {
        /// Span covering "NOT NULL"
        span: Span,
    },
    /// NULL (explicitly nullable)
    Null {
        /// Span covering "NULL"
        span: Span,
    },
    /// CHECK (expression)
    Check {
        /// Span covering "CHECK (expression)" including parentheses
        check_span: Span,
        /// The parsed CHECK expression
        expression: Box<AstExpr>,
    },
}

/// CREATE DOMAIN statement (PostgreSQL).
///
/// ```sql
/// CREATE DOMAIN name [AS] data_type
///   [COLLATE collation]
///   [DEFAULT expression]
///   [domain_constraint ...]
/// ```
#[derive(Debug, Clone)]
pub struct AstCreateDomain {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxCreateDomainStmtId>,
    /// Domain name (possibly schema-qualified)
    pub domain_name: Span,
    /// Optional AS keyword span
    pub as_keyword_span: Option<Span>,
    /// Data type span (e.g., "TEXT", "VARCHAR(255)", "NUMERIC(5,2)", "INTEGER[]")
    pub data_type_span: Span,
    /// Optional COLLATE collation span (covers `COLLATE <collation>`)
    pub collate_span: Option<Span>,
    /// Optional DEFAULT expression
    pub default_expr: Option<Box<AstExpr>>,
    /// Span of DEFAULT keyword + expression (for formatting fallback)
    pub default_span: Option<Span>,
    /// Constraints (NOT NULL, NULL, CHECK ...)
    pub constraints: Vec<DomainConstraint>,
}

/// ALTER DOMAIN action variants.
#[derive(Debug, Clone)]
pub enum AlterDomainAction {
    /// SET DEFAULT expression
    SetDefault {
        span: Span,
        expression: Box<AstExpr>,
    },
    /// DROP DEFAULT
    DropDefault { span: Span },
    /// SET NOT NULL
    SetNotNull { span: Span },
    /// DROP NOT NULL
    DropNotNull { span: Span },
    /// ADD [CONSTRAINT name] { NOT NULL | CHECK (expr) } [NOT VALID]
    AddConstraint {
        span: Span,
        constraint: DomainConstraint,
        not_valid: bool,
    },
    /// DROP CONSTRAINT [IF EXISTS] name [RESTRICT | CASCADE]
    DropConstraint {
        span: Span,
        if_exists: bool,
        constraint_name: Span,
        cascade_restrict: Option<PgCascadeRestrict>,
    },
    /// RENAME CONSTRAINT old_name TO new_name
    RenameConstraint {
        span: Span,
        old_name: Span,
        new_name: Span,
    },
    /// VALIDATE CONSTRAINT name
    ValidateConstraint { span: Span, constraint_name: Span },
    /// OWNER TO { user | CURRENT_ROLE | CURRENT_USER | SESSION_USER }
    OwnerTo { span: Span, new_owner: Span },
    /// RENAME TO new_name
    RenameTo { span: Span, new_name: Span },
    /// SET SCHEMA new_schema
    SetSchema { span: Span, new_schema: Span },
}

/// ALTER DOMAIN statement (PostgreSQL).
///
/// ```sql
/// ALTER DOMAIN name <action>
/// ```
#[derive(Debug, Clone)]
pub struct AstAlterDomain {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxAlterDomainStmtId>,
    /// Domain name (possibly schema-qualified)
    pub domain_name: Span,
    /// The alter action
    pub action: AlterDomainAction,
}

/// DROP DOMAIN statement (PostgreSQL).
///
/// ```sql
/// DROP DOMAIN [IF EXISTS] name [, ...] [CASCADE | RESTRICT]
/// ```
#[derive(Debug, Clone)]
pub struct AstDropDomain {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxDropDomainStmtId>,
    /// True if IF EXISTS present
    pub if_exists: bool,
    /// Domain names (one or more, possibly schema-qualified)
    pub domain_names: Vec<Span>,
    /// CASCADE or RESTRICT
    pub cascade_restrict: Option<PgCascadeRestrict>,
}

// =============================================================================
// ALTER INDEX (PostgreSQL)
// =============================================================================

/// ALTER INDEX statement (PostgreSQL).
///
/// Covers all subforms:
/// - `ALTER INDEX [ IF EXISTS ] name RENAME TO new_name`
/// - `ALTER INDEX [ IF EXISTS ] name SET TABLESPACE ts_name`
/// - `ALTER INDEX [ IF EXISTS ] name ATTACH PARTITION index_name`
/// - `ALTER INDEX [ IF EXISTS ] name [NO] DEPENDS ON EXTENSION ext_name`
/// - `ALTER INDEX [ IF EXISTS ] name SET ( param = value [, ...] )`
/// - `ALTER INDEX [ IF EXISTS ] name RESET ( param [, ...] )`
/// - `ALTER INDEX [ IF EXISTS ] name ALTER [ COLUMN ] column_number SET STATISTICS integer`
/// - `ALTER INDEX ALL IN TABLESPACE name [ OWNED BY ... ] SET TABLESPACE new_ts [ NOWAIT ]`
#[derive(Debug, Clone)]
pub struct AstAlterIndex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxAlterIndexStmtId>,
    /// The action being performed
    pub action: AlterIndexAction,
}

/// The specific action in an ALTER INDEX statement.
#[derive(Debug, Clone)]
pub enum AlterIndexAction {
    /// ALTER INDEX [IF EXISTS] name action
    Named {
        /// Span of IF keyword (if IF EXISTS is present)
        if_span: Option<Span>,
        /// Span of EXISTS keyword (if IF EXISTS is present)
        exists_span: Option<Span>,
        /// Index name span (possibly schema-qualified)
        name: Span,
        /// The sub-action
        sub_action: AlterIndexSubAction,
    },
    /// `ALTER INDEX ALL IN TABLESPACE name [OWNED BY role [, ...]] SET TABLESPACE new_ts [NOWAIT]`
    AllInTablespace {
        /// Span of ALL keyword
        all_span: Span,
        /// Span of IN keyword
        in_span: Span,
        /// Span of first TABLESPACE keyword
        tablespace_span: Span,
        /// Source tablespace name span
        tablespace_name: Span,
        /// Span of OWNED keyword (if present)
        owned_span: Option<Span>,
        /// Span of BY keyword (if present)
        by_span: Option<Span>,
        /// OWNED BY roles (empty if not present)
        owned_by_roles: Vec<Span>,
        /// Span of SET keyword
        set_span: Span,
        /// Span of second TABLESPACE keyword
        set_tablespace_span: Span,
        /// Target tablespace name span
        new_tablespace_name: Span,
        /// Span of NOWAIT keyword (if present)
        nowait_span: Option<Span>,
        /// End position of the entire clause (accounts for NOWAIT)
        end_pos: u32,
    },
    /// T-SQL: `ALTER INDEX { name | ALL } ON <object> { REBUILD | REORGANIZE | DISABLE | SET (...) }`
    OnObject {
        /// Index name span; `None` when `ALL` is used
        name: Option<Span>,
        /// Span of `ALL` keyword (present when `name` is `None`)
        all_span: Option<Span>,
        /// Span of `ON` keyword
        on_span: Span,
        /// Target table/view name span (possibly schema-qualified)
        object: Span,
        /// Which maintenance action
        maintenance: AlterIndexMaintenance,
        /// Span of the maintenance keyword (`REBUILD`/`REORGANIZE`/`DISABLE`/`SET`)
        maintenance_span: Span,
        /// Preserved span of any trailing options (`PARTITION = …`, `WITH (…)`,
        /// or the `SET (…)` body) — emitted verbatim. `None` when absent.
        tail_span: Option<Span>,
    },
}

/// T-SQL ALTER INDEX maintenance action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlterIndexMaintenance {
    Rebuild,
    Reorganize,
    Disable,
    Set,
}

/// Sub-actions for named ALTER INDEX.
#[derive(Debug, Clone)]
pub enum AlterIndexSubAction {
    /// RENAME TO new_name
    RenameTo {
        rename_span: Span,
        to_span: Span,
        new_name: Span,
    },
    /// SET TABLESPACE tablespace_name
    SetTablespace {
        set_span: Span,
        tablespace_span: Span,
        tablespace_name: Span,
    },
    /// ATTACH PARTITION index_name
    AttachPartition {
        attach_span: Span,
        partition_span: Option<Span>,
        index_name: Span,
    },
    /// `[NO] DEPENDS ON EXTENSION extension_name`
    DependsOnExtension {
        no_span: Option<Span>,
        depends_span: Span,
        on_span: Span,
        extension_span: Span,
        extension_name: Span,
    },
    /// SET ( param = value [, ...] )
    SetParams { set_span: Span, params_span: Span },
    /// RESET ( param [, ...] )
    ResetParams { reset_span: Span, params_span: Span },
    /// `ALTER [ COLUMN ] column_number SET STATISTICS integer`
    AlterColumnStatistics {
        alter_span: Span,
        column_span: Option<Span>,
        column_number: Span,
        set_span: Span,
        statistics_span: Span,
        statistics_value: Span,
    },
}

// =============================================================================
// REINDEX (PostgreSQL)
// =============================================================================

/// REINDEX statement (PostgreSQL).
///
/// ```sql
/// REINDEX [ ( option [, ...] ) ] { INDEX | TABLE | SCHEMA } [ CONCURRENTLY ] name
/// REINDEX [ ( option [, ...] ) ] { DATABASE | SYSTEM } [ CONCURRENTLY ] [ name ]
/// ```
#[derive(Debug, Clone)]
pub struct AstReindex {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxReindexStmtId>,
    /// Parenthesized options (spans the full `( ... )` block if present)
    pub options_span: Option<Span>,
    /// The target type (INDEX, TABLE, SCHEMA, DATABASE, SYSTEM)
    pub target_type: ReindexTargetType,
    /// Span of the target type keyword
    pub target_type_span: Span,
    /// Span of CONCURRENTLY keyword (if present)
    pub concurrently_span: Option<Span>,
    /// Target name (optional for DATABASE/SYSTEM)
    pub name: Option<Span>,
}

/// Target type for REINDEX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReindexTargetType {
    Index,
    Table,
    Schema,
    Database,
    System,
}

// =============================================================================
// PREPARE / EXECUTE / DEALLOCATE (PostgreSQL prepared statements)
// =============================================================================

/// PREPARE statement (PostgreSQL).
///
/// ```sql
/// PREPARE name [ ( data_type [, ...] ) ] AS statement
/// ```
#[derive(Debug, Clone)]
pub struct AstPgPrepare {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxPgPrepareStmtId>,
    /// Name of the prepared statement
    pub name: Span,
    /// Optional parameter type list span (includes parens)
    pub param_types_span: Option<Span>,
    /// Span of the AS keyword (PostgreSQL form). For the MySQL
    /// `PREPARE name FROM <expr>` form this span covers the FROM
    /// keyword instead — both spellings are accepted, and the
    /// `from_expr` field disambiguates.
    pub as_span: Span,
    /// PostgreSQL form: the inner statement (SELECT, INSERT, UPDATE,
    /// DELETE, MERGE, VALUES) following the `AS` keyword.
    /// MySQL `PREPARE name FROM <expr>` form populates `from_expr`
    /// instead; this field is a synthetic placeholder (typically
    /// `AstStmt::Null`).
    pub body: Box<AstStmt>,
    /// MySQL form: the FROM-clause expression that yields the SQL
    /// string to prepare (string literal, session variable, or
    /// `CONCAT(...)`-built expression). `None` for the PostgreSQL
    /// `PREPARE … AS <stmt>` form.
    pub from_expr: Option<Box<AstExpr>>,
}

/// EXECUTE prepared statement (PostgreSQL).
///
/// ```sql
/// EXECUTE name [ ( parameter [, ...] ) ]
/// ```
#[derive(Debug, Clone)]
pub struct AstPgExecute {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxPgExecuteStmtId>,
    /// Name of the prepared statement to execute
    pub name: Span,
    /// Optional argument list span (includes parens) — PostgreSQL
    /// `EXECUTE name (expr, ...)` form.
    pub args_span: Option<Span>,
    /// Optional MySQL bind-parameter tail span covering `USING @v1, @v2,
    /// ...` (includes the USING keyword). Mutually exclusive with
    /// `args_span` in practice.
    pub using_span: Option<Span>,
    /// The values bound to the prepared statement's parameters, in order:
    /// the arguments in parentheses or after `USING`. `Err` where an
    /// argument in parentheses is not one expression: the text inside the
    /// parentheses, unread.
    pub args: Result<Vec<crate::ast::AstExpr>, UnreadText>,
}

/// DEALLOCATE prepared statement (PostgreSQL).
///
/// ```sql
/// DEALLOCATE [ PREPARE ] { name | ALL }
/// ```
#[derive(Debug, Clone)]
pub struct AstPgDeallocate {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxPgDeallocateStmtId>,
    /// Optional span of PREPARE keyword when present
    pub prepare_span: Option<Span>,
    /// The target: either a name span or ALL
    pub target: PgDeallocateTarget,
}

/// Target for DEALLOCATE.
#[derive(Debug, Clone)]
pub enum PgDeallocateTarget {
    /// DEALLOCATE name
    Name(Span),
    /// DEALLOCATE ALL
    All(Span),
}

/// PostgreSQL COPY statement.
///
/// ```sql
/// COPY table_name [ (col, ...) ] FROM { 'file' | PROGRAM 'cmd' | STDIN }
///     [ [ WITH ] ( option [, ...] ) ] [ WHERE condition ]
///
/// COPY { table_name [ (col, ...) ] | ( query ) } TO { 'file' | PROGRAM 'cmd' | STDOUT }
///     [ [ WITH ] ( option [, ...] ) ]
/// ```
#[derive(Debug, Clone)]
pub struct AstPgCopy {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxPgCopyStmtId>,
    /// FROM or TO
    pub direction: PgCopyDirection,
    /// Table name span (possibly schema-qualified), or query span (including parens)
    pub subject: PgCopySubject,
    /// Optional column list span including parens: (col1, col2, ...)
    pub columns_span: Option<Span>,
    /// The source/destination span
    pub target: PgCopyTarget,
    /// Optional WITH (...) options span (includes parens and optional WITH keyword)
    pub options_span: Option<Span>,
    /// Optional WHERE clause span (COPY FROM only)
    pub where_span: Option<Span>,
    /// The rows a `COPY … FROM STDIN` reads, written after its terminator,
    /// through the line `\.` that ends them.
    pub data_span: Option<Span>,
}

/// Direction for PG COPY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgCopyDirection {
    From,
    To,
}

/// The subject of a PG COPY statement.
#[derive(Debug, Clone)]
pub enum PgCopySubject {
    /// A table name (possibly schema-qualified)
    Table(Span),
    /// A parenthesized query: (SELECT ...)
    /// The span covers the full `(SELECT ...)` including parens (for formatting).
    /// The AstStmt is the parsed inner query (for semantic extraction).
    Query(Span, Box<AstStmt>),
}

/// The target/source of a PG COPY statement.
#[derive(Debug, Clone)]
pub enum PgCopyTarget {
    /// A filename string literal
    File(Span),
    /// PROGRAM 'command' — span covers PROGRAM keyword + string literal
    Program(Span),
    /// STDIN
    Stdin(Span),
    /// STDOUT
    Stdout(Span),
    /// A psql client variable used as the endpoint, e.g. `COPY t FROM :source`
    /// (also `:'var'`). The concrete path is unknown until the psql client
    /// substitutes it, so it is not a literal File. Span covers ':' through the
    /// variable token.
    Placeholder(Span),
}

/// `REFRESH`, as PostgreSQL, Redshift and Databricks write it.
///
/// ```sql
/// REFRESH { MATERIALIZED VIEW | STREAMING TABLE } [ CONCURRENTLY ] name
///     [ WITH [ NO ] DATA ] [ FULL ] [ WHERE predicate ] [ SYNC | ASYNC ]
/// REFRESH FOREIGN { CATALOG | SCHEMA | TABLE } name [ RESOLVE DBFS LOCATION ]
/// REFRESH { TABLE | FUNCTION } name
/// REFRESH 'path'
/// ```
#[derive(Debug, Clone)]
pub struct AstRefresh {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxRefreshStmtId>,
    pub object: AstRefreshObject,
    /// The words naming the object's kind (`MATERIALIZED VIEW`); none for a
    /// path.
    pub object_span: Option<Span>,
    /// `CONCURRENTLY`.
    pub concurrently: Option<Span>,
    /// The object refreshed; absent for a path.
    pub name: Option<AstObjectRef>,
    /// The path of `REFRESH '<path>'`.
    pub path: Option<Span>,
    /// `WITH DATA` or `WITH NO DATA`.
    pub with_data: Option<AstRefreshData>,
    /// `FULL`: every row recomputed from the source.
    pub full: Option<Span>,
    /// `WHERE <predicate>`: the rows refreshed.
    pub predicate: Option<AstRefreshPredicate>,
    /// `SYNC` or `ASYNC`.
    pub mode: Option<(AstRefreshMode, Span)>,
    /// `RESOLVE DBFS LOCATION`.
    pub resolve_dbfs_location: Option<Span>,
    /// The text the statement holds that the parser did not read, in written
    /// order: a clause out of order or unknown, or text after the clauses
    /// read.
    pub unread: Vec<UnreadText>,
}

/// `WITH [NO] DATA` of a `REFRESH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstRefreshData {
    /// `WITH DATA`: the view is filled; `WITH NO DATA`: it is left empty.
    pub populate: bool,
    pub span: Span,
}

/// `WHERE <predicate>` of a `REFRESH`.
#[derive(Debug, Clone)]
pub struct AstRefreshPredicate {
    /// From `WHERE` to the predicate's end.
    pub span: Span,
    pub expr: Box<AstExpr>,
}

/// Simple PostgreSQL utility statement — span-based passthrough.
///
/// Used for administrative statements (CREATE RULE, CREATE AGGREGATE,
/// CREATE OPERATOR, ALTER SYSTEM, DROP OWNED, REASSIGN OWNED,
/// PUBLICATION, SUBSCRIPTION) that are parsed structurally but formatted via
/// span passthrough.
#[derive(Debug, Clone)]
pub struct AstPgSimpleUtility {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
}

/// PostgreSQL `DISCARD { ALL | PLANS | SEQUENCES | TEMPORARY | TEMP }`.
#[derive(Debug, Clone)]
pub struct AstPgDiscard {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// What it discards.
    pub target: AstDiscardTarget,
}

/// What a `DISCARD` discards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstDiscardTarget {
    /// `ALL`: the session's state, as `SET SESSION AUTHORIZATION DEFAULT`
    /// and `RESET ALL` among others would.
    All,
    /// `PLANS`: cached query plans.
    Plans,
    /// `SEQUENCES`: cached sequence state.
    Sequences,
    /// `TEMPORARY` or `TEMP`: the session's temporary tables.
    Temporary,
}

/// `CREATE`, `ALTER` or `DROP` of a PostgreSQL publication or
/// subscription. The text after its names is kept as written.
#[derive(Debug, Clone)]
pub struct AstPgReplicationStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub verb: AstReplicationVerb,
    /// The publications or subscriptions it names, in order: one, or a
    /// `DROP`'s list (`IF EXISTS` skipped).
    pub names: Vec<AstObjectRef>,
}

/// What a [`AstPgReplicationStmt`] does to the objects it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstReplicationVerb {
    Create,
    Alter,
    Drop,
}

/// `CLUSTER [VERBOSE | (options)] [table [USING index]]`, or the older
/// `CLUSTER [VERBOSE] index ON table`.
#[derive(Debug, Clone)]
pub struct AstPgCluster {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The table clustered; `None` for a bare `CLUSTER`.
    pub table: Option<AstObjectRef>,
    /// The index the table is clustered on.
    pub index: Option<AstObjectRef>,
}

/// `LOCK [TABLE] [ONLY] name [*] [, …] [IN mode MODE] [NOWAIT]`, and MySQL's
/// `LOCK TABLES name [AS alias] {READ | WRITE} [, …]`.
#[derive(Debug, Clone)]
pub struct AstPgLockTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The tables locked, in order.
    pub tables: Vec<AstObjectRef>,
}

/// `LISTEN channel`.
#[derive(Debug, Clone)]
pub struct AstPgListen {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The channel's name.
    pub channel: Span,
}

/// `NOTIFY channel [, 'payload']`.
#[derive(Debug, Clone)]
pub struct AstPgNotify {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The channel's name.
    pub channel: Option<Span>,
    /// The payload string after the comma.
    pub payload: Option<Span>,
}

/// `UNLISTEN channel | *`.
#[derive(Debug, Clone)]
pub struct AstPgUnlisten {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The channel's name; `None` for `UNLISTEN *`.
    pub channel: Option<Span>,
}

// ============================================================================
// PostgreSQL ALTER DEFAULT PRIVILEGES
// ============================================================================

/// `ALTER DEFAULT PRIVILEGES [ FOR { ROLE | USER } target [, …] ]
///   [ IN SCHEMA schema [, …] ]
///   { GRANT privs ON class TO grantee [, …] [ WITH GRANT OPTION ]
///   | REVOKE [ GRANT OPTION FOR ] privs ON class FROM grantee [, …] }`
///
/// Sets the privileges automatically applied to objects *created in the
/// future* by the target role(s) — a standing policy, not a one-time grant.
/// The governance-bearing primitives (action, object class, privileges,
/// grantees, scope) are typed here; the danger verdict (e.g. a default
/// grant to `PUBLIC`) is the consumer's.
#[derive(Debug, Clone)]
pub struct AstPgAlterDefaultPrivileges {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub action: DefaultPrivilegesAction,
    pub object_class: PgDefaultPrivObjectClass,
    /// `{ privileges | ALL [PRIVILEGES] }` — reuses the shared privilege list.
    pub privileges: AstPrivilegeList,
    /// `TO | FROM grantee [, …]` — reuses the shared grantee shape. A bare
    /// `PUBLIC` grantee surfaces as a `Role` named `PUBLIC`.
    pub grantees: Vec<AstGrantee>,
    /// `FOR { ROLE | USER } target [, …]` — whose future objects this affects.
    /// Empty when the clause is omitted (the current role).
    pub for_roles: Vec<Span>,
    /// `IN SCHEMA schema [, …]` — empty when omitted (applies to objects
    /// created in *all* schemas: the broad, global default).
    pub in_schemas: Vec<Span>,
    /// `WITH GRANT OPTION` — GRANT form only.
    pub with_grant_option: bool,
    /// `GRANT OPTION FOR` — REVOKE form only.
    pub grant_option_for: bool,
    /// Trailing `CASCADE | RESTRICT` — REVOKE form only. `None` for the
    /// GRANT form.
    pub cascade_mode: Option<AstCascadeMode>,
}

/// Whether an `ALTER DEFAULT PRIVILEGES` grants or revokes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultPrivilegesAction {
    Grant,
    Revoke,
}

/// The object class an `ALTER DEFAULT PRIVILEGES` applies to. PostgreSQL
/// admits exactly this closed set; `ROUTINES` is a synonym for `FUNCTIONS`
/// kept distinct so recognition stays faithful to the source spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgDefaultPrivObjectClass {
    Tables,
    Sequences,
    Functions,
    Routines,
    Types,
    Schemas,
}
