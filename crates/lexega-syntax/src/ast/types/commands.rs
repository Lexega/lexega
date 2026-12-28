// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `SHOW`, `USE`, `DESCRIBE`, `TRUNCATE` and `DROP`.

use super::*;
use crate::lexer::Span;

/// Object class named by a `SHOW <objects>` statement. Enumerates the
/// common + governance-relevant classes; the long tail falls back to
/// `Other(class words)`. `Grants` and `Policies` carry typed sub-shape.
#[derive(Debug, Clone)]
pub enum AstShowKind {
    Objects,
    Tables,
    ExternalTables,
    DynamicTables,
    IcebergTables,
    EventTables,
    Views,
    MaterializedViews,
    Columns,
    Databases,
    Schemas,
    Sequences,
    Stages,
    Pipes,
    Streams,
    Tasks,
    Functions,
    Procedures,
    Warehouses,
    Users,
    Roles,
    Parameters,
    FileFormats,
    Tags,
    Integrations,
    PrimaryKeys,
    /// `SHOW <kind> POLICIES`.
    Policies(ShowPolicyKind),
    /// `SHOW [FUTURE] GRANTS …` — privilege-graph enumeration.
    Grants(ShowGrantsSpec),
    /// Long-tail class; carries its words, upper-cased (`CREATE TABLE`,
    /// `TBLPROPERTIES`, `REGIONS`).
    Other(String),
}

/// Policy family in `SHOW <kind> POLICIES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowPolicyKind {
    Masking,
    RowAccess,
    Session,
    Password,
    Network,
    Authentication,
    Projection,
    Aggregation,
    Join,
    /// `SHOW POLICIES` with no recognized family qualifier.
    Unspecified,
}

/// Typed shape of `SHOW [FUTURE] GRANTS …`.
#[derive(Debug, Clone)]
pub struct ShowGrantsSpec {
    /// `SHOW FUTURE GRANTS …`.
    pub future: bool,
    /// Databricks' `SHOW GRANTS <principal> ON …`: the principal whose
    /// grants on the object are listed.
    pub principal: Option<ShowName>,
    pub relation: ShowGrantsRelation,
}

/// Which side of the grant graph a `SHOW GRANTS` enumerates.
#[derive(Debug, Clone)]
pub enum ShowGrantsRelation {
    /// Bare `SHOW GRANTS` — privileges held by the current user.
    CurrentUser,
    /// `SHOW GRANTS ON ACCOUNT` / `ON <object_class> <name>`.
    On(ShowGrantsObject),
    /// `SHOW GRANTS TO { ROLE | USER | SHARE | … } <name>`, and MySQL's
    /// `SHOW GRANTS FOR <account>`, a user's.
    To(ShowPrincipal),
    /// `SHOW GRANTS OF { ROLE | SHARE | … } <name>`.
    Of(ShowPrincipal),
    /// `SHOW FUTURE GRANTS IN { SCHEMA | DATABASE } <name>` — the
    /// container the future grants apply within.
    In(ShowScope),
}

/// Object side of `SHOW GRANTS ON …`.
#[derive(Debug, Clone)]
pub enum ShowGrantsObject {
    /// `ON ACCOUNT`.
    Account,
    /// `ON <object_class> <name>` — `object_class` is the upper-cased
    /// class words (e.g. `TABLE`, `DATABASE`, `SCHEMA`), `kind` the kind
    /// of object they name where they name one.
    Named {
        object_class: String,
        kind: Option<AstObjectKind>,
        name: AstObjectRef,
    },
}

/// Principal side of `SHOW GRANTS TO/OF …`.
#[derive(Debug, Clone, PartialEq)]
pub struct ShowPrincipal {
    pub kind: ShowPrincipalKind,
    pub name: ShowName,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ShowPrincipalKind {
    Role,
    User,
    Share,
    DatabaseRole,
    Application,
    ApplicationRole,
    /// Unrecognized principal keyword — carries the upper-cased text.
    Other(String),
}

/// `{ IN | FROM } <scope>` filter on a SHOW statement.
#[derive(Debug, Clone)]
pub enum ShowScope {
    /// `IN ACCOUNT`.
    Account,
    /// `IN DATABASE [name]`, or a name alone where the class lists a
    /// database's schemas (`SHOW SCHEMAS IN db`).
    Database(Option<AstObjectRef>),
    /// `IN SCHEMA [name]`, or a name alone where the class lists a
    /// schema's objects (`SHOW TABLES IN s`).
    Schema(Option<AstObjectRef>),
    /// `IN TABLE name`, or a name alone where the class lists a table's
    /// parts (`SHOW COLUMNS IN t`).
    Table(AstObjectRef),
    /// `IN VIEW name`.
    View(AstObjectRef),
    /// Any other scope words (e.g. `MODEL`, `APPLICATION PACKAGE`,
    /// `SESSION`): `kind` the words upper-cased, `object` the kind of
    /// object they name where they name one.
    Other {
        kind: String,
        object: Option<AstObjectKind>,
        name: Option<AstObjectRef>,
    },
}

/// A principal's name in a SHOW clause, as written, with its source span.
#[derive(Debug, Clone, PartialEq)]
pub struct ShowName {
    pub text: String,
    pub span: Span,
}

/// The object a `SHOW` names after its class words (`SHOW CREATE TABLE t`,
/// `SHOW TBLPROPERTIES t`, `SHOW PARTITIONS t`, Redshift's `SHOW TABLE t`):
/// its kind and its name.
#[derive(Debug, Clone)]
pub struct ShowSubject {
    pub kind: AstObjectKind,
    pub name: AstObjectRef,
}

#[derive(Debug, Clone)]
pub struct AstShow {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstShowKind,
    /// Typed `IN <scope>` filter, when present. `None` for grants
    /// (the IN container is folded into the grants relation).
    pub scope: Option<ShowScope>,
    /// The object named after the class words, where the class names one.
    pub subject: Option<ShowSubject>,
    /// `{ IN | FROM } <table> { IN | FROM } <schema>`: the schema
    /// (Databricks) or database (MySQL) the table is in.
    pub table_schema: Option<AstObjectRef>,
    /// Span covering the SHOW keyword.
    pub keyword_span: Span,
    /// Optional TERSE modifier span.
    pub terse_span: Option<Span>,
    /// Optional HISTORY modifier span.
    pub history_span: Option<Span>,
    /// Span covering the "object phrase" immediately following
    /// SHOW, e.g. TABLES, FUNCTIONS, VERSIONS IN MODEL, etc.
    /// This is the primary hook for downstream tooling to
    /// distinguish specific SHOW commands listed in the
    /// Snowflake documentation.
    pub object_span: Option<Span>,
    /// The `LIKE` keyword, where the pattern is written with one.
    pub like_span: Option<Span>,
    /// Optional LIKE pattern span, e.g. LIKE 'FOO%'. The span
    /// covers only the pattern expression token for now. Databricks
    /// writes the pattern after the `IN` scope, with or without `LIKE`.
    pub like_pattern_span: Option<Span>,
    /// Span covering the IN keyword in "IN DATABASE mydb".
    /// Used by the formatter to emit the IN keyword with trivia.
    pub in_span: Option<Span>,
    /// Optional span covering the full IN scope phrase that
    /// follows the IN keyword, e.g. "DATABASE mydb" in
    /// "IN DATABASE mydb". This is a convenience for callers
    /// that want to round-trip or inspect the complete scope.
    pub in_scope_span: Option<Span>,
    /// Optional STARTS WITH clause span.
    pub starts_with_span: Option<Span>,
    /// Optional LIMIT expression span for `LIMIT <n> [FROM <m>]`.
    /// For now this is the numeric literal span of `<n>`.
    pub limit_span: Option<Span>,
    /// Optional FROM offset span in `LIMIT <n> FROM <m>`.
    pub limit_from_span: Option<Span>,
    /// Databricks `SHOW COLUMNS IN <table> { IN | FROM } <schema>`: the
    /// second clause, keyword included.
    pub table_schema_span: Option<Span>,
    /// Databricks `SHOW TABLE EXTENDED … PARTITION (…)`: the clause.
    pub partition_span: Option<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstUseKind {
    Role,
    Database,
    Catalog,
    Schema,
    Warehouse,
    SecondaryRoles,
}

/// USE statement for session context (USE ROLE, USE DATABASE, USE SCHEMA, USE WAREHOUSE)
#[derive(Debug, Clone, PartialEq)]
pub struct AstUse {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstUseKind,
    /// Span covering the USE keyword, or the SET of Databricks' `SET CATALOG`
    pub use_keyword_span: Span,
    /// Span covering the context type keyword (ROLE, DATABASE, SCHEMA, WAREHOUSE)
    /// May be None for USE DATABASE (where DATABASE keyword is optional)
    pub kind_keyword_span: Option<Span>,
    /// Span covering the object name/identifier (can be multi-part for schema: db.schema)
    pub object_span: Span,
}

/// What a `DESCRIBE` describes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstDescribeKind {
    /// An object of the kind its words name: `DESCRIBE TABLE t`.
    Object(AstObjectKind),
    /// Databricks `DESCRIBE DETAIL <table>`.
    Detail,
    /// Snowflake `DESCRIBE SEARCH OPTIMIZATION ON <table>`.
    SearchOptimization,
    /// Snowflake `DESCRIBE RESULT <query id>`.
    Result,
    /// Snowflake `DESCRIBE TRANSACTION <id>`.
    Transaction,
    /// Databricks `DESCRIBE QUERY <query>`.
    Query,
    /// No kind word: `DESCRIBE t`.
    Other,
}

impl AstDescribeKind {
    /// Whether what it describes is an object by its name, and not a query, a
    /// query's result or a transaction by its id.
    pub(crate) fn names_an_object(&self) -> bool {
        match self {
            Self::Object(_) | Self::Detail | Self::SearchOptimization | Self::Other => true,
            Self::Result | Self::Transaction | Self::Query => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AstDescribe {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub kind: AstDescribeKind,
    /// Span covering the DESCRIBE / DESC keyword.
    pub keyword_span: Span,
    /// Span covering what is described, up to a `TYPE` clause: the object
    /// words, the object and the clauses after it, e.g. TABLE my_table,
    /// VIEW my_view, FUNCTION my_func(NUMBER), or a query or statement.
    pub object_span: Option<Span>,
    /// The described object's name, after the object words and any
    /// `EXTENDED` / `FORMATTED`. `None` for a kind that names no object
    /// and where the tokens there are not a name.
    pub object: Option<AstObjectRef>,
    /// Optional TYPE clause (e.g., "TYPE = COLUMNS" or "TYPE = STAGE")
    pub type_clause_span: Option<Span>,
}

#[derive(Debug, Clone)]
pub struct AstTruncate {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the TRUNCATE keyword.
    pub keyword_span: Span,
    /// Optional span covering the TABLE keyword, if present.
    pub table_span: Option<Span>,
    /// Optional span covering the IF EXISTS phrase.
    pub if_exists_span: Option<Span>,
    /// PostgreSQL `TRUNCATE ONLY parent` of one table: the table alone,
    /// none of a table that inherits from it. Span covers `ONLY`.
    pub only_span: Option<Span>,
    /// The table to truncate (possibly qualified), after any `ONLY`. Where
    /// the tokens are not one name (a list of tables), a reference with no
    /// parts whose span covers them all.
    pub target_table: Option<AstObjectRef>,
    /// Each table listed, in order. Empty where the tokens are no list of
    /// names.
    pub tables: Vec<AstTruncateTable>,
    /// The text after the tables and their options that no reader read.
    pub unread: Option<UnreadText>,
}

/// One table of a `TRUNCATE` list.
#[derive(Debug, Clone)]
pub struct AstTruncateTable {
    /// PostgreSQL `ONLY` before it: the table alone, none of a table that
    /// inherits from it. Span covers `ONLY`.
    pub only_span: Option<Span>,
    /// The table's name, without its `ONLY` or a `*` after it.
    pub name: AstObjectRef,
}

/// One name of a `DROP` list.
#[derive(Debug, Clone)]
pub struct AstDropTarget {
    /// The name, as the shared object-name reader reads it.
    pub name: AstObjectRef,
    /// A routine's argument list `(…)`, parentheses included.
    pub signature: Option<Span>,
    /// Each argument of the list, read as a routine's parameter: its mode,
    /// its name where written, its type. Empty where there is no list.
    pub params: Vec<AstProcedureParam>,
}

#[derive(Debug, Clone)]
pub struct AstDrop {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the DROP keyword.
    pub keyword_span: Span,
    /// Span covering the object type (TABLE, VIEW, etc.), with a
    /// `TEMPORARY` before it.
    pub object_type_span: Option<Span>,
    /// What the object words name.
    pub object_kind: AstObjectKind,
    /// `TEMPORARY` or `TEMP` before the object words.
    pub temporary: bool,
    /// Optional span covering the IF EXISTS phrase.
    pub if_exists_span: Option<Span>,
    /// The object to drop (possibly qualified). Where the tokens are not
    /// one name (a list of names, a routine's argument list), a reference
    /// with no parts whose span covers them all.
    pub target_name: Option<AstObjectRef>,
    /// Each name of the list dropped (`DROP FUNCTION f(INT), g()`), the
    /// name apart from its argument list. Empty where the statement's
    /// tokens are not a list of names.
    pub targets: Vec<AstDropTarget>,
    /// Optional span covering CASCADE or RESTRICT keyword, or Databricks'
    /// FORCE.
    pub cascade_restrict_span: Option<Span>,
    /// The text after the names and their clauses that no reader read.
    pub unread: Option<UnreadText>,
}

impl HoldsUnread for AstDrop {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}

impl HoldsUnread for AstTruncate {
    fn push_unread(&self, out: &mut Vec<Span>) {
        self.unread.push_unread(out);
    }
}
