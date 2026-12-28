// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! MySQL statements: loads, table renames, definers and `SET`.

use super::*;
use crate::lexer::Span;

/// MySQL `LOAD DATA [LOW_PRIORITY | CONCURRENT] [LOCAL] INFILE '<path>'
///   [REPLACE | IGNORE] INTO TABLE tbl_name [PARTITION (...)] [CHARACTER SET ...]
///   [FIELDS ...] [LINES ...] [IGNORE n LINES] [(col, ...)] [SET ...]`.
///
/// Bulk file ingestion. `LOCAL` reads the file from the *client* host and
/// streams it to the server (an abuse vector, disabled by default in hardened
/// configs); without it the path is read from the database server's filesystem
/// (requires the FILE privilege). Distinct grammar from BigQuery's
/// `LOAD DATA … FROM FILES(...)` (see [`AstBqLoadData`]).
#[derive(Debug, Clone)]
pub struct AstMysqlLoadData {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the `LOAD DATA` keywords.
    pub keyword_span: Span,
    /// True when the `LOCAL` modifier is present.
    pub local: bool,
    /// Span of the `INFILE '<path>'` file-path string literal.
    pub infile_path_span: Span,
    /// `REPLACE` or `IGNORE`: what becomes of a row that duplicates a unique
    /// key.
    pub duplicates: Option<AstDuplicateRows>,
    /// Span of the `INTO TABLE <name>` target (possibly qualified). `None` only
    /// when the clause is malformed / absent.
    pub target_table_span: Option<Span>,
    /// The assignments of the `SET col = expr, …` clause, the statement's
    /// last, from the first assigned column to the statement's end.
    pub set_span: Option<Span>,
    /// Those assignments, in the order written.
    pub set: Vec<AstLoadAssignment>,
}

/// `col = expr` of a `LOAD DATA`'s `SET`.
#[derive(Debug, Clone)]
pub struct AstLoadAssignment {
    pub node_id: crate::ast::NodeId,
    /// The column's name as written.
    pub column_span: Span,
    /// The value; `None` for `DEFAULT`.
    pub value: Option<Box<AstExpr>>,
    pub span: Span,
}

/// MySQL `RENAME TABLE a TO b [, c TO d, ...]` — renames one or more tables
/// atomically. Each pair renames `from` to `to`.
#[derive(Debug, Clone)]
pub struct AstMysqlRenameTable {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span of the RENAME keyword.
    pub rename_span: Span,
    /// Span of the TABLE keyword.
    pub table_span: Span,
    /// The rename pairs, in statement order (at least one).
    pub pairs: Vec<AstRenameTablePair>,
}

/// One `<from> TO <to>` pair of a `RENAME TABLE` statement.
#[derive(Debug, Clone)]
pub struct AstRenameTablePair {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The current (source) table name, possibly qualified.
    pub from_name_span: Span,
    /// Span of the TO keyword.
    pub to_span: Span,
    /// The new table name, possibly qualified.
    pub to_name_span: Span,
}

/// A MySQL `DEFINER = { user | CURRENT_USER }` clause — the security context a
/// routine (event, procedure, function, trigger, view) runs under. The body
/// executes with the definer's privileges regardless of who invokes it, so the
/// named principal is a privilege-delegation primitive.
#[derive(Debug, Clone)]
pub struct AstDefiner {
    /// Span covering the whole `DEFINER = …` clause.
    pub span: Span,
    pub principal: AstDefinerPrincipal,
}

/// The principal named by a `DEFINER =` clause.
#[derive(Debug, Clone)]
pub enum AstDefinerPrincipal {
    /// `CURRENT_USER` (optionally `()`) — runs as the creating session's user.
    CurrentUser,
    /// `'user'@'host'`, a bare user, or `` `user` `` — an explicit account.
    Named {
        /// Span of the user token (may be quoted; dequoted downstream).
        user_span: Span,
        /// Inner span of the `@'host'` part, when present (no quotes).
        host_span: Option<Span>,
    },
}

/// MySQL `UNLOCK {TABLES | TABLE}`, a session statement releasing the
/// table locks the session holds.
#[derive(Debug, Clone)]
pub struct AstMysqlUnlockTables {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The `UNLOCK` keyword.
    pub unlock_span: Span,
    /// `TABLES`, or its synonym `TABLE`.
    pub tables_span: Span,
}

/// MySQL `SET` statement family. MySQL overloads `SET` across many
/// shapes — variable assignment plus several keyword-led session and
/// governance forms. This is the single typed home for all of them,
/// mirroring [`AstMssqlSetOption`] and the PostgreSQL `SET` node.
#[derive(Debug, Clone)]
pub struct AstMysqlSet {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the `SET` keyword.
    pub set_span: Span,
    pub kind: AstMysqlSetKind,
    /// Semicolon token (captured for block formatting, not consumed).
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// The MySQL `SET` form. Variable assignment keeps fully parsed RHS
/// expressions (so concatenation-built dynamic SQL is visible as an
/// expression); the keyword-led forms carry typed structure.
#[derive(Debug, Clone)]
pub enum AstMysqlSetKind {
    /// `SET target = expr [, target = expr] ...` — user variables
    /// (`@v`), system variables (`@@[scope.]v`, `[GLOBAL|SESSION|LOCAL]
    /// v`); operator is `=` or `:=`.
    Assignments(Vec<AstMysqlSetAssignment>),
    /// `SET NAMES {charset [COLLATE collation] | DEFAULT}`.
    Names(Box<AstMysqlSetNames>),
    /// `SET {CHARACTER SET | CHARSET} {charset | DEFAULT}`.
    CharacterSet(Box<AstMysqlSetCharacterSet>),
    /// `SET PASSWORD [FOR user] = value`.
    Password(Box<AstMysqlSetPassword>),
    /// `SET ROLE {DEFAULT | NONE | ALL [EXCEPT roles] | roles}`.
    Role(Box<AstMysqlSetRole>),
    /// `SET DEFAULT ROLE {NONE | ALL | roles} TO users`.
    DefaultRole(Box<AstMysqlSetDefaultRole>),
    /// `SET [GLOBAL | SESSION] TRANSACTION <characteristics>`.
    Transaction(Box<AstMysqlSetTransaction>),
}

/// A single `target = value` assignment within a MySQL `SET`.
#[derive(Debug, Clone)]
pub struct AstMysqlSetAssignment {
    pub node_id: crate::ast::NodeId,
    pub target: AstMysqlSetTarget,
    /// Span covering `=` or `:=`.
    pub assign_op_span: Span,
    /// Right-hand side, fully parsed.
    pub value: Box<AstExpr>,
    pub span: Span,
}

/// The left-hand side of a MySQL `SET` assignment.
#[derive(Debug, Clone)]
pub enum AstMysqlSetTarget {
    /// User variable `@name`.
    UserVar { name_span: Span },
    /// System variable via `@@[scope.]name` (span covers the whole
    /// `@@...` token sequence including any `.subname`).
    SystemAtAt { name_span: Span },
    /// System variable with an optional `GLOBAL` / `SESSION` / `LOCAL`
    /// scope keyword.
    System {
        scope_span: Option<Span>,
        name_span: Span,
    },
}

/// `SET NAMES ...`.
#[derive(Debug, Clone)]
pub struct AstMysqlSetNames {
    pub names_span: Span,
    /// `SET NAMES DEFAULT`.
    pub default_span: Option<Span>,
    /// Charset name or quoted charset literal.
    pub charset_span: Option<Span>,
    /// `COLLATE collation` (covers keyword + collation name).
    pub collate_span: Option<Span>,
}

/// `SET CHARACTER SET ...` / `SET CHARSET ...`.
#[derive(Debug, Clone)]
pub struct AstMysqlSetCharacterSet {
    /// Covers `CHARACTER SET` or `CHARSET`.
    pub keyword_span: Span,
    pub default_span: Option<Span>,
    pub charset_span: Option<Span>,
}

/// `SET PASSWORD [FOR user] = value`. The value stays a parsed
/// expression so a plaintext string literal is distinguishable from a
/// hashing function call.
#[derive(Debug, Clone)]
pub struct AstMysqlSetPassword {
    pub password_span: Span,
    /// `FOR user` (covers the FOR keyword + user reference).
    pub for_user_span: Option<Span>,
    pub assign_op_span: Span,
    pub value: Box<AstExpr>,
}

/// `SET ROLE ...`.
#[derive(Debug, Clone)]
pub struct AstMysqlSetRole {
    pub role_span: Span,
    pub spec: AstMysqlRoleSpec,
}

/// The role specification of `SET ROLE`.
#[derive(Debug, Clone)]
pub enum AstMysqlRoleSpec {
    Default {
        span: Span,
    },
    None {
        span: Span,
    },
    /// `ALL [EXCEPT roles]`.
    All {
        span: Span,
        except_roles_span: Option<Span>,
    },
    /// Explicit role list (span covers the comma-separated names).
    Roles {
        span: Span,
    },
}

/// `SET DEFAULT ROLE {NONE | ALL | roles} TO users`.
#[derive(Debug, Clone)]
pub struct AstMysqlSetDefaultRole {
    pub default_span: Span,
    pub role_span: Span,
    /// `NONE` | `ALL` | role list.
    pub roles_span: Span,
    pub to_span: Span,
    /// User list the default roles apply to.
    pub users_span: Span,
}

/// `SET [GLOBAL | SESSION] TRANSACTION <characteristics>`.
#[derive(Debug, Clone)]
pub struct AstMysqlSetTransaction {
    pub scope_span: Option<Span>,
    pub transaction_span: Span,
    /// `ISOLATION LEVEL ...` / `READ {ONLY | WRITE}` characteristics list.
    pub characteristics_span: Span,
}
