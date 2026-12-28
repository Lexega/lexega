// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `INSERT`, `UPDATE`, `DELETE` and `MERGE`, with `OUTPUT`, `RETURNING` and
//! `ON CONFLICT`.

use super::*;
use crate::lexer::Span;

#[derive(Debug, Clone)]
pub struct AstInsert {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the INSERT keyword.
    pub keyword_span: Span,
    /// T-SQL `INSERT TOP (n) [PERCENT]`: the cap on the rows it adds.
    pub top: Option<AstTop>,
    /// T-SQL `INSERT BULK`: the column definitions and options; the
    /// source kind is `Bulk`.
    pub bulk: Option<Box<AstInsertBulk>>,
    /// Optional span covering the INTO keyword.
    pub into_span: Option<Span>,
    /// Databricks `WITH SCHEMA EVOLUTION` after `INSERT`: the target takes
    /// the columns the source has and it lacks.
    pub with_schema_evolution_span: Option<Span>,
    /// Databricks `ONCE` after `INSERT`, in a flow: the insert runs one
    /// time.
    pub once_span: Option<Span>,
    /// Optional span covering the OVERWRITE keyword, if present.
    pub overwrite_span: Option<Span>,
    /// Databricks `TABLE` written before the target (`INSERT OVERWRITE
    /// TABLE t`, `INSERT INTO TABLE t`).
    pub table_keyword_span: Option<Span>,
    /// Optional span covering the REPLACE keyword after INSERT (Databricks INSERT REPLACE INTO).
    pub replace_span: Option<Span>,
    /// The target table after INTO, e.g. db.schema."Table". Where the
    /// tokens before the column list are not `name [AS alias]`, a
    /// reference with no parts whose span covers them all.
    pub target_table: Option<AstObjectRef>,
    /// The call, where the target is a rowset function the dialect defines
    /// (T-SQL `INSERT INTO OPENQUERY(srv, 'q') …`): `target_table` covers
    /// it as written.
    pub target_call: Option<Box<AstExpr>>,
    /// Node id of the target table, distinct from the statement's.
    pub target_node_id: crate::ast::NodeId,
    /// Span of the alias when the target is `name AS alias`; `None`
    /// otherwise, including when an alias is written in another shape.
    pub target_alias_span: Option<Span>,
    /// Optional span covering the column list, including parentheses,
    /// e.g. "(col1, col2)".
    pub columns_span: Option<Span>,
    /// The entries of the column list, each read as an expression: a
    /// column's name, a name behind a qualifier, a field or element of a
    /// column. Empty where there is no list or an entry is not one
    /// expression.
    pub columns: Vec<AstExpr>,
    /// Databricks `BY NAME` in place of the column list: each column the
    /// source returns is written to the target's column of its name.
    pub by_name_span: Option<Span>,
    /// Span covering everything after INSERT up to a semicolon or EOF.
    pub body_span: Option<Span>,
    /// Very shallow classification of the INSERT source: VALUES list
    /// vs. query-based insert. This remains generic and does not
    /// attempt to parse individual expressions.
    pub source_kind: AstInsertSourceKind,
    /// Node id of the `VALUES` rows or the MySQL `SET` row the statement
    /// inserts. Allocated for every source kind; it names a clause only
    /// for those two.
    pub values_node_id: crate::ast::NodeId,
    /// If source_kind is Values, span covering the entire VALUES clause.
    pub values_span: Option<Span>,
    /// Span covering just the VALUES keyword token (for trivia-preserving emission).
    pub values_keyword_span: Option<Span>,
    /// If source_kind is Values, the span of each row: its parentheses
    /// and what they hold, or, for a row written without them (Databricks
    /// `VALUES 1, 2`), its one expression.
    pub values_rows_spans: Vec<Span>,
    /// If source_kind is Values, parsed expressions for each VALUES row.
    /// Each inner Vec represents one row's expressions.
    pub values_rows: Vec<Vec<AstExpr>>,
    /// MySQL 8.0.19 `VALUES ROW(...)` table-value-constructor form. Rows
    /// carry a ROW keyword, so the formatter must emit row spans verbatim
    /// instead of synthesizing parens around parsed expressions.
    pub values_row_constructor: bool,
    /// If source_kind is Query, span covering the query body (SELECT / WITH ...).
    pub query_span: Option<Span>,
    /// If source_kind is Query, the parsed query (SELECT / WITH ...).
    pub query: Option<Box<AstStmt>>,
    /// If source_kind is Execute, the parsed `EXEC[UTE]` statement whose
    /// rows are inserted (an [`AstStmt::MssqlExec`]).
    pub execute: Option<Box<AstStmt>>,

    // PostgreSQL extensions (always present, usually None)
    pub output: Option<AstOutputClause>,
    pub returning: Option<AstReturning>,
    pub on_conflict: Option<AstOnConflict>,

    // PostgreSQL extensions: writable CTEs
    /// Optional WITH clause (CTEs) that precedes the INSERT
    pub with_clause: Option<AstWithClause>,

    // Snowflake extensions
    pub overwrite: bool, // INSERT OVERWRITE

    // PostgreSQL: OVERRIDING { SYSTEM | USER } VALUE
    /// Span covering "OVERRIDING SYSTEM VALUE" or "OVERRIDING USER VALUE"
    pub overriding_value_span: Option<Span>,

    // PostgreSQL: INSERT INTO t DEFAULT VALUES
    /// Span covering "DEFAULT VALUES" when source_kind is DefaultValues
    pub default_values_span: Option<Span>,

    // MSSQL extensions
    /// Optional table hints on INSERT target, e.g. INSERT INTO t WITH (TABLOCK)
    pub table_hints: Option<Box<AstTableHintClause>>,

    // MySQL extensions
    /// Optional LOW_PRIORITY / HIGH_PRIORITY modifier after INSERT.
    pub priority: Option<AstInsertPriority>,
    /// Optional span covering the IGNORE modifier.
    pub ignore_span: Option<Span>,
    /// Optional span covering PARTITION (p, ...) selection, parens included.
    pub partition_span: Option<Span>,
    /// That `PARTITION ( … )` clause's items: MySQL's partition names, or
    /// Databricks' partition columns, each with the value its rows take
    /// where `= value` is written.
    pub partition: Option<AstInsertPartition>,
    /// Optional span covering the 8.0.19 row alias: AS alias [(col, ...)].
    pub row_alias_span: Option<Span>,
    /// The row alias `row_alias_span` covers: its alias and column names.
    pub row_alias: Option<AstInsertRowAlias>,
    /// If source_kind is SetAssignments, span covering SET col = expr, ...
    pub set_clause_span: Option<Span>,
    /// If source_kind is SetAssignments, parsed (column, value) assignments.
    pub set_assignments: Vec<(String, AstExpr)>,
    /// Optional ON DUPLICATE KEY UPDATE clause.
    pub on_duplicate_key_update: Option<AstOnDuplicateKeyUpdate>,

    // Databricks extensions
    /// Databricks: the `REPLACE WHERE`, `REPLACE USING` or `REPLACE ON`
    /// clause written before the source.
    pub replace: Option<AstInsertReplace>,
    /// The alias written after a parenthesized query source
    /// (`(SELECT …) AS s`), with its `AS` where written.
    pub source_alias_span: Option<Span>,
    /// The alias `source_alias_span` covers, without its `AS`.
    pub source_alias_name_span: Option<Span>,
}

/// The `PARTITION ( item, … )` clause of an `INSERT` or a `REPLACE`.
#[derive(Debug, Clone)]
pub struct AstInsertPartition {
    /// `PARTITION` through `)`.
    pub span: Span,
    pub items: Vec<AstInsertPartitionItem>,
}

/// One item of an `INSERT`'s `PARTITION ( … )`.
#[derive(Debug, Clone)]
pub struct AstInsertPartitionItem {
    /// The name as written: a partition's (MySQL), or a partition column's
    /// (Databricks).
    pub name: Span,
    /// `= value`: the value the inserted rows take in that column.
    pub value: Option<AstExpr>,
}

/// Databricks `REPLACE …` clause of an `INSERT INTO`: the rows of the
/// target the statement deletes before it writes the source's rows.
#[derive(Debug, Clone)]
pub enum AstInsertReplace {
    /// `REPLACE WHERE <condition>`: the rows the condition matches.
    Where {
        /// The clause, from `REPLACE` through the condition.
        span: Span,
        condition: Box<AstExpr>,
    },
    /// `REPLACE USING (c [, …])`: the rows equal to a row of the source
    /// on the listed columns.
    Using {
        /// The clause, from `REPLACE` through the list's `)`, or through
        /// a flow's `SEQUENCE BY <column>`.
        span: Span,
        columns: Vec<AstExpr>,
        /// The column of a flow's `SEQUENCE BY`.
        sequence_by: Option<Box<AstExpr>>,
    },
    /// `REPLACE ON <condition>`: the rows the condition matches with a
    /// row of the source.
    On {
        /// The clause, from `REPLACE` through the condition.
        span: Span,
        condition: Box<AstExpr>,
    },
    /// Snowflake `INSERT OVERWRITE … [USING (<query>) [AS] <name>]
    /// DELETING WHERE (<condition>)`: the rows the condition matches,
    /// which may read the query's rows under the name.
    Deleting {
        /// The clause, from `USING` or `DELETING` through the condition.
        span: Span,
        using: Option<AstInsertUsingQuery>,
        condition: Box<AstExpr>,
    },
}

/// `USING (<query>) [AS] <name>` of a Snowflake `INSERT OVERWRITE …
/// DELETING WHERE`: a query its condition reads under the name.
#[derive(Debug, Clone)]
pub struct AstInsertUsingQuery {
    pub node_id: crate::ast::NodeId,
    pub name: AstIdentifier,
    pub query: Box<AstStmt>,
    /// From `USING` through the name.
    pub span: Span,
}

impl AstInsertReplace {
    /// The clause, from `REPLACE` (`USING`, `DELETING`) to its last token.
    pub fn span(&self) -> Span {
        match self {
            Self::Where { span, .. }
            | Self::Using { span, .. }
            | Self::On { span, .. }
            | Self::Deleting { span, .. } => *span,
        }
    }
}

/// MySQL 8.0.19 row alias of an INSERT: `AS alias [(col, ...)]` after the
/// VALUES rows.
#[derive(Debug, Clone)]
pub struct AstInsertRowAlias {
    pub alias: AstIdentifier,
    /// The names the alias gives the inserted columns, by position; empty
    /// when no column list is written.
    pub columns: Vec<AstIdentifier>,
}

/// MySQL INSERT/REPLACE priority modifier. Lexes as an identifier; reserved
/// word in MySQL so unquoted-lexeme matching is unambiguous.
#[derive(Debug, Clone)]
pub enum AstInsertPriority {
    Low { span: Span },
    High { span: Span },
}

impl AstInsertPriority {
    pub fn span(&self) -> Span {
        match self {
            AstInsertPriority::Low { span } | AstInsertPriority::High { span } => *span,
        }
    }
}

/// MySQL ON DUPLICATE KEY UPDATE clause on INSERT.
#[derive(Debug, Clone)]
pub struct AstOnDuplicateKeyUpdate {
    pub node_id: crate::ast::NodeId,
    /// Full clause span: ON ... through last assignment expression.
    pub span: Span,
    /// Span covering the ON DUPLICATE KEY UPDATE keywords.
    pub keywords_span: Span,
    /// Parsed (column, value) assignments.
    pub assignments: Vec<(String, AstExpr)>,
}

/// MySQL REPLACE statement — delete-then-insert by unique key.
/// (`AstReplace` is the unrelated `SELECT * REPLACE (...)` star modifier.)
#[derive(Debug, Clone)]
pub struct AstReplaceInto {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the REPLACE keyword.
    pub keyword_span: Span,
    /// Optional LOW_PRIORITY modifier (REPLACE grammar has no HIGH_PRIORITY).
    pub priority: Option<AstInsertPriority>,
    /// Optional span covering the INTO keyword (optional in MySQL).
    pub into_span: Option<Span>,
    /// The target table (possibly qualified); as [`AstInsert::target_table`].
    pub target_table: Option<AstObjectRef>,
    /// Node id of the target table, distinct from the statement's.
    pub target_node_id: crate::ast::NodeId,
    /// Span of the alias when the target is `name AS alias`; `None`
    /// otherwise, including when an alias is written in another shape.
    pub target_alias_span: Option<Span>,
    /// Optional span covering PARTITION (p, ...) selection, parens included.
    pub partition_span: Option<Span>,
    /// That `PARTITION ( … )` clause's partition names.
    pub partition: Option<AstInsertPartition>,
    /// Optional span covering the column list, parens included.
    pub columns_span: Option<Span>,
    /// The entries of the column list, each read as an expression: a
    /// column's name, a name behind a qualifier, a field or element of a
    /// column. Empty where there is no list or an entry is not one
    /// expression.
    pub columns: Vec<AstExpr>,
    /// Span covering the source body (VALUES rows / query / SET assignments).
    pub body_span: Option<Span>,
    /// Source classification, shared with INSERT.
    pub source_kind: AstInsertSourceKind,
    /// Node id of the `VALUES` rows or the `SET` row — see [`AstInsert`].
    pub values_node_id: crate::ast::NodeId,
    /// If source_kind is Values, span covering the entire VALUES clause.
    pub values_span: Option<Span>,
    /// Span covering just the VALUES/VALUE keyword token.
    pub values_keyword_span: Option<Span>,
    /// If source_kind is Values, spans for each parenthesized row.
    pub values_rows_spans: Vec<Span>,
    /// If source_kind is Values, parsed expressions per row.
    pub values_rows: Vec<Vec<AstExpr>>,
    /// MySQL 8.0.19 `VALUES ROW(...)` form — see [`AstInsert`].
    pub values_row_constructor: bool,
    /// If source_kind is Query, span covering the query body.
    pub query_span: Option<Span>,
    /// If source_kind is Query, the parsed query.
    pub query: Option<Box<AstStmt>>,
    /// If source_kind is SetAssignments, span covering SET col = expr, ...
    pub set_clause_span: Option<Span>,
    /// If source_kind is SetAssignments, parsed (column, value) assignments.
    pub set_assignments: Vec<(String, AstExpr)>,
}

#[derive(Debug, Clone)]
pub enum AstInsertSourceKind {
    Unknown,
    Values,
    Query,
    /// PostgreSQL: INSERT INTO t DEFAULT VALUES
    DefaultValues,
    /// MySQL: INSERT/REPLACE ... SET col = expr, ...
    SetAssignments,
    /// T-SQL: `INSERT INTO t [(cols)] EXEC[UTE] …` — the rows the procedure
    /// or the executed string returns ([`AstInsert::execute`]).
    Execute,
    /// T-SQL: `INSERT BULK t (column definitions)` — the rows a bulk-load
    /// client sends after the statement ([`AstInsert::bulk`]).
    Bulk,
}

impl AstInsertSourceKind {
    /// Whether MySQL's name for the row inserted (`AS new [(a, …)]`) may
    /// follow it: after `VALUES (…)` and after `SET a = 1, …`, not after a
    /// query.
    pub(crate) fn takes_row_alias(&self) -> bool {
        match self {
            Self::Values | Self::SetAssignments => true,
            Self::Unknown | Self::Query | Self::DefaultValues | Self::Execute | Self::Bulk => false,
        }
    }
}

/// T-SQL `INSERT BULK name (column_definition, …) [WITH (option, …)]`: the
/// statement a bulk-load client (bcp, `SqlBulkCopy`) sends before the rows.
#[derive(Debug, Clone)]
pub struct AstInsertBulk {
    pub bulk_span: Span,
    /// The columns the client sends, in order, each defined as a table's
    /// column is.
    pub columns: Vec<AstCreateTableColumn>,
    /// The definitions with their parentheses.
    pub columns_span: Span,
    /// The entries of `WITH (…)`, in order.
    pub options: Vec<AstTableProperty>,
    /// `WITH` through its `)`.
    pub options_span: Option<Span>,
}

#[derive(Debug, Clone)]
pub enum AstMultiInsertMode {
    UnconditionalAll,
    ConditionalFirst,
    ConditionalAll,
}

#[derive(Debug, Clone)]
pub struct AstMultiInsertIntoClause {
    pub node_id: crate::ast::NodeId,
    /// Span covering the INTO keyword.
    pub into_span: Span,
    /// The target table after INTO; as [`AstInsert::target_table`].
    pub target_table: Option<AstObjectRef>,
    /// Optional span covering the column list, including parentheses.
    pub columns_span: Option<Span>,
    /// The entries of the column list, each read as an expression: a
    /// column's name, a name behind a qualifier, a field or element of a
    /// column. Empty where there is no list or an entry is not one
    /// expression.
    pub columns: Vec<AstExpr>,
    /// The `VALUES` keyword, when the clause writes rows.
    pub values_keyword_span: Option<Span>,
    /// The span of each parenthesised row of `VALUES`.
    pub values_rows_spans: Vec<Span>,
    /// The expressions of each row of `VALUES`, in the column list's order.
    pub values_rows: Vec<Vec<AstExpr>>,
}

#[derive(Debug, Clone)]
pub struct AstMultiInsertWhenClause {
    pub node_id: crate::ast::NodeId,
    /// Span covering the WHEN keyword.
    pub when_span: Span,
    /// The condition a row must meet, up to THEN.
    pub condition: Box<AstExpr>,
    /// Span covering the THEN keyword.
    pub then_span: Span,
    /// INTO clauses that belong to this WHEN.
    pub into_clauses: Vec<AstMultiInsertIntoClause>,
}

#[derive(Debug, Clone)]
pub struct AstMultiInsert {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the INSERT keyword.
    pub keyword_span: Span,
    /// Optional span for OVERWRITE.
    pub overwrite_span: Option<Span>,
    /// Mode: unconditional ALL, or conditional FIRST/ALL.
    pub mode: AstMultiInsertMode,
    /// Span covering the ALL or FIRST keyword.
    pub mode_span: Span,
    /// INTO clauses at the top level (for unconditional multi-table insert).
    pub into_clauses: Vec<AstMultiInsertIntoClause>,
    /// WHEN/THEN/INTO blocks (for conditional multi-table insert).
    pub when_clauses: Vec<AstMultiInsertWhenClause>,
    /// Optional ELSE INTO clauses.
    pub else_into_clauses: Vec<AstMultiInsertIntoClause>,
    /// The trailing subquery (SELECT ... or set operation) that provides the source data.
    pub subquery: Option<Box<AstStmt>>,
}

#[derive(Debug, Clone)]
pub struct AstSetAssignment {
    pub node_id: crate::ast::NodeId,
    /// Parsed column expression being assigned (typically an identifier).
    pub column: Box<AstExpr>,
    /// Span covering the equals operator. `None` for T-SQL's mutators
    /// (`col .WRITE (…)`, `col.Method(…)`), which write the column with no
    /// `=`: the value is the call, the column its base.
    pub equals_span: Option<Span>,
    /// Parsed value expression.
    pub value: Box<AstExpr>,
    /// T-SQL's `@v = column = value`: the variable that takes the column's
    /// new value, written before the column.
    pub variable: Option<Box<AstSetVariable>>,
    /// Span covering the entire assignment (column = value).
    pub span: Span,
}

/// The `@v =` of T-SQL's `@v = column = value`.
#[derive(Debug, Clone)]
pub struct AstSetVariable {
    pub target: AstExpr,
    pub equals_span: Span,
}

#[derive(Debug, Clone)]
pub struct AstUpdate {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the UPDATE keyword.
    pub keyword_span: Span,
    /// Legacy: span covering everything after UPDATE up to a semicolon or EOF.
    pub body_span: Option<Span>,
    /// T-SQL TOP clause: `UPDATE TOP (10) table SET ...`
    pub top: Option<AstTop>,
    /// Parsed target table reference (can include alias, time travel, etc.).
    pub target_table: Option<Box<AstTableRef>>,
    /// Node id of the target where the statement lists several tables
    /// before `SET`: `target_table` carries a join chain or
    /// `additional_targets` is not empty. `target_table.node_id` is then
    /// the reference's id as one of those tables. `None` otherwise.
    pub target_node_id: Option<crate::ast::NodeId>,
    /// Span covering the SET keyword + all assignments (legacy).
    pub set_span: Option<Span>,
    /// Span covering just the SET keyword token.
    pub set_keyword_span: Option<Span>,
    /// Individual SET assignments (col = expr pairs) - fully parsed.
    pub set_assignments: Vec<AstSetAssignment>,
    /// Optional FROM clause with parsed table references and joins.
    pub from: Vec<Box<AstTableRef>>,
    /// Span covering just the FROM keyword token in the FROM clause.
    pub from_keyword_span: Option<Span>,
    /// Optional WHERE clause as parsed expression.
    /// `WHERE CURRENT OF [GLOBAL] cursor` in place of a condition.
    pub current_of: Option<AstCurrentOf>,
    pub where_clause: Option<Box<AstExpr>>,
    /// Span covering just the WHERE keyword token.
    pub where_keyword_span: Option<Span>,
    /// MySQL `LOW_PRIORITY` modifier span (after UPDATE keyword).
    pub low_priority_span: Option<Span>,
    /// MySQL `IGNORE` modifier span (after UPDATE keyword).
    pub ignore_span: Option<Span>,
    /// MySQL multi-table comma form: additional target tables after the
    /// first (`UPDATE t1, t2 SET ...`). Each may carry its own join chain.
    pub additional_targets: Vec<Box<AstTableRef>>,
    /// MySQL trailing `ORDER BY ...` clause (single-table UPDATE).
    pub order_by: Option<Box<AstOrderBy>>,
    /// MySQL trailing `LIMIT n` row-count expression (single-table UPDATE).
    pub limit: Option<Box<AstExpr>>,
    /// Span covering the trailing `LIMIT` keyword token.
    pub limit_keyword_span: Option<Span>,
    /// PostgreSQL RETURNING clause
    pub output: Option<AstOutputClause>,
    pub returning: Option<AstReturning>,
    /// Optional WITH clause (CTEs) that precedes the UPDATE
    pub with_clause: Option<AstWithClause>,
    /// T-SQL `OPTION (…)` query hints, each kept as written.
    pub option_clauses: Vec<AstQueryOptions>,
}

#[derive(Debug, Clone)]
pub struct AstDelete {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the DELETE keyword.
    pub keyword_span: Span,
    /// Legacy: span covering everything after DELETE up to a semicolon or EOF.
    pub body_span: Option<Span>,
    /// T-SQL TOP clause: `DELETE TOP (10) FROM table ...`
    pub top: Option<AstTop>,
    /// Span covering just the FROM keyword token.
    pub from_keyword_span: Option<Span>,
    /// Parsed target table reference (can include alias, time travel, etc.).
    pub target_table: Option<Box<AstTableRef>>,
    /// The targets written before FROM: MySQL's multi-table list (`DELETE
    /// t1, t2 FROM ...`, `DELETE t1.* FROM ...`), T-SQL's one target (`DELETE
    /// d FROM ...`, `DELETE db.s.t FROM ...`); or, under
    /// `targets_follow_from`, MySQL's list between FROM and USING. Each
    /// ref's span includes any trailing `.*`.
    pub targets: Vec<Box<AstTableRef>>,
    /// MySQL's `DELETE FROM t1, t2 USING <list>`: `targets` are written
    /// after FROM, and the list after USING is `target_table` with
    /// `from_rest`, as the FROM list of `DELETE t1, t2 FROM <list>` is.
    pub targets_follow_from: bool,
    /// The FROM items after the first in MySQL's multi-table form, written
    /// with commas (`DELETE o FROM orders o, users u WHERE …`): sources of
    /// the delete, as `using`'s are.
    pub from_rest: Vec<Box<AstTableRef>>,
    /// Optional USING clause with parsed table references and joins.
    pub using: Vec<Box<AstTableRef>>,
    /// Span covering just the USING keyword token.
    pub using_keyword_span: Option<Span>,
    /// Optional WHERE clause as parsed expression.
    /// `WHERE CURRENT OF [GLOBAL] cursor` in place of a condition.
    pub current_of: Option<AstCurrentOf>,
    pub where_clause: Option<Box<AstExpr>>,
    /// Span covering just the WHERE keyword token.
    pub where_keyword_span: Option<Span>,
    /// MySQL `LOW_PRIORITY` modifier span (after DELETE keyword).
    pub low_priority_span: Option<Span>,
    /// MySQL `QUICK` modifier span (after DELETE keyword).
    pub quick_span: Option<Span>,
    /// MySQL `IGNORE` modifier span (after DELETE keyword).
    pub ignore_span: Option<Span>,
    /// MySQL trailing `ORDER BY ...` clause (single-table DELETE).
    pub order_by: Option<Box<AstOrderBy>>,
    /// MySQL trailing `LIMIT n` row-count expression (single-table DELETE).
    pub limit: Option<Box<AstExpr>>,
    /// Span covering the trailing `LIMIT` keyword token.
    pub limit_keyword_span: Option<Span>,
    /// PostgreSQL RETURNING clause
    pub output: Option<AstOutputClause>,
    pub returning: Option<AstReturning>,
    /// Optional WITH clause (CTEs) that precedes the DELETE
    pub with_clause: Option<AstWithClause>,
    /// T-SQL `OPTION (…)` query hints, each kept as written.
    pub option_clauses: Vec<AstQueryOptions>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AstMergeClauseKind {
    Matched,
    NotMatched,
    NotMatchedBySource,
    NotMatchedByTarget,
}

#[derive(Debug, Clone)]
pub enum AstMergeActionKind {
    /// `DO NOTHING`: the branch writes and returns nothing.
    DoNothing {
        span: Span,
    },
    UpdateAllByName {
        update_span: Span,
        all_span: Span,
        by_span: Span,
        name_span: Span,
    }, // UPDATE ALL BY NAME
    /// `UPDATE SET *`, with Databricks' `EXCEPT (…)` list where written.
    /// `update_span` covers the action through the list.
    UpdateSetStar {
        update_span: Span,
        /// The columns `EXCEPT (…)` leaves out.
        except: Vec<Span>,
    },
    UpdateSet {
        set_span: Span,
        assignments: Vec<AstSetAssignment>, // Individual SET assignments
    }, // UPDATE SET ...
    Delete {
        delete_span: Span,
    }, // DELETE
    InsertAllByName {
        insert_span: Span,
        all_span: Span,
        by_span: Span,
        name_span: Span,
    }, // INSERT ALL BY NAME
    /// `INSERT *`, with Databricks' `EXCEPT (…)` list where written.
    /// `insert_span` covers the action through the list.
    InsertStar {
        insert_span: Span,
        /// The columns `EXCEPT (…)` leaves out.
        except: Vec<Span>,
    },
    /// BigQuery `INSERT [(columns)] ROW`: every column of the source row, in
    /// order, into the columns listed, or the target's in order.
    /// `insert_span` covers the action.
    InsertRow {
        insert_span: Span,
        columns: Vec<AstExpr>,
    },
    InsertValues {
        insert_span: Span,          // INSERT (...) VALUES (...)
        columns_span: Option<Span>, // column list span (if present)
        columns: Vec<AstExpr>,      // Parsed column expressions (typically identifiers)
        /// PostgreSQL's `OVERRIDING { SYSTEM | USER } VALUE` before `VALUES`.
        overriding_span: Option<Span>,
        values_span: Span,    // VALUES (...) span
        values: Vec<AstExpr>, // Parsed value expressions
        syntax_id: Option<crate::syntax::SyntaxMergeInsertValuesId>, // Syntax layer for trivia
    },
    /// PostgreSQL's `INSERT [(cols)] [OVERRIDING … VALUE] DEFAULT VALUES`:
    /// every column of the inserted row takes its default.
    InsertDefaultValues {
        insert_span: Span,
    },
    /// An action the parser does not read, up to the next `WHEN` clause.
    Unread(UnreadText),
}

#[derive(Debug, Clone)]
pub struct AstMergeClause {
    pub node_id: crate::ast::NodeId,
    pub kind: AstMergeClauseKind, // MATCHED vs NOT MATCHED vs NOT MATCHED BY SOURCE
    pub when_span: Span,          // WHEN keyword span
    pub not_span: Option<Span>,   // NOT (for NOT MATCHED)
    pub matched_span: Span,       // MATCHED span (mandatory per Snowflake syntax)
    pub by_source_span: Option<(Span, Span)>, // BY and SOURCE spans (for NOT MATCHED BY SOURCE)
    pub and_condition_span: Option<Span>, // optional AND <case_predicate>
    pub and_condition: Option<Box<crate::ast::AstExpr>>, // parsed condition expression
    pub then_span: Span,          // THEN keyword span (mandatory per Snowflake syntax)
    pub action: AstMergeActionKind, // UPDATE/DELETE/INSERT variant
    pub span: Span,               // span covering the whole clause
}

#[derive(Debug, Clone)]
pub struct AstMerge {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub keyword_span: Span,
    /// Optional WITH clause (CTEs) that precede the MERGE statement.
    pub with_clause: Option<AstWithClause>,
    /// Span covering `WITH SCHEMA EVOLUTION` in Databricks Delta MERGE.
    pub with_schema_evolution_span: Option<Span>,
    /// T-SQL `MERGE TOP (n) [PERCENT]`: the most joined rows the merge
    /// acts on.
    pub top: Option<AstTop>,
    /// Optional span covering the `INTO` keyword token between
    /// `MERGE` and the target table. Absent for BigQuery-style
    /// `MERGE target USING …`, present elsewhere.
    pub into_span: Option<Span>,
    /// PostgreSQL `MERGE INTO ONLY parent`: the rows of the table alone,
    /// none of a table that inherits from it. Span covers `ONLY`.
    pub only_span: Option<Span>,
    /// The target table. Where the tokens before `USING` are not
    /// `name [[WITH (hints)] [AS] alias]`, a reference with no parts whose
    /// span covers them all.
    pub target_table: Option<AstObjectRef>,
    /// Node id of the target table, distinct from the statement's.
    pub target_node_id: crate::ast::NodeId,
    /// Span of the alias when the target is `name [WITH (hints)] [AS] alias`;
    /// `None` otherwise, including when an alias is written in another shape.
    pub target_alias_span: Option<Span>,
    /// T-SQL table hints written on the target: `MERGE t WITH (HOLDLOCK)`.
    pub target_hints: Option<Box<AstTableHintClause>>,
    pub using_span: Option<Span>,
    /// Node id of the `USING` clause, distinct from the statement's and
    /// from a `using_table_ref`'s.
    pub using_node_id: crate::ast::NodeId,
    /// Span covering just the USING keyword token (for trivia-preserving emission).
    pub using_keyword_span: Option<Span>,
    /// If USING is a direct table reference (not a subquery), the parsed table ref.
    /// When this is `Some`, `using_subquery` is `None`, and vice-versa.
    pub using_table_ref: Option<Box<AstTableRef>>,
    /// If USING contains a subquery, the parsed SELECT statement or set operation.
    pub using_subquery: Option<Box<AstStmt>>,
    /// Alias for the USING source (the identifier after the subquery or table).
    pub using_alias_span: Option<Span>,
    /// The column list after the USING subquery's alias, `USING (SELECT …)
    /// s (p, q)`: the subquery's columns by position, renamed. Empty where
    /// none is written.
    pub using_alias_columns: Vec<AstIdentifier>,
    pub on_span: Option<Span>,
    /// Parsed ON condition expression (for semantic analysis like tautology detection).
    pub on_condition: Option<Box<AstExpr>>,
    pub clauses: Vec<AstMergeClause>,
    /// Optional OUTPUT clause (MSSQL): OUTPUT ... [INTO ...]
    pub output: Option<AstOutputClause>,
    /// PostgreSQL `RETURNING …`: a row for each row the statement
    /// inserts, updates or deletes.
    pub returning: Option<AstReturning>,
    /// T-SQL `OPTION (…)` query hints, each kept as written.
    pub option_clauses: Vec<AstQueryOptions>,
    /// PostgreSQL's `*` after the target's name: the table and every table
    /// that inherits from it, as without it.
    pub descendants_span: Option<Span>,
    /// Redshift `REMOVE DUPLICATES`, written in place of the `WHEN`
    /// branches: matched target rows are updated from the source, unmatched
    /// source rows inserted, and duplicate matched target rows deleted.
    pub remove_duplicates_span: Option<Span>,
}

/// T-SQL `OUTPUT … [INTO target [(cols)]]` of an INSERT / UPDATE / DELETE /
/// MERGE, with the client `OUTPUT …` an `INTO` may be followed by.
#[derive(Debug, Clone)]
pub struct AstOutputClause {
    pub node_id: crate::ast::NodeId,
    pub output_span: Span,
    pub span: Span,
    /// The table its `INTO` puts the rows in.
    pub into: Option<AstOutputInto>,
    /// The `OUTPUT` whose rows go to the caller: the first, where no `INTO`
    /// follows its list; else the second, after the `INTO`.
    pub to_caller: Option<Span>,
    /// The items of the first list, `expr [[AS] alias]` (`deleted.Id`,
    /// `inserted.*`), where each is read; empty otherwise.
    pub items: Vec<AstReturningItem>,
}

/// What MySQL's `CREATE TABLE … {IGNORE | REPLACE} AS query` and `LOAD DATA
/// … {IGNORE | REPLACE} INTO TABLE t` do with a row that duplicates a unique
/// key.
#[derive(Debug, Clone, Copy)]
pub enum AstDuplicateRows {
    /// `IGNORE`: the row is dropped.
    Ignore(Span),
    /// `REPLACE`: the row replaces the earlier one.
    Replace(Span),
}

/// `INTO target [(cols)]` of a T-SQL `OUTPUT` clause.
#[derive(Debug, Clone)]
pub struct AstOutputInto {
    /// A table, or a table variable (`@t`).
    pub target: AstObjectRef,
    /// The entries of its column list, each read as an `INSERT`'s column is.
    pub columns: Vec<AstExpr>,
    /// The column list, parentheses included.
    pub columns_span: Option<Span>,
    pub span: Span,
}

/// PostgreSQL RETURNING clause for INSERT/UPDATE/DELETE
#[derive(Debug, Clone)]
pub struct AstReturning {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: Option<crate::syntax::SyntaxReturningId>,
    pub returning_span: Span,
    /// `WITH (OLD AS o, NEW AS n)` after `RETURNING` (PostgreSQL).
    pub with_aliases: Option<AstReturningAliases>,
    pub items: Vec<AstReturningItem>,
    /// PL/pgSQL's `INTO [STRICT] target, …` after the list, where written.
    pub into: Option<AstReturningInto>,
    pub span: Span,
}

/// PL/pgSQL's `INTO [STRICT] target, …` after a `RETURNING` list: the
/// variables the row returned is assigned to.
#[derive(Debug, Clone)]
pub struct AstReturningInto {
    /// The `INTO` keyword.
    pub into_span: Span,
    /// `STRICT`, where written.
    pub strict_span: Option<Span>,
    /// Each target, as written: a variable or a field of one.
    pub targets: Vec<Span>,
}

/// `WITH ( { OLD | NEW } AS name [, …] )` in a `RETURNING` clause: the names
/// the list reads the row before and after the change under. A version
/// given a name is no longer read as `old` / `new`.
#[derive(Debug, Clone)]
pub struct AstReturningAliases {
    /// From `WITH` through `)`.
    pub span: Span,
    pub old: Option<AstIdentifier>,
    pub new: Option<AstIdentifier>,
}

/// A single item in a RETURNING clause: expr [AS alias]
#[derive(Debug, Clone)]
pub struct AstReturningItem {
    pub node_id: crate::ast::NodeId,
    pub expr: Box<AstExpr>,
    pub alias: Option<AstIdentifierWithAs>,
    pub span: Span,
}

/// PostgreSQL ON CONFLICT clause for INSERT
#[derive(Debug, Clone)]
pub struct AstOnConflict {
    pub node_id: crate::ast::NodeId,
    pub on_conflict_span: Span,
    pub target: Option<AstConflictTarget>,
    pub action: AstConflictAction,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum AstConflictTarget {
    /// Target columns and/or expressions for index inference, with optional WHERE predicate.
    /// Items can be plain column names or arbitrary expressions (function calls, arithmetic, etc.).
    /// Each item may optionally have a COLLATE or opclass qualifier.
    Columns {
        items: Vec<AstConflictTargetItem>,
        where_predicate: Option<Box<AstExpr>>,
    },
    Constraint(String),
}

/// A single item in an ON CONFLICT target list.
/// Can be a plain column name, or an expression (wrapped in parens in the source).
#[derive(Debug, Clone)]
pub struct AstConflictTargetItem {
    pub kind: AstConflictTargetItemKind,
    pub collation: Option<String>,
    pub opclass: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum AstConflictTargetItemKind {
    /// Plain column name: `ON CONFLICT (col1, col2)`
    Column(String),
    /// Expression target: `ON CONFLICT (LOWER(email))` or `ON CONFLICT ((a + b))`
    Expression(Box<AstExpr>),
}

#[derive(Debug, Clone)]
pub enum AstConflictAction {
    DoNothing(Span),
    DoUpdate {
        do_update_span: Span,
        /// `col = expr` and `(a, b) = (…)`, as an UPDATE's SET items are.
        set_items: Vec<AstSetAssignment>,
        where_clause: Option<Box<AstExpr>>,
    },
}
