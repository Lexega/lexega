// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `SELECT` and what comes around it: the query tail, `INTO` targets, `WITH`
//! and its CTEs, and template blocks among them.

use super::*;
use crate::lexer::Span;

/// A SELECT query statement.
///
/// Represents a complete SELECT statement with all its clauses including
/// projection, FROM, WHERE, GROUP BY, HAVING, ORDER BY, QUALIFY, LIMIT, and OFFSET.
/// Also supports WITH (CTE) clauses and Snowflake Scripting's SELECT...INTO variant.
///
/// # Fields
///
/// * `span` - Source location covering the entire SELECT statement
/// * `projection` - What to select (columns, expressions, *)
/// * `from` - Table references and joins
/// * `where_clause` - Filter conditions
/// * `group_by` - Grouping specification
/// * `having` - Group filter conditions
/// * `order_by` - Sort specification
/// * `qualify` - Window function filter
/// * `limit` - Maximum rows to return
/// * `offset` - Rows to skip
/// * `with_clause` - Optional CTEs (Common Table Expressions)
/// * `into_target` - For SELECT...INTO: scripting vars (Snowflake/MySQL/Oracle)
///   or MSSQL/PostgreSQL CTAS new-table target (mutually exclusive variants).
#[derive(Debug, Clone)]
pub struct AstSelect {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub select_span: Span,
    /// BigQuery SELECT AS STRUCT / SELECT AS VALUE qualifier span.
    /// Covers the `AS STRUCT` or `AS VALUE` tokens after SELECT.
    pub select_as_qualifier: Option<Span>,
    pub set_quantifier: Option<Box<AstSetQuantifier>>,
    /// Span covering the SELECT set quantifier keyword when present (`ALL` or `DISTINCT`).
    pub set_quantifier_span: Option<Span>,
    pub top: Option<Box<AstTop>>,       // Boxed: was 400 bytes
    pub projection: Box<AstProjection>, // Boxed: was 256 bytes inline
    pub from: Vec<FromItem>,
    /// Jinja statement fragments that conditionally include WHERE/HAVING/JOIN clauses
    /// Example: FROM table {% if cond %}WHERE x = 1{% endif %}
    pub statement_fragments: Vec<JinjaStatementFragment>,
    pub where_clause: Option<Box<ConditionClause>>, // Boxed: was 448 bytes
    pub group_by: Option<Box<AstGroupBy>>,          // Boxed: was 104 bytes inline
    /// Optional CONNECT BY clause for hierarchical queries
    pub connect_by: Option<Box<AstConnectBy>>, // Boxed: was 528 bytes
    pub order_by: Option<Box<AstOrderBy>>,          // Boxed: was 88 bytes inline
    /// Databricks `DISTRIBUTE BY`, `SORT BY` and `CLUSTER BY`, between ORDER
    /// BY and LIMIT, in order.
    pub pre_limit_extension_clauses: Box<Vec<AstPartitionClause>>,
    pub having: Option<Box<ConditionClause>>, // Boxed: was 448 bytes
    pub qualify: Option<Box<ConditionClause>>, // Boxed: was 448 bytes
    pub limit: Option<Box<AstExpr>>,          // Boxed: was 384 bytes
    pub offset: Option<Box<AstExpr>>,         // Boxed: was 384 bytes
    /// Span covering the LIMIT keyword if LIMIT syntax was used, None if FETCH syntax was used
    pub limit_keyword_span: Option<Span>,
    /// Span covering entire FETCH...ONLY clause if ANSI FETCH syntax was used
    /// When Some, formatter should emit original text instead of synthesizing LIMIT
    pub fetch_clause_span: Option<Span>,
    /// `WITH TIES` ending the FETCH clause: the rows tied with the last
    /// one on the ORDER BY are returned too.
    pub fetch_with_ties_span: Option<Span>,
    /// Span covering OFFSET keyword and any following ROW/ROWS
    pub offset_keyword_span: Option<Span>,
    /// Span of the comma in the MySQL `LIMIT offset, count` form. When
    /// `Some`, `offset` precedes `limit` in source and the formatter
    /// re-emits the comma form instead of synthesizing OFFSET.
    pub limit_offset_comma_span: Option<Span>,
    /// `ALL` in `LIMIT ALL`: no row count, `limit` is `None`.
    pub limit_all_span: Option<Span>,
    /// Optional FOR UPDATE/SHARE locking clauses (boxed to keep AstSelect small)
    /// Snowflake: single FOR UPDATE; PostgreSQL: multiple FOR {UPDATE|SHARE|...}
    pub for_update: Option<Box<Vec<AstForUpdate>>>,
    /// Optional MSSQL FOR JSON / FOR XML clause preserved as raw span.
    /// Covers the entire clause: `FOR JSON PATH, ROOT('data'), INCLUDE_NULL_VALUES`
    /// or `FOR XML PATH('row'), ROOT('data'), TYPE, ELEMENTS XSINIL`.
    pub for_json_xml: Option<AstResultFormat>,
    /// T-SQL `OPTION (…)` query hints, each kept as written.
    pub post_locking_extension_clauses: Box<Vec<AstQueryOptions>>,
    /// Optional WINDOW clause (named window definitions)
    /// Syntax: WINDOW w AS (...) [, w2 AS (...)]
    pub window_clause: Option<Box<AstWindowClause>>,
    /// Optional WITH clause (CTEs) that precedes the SELECT
    pub with_clause: Option<Box<AstWithClause>>,
    /// MySQL's select options, each word as written (`HIGH_PRIORITY`,
    /// `STRAIGHT_JOIN`, `SQL_CALC_FOUND_ROWS`, …), in order.
    pub select_options: Vec<Span>,
    /// The optimizer hints of a `/*+ … */` comment right after `SELECT`, in
    /// order (MySQL `/*+ BKA(o) NO_ICP(o) */`, Databricks `/*+ BROADCAST(c)
    /// */`). The comment stays trivia.
    pub optimizer_hints: Vec<AstOptimizerHint>,
    /// BigQuery `WITH DIFFERENTIAL_PRIVACY OPTIONS (…)` or `WITH
    /// AGGREGATION_THRESHOLD OPTIONS (…)` after `SELECT`.
    pub privacy: Option<AstSelectPrivacy>,
    /// Optional INTO target. Mutually-exclusive variants:
    /// - `ScriptingVars { vars, strict_span }` — Snowflake Scripting / Oracle
    ///   PL/SQL / MySQL / PL/pgSQL: `SELECT col INTO [STRICT] :var, :var2 FROM …`.
    /// - `NewTable(Box<AstSelectIntoNewTable>)` — MSSQL / PostgreSQL legacy
    ///   CTAS form: `SELECT col INTO new_tbl FROM …`. Semantically a
    ///   create-and-populate, equivalent to CREATE TABLE … AS SELECT.
    ///
    /// Disambiguated at parse time: see [`AstSelectIntoTarget`].
    pub into_target: Option<Box<AstSelectIntoTarget>>,
    /// Optional syntax ID for parentheses when this SELECT is parenthesized in a set operation.
    /// Example: (SELECT ...) UNION (SELECT ...) - each SELECT has paren_syntax_id pointing to SyntaxSubquery.
    pub paren_syntax_id: Option<crate::syntax::SyntaxSubqueryId>,
    /// The parentheses around this query where its parser read them, from
    /// the `(` through the `)`: the query's span as a statement.
    pub paren_span: Option<Span>,
    /// When `Some`, this SELECT was written in MySQL's or PostgreSQL's `TABLE
    /// tbl [ORDER BY ...] [LIMIT ...]` surface syntax (sugar for `SELECT *
    /// FROM tbl ...`). The span covers the `TABLE` keyword. Set only by the
    /// TABLE parser; the formatter re-emits the original `TABLE` form from the
    /// statement span. All analysis treats it as the equivalent `SELECT *`.
    pub table_syntax_span: Option<Span>,
    /// The `ORDER BY` / `LIMIT` / `OFFSET` written after the `)` of this
    /// query where it is parenthesised and no set operator follows
    /// (`(SELECT …) ORDER BY 1 LIMIT 5`): the whole query's, not the
    /// clauses inside the parentheses.
    pub outer_tail: Option<Box<AstQueryTail>>,
}

/// The `ORDER BY` / `LIMIT` / `OFFSET` / `FETCH` written after the `)` of a
/// parenthesised query ([`AstSelect::outer_tail`]).
#[derive(Debug, Clone)]
pub struct AstQueryTail {
    pub order_by: Option<Box<AstOrderBy>>,
    pub limit: Option<Box<AstExpr>>,
    pub offset: Option<Box<AstExpr>>,
    pub limit_keyword_span: Option<Span>,
    pub fetch_clause_span: Option<Span>,
    /// `WITH TIES` ending the FETCH clause: the rows tied with the last
    /// one on the ORDER BY are returned too.
    pub fetch_with_ties_span: Option<Span>,
    pub offset_keyword_span: Option<Span>,
    /// Span of the comma in the MySQL `LIMIT offset, count` form.
    pub limit_offset_comma_span: Option<Span>,
    /// `ALL` in `LIMIT ALL`: no row count, `limit` is `None`.
    pub limit_all_span: Option<Span>,
    /// The parenthesised query and its tail: from the opening parenthesis
    /// through the tail.
    pub query_span: Span,
}

/// ODBC datetime/GUID escape kind: `{d '…'}` / `{t '…'}` / `{ts '…'}` /
/// `{guid '…'}`. Carried on [`AstExpr::TypedStringLiteral`] so consumers
/// can use the canonical type name (the source introducer is `d`, not
/// `DATE`) while the formatter re-emits the whole braced span verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OdbcLiteralKind {
    Date,
    Time,
    Timestamp,
    Guid,
}

impl OdbcLiteralKind {
    /// Canonical SQL type name used for `Lit::Typed.type_name`.
    pub fn canonical_type_name(self) -> &'static str {
        match self {
            Self::Date => "DATE",
            Self::Time => "TIME",
            Self::Timestamp => "TIMESTAMP",
            Self::Guid => "GUID",
        }
    }
}

/// Snowflake Scripting's `INTO :<variable>` after a [`AstStmt::Call`]'s
/// arguments, which "Sets the specified Snowflake Scripting variable to
/// the return value of the stored procedure".
#[derive(Debug, Clone, Copy)]
pub struct AstCallInto {
    /// Span of the `INTO` keyword.
    pub into_span: Span,
    /// Span of the variable as written (`:v`, or `v`).
    pub variable: Span,
}

/// ODBC call-escape surface on [`AstStmt::Call`]: `{call p(...)}` /
/// `{? = call p(...)}`.
#[derive(Debug, Clone, Copy)]
pub struct AstOdbcCallEscape {
    /// Span of the `?` return-value marker in `{? = call ...}`, if present.
    pub return_marker_span: Option<Span>,
}

/// Discriminator for `SELECT … INTO …` shape.
///
/// Two semantically distinct forms share the same INTO keyword:
/// 1. **ScriptingVars** — bind query results to script-local variables
///    (Snowflake Scripting, MySQL stored procedures, Oracle PL/SQL).
/// 2. **NewTable** — MSSQL / PostgreSQL legacy CTAS shortcut that creates
///    and populates a new (possibly temp) table.
///
/// Disambiguation at parse time:
/// - MSSQL: always `NewTable` (no scripting-INTO form exists).
/// - PostgreSQL / Redshift: `ScriptingVars` in a block read inside a
///   dollar-quoted body (PL/pgSQL); `NewTable` elsewhere.
/// - Snowflake / BigQuery / Databricks / MySQL: always `ScriptingVars`.
#[derive(Debug, Clone)]
pub enum AstSelectIntoTarget {
    /// `INTO :var, :var2`, bare `INTO var, var2`, or PL/pgSQL `INTO STRICT
    /// var`. Each span of `vars` covers one target variable identifier
    /// (including the leading `:` if written); `strict_span` covers a
    /// `STRICT` written before them.
    ScriptingVars {
        vars: Vec<Span>,
        strict_span: Option<Span>,
    },
    /// `INTO [TEMP|TEMPORARY|UNLOGGED] new_tbl [ON filegroup]`.
    /// Semantically a CREATE TABLE … AS SELECT.
    NewTable(Box<AstSelectIntoNewTable>),
    /// MySQL `INTO OUTFILE 'file' [export options]` / `INTO DUMPFILE
    /// 'file'` — server-side file export. Valid both post-projection and
    /// trailing (after FROM/WHERE/LIMIT).
    OutFile(Box<AstSelectIntoOutfile>),
}

/// Payload for [`AstSelectIntoTarget::OutFile`].
#[derive(Debug, Clone)]
pub struct AstSelectIntoOutfile {
    pub node_id: crate::ast::NodeId,
    /// Span of the INTO keyword.
    pub into_span: Span,
    pub kind: AstIntoFileKind,
    /// Span of the OUTFILE / DUMPFILE word (lexes as an identifier).
    pub kind_span: Span,
    /// Span of the file-path string literal.
    pub file_span: Span,
    /// Export options tail (`CHARACTER SET …`, `FIELDS/COLUMNS …`,
    /// `LINES …`) preserved verbatim; OUTFILE only.
    pub options_span: Option<Span>,
    /// Whole clause: INTO through the last consumed token.
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstIntoFileKind {
    /// `INTO OUTFILE` — formatted text export, supports export options.
    Outfile,
    /// `INTO DUMPFILE` — single-row raw binary export.
    Dumpfile,
}

impl AstSelectIntoTarget {
    /// Convenience accessor: returns the scripting-var span list, or `&[]`
    /// for the `NewTable` form. Lets call sites that only care about the
    /// scripting form iterate uniformly.
    pub fn scripting_vars(&self) -> &[Span] {
        match self {
            AstSelectIntoTarget::ScriptingVars { vars, .. } => vars.as_slice(),
            AstSelectIntoTarget::NewTable(_) => &[],
            AstSelectIntoTarget::OutFile(_) => &[],
        }
    }

    /// End position of the INTO clause (used for SELECT span calculation).
    pub fn end_pos(&self) -> Option<u32> {
        match self {
            AstSelectIntoTarget::ScriptingVars { vars, .. } => vars.last().map(|s| s.end),
            AstSelectIntoTarget::NewTable(nt) => Some(
                nt.on_filegroup
                    .as_ref()
                    .map(|fg| fg.filegroup_span.end)
                    .unwrap_or(nt.name.span.end),
            ),
            AstSelectIntoTarget::OutFile(of) => Some(of.span.end),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AstSelectIntoNewTable {
    pub node_id: crate::ast::NodeId,
    /// Span of the `INTO` keyword.
    pub into_span: Span,
    /// Target table name. Qualified (`db.schema.tbl`) and quoted
    /// (`[dbo].[t]`, `"public"."t"`) forms supported. MSSQL `#tmp` /
    /// `##tmp` is a single `Identifier { kind: TempTable }` token
    /// absorbed into `name`.
    pub name: Box<AstObjectRef>,
    /// Combined temp-prefix (MSSQL) + qualifier (PG TEMP/UNLOGGED)
    /// discriminator. See [`AstSelectIntoTempKind`].
    pub temp_kind: AstSelectIntoTempKind,
    /// PG `TEMP` / `TEMPORARY` / `UNLOGGED` qualifier keyword span.
    /// MSSQL has no qualifier keyword (the `#`/`##` is part of the
    /// identifier itself).
    pub temp_keyword_span: Option<Span>,
    /// MSSQL `ON [PRIMARY]` filegroup clause.
    pub on_filegroup: Option<AstSelectIntoFilegroup>,
}

#[derive(Debug, Clone)]
pub struct AstSelectIntoFilegroup {
    pub on_span: Span,
    pub filegroup_span: Span,
}

/// Combined discriminator for `SELECT INTO new_tbl` temp-ness. Closed enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSelectIntoTempKind {
    /// Regular persistent table.
    None,
    /// MSSQL local-session temp table (`#tmp_local`).
    LocalTemp,
    /// MSSQL global temp table (`##tmp_global`).
    GlobalTemp,
    /// PostgreSQL `TEMP` / `TEMPORARY` qualifier.
    Temp,
    /// PostgreSQL `UNLOGGED` qualifier.
    Unlogged,
}

impl AstSelectIntoTempKind {
    /// Whether the table is a session's, gone when it ends.
    pub fn is_temporary(self) -> bool {
        match self {
            Self::LocalTemp | Self::GlobalTemp | Self::Temp => true,
            Self::None | Self::Unlogged => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AstWithClause {
    pub node_id: crate::ast::NodeId,
    pub with_span: Span,
    pub recursive_span: Option<Span>,
    /// T-SQL `XMLNAMESPACES ( … )`, written first.
    pub xml_namespaces: Option<AstXmlNamespaces>,
    pub ctes: Vec<CteItem>,
    pub span: Span,
}

/// T-SQL `XMLNAMESPACES ( item [, …] )` at the head of a `WITH` clause: the
/// prefixes the statement's XML methods and `FOR XML` read.
#[derive(Debug, Clone)]
pub struct AstXmlNamespaces {
    /// `XMLNAMESPACES` through its `)`.
    pub span: Span,
    pub items: Vec<AstXmlNamespace>,
}

/// One namespace of `XMLNAMESPACES ( … )`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstXmlNamespace {
    /// `uri AS prefix`.
    Prefixed { uri: Span, prefix: Span },
    /// `DEFAULT uri`.
    Default { uri: Span },
}

/// An item in a WITH clause CTE list.
/// Supports both regular CTEs and Jinja blocks that generate CTEs.
#[derive(Debug, Clone)]
pub enum CteItem {
    /// A regular CTE: `name AS (SELECT ...)`
    Cte(AstCte),
    /// A Jinja block generating one or more CTEs:
    /// `{% for region in regions %}{{ region }}_sales AS (...){% endfor %}`
    JinjaBlock(Box<JinjaCteBlock>),
}

impl CteItem {
    /// Get the span of this CTE item
    pub fn span(&self) -> Span {
        match self {
            CteItem::Cte(cte) => cte.span,
            CteItem::JinjaBlock(block) => block.span,
        }
    }
}

/// A Jinja control block that generates one or more CTEs.
/// Used for patterns like: {% for region in regions %}{{ region }}_sales AS (...){% endfor %}
#[derive(Debug, Clone)]
pub struct JinjaCteBlock {
    pub node_id: crate::ast::NodeId,
    /// Opening Jinja delimiter ({% if %} or {% for %})
    pub opening: JinjaBlockDelimiter,
    /// CTE fragments in the primary branch
    pub then_ctes: Vec<CteFragment>,
    /// Optional elif branches (only for If blocks)
    pub elif_branches: Vec<JinjaCteElifBranch>,
    /// Optional else branch
    pub else_branch: Option<JinjaCteElseBranch>,
    /// Closing Jinja delimiter ({% endif %} or {% endfor %})
    pub closing: JinjaBlockDelimiter,
    /// Span covering the entire block
    pub span: Span,
}

/// A CTE fragment inside a Jinja block.
/// The name may contain Jinja expressions like `{{ region }}_sales`.
#[derive(Debug, Clone)]
pub struct CteFragment {
    pub node_id: crate::ast::NodeId,
    /// Span covering the CTE name (may include Jinja expressions)
    pub name_span: Span,
    /// Optional column list in parentheses after CTE name
    pub column_list: Vec<AstIdentifier>,
    /// The AS keyword span
    pub as_span: Span,
    /// Opening paren span for the CTE subquery
    pub lparen_span: Span,
    /// Closing paren span for the CTE subquery
    pub rparen_span: Span,
    /// The query that defines the CTE
    pub query: Box<AstStmt>,
    /// Typed inline fragments that appear after the CTE (comments, inline blocks, punctuation)
    pub suffix_inline_fragments: Vec<JinjaInlineFragment>,
    /// Span covering the entire CTE fragment
    pub span: Span,
}

/// An elif branch in a Jinja CTE block
#[derive(Debug, Clone)]
pub struct JinjaCteElifBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% elif condition %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// CTE fragments in this elif branch
    pub ctes: Vec<CteFragment>,
}

/// An else branch in a Jinja CTE block
#[derive(Debug, Clone)]
pub struct JinjaCteElseBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% else %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// CTE fragments in the else branch
    pub ctes: Vec<CteFragment>,
}

#[derive(Debug, Clone)]
pub struct AstCte {
    pub node_id: crate::ast::NodeId,
    pub name: AstIdentifier,
    /// Optional column list in parentheses after CTE name
    pub column_list: Vec<AstIdentifier>,
    /// Syntax node containing AS keyword and parentheses around subquery
    pub syntax_id: crate::syntax::SyntaxCteId,
    /// The query that defines the CTE (stored as a statement)
    pub query: Box<AstStmt>,
    /// Databricks `MAX RECURSION LEVEL <n>`, before `AS`.
    pub recursion_limit: Option<AstCteRecursionLimit>,
    /// PostgreSQL `SEARCH { BREADTH | DEPTH } FIRST BY … SET …`, after the body.
    pub search: Option<AstCteSearch>,
    /// PostgreSQL `CYCLE … SET … [TO … DEFAULT …] USING …`, after the body.
    pub cycle: Option<AstCteCycle>,
    /// PostgreSQL `AS MATERIALIZED` (`true`) or `AS NOT MATERIALIZED`
    /// (`false`).
    pub materialized: Option<bool>,
    pub span: Span,
}

/// A recursive CTE's `MAX RECURSION LEVEL <n>`.
#[derive(Debug, Clone)]
pub struct AstCteRecursionLimit {
    pub level: Box<AstExpr>,
    pub span: Span,
}

/// A recursive CTE's `SEARCH { BREADTH | DEPTH } FIRST BY <columns> SET <column>`:
/// the order its rows are produced in, kept in the `SET` column.
#[derive(Debug, Clone)]
pub struct AstCteSearch {
    pub depth_first: bool,
    pub by: Vec<AstIdentifier>,
    pub set: AstIdentifier,
    pub span: Span,
}

/// A recursive CTE's `CYCLE <columns> SET <mark> [TO <value> DEFAULT <value>]
/// USING <path>`: a row whose columns repeat an earlier row's ends the
/// recursion there.
#[derive(Debug, Clone)]
pub struct AstCteCycle {
    pub columns: Vec<AstIdentifier>,
    pub mark: AstIdentifier,
    pub path: AstIdentifier,
    pub span: Span,
}

/// A template block whose text the template holds or passes on
/// ([`AstScript::template_blocks`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateBlock {
    /// The text between the block's opening tag and its closing one, or the
    /// end of the source where it is not closed.
    pub body: Span,
    pub holds: TemplateBlockHolds,
}

/// What a [`TemplateBlock`]'s text is to the template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateBlockHolds {
    /// A value it holds or filters whole (`set`, `filter`).
    Value,
    /// Text a macro it calls is given (`call`): SQL the macro may run.
    Caller,
}
