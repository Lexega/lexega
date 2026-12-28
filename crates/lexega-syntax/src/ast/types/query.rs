// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The parts of a query: set operations, projections, `FROM` items and table
//! sources, joins, names, pipe syntax, time travel, sampling, pivots, grouping,
//! ordering and cursors.

use super::*;
use crate::error::ExpectInvariant;
use crate::lexer::{Keyword, Span, TokenKind};
use crate::syntax::{SyntaxJinjaDelimiterId, SyntaxJinjaInlineFragmentId};

#[derive(Debug, Clone)]
pub enum AstSetOpKind {
    Union,
    Intersect,
    Except,
    /// MINUS is a synonym for EXCEPT in Snowflake SQL
    Minus,
}

/// A query: what gives rows, wherever one may stand.
#[derive(Debug, Clone)]
pub enum AstQuery {
    /// `SELECT …`, and `TABLE t`, read as `SELECT * FROM t`.
    Select(Box<AstSelect>),
    /// Queries joined by `UNION`, `INTERSECT`, `EXCEPT` or `MINUS`.
    Set(AstSetSelect),
    /// `VALUES (…), (…)` written as a query.
    Values(Box<AstValuesQuery>),
    /// Databricks / BigQuery pipe query: `FROM t |> WHERE … |> SELECT …`.
    Pipe(Box<AstPipeQuery>),
}

/// Where a query keeps the parentheses it is written in
/// ([`AstQuery::parens_mut`]).
pub(crate) struct QueryParens<'a> {
    pub(crate) syntax_id: &'a mut Option<crate::syntax::SyntaxSubqueryId>,
    /// From the `(` through the `)`.
    pub(crate) span: &'a mut Option<Span>,
    /// The clauses written after the `)`.
    pub(crate) tail: &'a mut Option<Box<AstQueryTail>>,
}

/// A list a query's rows may be given from ([`AstQuery::row_lists`]).
#[derive(Debug, Clone, Copy)]
pub enum AstRowList<'a> {
    /// The select list of a `SELECT`.
    Select(&'a AstSelect),
    /// A row of a `VALUES`.
    Values(&'a [AstExpr]),
    /// Columns no list writes by place: those the operators of a pipe query
    /// leave, and those of a set operation that pairs its queries by name.
    NotByPlace,
}

impl<'a> AstRowList<'a> {
    /// The value written at each place of the row; `None` where a `*` or a
    /// template's block leaves the places not known.
    pub fn values(&self) -> Option<Vec<&'a AstExpr>> {
        let select = match self {
            Self::Select(select) => select,
            Self::Values(row) => return Some(row.iter().collect()),
            Self::NotByPlace => return None,
        };
        let AstProjectionKind::Columns(items) = &select.projection.kind else {
            return None;
        };
        items
            .iter()
            .map(|item| match &item.kind {
                ProjectionItemKind::SelectItem(item) => match item.expr.as_star() {
                    Some(_) => None,
                    None => Some(&item.expr),
                },
                ProjectionItemKind::JinjaBlock(_) => None,
            })
            .collect()
    }
}

impl AstQuery {
    pub fn node_id(&self) -> crate::ast::NodeId {
        match self {
            Self::Select(s) => s.node_id,
            Self::Set(s) => s.node_id,
            Self::Values(v) => v.node_id,
            Self::Pipe(p) => p.node_id,
        }
    }

    /// The whole query: with the parentheses it is written in (and a `WITH`
    /// before them), and with a tail after its `)` through that tail.
    pub fn span(&self) -> Span {
        let whole = |span: Span, tail: &Option<Box<AstQueryTail>>, parens: Option<Span>| {
            with_parens(tail.as_ref().map_or(span, |tail| tail.query_span), parens)
        };
        match self {
            Self::Select(s) => whole(s.span, &s.outer_tail, s.paren_span),
            Self::Set(s) => whole(s.unparenthesised_span(), &s.outer_tail, s.paren_span),
            Self::Values(v) => whole(v.span, &v.outer_tail, v.paren_span),
            Self::Pipe(p) => whole(p.span, &p.outer_tail, p.paren_span),
        }
    }

    /// The `WITH` the query starts with, before any parentheses or inside
    /// them.
    pub fn with_clause(&self) -> Option<&AstWithClause> {
        match self {
            Self::Select(s) => s.with_clause.as_deref(),
            Self::Set(s) => s.with_clause.as_deref(),
            Self::Values(v) => v.with_clause.as_deref(),
            Self::Pipe(p) => p.with_clause.as_deref(),
        }
    }

    /// The `INTO` written in the query, which takes the rows of all of it:
    /// a set operation writes it in one of its queries, T-SQL and PL/pgSQL
    /// in the first (`SELECT a INTO v FROM t UNION SELECT b FROM u`), MySQL
    /// in the last.
    pub fn into_target(&self) -> Option<&AstSelectIntoTarget> {
        match self {
            Self::Select(select) => select.into_target.as_deref(),
            Self::Set(set) => set.queries().find_map(Self::into_target),
            // No form of either writes an `INTO`.
            Self::Values(_) | Self::Pipe(_) => None,
        }
    }

    /// The lists written in the query that its rows may be given from, in the
    /// order written.
    pub fn row_lists(&self) -> Vec<AstRowList<'_>> {
        let mut lists = Vec::new();
        let mut pending = vec![self];
        while let Some(query) = pending.pop() {
            match query {
                Self::Select(select) => lists.push(AstRowList::Select(select)),
                Self::Set(set) if set.rest.iter().any(|branch| branch.pairing.is_some()) => {
                    lists.push(AstRowList::NotByPlace);
                }
                Self::Set(set) => {
                    let sources: Vec<&AstQuery> = set.row_sources().collect();
                    pending.extend(sources.into_iter().rev());
                }
                Self::Values(query) => {
                    let rows = query.values.rows.iter();
                    lists.extend(rows.map(|row| AstRowList::Values(row)));
                }
                Self::Pipe(_) => lists.push(AstRowList::NotByPlace),
            }
        }
        lists
    }

    /// Whether a list its rows are given from reads a source; `SELECT 1` and
    /// `VALUES (1)` read none.
    pub fn reads_a_source(&self) -> bool {
        self.row_lists().iter().any(|list| match list {
            AstRowList::Select(select) => !select.from.is_empty(),
            AstRowList::Values(_) => false,
            AstRowList::NotByPlace => true,
        })
    }

    /// The `SELECT` that names the query's columns: a set operation's first.
    /// `None` where no `SELECT` leads the query.
    pub fn leading_select(&self) -> Option<&AstSelect> {
        match self {
            Self::Select(select) => Some(select),
            Self::Set(set) => set.first.leading_select(),
            Self::Values(_) | Self::Pipe(_) => None,
        }
    }

    /// The parentheses the query is written in, and what is written after
    /// them.
    pub(crate) fn parens_mut(&mut self) -> QueryParens<'_> {
        match self {
            Self::Select(s) => QueryParens {
                syntax_id: &mut s.paren_syntax_id,
                span: &mut s.paren_span,
                tail: &mut s.outer_tail,
            },
            Self::Set(s) => QueryParens {
                syntax_id: &mut s.paren_syntax_id,
                span: &mut s.paren_span,
                tail: &mut s.outer_tail,
            },
            Self::Values(v) => QueryParens {
                syntax_id: &mut v.paren_syntax_id,
                span: &mut v.paren_span,
                tail: &mut v.outer_tail,
            },
            Self::Pipe(p) => QueryParens {
                syntax_id: &mut p.paren_syntax_id,
                span: &mut p.paren_span,
                tail: &mut p.outer_tail,
            },
        }
    }

    /// The query with `with` written before it, and from there on its span.
    /// `with` back where the query has a `WITH` of its own, which the
    /// parentheses it is written in keep apart (`WITH a AS (…) (WITH b AS
    /// (…) SELECT …)`).
    pub(crate) fn led_by(mut self, with: AstWithClause) -> Result<Self, AstWithClause> {
        let start = with.span.start;
        // A set operation's span starts at its `WITH` by itself.
        let (slot, span) = match &mut self {
            Self::Select(s) => (&mut s.with_clause, Some(&mut s.span)),
            Self::Set(s) => (&mut s.with_clause, None),
            Self::Values(v) => (&mut v.with_clause, Some(&mut v.span)),
            Self::Pipe(p) => (&mut p.with_clause, Some(&mut p.span)),
        };
        if slot.is_some() {
            return Err(with);
        }
        *slot = Some(Box::new(with));
        if let Some(span) = span {
            span.start = start;
        }
        if let Some(tail) = self.parens_mut().tail {
            tail.query_span.start = start;
        }
        Ok(self)
    }
}

/// Queries joined by set operators, applied left to right: `a UNION b EXCEPT
/// c` is `first` `a` with `rest` `UNION b`, `EXCEPT c`. `INTERSECT` binds
/// tighter than the others: `a UNION b INTERSECT c` is `a` with `UNION (b
/// INTERSECT c)`, whose query is a set operation of its own. A chain is a
/// list, as deep as one operator however long it is.
#[derive(Debug, Clone)]
pub struct AstSetSelect {
    /// The last operator's node ([`AstSetBranch::node_id`]).
    pub node_id: crate::ast::NodeId,
    /// The `WITH` written before the first query, outside any parentheses
    /// around that query: every query reads the tables it names.
    pub with_clause: Option<Box<AstWithClause>>,
    /// The first query.
    pub first: Box<AstQuery>,
    /// Each query after it, with the operator written before it; never
    /// empty.
    pub rest: Vec<AstSetBranch>,
    /// Optional syntax ID for parentheses when this SetSelect is parenthesized.
    /// Example: ((SELECT ...) UNION (SELECT ...)) - the outer parens wrap the SetSelect.
    pub paren_syntax_id: Option<crate::syntax::SyntaxSubqueryId>,
    /// The parentheses around this query where its parser read them, from
    /// the `(` through the `)`: the query's span as a statement.
    pub paren_span: Option<Span>,
    /// Trailing `ORDER BY` applying to the whole set operation
    /// (`(SELECT ...) UNION (SELECT ...) ORDER BY x`). A non-parenthesized
    /// operand cannot own a trailing clause in SQL, so it always belongs here,
    /// not on an inner operand. Mirrors the same fields on [`AstSelect`].
    pub order_by: Option<Box<AstOrderBy>>,
    /// Trailing `LIMIT` / `FETCH` row-count applying to the whole set operation.
    pub limit: Option<Box<AstExpr>>,
    /// Trailing `OFFSET` applying to the whole set operation.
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
    /// The `ORDER BY` / `LIMIT` / `OFFSET` written after the `)` of this
    /// query where it is parenthesised and no set operator follows
    /// (`(SELECT …) ORDER BY 1 LIMIT 5`): the whole query's, not the
    /// clauses inside the parentheses.
    pub outer_tail: Option<Box<AstQueryTail>>,
}

/// A set operator and the query after it, over the queries before it.
#[derive(Debug, Clone)]
pub struct AstSetBranch {
    pub node_id: crate::ast::NodeId,
    pub op: AstSetOpKind,
    /// Whether the set operation uses ALL, DISTINCT, or no modifier.
    /// This field is the semantic representation. The CST token ownership
    /// lives in the SyntaxSetOperator node referenced by `set_op_syntax_id`.
    pub modifier: AstSetModifier,
    pub query: AstQuery,
    /// How the branches' columns are paired by name, where they are not
    /// paired by position: `BY NAME`, `CORRESPONDING [BY (…)]`.
    pub pairing: Option<Box<AstSetPairing>>,
    /// Optional syntax ID for the set operator (UNION/INTERSECT/EXCEPT keyword + optional ALL/DISTINCT).
    /// Used by the formatter to emit source tokens instead of synthesizing keywords.
    pub set_op_syntax_id: Option<crate::syntax::SyntaxSetOperatorId>,
}

impl AstSetSelect {
    /// `rest` applied to `first`, with no clause after them.
    pub fn new(first: AstQuery, rest: Vec<AstSetBranch>) -> Self {
        Self {
            node_id: rest
                .last()
                .map_or_else(|| first.node_id(), |last| last.node_id),
            with_clause: None,
            first: Box::new(first),
            rest,
            paren_syntax_id: None,
            paren_span: None,
            order_by: None,
            limit: None,
            offset: None,
            limit_keyword_span: None,
            fetch_clause_span: None,
            fetch_with_ties_span: None,
            offset_keyword_span: None,
            limit_offset_comma_span: None,
            limit_all_span: None,
            outer_tail: None,
        }
    }

    /// Every query, in the order written.
    pub fn queries(&self) -> impl Iterator<Item = &AstQuery> {
        let rest = self.rest.iter().map(|branch| &branch.query);
        std::iter::once(self.first.as_ref()).chain(rest)
    }

    /// The queries the rows are given from, in the order written: `EXCEPT`
    /// and `INTERSECT` leave rows of what is written before them, and give
    /// none of the query after them.
    pub fn row_sources(&self) -> impl Iterator<Item = &AstQuery> {
        let added = self.rest.iter().filter_map(|branch| match branch.op {
            AstSetOpKind::Union => Some(&branch.query),
            AstSetOpKind::Intersect | AstSetOpKind::Except | AstSetOpKind::Minus => None,
        });
        std::iter::once(self.first.as_ref()).chain(added)
    }

    /// The last query.
    pub fn last(&self) -> &AstQuery {
        self.rest
            .last()
            .map_or(self.first.as_ref(), |branch| &branch.query)
    }

    /// Where the set operation starts: at the parentheses it is written in,
    /// or at a `WITH` before them.
    pub(crate) fn start(&self) -> u32 {
        with_parens(self.unparenthesised_span(), self.paren_span).start
    }

    /// From its first query through its last, or through the `ORDER BY`,
    /// `LIMIT`, `OFFSET` or `FETCH` of the whole.
    fn unparenthesised_span(&self) -> Span {
        let clauses = [
            self.order_by.as_ref().map(|order| order.span),
            self.limit.as_ref().map(|limit| limit.span()),
            self.offset.as_ref().map(|offset| offset.span()),
            self.limit_keyword_span,
            self.fetch_clause_span,
            self.offset_keyword_span,
        ];
        let end = clauses.into_iter().flatten().map(|span| span.end);
        let first = self.first.span().start;
        Span {
            start: self
                .with_clause
                .as_ref()
                .map_or(first, |with| with.span.start),
            end: end.fold(self.last().span().end, u32::max),
        }
    }

    /// Whether an `ORDER BY`, `LIMIT` or `OFFSET` is written over the whole
    /// of it.
    pub fn has_tail(&self) -> bool {
        self.order_by.is_some()
            || self.limit.is_some()
            || self.offset.is_some()
            || self.fetch_clause_span.is_some()
            || self.outer_tail.is_some()
    }
}

/// Modifier for set operations (UNION/INTERSECT/EXCEPT).
/// Tracks whether ALL, DISTINCT, or no modifier keyword was present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSetModifier {
    /// No modifier keyword (default behavior = DISTINCT)
    None,
    /// Explicit ALL keyword
    All,
    /// Explicit DISTINCT keyword
    Distinct,
}

#[derive(Debug, Clone)]
pub enum AstSetQuantifier {
    All,
    Distinct,
    /// PostgreSQL DISTINCT ON (expr_list)
    /// Selects the first row of each group defined by the expressions
    DistinctOn {
        syntax_id: crate::syntax::SyntaxDistinctOnId,
        exprs: Vec<AstExpr>,
    },
}

impl AstSetQuantifier {
    /// Whether each value, or each row, is taken once.
    pub fn is_distinct(&self) -> bool {
        match self {
            AstSetQuantifier::Distinct => true,
            AstSetQuantifier::All | AstSetQuantifier::DistinctOn { .. } => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AstTop {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub top_span: Span,
    pub expr: AstExpr,
    /// PERCENT keyword span (T-SQL: `SELECT TOP 10 PERCENT ...`)
    pub percent_span: Option<Span>,
    /// WITH TIES keyword span (T-SQL: `SELECT TOP 10 WITH TIES ...`)
    pub with_ties_span: Option<Span>,
}

#[derive(Debug, Clone)]
pub struct AstProjection {
    pub node_id: crate::ast::NodeId,
    pub kind: AstProjectionKind,
    /// Projection-level trailing `EXCLUDE (cols)` clause (Redshift). Distinct
    /// from `AstStarProjection.exclude` (BigQuery/Snowflake glue EXCLUDE/EXCEPT
    /// to a specific `*`); here it trails the whole list, e.g.
    /// `SELECT *, NULL AS x EXCLUDE (a, b)`. Applies to the star.
    pub exclude: Option<Box<AstExclude>>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum AstProjectionKind {
    Star(Box<AstStarProjection>),
    Columns(Vec<Box<ProjectionItem>>), // Boxed: was 544 bytes each
}

#[derive(Debug, Clone)]
pub struct JinjaInlineFragment {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub syntax_id: Option<SyntaxJinjaInlineFragmentId>,
    pub kind: JinjaInlineFragmentKind,
}

#[derive(Debug, Clone)]
pub enum JinjaInlineFragmentKind {
    Comment(JinjaInlineComment),
    InlineBlock(Box<JinjaInlineBlock>), // Boxed: was 1112 bytes inline
    Punctuation(JinjaInlinePunctuation),
}

#[derive(Debug, Clone)]
pub struct JinjaInlineComment {
    pub node_id: crate::ast::NodeId,
    /// Span covering the comment body (excludes `{#` and `#}`)
    pub body_span: Span,
}

#[derive(Debug, Clone)]
pub struct JinjaInlineBlock {
    pub opening: JinjaBlockDelimiter,
    /// Parsed SQL content inside the block (expression, clause fragment, etc.)
    /// For patterns like `{% if x %}AND col = 1{% endif %}`, this holds the parsed expression.
    pub content: Option<JinjaInlineBlockContent>,
    /// Optional elif branches (only for If blocks)
    pub elif_branches: Vec<JinjaInlineElifBranch>,
    /// Optional else branch
    pub else_branch: Option<JinjaInlineElseBranch>,
    pub closing: Option<JinjaBlockDelimiter>,
}

/// An elif branch in a Jinja inline block
#[derive(Debug, Clone)]
pub struct JinjaInlineElifBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% elif condition %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Content in this elif branch
    pub content: Option<JinjaInlineBlockContent>,
}

/// An else branch in a Jinja inline block
#[derive(Debug, Clone)]
pub struct JinjaInlineElseBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% else %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Content in the else branch
    pub content: Option<JinjaInlineBlockContent>,
}

/// Content parsed from inside a Jinja inline block
#[derive(Debug, Clone)]
pub enum JinjaInlineBlockContent {
    /// An expression (e.g., `AND col = 1`, `amount >= 100`)
    Expr(Box<AstExpr>),
    /// A projection item (e.g., `col_name,` or `alias AS name`)
    ProjectionItem(Box<ProjectionItem>),
    /// JOIN clause(s) (e.g., `JOIN table ON condition`)
    Joins(Vec<Box<AstJoin>>), // Boxed: was 856 bytes each
    /// WHERE clause (e.g., `WHERE col = value`)
    WhereClause(Box<AstExpr>),
    /// JOIN clause(s) followed by WHERE clause (e.g., `LEFT JOIN ... WHERE ...`)
    /// Used for conditional patterns like: FROM t {% if is_incremental() %}LEFT JOIN ... WHERE ...{% endif %}
    JoinsAndWhere {
        joins: Vec<Box<AstJoin>>, // Boxed: was 856 bytes each
        where_clause: Box<AstExpr>,
    },
    /// Nested Jinja inline fragment (e.g., `{% if inner %}...{% endif %}` inside another block)
    NestedFragment(Box<JinjaInlineFragment>),
    /// Punctuation (e.g., `,` inside `{% if not loop.last %},{% endif %}`)
    Punctuation(JinjaInlinePunctuation),
}

#[derive(Debug, Clone)]
pub struct JinjaInlinePunctuation {
    pub token_kind: TokenKind,
    pub span: Span,
}

/// A clause containing a single boolean condition (WHERE/HAVING/QUALIFY)
/// augmented with leading/trailing inline fragments for trivia preservation.
#[derive(Debug, Clone)]
pub struct ConditionClause {
    pub node_id: crate::ast::NodeId,
    /// Inline fragments that appear immediately after the clause keyword
    pub prefix_inline_fragments: Vec<JinjaInlineFragment>,
    /// Inline fragments that appear after the expression
    pub suffix_inline_fragments: Vec<JinjaInlineFragment>,
    pub expr: AstExpr,
    /// Continuation expressions after Jinja blocks (e.g., AND expr3 after {% endif %})
    /// Each tuple is (operator_keyword, expression) for patterns like:
    /// WHERE expr1 {% if %}AND expr2{% endif %} AND expr3
    pub continuation_fragments: Vec<(Keyword, AstExpr)>,
    /// Span covering the clause keyword through the end of trailing fragments
    pub span: Span,
}

/// A single item in a SELECT projection list.
/// Can be either a regular column or a Jinja control block wrapping columns.
#[derive(Debug, Clone)]
pub struct ProjectionItem {
    pub node_id: crate::ast::NodeId,
    pub kind: ProjectionItemKind,
    /// Whether this item had a trailing comma in the source
    /// (preserves dbt's conditional comma patterns like {{ "," if not loop.last }})
    pub has_trailing_comma: bool,
    /// Typed inline fragments that appear before the item (comments, inline blocks)
    pub prefix_inline_fragments: Vec<JinjaInlineFragment>,
    /// Typed inline fragments that appear after the item (comments, inline blocks, punctuation)
    pub suffix_inline_fragments: Vec<JinjaInlineFragment>,
    /// Optional alias for JinjaBlock items (e.g., {% if %}a{% else %}b{% endif %} AS alias)
    /// For SelectItem, the alias is stored inside the SelectItem itself.
    pub alias: Option<AstIdentifierWithAs>,
}

#[derive(Debug, Clone)]
pub enum ProjectionItemKind {
    /// Regular column: expr [AS alias]
    SelectItem(AstSelectItem),
    /// Jinja control block: {% if/for %} ... items ... {% endif/endfor %}
    JinjaBlock(JinjaBlock),
}

/// A Jinja control flow block with conditional branches (if/elif/else/endif)
#[derive(Debug, Clone)]
pub struct JinjaBlock {
    pub node_id: crate::ast::NodeId,
    /// Opening Jinja statement: {% if condition %} or {% for item in list %}
    pub opening: JinjaBlockDelimiter,
    /// Jinja statements that appear at the start of this branch (e.g., {% set %} statements)
    /// These are statements that execute before projection items are generated
    pub then_statements: Vec<crate::ast::JinjaStmt>,
    /// Items in the primary branch (after {% if %} or {% for %})
    pub then_items: Vec<ProjectionItem>,
    /// Optional elif branches (only for If blocks)
    pub elif_branches: Vec<JinjaElifBranch>,
    /// Optional else branch
    pub else_branch: Option<JinjaElseBranch>,
    /// Closing Jinja statement: {% endif %} or {% endfor %}
    pub closing: JinjaBlockDelimiter,
    /// Span covering the entire block
    pub span: Span,
}

/// An elif branch in a Jinja if block
#[derive(Debug, Clone)]
pub struct JinjaElifBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% elif condition %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Jinja statements at the start of this branch (e.g., {% set %})
    pub statements: Vec<crate::ast::JinjaStmt>,
    /// Items in this elif branch
    pub items: Vec<ProjectionItem>,
}

/// An else branch in a Jinja if/for block
#[derive(Debug, Clone)]
pub struct JinjaElseBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% else %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Jinja statements at the start of this branch (e.g., {% set %})
    pub statements: Vec<crate::ast::JinjaStmt>,
    /// Items in the else branch
    pub items: Vec<ProjectionItem>,
}

/// A Jinja control flow block wrapping full SQL statements
/// Used for patterns like: {% if target.name != 'dev' %}SELECT...{% else %}SELECT...{% endif %}
/// Also supports multi-statement blocks like: {% for %}{% set %}SELECT...{% endfor %}
#[derive(Debug, Clone)]
pub struct JinjaStmtBlock {
    pub node_id: crate::ast::NodeId,
    /// Opening Jinja statement: {% if condition %}
    pub opening: JinjaBlockDelimiter,
    /// Statements in the primary branch (after {% if %} or {% for %})
    pub then_stmts: Vec<AstStmt>,
    /// Optional elif branches
    pub elif_branches: Vec<JinjaStmtElifBranch>,
    /// Optional else branch
    pub else_branch: Option<JinjaStmtElseBranch>,
    /// Closing Jinja statement: {% endif %}
    pub closing: JinjaBlockDelimiter,
    /// Span covering the entire block
    pub span: Span,
}

/// An elif branch in a Jinja statement block
#[derive(Debug, Clone)]
pub struct JinjaStmtElifBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% elif condition %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Statements in this elif branch
    pub stmts: Vec<AstStmt>,
}

/// An else branch in a Jinja statement block
#[derive(Debug, Clone)]
pub struct JinjaStmtElseBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% else %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Statements in the else branch
    pub stmts: Vec<AstStmt>,
}

/// A Jinja block delimiter (opening or closing statement)
#[derive(Debug, Clone)]
pub struct JinjaBlockDelimiter {
    pub node_id: crate::ast::NodeId,
    /// The token span (e.g., {% if active %})
    pub span: Span,
    /// The type of delimiter
    pub kind: JinjaBlockKind,
    /// Parsed condition/expression for If, Elif, For delimiters
    /// None for closing delimiters (endif, endfor) and Else
    /// Enables validation and linting of Jinja expressions
    pub condition: Option<crate::ast::JinjaExpr>,
    /// Optional link into the typed syntax arena
    pub syntax_id: Option<SyntaxJinjaDelimiterId>,
}

/// Types of Jinja control flow blocks
#[derive(Debug, Clone, PartialEq)]
pub enum JinjaBlockKind {
    /// {% if condition %}
    If,
    /// {% elif condition %}
    Elif,
    /// {% else %}
    Else,
    /// {% endif %}
    EndIf,
    /// {% for var in iterable %}
    For,
    /// {% endfor %}
    EndFor,
    /// {% set var = value %}
    Set,
    /// {% endset %}
    EndSet,
    /// {% docs model_name %} - dbt documentation block
    Docs,
    /// {% enddocs %}
    EndDocs,
    /// The tag that ends a block of another kind: {% endcall %}, {% endfilter %},
    /// {% endmacro %}, {% endsnapshot %} …
    EndOther,
}

/// What a template tag does to the SQL around it.
enum TagRole {
    /// It starts a block of SQL, which this tag ends.
    Opens(JinjaBlockKind),
    /// It ends one branch of a block and starts the next.
    Branches,
    /// It ends a block.
    Closes,
    /// It sets a name, or starts text that is no SQL.
    Beside,
}

impl JinjaBlockKind {
    fn role(&self) -> TagRole {
        match self {
            Self::If => TagRole::Opens(Self::EndIf),
            Self::For => TagRole::Opens(Self::EndFor),
            Self::Elif | Self::Else => TagRole::Branches,
            Self::EndIf | Self::EndFor | Self::EndSet | Self::EndDocs | Self::EndOther => {
                TagRole::Closes
            }
            Self::Set | Self::Docs => TagRole::Beside,
        }
    }

    /// The tag that ends the block of SQL this one starts; `None` where it
    /// starts none.
    pub(crate) fn closed_by(&self) -> Option<Self> {
        match self.role() {
            TagRole::Opens(closer) => Some(closer),
            TagRole::Branches | TagRole::Closes | TagRole::Beside => None,
        }
    }

    /// Whether it starts a block of SQL.
    pub(crate) fn wraps_sql(&self) -> bool {
        self.closed_by().is_some()
    }

    /// Whether it starts another branch of the block it stands in.
    pub(crate) fn is_branch(&self) -> bool {
        match self.role() {
            TagRole::Branches => true,
            TagRole::Opens(_) | TagRole::Closes | TagRole::Beside => false,
        }
    }

    /// Whether the SQL written before it, in the same block, ends at it.
    pub(crate) fn ends_sql(&self) -> bool {
        match self.role() {
            TagRole::Branches | TagRole::Closes => true,
            TagRole::Opens(_) | TagRole::Beside => false,
        }
    }
}

/// A SQL statement fragment that can appear inside a Jinja conditional block.
/// Used when Jinja wraps multiple SQL clauses (e.g., JOIN + WHERE together).
///
/// Example:
/// ```sql
/// FROM table1
/// {% if is_incremental() %}
///   LEFT JOIN table2 ON ...
///   WHERE table2.id IS NULL
/// {% endif %}
/// ```
#[derive(Debug, Clone)]
pub struct StatementFragment {
    pub node_id: crate::ast::NodeId,
    /// FROM clause items (optional - present when fragment starts with FROM)
    /// Example: {% if condition %}FROM table1 JOIN table2{% endif %}
    pub from_items: Option<Vec<Box<FromItem>>>, // Boxed: FromItem was 424 bytes each
    /// JOIN clauses that appear in this fragment
    pub joins: Vec<Box<AstJoin>>, // Boxed: was 856 bytes each
    /// WHERE clause that appears in this fragment (if any)
    /// Stores full ConditionClause to preserve inline Jinja fragments and continuations
    pub where_clause: Option<Box<ConditionClause>>, // Boxed: was 472 bytes
    /// GROUP BY clause that appears in this fragment (if any)
    pub group_by: Option<AstGroupBy>,
    /// HAVING clause that appears in this fragment (if any)
    /// Stores full ConditionClause to preserve inline Jinja fragments and continuations
    pub having_clause: Option<Box<ConditionClause>>, // Boxed: was 472 bytes
    /// Future: Could add ORDER BY, QUALIFY, LIMIT, etc.
    pub span: Span,
}

/// A Jinja conditional block wrapping SQL statement fragments.
/// This handles cases where Jinja spans multiple SQL clause boundaries.
///
/// Example:
/// ```sql
/// FROM customers c
/// {% if is_incremental() %}
///   LEFT JOIN {{ this }} existing ON c.id = existing.id
///   WHERE existing.id IS NULL
/// {% else %}
///   WHERE c.created_at >= '2024-01-01'
/// {% endif %}
/// ```
#[derive(Debug, Clone)]
pub struct JinjaStatementFragment {
    pub node_id: crate::ast::NodeId,
    /// Opening Jinja delimiter ({% if %} or {% for %})
    pub opening: JinjaBlockDelimiter,
    /// Statement fragment in the primary branch
    pub then_fragment: StatementFragment,
    /// Optional elif branches (only for If blocks)
    pub elif_branches: Vec<JinjaStatementFragmentElifBranch>,
    /// Optional else branch
    pub else_branch: Option<JinjaStatementFragmentElseBranch>,
    /// Closing Jinja delimiter ({% endif %} or {% endfor %})
    pub closing: JinjaBlockDelimiter,
    /// Index of the FROM item this fragment attaches to (for formatting context)
    pub from_item_index: usize,
    /// Span covering the entire Jinja block
    pub span: Span,
}

/// An elif branch in a statement fragment Jinja block
#[derive(Debug, Clone)]
pub struct JinjaStatementFragmentElifBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% elif condition %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Statement fragment in this elif branch
    pub fragment: StatementFragment,
}

/// An else branch in a statement fragment Jinja block
#[derive(Debug, Clone)]
pub struct JinjaStatementFragmentElseBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% else %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Statement fragment in the else branch
    pub fragment: StatementFragment,
}

/// A single item in a FROM clause.
/// Can be either a table reference (with joins) or a Jinja control block wrapping table references.
#[derive(Debug, Clone)]
pub struct FromItem {
    pub node_id: crate::ast::NodeId,
    pub kind: FromItemKind,
}

impl std::ops::Deref for FromItem {
    type Target = AstTableRef;

    fn deref(&self) -> &Self::Target {
        self.unwrap_table_ref()
    }
}

impl std::ops::DerefMut for FromItem {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_table_ref_mut()
            .expect_invariant("FromItem is not a TableRef")
    }
}

impl FromItem {
    /// What the item covers: a table with its joins, or a template's block.
    pub fn span(&self) -> Span {
        match &self.kind {
            FromItemKind::TableRef(table) => table.span,
            FromItemKind::JinjaBlock(block) => block.span,
            FromItemKind::JinjaTableName(name) => name.span,
        }
    }

    /// Get the table ref if this is a TableRef variant
    pub fn as_table_ref(&self) -> Option<&AstTableRef> {
        match &self.kind {
            FromItemKind::TableRef(table_ref) => Some(table_ref),
            FromItemKind::JinjaBlock(_) => None,
            FromItemKind::JinjaTableName(_) => None,
        }
    }

    /// Get the table ref if this is a TableRef variant (mutable)
    pub fn as_table_ref_mut(&mut self) -> Option<&mut AstTableRef> {
        match &mut self.kind {
            FromItemKind::TableRef(table_ref) => Some(table_ref),
            FromItemKind::JinjaBlock(_) => None,
            FromItemKind::JinjaTableName(_) => None,
        }
    }

    /// Unwrap the table ref, panicking if this is not a TableRef variant
    pub fn unwrap_table_ref(&self) -> &AstTableRef {
        self.as_table_ref()
            .expect_invariant("FromItem is not a TableRef")
    }
}

#[derive(Debug, Clone)]
pub enum FromItemKind {
    /// Regular table reference (may include JOIN clauses)
    TableRef(Box<AstTableRef>), // Boxed: was 464 bytes inline
    /// Jinja control block: {% if/for %} ... table refs ... {% endif/endfor %}
    JinjaBlock(FromJinjaBlock),
    /// Jinja control block producing a table name (with optional continuation)
    /// Example: {% if prod %}schema1{% else %}schema2{% endif %}.table
    JinjaTableName(JinjaTableNameBlock),
}

/// A Jinja control flow block containing FROM clause items (table refs, joins)
#[derive(Debug, Clone)]
pub struct FromJinjaBlock {
    pub node_id: crate::ast::NodeId,
    /// Opening Jinja statement: {% if condition %} or {% for item in list %}
    pub opening: JinjaBlockDelimiter,
    /// Items in the primary branch (after {% if %} or {% for %})
    /// Each item can be a table ref with joins, or nested Jinja blocks
    pub then_items: Vec<FromItem>,
    /// Optional elif branches (only for If blocks)
    pub elif_branches: Vec<FromJinjaElifBranch>,
    /// Optional else branch
    pub else_branch: Option<FromJinjaElseBranch>,
    /// Closing Jinja statement: {% endif %} or {% endfor %}
    pub closing: JinjaBlockDelimiter,
    /// Span covering the entire block
    pub span: Span,
}

/// An elif branch in a FROM clause Jinja if block
#[derive(Debug, Clone)]
pub struct FromJinjaElifBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% elif condition %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Items in this elif branch
    pub items: Vec<FromItem>,
}

/// An else branch in a FROM clause Jinja if/for block
#[derive(Debug, Clone)]
pub struct FromJinjaElseBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% else %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Items in the else branch
    pub items: Vec<FromItem>,
}

/// A Jinja control block that produces a table name (possibly part of a qualified name).
/// Used for patterns like: {% if prod %}schema1{% else %}schema2{% endif %}.table
///
/// Unlike `FromJinjaBlock` which contains complete `FromItem`s, this represents
/// Jinja producing identifier fragments that combine to form a table reference.
#[derive(Debug, Clone)]
pub struct JinjaTableNameBlock {
    pub node_id: crate::ast::NodeId,
    /// Opening Jinja statement: {% if condition %} or {% for item in list %}
    pub opening: JinjaBlockDelimiter,
    /// Content span for the primary branch (raw identifier/name fragment)
    pub then_content: Span,
    /// Optional elif branches with their content spans
    pub elif_branches: Vec<JinjaTableNameElifBranch>,
    /// Optional else branch with content span
    pub else_branch: Option<JinjaTableNameElseBranch>,
    /// Closing Jinja statement: {% endif %} or {% endfor %}
    pub closing: JinjaBlockDelimiter,
    /// Optional continuation after the Jinja block (e.g., ".table" or ".schema.table")
    /// This is the text that follows {% endif %} and forms part of the qualified name
    pub continuation: Option<Span>,
    /// Optional alias for the table reference (includes AS keyword span if present)
    pub alias: Option<AstIdentifierWithAs>,
    /// Span covering the entire construct (from {% if %} through alias if present)
    pub span: Span,
}

/// An elif branch in a Jinja table name block
#[derive(Debug, Clone)]
pub struct JinjaTableNameElifBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% elif condition %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Content span for this branch (raw identifier/name fragment)
    pub content: Span,
}

/// An else branch in a Jinja table name block
#[derive(Debug, Clone)]
pub struct JinjaTableNameElseBranch {
    pub node_id: crate::ast::NodeId,
    /// The {% else %} delimiter
    pub delimiter: JinjaBlockDelimiter,
    /// Content span for this branch (raw identifier/name fragment)
    pub content: Span,
}

#[derive(Debug, Clone)]
pub struct AstStarProjection {
    pub node_id: crate::ast::NodeId,
    pub star_span: Span,
    pub qualifier: Option<AstObjectRef>,
    pub ilike: Option<AstIlikeFilter>,
    pub exclude: Option<Box<AstExclude>>,
    pub replace: Option<Box<AstReplace>>,
    pub rename: Option<Box<AstRename>>,
}

/// Represents an object reference, typically a table or view name.
/// May be qualified (e.g., `schema.table`) or unqualified.
/// Stores the span covering the full reference.
/// For IDENTIFIER() constructs, may also store the parsed argument expression.
#[derive(Debug, Clone)]
pub struct AstObjectRef {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// The parts of a structurally dotted name, each as written.
    ///
    /// When this `AstObjectRef` represents a plain qualified name
    /// like `db.schema.table` (or `schema.table`, or `table`), each
    /// entry is one part: an identifier token consumed by the parser,
    /// unquoted words joined by `-` (`my-project`), or a part a template
    /// writes some of ([`AstNamePart`]); its span by construction contains
    /// **no trivia**
    /// (no whitespace, no `--` line comments, no `/* ... */` block
    /// comments). An entry is `None` for an *omitted* component in a
    /// T-SQL multi-part name with an empty slot — `master..tbl` parses
    /// to `[Some(master), None, Some(tbl)]` (database `master`, default
    /// schema, object `tbl`). Consumers that need to identify the parts
    /// of the name (e.g. `db / schema / name` for a `TableRef`) MUST
    /// iterate this list instead of byte-slicing `span` and
    /// splitting on `.`, because the merged `span` necessarily
    /// covers any trivia the lexer emitted between identifier
    /// tokens.
    ///
    /// A table-valued function called in a FROM position after its
    /// name (`schema.my_tvf(...)`, `ML.PREDICT(...)`) has the parts of
    /// that name; its `span` covers the whole call.
    ///
    /// `None` when the object reference is not a structurally-
    /// decomposable dotted name. The non-decomposable cases are:
    ///
    /// - The `IDENTIFIER(...)` construct (`identifier_arg` is
    ///   `Some` and carries the parsed argument expression).
    /// - A table-valued function call written `TABLE(...)` or `LATERAL
    ///   fn(...)` (a one-part name), or a built-in table function of the
    ///   dialect read as an expression (BigQuery's and PostgreSQL's `UNNEST(...)`,
    ///   PostgreSQL's `generate_series(...)`): the span covers the whole
    ///   call, not a dotted name.
    /// - A `LATERAL VIEW <func>(...)` form.
    /// - A derived-table / VALUES alias whose `span` covers a
    ///   parenthesized region rather than a dotted identifier.
    /// - A Snowflake positional pipe input reference (`$1`).
    ///
    /// In every `None` case, `span` is the only meaningful name
    /// payload; consumers should treat it as opaque and not
    /// attempt to dot-split it.
    pub parts: Option<Vec<Option<AstNamePart>>>,
    /// The parts of a name one or more of whose parts is `IDENTIFIER(…)`
    /// (`IDENTIFIER('t')`, `IDENTIFIER(:var)`,
    /// `IDENTIFIER('prod').finance.ledger`, `prod.IDENTIFIER('finance').t`),
    /// as written; `span` still covers the whole name. Boxed: a name is
    /// held by value throughout the tree.
    pub identifier: Option<Box<AstIdentifierName>>,
    /// What kind of name the reference is, as the token that names the
    /// object says.
    pub name_kind: AstTableNameKind,
}

/// The parts of an object name one or more of whose parts is
/// `IDENTIFIER(…)`, as written ([`AstObjectRef::identifier`]).
#[derive(Debug, Clone)]
pub struct AstIdentifierName {
    pub parts: Vec<AstWrittenPart>,
}

/// One part of a name as written ([`AstIdentifierName`]). Closed enum.
#[derive(Debug, Clone)]
pub enum AstWrittenPart {
    /// A part as [`AstObjectRef::parts`] holds one; `None` for an omitted
    /// part.
    Name(Option<AstNamePart>),
    /// `IDENTIFIER(…)`, at `span`, with its argument where the parser read
    /// it as one expression.
    Identifier {
        span: Span,
        argument: Option<crate::ast::AstExpr>,
    },
}

impl AstObjectRef {
    /// The argument of the name's first `IDENTIFIER(…)` part, where the
    /// parser read it.
    pub fn identifier_arg(&self) -> Option<&crate::ast::AstExpr> {
        self.identifier
            .as_ref()?
            .parts
            .iter()
            .find_map(|part| match part {
                AstWrittenPart::Identifier { argument, .. } => argument.as_ref(),
                AstWrittenPart::Name(_) => None,
            })
    }

    /// Sets `arguments`, in order, as the arguments of the name's
    /// `IDENTIFIER(…)` parts.
    pub fn set_identifier_args(&mut self, arguments: Vec<Option<crate::ast::AstExpr>>) {
        let Some(name) = self.identifier.as_mut() else {
            return;
        };
        let calls = name.parts.iter_mut().filter_map(|part| match part {
            AstWrittenPart::Identifier { argument, .. } => Some(argument),
            AstWrittenPart::Name(_) => None,
        });
        for (slot, argument) in calls.zip(arguments) {
            *slot = argument;
        }
    }
}

/// One tag of a tag list: `name = 'value'` (`SET TAG`, `WITH TAG`) or the
/// bare `name` (`UNSET TAG`).
#[derive(Debug, Clone)]
pub struct AstTagRef {
    /// The tag's name, as the shared object-name reader reads it.
    pub name: AstObjectRef,
    /// The value after `=`; `None` in an `UNSET TAG` list.
    pub value: Option<Span>,
}

/// Whether an identity column takes a value an `INSERT` supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstIdentityGeneration {
    /// `GENERATED ALWAYS AS IDENTITY`: it refuses one.
    Always,
    /// `GENERATED BY DEFAULT AS IDENTITY`: a supplied value replaces the
    /// generated one.
    ByDefault,
}

/// A contact an object is created with: `purpose = contact`.
#[derive(Debug, Clone)]
pub struct AstContact {
    /// The purpose, as written (`steward`, `support`).
    pub purpose: Span,
    /// The contact object.
    pub contact: AstObjectRef,
}

/// A data metric function an object is created with: `function ON (col,
/// …)`.
#[derive(Debug, Clone)]
pub struct AstMetricFunction {
    pub function: AstObjectRef,
    /// The columns it measures.
    pub columns: Vec<Span>,
}

/// What a `COPY TAGS` or `COPY = (…)` passes on from the object replaced or
/// copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstCopiedMetadata {
    Grants,
    Tags,
    Comments,
}

/// A T-SQL view attribute: `WITH ENCRYPTION`, `WITH SCHEMABINDING`, `WITH
/// VIEW_METADATA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstViewAttribute {
    Encryption,
    SchemaBinding,
    ViewMetadata,
}

/// One part of an object name, as written. Closed enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstNamePart {
    /// A part written as one identifier token, quoted or not (`t`, `"T"`,
    /// `[t]`, `#t`), or, first in a name, unquoted words joined by `-` and
    /// written against each other (`my-project`).
    Word(Span),
    /// A part a template writes some of (`t_{{ s }}`, `{{ s }}`), at
    /// `span`. A name that is one such part made of one template piece
    /// (`{{ ref('m') }}`, a `{% if %}…{% endif %}` block) may render any
    /// relation.
    Templated { span: Span, name: AstTemplatedName },
}

impl AstNamePart {
    /// Where the part is written.
    pub fn span(&self) -> Span {
        match self {
            AstNamePart::Word(span) | AstNamePart::Templated { span, .. } => *span,
        }
    }
}

/// What kind of name an object reference is, as its token says. Closed enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstTableNameKind {
    /// A name the catalog resolves: a table, view or any other object.
    Catalog,
    /// T-SQL local temporary table (`#t`).
    LocalTemp,
    /// T-SQL global temporary table (`##t`).
    GlobalTemp,
    /// T-SQL table variable (`@t`).
    TableVariable,
    /// Snowflake stage (`@stage[/path]`).
    Stage,
    /// A table's own stage (Snowflake `@%t`, or a load with no `FROM`): the
    /// parts are the table's.
    TableStage,
    /// The user's own stage (Snowflake `@~`): no parts.
    UserStage,
    /// A call of a rowset function the dialect defines, which reads or
    /// writes another server's rows (T-SQL `OPENQUERY(srv, 'q')`,
    /// `OPENROWSET(…)`, `OPENDATASOURCE(…).db.schema.t`): no object the
    /// catalog lists. The name covers the call as written.
    Rowset,
    /// A name a template writes some part of (`t_{{ s }}`,
    /// `{{ ref('m') }}`, `{% if p %}a{% else %}b{% endif %}.t`): which
    /// object it names is known only once the template is rendered.
    Templated,
    /// A storage location written as a string, whose files the query reads
    /// (a Databricks load's `FROM 's3://…'`): no object the catalog lists.
    /// The name covers the string.
    Location,
    /// The result of an earlier statement of a Snowflake flow (`->>`),
    /// named by its number (`FROM $1`): no object the catalog lists. The
    /// name covers the `$n`.
    StatementResult,
}

/// How a template writes a name part: its pieces, written against each
/// other with nothing between them (`t_{{ s }}`, `{{ s }}_t`, `{{ s }}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstTemplatedName {
    /// The pieces, in order; at least one is not a word.
    pub pieces: Vec<AstNamePiece>,
}

/// One piece of a [`AstTemplatedName`]. Closed enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstNamePiece {
    /// Name characters as written (`t_`).
    Word(Span),
    /// A template as written: an expression with its delimiters
    /// (`{{ s }}`), a deployment marker (`${NAME}`), or a `{% … %}` block
    /// naming a table with the parts written after it
    /// (`{% if p %}a{% endif %}.t`).
    Template(Span),
    /// In rendered text, what the render wrote for an expression it could
    /// not resolve.
    Rendered(Span),
}

impl AstNamePiece {
    /// Whether it is characters of the name, no template's.
    pub fn is_word(self) -> bool {
        match self {
            AstNamePiece::Word(_) => true,
            AstNamePiece::Template(_) | AstNamePiece::Rendered(_) => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AstIlikeFilter {
    pub node_id: crate::ast::NodeId,
    pub ilike_span: Span,
    pub pattern_span: Span,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstExclude {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: Option<crate::syntax::SyntaxExcludeId>,
    pub exclude_span: Span,
    pub columns: Vec<AstColumnRef>,
    /// Whether the original syntax used parentheses around the column list
    pub has_parens: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstReplace {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: Option<crate::syntax::SyntaxReplaceId>,
    pub replace_span: Span,
    pub items: Vec<AstReplaceItem>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstReplaceItem {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: crate::syntax::SyntaxReplaceItemId,
    pub expr: AstExpr,
    pub as_span: Span,
    pub column: AstColumnRef,
}

#[derive(Debug, Clone)]
pub struct AstRename {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: Option<crate::syntax::SyntaxRenameId>,
    pub rename_span: Span,
    pub items: Vec<AstRenameItem>,
    /// Whether the original syntax used parentheses around the rename list
    pub has_parens: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstRenameItem {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: crate::syntax::SyntaxRenameItemId,
    pub column: AstColumnRef,
    pub as_span: Option<Span>,
    pub alias: AstIdentifier,
}

#[derive(Debug, Clone)]
pub struct AstColumnRef {
    pub node_id: crate::ast::NodeId,
    pub qualifier: Option<AstObjectRef>,
    pub name: AstIdentifier,
    /// The `(+)` after the column in a WHERE (Snowflake, Redshift): its
    /// table is the inner table of an outer join.
    pub outer_join_marker: Option<Span>,
}

impl AstColumnRef {
    /// The text the reference is written over: from its qualifier, where
    /// it has one, to the end of its name or of its `(+)`. The name alone
    /// is `name.span`.
    pub fn span(&self) -> Span {
        Span {
            start: self
                .qualifier
                .as_ref()
                .map_or(self.name.span.start, |qualifier| qualifier.span.start),
            end: self
                .outer_join_marker
                .map_or(self.name.span.end, |marker| marker.end),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AstIdentifier {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// What the lexer marked the name as.
    pub kind: AstIdentifierKind,
    /// How a template writes the name, where it writes some of it
    /// (`c_{{ s }}`); `None` for a name written whole.
    pub templated: Option<Box<AstTemplatedName>>,
}

/// What the lexer marks a name as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstIdentifierKind {
    /// A name, quoted or not.
    Name,
    /// `@name` or `@@name`, where the dialect lexes `@` as the start of a
    /// name: a variable.
    Variable,
    /// The keyword `DEFAULT`, unquoted: where a value goes (`VALUES (1,
    /// DEFAULT)`, `SET c = DEFAULT`) the column's default; elsewhere a
    /// name.
    Default,
}

impl AstIdentifierKind {
    /// The kind of the name a token of `kind` writes.
    pub(crate) fn of(kind: &crate::lexer::TokenKind) -> Self {
        let variable = matches!(
            kind,
            crate::lexer::TokenKind::Identifier {
                kind: crate::lexer::IdentifierKind::AtVariable,
                ..
            }
        );
        let default = matches!(
            kind,
            crate::lexer::TokenKind::Keyword(crate::lexer::Keyword::Default)
        );
        match (variable, default) {
            (true, _) => Self::Variable,
            (false, true) => Self::Default,
            (false, false) => Self::Name,
        }
    }
}

/// CONNECT BY clause for hierarchical queries.
/// Syntax: `START WITH <predicate> CONNECT BY <condition> [AND <condition> ...]`
/// Each condition typically has one PRIOR keyword indicating the parent level reference.
#[derive(Debug, Clone)]
pub struct AstConnectBy {
    pub node_id: crate::ast::NodeId,
    /// Optional START WITH clause span (covers entire `START WITH <predicate>`)
    pub start_with_span: Option<Span>,
    /// Optional predicate expression for START WITH clause
    pub start_with_condition: Option<AstExpr>,
    /// CONNECT BY keyword span
    pub connect_by_span: Span,
    /// `NOCYCLE` keyword span, when written after `CONNECT BY`
    pub nocycle: Option<Span>,
    /// List of conditions in CONNECT BY clause (joined by AND)
    /// Each condition is a comparison expression, typically with PRIOR
    pub conditions: Vec<AstExpr>,
    /// Optional ORDER SIBLINGS BY clause
    pub order_siblings_by: Option<AstOrderBy>,
    /// Span covering entire CONNECT BY clause
    pub span: Span,
}

/// MATCH_RECOGNIZE clause for pattern matching in time series.
/// Syntax: MATCH_RECOGNIZE (
///     [ PARTITION BY ... ]
///     [ ORDER BY ... ]
///     [ MEASURES ... ]
///     [ ONE ROW PER MATCH | ALL ROWS PER MATCH ... ]
///     [ AFTER MATCH SKIP ... ]
///     PATTERN ( ... )
///     DEFINE ...
/// )
#[derive(Debug, Clone)]
pub struct AstMatchRecognize {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: Option<crate::syntax::SyntaxMatchRecognizeId>,
    pub match_recognize_span: Span,
    pub partition_by: Option<Vec<AstExpr>>,
    pub order_by: Option<AstOrderBy>,
    pub measures: Vec<AstMeasure>,
    pub rows_per_match: Option<AstRowsPerMatch>,
    pub after_match_skip: Option<AstAfterMatchSkip>,
    pub pattern: AstPattern,
    pub define: Vec<AstDefineSymbol>,
    /// BigQuery `OPTIONS ( … )` after `DEFINE`, as written.
    pub options: Option<Span>,
    pub span: Span,
}

/// Semantic modifier for MEASURES clause (RUNNING or FINAL)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstMeasureSemanticModifier {
    Running,
    Final,
}

/// MEASURES clause item: [RUNNING | FINAL] expression AS alias
#[derive(Debug, Clone)]
pub struct AstMeasure {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: Option<crate::syntax::SyntaxMeasureItemId>,
    pub semantic_modifier: Option<AstMeasureSemanticModifier>,
    pub expr: AstExpr,
    pub alias: AstIdentifier,
    pub span: Span,
}

/// Rows per match mode
#[derive(Debug, Clone)]
pub enum AstRowsPerMatch {
    OneRowPerMatch,
    AllRowsPerMatch {
        empty_matches: Option<AstEmptyMatchesMode>,
    },
}

/// Empty matches handling for ALL ROWS PER MATCH
#[derive(Debug, Clone)]
pub enum AstEmptyMatchesMode {
    Show,          // SHOW EMPTY MATCHES
    Omit,          // OMIT EMPTY MATCHES
    WithUnmatched, // WITH UNMATCHED ROWS
}

/// AFTER MATCH SKIP clause
#[derive(Debug, Clone)]
pub enum AstAfterMatchSkip {
    PastLastRow,           // PAST LAST ROW (default)
    ToNextRow,             // TO NEXT ROW
    ToFirstSymbol(String), // TO FIRST <symbol>
    ToLastSymbol(String),  // TO LAST <symbol> or TO <symbol>
}

/// PATTERN clause - stores the pattern as a string for now
/// Could be parsed into a proper AST later if needed
#[derive(Debug, Clone)]
pub struct AstPattern {
    pub node_id: crate::ast::NodeId,
    pub pattern_text: String, // The pattern expression as a string
    pub span: Span,
}

/// DEFINE clause symbol definition
#[derive(Debug, Clone)]
pub struct AstDefineSymbol {
    pub node_id: crate::ast::NodeId,
    pub syntax_id: Option<crate::syntax::SyntaxDefineSymbolId>,
    pub symbol: String, // Symbol name (e.g., "UP", "DOWN")
    pub expr: AstExpr,  // Boolean expression defining the symbol
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstSelectItem {
    pub node_id: crate::ast::NodeId,
    /// The projected expression. For T-SQL assignment-projection
    /// (`SELECT @v = col FROM t`), this is the RHS only — the
    /// assignment target lives in [`Self::assign_target`].
    pub expr: AstExpr,
    /// The alias, as written.
    pub alias: Option<AstSelectAlias>,
    /// `Some` only when the projection is the T-SQL
    /// `SELECT @v = expr FROM ...` assignment-projection form.
    /// Carries the typed `@v` target identifier and the `=`
    /// operator span. Its presence lets consumers detect the
    /// assignment without text-scanning the
    /// expression — `SELECT @x = col` would otherwise parse as
    /// `BinaryOp(=, Variable, col)`, semantically a boolean
    /// projection.
    ///
    /// Populated by the T-SQL projection parser peek-ahead;
    /// always `None` for other dialects (they have no equivalent
    /// projection-assignment syntax).
    pub assign_target: Option<AstSelectItemAssignTarget>,
    pub span: Span,
}

/// A select item's alias, as written.
#[derive(Debug, Clone)]
pub enum AstSelectAlias {
    /// After the expression, without `AS`: `expr name`, `expr 'name'`.
    Bare(AstSelectAliasName),
    /// After the expression and `AS`: `expr AS name`, `expr AS 'name'`.
    As {
        as_span: Span,
        name: AstSelectAliasName,
    },
    /// Before the expression and `=`, T-SQL `SELECT column_alias =
    /// expression` ("SELECT Clause"): `name = expr`, `'name' = expr`.
    First {
        name: AstSelectAliasName,
        /// The `=`.
        eq_span: Span,
    },
    /// Databricks `expr AS (a, b)`: the names of the columns a generator
    /// yields.
    List(Box<AstSelectAliasList>),
}

impl AstSelectAlias {
    /// The one name the alias gives the item; `None` for a list.
    pub fn name(&self) -> Option<&AstIdentifier> {
        match self {
            AstSelectAlias::Bare(name)
            | AstSelectAlias::As { name, .. }
            | AstSelectAlias::First { name, .. } => Some(name.ident()),
            AstSelectAlias::List(_) => None,
        }
    }

    /// The alias as written, its `AS` or `=` included.
    pub fn span(&self) -> Span {
        match self {
            AstSelectAlias::Bare(name) => name.ident().span,
            AstSelectAlias::As { as_span, name } => Span {
                start: as_span.start,
                end: name.ident().span.end,
            },
            AstSelectAlias::First { name, eq_span } => Span {
                start: name.ident().span.start,
                end: eq_span.end,
            },
            AstSelectAlias::List(list) => Span {
                start: list.as_span.start,
                end: list.span.end,
            },
        }
    }
}

/// The name a select item's alias writes.
#[derive(Debug, Clone)]
pub enum AstSelectAliasName {
    /// A name, quoted or not, or one a template writes some or all of
    /// (`c_{{ s }}`, `{{ name }}`, `{% if … %}a{% else %}b{% endif %}`).
    Name(AstIdentifier),
    /// A string the dialect takes as a name (T-SQL `'Customer Name'`).
    String(AstIdentifier),
}

impl AstSelectAliasName {
    /// The name, or the string, as written.
    pub fn ident(&self) -> &AstIdentifier {
        match self {
            AstSelectAliasName::Name(ident) | AstSelectAliasName::String(ident) => ident,
        }
    }
}

/// A select item's alias column list, `AS ( name [, name]… )`.
#[derive(Debug, Clone)]
pub struct AstSelectAliasList {
    pub as_span: Span,
    pub columns: Vec<AstIdentifier>,
    /// The parentheses and what they hold.
    pub span: Span,
}

/// T-SQL `SELECT @var = expr` assignment-projection target.
/// See [`AstSelectItem::assign_target`].
#[derive(Debug, Clone)]
pub struct AstSelectItemAssignTarget {
    /// The `@var` identifier (parsed via the T-SQL variable lexer
    /// rule; span covers the `@` plus the bare name).
    pub target: AstIdentifier,
    /// Span of the operator separating target from expression: `=`, `:=`,
    /// or a compound assignment's (`+=`).
    pub assign_op_span: Span,
    /// A compound assignment's value as written (`e` of `@v += e`); the
    /// item's expression is then `@v + e`.
    pub compound_value: Option<Span>,
}

#[derive(Debug, Clone)]
pub struct AstIdentifierWithAs {
    pub node_id: crate::ast::NodeId,
    pub as_span: Option<Span>,
    pub ident: AstIdentifier,
}

/// One PostgreSQL `RAISE … USING option = expr`: the option's name
/// (`MESSAGE`, `DETAIL`, `HINT`, `ERRCODE`, …) and its value.
#[derive(Debug, Clone)]
pub struct AstRaiseOption {
    pub name_span: Span,
    pub value: AstExpr,
}

/// One EXECUTE IMMEDIATE USING bind argument: `expr [AS alias]`
/// (the alias form is BigQuery's named-binding surface).
#[derive(Debug, Clone)]
pub struct AstExecuteUsingArg {
    pub node_id: crate::ast::NodeId,
    pub expr: AstExpr,
    pub alias: Option<AstIdentifierWithAs>,
}

/// Represents a VALUES clause: VALUES (expr, ...), (expr, ...), ...
#[derive(Debug, Clone)]
pub struct AstValues {
    pub node_id: crate::ast::NodeId,
    pub rows: Vec<Vec<AstExpr>>,
    /// MySQL's `ROW` before each row (`VALUES ROW(1, 'a')`), by row; `None`
    /// for a row written without it.
    pub row_keywords: Vec<Option<Span>>,
    pub span: Span,
    pub syntax_id: Option<crate::syntax::SyntaxValuesId>,
}

/// A pipe query (Databricks, BigQuery): an input and the operators written
/// after it, `FROM orders |> WHERE amount > 0 |> SELECT id`, each reading
/// the table the one before it yields.
#[derive(Debug, Clone)]
pub struct AstPipeQuery {
    pub node_id: crate::ast::NodeId,
    /// The `WITH` written before the input: the input and every operator
    /// read the tables it names.
    pub with_clause: Option<Box<AstWithClause>>,
    pub input: AstPipeInput,
    pub operators: Vec<AstPipeOperator>,
    pub span: Span,
    /// The parentheses around this query where it is a parenthesized
    /// operand (`|> UNION ALL (FROM b)`).
    pub paren_syntax_id: Option<crate::syntax::SyntaxSubqueryId>,
    /// The parentheses around this query where its parser read them, from
    /// the `(` through the `)`.
    pub paren_span: Option<Span>,
    /// The `ORDER BY` / `LIMIT` / `OFFSET` written after the `)` of this
    /// query where it is parenthesised and no set operator follows.
    pub outer_tail: Option<Box<AstQueryTail>>,
}

impl AstPipeQuery {
    /// Where the query starts: at the parentheses it is written in, or at a
    /// `WITH` before them.
    pub(crate) fn start(&self) -> u32 {
        with_parens(self.span, self.paren_span).start
    }
}

/// What a pipe query's first operator reads.
#[derive(Debug, Clone)]
pub enum AstPipeInput {
    /// `FROM` and its list, with no select list.
    From {
        from_span: Span,
        items: Vec<FromItem>,
        span: Span,
    },
    /// A query: a `SELECT`, `TABLE t`, `VALUES`, a set operation or a
    /// parenthesized query.
    Query(Box<AstQuery>),
}

/// One `|> operator` of a pipe query.
#[derive(Debug, Clone)]
pub struct AstPipeOperator {
    pub node_id: crate::ast::NodeId,
    /// The `|>`, or Databricks' bare `|`.
    pub arrow_span: Span,
    /// The operator's first word.
    pub keyword_span: Span,
    pub kind: AstPipeOperatorKind,
    /// From the operator's first word to its end.
    pub span: Span,
}

/// A pipe operator, as written; each reads the table the operators before
/// it yield.
#[derive(Debug, Clone)]
pub enum AstPipeOperatorKind {
    /// `SELECT [ALL | DISTINCT] [AS STRUCT | AS VALUE] items [GROUP BY keys]
    /// [WINDOW …]`.
    Select(Box<AstPipeSelect>),
    /// `EXTEND items [WINDOW …]`: every column, then the items.
    Extend(Box<AstPipeExtend>),
    /// `SET column = value, …`: every column, these replaced.
    Set {
        set_span: Span,
        assignments: Vec<AstSetAssignment>,
    },
    /// `DROP column, …`: every column but these.
    Drop {
        drop_span: Span,
        columns: Vec<AstIdentifier>,
    },
    /// `RENAME column [AS] name, …`: every column, these renamed.
    Rename {
        rename_span: Span,
        items: Vec<AstPipeRenameItem>,
    },
    /// `AS alias`: the table so far, named.
    As { as_span: Span, alias: AstIdentifier },
    /// `WHERE predicate`.
    Where {
        where_span: Span,
        predicate: Box<AstExpr>,
    },
    /// `LIMIT count [OFFSET skip]`, or `OFFSET skip`.
    Limit(AstPipeLimit),
    /// `AGGREGATE items [GROUP [AND ORDER] BY keys]`.
    Aggregate(Box<AstPipeAggregate>),
    /// `DISTINCT`: every column, each row once.
    Distinct { distinct_span: Span },
    /// `ORDER BY …`.
    OrderBy(Box<AstOrderBy>),
    /// A join, or a chain of them, with the table so far on the left.
    Join(Vec<Box<AstJoin>>),
    /// A set operator and the queries after it; the table so far is its
    /// first operand.
    SetOperation(Box<AstPipeSetOperation>),
    /// `CALL f(…) [[AS] alias]`: the table function `f`, given the table so
    /// far as its first argument.
    Call {
        call_span: Span,
        call: Box<AstExpr>,
        alias: Option<AstIdentifierWithAs>,
    },
    /// `TABLESAMPLE …`.
    TableSample(Box<AstSampleClause>),
    /// `WITH …`: the operators after it read the tables it names.
    With(Box<AstWithClause>),
    /// `PIVOT (…) [[AS] alias]`.
    Pivot {
        pivot: Box<AstPivotClause>,
        alias: Option<AstIdentifierWithAs>,
    },
    /// `UNPIVOT (…) [[AS] alias]`.
    Unpivot {
        unpivot: Box<AstUnpivotClause>,
        alias: Option<AstIdentifierWithAs>,
    },
    /// `MATCH_RECOGNIZE (…)`.
    MatchRecognize(Box<AstMatchRecognize>),
}

/// A pipe `SELECT`.
#[derive(Debug, Clone)]
pub struct AstPipeSelect {
    pub select_span: Span,
    pub quantifier: Option<AstPipeQuantifier>,
    /// `AS STRUCT` or `AS VALUE`.
    pub as_qualifier: Option<Span>,
    pub items: Vec<ProjectionItem>,
    /// The keys the items are grouped by (Databricks).
    pub group_by: Option<AstPipeGrouping>,
    pub window: Option<AstWindowClause>,
}

/// `ALL` or `DISTINCT` after a pipe `SELECT`.
#[derive(Debug, Clone, Copy)]
pub enum AstPipeQuantifier {
    All(Span),
    Distinct(Span),
}

/// A pipe `EXTEND`.
#[derive(Debug, Clone)]
pub struct AstPipeExtend {
    pub extend_span: Span,
    pub items: Vec<ProjectionItem>,
    pub window: Option<AstWindowClause>,
}

/// `column [AS] name` in a pipe `RENAME`.
#[derive(Debug, Clone)]
pub struct AstPipeRenameItem {
    pub node_id: crate::ast::NodeId,
    pub from: AstIdentifier,
    pub as_span: Option<Span>,
    pub to: AstIdentifier,
}

/// A pipe `LIMIT` or `OFFSET`.
#[derive(Debug, Clone)]
pub enum AstPipeLimit {
    /// `LIMIT count [OFFSET skip]`.
    Limit {
        limit_span: Span,
        count: Box<AstExpr>,
        offset: Option<AstPipeOffset>,
    },
    /// `OFFSET skip`.
    Offset(AstPipeOffset),
}

/// `OFFSET skip`.
#[derive(Debug, Clone)]
pub struct AstPipeOffset {
    pub offset_span: Span,
    pub skip: Box<AstExpr>,
}

/// A pipe `AGGREGATE`.
#[derive(Debug, Clone)]
pub struct AstPipeAggregate {
    pub aggregate_span: Span,
    pub items: Vec<AstPipeAggregateItem>,
    pub grouping: Option<AstPipeGrouping>,
}

/// An aggregate or a grouping key of a pipe operator, `expr [[AS] alias]
/// [ASC | DESC] [NULLS {FIRST | LAST}]`.
#[derive(Debug, Clone)]
pub struct AstPipeAggregateItem {
    pub node_id: crate::ast::NodeId,
    pub expr: AstExpr,
    pub alias: Option<AstSelectAlias>,
    /// The direction written after it, where one is.
    pub sort: Option<AstOrderSuffix>,
    pub span: Span,
}

/// `[ASC | DESC] [NULLS {FIRST | LAST}]`, written.
#[derive(Debug, Clone, Copy)]
pub struct AstOrderSuffix {
    pub asc: Option<bool>,
    pub nulls_first: Option<bool>,
    pub syntax_id: crate::syntax::SyntaxOrderItemId,
    /// `USING <operator>`, where written.
    pub using: Option<Span>,
    pub span: Span,
}

/// The `GROUP [AND ORDER] BY` of a pipe `AGGREGATE` or `SELECT`.
#[derive(Debug, Clone)]
pub enum AstPipeGrouping {
    /// `GROUP [AND ORDER] BY key [[AS] alias] [ASC | DESC], …`.
    Keys {
        group_span: Span,
        and_order_span: Option<Span>,
        by_span: Span,
        keys: Vec<AstPipeAggregateItem>,
        span: Span,
    },
    /// `GROUP [AND ORDER] BY` `ROLLUP`, `CUBE`, `GROUPING SETS`, `ALL` or
    /// `()`, read as a `GROUP BY` is.
    Shared {
        group_by: AstGroupBy,
        and_order_span: Option<Span>,
    },
}

/// A pipe set operator and the queries after it.
#[derive(Debug, Clone)]
pub struct AstPipeSetOperation {
    pub op: AstSetOpKind,
    pub modifier: AstSetModifier,
    pub pairing: Option<Box<AstSetPairing>>,
    pub set_op_syntax_id: crate::syntax::SyntaxSetOperatorId,
    pub queries: Vec<AstQuery>,
}

/// Standalone VALUES query (PostgreSQL): VALUES (...), (...) [ORDER BY ...] [LIMIT ...] [OFFSET ...]
/// Can appear as a top-level statement, in UNION/INTERSECT/EXCEPT, or in IN subqueries.
#[derive(Debug, Clone)]
pub struct AstValuesQuery {
    pub node_id: crate::ast::NodeId,
    /// The `WITH` written before it: its rows may read the tables it names.
    pub with_clause: Option<Box<AstWithClause>>,
    pub values: AstValues,
    pub order_by: Option<Box<AstOrderBy>>,
    pub limit: Option<Box<AstExpr>>,
    pub offset: Option<Box<AstExpr>>,
    pub limit_keyword_span: Option<Span>,
    pub fetch_clause_span: Option<Span>,
    /// `WITH TIES` ending the FETCH clause: the rows tied with the last
    /// one on the ORDER BY are returned too.
    pub fetch_with_ties_span: Option<Span>,
    pub offset_keyword_span: Option<Span>,
    /// `ALL` in `LIMIT ALL`: no row count, `limit` is `None`.
    pub limit_all_span: Option<Span>,
    pub span: Span,
    /// For parenthesized usage in set operations: (VALUES (...) UNION ...)
    pub paren_syntax_id: Option<crate::syntax::SyntaxSubqueryId>,
    /// The parentheses around this query where its parser read them, from
    /// the `(` through the `)`: the query's span as a statement.
    pub paren_span: Option<Span>,
    /// The `ORDER BY` / `LIMIT` / `OFFSET` written after the `)` of this
    /// query where it is parenthesised and no set operator follows
    /// (`(SELECT …) ORDER BY 1 LIMIT 5`): the whole query's, not the
    /// clauses inside the parentheses.
    pub outer_tail: Option<Box<AstQueryTail>>,
}

/// Time travel parameter type for AT/BEFORE clauses
#[derive(Debug, Clone)]
pub enum AstTimeTravelKind {
    Timestamp(AstExpr),  // TIMESTAMP => expr
    Offset(AstExpr),     // OFFSET => expr
    Statement(AstExpr),  // STATEMENT => expr
    Stream(AstExpr),     // STREAM => expr
    Version(AstExpr),    // VERSION => expr
    VersionTag(AstExpr), // VERSION_TAG => expr
    VersionRef(AstExpr), // VERSION_REF => expr
}

/// Represents an AT or BEFORE time travel clause (Snowflake)
#[derive(Debug, Clone)]
pub struct AstTimeTravel {
    pub node_id: crate::ast::NodeId,
    pub is_before: bool, // true for BEFORE, false for AT
    pub kind: AstTimeTravelKind,
    pub span: Span,
}

/// Represents a BigQuery FOR SYSTEM_TIME AS OF clause
#[derive(Debug, Clone)]
pub struct AstForSystemTime {
    pub node_id: crate::ast::NodeId,
    pub range: AstSystemTimeRange,
    pub span: Span,
}

/// The period a `FOR SYSTEM_TIME` reads.
#[derive(Debug, Clone)]
pub enum AstSystemTimeRange {
    /// `AS OF <expr>`.
    AsOf(Box<AstExpr>),
    /// `FROM <start> TO <end>`.
    FromTo(Box<AstExpr>, Box<AstExpr>),
    /// `BETWEEN <start> AND <end>`.
    Between(Box<AstExpr>, Box<AstExpr>),
    /// `CONTAINED IN (<start>, <end>)`.
    ContainedIn(Box<AstExpr>, Box<AstExpr>),
    /// `ALL`.
    All,
}

/// Redshift `AS OF TIMESTAMP { '<literal>' | ( <expr> ) }` after a table's
/// name, before its alias.
#[derive(Debug, Clone)]
pub struct AstAsOfTimestamp {
    pub node_id: crate::ast::NodeId,
    pub expr: Box<AstExpr>,
    pub span: Span,
}

/// The kind of Databricks time travel reference
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabricksTimeTravelKind {
    /// `TIMESTAMP AS OF <expr>`
    Timestamp,
    /// `VERSION AS OF <expr>`
    Version,
    /// table@v123 or table@20190101000000000
    AtSign,
}

/// Represents a Databricks Delta Lake time travel clause:
///   - `TIMESTAMP AS OF <timestamp_expression>`
///   - `VERSION AS OF <version>`
///   - `table@v123` / `table@20190101`
#[derive(Debug, Clone)]
pub struct AstDatabricksAsOf {
    pub node_id: crate::ast::NodeId,
    pub kind: DatabricksTimeTravelKind,
    pub expr: AstExpr,
    pub span: Span,
}

/// Wrapper enum for dialect-specific time travel clauses.
/// Replaces `Option<Box<AstTimeTravel>>` with `Option<Box<AstTimeTravelClause>>`
/// on AstTableRef — same 8 bytes, clean separation by dialect.
#[derive(Debug, Clone)]
pub enum AstTimeTravelClause {
    /// Snowflake: AT|BEFORE (TIMESTAMP|OFFSET|STATEMENT|STREAM => expr)
    SnowflakeAtBefore(AstTimeTravel),
    /// BigQuery: FOR SYSTEM_TIME AS OF expr
    ForSystemTime(AstForSystemTime),
    /// Databricks: TIMESTAMP AS OF / VERSION AS OF / @version
    DatabricksAsOf(AstDatabricksAsOf),
    /// Redshift: AS OF TIMESTAMP …
    AsOfTimestamp(AstAsOfTimestamp),
}

/// Sampling method for SAMPLE clause
#[derive(Debug, Clone)]
pub enum AstSampleMethod {
    Bernoulli, // BERNOULLI or ROW
    System,    // SYSTEM or BLOCK
}

/// Sample size specification: either probability or fixed row count
#[derive(Debug, Clone)]
pub enum AstSampleSize {
    Probability(AstExpr), // Percentage 0-100
    Rows(AstExpr),        // Fixed number of rows (up to 1,000,000)
    /// `BUCKET <bucket> OUT OF <buckets>` (Databricks, Spark): the rows
    /// that hash into one of so many buckets.
    Bucket {
        bucket: AstExpr,
        buckets: AstExpr,
    },
}

/// Represents a SAMPLE or TABLESAMPLE clause
#[derive(Debug, Clone)]
pub struct AstSampleClause {
    pub node_id: crate::ast::NodeId,
    pub method: Option<AstSampleMethod>, // Default is BERNOULLI if not specified
    pub size: AstSampleSize,
    pub seed: Option<AstExpr>, // SEED or REPEATABLE value (SYSTEM/BLOCK only)
    pub span: Span,
}

/// Information type for CHANGES clause
#[derive(Debug, Clone, PartialEq)]
pub enum AstChangesInformation {
    Default,    // DEFAULT (full delta with inserts, updates, deletes)
    AppendOnly, // APPEND_ONLY (inserts only, no join)
}

/// End point specification for CHANGES clause
#[derive(Debug, Clone)]
pub struct AstChangesEnd {
    pub node_id: crate::ast::NodeId,
    pub kind: AstTimeTravelKind, // Reuse: TIMESTAMP, OFFSET, or STATEMENT
    pub span: Span,
}

/// Represents a CHANGES clause for change tracking metadata
/// Syntax: CHANGES ( INFORMATION => { DEFAULT | APPEND_ONLY } )
///         AT|BEFORE ( ... )
///         [ END ( ... ) ]
#[derive(Debug, Clone)]
pub struct AstChangesClause {
    pub node_id: crate::ast::NodeId,
    pub information: AstChangesInformation,
    pub at_before: AstTimeTravel,   // AT or BEFORE clause (required)
    pub end: Option<AstChangesEnd>, // Optional END clause
    pub span: Span,
}

/// PIVOT clause structures
#[derive(Debug, Clone)]
pub struct AstPivotClause {
    pub node_id: crate::ast::NodeId,
    pub pivot_span: Span,
    pub aggregates: Vec<AstPivotAggregate>, // One or more aggregate_function(pivot_column) [AS alias]
    pub for_span: Span,
    pub for_column: Box<AstExpr>, // value_column expression in FOR clause
    pub in_span: Span,
    pub in_values: AstPivotInValues,           // IN clause values
    pub default_on_null_span: Option<Span>,    // Optional DEFAULT ON NULL
    pub default_on_null: Option<Box<AstExpr>>, // Optional DEFAULT ON NULL (value)
    pub span: Span,
}

/// A single aggregate in a PIVOT clause: aggregate_function(column) [AS alias]
#[derive(Debug, Clone)]
pub struct AstPivotAggregate {
    pub node_id: crate::ast::NodeId,
    pub expr: Box<AstExpr>,
    pub as_span: Option<Span>,
    pub alias: Option<AstIdentifier>,
}

#[derive(Debug, Clone)]
pub enum AstPivotInValues {
    /// Explicit list of values with optional aliases: value1 [AS alias1], value2 [AS alias2], ...
    ValueList(Vec<AstPivotValue>),
    /// Value list with Jinja control flow - preserve as opaque span
    OpaqueList(Span),
    /// ANY [ORDER BY ...]
    Any(Option<Vec<Box<AstOrderItem>>>), // Optional ORDER BY clause
    /// Subquery: SELECT ... (or set operation like UNION/INTERSECT/EXCEPT)
    Subquery(Box<AstStmt>),
}

#[derive(Debug, Clone)]
pub struct AstPivotValue {
    pub node_id: crate::ast::NodeId,
    pub value: Box<AstExpr>,
    pub as_span: Option<Span>,
    pub alias: Option<AstIdentifier>,
}

/// UNPIVOT clause structures
#[derive(Debug, Clone)]
pub struct AstUnpivotClause {
    pub node_id: crate::ast::NodeId,
    pub unpivot_span: Span,
    pub include_nulls: bool, // INCLUDE NULLS (true) or EXCLUDE NULLS (false, default)
    pub include_exclude_nulls_span: Option<Span>,
    pub value_columns: Vec<AstIdentifier>, // Generated value column name(s) — single or (col1, col2)
    pub for_span: Span,
    pub name_column: AstIdentifier, // Generated name column name
    pub in_span: Span,
    pub columns: Vec<AstUnpivotColumn>, // Columns to unpivot
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstUnpivotColumn {
    pub node_id: crate::ast::NodeId,
    pub columns: Vec<AstIdentifier>, // Single column or tuple (col1, col2)
    pub as_span: Option<Span>,
    pub alias: Option<AstIdentifier>, // Optional AS alias
}

/// Stage options for querying staged files
/// Syntax: ( FILE_FORMAT => 'format_name' [, PATTERN => 'regex_pattern'] )
#[derive(Debug, Clone)]
pub struct AstStageOptions {
    pub node_id: crate::ast::NodeId,
    pub span: Span, // Covers the entire ( ... ) including parentheses
    /// Each `key => value`, in order (`FILE_FORMAT => 'ff'`, `PATTERN =>
    /// '.*[.]csv'`).
    pub entries: Vec<AstStageOption>,
}

/// One option of a stage read: `FILE_FORMAT => …`, `PATTERN => …`.
#[derive(Debug, Clone)]
pub struct AstStageOption {
    pub key: Span,
    pub value: AstExpr,
}

/// BigQuery WITH OFFSET clause for UNNEST: UNNEST(arr) AS elem WITH OFFSET [AS pos]
/// Adds an ordinal position column when unnesting arrays.
#[derive(Debug, Clone)]
pub struct AstWithOffset {
    pub span: Span,                   // Covers full "WITH OFFSET [AS alias]"
    pub with_span: Span,              // Span of the WITH keyword
    pub offset_span: Span,            // Span of the OFFSET keyword
    pub as_span: Option<Span>,        // Span of the AS keyword (if present)
    pub alias: Option<AstIdentifier>, // Optional alias (e.g., "off" in "WITH OFFSET AS off")
}

// ── T-SQL Table Hints ──────────────────────────────────────────────────────

/// T-SQL table hint clause: `WITH (<hint> [, <hint>] ...)`
///
/// Appears after a table reference (and optional alias) in FROM, UPDATE, DELETE.
/// Example: `FROM Orders o WITH (NOLOCK, INDEX(idx_date))`. After a table in
/// FROM, a hint T-SQL takes without `WITH` may be written alone in
/// parentheses: `FROM Orders o (NOLOCK)`.
#[derive(Debug, Clone)]
pub struct AstTableHintClause {
    pub node_id: crate::ast::NodeId,
    /// Span of the WITH keyword; `None` for a list written without it
    pub with_keyword_span: Option<Span>,
    /// Individual parsed hints
    pub hints: Vec<AstTableHint>,
    /// Full span from WITH (or the `(` without it) through closing paren
    pub span: Span,
}

/// A Databricks table reference's options: `WITH ( CREDENTIAL my_cred )`,
/// `WITH ( fetchSize = 0 )`.
#[derive(Debug, Clone)]
pub struct AstTableOptions {
    /// From `WITH` through the closing `)`.
    pub span: Span,
    /// Each `<key> [=] <value>`: `CREDENTIAL my_cred` is the key
    /// `CREDENTIAL` with the value `my_cred`.
    pub entries: Vec<AstTableProperty>,
}

/// A single table hint within a `WITH (...)` clause.
#[derive(Debug, Clone)]
pub struct AstTableHint {
    pub node_id: crate::ast::NodeId,
    pub kind: AstTableHintKind,
    /// Full span of this individual hint (e.g., "NOLOCK" or "INDEX(idx1, idx2)")
    pub span: Span,
}

/// Discriminated table hint kinds.
///
/// T-SQL table hints fall into structural categories:
/// - Simple keyword hints, each enumerated as its own typed variant
///   (NOLOCK, UPDLOCK, HOLDLOCK, etc.). The parser maps the source
///   keyword to a typed variant so downstream consumers dispatch via
///   closed-enum match rather than re-inferring identity from source text.
/// - INDEX hints with parenthesized values
/// - FORCESEEK with optional index/column specification
/// - SPATIAL_WINDOW_MAX_CELLS = N (key=value)
#[derive(Debug, Clone)]
pub enum AstTableHintKind {
    // ── Isolation-level / dirty-read keyword hints ──────────────────────
    /// `NOLOCK` — read without acquiring shared locks (dirty reads).
    NoLock,
    /// `READUNCOMMITTED` — equivalent dirty-read semantics to NOLOCK.
    ReadUncommitted,
    /// `READCOMMITTED` — default isolation; named hint for explicitness.
    ReadCommitted,
    /// `READCOMMITTEDLOCK` — READ COMMITTED with locking semantics.
    ReadCommittedLock,
    /// `REPEATABLEREAD` — repeatable-read isolation level.
    RepeatableRead,
    /// `SERIALIZABLE` — serializable isolation level.
    Serializable,
    /// `SNAPSHOT` — snapshot isolation level.
    Snapshot,
    // ── Locking-mode keyword hints ─────────────────────────────────────
    /// `UPDLOCK` — update lock acquisition.
    UpdLock,
    /// `HOLDLOCK` — hold locks until end of transaction.
    HoldLock,
    /// `ROWLOCK` — row-level locking granularity.
    RowLock,
    /// `PAGLOCK` — page-level locking granularity.
    PagLock,
    /// `TABLOCK` — table-level shared lock.
    TabLock,
    /// `TABLOCKX` — table-level exclusive lock.
    TabLockX,
    /// `XLOCK` — exclusive lock.
    XLock,
    /// `READPAST` — skip locked rows rather than block.
    ReadPast,
    /// `NOWAIT` — fail rather than wait for locks.
    NoWait,
    // ── Optimizer keyword hints ────────────────────────────────────────
    /// `NOEXPAND` — disable indexed-view expansion.
    NoExpand,
    /// `FORCESCAN` — force a full table scan.
    ForceScan,
    // ── DML-semantics keyword hints ────────────────────────────────────
    /// `KEEPIDENTITY` — preserve source identity values during INSERT.
    KeepIdentity,
    /// `KEEPDEFAULTS` — preserve column defaults rather than NULL on INSERT.
    KeepDefaults,
    /// `IGNORE_CONSTRAINTS` — bypass constraint checks (BULK INSERT).
    IgnoreConstraints,
    /// `IGNORE_TRIGGERS` — bypass trigger firing (BULK INSERT).
    IgnoreTriggers,
    /// Any other simple-keyword hint admitted by the permissive parser
    /// but not classified by the typed variants above. The hint span on
    /// the parent [`AstTableHint`] preserves the source text for
    /// formatter byte-fidelity; consumers that need to dispatch on
    /// the keyword identity must do so before this catch-all is
    /// reached (i.e. by classifying additional keywords here).
    OtherSimple,
    // ── Argument-bearing hints ─────────────────────────────────────────
    /// INDEX(value [, ...]) or INDEX = (value)
    Index {
        /// Spans of index name or ID values
        values: Vec<Span>,
    },
    /// FORCESEEK or FORCESEEK(index_name(col [, ...]))
    ForceSeek {
        /// Index name span (None for bare FORCESEEK)
        index_name: Option<Span>,
        /// Column name spans
        columns: Vec<Span>,
    },
    /// SPATIAL_WINDOW_MAX_CELLS = integer_value
    SpatialWindowMaxCells {
        /// Span of the integer value
        value: Span,
    },
}

// ── End T-SQL Table Hints ──────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct AstTableRef {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// What the reference reads.
    pub source: AstTableSource,
    pub prefix_inline_fragments: Box<Vec<JinjaInlineFragment>>,
    pub alias: Option<Box<AstIdentifier>>,
    pub alias_columns: Option<Box<Vec<AstIdentifier>>>, // Column list after alias: AS t(col1, col2, ...)
    /// Alias that appears after PIVOT/UNPIVOT/MATCH_RECOGNIZE (result alias)
    /// When both this and `alias` are present (e.g., FROM table t MATCH_RECOGNIZE(...) mr),
    /// `alias` is the table alias (before transform) and this is the result alias (after)
    pub result_alias: Option<Box<AstIdentifier>>,
    /// Column list after result_alias: AS p(col1, col2, ...) for PIVOT
    pub result_alias_columns: Option<Box<Vec<AstIdentifier>>>,
    /// Span of LATERAL keyword when present (for correlated subqueries/table functions).
    pub lateral_keyword_span: Option<Span>,
    pub only_span: Option<Span>, // PostgreSQL: FROM ONLY parent_table (exclude child tables in inheritance)
    /// PostgreSQL's `*` after the name: the table and every table that
    /// inherits from it, as without it.
    pub descendants_span: Option<Span>,
    /// Where the dialect reads it (Databricks), a streaming read of the
    /// source: the text `STREAM name` or `STREAM ( name )`; before a table
    /// function's call (`STREAM read_files(…)`), the `STREAM` keyword.
    pub stream_span: Option<Span>,
    pub time_travel: Option<Box<AstTimeTravelClause>>, // Boxed: was 408 bytes
    pub sample: Option<Box<AstSampleClause>>,          // Boxed: was 792 bytes
    pub changes: Option<Box<AstChangesClause>>,        // Boxed: was 832 bytes
    pub pivot: Option<Box<AstPivotClause>>,            // Boxed: PIVOT clause
    pub unpivot: Option<Box<AstUnpivotClause>>,        // Boxed: UNPIVOT clause
    pub match_recognize: Option<Box<AstMatchRecognize>>, // Boxed: was 264 bytes
    /// T-SQL table hints: WITH (NOLOCK), WITH (UPDLOCK, HOLDLOCK), etc.
    pub table_hints: Option<Box<AstTableHintClause>>,
    /// MySQL index hints: `USE|FORCE|IGNORE INDEX|KEY [FOR JOIN|ORDER BY|
    /// GROUP BY] (idx, ...)` — space-separated list after the table alias.
    pub index_hints: Option<Box<Vec<AstIndexHint>>>,
    /// MySQL partition selection: `tbl PARTITION (p0, p1)` between the
    /// table name and the alias.
    pub partition_selection: Option<Box<AstPartitionSelection>>,
    /// SQL Server's `FOR PATH` after a node or edge table's name: the table
    /// is read along a path of any length.
    pub for_path: Option<Span>,
    /// Databricks `WATERMARK <expr> [AS name] DELAY OF <interval>` after a
    /// streamed table or query, before its alias.
    pub watermark: Option<Box<AstWatermark>>,
    /// Snowflake `RESAMPLE ( USING … INCREMENT BY … … )` after the alias.
    pub resample: Option<Box<AstResample>>,
    /// Databricks `WITH ( { CREDENTIAL <name> | <key> [=] <value> } [, …] )`
    /// after a table's name or a file path, before its alias.
    pub options: Option<Box<AstTableOptions>>,
    pub syntax_id: Option<crate::syntax::SyntaxTableRefId>, // CST syntax node for alias AS keyword
    pub suffix_inline_fragments: Box<Vec<JinjaInlineFragment>>,
    pub joins: Box<Vec<Box<AstJoin>>>, // Boxed container to reduce AstTableRef inline size
}

/// What a table reference reads.
#[derive(Debug, Clone)]
pub enum AstTableSource {
    /// A relation by its name: `db.s.t`, `IDENTIFIER('t')`, `TABLE t`, a
    /// name a template writes (`{{ ref('m') }}`), a parameter (`$1`).
    Named(Box<AstObjectRef>),
    /// A derived table: a query, a set operation or a pipe query.
    Subquery(Box<AstSubquerySource>),
    /// `VALUES (…), (…)`, bare or in parentheses.
    Values(Box<AstValuesSource>),
    /// A Snowflake stage: `@stage/path [( FILE_FORMAT => …, PATTERN => … )]`.
    Stage(Box<AstStageSource>),
    /// The rows a table function's call yields.
    TableFunction(Box<AstTableFunctionSource>),
    /// PostgreSQL `ROWS FROM ( f(…) [, …] )`: the rows of its functions
    /// side by side.
    RowsFrom(Box<AstRowsFromSource>),
    /// A table reference read with its joins as one source: a group in
    /// parentheses (`(a JOIN b ON …)`) or in the ODBC outer-join escape
    /// (`{oj a LEFT OUTER JOIN b ON …}`), or the join chain a `PIVOT`,
    /// `UNPIVOT` or `MATCH_RECOGNIZE` written after it reads (`a JOIN b
    /// USING (x) PIVOT (…)`).
    Joined(Box<AstJoinedSource>),
    /// Snowflake `SEMANTIC_VIEW( view [ METRICS … | FACTS … ] [ DIMENSIONS
    /// … ] [ WHERE … ] [ VARIABLES … ] )`: the rows a semantic view gives
    /// for what is asked of it.
    SemanticView(Box<AstSemanticViewSource>),
}

/// A query of a semantic view ([`AstTableSource::SemanticView`]).
#[derive(Debug, Clone)]
pub struct AstSemanticViewSource {
    pub node_id: crate::ast::NodeId,
    /// The semantic view.
    pub view: AstObjectRef,
    /// `METRICS …`, in order.
    pub metrics: Vec<AstSemanticItem>,
    /// `FACTS …`, in order.
    pub facts: Vec<AstSemanticItem>,
    /// `DIMENSIONS …`, in order.
    pub dimensions: Vec<AstSemanticItem>,
    /// `WHERE <predicate>`.
    pub filter: Option<Box<AstExpr>>,
    /// `VARIABLES <variable> { = | => } <value>, …`.
    pub variables: Vec<AstSemanticVariable>,
    /// From `SEMANTIC_VIEW` to the closing `)`.
    pub span: Span,
}

/// A metric, fact or dimension a semantic view query asks for.
#[derive(Debug, Clone)]
pub struct AstSemanticItem {
    pub expr: AstExpr,
    pub alias: Option<AstIdentifier>,
}

/// A value a semantic view query gives one of the view's variables.
#[derive(Debug, Clone)]
pub struct AstSemanticVariable {
    pub name: AstIdentifier,
    pub value: AstExpr,
}

/// A table reference read with its joins as one source
/// ([`AstTableSource::Joined`]).
#[derive(Debug, Clone)]
pub struct AstJoinedSource {
    /// The group's first table, with the joins inside the group.
    pub table: Box<AstTableRef>,
    /// What delimits the group.
    pub delimiters: AstJoinedDelimiters,
}

/// What delimits a table reference read with its joins as one source.
#[derive(Debug, Clone, Copy)]
pub enum AstJoinedDelimiters {
    Parens(AstParens),
    /// `{oj …}`: the braces and the `oj` introducer.
    OdbcEscape {
        braces: AstParens,
        oj: Span,
    },
    /// None: the join chain a wrapper written after it reads.
    Unwritten,
}

impl AstJoinedSource {
    /// The group as written: from its opening delimiter through its
    /// closing one, or the chain's first table through its last join.
    pub fn span(&self) -> Span {
        match self.delimiters {
            AstJoinedDelimiters::Parens(parens)
            | AstJoinedDelimiters::OdbcEscape { braces: parens, .. } => parens.span(),
            AstJoinedDelimiters::Unwritten => self.table.span,
        }
    }
}

impl AstTableSource {
    /// The source as written, without the reference's alias and clauses:
    /// the name, the parentheses and what they hold, `VALUES` and its
    /// rows, the stage reference, the table function from `TABLE`, from
    /// `LATERAL VIEW` or from its call, `ROWS FROM (…)`.
    pub fn span(&self) -> Span {
        match self {
            AstTableSource::Named(name) => name.span,
            AstTableSource::Subquery(subquery) => match subquery.parens {
                Some(parens) => parens.span(),
                None => subquery.query.span(),
            },
            AstTableSource::Values(values) => match values.parens {
                Some(parens) => parens.span(),
                None => values.values.span,
            },
            AstTableSource::Stage(stage) => stage.name.span,
            AstTableSource::TableFunction(function) => function.span,
            AstTableSource::RowsFrom(rows_from) => rows_from.rows_from.span,
            AstTableSource::Joined(joined) => joined.span(),
            AstTableSource::SemanticView(semantic) => semantic.span,
        }
    }

    /// The relation's name, where the source is one named.
    pub fn named(&self) -> Option<&AstObjectRef> {
        match self {
            AstTableSource::Named(name) => Some(name),
            AstTableSource::SemanticView(semantic) => Some(&semantic.view),
            AstTableSource::Subquery(_)
            | AstTableSource::Values(_)
            | AstTableSource::Stage(_)
            | AstTableSource::TableFunction(_)
            | AstTableSource::RowsFrom(_)
            | AstTableSource::Joined(_) => None,
        }
    }

    /// The parts of the name the source is written with: a relation's
    /// name, the function's a table function is called after; `None` for a
    /// source written with no dotted name.
    pub fn name_parts(&self) -> Option<&[Option<AstNamePart>]> {
        match self {
            AstTableSource::Named(name) => name.parts.as_deref(),
            AstTableSource::SemanticView(semantic) => semantic.view.parts.as_deref(),
            AstTableSource::TableFunction(function) => match &function.form {
                AstTableFunctionForm::Named(name)
                | AstTableFunctionForm::DoubleColon { name, .. } => name.parts.as_deref(),
                AstTableFunctionForm::Table
                | AstTableFunctionForm::Call
                | AstTableFunctionForm::LateralView => None,
            },
            AstTableSource::Subquery(_)
            | AstTableSource::Values(_)
            | AstTableSource::Stage(_)
            | AstTableSource::RowsFrom(_)
            | AstTableSource::Joined(_) => None,
        }
    }

    /// The derived table's query, where the source is one.
    pub fn subquery(&self) -> Option<&AstStmt> {
        match self {
            AstTableSource::Subquery(subquery) => Some(&subquery.query),
            AstTableSource::Named(_)
            | AstTableSource::Values(_)
            | AstTableSource::Stage(_)
            | AstTableSource::TableFunction(_)
            | AstTableSource::RowsFrom(_)
            | AstTableSource::Joined(_)
            | AstTableSource::SemanticView(_) => None,
        }
    }

    /// The table reference with its joins the source reads as one, where
    /// it is one.
    pub fn joined(&self) -> Option<&AstJoinedSource> {
        match self {
            AstTableSource::Joined(joined) => Some(joined),
            AstTableSource::Named(_)
            | AstTableSource::Subquery(_)
            | AstTableSource::Values(_)
            | AstTableSource::Stage(_)
            | AstTableSource::TableFunction(_)
            | AstTableSource::RowsFrom(_)
            | AstTableSource::SemanticView(_) => None,
        }
    }
}

/// The `(` and `)` around a parenthesised source.
#[derive(Debug, Clone, Copy)]
pub struct AstParens {
    pub lparen: Span,
    pub rparen: Span,
}

impl AstParens {
    /// From the `(` through the `)`.
    pub fn span(&self) -> Span {
        Span {
            start: self.lparen.start,
            end: self.rparen.end,
        }
    }
}

/// A derived table ([`AstTableSource::Subquery`]).
#[derive(Debug, Clone)]
pub struct AstSubquerySource {
    /// A `SELECT`, a set operation or a pipe query; the statement read
    /// where the parentheses hold another (`(WITH c AS (…) INSERT …)`).
    pub query: AstStmt,
    /// The parentheses around the query; `None` for the derived table a
    /// pipe block reads, which is not written.
    pub parens: Option<AstParens>,
}

/// `VALUES` rows read as a table ([`AstTableSource::Values`]).
#[derive(Debug, Clone)]
pub struct AstValuesSource {
    pub values: AstValues,
    /// The parentheses around the rows, `(VALUES …)`; `None` for
    /// `FROM VALUES …`.
    pub parens: Option<AstParens>,
}

/// A stage reference ([`AstTableSource::Stage`]).
#[derive(Debug, Clone)]
pub struct AstStageSource {
    /// The whole reference as written, `@` and path included; its name
    /// kind is the stage's.
    pub name: AstObjectRef,
    /// The stage and the path written against it.
    pub stage: AstStageRef,
    /// `( FILE_FORMAT => …, PATTERN => … )` after the reference.
    pub options: Option<AstStageOptions>,
}

/// A table function's call read as a table
/// ([`AstTableSource::TableFunction`]).
#[derive(Debug, Clone)]
pub struct AstTableFunctionSource {
    /// How the call is written.
    pub form: AstTableFunctionForm,
    /// The call; `None` where what the parentheses of `TABLE( … )` hold is
    /// not read as an expression.
    pub call: Option<AstExpr>,
    /// The function as written: from `TABLE` through its `)`, from the
    /// `LATERAL` of a `LATERAL VIEW` through the call, else the call.
    pub span: Span,
    pub tail: AstTableFunctionTail,
}

/// How a table function's call is written as a table.
#[derive(Debug, Clone)]
pub enum AstTableFunctionForm {
    /// Inside `TABLE( … )` (Snowflake).
    Table,
    /// After the function's name, read by the object-name reader
    /// (`dbo.fn(1)`, `ML.PREDICT(…)`, `{{ s }}.fn(…)`): the name as read.
    Named(Box<AstObjectRef>),
    /// The call alone, read as an expression: a function the dialect reads
    /// as a table function (`UNNEST(…)`), one after `LATERAL`, a generator
    /// after a join's `LATERAL VIEW`, a pipe's `CALL`.
    Call,
    /// Databricks / Spark `LATERAL VIEW [OUTER] generator(…)` written as a
    /// FROM item after a comma.
    LateralView,
    /// T-SQL `::fn_name(…)`, the older spelling of a system table function
    /// (`FROM ::fn_helpcollations()`): the `::` and the name after it.
    DoubleColon {
        colons: Span,
        name: Box<AstObjectRef>,
    },
}

/// A PostgreSQL `ROWS FROM (…)` ([`AstTableSource::RowsFrom`]).
#[derive(Debug, Clone)]
pub struct AstRowsFromSource {
    pub rows_from: AstRowsFrom,
    pub tail: AstTableFunctionTail,
}

/// What a table function's call is read with, before its alias and after.
#[derive(Debug, Clone, Default)]
pub struct AstTableFunctionTail {
    /// T-SQL `OPENJSON(…) WITH (colName type [path] [AS JSON], …)`: the
    /// schema clause, from `WITH` through `)`.
    pub schema_span: Option<Span>,
    /// The columns the call declares, in order: those of a T-SQL
    /// `OPENJSON(…) WITH (a int '$.a', …)` schema, of a `JSON_TABLE(…,
    /// '$[*]' COLUMNS (a INT PATH '$.a', …))` clause, its nested `COLUMNS`
    /// lists' among them, or of a PostgreSQL column-definition list. `None`
    /// where the call declares none, or its list is written in a grammar
    /// not read.
    pub columns: Option<Vec<AstTableFunctionColumn>>,
    /// PostgreSQL `AS t (a int, b text)` after the call: the
    /// column-definition list, from `(` through `)`, whose columns are
    /// `columns`.
    pub column_definitions_span: Option<Span>,
    /// The `AS` of a column-definition list written after no alias
    /// (PostgreSQL `f(…) AS (a int, b text)`).
    pub definitions_as_span: Option<Span>,
    /// PostgreSQL `f(…) WITH ORDINALITY`: the function's rows numbered,
    /// the number a column after its own.
    pub with_ordinality_span: Option<Span>,
    /// BigQuery `UNNEST(…) WITH OFFSET [AS alias]`.
    pub with_offset: Option<AstWithOffset>,
}

/// One column a table-valued function call declares
/// ([`AstTableFunctionTail::columns`]): `a int '$.a'`, `a INT PATH
/// '$.a'`, `id FOR ORDINALITY`.
#[derive(Debug, Clone)]
pub struct AstTableFunctionColumn {
    pub name: AstIdentifier,
    /// What the column yields.
    pub kind: AstTableFunctionColumnKind,
    /// The whole definition, with what is written after the path
    /// (`AS JSON`, `NULL ON EMPTY`, `DEFAULT '0' ON ERROR`).
    pub span: Span,
}

/// What a declared table-function column yields. `path` is the JSON path
/// string the column reads, where one is written.
#[derive(Debug, Clone)]
pub enum AstTableFunctionColumnKind {
    /// The value its path finds, as `data_type`: T-SQL `a int '$.a'`,
    /// MySQL / PostgreSQL `a INT PATH '$.a'`.
    Value {
        data_type: AstDataType,
        path: Option<Span>,
    },
    /// The JSON text its path finds: T-SQL `b nvarchar(max) '$.b' AS
    /// JSON`, PostgreSQL `b jsonb FORMAT JSON PATH '$.b'`.
    Json {
        data_type: AstDataType,
        path: Option<Span>,
    },
    /// Whether its path finds a value: `e INT EXISTS PATH '$.e'`.
    Exists {
        data_type: AstDataType,
        path: Option<Span>,
    },
    /// The row's number: `id FOR ORDINALITY`.
    Ordinality,
}

/// MySQL table-ref partition selection: `tbl PARTITION (p0, p1)`.
#[derive(Debug, Clone)]
pub struct AstPartitionSelection {
    pub node_id: crate::ast::NodeId,
    /// Span of the PARTITION keyword.
    pub partition_kw_span: Span,
    pub lparen_span: Span,
    /// Partition / subpartition names (plain identifiers).
    pub partition_name_spans: Vec<Span>,
    pub rparen_span: Span,
    /// Whole clause: PARTITION through `)`.
    pub span: Span,
}

/// One MySQL index hint: `USE INDEX FOR ORDER BY (idx_a, idx_b)`.
#[derive(Debug, Clone)]
pub struct AstIndexHint {
    pub node_id: crate::ast::NodeId,
    pub kind: AstIndexHintKind,
    /// Span of USE / FORCE / IGNORE.
    pub kind_span: Span,
    /// Span of INDEX / KEY.
    pub index_kw_span: Span,
    /// Optional hint scope; span covers `FOR JOIN` / `FOR ORDER BY` /
    /// `FOR GROUP BY`.
    pub scope: Option<(AstIndexHintScope, Span)>,
    pub lparen_span: Span,
    /// Index names; `PRIMARY` (a keyword) is legal here. Empty list is
    /// legal for `USE INDEX ()` (means "use no indexes").
    pub index_name_spans: Vec<Span>,
    pub rparen_span: Span,
    /// Whole hint: kind keyword through `)`.
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstIndexHintKind {
    Use,
    Force,
    Ignore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstIndexHintScope {
    Join,
    OrderBy,
    GroupBy,
}

#[derive(Debug, Clone)]
pub enum AstJoinKind {
    Inner,
    LeftOuter,
    RightOuter,
    FullOuter,
    Cross,
    Asof, // ASOF JOIN - special join with MATCH_CONDITION requirement
    NaturalInner,
    NaturalLeftOuter,
    NaturalRightOuter,
    NaturalFullOuter,
    /// `LEFT SEMI JOIN` / `SEMI JOIN` (Databricks): the left side's rows
    /// that have a match, the left side's columns only.
    LeftSemi,
    /// `LEFT ANTI JOIN` / `ANTI JOIN` (Databricks): the left side's rows
    /// that have no match, the left side's columns only.
    LeftAnti,
}

impl AstJoinKind {
    /// Whether the join is written with its type and a condition of its own:
    /// it takes T-SQL's hint before `JOIN`, and joins written before its `ON`
    /// are its right side's (`a JOIN b JOIN c ON … ON …`).
    pub(crate) fn takes_a_hint_and_a_condition(&self) -> bool {
        match self {
            Self::Inner | Self::LeftOuter | Self::RightOuter | Self::FullOuter => true,
            // Joined on no condition, or on the columns of one name.
            Self::Cross
            | Self::NaturalInner
            | Self::NaturalLeftOuter
            | Self::NaturalRightOuter
            | Self::NaturalFullOuter => false,
            // Snowflake's and Databricks' own: neither has a hint, and
            // neither documents an `ON` left for after the joins that follow.
            Self::Asof | Self::LeftSemi | Self::LeftAnti => false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum AstJoinConstraint {
    On(Box<AstExpr>),
    Using(AstJoinUsing),
    None,
}

/// An aggregate's `HAVING { MAX | MIN } <expr>`: the aggregate reads only
/// the rows whose `<expr>` is the group's largest (smallest).
#[derive(Debug, Clone)]
pub struct AstHavingExtreme {
    pub max: bool,
    pub expr: Box<AstExpr>,
    pub span: Span,
}

/// BigQuery `LIMIT n` inside an aggregate call: at most `n` of its input
/// rows. `span` covers `LIMIT` and the value.
#[derive(Debug, Clone)]
pub struct AstCallLimit {
    pub value: AstExpr,
    pub span: Span,
}

/// A Databricks nearest-neighbour join's `{ APPROX | EXACT } NEAREST …`.
#[derive(Debug, Clone)]
pub struct AstJoinNearest {
    pub exact: bool,
    /// How many right rows each left row is joined with; one where none is
    /// written.
    pub count: Option<Box<AstExpr>>,
    /// `BY SIMILARITY`: the largest values are nearest; `BY DISTANCE`: the
    /// smallest.
    pub similarity: bool,
    pub expr: Box<AstExpr>,
    pub span: Span,
}

/// A directed join's `{ FIRST | LAST } ( <alias> )`.
#[derive(Debug, Clone)]
pub struct AstJoinReadOrder {
    /// `FIRST`: the side named is read first; `LAST`: the other side is.
    pub first: bool,
    pub alias: AstIdentifier,
    /// From `FIRST` / `LAST` through `)`.
    pub span: Span,
}

/// A join's `USING (c1, c2, …)`.
#[derive(Debug, Clone)]
pub struct AstJoinUsing {
    /// The `USING` keyword.
    pub using_span: Span,
    pub lparen_span: Span,
    /// The column names, in order.
    pub columns: Vec<AstIdentifier>,
    pub rparen_span: Span,
    /// PostgreSQL `AS <alias>` after the list: a table name for the
    /// columns the join merges.
    pub alias: Option<AstJoinUsingAlias>,
}

/// The `AS <alias>` of a join's `USING (…)`.
#[derive(Debug, Clone)]
pub struct AstJoinUsingAlias {
    pub as_span: Span,
    pub name: AstIdentifier,
}

/// MATCH_CONDITION clause for ASOF JOIN
/// Syntax: MATCH_CONDITION ( left_expr >= right_expr )
#[derive(Debug, Clone)]
pub struct AstMatchCondition {
    pub node_id: crate::ast::NodeId,
    pub condition: AstExpr, // The comparison expression (e.g., t1.ts >= t2.ts)
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstJoin {
    pub node_id: crate::ast::NodeId,
    pub kind: AstJoinKind,
    /// Span of APPLY keyword for T-SQL APPLY joins; None for regular JOIN.
    pub apply_keyword_span: Option<Span>,
    /// Span of DIRECTED keyword when present.
    pub directed_keyword_span: Option<Span>,
    /// Span of LATERAL keyword when present.
    pub lateral_keyword_span: Option<Span>,
    /// Databricks / Spark `LATERAL VIEW [OUTER]` written after a FROM item:
    /// the span of `VIEW [OUTER]`. Such a join has no `JOIN` keyword.
    pub lateral_view_span: Option<Span>,
    /// Span of ASOF keyword when present.
    pub asof_keyword_span: Option<Span>,
    /// Span of MySQL's `STRAIGHT_JOIN`, written in place of `JOIN`: an
    /// inner join the optimizer reads in the written order.
    pub straight_join_span: Option<Span>,
    /// T-SQL join hint written before `JOIN` (`INNER HASH JOIN`): how the
    /// server runs the join, not which rows it yields.
    pub join_hint: Option<AstJoinHint>,
    pub match_condition: Option<Box<AstMatchCondition>>, // Required for ASOF JOIN
    pub prefix_inline_fragments: Vec<JinjaInlineFragment>,
    pub right: Box<AstTableRef>, // Boxed to reduce stack usage (was 2696 bytes inline)
    pub constraint: AstJoinConstraint,
    /// Databricks `{ APPROX | EXACT } NEAREST [ <count> ] BY { DISTANCE |
    /// SIMILARITY } <expr>`: each left row joined with the right rows nearest it.
    pub nearest: Option<Box<AstJoinNearest>>,
    /// Snowflake `{ FIRST | LAST } ( <alias> )` after a directed join's
    /// condition: the side the join reads first.
    pub read_order: Option<AstJoinReadOrder>,
    pub suffix_inline_fragments: Vec<JinjaInlineFragment>,
    pub span: Span,
}

/// A Databricks watermark on a streamed source: rows whose `expr` value is
/// older than the latest seen less `delay` are late, and dropped from
/// stateful operations.
/// Snowflake `RESAMPLE ( USING <column> INCREMENT BY <constant> [PARTITION BY
/// <columns>] [METADATA_COLUMNS …] )`: a row for each step of `<column>` the
/// table has none for, its other columns filled.
#[derive(Debug, Clone)]
pub struct AstResample {
    /// The time-series column the rows are spaced along.
    pub using: AstIdentifier,
    /// The step between rows.
    pub increment: Box<AstExpr>,
    pub partition_by: Vec<AstExpr>,
    /// From `RESAMPLE` through its `)`.
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AstWatermark {
    pub span: Span,
    /// The event-time value: a column, or an expression named by `alias`.
    pub expr: AstExpr,
    pub alias: Option<AstIdentifier>,
    /// The interval after `DELAY OF`.
    pub delay: AstExpr,
}

/// A T-SQL join hint as written: the word and what it asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstJoinHint {
    pub kind: AstJoinHintKind,
    pub span: Span,
}

/// How a T-SQL join hint asks the server to run a join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstJoinHintKind {
    /// `LOOP`: a nested-loops join.
    Loop,
    /// `HASH`: a hash join.
    Hash,
    /// `MERGE`: a merge join.
    Merge,
    /// `REMOTE`: the join run on the right table's server.
    Remote,
}

/// T-SQL `OPTION (hint, …)` query hints, the clause kept as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstQueryOptions {
    /// `OPTION ( … )`.
    pub span: Span,
    /// Each hint of the list, in source order.
    pub hints: Vec<AstQueryHint>,
}

/// One hint of a T-SQL `OPTION (…)` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstQueryHint {
    pub kind: AstQueryHintKind,
    /// The hint's leading words (`MAXDOP`, `OPTIMIZE FOR UNKNOWN`, `HASH
    /// JOIN`).
    pub name: Span,
    /// A number written right after the words (`MAXDOP 1`).
    pub value: Option<Span>,
    pub span: Span,
}

/// Databricks `DISTRIBUTE BY | SORT BY | CLUSTER BY <items>`: how a query's
/// rows are spread over partitions and sorted in each.
#[derive(Debug, Clone)]
pub struct AstPartitionClause {
    pub kind: AstPartitionKind,
    /// The keys; a `SORT BY` key may write a direction.
    pub items: Vec<AstOrderItem>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstPartitionKind {
    /// `DISTRIBUTE BY`: rows of one key value go to one partition.
    Distribute,
    /// `SORT BY`: rows are sorted within each partition.
    Sort,
    /// `CLUSTER BY`: `DISTRIBUTE BY` and `SORT BY` the same keys.
    Cluster,
}

/// T-SQL `FOR JSON | XML | BROWSE`: the form the result is returned in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AstResultFormat {
    pub kind: AstResultFormatKind,
    /// `RAW | AUTO | EXPLICIT | PATH`, where written.
    pub mode: Option<AstResultMode>,
    /// From `FOR` through the clause's last option.
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstResultFormatKind {
    Json,
    Xml,
    Browse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstResultMode {
    Raw,
    Auto,
    Explicit,
    Path,
}

/// What a T-SQL query hint asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstQueryHintKind {
    /// `{ LOOP | MERGE | HASH } JOIN`: how every join of the query is run.
    Join(AstJoinHintKind),
    /// Any other hint (`MAXDOP 1`, `RECOMPILE`, `FORCE ORDER`, …), kept as
    /// written in its span.
    Other,
}

#[derive(Debug, Clone)]
pub struct AstGroupBy {
    pub node_id: crate::ast::NodeId,
    pub variant: AstGroupByVariant,
    /// Syntax node containing GROUP and BY keyword tokens (None if CST not available)
    pub syntax_id: Option<crate::syntax::SyntaxGroupById>,
    /// Trailing `WITH ROLLUP` / `WITH CUBE` modifier (MySQL / legacy T-SQL).
    pub with_modifier: Option<AstGroupByWithModifier>,
    /// Span of the trailing `WITH ...` modifier, when present.
    pub with_modifier_span: Option<Span>,
    /// `ALL` / `DISTINCT` written before the grouping elements.
    pub quantifier: Option<AstGroupByQuantifier>,
    pub prefix_inline_fragments: Vec<JinjaInlineFragment>,
    pub suffix_inline_fragments: Vec<JinjaInlineFragment>,
    pub span: Span,
}

/// `ALL` / `DISTINCT` after `GROUP BY` and before its elements: PostgreSQL's
/// keeping or dropping of duplicate grouping sets, T-SQL's every group.
#[derive(Debug, Clone, Copy)]
pub struct AstGroupByQuantifier {
    pub kind: AstGroupByQuantifierKind,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstGroupByQuantifierKind {
    All,
    Distinct,
}

/// Trailing GROUP BY modifier: `WITH ROLLUP` (MySQL) / `WITH CUBE` (legacy T-SQL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstGroupByWithModifier {
    Rollup,
    Cube,
}

#[derive(Debug, Clone)]
pub enum AstGroupByVariant {
    /// Standard GROUP BY with a list of ordinary grouping expressions
    /// (`GROUP BY a, b, expr`). Used iff the clause contains no
    /// CUBE / ROLLUP / GROUPING SETS operator.
    Standard(Vec<AstGroupItem>),
    /// GROUP BY ALL - groups by all non-aggregate SELECT items
    All,
    /// A comma-separated list of grouping elements where at least one is a
    /// CUBE / ROLLUP / GROUPING SETS operator, possibly mixed with ordinary
    /// expressions: `GROUP BY a, ROLLUP(b, c), CUBE(d)`. A single grouping
    /// operator on its own (`GROUP BY CUBE(a)`) is also represented here as a
    /// one-element list.
    Elements(Vec<AstGroupElement>),
    /// Jinja expression generates the entire GROUP BY clause
    /// e.g., {{ dbt_utils.group_by(n=13) }}
    JinjaPlaceholder(Span),
}

/// One element of a `GROUP BY` grouping-element list
/// (`AstGroupByVariant::Elements`).
#[derive(Debug, Clone)]
pub struct AstGroupElement {
    pub node_id: crate::ast::NodeId,
    pub kind: AstGroupElementKind,
    /// Span covering the whole element, including any `CUBE(...)` parentheses.
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum AstGroupElementKind {
    /// An ordinary grouping expression (column, expression, or positional ref).
    Expr(AstGroupItem),
    /// CUBE(...) - all combinations of the listed items; `parens` is the
    /// list's `( … )`.
    Cube {
        items: Vec<AstGroupItem>,
        parens: Span,
    },
    /// ROLLUP(...) - hierarchical (prefix) grouping sets; `parens` is the
    /// list's `( … )`.
    Rollup {
        items: Vec<AstGroupItem>,
        parens: Span,
    },
    /// GROUPING SETS(...) - explicit list of grouping sets; `parens` is the
    /// list's `( … )`.
    GroupingSets {
        sets: Vec<AstGroupingSet>,
        parens: Span,
    },
    /// `()` - the empty grouping set: one group of every row.
    EmptySet,
}

impl AstGroupElementKind {
    /// Whether it groups by more than one set of columns, or by none.
    pub(crate) fn is_grouping_operator(&self) -> bool {
        match self {
            Self::Expr(_) => false,
            Self::Cube { .. }
            | Self::Rollup { .. }
            | Self::GroupingSets { .. }
            | Self::EmptySet => true,
        }
    }
}

/// One set of a `GROUPING SETS (…)` list.
#[derive(Debug, Clone)]
pub struct AstGroupingSet {
    pub items: Vec<AstGroupItem>,
    /// The set's `( … )`; `None` for one item written without them.
    pub parens: Option<Span>,
}

#[derive(Debug, Clone)]
pub struct AstGroupItem {
    pub node_id: crate::ast::NodeId,
    pub expr: AstExpr,
}

#[derive(Debug, Clone)]
pub struct AstOrderBy {
    pub node_id: crate::ast::NodeId,
    pub items: Vec<Box<AstOrderItem>>, // Boxed: was 408 bytes each
    /// `ORDER BY ALL`: the query's own columns, in order, are the keys.
    /// `items` is then empty.
    pub all: Option<AstOrderByAll>,
    pub prefix_inline_fragments: Vec<JinjaInlineFragment>,
    pub suffix_inline_fragments: Vec<JinjaInlineFragment>,
    pub span: Span,
}

/// `ALL [ASC | DESC] [NULLS {FIRST | LAST}]` of an `ORDER BY ALL`.
#[derive(Debug, Clone, Copy)]
pub struct AstOrderByAll {
    /// From `ALL` through its direction and nulls ordering.
    pub span: Span,
    pub asc: Option<bool>,
    pub nulls_first: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct AstOrderItem {
    pub node_id: crate::ast::NodeId,
    pub expr: AstExpr,
    pub asc: Option<bool>, // None = no explicit direction
    /// Syntax node containing ASC/DESC and NULLS FIRST/LAST keyword tokens (None if direction is implicit)
    pub syntax_id: Option<crate::syntax::SyntaxOrderItemId>,
    pub nulls_first: Option<bool>, // None = default, Some(true)=FIRST, Some(false)=LAST
    /// PostgreSQL `USING <operator>`, where written: from `USING` through
    /// the operator. `asc` holds the direction of `USING <` and `USING >`.
    pub using: Option<Span>,
    pub span: Span,
}

/// A BigQuery `SELECT`'s privacy clause.
#[derive(Debug, Clone)]
pub struct AstSelectPrivacy {
    pub kind: AstSelectPrivacyKind,
    /// Each `key = value` of its `OPTIONS ( … )`, in order (`epsilon = 1.0`,
    /// `privacy_unit_column = customer_id`, `threshold = 50`).
    pub options: Vec<AstPrivacyOption>,
    /// From `WITH` through the options' `)`.
    pub span: Span,
}

/// One optimizer hint: its name and its arguments, each as written.
#[derive(Debug, Clone)]
pub struct AstOptimizerHint {
    pub name: Span,
    /// Each argument between its parentheses, split at the commas.
    pub arguments: Vec<Span>,
    /// From the name to its `)`.
    pub span: Span,
}

/// One privacy parameter: `key = value`.
#[derive(Debug, Clone)]
pub struct AstPrivacyOption {
    pub key: Span,
    pub value: AstExpr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstSelectPrivacyKind {
    /// `WITH DIFFERENTIAL_PRIVACY`: noise added to each aggregate.
    DifferentialPrivacy,
    /// `WITH AGGREGATION_THRESHOLD`: groups of fewer privacy units dropped.
    AggregationThreshold,
}

/// How a cursor declaration ([`AstStmt::DeclareCursor`]) names its cursor.
#[derive(Debug, Clone, Copy)]
pub enum AstCursorBinding {
    /// `DECLARE name … CURSOR …`: the cursor takes the name.
    Declared {
        /// The DECLARE keyword.
        declare_span: Span,
        declare_token: Option<crate::cst::TokenId>,
    },
    /// T-SQL `SET @variable = CURSOR …`: the cursor variable holds the
    /// cursor.
    Assigned {
        /// The SET keyword.
        set_span: Span,
        set_token: Option<crate::cst::TokenId>,
        /// The `=`.
        eq_token: Option<crate::cst::TokenId>,
    },
}

impl AstCursorBinding {
    /// The statement's first keyword: DECLARE, or SET.
    pub fn keyword_span(&self) -> Span {
        match self {
            AstCursorBinding::Declared { declare_span, .. } => *declare_span,
            AstCursorBinding::Assigned { set_span, .. } => *set_span,
        }
    }
}

/// An option of a cursor declaration: ISO's and PostgreSQL's before
/// `CURSOR`, T-SQL's and PostgreSQL's holdability after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstCursorOptionKind {
    /// `INSENSITIVE`
    Insensitive,
    /// `ASENSITIVE` (PostgreSQL)
    Asensitive,
    /// `BINARY` (PostgreSQL)
    Binary,
    /// `SCROLL`
    Scroll,
    /// `NO SCROLL` (PostgreSQL)
    NoScroll,
    /// `LOCAL`
    Local,
    /// `GLOBAL`
    Global,
    /// `FORWARD_ONLY`
    ForwardOnly,
    /// `STATIC`
    Static,
    /// `KEYSET`
    Keyset,
    /// `DYNAMIC`
    Dynamic,
    /// `FAST_FORWARD`
    FastForward,
    /// `READ_ONLY`
    ReadOnly,
    /// `SCROLL_LOCKS`
    ScrollLocks,
    /// `OPTIMISTIC`
    Optimistic,
    /// `TYPE_WARNING`
    TypeWarning,
    /// `WITH HOLD` (PostgreSQL)
    WithHold,
    /// `WITHOUT HOLD` (PostgreSQL)
    WithoutHold,
}

/// One option of a cursor declaration, as written.
#[derive(Debug, Clone, Copy)]
pub struct AstCursorOption {
    pub kind: AstCursorOptionKind,
    /// Its words.
    pub span: Span,
}

/// The clause after a cursor's query that says what a positioned `UPDATE`
/// or `DELETE` through the cursor may change.
#[derive(Debug, Clone)]
pub enum AstCursorUpdatability {
    /// `FOR READ ONLY` (T-SQL also `FOR READ_ONLY`): nothing.
    ReadOnly { span: Span },
    /// `FOR UPDATE [OF column, …]`: the columns listed, or every column
    /// where none is.
    Update {
        span: Span,
        columns: Vec<AstIdentifier>,
    },
}

impl AstCursorUpdatability {
    /// The whole clause.
    pub fn span(&self) -> Span {
        match self {
            AstCursorUpdatability::ReadOnly { span }
            | AstCursorUpdatability::Update { span, .. } => *span,
        }
    }
}

/// FOR UPDATE/SHARE locking clause for SELECT statements.
/// Snowflake: FOR UPDATE [ NOWAIT | WAIT <wait_time> ]
/// PostgreSQL: FOR { UPDATE | NO KEY UPDATE | SHARE | KEY SHARE }
///             [ OF table_name [, ...] ] [ NOWAIT | SKIP LOCKED ]
#[derive(Debug, Clone)]
pub struct AstForUpdate {
    pub node_id: crate::ast::NodeId,
    /// Span covering "FOR UPDATE" / "FOR SHARE" / "FOR NO KEY UPDATE" / "FOR KEY SHARE" keywords
    pub for_update_span: Span,
    /// Lock strength (default: Update for backward compatibility)
    pub lock_strength: LockStrength,
    /// Optional OF table_name [, ...] clause (PostgreSQL)
    pub of_tables: Vec<Span>,
    /// Span covering the OF keyword, if present
    pub of_keyword_span: Option<Span>,
    /// Wait policy (None = default behavior)
    pub wait_policy: Option<ForUpdateWaitPolicy>,
    /// Span covering the entire FOR ... clause
    pub span: Span,
}

impl crate::ast::AstStmt {
    /// The table a query makes of its rows, `SELECT … INTO t`: of a set
    /// operation, the one its first branch writes.
    pub fn into_new_table(&self) -> Option<&crate::ast::AstSelectIntoNewTable> {
        let crate::ast::AstStmt::Query(query) = self else {
            return None;
        };
        match query.into_target()? {
            crate::ast::AstSelectIntoTarget::NewTable(into) => Some(into),
            crate::ast::AstSelectIntoTarget::ScriptingVars { .. }
            | crate::ast::AstSelectIntoTarget::OutFile(_) => None,
        }
    }
}
