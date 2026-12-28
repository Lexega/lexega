// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Set operation parsing (UNION, INTERSECT, EXCEPT, MINUS).
//!
//! Handles compound SELECT statements with set operators:
//! - `SELECT ... UNION [ALL] SELECT ...`
//! - `SELECT ... INTERSECT SELECT ...`
//! - `SELECT ... EXCEPT SELECT ...`
//! - `SELECT ... MINUS SELECT ...` (Snowflake alias for EXCEPT)
//!
//! Reference: <https://docs.snowflake.com/en/sql-reference/operators-query>

use crate::ast::*;
use crate::lexer::{Keyword, TokenKind};
use crate::parser::core::Parser;
use crate::parser::cte::try_parse_with_clause;

/// Whether a query starts at token `i`: `SELECT`, `WITH`, `VALUES`, the
/// dialect's `TABLE t`, or a `(` before one (`((SELECT a) UNION …)`).
pub(crate) fn query_starts_at(p: &Parser<'_>, mut i: usize) -> bool {
    use crate::lexer::Punctuation;
    while p
        .tokens
        .get(i)
        .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
    {
        i += 1;
    }
    p.tokens.get(i).is_some_and(|t| {
        matches!(
            t.kind,
            TokenKind::Keyword(Keyword::Select | Keyword::With | Keyword::Values)
        ) || (matches!(t.kind, TokenKind::Keyword(Keyword::Table))
            && p.dialect.supports_table_query_statement())
            // A pipe query written from its FROM list.
            || (matches!(t.kind, TokenKind::Keyword(Keyword::From))
                && p.dialect.supports_pipe_syntax())
    })
}

/// The query at the current token, with any parentheses it is written in.
/// `None`, consuming nothing, where no query starts there, it does not
/// parse, or another statement is led by its `WITH`. Only a query is
/// parsed, so any other statement there is parsed once, by what reads it
/// next.
pub(crate) fn try_take_query(p: &mut Parser<'_>) -> Option<AstStmt> {
    if !query_starts_at(p, p.idx) {
        return None;
    }
    p.try_read(|p| {
        p.parse_statement()
            .ok()
            .filter(|stmt| stmt.as_query().is_some())
    })
}

/// The query at the current token, just inside a `(`, read up to the `)`
/// that closes it, which is left to read. `None`, with the tokens it read
/// given back and its recovery errors dropped, where no query starts here
/// ([`query_starts_at`]) or the parentheses hold more than the query
/// (`((SELECT 1) + 2)`, `x IN ((SELECT 1), 2)`, MySQL `(VALUES(c) + 1)`).
pub(crate) fn parenthesised_query(
    p: &mut Parser<'_>,
) -> crate::error::ParseResult<Option<AstStmt>> {
    if !query_starts_at(p, p.idx) {
        return Ok(None);
    }
    let (from, errors) = (p.idx, p.recovery_errors.len());
    match try_parse_set_or_select_stmt(p) {
        Ok(query)
            if p.peek().is_some_and(|t| {
                matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                )
            }) =>
        {
            Ok(Some(query))
        }
        Err(e) if e.kind.is_resource_exhaustion() => Err(e),
        Ok(_) | Err(_) => {
            p.idx = from;
            p.recovery_errors.truncate(errors);
            Ok(None)
        }
    }
}

/// The subquery of `x IN ( … )` at the current token, just inside the `(`,
/// read up to the `)`, which is left to read: read whole where `SELECT` or
/// `VALUES` follows the `(`, else where [`parenthesised_query`] reads one.
/// `None`, nothing read, where the parentheses hold a list.
pub(crate) fn in_subquery(p: &mut Parser<'_>) -> crate::error::ParseResult<Option<AstStmt>> {
    let (values, select) = p.peek().map_or((false, false), |t| {
        (
            matches!(t.kind, TokenKind::Keyword(Keyword::Values)),
            matches!(t.kind, TokenKind::Keyword(Keyword::Select)),
        )
    });
    if values {
        read_query(p).map(|query| Some(AstStmt::Query(query)))
    } else if select {
        try_parse_set_or_select_stmt(p).map(Some)
    } else {
        parenthesised_query(p)
    }
}

/// Parse a single operand for a set operation with Result-based error handling.
/// This can be:
/// - A plain SELECT statement
/// - A parenthesized set operation: (SELECT ... UNION SELECT ...)
///
/// Per Snowflake grammar: [ ( ] <query> [ ) ]
pub(crate) fn try_parse_set_operand(p: &mut Parser<'_>) -> crate::error::ParseResult<AstQuery> {
    use crate::error::ParseError;
    let _depth = p.track_depth("set_operand")?;

    // Check for leading parenthesis
    if let Some(tok) = p.peek() {
        if matches!(
            tok.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
        ) {
            // Capture opening paren token ID
            let lparen_start = tok.span.start;
            let lparen_token_id = p.current_token_id();

            // Consume the opening paren
            let _ = p.advance();

            // Recursively parse the parenthesized statement (which could itself be a set operation)
            let mut inner = read_query(p)?;

            // Consume the closing paren
            let closing = p.peek().ok_or_else(|| {
                ParseError::new(
                    p.current_span(),
                    crate::error::ParseErrorKind::InvalidSyntax {
                        message: "Expected ')' to close parenthesized query".to_string(),
                    },
                )
            })?;
            if !matches!(
                closing.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            ) {
                return Err(ParseError::unexpected_token(
                    closing.span,
                    vec![")".to_string()],
                    Parser::token_description(closing, p.source),
                ));
            }

            let rparen_end = closing.span.end;
            let _ = p.advance(); // Consume rparen first
            let rparen_token_id = p.last_token_id(); // Then get its token ID

            // Create syntax node for the parentheses
            let paren_span = crate::lexer::Span {
                start: lparen_start,
                end: rparen_end,
            };

            let select_span = inner.span();
            // Parentheses already around the query (`((SELECT 1))`) are
            // written inside these.
            let parens = inner.parens_mut();
            let syntax_subquery = crate::syntax::SyntaxSubquery {
                l_paren: lparen_token_id,
                select_span,
                r_paren: rparen_token_id,
                span: paren_span,
                inner: *parens.syntax_id,
            };
            *parens.syntax_id = Some(p.syntax_arena.alloc_subquery(syntax_subquery));
            *parens.span = Some(paren_span);

            return Ok(inner);
        }
    }

    // Check for VALUES keyword — parse as standalone values query operand.
    // IMPORTANT: Delegate to a separate #[inline(never)] function so that its locals
    // don't bloat try_parse_set_operand's stack frame. This function is called recursively
    // per nesting level in deeply nested subqueries (e.g., 40-deep CTEs), so every byte
    // in its stack frame is multiplied by the nesting depth.
    if let Some(tok) = p.peek() {
        if matches!(tok.kind, TokenKind::Keyword(Keyword::Values)) {
            return parse_values_operand(p);
        }
    }

    // `TABLE tbl [ORDER BY ...] [LIMIT ...]` (MySQL, PostgreSQL) — sugar for
    // `SELECT * FROM tbl ...`. Recognized here so it composes as a set-op
    // operand and (via the leading-paren branch above) as a subquery.
    if let Some(tok) = p.peek() {
        if matches!(tok.kind, TokenKind::Keyword(Keyword::Table))
            && p.dialect.supports_table_query_statement()
        {
            return parse_table_query_operand(p);
        }
    }

    // No parenthesis and not VALUES, parse a plain SELECT
    Ok(AstQuery::Select(p.try_parse_select_in_mode_boxed()?))
}

/// Parse a `TABLE tbl [ORDER BY col] [LIMIT n [OFFSET m]]` statement
/// into the equivalent `AstSelect` (synthetic `*` projection over the single
/// table), tagged with `table_syntax_span`. Returning an `AstQuery::Select`
/// means everything that understands a SELECT applies unchanged, and every
/// query context (set-op, subquery, INSERT source, CTAS body) composes with
/// no extra plumbing.
#[inline(never)]
fn parse_table_query_operand(p: &mut Parser<'_>) -> crate::error::ParseResult<AstQuery> {
    use crate::error::{ParseError, ParseErrorKind, ParseResultExt};

    let table_tok = p
        .advance()
        .ok_or_eof(p.current_span(), vec!["TABLE".to_string()])?;
    let table_kw_span = table_tok.span;
    let start = table_kw_span.start;

    let table = p.parse_table_factor(table_kw_span)?.ok_or_else(|| {
        ParseError::new(
            p.current_span(),
            ParseErrorKind::InvalidStatement {
                message: "TABLE statement requires a table name".to_string(),
            },
        )
    })?;
    let table_span = table.span;

    // Optional ORDER BY ... and LIMIT n [OFFSET m] tail (reused SELECT parsers).
    let order_by = p.parse_select_order_by()?;
    let limit_offset = p.parse_select_limit_offset()?;

    // Never emitted: the TABLE form is re-emitted verbatim by the formatter.
    let (star, from) = star_over_table(p, table);

    let mut end = table_span.end;
    if let Some(ob) = &order_by {
        end = end.max(ob.span.end);
    }
    if let Some(le) = &limit_offset.limit_expr {
        end = end.max(le.span().end);
    }
    if let Some(oe) = &limit_offset.offset_expr {
        end = end.max(oe.span().end);
    }
    let span = crate::lexer::Span { start, end };

    let mut select = crate::parser::sql_stmt::build_select(
        p.id_gen.next(),
        span,
        table_kw_span, // select_span
        None,          // select_as_qualifier
        None,          // set_quantifier
        None,          // set_quantifier_span
        None,          // top
        star,
        from,
        Vec::new(), // statement_fragments
        None,       // where_clause
        None,       // group_by
        None,       // having
        None,       // connect_by
        order_by,
        None, // qualify
        None, // into_target
        limit_offset.limit_expr.map(Box::new),
        limit_offset.offset_expr.map(Box::new),
        limit_offset.limit_keyword_span,
        limit_offset.fetch_clause_span,
        limit_offset.offset_keyword_span,
        None, // for_update
        None, // window_clause
    );
    select.table_syntax_span = Some(table_kw_span);
    select.limit_offset_comma_span = limit_offset.limit_comma_span;
    select.limit_all_span = limit_offset.limit_all_span;
    select.fetch_with_ties_span = limit_offset.fetch_with_ties_span;
    Ok(AstQuery::Select(Box::new(select)))
}

/// The select list and FROM of `SELECT * FROM table`: a `*` over the one
/// table, its spans the table's. Consumers read it as `SELECT *`.
pub(crate) fn star_over_table(
    p: &mut Parser<'_>,
    table: Box<AstTableRef>,
) -> (AstProjection, Vec<FromItem>) {
    let table_span = table.span;
    let star = AstProjection {
        node_id: p.id_gen.next(),
        kind: AstProjectionKind::Star(Box::new(AstStarProjection {
            node_id: p.id_gen.next(),
            star_span: table_span,
            qualifier: None,
            ilike: None,
            exclude: None,
            replace: None,
            rename: None,
        })),
        exclude: None,
        span: table_span,
    };
    let from = vec![FromItem {
        node_id: p.id_gen.next(),
        kind: FromItemKind::TableRef(table),
    }];
    (star, from)
}

/// Parse a VALUES query as a set operand.
///
/// Extracted from `try_parse_set_operand` with `#[inline(never)]` to prevent its locals
/// (values, order_by, limit_offset, span_end, vq) from bloating the caller's stack frame.
/// `try_parse_set_operand` is called recursively per nesting level in deeply nested
/// subqueries, so its frame size is critical — every extra byte is multiplied by depth.
#[inline(never)]
fn parse_values_operand(p: &mut Parser<'_>) -> crate::error::ParseResult<AstQuery> {
    use crate::error::ParseError;

    let values = p.parse_values().ok_or_else(|| {
        ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidStatement {
                message: "Expected VALUES clause with at least one row".to_string(),
            },
        )
    })?;

    let order_by = if let Some(t) = p.peek() {
        if matches!(t.kind, TokenKind::Keyword(Keyword::Order)) {
            p.parse_select_order_by()?
        } else {
            None
        }
    } else {
        None
    };

    let limit_offset = p.parse_select_limit_offset()?;

    let mut span_end = values.span.end;
    if let Some(ref ob) = order_by {
        span_end = ob.span.end;
    }
    if let Some(ref off_kw) = limit_offset.offset_keyword_span {
        span_end = span_end.max(off_kw.end);
    }
    if let Some(ref off) = limit_offset.offset_expr {
        span_end = span_end.max(off.span().end);
    }
    if let Some(ref lim) = limit_offset.limit_expr {
        span_end = span_end.max(lim.span().end);
    }
    if let Some(ref fetch) = limit_offset.fetch_clause_span {
        span_end = span_end.max(fetch.end);
    }

    let vq = crate::ast::AstValuesQuery {
        node_id: p.id_gen.next(),
        with_clause: None,
        span: crate::lexer::Span {
            start: values.span.start,
            end: span_end,
        },
        values,
        order_by: order_by.map(Box::new),
        limit: limit_offset.limit_expr.map(Box::new),
        offset: limit_offset.offset_expr.map(Box::new),
        limit_keyword_span: limit_offset.limit_keyword_span,
        fetch_clause_span: limit_offset.fetch_clause_span,
        fetch_with_ties_span: limit_offset.fetch_with_ties_span,
        offset_keyword_span: limit_offset.offset_keyword_span,
        limit_all_span: limit_offset.limit_all_span,
        paren_syntax_id: None,
        paren_span: None,
        outer_tail: None,
    };

    Ok(AstQuery::Values(Box::new(vq)))
}

/// A query, or the write a `WITH` leads (`WITH … DELETE …`).
pub(crate) fn try_parse_set_or_select_stmt(
    p: &mut Parser<'_>,
) -> crate::error::ParseResult<AstStmt> {
    if !p.at_keyword(Keyword::With) {
        return read_query(p).map(AstStmt::Query);
    }
    let with = try_parse_with_clause(p)?;
    match write_led_by(p, with)? {
        Ok(write) => Ok(write),
        Err(with) => query_led_by(p, with).map(AstStmt::Query),
    }
}

/// The write at the current token with `with`, written before it; `with`
/// back where no write starts here.
#[inline(never)]
fn write_led_by(
    p: &mut Parser<'_>,
    with: AstWithClause,
) -> crate::error::ParseResult<Result<AstStmt, AstWithClause>> {
    use super::sql_stmt;

    let start = with.span.start;
    let Some(kind) = p.peek_non_trivia().map(|tok| tok.kind.clone()) else {
        return Ok(Err(with));
    };
    let mut write = match kind {
        TokenKind::Keyword(Keyword::Insert) => sql_stmt::try_parse_insert_stmt_with_parser(p)?,
        TokenKind::Keyword(Keyword::Update) => sql_stmt::try_parse_update_dml(p)?,
        TokenKind::Keyword(Keyword::Delete) => sql_stmt::try_parse_delete_stmt_with_parser(p)?,
        TokenKind::Keyword(Keyword::Merge) => sql_stmt::try_parse_merge_stmt_with_parser(p)?,
        _ => return Ok(Err(with)),
    };
    let (slot, span) = match &mut write {
        AstStmt::Insert(s) => (&mut s.with_clause, &mut s.span),
        AstStmt::Update(s) => (&mut s.with_clause, &mut s.span),
        AstStmt::Delete(s) => (&mut s.with_clause, &mut s.span),
        AstStmt::Merge(s) => (&mut s.with_clause, &mut s.span),
        // `INSERT ALL`, `INSERT … SELECT` read as another statement: none
        // takes a `WITH` before it.
        other => {
            return Err(crate::error::ParseError::new(
                other.span(),
                crate::error::ParseErrorKind::InvalidStatement {
                    message: "This statement takes no WITH before it".to_string(),
                },
            ))
        }
    };
    *slot = Some(with);
    span.start = start;
    Ok(Ok(write))
}

/// The query at the current token, with its own `WITH`, its set operations
/// and the pipe operators after it.
pub(crate) fn read_query(p: &mut Parser<'_>) -> crate::error::ParseResult<AstQuery> {
    if p.at_keyword(Keyword::With) {
        let with = try_parse_with_clause(p)?;
        return query_led_by(p, with);
    }
    let query = query_after_with(p)?;
    p.continue_pipe_query(None, query)
}

/// The query at the current token with `with`, written before it. Pipe
/// operators after the query read the tables `with` names too, so it leads
/// the whole of them.
fn query_led_by(p: &mut Parser<'_>, with: AstWithClause) -> crate::error::ParseResult<AstQuery> {
    let query = query_after_with(p)?;
    p.continue_pipe_query(Some(with), query)
}

/// The query at the current token but for a `WITH` before it and the pipe
/// operators after it: a pipe query's `FROM` list, or an operand and the set
/// operations after it.
fn query_after_with(p: &mut Parser<'_>) -> crate::error::ParseResult<AstQuery> {
    if p.dialect.supports_pipe_syntax() && p.at_keyword(Keyword::From) {
        if let Some(pipe) = p.try_parse_pipe_from_query()? {
            return Ok(pipe);
        }
    }
    let first = try_parse_set_operand(p)?;
    try_parse_set_operations_after(p, first)
}

/// Parse the set operations (UNION/INTERSECT/EXCEPT/MINUS) that follow the
/// first operand `left_stmt`, and the `ORDER BY` / `LIMIT` of the whole chain.
/// `INTERSECT` binds tighter than the other operators: `a UNION b INTERSECT c`
/// is `a UNION (b INTERSECT c)`. Operators of one precedence group left to
/// right, and a parenthesised operand is one operand.
/// Inlined so the recursive set-operation parse keeps one frame per level.
#[inline(always)]
pub(crate) fn try_parse_set_operations_after(
    p: &mut Parser<'_>,
    mut first: AstQuery,
) -> crate::error::ParseResult<AstQuery> {
    let mut rest: Vec<crate::ast::AstSetBranch> = Vec::new();

    // A set operator (UNION/INTERSECT/EXCEPT), after its mode.
    while let Some(op) = p.set_operator_after_mode(p.idx) {
        let operator = parse_set_operator(p);

        // Parse the right-hand side operand (could be SELECT or parenthesized statement)
        let mut query = try_parse_set_operand(p)?;

        // INTERSECT operators that follow bind to the right operand.
        if !matches!(op, crate::ast::AstSetOpKind::Intersect) {
            let mut bound: Vec<crate::ast::AstSetBranch> = Vec::new();
            while matches!(
                p.set_operator_after_mode(p.idx),
                Some(crate::ast::AstSetOpKind::Intersect)
            ) {
                let operator = parse_set_operator(p);
                let operand = try_parse_set_operand(p)?;
                bound.push(set_branch(
                    p,
                    crate::ast::AstSetOpKind::Intersect,
                    operator,
                    operand,
                ));
            }
            if !bound.is_empty() {
                query = AstQuery::Set(AstSetSelect::new(query, bound));
            }
        }
        rest.push(set_branch(p, op, operator, query));
    }

    // A trailing ORDER BY / LIMIT after the chain belongs to the whole set
    // operation, not to any operand. (A lone SELECT already carries its own
    // tail and is left untouched.)
    if rest.is_empty() {
        attach_outer_tail(p, &mut first)?;
        return Ok(first);
    }
    let mut set = AstSetSelect::new(first, rest);
    attach_set_query_tail(p, &mut set)?;
    Ok(AstQuery::Set(set))
}

/// Consume the set operator keyword at the cursor, its optional `ALL` /
/// `DISTINCT` and `BY NAME`, and allocate the operator's syntax node.
#[inline(never)]
pub(crate) fn parse_set_operator(
    p: &mut Parser<'_>,
) -> (
    crate::ast::AstSetModifier,
    crate::syntax::SyntaxSetOperatorId,
    Option<Box<crate::ast::AstSetPairing>>,
) {
    use crate::error::ExpectInvariant;

    let mode = p.set_mode();
    let op_keyword_tok = p
        .advance()
        .expect_invariant("set operator keyword confirmed by peek");
    let op_keyword_token_id = p.last_token_id();
    let mut op_span = op_keyword_tok.span;

    // ALL returns all rows including duplicates; DISTINCT is the default,
    // written explicitly in BigQuery.
    let mut modifier = crate::ast::AstSetModifier::None;
    let mut modifier_token_id: Option<crate::cst::TokenId> = None;
    if let Some(next) = p.peek() {
        if crate::parser::sql_stmt::parse_set_all_flag(&next.kind) {
            let mod_tok = p
                .advance()
                .expect_invariant("ALL keyword confirmed by peek");
            modifier = crate::ast::AstSetModifier::All;
            modifier_token_id = Some(p.last_token_id());
            op_span.end = mod_tok.span.end;
        } else if matches!(next.kind, TokenKind::Keyword(Keyword::Distinct)) {
            let mod_tok = p
                .advance()
                .expect_invariant("DISTINCT keyword confirmed by peek");
            modifier = crate::ast::AstSetModifier::Distinct;
            modifier_token_id = Some(p.last_token_id());
            op_span.end = mod_tok.span.end;
        }
    }

    let names = p.set_names();
    if let Some(names) = &names {
        op_span.end = names.span().end;
    }
    if let Some(mode) = &mode {
        op_span.start = mode.span.start;
    }
    let syntax = crate::syntax::SyntaxSetOperator {
        op_keyword: op_keyword_token_id,
        modifier_keyword: modifier_token_id,
        mode: mode.as_ref().map(|mode| mode.span),
        pairing: names.as_ref().map(crate::ast::AstSetNames::span),
        span: op_span,
    };
    let pairing = (mode.is_some() || names.is_some())
        .then(|| Box::new(crate::ast::AstSetPairing { mode, names }));
    let set_op_syntax_id = p.syntax_arena.alloc_set_operator(syntax);
    (modifier, set_op_syntax_id, pairing)
}

/// The operator `op`, as [`parse_set_operator`] read it, with `query` after
/// it.
#[inline(never)]
fn set_branch(
    p: &mut Parser<'_>,
    op: crate::ast::AstSetOpKind,
    (modifier, set_op_syntax_id, pairing): (
        crate::ast::AstSetModifier,
        crate::syntax::SyntaxSetOperatorId,
        Option<Box<crate::ast::AstSetPairing>>,
    ),
    query: AstQuery,
) -> crate::ast::AstSetBranch {
    crate::ast::AstSetBranch {
        node_id: p.id_gen.next(),
        op,
        modifier,
        query,
        pairing,
        set_op_syntax_id: Some(set_op_syntax_id),
    }
}

/// The `ORDER BY` / `LIMIT` / `OFFSET` / `FETCH` written after the `)` of a
/// lone parenthesised query (`(SELECT …) ORDER BY 1 LIMIT 5`), read onto it
/// as its [`AstQueryTail`]. Nothing is read after a query written without
/// parentheses, whose own clauses hold its tail.
#[inline(never)]
fn attach_outer_tail(p: &mut Parser<'_>, query: &mut AstQuery) -> crate::error::ParseResult<()> {
    let start = query.span().start;
    let parens = query.parens_mut();
    // One tail a query: a second, after more parentheses
    // (`((SELECT 1) LIMIT 1) LIMIT 2`), is left unread.
    let (Some(paren), None) = (*parens.syntax_id, parens.tail.as_ref()) else {
        return Ok(());
    };
    let slot = parens.tail;
    let order_by = if matches!(
        p.peek().map(|t| &t.kind),
        Some(TokenKind::Keyword(Keyword::Order))
    ) {
        p.parse_select_order_by()?
    } else {
        None
    };
    let lim = p.parse_select_limit_offset()?;
    let end = [
        order_by.as_ref().map(|o| o.span.end),
        lim.limit_expr.as_ref().map(|e| e.span().end),
        lim.offset_expr.as_ref().map(|e| e.span().end),
        lim.limit_keyword_span.map(|s| s.end),
        lim.fetch_clause_span.map(|s| s.end),
        lim.offset_keyword_span.map(|s| s.end),
    ]
    .into_iter()
    .flatten()
    .max();
    let Some(end) = end else {
        return Ok(());
    };
    let paren_start = p.syntax_arena.get_subquery(paren).span.start;
    *slot = Some(Box::new(AstQueryTail {
        order_by: order_by.map(Box::new),
        limit: lim.limit_expr.map(Box::new),
        offset: lim.offset_expr.map(Box::new),
        limit_keyword_span: lim.limit_keyword_span,
        fetch_clause_span: lim.fetch_clause_span,
        fetch_with_ties_span: lim.fetch_with_ties_span,
        offset_keyword_span: lim.offset_keyword_span,
        limit_offset_comma_span: lim.limit_comma_span,
        limit_all_span: lim.limit_all_span,
        query_span: crate::lexer::Span {
            start: start.min(paren_start),
            end,
        },
    }));
    Ok(())
}

/// Attach the trailing `ORDER BY` / `LIMIT` / `OFFSET` / `FETCH` of a set
/// operation to the set node. The clause belongs to the whole query
/// expression and arrives one of two ways:
///   (a) a parenthesized last operand leaves it in the token stream, so it is
///       consumed here; or
///   (b) a bare last operand's SELECT parser greedily absorbed it (a bare set
///       operand cannot legally own a trailing clause in SQL), so it is
///       hoisted off the inner `AstSelect`, whose span then ends before it.
///       Only where nothing the operand keeps is written after it
///       ([`absorbed_tail`]).
pub(crate) fn attach_set_query_tail(
    p: &mut Parser<'_>,
    set: &mut AstSetSelect,
) -> crate::error::ParseResult<()> {
    let order_by = if matches!(
        p.peek().map(|t| &t.kind),
        Some(TokenKind::Keyword(Keyword::Order))
    ) {
        p.parse_select_order_by()?
    } else {
        None
    };
    let lim = p.parse_select_limit_offset()?;
    let consumed = order_by.is_some()
        || lim.limit_expr.is_some()
        || lim.offset_expr.is_some()
        || lim.fetch_clause_span.is_some();

    if consumed {
        // (a) consumed directly from the token stream.
        set.order_by = order_by.map(Box::new);
        set.limit = lim.limit_expr.map(Box::new);
        set.offset = lim.offset_expr.map(Box::new);
        set.limit_keyword_span = lim.limit_keyword_span;
        set.fetch_clause_span = lim.fetch_clause_span;
        set.fetch_with_ties_span = lim.fetch_with_ties_span;
        set.offset_keyword_span = lim.offset_keyword_span;
        set.limit_offset_comma_span = lim.limit_comma_span;
        set.limit_all_span = lim.limit_all_span;
        return Ok(());
    }

    // (b) hoist a tail the bare last operand absorbed: the last operand of an
    // unparenthesized `INTERSECT` chain on the right is the one that holds it.
    let absorbed = set
        .rest
        .last_mut()
        .and_then(|last| take_absorbed_tail(p, &mut last.query));
    let Some(tail) = absorbed else {
        return Ok(());
    };
    let AstQueryTail {
        order_by,
        limit,
        offset,
        limit_keyword_span,
        fetch_clause_span,
        fetch_with_ties_span,
        offset_keyword_span,
        limit_offset_comma_span,
        limit_all_span,
        query_span: _, // the operand's, up to here
    } = tail;
    set.order_by = order_by;
    set.limit = limit;
    set.offset = offset;
    set.limit_keyword_span = limit_keyword_span;
    set.fetch_clause_span = fetch_clause_span;
    set.fetch_with_ties_span = fetch_with_ties_span;
    set.offset_keyword_span = offset_keyword_span;
    set.limit_offset_comma_span = limit_offset_comma_span;
    set.limit_all_span = limit_all_span;
    Ok(())
}

/// The `ORDER BY` / `LIMIT` / `OFFSET` / `FETCH` that `query`, the last
/// operand of a set operation, read as its own, taken off it: it then ends
/// before them. `None` where it read none, or holds them by right, inside
/// parentheses.
fn take_absorbed_tail(p: &Parser<'_>, query: &mut AstQuery) -> Option<AstQueryTail> {
    if query.parens_mut().syntax_id.is_some() {
        return None;
    }
    let (tail, span) = match query {
        AstQuery::Select(select) => {
            let at = absorbed_tail(select)?;
            let tail = AstQueryTail {
                order_by: select.order_by.take(),
                limit: select.limit.take(),
                offset: select.offset.take(),
                limit_keyword_span: select.limit_keyword_span.take(),
                fetch_clause_span: select.fetch_clause_span.take(),
                fetch_with_ties_span: select.fetch_with_ties_span.take(),
                offset_keyword_span: select.offset_keyword_span.take(),
                limit_offset_comma_span: select.limit_offset_comma_span.take(),
                limit_all_span: select.limit_all_span.take(),
                query_span: at,
            };
            (tail, &mut select.span)
        }
        AstQuery::Values(values) => {
            // A tail is all it reads after its rows.
            let at = crate::lexer::Span {
                start: values.values.span.end,
                end: values.span.end,
            };
            if at.start == at.end {
                return None;
            }
            values.span.end = values.values.span.end;
            return Some(AstQueryTail {
                order_by: values.order_by.take(),
                limit: values.limit.take(),
                offset: values.offset.take(),
                limit_keyword_span: values.limit_keyword_span.take(),
                fetch_clause_span: values.fetch_clause_span.take(),
                fetch_with_ties_span: values.fetch_with_ties_span.take(),
                offset_keyword_span: values.offset_keyword_span.take(),
                limit_offset_comma_span: None,
                limit_all_span: values.limit_all_span.take(),
                query_span: at,
            });
        }
        AstQuery::Set(set) => return take_absorbed_tail(p, &mut set.rest.last_mut()?.query),
        // Its operators read their own clauses.
        AstQuery::Pipe(_) => return None,
    };
    // The operand ends at the token before the tail.
    let before = p
        .tokens
        .partition_point(|t| t.span.start < tail.query_span.start);
    if let Some(last) = before.checked_sub(1).and_then(|at| p.tokens.get(at)) {
        span.end = last.span.end;
    }
    Some(tail)
}

/// The span from the first to the last of the `ORDER BY`, `LIMIT`,
/// `OFFSET` and `FETCH` a bare set operand's SELECT read; `None` where it
/// read none, or where a clause it keeps is written after the first of them
/// (`… ORDER BY 1 FOR UPDATE`): the operand's own clauses then.
fn absorbed_tail(sel: &AstSelect) -> Option<crate::lexer::Span> {
    let parts = [
        sel.order_by.as_ref().map(|o| o.span),
        sel.limit.as_ref().map(|e| e.span()),
        sel.offset.as_ref().map(|e| e.span()),
        sel.limit_keyword_span,
        sel.fetch_clause_span,
        sel.fetch_with_ties_span,
        sel.offset_keyword_span,
        sel.limit_offset_comma_span,
    ];
    let start = parts.iter().flatten().map(|s| s.start).min()?;
    let end = parts.iter().flatten().map(|s| s.end).max()?;
    // A clause after the tail extends the operand's span past it; the ones
    // the SELECT reads between `ORDER BY` and `LIMIT` do not.
    let kept_inside = sel
        .pre_limit_extension_clauses
        .iter()
        .map(|clause| clause.span.end)
        .chain(sel.window_clause.as_ref().map(|window| window.span.end))
        .any(|clause_end| clause_end > start);
    (sel.span.end <= end && !kept_inside).then_some(crate::lexer::Span { start, end })
}
