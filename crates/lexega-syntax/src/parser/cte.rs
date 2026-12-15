// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Common Table Expression (CTE) parsing.
//!
//! Handles WITH clause parsing including:
//! - Named CTEs: `WITH cte_name AS (SELECT ...)`
//! - Recursive CTEs: `WITH RECURSIVE cte_name AS (...)`
//! - Multiple CTEs: `WITH cte1 AS (...), cte2 AS (...)`
//! - Jinja-wrapped CTEs for dbt models
//!
//! Reference: <https://docs.snowflake.com/en/sql-reference/constructs/with>

use crate::error::{ExpectInvariant, ParseError, ParseResult};
use crate::lexer::{Keyword, Span, TokenKind};
use crate::parser::core::Parser;
use crate::parser::set_operations::try_parse_set_or_select_stmt;

/// Parse WITH clause (CTEs) with Result-based error handling.
pub(crate) fn try_parse_with_clause(
    p: &mut Parser<'_>,
) -> crate::error::ParseResult<crate::ast::AstWithClause> {
    use crate::error::ParseResultExt;

    // WITH keyword
    let with_tok = p
        .advance()
        .ok_or_eof(p.current_span(), vec!["WITH".to_string()])?;
    if !matches!(with_tok.kind, TokenKind::Keyword(Keyword::With)) {
        return Err(ParseError::unexpected_token(
            with_tok.span,
            vec!["WITH".to_string()],
            Parser::token_description(with_tok, p.source),
        ));
    }
    let with_span = with_tok.span;

    // Optional RECURSIVE keyword
    let recursive_span = if let Some(tok) = p.peek() {
        if tok.lexeme(p.source).eq_ignore_ascii_case("RECURSIVE") {
            let rec_tok = p
                .advance()
                .ok_or_eof(p.current_span(), vec!["RECURSIVE".to_string()])?;
            Some(rec_tok.span)
        } else {
            None
        }
    } else {
        None
    };

    // T-SQL's `XMLNAMESPACES ( … )`, then the CTEs after a comma, if any.
    let xml_namespaces = match xml_namespaces_at(p) {
        true => Some(parse_xml_namespaces(p)?),
        false => None,
    };
    let ctes_follow = xml_namespaces.is_none()
        || p.peek().is_some_and(|tok| {
            matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
            )
        });
    if xml_namespaces.is_some() && ctes_follow {
        p.advance().expect_invariant("comma peeked above");
    }

    // Parse comma-separated list of CTEs
    let mut ctes: Vec<crate::ast::CteItem> = Vec::new();

    if ctes_follow {
        loop {
            // Parse regular CTE: name [(col1, col2, ...)] AS (SELECT ...)
            let cte = try_parse_single_cte(p)?;
            ctes.push(crate::ast::CteItem::Cte(cte));

            // A comma: another CTE follows.
            let comma = p.peek().is_some_and(|tok| {
                matches!(
                    tok.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                )
            });
            if !comma {
                break;
            }
            p.advance().expect_invariant("comma peeked above");
        }
    }

    // Calculate span: from WITH keyword to end of last CTE
    let last_cte_end = ctes
        .last()
        .map(|item| item.span().end)
        .or(xml_namespaces
            .as_ref()
            .map(|namespaces| namespaces.span.end))
        .unwrap_or(with_span.end);
    let span = Span {
        start: with_span.start,
        end: last_cte_end,
    };

    Ok(crate::ast::AstWithClause {
        node_id: p.id_gen.next(),
        with_span,
        recursive_span,
        xml_namespaces,
        ctes,
        span,
    })
}

/// Whether T-SQL's `XMLNAMESPACES ( … )` starts at the current token: the
/// word, a `(`, then a string or `DEFAULT`. T-SQL reserves the word after
/// `WITH`; a CTE of that name elsewhere lists columns or writes `AS`.
fn xml_namespaces_at(p: &Parser<'_>) -> bool {
    use crate::parser::principal::next_non_trivia_idx;
    let next = |i: usize| next_non_trivia_idx(p.tokens, i);
    next(p.idx)
        .filter(|&word| p.word_at(word, "XMLNAMESPACES"))
        .and_then(|word| next(word + 1))
        .filter(|&open| {
            matches!(
                p.tokens[open].kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            )
        })
        .and_then(|open| next(open + 1))
        .is_some_and(|first| {
            p.word_at(first, "DEFAULT")
                || matches!(
                    p.tokens[first].kind,
                    TokenKind::Literal(crate::lexer::LiteralKind::String)
                )
        })
}

/// `XMLNAMESPACES ( { uri AS prefix | DEFAULT uri } [, …] )` at the current
/// token ([`xml_namespaces_at`]), consumed.
fn parse_xml_namespaces(
    p: &mut Parser<'_>,
) -> crate::error::ParseResult<crate::ast::AstXmlNamespaces> {
    use crate::ast::AstXmlNamespace;
    use crate::lexer::{LiteralKind, Punctuation};
    let unread = |span: Span| {
        ParseError::invalid_statement(
            span,
            "Expected XMLNAMESPACES ( { uri AS prefix | DEFAULT uri } [, …] )".to_string(),
        )
    };
    p.skip_trivia();
    let start = p
        .advance()
        .expect_invariant("XMLNAMESPACES checked by xml_namespaces_at")
        .span;
    p.advance()
        .expect_invariant("( checked by xml_namespaces_at");
    let uri = |p: &mut Parser<'_>| -> crate::error::ParseResult<Span> {
        let string = p
            .peek_non_trivia()
            .filter(|tok| matches!(tok.kind, TokenKind::Literal(LiteralKind::String)));
        match string {
            Some(_) => Ok(p.advance().expect_invariant("string peeked above").span),
            None => Err(unread(p.current_span())),
        }
    };
    let mut items = Vec::new();
    loop {
        p.skip_trivia();
        let item = if p.word_at(p.idx, "DEFAULT") {
            p.advance().expect_invariant("DEFAULT checked above");
            AstXmlNamespace::Default { uri: uri(p)? }
        } else {
            let namespace = uri(p)?;
            p.skip_trivia();
            p.expect_keyword(Keyword::As)?;
            p.skip_trivia();
            let prefix = match p.peek().filter(|tok| p.can_be_identifier_token(tok)) {
                Some(_) => p.advance().expect_invariant("prefix peeked above").span,
                None => return Err(unread(p.current_span())),
            };
            AstXmlNamespace::Prefixed {
                uri: namespace,
                prefix,
            }
        };
        items.push(item);
        let next_is = |p: &mut Parser<'_>, punct: Punctuation| {
            p.peek_non_trivia()
                .is_some_and(|tok| tok.kind == TokenKind::Punctuation(punct))
        };
        if next_is(p, Punctuation::Comma) {
            p.advance().expect_invariant("comma peeked above");
        } else if next_is(p, Punctuation::RParen) {
            let close = p.advance().expect_invariant(") peeked above");
            return Ok(crate::ast::AstXmlNamespaces {
                span: Span {
                    start: start.start,
                    end: close.span.end,
                },
                items,
            });
        } else {
            return Err(unread(p.current_span()));
        }
    }
}

/// Parse a single CTE with Result-based error handling: cte_name [(col_list)] AS (SELECT ...)
pub(crate) fn try_parse_single_cte(
    p: &mut Parser<'_>,
) -> crate::error::ParseResult<crate::ast::AstCte> {
    use crate::error::ParseErrorKind;

    // Skip any Jinja comments before CTE name: {# comment #}
    while let Some(tok) = p.peek() {
        if matches!(tok.kind, TokenKind::JinjaComment) {
            p.advance();
        } else {
            break;
        }
    }

    // CTE name (identifier); a template may write some of it (`c_{{ s }}`).
    let name = match p.parse_templated_identifier() {
        Some(name) => name,
        None => {
            let name_tok = p.advance().ok_or_else(|| {
                ParseError::new(
                    p.current_span(),
                    crate::error::ParseErrorKind::InvalidSyntax {
                        message: "WITH clause requires CTE name".to_string(),
                    },
                )
            })?;
            // Use parser helper `can_be_identifier_token` to allow all keywords that
            // Snowflake permits as identifiers
            // This includes contextual keywords like GROUPING, FINAL, FIRST, LAST, etc.
            if p.can_be_identifier_token(name_tok) {
                crate::ast::AstIdentifier {
                    node_id: p.id_gen.next(),
                    span: name_tok.span,
                    kind: crate::ast::AstIdentifierKind::Name,
                    templated: None,
                }
            } else {
                return Err(ParseError::unexpected_token(
                    name_tok.span,
                    vec!["CTE name (identifier)".to_string()],
                    Parser::token_description(name_tok, p.source),
                ));
            }
        }
    };

    // Optional column list: (col1, col2, ...)
    let mut column_list = Vec::new();
    if let Some(tok) = p.peek() {
        if matches!(
            tok.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
        ) {
            let _ = p.advance(); // consume (

            // Check if this is the column list or the AS (SELECT ...) part
            let saved_idx = p.idx;
            let mut is_column_list = false;

            // Try to parse as column list
            if let Some(first_tok) = p.peek() {
                if p.can_be_identifier_token(first_tok) {
                    is_column_list = true;
                }
            }

            if is_column_list {
                // Parse column list
                loop {
                    let col_tok = p.advance().ok_or_else(|| {
                        ParseError::new(
                            p.current_span(),
                            crate::error::ParseErrorKind::InvalidSyntax {
                                message: "Expected column name in CTE column list".to_string(),
                            },
                        )
                    })?;
                    if p.can_be_identifier_token(col_tok) {
                        column_list.push(crate::ast::AstIdentifier {
                            node_id: p.id_gen.next(),
                            span: col_tok.span,
                            kind: crate::ast::AstIdentifierKind::Name,
                            templated: None,
                        });
                    } else {
                        return Err(ParseError::unexpected_token(
                            col_tok.span,
                            vec!["column name".to_string()],
                            Parser::token_description(col_tok, p.source),
                        ));
                    }

                    // Check for comma or closing paren
                    if let Some(tok) = p.peek() {
                        if matches!(
                            tok.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                        ) {
                            let _ = p.advance(); // consume comma
                            continue;
                        } else if matches!(
                            tok.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                        ) {
                            let _ = p.advance(); // consume )
                            break;
                        }
                    }
                    return Err(ParseError::new(
                        p.current_span(),
                        crate::error::ParseErrorKind::InvalidSyntax {
                            message: "Expected ',' or ')' in CTE column list".to_string(),
                        },
                    ));
                }
            } else {
                // This is the AS (SELECT ...) part, restore position
                p.idx = saved_idx;
            }
        }
    }

    // Databricks `MAX RECURSION LEVEL <n>`.
    let recursion_limit = match p.words_end(p.idx, &["MAX", "RECURSION", "LEVEL"]) {
        Some(past) => {
            let start = p.tokens[p.idx].span.start;
            p.idx = past;
            let level = p.parse_expr()?;
            let end = level.span().end;
            Some(crate::ast::AstCteRecursionLimit {
                level: Box::new(level),
                span: Span { start, end },
            })
        }
        None => None,
    };

    // AS keyword
    let as_token_id = p.current_token_id();
    let as_tok = p.advance().ok_or_else(|| {
        ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::MissingClause {
                clause: "AS".to_string(),
            },
        )
    })?;
    if !matches!(as_tok.kind, TokenKind::Keyword(Keyword::As)) {
        return Err(ParseError::unexpected_token(
            as_tok.span,
            vec!["AS".to_string()],
            Parser::token_description(as_tok, p.source),
        ));
    }

    // PostgreSQL `AS [NOT] MATERIALIZED (…)`: how the query is planned,
    // not what it reads or returns.
    let says = |p: &Parser<'_>, n: usize, word: &str| {
        p.peek_ahead(n)
            .is_some_and(|tok| tok.lexeme(p.source).eq_ignore_ascii_case(word))
    };
    let materialized = if says(p, 0, "MATERIALIZED") {
        let word = p.current_token_id();
        p.advance();
        Some((None, word))
    } else if says(p, 0, "NOT") && says(p, 1, "MATERIALIZED") {
        let not = p.current_token_id();
        p.advance();
        let word = p.current_token_id();
        p.advance();
        Some((Some(not), word))
    } else {
        None
    };

    // Opening paren for subquery
    let lparen_token_id = p.current_token_id();
    let lparen_tok = p.advance().ok_or_else(|| {
        ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidSyntax {
                message: "CTE requires '(' before subquery".to_string(),
            },
        )
    })?;
    if !matches!(
        lparen_tok.kind,
        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
    ) {
        return Err(ParseError::unexpected_token(
            lparen_tok.span,
            vec!["(".to_string()],
            Parser::token_description(lparen_tok, p.source),
        ));
    }

    // Parse the subquery inside the CTE body.
    // Standard SQL: only SELECT/set operations.
    // PostgreSQL writable CTEs: INSERT/UPDATE/DELETE with RETURNING are also allowed.
    let query = if let Some(tok) = p.peek_non_trivia() {
        match &tok.kind {
            TokenKind::Keyword(Keyword::Insert) => Box::new(
                crate::parser::sql_stmt::try_parse_insert_stmt_with_parser(p)?,
            ),
            TokenKind::Keyword(Keyword::Update) => {
                Box::new(crate::parser::sql_stmt::try_parse_update_dml(p)?)
            }
            TokenKind::Keyword(Keyword::Delete) => Box::new(
                crate::parser::sql_stmt::try_parse_delete_stmt_with_parser(p)?,
            ),
            _ => {
                // SELECT or set operation (UNION/INTERSECT/EXCEPT) — the normal path
                Box::new(try_parse_set_or_select_stmt(p)?)
            }
        }
    } else {
        Box::new(try_parse_set_or_select_stmt(p)?)
    };

    // Expect closing paren
    let rparen_token_id = p.current_token_id();
    let rparen_tok = p.advance().ok_or_else(|| {
        ParseError::new(
            Span {
                start: lparen_tok.span.end,
                end: lparen_tok.span.end,
            },
            ParseErrorKind::UnexpectedEof {
                expected: vec![")".to_string()],
            },
        )
    })?;
    if !matches!(
        rparen_tok.kind,
        TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
    ) {
        return Err(ParseError::unexpected_token(
            rparen_tok.span,
            vec![")".to_string()],
            Parser::token_description(rparen_tok, p.source),
        ));
    }

    let body_end = rparen_tok.span.end;
    let search = cte_search(p)?;
    let cycle = cte_cycle(p)?;
    let span = Span {
        start: name.span.start,
        end: cycle
            .as_ref()
            .map(|c| c.span.end)
            .or(search.as_ref().map(|s| s.span.end))
            .unwrap_or(body_end),
    };

    // Allocate syntax node
    let syntax_id = p.syntax_arena.alloc_cte(crate::syntax::SyntaxCte {
        as_keyword: as_token_id,
        materialized,
        l_paren: lparen_token_id,
        r_paren: rparen_token_id,
        span: Span {
            start: name.span.start,
            end: body_end,
        },
    });

    Ok(crate::ast::AstCte {
        node_id: p.id_gen.next(),
        name,
        column_list,
        syntax_id,
        query,
        recursion_limit,
        search,
        cycle,
        materialized: materialized.map(|(not, _)| not.is_none()),
        span,
    })
}

/// A column name at the cursor, consumed.
fn cte_column(p: &mut Parser<'_>) -> ParseResult<crate::ast::AstIdentifier> {
    match p.peek() {
        Some(tok) if p.can_be_identifier_token(tok) => Ok(p
            .take_alias()
            .expect_invariant("an identifier confirmed by peek")),
        Some(tok) => Err(ParseError::unexpected_token(
            tok.span,
            vec!["column name".to_string()],
            Parser::token_description(tok, p.source),
        )),
        None => Err(ParseError::unexpected_eof(
            p.current_span(),
            vec!["column name".to_string()],
        )),
    }
}

/// Column names separated by commas, at the cursor.
fn cte_columns(p: &mut Parser<'_>) -> ParseResult<Vec<crate::ast::AstIdentifier>> {
    let mut columns = vec![cte_column(p)?];
    while p
        .peek()
        .is_some_and(|tok| tok.kind == TokenKind::Punctuation(crate::lexer::Punctuation::Comma))
    {
        p.advance();
        columns.push(cte_column(p)?);
    }
    Ok(columns)
}

/// The word `word` at the cursor, consumed; an error where another is.
fn cte_word(p: &mut Parser<'_>, word: &str) -> ParseResult<Span> {
    match p.peek() {
        Some(tok) if tok.lexeme(p.source).eq_ignore_ascii_case(word) => {
            Ok(p.advance().expect_invariant("word confirmed by peek").span)
        }
        Some(tok) => Err(ParseError::unexpected_token(
            tok.span,
            vec![word.to_string()],
            Parser::token_description(tok, p.source),
        )),
        None => Err(ParseError::unexpected_eof(
            p.current_span(),
            vec![word.to_string()],
        )),
    }
}

/// PostgreSQL `SEARCH { BREADTH | DEPTH } FIRST BY <columns> SET <column>`.
fn cte_search(p: &mut Parser<'_>) -> ParseResult<Option<crate::ast::AstCteSearch>> {
    let depth_first = if p
        .words_end(p.idx, &["SEARCH", "DEPTH", "FIRST", "BY"])
        .is_some()
    {
        true
    } else if p
        .words_end(p.idx, &["SEARCH", "BREADTH", "FIRST", "BY"])
        .is_some()
    {
        false
    } else {
        return Ok(None);
    };
    let start = cte_word(p, "SEARCH")?.start;
    p.advance(); // BREADTH | DEPTH
    cte_word(p, "FIRST")?;
    cte_word(p, "BY")?;
    let by = cte_columns(p)?;
    cte_word(p, "SET")?;
    let set = cte_column(p)?;
    let end = set.span.end;
    Ok(Some(crate::ast::AstCteSearch {
        depth_first,
        by,
        set,
        span: Span { start, end },
    }))
}

/// PostgreSQL `CYCLE <columns> SET <mark> [TO <value> DEFAULT <value>] USING <path>`.
fn cte_cycle(p: &mut Parser<'_>) -> ParseResult<Option<crate::ast::AstCteCycle>> {
    if !p.word_at(p.idx, "CYCLE") {
        return Ok(None);
    }
    let start = cte_word(p, "CYCLE")?.start;
    let columns = cte_columns(p)?;
    cte_word(p, "SET")?;
    let mark = cte_column(p)?;
    if p.word_at(p.idx, "TO") {
        p.advance();
        p.parse_expr()?;
        cte_word(p, "DEFAULT")?;
        p.parse_expr()?;
    }
    cte_word(p, "USING")?;
    let path = cte_column(p)?;
    let end = path.span.end;
    Ok(Some(crate::ast::AstCteCycle {
        columns,
        mark,
        path,
        span: Span { start, end },
    }))
}
