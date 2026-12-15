// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Compound predicate parsing (IS, IN, BETWEEN, LIKE).
//!
//! Handles complex predicates that follow a left-hand expression:
//! - `expr IS [NOT] NULL`
//! - `expr IS [NOT] DISTINCT FROM expr`
//! - `expr IS [NOT] {TRUE | FALSE | UNKNOWN | JSON [type] | [form] NORMALIZED}`
//! - `expr [NOT] IN (values)` or `expr [NOT] IN (SELECT ...)`
//! - `expr [NOT] BETWEEN low AND high`
//! - `expr [NOT] LIKE pattern [ESCAPE char]`
//! - `expr [NOT] ILIKE pattern`
//! - `expr [NOT] RLIKE pattern`
//!
//! Reference: <https://docs.snowflake.com/en/sql-reference/operators>

use crate::ast::{
    AstExpr, AstGraphDirection, AstGraphNode, AstGraphPath, AstGraphPattern, AstGraphQuantifier,
    AstGraphStep, AstIdentifier, AstIdentifierKind, AstIsPredicate,
};
use crate::dialect::WordOperator;
use crate::error::{ExpectInvariant, ParseError, ParseResult};
use crate::lexer::{Keyword, LiteralKind, Operator, Punctuation, Span, TokenKind};
use crate::parser::core::Parser;

/// Parsed LIKE/SIMILAR TO escape clause (native `ESCAPE <expr>` or the ODBC
/// form `{escape <expr>}`).
pub(crate) struct ParsedEscapeClause {
    pub(crate) expr: Box<AstExpr>,
    /// `Some` for the ODBC form; covers `{`..`}` for verbatim re-emission.
    pub(crate) odbc_span: Option<Span>,
}

/// What an `IS [NOT]` predicate tests, by the words written after it; a
/// longer spelling before the shorter one it starts with.
const IS_PREDICATES: &[(&[&str], AstIsPredicate)] = &[
    (&["TRUE"], AstIsPredicate::True),
    (&["FALSE"], AstIsPredicate::False),
    (&["JSON", "VALUE"], AstIsPredicate::JsonValue),
    (&["JSON", "ARRAY"], AstIsPredicate::JsonArray),
    (&["JSON", "OBJECT"], AstIsPredicate::JsonObject),
    (&["JSON", "SCALAR"], AstIsPredicate::JsonScalar),
    (&["JSON"], AstIsPredicate::JsonValue),
    (&["NFC", "NORMALIZED"], AstIsPredicate::NfcNormalized),
    (&["NFD", "NORMALIZED"], AstIsPredicate::NfdNormalized),
    (&["NFKC", "NORMALIZED"], AstIsPredicate::NfkcNormalized),
    (&["NFKD", "NORMALIZED"], AstIsPredicate::NfkdNormalized),
    (&["NORMALIZED"], AstIsPredicate::NfcNormalized),
];

impl<'a> Parser<'a> {
    /// The predicate an `IS [NOT]` tests written from token `i`: what it
    /// tests, the span of its words and the index past them.
    fn is_predicate_at(&self, i: usize) -> Option<(AstIsPredicate, Span, usize)> {
        let (predicate, end) = IS_PREDICATES
            .iter()
            .find_map(|(words, predicate)| self.words_end(i, words).map(|end| (*predicate, end)))?;
        let span = Span {
            start: self.tokens.get(i)?.span.start,
            end: self.tokens.get(end.checked_sub(1)?)?.span.end,
        };
        Some((predicate, span, end))
    }

    /// Parse an optional escape clause after a LIKE/SIMILAR TO pattern:
    /// `ESCAPE <expr>` or the ODBC escape form `{escape <expr>}`. Returns
    /// `Ok(None)` with the parser position unchanged when neither follows.
    pub(crate) fn parse_optional_escape_clause(
        &mut self,
    ) -> ParseResult<Option<ParsedEscapeClause>> {
        // Native form: ESCAPE <expr>
        if let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Escape)) {
                let _ = self.advance();
                let escape_expr = self.parse_add_expr_in_mode()?;
                return Ok(Some(ParsedEscapeClause {
                    expr: Box::new(escape_expr),
                    odbc_span: None,
                }));
            }
        }

        // ODBC form: probe for `{` immediately followed by the ESCAPE keyword.
        let is_odbc = if let Some(tok) = self.peek() {
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LCurly)
            ) {
                let save_idx = self.idx;
                let _ = self.advance();
                let hit = matches!(
                    self.peek().map(|t| &t.kind),
                    Some(TokenKind::Keyword(Keyword::Escape))
                );
                self.idx = save_idx;
                hit
            } else {
                false
            }
        } else {
            false
        };
        if !is_odbc {
            return Ok(None);
        }

        let lcurly = self.advance().ok_or_else(|| {
            ParseError::unexpected_eof(self.current_span(), vec!["{".to_string()])
        })?;
        let _escape_kw = self.advance(); // ESCAPE keyword, validated by probe
        self.odbc_depth += 1;
        let escape_result = self.parse_add_expr_in_mode();
        self.odbc_depth -= 1;
        let escape_expr = escape_result?;
        let rcurly_span = self.expect_odbc_rcurly()?;
        Ok(Some(ParsedEscapeClause {
            expr: Box::new(escape_expr),
            odbc_span: Some(Span {
                start: lcurly.span.start,
                end: rcurly_span.end,
            }),
        }))
    }
    /// Whether `UNNEST (` is at the current token. `UNNEST` is no keyword.
    pub(crate) fn at_unnest(&self) -> bool {
        self.peek().is_some_and(|word| {
            self.can_be_identifier_token(word)
                && word.lexeme(self.source).eq_ignore_ascii_case("UNNEST")
        }) && self.opens_paren_at(self.idx + 1)
    }

    /// `expr [NOT] IN UNNEST ( <array> )`, from `UNNEST`
    /// ([`Self::at_unnest`]) on: the parentheses hold one expression.
    pub(crate) fn parse_in_unnest(
        &mut self,
        expr: AstExpr,
        not_span: Option<Span>,
        in_span: Span,
    ) -> ParseResult<AstExpr> {
        let unnest = self.advance().expect_invariant("UNNEST found by at_unnest");
        self.advance().expect_invariant("( found by at_unnest");
        let array = self.parse_expr()?;
        let close = self.advance().ok_or_else(|| {
            ParseError::unexpected_eof(self.current_span(), vec![")".to_string()])
        })?;
        if !matches!(
            close.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
        ) {
            return Err(ParseError::unexpected_token(
                close.span,
                vec![")".to_string()],
                Parser::token_description(close, self.source),
            ));
        }
        let end = close.span.end;
        Ok(AstExpr::InUnnest {
            node_id: self.id_gen.next(),
            span: Span {
                start: expr.span().start,
                end,
            },
            expr: Box::new(expr),
            not_span,
            in_span,
            unnest_span: Span {
                start: unnest.span.start,
                end,
            },
            array: Box::new(array),
        })
    }

    /// Parse a compound predicate (IS, IN, BETWEEN, LIKE) with a pre-parsed left-hand side.
    /// This is called from parse_expr_bp when it encounters these predicates.
    pub(crate) fn parse_cmp_predicate_with_lhs(&mut self, expr: AstExpr) -> ParseResult<AstExpr> {
        let tok = match self.peek() {
            Some(t) => t.clone(),
            None => return Ok(expr),
        };

        // Postfix NULL test: <expr> ISNULL, <expr> NOTNULL. The word is the
        // `IS` of the one and the `NOT` of the other.
        let is_null_word = matches!(
            tok.kind,
            TokenKind::Identifier {
                word_operator: Some(WordOperator::IsNull),
                ..
            }
        );
        let not_null_word = matches!(
            tok.kind,
            TokenKind::Identifier {
                word_operator: Some(WordOperator::NotNull),
                ..
            }
        );
        if is_null_word || not_null_word {
            let word = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec!["ISNULL".to_string()])
            })?;
            let before = Span {
                start: word.span.start,
                end: word.span.start,
            };
            let after = Span {
                start: word.span.end,
                end: word.span.end,
            };
            let (is_span, not_span) = if not_null_word {
                (before, Some(word.span))
            } else {
                (word.span, None)
            };
            return Ok(AstExpr::IsNull {
                node_id: self.id_gen.next(),
                span: Span {
                    start: expr.span().start,
                    end: word.span.end,
                },
                expr: Box::new(expr),
                is_span,
                not_span,
                null_span: after,
            });
        }

        // IS [NOT] NULL or IS [NOT] DISTINCT FROM predicate
        if matches!(tok.kind, TokenKind::Keyword(Keyword::Is)) {
            let is_tok = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec!["IS".to_string()])
            })?;

            // Check for optional NOT
            let mut not_span: Option<Span> = None;
            if let Some(next) = self.peek() {
                if matches!(next.kind, TokenKind::Keyword(Keyword::Not)) {
                    let not_tok = self.advance().ok_or_else(|| {
                        ParseError::unexpected_eof(self.current_span(), vec!["NOT".to_string()])
                    })?;
                    not_span = Some(not_tok.span);
                }
            }

            // `IS [NOT] UNKNOWN` tests a value for NULL as `IS [NOT] NULL` does.
            if self.word_at(self.idx, "UNKNOWN") {
                let unknown_tok = self.advance().expect_invariant("UNKNOWN after peek");
                return Ok(AstExpr::IsNull {
                    node_id: self.id_gen.next(),
                    span: Span {
                        start: expr.span().start,
                        end: unknown_tok.span.end,
                    },
                    expr: Box::new(expr),
                    is_span: is_tok.span,
                    not_span,
                    null_span: unknown_tok.span,
                });
            }
            if let Some((predicate, predicate_span, end)) = self.is_predicate_at(self.idx) {
                self.idx = end;
                return Ok(AstExpr::IsPredicate {
                    node_id: self.id_gen.next(),
                    span: Span {
                        start: expr.span().start,
                        end: predicate_span.end,
                    },
                    expr: Box::new(expr),
                    is_span: is_tok.span,
                    not_span,
                    predicate,
                    predicate_span,
                });
            }

            // Check what follows: NULL or DISTINCT
            let next = self.peek();
            if let Some(n) = next {
                if matches!(
                    n.kind,
                    TokenKind::Keyword(Keyword::Null)
                        | TokenKind::Literal(crate::lexer::LiteralKind::Null)
                ) {
                    // IS [NOT] NULL
                    let null_tok = self.advance().ok_or_else(|| {
                        ParseError::unexpected_eof(self.current_span(), vec!["NULL".to_string()])
                    })?;

                    let span = Span {
                        start: expr.span().start,
                        end: null_tok.span.end,
                    };

                    return Ok(AstExpr::IsNull {
                        node_id: self.id_gen.next(),
                        expr: Box::new(expr),
                        is_span: is_tok.span,
                        not_span,
                        null_span: null_tok.span,
                        span,
                    });
                } else if matches!(n.kind, TokenKind::Keyword(Keyword::Distinct)) {
                    // IS [NOT] DISTINCT FROM <expr>
                    let distinct_tok = self.advance().ok_or_else(|| {
                        ParseError::unexpected_eof(
                            self.current_span(),
                            vec!["DISTINCT".to_string()],
                        )
                    })?;

                    // Expect FROM keyword
                    let from_tok = match self.peek() {
                        Some(t) if matches!(t.kind, TokenKind::Keyword(Keyword::From)) => {
                            self.advance().ok_or_else(|| {
                                ParseError::unexpected_eof(
                                    self.current_span(),
                                    vec!["FROM".to_string()],
                                )
                            })?
                        }
                        _ => {
                            return Err(ParseError::new(
                                self.current_span(),
                                crate::error::ParseErrorKind::InvalidSyntax {
                                    message: "Expected FROM after IS [NOT] DISTINCT".to_string(),
                                },
                            ));
                        }
                    };

                    // Parse the right-hand expression
                    let right_expr = self.parse_cmp_expr_in_mode()?;

                    let span = Span {
                        start: expr.span().start,
                        end: right_expr.span().end,
                    };

                    return Ok(AstExpr::IsDistinctFrom {
                        node_id: self.id_gen.next(),
                        left: Box::new(expr),
                        right: Box::new(right_expr),
                        is_span: is_tok.span,
                        not_span,
                        distinct_span: distinct_tok.span,
                        from_span: from_tok.span,
                        span,
                    });
                }
            }
            // Nothing else follows `IS [NOT]`
            return Err(ParseError::invalid_expression(
                self.current_span(),
                "Expected NULL or DISTINCT after IS [NOT]".to_string(),
            ));
        }

        // Check for [NOT] IN
        let is_not_followed_by_in = if matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
            let save_idx = self.idx;
            let _ = self.advance();
            let is_in = matches!(
                self.peek().map(|t| &t.kind),
                Some(TokenKind::Keyword(Keyword::In))
            );
            self.idx = save_idx;
            is_in
        } else {
            false
        };

        if matches!(tok.kind, TokenKind::Keyword(Keyword::In)) || is_not_followed_by_in {
            let mut not_span: Option<Span> = None;
            let mut not_token_id: Option<crate::cst::TokenId> = None;

            // Handle optional NOT before IN
            let first_token_id = self.current_token_id();
            let first_tok = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec!["IN".to_string()])
            })?;

            let in_tok = match &first_tok.kind {
                TokenKind::Keyword(Keyword::Not) => {
                    not_span = Some(first_tok.span);
                    not_token_id = Some(first_token_id);
                    self.advance().ok_or_else(|| {
                        ParseError::unexpected_eof(self.current_span(), vec!["IN".to_string()])
                    })?
                }
                TokenKind::Keyword(Keyword::In) => first_tok,
                _ => return Ok(expr), // Not actually an IN predicate
            };

            let in_token_id = if not_token_id.is_some() {
                self.last_token_id()
            } else {
                first_token_id
            };

            if self.at_unnest() {
                return self.parse_in_unnest(expr, not_span, in_tok.span);
            }

            // Expect opening parenthesis
            let lparen_token_id = self.current_token_id();
            let lp = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec!["( after IN".to_string()])
            })?;
            if !matches!(
                lp.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            ) {
                return Err(ParseError::unexpected_token(
                    lp.span,
                    vec!["(".to_string()],
                    Parser::token_description(lp, self.source),
                ));
            }

            // A subquery, or the list of an IN list.
            if let Some(subquery) = crate::parser::set_operations::in_subquery(self)? {
                let rparen = self.advance().ok_or_else(|| {
                    ParseError::unexpected_eof(
                        self.current_span(),
                        vec![") after subquery".to_string()],
                    )
                })?;
                if !matches!(
                    rparen.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                ) {
                    return Err(ParseError::unexpected_token(
                        rparen.span,
                        vec![")".to_string()],
                        Parser::token_description(rparen, self.source),
                    ));
                }
                let rparen_token_id = self.last_token_id();

                let left_start = expr.span().start;
                let span = Span {
                    start: match not_span {
                        Some(s) => s.start.min(left_start),
                        None => left_start,
                    },
                    end: rparen.span.end,
                };

                let syntax_in_subquery = crate::syntax::SyntaxInSubquery {
                    not_keyword: not_token_id,
                    in_keyword: in_token_id,
                    l_paren: lparen_token_id,
                    r_paren: rparen_token_id,
                    span: Span {
                        start: not_span.unwrap_or(in_tok.span).start,
                        end: in_tok.span.end,
                    },
                };
                let syntax_id = self.syntax_arena.alloc_in_subquery(syntax_in_subquery);

                return Ok(AstExpr::InSubquery {
                    node_id: self.id_gen.next(),
                    syntax_id,
                    expr: Box::new(expr),
                    subquery: Box::new(subquery),
                    negated: not_token_id.is_some(),
                    span,
                });
            }

            // Parse list of expressions
            let mut list = Vec::new();

            // Check for empty list: IN ()
            let is_empty_list = matches!(
                self.peek().map(|t| &t.kind),
                Some(TokenKind::Punctuation(crate::lexer::Punctuation::RParen))
            );

            if is_empty_list {
                // Empty list - just consume the closing paren
                let rparen_token_id = self.current_token_id();
                let rparen = self.advance().ok_or_else(|| {
                    ParseError::unexpected_eof(
                        self.current_span(),
                        vec![") after IN list".to_string()],
                    )
                })?;
                let left_start = expr.span().start;
                let span = Span {
                    start: match not_span {
                        Some(s) => s.start.min(left_start),
                        None => left_start,
                    },
                    end: rparen.span.end,
                };

                let syntax_in_list = crate::syntax::SyntaxInList {
                    not_keyword: not_token_id,
                    in_keyword: in_token_id,
                    l_paren: lparen_token_id,
                    r_paren: rparen_token_id,
                    span: Span {
                        start: not_span.unwrap_or(in_tok.span).start,
                        end: rparen.span.end,
                    },
                };
                let syntax_id = self.syntax_arena.alloc_in_list(syntax_in_list);

                return Ok(AstExpr::InList {
                    node_id: self.id_gen.next(),
                    syntax_id,
                    expr: Box::new(expr),
                    list,
                    negated: not_span.is_some(),
                    span,
                });
            } else {
                loop {
                    let item = self.parse_expr()?;
                    list.push(item);

                    if let Some(next) = self.peek() {
                        if matches!(
                            next.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                        ) {
                            self.advance();
                            continue;
                        }
                    }
                    break;
                }
            }

            let rparen_token_id = self.current_token_id();
            let rparen = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec![") after IN list".to_string()])
            })?;
            if !matches!(
                rparen.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            ) {
                return Err(ParseError::unexpected_token(
                    rparen.span,
                    vec![")".to_string()],
                    Parser::token_description(rparen, self.source),
                ));
            }

            let left_start = expr.span().start;
            let span = Span {
                start: match not_span {
                    Some(s) => s.start.min(left_start),
                    None => left_start,
                },
                end: rparen.span.end,
            };

            let syntax_in_list = crate::syntax::SyntaxInList {
                not_keyword: not_token_id,
                in_keyword: in_token_id,
                l_paren: lparen_token_id,
                r_paren: rparen_token_id,
                span: Span {
                    start: not_span.unwrap_or(in_tok.span).start,
                    end: rparen.span.end,
                },
            };
            let syntax_id = self.syntax_arena.alloc_in_list(syntax_in_list);

            return Ok(AstExpr::InList {
                node_id: self.id_gen.next(),
                syntax_id,
                expr: Box::new(expr),
                list,
                negated: not_span.is_some(),
                span,
            });
        }

        // Check for [NOT] BETWEEN
        let is_not_followed_by_between = if matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
            let save_idx = self.idx;
            let _ = self.advance();
            let is_between = matches!(
                self.peek().map(|t| &t.kind),
                Some(TokenKind::Keyword(Keyword::Between))
            );
            self.idx = save_idx;
            is_between
        } else {
            false
        };

        if matches!(tok.kind, TokenKind::Keyword(Keyword::Between)) || is_not_followed_by_between {
            let mut not_span: Option<Span> = None;
            let mut not_token_id: Option<crate::cst::TokenId> = None;

            // Handle optional NOT before BETWEEN
            let first_token_id = self.current_token_id();
            let first_tok = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec!["BETWEEN".to_string()])
            })?;

            let (between_tok, between_token_id) = match &first_tok.kind {
                TokenKind::Keyword(Keyword::Not) => {
                    not_span = Some(first_tok.span);
                    not_token_id = Some(first_token_id);
                    let between_token_id = self.current_token_id();
                    let between_tok = self.advance().ok_or_else(|| {
                        ParseError::unexpected_eof(self.current_span(), vec!["BETWEEN".to_string()])
                    })?;
                    (between_tok, between_token_id)
                }
                TokenKind::Keyword(Keyword::Between) => (first_tok, first_token_id),
                _ => return Ok(expr), // Not actually a BETWEEN predicate
            };

            // Check for optional SYMMETRIC keyword (PG-specific)
            let symmetric_token_id = if let Some(next) = self.peek() {
                if matches!(next.kind, TokenKind::Identifier { .. })
                    && next.lexeme(self.source).eq_ignore_ascii_case("SYMMETRIC")
                {
                    let sym_token_id = self.current_token_id();
                    let _ = self.advance(); // consume SYMMETRIC
                    Some(sym_token_id)
                } else {
                    None
                }
            } else {
                None
            };

            // Parse lower bound (at additive precedence to avoid grabbing AND)
            let lower = self.parse_expr_bp(40)?;

            // Expect AND
            let and_token_id = self.current_token_id();
            let and_tok = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec!["AND".to_string()])
            })?;
            if !matches!(and_tok.kind, TokenKind::Keyword(Keyword::And)) {
                return Err(ParseError::unexpected_token(
                    and_tok.span,
                    vec!["AND".to_string()],
                    Parser::token_description(and_tok, self.source),
                ));
            }

            // Parse upper bound
            let upper = self.parse_expr_bp(40)?;

            let span = Span {
                start: expr.span().start,
                end: upper.span().end,
            };

            let syntax_between = crate::syntax::SyntaxBetweenExpr {
                not_keyword: not_token_id,
                between_keyword: between_token_id,
                symmetric_keyword: symmetric_token_id,
                and_keyword: and_token_id,
                span: Span {
                    start: not_span.unwrap_or(between_tok.span).start,
                    end: upper.span().end,
                },
            };
            let syntax_id = self.syntax_arena.alloc_between_expr(syntax_between);

            return Ok(AstExpr::Between {
                node_id: self.id_gen.next(),
                syntax_id,
                expr: Box::new(expr),
                lower: Box::new(lower),
                upper: Box::new(upper),
                negated: not_span.is_some(),
                span,
            });
        }

        // Check for [NOT] LIKE/ILIKE/RLIKE
        let is_not_followed_by_like = if matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
            let save_idx = self.idx;
            let _ = self.advance();
            let is_like = matches!(
                self.peek().map(|t| &t.kind),
                Some(TokenKind::Keyword(Keyword::Like))
                    | Some(TokenKind::Keyword(Keyword::Ilike))
                    | Some(TokenKind::Keyword(Keyword::Rlike))
                    | Some(TokenKind::Keyword(Keyword::Regexp))
            );
            self.idx = save_idx;
            is_like
        } else {
            false
        };

        let is_like_op = matches!(
            tok.kind,
            TokenKind::Keyword(Keyword::Like)
                | TokenKind::Keyword(Keyword::Ilike)
                | TokenKind::Keyword(Keyword::Rlike)
                | TokenKind::Keyword(Keyword::Regexp)
                | TokenKind::Operator(
                    crate::lexer::Operator::TildeTilde
                        | crate::lexer::Operator::TildeTildeStar
                        | crate::lexer::Operator::BangTildeTilde
                        | crate::lexer::Operator::BangTildeTildeStar
                )
        );

        if is_like_op || is_not_followed_by_like {
            let mut not_span: Option<Span> = None;

            // Handle optional NOT before LIKE
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
                let not_tok = self.advance().ok_or_else(|| {
                    ParseError::unexpected_eof(self.current_span(), vec!["NOT".to_string()])
                })?;
                not_span = Some(not_tok.span);
            }

            let like_tok = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(
                    self.current_span(),
                    vec!["LIKE/ILIKE/RLIKE".to_string()],
                )
            })?;

            let quantifier = self.like_quantifier();
            // Parse pattern - use parse_add_expr_in_mode to avoid recursion guard.
            // LIKE patterns are typically string literals or simple expressions,
            // never containing OR/AND which belong to the outer expression.
            let pattern = self.parse_add_expr_in_mode()?;

            // Check for optional ESCAPE clause (native or ODBC {escape 'c'})
            let escape = self.parse_optional_escape_clause()?;
            let (escape_clause, odbc_escape_span) = match escape {
                Some(esc) => (Some(esc.expr), esc.odbc_span),
                None => (None, None),
            };

            let end_pos = if let Some(sp) = odbc_escape_span {
                sp.end
            } else if let Some(esc) = &escape_clause {
                esc.span().end
            } else {
                pattern.span().end
            };

            let span = Span {
                start: expr.span().start,
                end: end_pos,
            };

            return Ok(AstExpr::Like {
                node_id: self.id_gen.next(),
                expr: Box::new(expr),
                not_span,
                like_kind_span: like_tok.span,
                quantifier,
                pattern: Box::new(pattern),
                escape_clause,
                odbc_escape_span,
                span,
            });
        }

        // Check for [NOT] SIMILAR TO
        let is_similar_to = if let TokenKind::Identifier { .. } = &tok.kind {
            tok.lexeme(self.source).eq_ignore_ascii_case("SIMILAR") && {
                let save_idx = self.idx;
                let _ = self.advance(); // consume SIMILAR
                let has_to = matches!(
                    self.peek().map(|t| &t.kind),
                    Some(TokenKind::Keyword(Keyword::To))
                );
                self.idx = save_idx;
                has_to
            }
        } else {
            false
        };

        let is_not_similar_to =
            if !is_similar_to && matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
                let save_idx = self.idx;
                let _ = self.advance(); // consume NOT
                if let Some(next) = self.peek() {
                    if let TokenKind::Identifier { .. } = &next.kind {
                        if next.lexeme(self.source).eq_ignore_ascii_case("SIMILAR") {
                            let _ = self.advance(); // consume SIMILAR
                            let has_to = matches!(
                                self.peek().map(|t| &t.kind),
                                Some(TokenKind::Keyword(Keyword::To))
                            );
                            self.idx = save_idx;
                            has_to
                        } else {
                            self.idx = save_idx;
                            false
                        }
                    } else {
                        self.idx = save_idx;
                        false
                    }
                } else {
                    self.idx = save_idx;
                    false
                }
            } else {
                false
            };

        if is_similar_to || is_not_similar_to {
            let mut not_span: Option<Span> = None;

            if is_not_similar_to {
                let not_tok = self.advance().ok_or_else(|| {
                    ParseError::unexpected_eof(self.current_span(), vec!["NOT".to_string()])
                })?;
                not_span = Some(not_tok.span);
            }

            let similar_tok = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec!["SIMILAR".to_string()])
            })?;
            let to_tok = self.advance().ok_or_else(|| {
                ParseError::unexpected_eof(self.current_span(), vec!["TO".to_string()])
            })?;
            let similar_to_span = Span {
                start: similar_tok.span.start,
                end: to_tok.span.end,
            };

            let pattern = self.parse_add_expr_in_mode()?;

            let escape = self.parse_optional_escape_clause()?;
            let (escape_clause, odbc_escape_span) = match escape {
                Some(esc) => (Some(esc.expr), esc.odbc_span),
                None => (None, None),
            };

            let end_pos = if let Some(sp) = odbc_escape_span {
                sp.end
            } else if let Some(esc) = &escape_clause {
                esc.span().end
            } else {
                pattern.span().end
            };

            let span = Span {
                start: expr.span().start,
                end: end_pos,
            };

            return Ok(AstExpr::SimilarTo {
                node_id: self.id_gen.next(),
                expr: Box::new(expr),
                not_span,
                similar_to_span,
                pattern: Box::new(pattern),
                escape_clause,
                odbc_escape_span,
                span,
            });
        }

        // No compound predicate found
        Ok(expr)
    }
}

impl Parser<'_> {
    /// Whether SQL Server's graph `MATCH (` starts at the current token.
    pub(crate) fn at_graph_match(&self) -> bool {
        self.dialect.supports_graph_match()
            && self.word_at(self.idx, "MATCH")
            && self
                .peek_ahead(1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
    }

    /// SQL Server's graph predicate, `MATCH` next:
    /// `MATCH (<pattern> [{AND | ,} <pattern>]…)`.
    pub(crate) fn parse_graph_match(&mut self) -> ParseResult<AstExpr> {
        let match_span = self
            .advance()
            .expect_invariant("MATCH checked by at_graph_match")
            .span;
        let open = self.expect_punct(Punctuation::LParen, "(")?;
        let mut patterns = vec![self.parse_graph_pattern()?];
        while self.take_graph_separator() {
            patterns.push(self.parse_graph_pattern()?);
        }
        let close = self.expect_punct(Punctuation::RParen, ")")?;
        Ok(AstExpr::GraphMatch {
            node_id: self.id_gen.next(),
            match_span,
            pattern_span: Span {
                start: open.start,
                end: close.end,
            },
            patterns,
            span: Span {
                start: match_span.start,
                end: close.end,
            },
        })
    }

    /// `AND` or `,` between two patterns or two paths, consumed.
    fn take_graph_separator(&mut self) -> bool {
        let separates = self.peek().is_some_and(|t| {
            matches!(
                t.kind,
                TokenKind::Keyword(Keyword::And) | TokenKind::Punctuation(Punctuation::Comma)
            )
        });
        if separates {
            self.advance().expect_invariant("separator checked by peek");
        }
        separates
    }

    /// One pattern of a graph `MATCH`: `SHORTEST_PATH(…)`,
    /// `LAST_NODE(a) = LAST_NODE(b)`, or a node and its fixed steps.
    fn parse_graph_pattern(&mut self) -> ParseResult<AstGraphPattern> {
        let opens_call = |p: &Self| {
            p.peek_ahead(1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
        };
        if self.word_at(self.idx, "SHORTEST_PATH") && opens_call(self) {
            let keyword_span = self
                .advance()
                .expect_invariant("SHORTEST_PATH checked by word_at")
                .span;
            self.expect_punct(Punctuation::LParen, "(")?;
            let mut paths = vec![self.parse_graph_path()?];
            while self.take_graph_separator() {
                paths.push(self.parse_graph_path()?);
            }
            let close = self.expect_punct(Punctuation::RParen, ")")?;
            return Ok(AstGraphPattern::ShortestPath {
                keyword_span,
                paths,
                span: Span {
                    start: keyword_span.start,
                    end: close.end,
                },
            });
        }
        let first = self.parse_graph_node()?;
        let equals = first.last_node_span.is_some()
            && self
                .peek()
                .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::Eq)));
        if equals {
            self.advance().expect_invariant("= checked by peek");
            let right = self.parse_graph_node()?;
            let span = Span {
                start: first.span.start,
                end: right.span.end,
            };
            return Ok(AstGraphPattern::LastNodesEqual {
                left: first,
                right,
                span,
            });
        }
        let mut steps = Vec::new();
        while let Some((direction, edge, edge_span)) = self.parse_graph_edge()? {
            let node = self.parse_graph_node()?;
            let span = Span {
                start: edge_span.start,
                end: node.span.end,
            };
            steps.push(AstGraphStep {
                direction,
                edge,
                node,
                span,
            });
        }
        let Some(last) = steps.last() else {
            return Err(ParseError::unexpected_token(
                self.current_span(),
                vec!["-(".to_string(), "<-(".to_string()],
                self.peek()
                    .map_or_else(String::new, |t| Parser::token_description(t, self.source)),
            ));
        };
        let span = Span {
            start: first.span.start,
            end: last.span.end,
        };
        Ok(AstGraphPattern::Steps { first, steps, span })
    }

    /// A node of a graph pattern: `LAST_NODE(alias)` or an alias.
    fn parse_graph_node(&mut self) -> ParseResult<AstGraphNode> {
        let last_node = self.word_at(self.idx, "LAST_NODE")
            && self
                .peek_ahead(1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
        if !last_node {
            let alias = self.parse_graph_alias()?;
            return Ok(AstGraphNode {
                span: alias.span,
                alias,
                last_node_span: None,
            });
        }
        let keyword = self
            .advance()
            .expect_invariant("LAST_NODE checked by word_at")
            .span;
        self.expect_punct(Punctuation::LParen, "(")?;
        let alias = self.parse_graph_alias()?;
        let close = self.expect_punct(Punctuation::RParen, ")")?;
        Ok(AstGraphNode {
            alias,
            last_node_span: Some(keyword),
            span: Span {
                start: keyword.start,
                end: close.end,
            },
        })
    }

    /// A node's or an edge's table name or alias.
    fn parse_graph_alias(&mut self) -> ParseResult<AstIdentifier> {
        let tok = self.advance().ok_or_else(|| {
            ParseError::unexpected_eof(self.current_span(), vec!["name".to_string()])
        })?;
        if !self.can_be_identifier_token(tok) {
            return Err(ParseError::unexpected_token(
                tok.span,
                vec!["name".to_string()],
                Parser::token_description(tok, self.source),
            ));
        }
        Ok(AstIdentifier {
            node_id: self.id_gen.next(),
            span: tok.span,
            kind: AstIdentifierKind::Name,
            templated: None,
        })
    }

    /// An edge at the current token, `-(edge)->` or `<-(edge)-`, consumed
    /// with its direction and span; `None`, consuming nothing, where no
    /// arrow starts here.
    fn parse_graph_edge(
        &mut self,
    ) -> ParseResult<Option<(AstGraphDirection, AstIdentifier, Span)>> {
        let at = |p: &Self, n: usize, of: fn(&TokenKind) -> bool| {
            p.peek_ahead(n).is_some_and(|t| of(&t.kind))
        };
        let lt = |k: &TokenKind| matches!(k, TokenKind::Operator(Operator::Lt));
        let minus = |k: &TokenKind| matches!(k, TokenKind::Operator(Operator::Minus));
        let open = |k: &TokenKind| matches!(k, TokenKind::Punctuation(Punctuation::LParen));
        let direction = if at(self, 0, lt) && at(self, 1, minus) {
            AstGraphDirection::Incoming
        } else if at(self, 0, minus) && at(self, 1, open) {
            AstGraphDirection::Outgoing
        } else {
            return Ok(None);
        };
        let start = self.current_span().start;
        if direction == AstGraphDirection::Incoming {
            self.expect_operator(Operator::Lt, "<")?;
        }
        self.expect_operator(Operator::Minus, "-")?;
        self.expect_punct(Punctuation::LParen, "(")?;
        let edge = self.parse_graph_alias()?;
        self.expect_punct(Punctuation::RParen, ")")?;
        let end = match direction {
            AstGraphDirection::Outgoing => self.expect_operator(Operator::RightArrow, "->")?,
            AstGraphDirection::Incoming => self.expect_operator(Operator::Minus, "-")?,
        };
        Ok(Some((
            direction,
            edge,
            Span {
                start,
                end: end.end,
            },
        )))
    }

    /// A path of any length inside `SHORTEST_PATH`: `node(<edge> <node>…)`
    /// then its quantifier, or `(<node> <edge>…)`, its quantifier, then a
    /// node.
    fn parse_graph_path(&mut self) -> ParseResult<AstGraphPath> {
        let start = self.current_span().start;
        let anchor_first = !self
            .peek()
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
        let leading = match anchor_first {
            true => Some(self.parse_graph_node()?),
            false => None,
        };
        self.expect_punct(Punctuation::LParen, "(")?;
        let mut repeated = Vec::new();
        loop {
            let closes = self
                .peek()
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)));
            if closes && !repeated.is_empty() {
                break;
            }
            let step = match anchor_first {
                true => {
                    let Some((direction, edge, edge_span)) = self.parse_graph_edge()? else {
                        return Err(ParseError::unexpected_token(
                            self.current_span(),
                            vec!["-(".to_string(), "<-(".to_string()],
                            self.peek().map_or_else(String::new, |t| {
                                Parser::token_description(t, self.source)
                            }),
                        ));
                    };
                    let node = self.parse_graph_node()?;
                    let span = Span {
                        start: edge_span.start,
                        end: node.span.end,
                    };
                    AstGraphStep {
                        direction,
                        edge,
                        node,
                        span,
                    }
                }
                false => {
                    let node = self.parse_graph_node()?;
                    let Some((direction, edge, edge_span)) = self.parse_graph_edge()? else {
                        return Err(ParseError::unexpected_token(
                            self.current_span(),
                            vec!["-(".to_string(), "<-(".to_string()],
                            self.peek().map_or_else(String::new, |t| {
                                Parser::token_description(t, self.source)
                            }),
                        ));
                    };
                    let span = Span {
                        start: node.span.start,
                        end: edge_span.end,
                    };
                    AstGraphStep {
                        direction,
                        edge,
                        node,
                        span,
                    }
                }
            };
            repeated.push(step);
        }
        self.expect_punct(Punctuation::RParen, ")")?;
        let quantifier = self.parse_graph_quantifier()?;
        let anchor = match leading {
            Some(node) => node,
            None => self.parse_graph_node()?,
        };
        let end = match anchor_first {
            true => self.last_consumed_end(),
            false => anchor.span.end,
        };
        Ok(AstGraphPath {
            anchor,
            anchor_first,
            repeated,
            quantifier,
            span: Span { start, end },
        })
    }

    /// The end of the token consumed last.
    fn last_consumed_end(&self) -> u32 {
        self.idx
            .checked_sub(1)
            .and_then(|at| self.tokens.get(at))
            .map_or(0, |t| t.span.end)
    }

    /// A path's quantifier: `+`, or `{1, n}`.
    fn parse_graph_quantifier(&mut self) -> ParseResult<AstGraphQuantifier> {
        let plus = self
            .peek()
            .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::Plus)));
        if plus {
            let span = self.advance().expect_invariant("+ checked by peek").span;
            return Ok(AstGraphQuantifier::OnceOrMore(span));
        }
        let open = self.expect_punct(Punctuation::LCurly, "{")?;
        let number = |p: &mut Self| -> ParseResult<Span> {
            let tok = p.advance().ok_or_else(|| {
                ParseError::unexpected_eof(p.current_span(), vec!["number".to_string()])
            })?;
            if !matches!(tok.kind, TokenKind::Literal(LiteralKind::Number)) {
                return Err(ParseError::unexpected_token(
                    tok.span,
                    vec!["number".to_string()],
                    Parser::token_description(tok, p.source),
                ));
            }
            Ok(tok.span)
        };
        number(self)?;
        self.expect_punct(Punctuation::Comma, ",")?;
        let most = number(self)?;
        let close = self.expect_punct(Punctuation::RCurly, "}")?;
        Ok(AstGraphQuantifier::UpTo {
            span: Span {
                start: open.start,
                end: close.end,
            },
            most,
        })
    }
}
