// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for the EXPLAIN statement.
//!
//! Handles all forms:
//! - `EXPLAIN <stmt>`
//! - `EXPLAIN ANALYZE VERBOSE <stmt>` (words, each an option)
//! - `EXPLAIN (option [, ...]) <stmt>`
//! - `EXPLAIN [ANALYZE] FORMAT = name <stmt>` (MySQL)
//!
//! Options can be bare names (`ANALYZE, COSTS`) or key-value (`ANALYZE true, BUFFERS false`).

use crate::ast::types::{AstExplain, AstExplainAnalyze, AstStmt};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult};
use crate::lexer::{Punctuation, Span, Token, TokenKind};
use crate::parser::core::Parser;

/// Words written before an explained statement, each an option:
/// PostgreSQL's `ANALYZE` and `VERBOSE` (`ANALYSE` its other spelling),
/// Databricks' modes.
const OPTION_WORDS: &[&str] = &[
    "ANALYZE",
    "ANALYSE",
    "VERBOSE",
    "EXTENDED",
    "CODEGEN",
    "COST",
    "FORMATTED",
];

/// Whether `token` is the name of the `ANALYZE` option.
fn names_analyze(token: &Token, source: &str) -> bool {
    let word = token.lexeme(source);
    word.eq_ignore_ascii_case("ANALYZE") || word.eq_ignore_ascii_case("ANALYSE")
}

/// The `ANALYZE` option `tokens`, one option of a parenthesized list,
/// write: its name, then its value. Off where the value is `false`, `off`
/// or `0`.
fn analyze_option(tokens: &[&Token], source: &str) -> Option<AstExplainAnalyze> {
    let (name, value) = tokens.split_first()?;
    if !names_analyze(name, source) {
        return None;
    }
    let off = match value {
        [word] => ["false", "off", "0"]
            .iter()
            .any(|off| word.lexeme(source).eq_ignore_ascii_case(off)),
        [] | [_, _, ..] => false,
    };
    let end = value.last().map_or(name.span.end, |last| last.span.end);
    Some(AstExplainAnalyze {
        span: Span {
            start: name.span.start,
            end,
        },
        on: !off,
    })
}

impl<'a> Parser<'a> {
    /// Parse an EXPLAIN statement.
    ///
    /// Called when the current token is an Identifier with lexeme "EXPLAIN".
    pub(crate) fn try_parse_explain_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("explain")?;

        // Consume EXPLAIN
        let explain_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected EXPLAIN keyword".to_string(),
                },
            )
        })?;
        let explain_span = explain_tok.span;

        let (options_span, analyze) = self.parse_explain_options()?;
        let inner_stmt = self.parse_explain_inner_stmt()?;

        let stmt_end = inner_stmt.span().end;
        let span = Span {
            start: explain_span.start,
            end: stmt_end,
        };

        let node_id = self.id_gen.next();

        let ast = AstExplain {
            node_id,
            span,
            explain_span,
            options_span,
            analyze,
            inner_stmt: Box::new(inner_stmt),
        };
        Ok(AstStmt::Explain(Box::new(ast)))
    }

    /// The options before the explained statement: the span they cover and
    /// the `ANALYZE` option among them. A parenthesized list, MySQL's
    /// `[ANALYZE] FORMAT = name`, or words each an option where a statement
    /// follows them; none where none is written.
    fn parse_explain_options(&mut self) -> ParseResult<(Option<Span>, Option<AstExplainAnalyze>)> {
        let next = match self.peek_non_trivia() {
            Some(tok) => tok,
            None => return Ok((None, None)),
        };

        match next.kind {
            // Parenthesized options: EXPLAIN (ANALYZE, COSTS, VERBOSE, FORMAT JSON) ...
            TokenKind::Punctuation(Punctuation::LParen) => {
                let lparen = self.advance().expect_invariant("( peeked above");
                let start = lparen.span.start;
                let mut depth: u32 = 1;
                let mut last_end = lparen.span.end;
                let mut analyze = None;
                // The tokens of the option being read; a comma at the
                // list's own depth, or its `)`, ends it.
                let mut option: Vec<&'a Token> = Vec::new();
                while depth > 0 {
                    let tok = self.advance().ok_or_else(|| {
                        ParseError::new(
                            Span {
                                start,
                                end: last_end,
                            },
                            ParseErrorKind::InvalidStatement {
                                message: "Unterminated EXPLAIN options list — missing ')'"
                                    .to_string(),
                            },
                        )
                    })?;
                    last_end = tok.span.end;
                    match tok.kind {
                        TokenKind::Punctuation(Punctuation::LParen) => depth += 1,
                        TokenKind::Punctuation(Punctuation::RParen) => depth -= 1,
                        _ => {}
                    }
                    let ends_option = depth == 0
                        || (depth == 1
                            && matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)));
                    if ends_option {
                        analyze = analyze.or(analyze_option(&option, self.source));
                        option.clear();
                    } else if !matches!(tok.kind, TokenKind::LineComment | TokenKind::BlockComment)
                    {
                        option.push(tok);
                    }
                }

                Ok((
                    Some(Span {
                        start,
                        end: last_end,
                    }),
                    analyze,
                ))
            }

            // MySQL's `[ANALYZE] FORMAT = name` before the statement.
            TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                if self.explain_format_end(self.idx).is_some() =>
            {
                let start = next.span.start;
                let Some(end) = self.explain_format_end(self.idx) else {
                    return Ok((None, None));
                };
                let analyze = names_analyze(next, self.source).then_some(AstExplainAnalyze {
                    span: next.span,
                    on: true,
                });
                let last = self.tokens[end - 1].span.end;
                self.idx = end;
                Ok((Some(Span { start, end: last }), analyze))
            }

            // Words, each an option, where a statement follows them:
            // `EXPLAIN ANALYZE VERBOSE DELETE …`, `EXPLAIN FORMATTED SELECT …`.
            TokenKind::Identifier { .. } | TokenKind::Keyword(_) => {
                let saved_idx = self.idx;
                let mut words: Vec<&'a Token> = Vec::new();
                while let Some(tok) = self.peek_non_trivia() {
                    let option_word = matches!(
                        tok.kind,
                        TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                    ) && OPTION_WORDS
                        .iter()
                        .any(|word| tok.lexeme(self.source).eq_ignore_ascii_case(word));
                    if !option_word {
                        break;
                    }
                    words.push(self.advance().expect_invariant("option word peeked above"));
                }
                let statement_follows = self
                    .peek_non_trivia()
                    .is_some_and(|tok| self.is_explain_inner_stmt_start(tok));
                match (words.first(), words.last()) {
                    (Some(first), Some(last)) if statement_follows => {
                        let analyze = words
                            .iter()
                            .find(|word| names_analyze(word, self.source))
                            .map(|word| AstExplainAnalyze {
                                span: word.span,
                                on: true,
                            });
                        Ok((
                            Some(Span {
                                start: first.span.start,
                                end: last.span.end,
                            }),
                            analyze,
                        ))
                    }
                    // Not options: the statement's own words.
                    (Some(_) | None, Some(_) | None) => {
                        self.idx = saved_idx;
                        Ok((None, None))
                    }
                }
            }

            _ => Ok((None, None)),
        }
    }

    /// Check if a token can start an inner statement for EXPLAIN.
    /// The index past `[ANALYZE] FORMAT = name` at `i` where a statement
    /// EXPLAIN reads follows it.
    fn explain_format_end(&self, i: usize) -> Option<usize> {
        let at = self.words_end(i, &["ANALYZE"]).unwrap_or(i);
        let format = self.words_end(at, &["FORMAT"])?;
        let end = self
            .eq_value_end(format)
            .filter(|&end| end == format + 2 && self.is_word_at(format + 1))?;
        self.tokens
            .get(end)
            .is_some_and(|t| self.is_explain_inner_stmt_start(t))
            .then_some(end)
    }

    fn is_explain_inner_stmt_start(&self, tok: &crate::lexer::Token) -> bool {
        use crate::lexer::Keyword;
        matches!(
            tok.kind,
            TokenKind::Keyword(Keyword::Select)
                | TokenKind::Keyword(Keyword::Insert)
                | TokenKind::Keyword(Keyword::Update)
                | TokenKind::Keyword(Keyword::Delete)
                | TokenKind::Keyword(Keyword::Merge)
                | TokenKind::Keyword(Keyword::With)
                | TokenKind::Keyword(Keyword::Create)
                | TokenKind::Keyword(Keyword::Values)
                | TokenKind::Keyword(Keyword::Execute)
                | TokenKind::Keyword(Keyword::Declare)
        )
    }

    /// Parse the inner statement of EXPLAIN.
    fn parse_explain_inner_stmt(&mut self) -> ParseResult<AstStmt> {
        let next = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected a statement after EXPLAIN".to_string(),
                },
            )
        })?;

        if !self.is_explain_inner_stmt_start(next) {
            return Err(ParseError::new(
                next.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected a statement EXPLAIN reads after EXPLAIN, found '{}'",
                        next.lexeme(self.source)
                    ),
                },
            ));
        }

        // Delegate to the main statement parser — it will parse SELECT/INSERT/etc.
        self.parse_flow_statement()
    }
}
