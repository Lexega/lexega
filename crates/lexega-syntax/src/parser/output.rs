// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use crate::ast::{AstOutputClause, AstOutputInto};
use crate::error::{ExpectInvariant, ParseResult};
use crate::lexer::{Keyword, Punctuation, Span, TokenKind};
use crate::parser::core::Parser;

impl<'a> Parser<'a> {
    /// Parse optional OUTPUT clause used by MSSQL DML statements: `OUTPUT …
    /// [INTO target [(cols)]]`, and after an `INTO` a second `OUTPUT …`
    /// whose rows go to the client.
    ///
    /// The parser is permissive and span-based: it consumes OUTPUT and all tokens
    /// until one of the provided boundary keywords is found at paren depth 0,
    /// or statement terminators (; / EOF).
    pub(crate) fn try_parse_output_clause(
        &mut self,
        boundary_keywords: &[Keyword],
    ) -> ParseResult<Option<AstOutputClause>> {
        let output_tok = match self.peek_non_trivia() {
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Output)) => tok,
            _ => return Ok(None),
        };

        let output_start = output_tok.span.start;
        let mut end = output_tok.span.end;
        self.advance();

        // The list's items, read as a `RETURNING` list's are; the clause is
        // read below as written. Items not read so leave the list empty.
        let (items_at, errors) = (self.idx, self.recovery_errors.len());
        let items = match self.returned_items() {
            Ok(items) => items,
            Err(e) if e.kind.is_resource_exhaustion() => return Err(e),
            Err(_) => Vec::new(),
        };
        self.idx = items_at;
        self.recovery_errors.truncate(errors);

        let mut paren_depth: i32 = 0;
        let mut into: Option<AstOutputInto> = None;
        let mut second_output: Option<Span> = None;
        while let Some(tok) = self.peek_non_trivia() {
            if paren_depth == 0
                && into.is_none()
                && matches!(tok.kind, TokenKind::Keyword(Keyword::Into))
            {
                self.advance();
                let read = self.parse_output_into(tok.span)?;
                end = read.span.end;
                into = Some(read);
                continue;
            } else if paren_depth == 0
                && into.is_some()
                && second_output.is_none()
                && matches!(tok.kind, TokenKind::Keyword(Keyword::Output))
            {
                second_output = Some(tok.span);
                let consumed = self
                    .advance()
                    .expect_invariant("OUTPUT: token available after peek_non_trivia");
                end = consumed.span.end;
                continue;
            }
            match tok.kind {
                TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof => break,
                TokenKind::Punctuation(Punctuation::LParen) => {
                    paren_depth += 1;
                }
                TokenKind::Punctuation(Punctuation::RParen) => {
                    if paren_depth > 0 {
                        paren_depth -= 1;
                    }
                }
                TokenKind::Keyword(keyword)
                    if paren_depth == 0 && boundary_keywords.contains(&keyword) =>
                {
                    break;
                }
                _ => {}
            }
            // What starts a statement ends the list: T-SQL `INSERT … OUTPUT
            // inserted.id EXEC p`, whose rows the procedure gives.
            if paren_depth == 0 && self.should_stop_scan_at_statement_start(tok) {
                break;
            }

            let consumed = self
                .advance()
                .expect_invariant("OUTPUT: token available after peek_non_trivia");
            end = consumed.span.end;
        }

        let to_caller = match into {
            Some(_) => second_output,
            None => Some(output_tok.span),
        };
        Ok(Some(AstOutputClause {
            node_id: self.id_gen.next(),
            output_span: output_tok.span,
            span: Span {
                start: output_start,
                end,
            },
            into,
            to_caller,
            items,
        }))
    }

    /// `target [(cols)]` after an `OUTPUT` list's `INTO`, whose span starts
    /// at `into`.
    fn parse_output_into(&mut self, into: Span) -> ParseResult<AstOutputInto> {
        self.skip_trivia();
        let target = self.parse_object_ref()?;
        let mut end = target.span.end;
        let mut columns = Vec::new();
        let mut columns_span = None;
        let open = self
            .peek_non_trivia()
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
        if open {
            let open = self.idx;
            let close = self.closing_paren_or_err(open)?;
            columns = self.insert_column_entries(open, close);
            let close_span = self.tokens[close].span;
            columns_span = Some(Span {
                start: self.tokens[open].span.start,
                end: close_span.end,
            });
            end = close_span.end;
            self.idx = close + 1;
        }
        Ok(AstOutputInto {
            target,
            columns,
            columns_span,
            span: Span {
                start: into.start,
                end,
            },
        })
    }
}
