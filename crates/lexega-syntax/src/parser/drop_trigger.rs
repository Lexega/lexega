// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `DROP TRIGGER`, one reader for every dialect that has triggers:
//!
//! ```text
//! DROP TRIGGER [IF EXISTS] name [, ...] [ON { table | DATABASE | ALL SERVER }]
//!     [CASCADE | RESTRICT]
//! DROP EVENT TRIGGER [IF EXISTS] name [CASCADE | RESTRICT]
//! ```
//!
//! MySQL and T-SQL name the trigger alone; T-SQL takes a list, and `ON
//! DATABASE` or `ON ALL SERVER` for a DDL or logon trigger. PostgreSQL names
//! the table the trigger is on and takes `CASCADE` or `RESTRICT`; its event
//! trigger is on none.

use crate::ast::{AstCascadeMode, AstDropTrigger, AstStmt, AstTriggerOn};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult};
use crate::lexer::token::{Span, TokenKind};
use crate::lexer::{Keyword, Punctuation};
use crate::parser::core::Parser;

/// Parse a `DROP TRIGGER` statement, the parser standing at `DROP`.
pub(crate) fn parse_drop_trigger(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("drop_trigger")?;

    let start = expect_keyword(p, Keyword::Drop, "DROP")?.start;
    let drop_keyword = p.last_token_id();
    let event = p
        .peek_non_trivia()
        .is_some_and(|tok| tok.lexeme(p.source).eq_ignore_ascii_case("EVENT"));
    let event_keyword = event.then(|| {
        p.advance().expect_invariant("EVENT peeked above");
        p.last_token_id()
    });
    expect_keyword(p, Keyword::Trigger, "TRIGGER")?;
    let trigger_keyword = p.last_token_id();

    // IF EXISTS: both words, or neither.
    let mut if_keyword = None;
    let mut exists_keyword = None;
    if next_is_keyword(p, Keyword::If) {
        let before_if = p.idx;
        p.advance().expect_invariant("IF peeked above");
        let if_id = p.last_token_id();
        if next_is_keyword(p, Keyword::Exists) {
            p.advance().expect_invariant("EXISTS peeked above");
            if_keyword = Some(if_id);
            exists_keyword = Some(p.last_token_id());
        } else {
            p.idx = before_if;
        }
    }

    let mut trigger_names = vec![p.parse_qualified_name_span()?];
    while p
        .peek_non_trivia()
        .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)))
    {
        p.advance().expect_invariant("comma peeked above");
        trigger_names.push(p.parse_qualified_name_span()?);
    }
    let names_span = Span {
        start: trigger_names[0].start,
        end: trigger_names
            .last()
            .expect_invariant("first name pushed above")
            .end,
    };
    let mut end = names_span.end;

    // ON { DATABASE | ALL SERVER | table }
    let mut on_keyword = None;
    let mut on_scope_keywords = Vec::new();
    let mut on = None;
    if next_is_keyword(p, Keyword::On) {
        p.advance().expect_invariant("ON peeked above");
        on_keyword = Some(p.last_token_id());
        let next = p
            .peek_non_trivia()
            .ok_or_else(|| eof_err(p, "a table, DATABASE or ALL SERVER"))?;
        if next.lexeme(p.source).eq_ignore_ascii_case("DATABASE") {
            end = p
                .advance()
                .expect_invariant("DATABASE peeked above")
                .span
                .end;
            on_scope_keywords.push(p.last_token_id());
            on = Some(AstTriggerOn::Database);
        } else if matches!(next.kind, TokenKind::Keyword(Keyword::All)) {
            p.advance().expect_invariant("ALL peeked above");
            on_scope_keywords.push(p.last_token_id());
            let server = p.peek_non_trivia().ok_or_else(|| eof_err(p, "SERVER"))?;
            if !server.lexeme(p.source).eq_ignore_ascii_case("SERVER") {
                return Err(invalid(
                    server.span,
                    format!(
                        "Expected SERVER after ON ALL, found '{}'",
                        server.lexeme(p.source)
                    ),
                ));
            }
            end = p.advance().expect_invariant("SERVER peeked above").span.end;
            on_scope_keywords.push(p.last_token_id());
            on = Some(AstTriggerOn::AllServer);
        } else {
            let table = p.parse_qualified_name_span()?;
            end = table.end;
            on = Some(AstTriggerOn::Table(table));
        }
    }

    // CASCADE | RESTRICT
    let mut cascade_keyword = None;
    let mut cascade_mode = None;
    if let Some(tok) = p.peek_non_trivia() {
        let mode = if tok.lexeme(p.source).eq_ignore_ascii_case("CASCADE") {
            Some(AstCascadeMode::Cascade)
        } else if tok.lexeme(p.source).eq_ignore_ascii_case("RESTRICT") {
            Some(AstCascadeMode::Restrict)
        } else {
            None
        };
        if let Some(mode) = mode {
            end = p
                .advance()
                .expect_invariant("CASCADE or RESTRICT peeked above")
                .span
                .end;
            cascade_keyword = Some(p.last_token_id());
            cascade_mode = Some(mode);
        }
    }

    let span = Span { start, end };
    let syntax_id = p
        .syntax_arena
        .alloc_drop_trigger_stmt(crate::syntax::SyntaxDropTriggerStmt {
            drop_keyword,
            event_keyword,
            trigger_keyword,
            if_keyword,
            exists_keyword,
            names_span,
            on_keyword,
            on_scope_keywords,
            cascade_keyword,
            span,
        });
    Ok(AstStmt::DropTrigger(Box::new(AstDropTrigger {
        node_id: p.id_gen.next(),
        span,
        syntax_id: Some(syntax_id),
        event,
        if_exists: exists_keyword.is_some(),
        trigger_names,
        on,
        cascade_mode,
    })))
}

fn next_is_keyword(p: &mut Parser<'_>, keyword: Keyword) -> bool {
    p.peek_non_trivia()
        .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(k) if k == keyword))
}

/// The span of the keyword `keyword`, taken; an error where another token
/// stands there.
fn expect_keyword(p: &mut Parser<'_>, keyword: Keyword, label: &str) -> ParseResult<Span> {
    let tok = p.peek_non_trivia().ok_or_else(|| eof_err(p, label))?;
    if !matches!(tok.kind, TokenKind::Keyword(k) if k == keyword) {
        return Err(invalid(
            tok.span,
            format!("Expected {label}, found '{}'", tok.lexeme(p.source)),
        ));
    }
    Ok(p.advance().expect_invariant("keyword peeked above").span)
}

fn eof_err(p: &Parser<'_>, expected: &str) -> ParseError {
    invalid(
        p.current_span(),
        format!("Expected {expected}, found end of input"),
    )
}

fn invalid(span: Span, message: String) -> ParseError {
    ParseError::new(span, ParseErrorKind::InvalidStatement { message })
}
