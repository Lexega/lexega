// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! CREATE/ALTER/DROP PIPE statement parsing (Snowflake)
//!
//! Pipe statements combine property-based DDL with an embedded AS <copy_statement>
//! body. Known properties (AUTO_INGEST, INTEGRATION, etc.) are captured as
//! individual spans; the COPY body is captured as a single span covering AS onwards.
//!
//! ## Token Reference
//!
//! | SQL Text | Token Kind | Notes |
//! |----------|------------|-------|
//! | PIPE | Identifier | NOT a keyword |
//! | AUTO_INGEST | Identifier | Bool property |
//! | AWS_SNS_TOPIC | Identifier | String property |
//! | INTEGRATION | Identifier | String property |
//! | ERROR_INTEGRATION | Identifier | String property |
//! | REFRESH | Identifier | ALTER action |
//! | PREFIX | Identifier | REFRESH option |
//! | MODIFIED_BEFORE | Identifier | REFRESH option |
//! | COMMENT | Keyword | String property |
//! | SET/UNSET | Keyword | ALTER action |
//! | TAG | Keyword | Clause modifier |
//! | AS | Keyword | Precedes COPY body |

use crate::ast::AstOrWord;
use crate::ast::{
    AstAlterPipe, AstAlterPipeAction, AstAlterPipeActionKind, AstCreatePipe, AstDropPipe, AstStmt,
    AstUnknownClause, UnknownKind,
};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Punctuation, Span, TokenKind};
use crate::parser::core::{parse_property_clause, Parser};
use crate::parser::tag::TagListShape;

// ============================================================================
// CREATE PIPE
// ============================================================================

/// Parse CREATE [OR REPLACE] PIPE [IF NOT EXISTS] name [properties...] AS copy_stmt
///
/// Entry: parser positioned at CREATE token.
pub(crate) fn try_parse_create_pipe(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("create_pipe")?;

    // Consume CREATE
    let create_tok = p
        .advance()
        .ok_or_eof(p.current_span(), vec!["CREATE".to_string()])?;
    let create_span = create_tok.span;
    let mut span = create_span;

    // Optional OR REPLACE
    let or_clause = p.parse_or_clause(&[AstOrWord::Replace])?;
    if let Some(clause) = or_clause.span {
        span.end = clause.end;
    }

    // PIPE identifier
    let pipe_tok = p
        .peek_non_trivia()
        .ok_or_eof(p.current_span(), vec!["PIPE".to_string()])?;
    if !pipe_tok.lexeme(p.source).eq_ignore_ascii_case("PIPE") {
        return Err(ParseError::new(
            pipe_tok.span,
            ParseErrorKind::InvalidStatement {
                message: format!("Expected PIPE, found '{}'", pipe_tok.lexeme(p.source)),
            },
        ));
    }
    let pipe_kw = p.advance().expect_invariant("PIPE consumed");
    let pipe_span = pipe_kw.span;
    span.end = pipe_span.end;

    // Optional IF NOT EXISTS
    let mut if_not_exists_span: Option<Span> = None;
    if let Some(tok) = p.peek_non_trivia() {
        if matches!(tok.kind, TokenKind::Keyword(Keyword::If)) {
            let if_tok = p.advance().expect_invariant("IF consumed");
            if let Some(not_tok) = p.peek_non_trivia() {
                if matches!(not_tok.kind, TokenKind::Keyword(Keyword::Not)) {
                    p.advance(); // NOT
                    if let Some(exists_tok) = p.peek_non_trivia() {
                        if matches!(exists_tok.kind, TokenKind::Keyword(Keyword::Exists)) {
                            let exists = p.advance().expect_invariant("EXISTS consumed");
                            if_not_exists_span = Some(Span {
                                start: if_tok.span.start,
                                end: exists.span.end,
                            });
                            span.end = exists.span.end;
                        }
                    }
                }
            }
        }
    }

    // Pipe name (qualified identifier)
    let name_span = p.parse_qualified_name_span()?;
    span.end = name_span.end;

    // Parse properties (before the AS keyword)
    let mut auto_ingest_span: Option<Span> = None;
    let mut aws_sns_topic_span: Option<Span> = None;
    let mut integration_span: Option<Span> = None;
    let mut error_integration_span: Option<Span> = None;
    let mut comment_span: Option<Span> = None;
    let mut as_span: Option<Span> = None;
    let mut copy: Option<Result<Box<AstStmt>, crate::ast::UnreadText>> = None;
    let mut extras: Vec<AstUnknownClause> = Vec::new();

    while let Some(tok) = p.peek_non_trivia() {
        if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Semi)) {
            break;
        }

        let lexeme = tok.lexeme(p.source);

        // AS keyword → everything after AS is the COPY body
        if matches!(tok.kind, TokenKind::Keyword(Keyword::As)) {
            let as_tok = p.advance().expect_invariant("AS consumed");
            as_span = Some(as_tok.span);

            // The body is the statement to the semicolon/EOF; text that is
            // not wholly one statement is kept as written.
            // One statement only where it ends where the pipe does: at a `;`
            // outside parentheses, or the end of the input.
            let ends_at = p.statement_end(p.idx);
            let parsed = p.try_read(|p| {
                let stmt = p.parse_statement().ok()?;
                (p.idx == ends_at).then_some(stmt)
            });
            match parsed {
                Some(stmt) => {
                    span.end = stmt.span().end;
                    copy = Some(Ok(Box::new(stmt)));
                }
                None => match p.record_unparsed_secrets_of(|p| {
                    p.record_paren_group_secrets_of(|p| p.consume_statement_rest())
                }) {
                    Some(text) => {
                        copy = Some(Err(crate::ast::UnreadText { span: text }));
                        span.end = text.end;
                    }
                    // AS followed by nothing
                    None => span.end = as_tok.span.end,
                },
            }
            break; // Nothing after COPY body
        }

        // COMMENT keyword
        if matches!(tok.kind, TokenKind::Keyword(Keyword::Comment)) {
            comment_span = Some(parse_property_clause(p)?);
            span.end = comment_span
                .as_ref()
                .expect_invariant("comment_span set above")
                .end;
            continue;
        }

        // Identifier-based properties
        if lexeme.eq_ignore_ascii_case("AUTO_INGEST") {
            auto_ingest_span = Some(parse_property_clause(p)?);
            span.end = auto_ingest_span
                .as_ref()
                .expect_invariant("auto_ingest_span set above")
                .end;
        } else if lexeme.eq_ignore_ascii_case("AWS_SNS_TOPIC") {
            aws_sns_topic_span = Some(parse_property_clause(p)?);
            span.end = aws_sns_topic_span
                .as_ref()
                .expect_invariant("aws_sns_topic_span set above")
                .end;
        } else if lexeme.eq_ignore_ascii_case("INTEGRATION") {
            integration_span = Some(parse_property_clause(p)?);
            span.end = integration_span
                .as_ref()
                .expect_invariant("integration_span set above")
                .end;
        } else if lexeme.eq_ignore_ascii_case("ERROR_INTEGRATION") {
            error_integration_span = Some(parse_property_clause(p)?);
            span.end = error_integration_span
                .as_ref()
                .expect_invariant("error_integration_span set above")
                .end;
        } else {
            // Unknown property — preserve via extras
            let introducer_span = tok.span;
            let prop_span = parse_property_clause(p)?;
            extras.push(AstUnknownClause {
                node_id: p.id_gen.next(),
                introducer: Some(introducer_span),
                text: crate::ast::UnreadText { span: prop_span },
                kind: UnknownKind::Property,
            });
            span.end = prop_span.end;
        }
    }
    Ok(AstStmt::CreatePipe(Box::new(AstCreatePipe {
        node_id: p.id_gen.next(),
        span,
        create_span,
        pipe_span,
        or_clause: or_clause.clause(),
        if_not_exists_span,
        name_span,
        auto_ingest_span,
        aws_sns_topic_span,
        integration_span,
        error_integration_span,
        comment_span,
        as_span,
        copy,
        extras,
    })))
}

// ============================================================================
// ALTER PIPE
// ============================================================================

/// Parse ALTER PIPE [IF EXISTS] name { action }
///
/// Entry: parser positioned at ALTER token.
pub(crate) fn try_parse_alter_pipe(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("alter_pipe")?;

    // Consume ALTER
    let alter_tok = p
        .advance()
        .ok_or_eof(p.current_span(), vec!["ALTER".to_string()])?;
    let alter_span = alter_tok.span;

    // PIPE identifier
    let pipe_tok = p
        .peek_non_trivia()
        .ok_or_eof(p.current_span(), vec!["PIPE".to_string()])?;
    if !pipe_tok.lexeme(p.source).eq_ignore_ascii_case("PIPE") {
        return Err(ParseError::new(
            pipe_tok.span,
            ParseErrorKind::InvalidStatement {
                message: format!("Expected PIPE, found '{}'", pipe_tok.lexeme(p.source)),
            },
        ));
    }
    let pipe_kw = p.advance().expect_invariant("PIPE consumed");
    let pipe_span = pipe_kw.span;

    // Optional IF EXISTS
    let mut if_exists_span: Option<Span> = None;
    if let Some(tok) = p.peek_non_trivia() {
        if matches!(tok.kind, TokenKind::Keyword(Keyword::If)) {
            let saved_idx = p.idx;
            let if_tok = p.advance().expect_invariant("IF consumed");
            if let Some(exists_tok) = p.peek_non_trivia() {
                if matches!(exists_tok.kind, TokenKind::Keyword(Keyword::Exists)) {
                    let exists = p.advance().expect_invariant("EXISTS consumed");
                    if_exists_span = Some(Span {
                        start: if_tok.span.start,
                        end: exists.span.end,
                    });
                } else {
                    p.idx = saved_idx;
                }
            } else {
                p.idx = saved_idx;
            }
        }
    }

    // Pipe name (qualified identifier)
    let name_span = p.parse_qualified_name_span()?;

    let (action, action_span) = parse_alter_pipe_action(p)?;

    let stmt_span = Span {
        start: alter_span.start,
        end: action_span.end,
    };
    Ok(AstStmt::AlterPipe(Box::new(AstAlterPipe {
        node_id: p.id_gen.next(),
        span: stmt_span,
        alter_span,
        pipe_span,
        if_exists_span,
        name_span,
        action_span,
        action,
    })))
}

/// Parse the action portion of ALTER PIPE.
fn parse_alter_pipe_action(p: &mut Parser<'_>) -> ParseResult<(AstAlterPipeAction, Span)> {
    let tok = p.peek_non_trivia().ok_or_eof(
        p.current_span(),
        vec!["action (SET, REFRESH, ...)".to_string()],
    )?;
    let action_start = tok.span.start;

    let kind = if matches!(tok.kind, TokenKind::Keyword(Keyword::Set)) {
        // SET: could be SET TAG or SET properties
        let set_tok = p.advance().expect_invariant("SET consumed");
        if let Some(next) = p.peek_non_trivia() {
            if matches!(next.kind, TokenKind::Keyword(Keyword::Tag)) {
                // SET TAG <tag_name> = '<value>' [, ...]
                let tag_tok = p.advance().expect_invariant("TAG consumed");
                let (list_span, tags) =
                    p.parse_tag_list_in_optional_parens(TagListShape::Assignments)?;
                AstAlterPipeActionKind::SetTag {
                    set_span: set_tok.span,
                    tag_span: tag_tok.span,
                    assignments_span: Span {
                        start: tag_tok.span.start,
                        end: list_span.end,
                    },
                    tags,
                }
            } else {
                // SET property = value [...]
                AstAlterPipeActionKind::Set {
                    set_span: set_tok.span,
                    properties_span: p.record_paren_group_secrets_of(|p| {
                        p.consume_to_statement_end(next.span.start)
                    }),
                }
            }
        } else {
            AstAlterPipeActionKind::Set {
                set_span: set_tok.span,
                properties_span: set_tok.span,
            }
        }
    } else if matches!(tok.kind, TokenKind::Keyword(Keyword::Unset)) {
        // UNSET TAG (...)
        let unset_tok = p.advance().expect_invariant("UNSET consumed");
        if let Some(next) = p.peek_non_trivia() {
            if matches!(next.kind, TokenKind::Keyword(Keyword::Tag)) {
                let tag_tok = p.advance().expect_invariant("TAG consumed");
                let (list_span, tags) = p.parse_tag_list_in_optional_parens(TagListShape::Names)?;
                AstAlterPipeActionKind::UnsetTag {
                    unset_span: unset_tok.span,
                    tag_span: tag_tok.span,
                    names_span: Span {
                        start: tag_tok.span.start,
                        end: list_span.end,
                    },
                    tags,
                }
            } else {
                // UNSET without TAG: an action the parser does not read.
                let rest = p.record_unparsed_secrets_of(|p| {
                    p.record_paren_group_secrets_of(|p| {
                        p.consume_to_statement_end(unset_tok.span.end)
                    })
                });
                AstAlterPipeActionKind::Unknown {
                    text: crate::ast::UnreadText {
                        span: Span {
                            start: unset_tok.span.start,
                            end: rest.end,
                        },
                    },
                }
            }
        } else {
            AstAlterPipeActionKind::UnsetTag {
                unset_span: unset_tok.span,
                tag_span: unset_tok.span,
                names_span: unset_tok.span,
                tags: Vec::new(),
            }
        }
    } else if tok.lexeme(p.source).eq_ignore_ascii_case("REFRESH") {
        // REFRESH [PREFIX = '<path>'] [MODIFIED_BEFORE = '<timestamp>']
        let refresh_tok = p.advance().expect_invariant("REFRESH consumed");
        let mut end = refresh_tok.span.end;

        // Optional key = value options after REFRESH
        while let Some(t) = p.peek_non_trivia() {
            if matches!(t.kind, TokenKind::Punctuation(Punctuation::Semi)) {
                break;
            }
            let lexeme = t.lexeme(p.source);
            if lexeme.eq_ignore_ascii_case("PREFIX")
                || lexeme.eq_ignore_ascii_case("MODIFIED_BEFORE")
            {
                let prop = parse_property_clause(p)?;
                end = prop.end;
            } else {
                // Unknown trailing token — consume
                let t = p.advance().expect_invariant("token peeked above");
                end = t.span.end;
            }
        }
        AstAlterPipeActionKind::Refresh {
            refresh_span: Span {
                start: refresh_tok.span.start,
                end,
            },
            options_span: if end > refresh_tok.span.end {
                Some(Span {
                    start: refresh_tok.span.end,
                    end,
                })
            } else {
                None
            },
        }
    } else {
        AstAlterPipeActionKind::Unknown {
            text: crate::ast::UnreadText {
                span: p.record_unparsed_secrets_of(|p| {
                    p.record_paren_group_secrets_of(|p| p.consume_statement_text())
                }),
            },
        }
    };

    let action_end = match &kind {
        AstAlterPipeActionKind::Unknown { text } => text.span.end,
        AstAlterPipeActionKind::Set {
            properties_span, ..
        } => properties_span.end,
        AstAlterPipeActionKind::SetTag {
            assignments_span, ..
        } => assignments_span.end,
        AstAlterPipeActionKind::UnsetTag { names_span, .. } => names_span.end,
        AstAlterPipeActionKind::Refresh { refresh_span, .. } => refresh_span.end,
    };

    let action_span = Span {
        start: action_start,
        end: action_end,
    };

    Ok((
        AstAlterPipeAction {
            span: action_span,
            kind,
        },
        action_span,
    ))
}

// ============================================================================
// DROP PIPE
// ============================================================================

/// Parse DROP PIPE [IF EXISTS] name
///
/// Entry: parser positioned at DROP token.
pub(crate) fn try_parse_drop_pipe(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("drop_pipe")?;

    // Consume DROP
    let drop_tok = p
        .advance()
        .ok_or_eof(p.current_span(), vec!["DROP".to_string()])?;
    let drop_span = drop_tok.span;

    // PIPE identifier
    let pipe_tok = p
        .peek_non_trivia()
        .ok_or_eof(p.current_span(), vec!["PIPE".to_string()])?;
    if !pipe_tok.lexeme(p.source).eq_ignore_ascii_case("PIPE") {
        return Err(ParseError::new(
            pipe_tok.span,
            ParseErrorKind::InvalidStatement {
                message: format!("Expected PIPE, found '{}'", pipe_tok.lexeme(p.source)),
            },
        ));
    }
    let pipe_kw = p.advance().expect_invariant("PIPE consumed");
    let pipe_span = pipe_kw.span;

    // Optional IF EXISTS
    let mut if_exists_span: Option<Span> = None;
    if let Some(tok) = p.peek_non_trivia() {
        if matches!(tok.kind, TokenKind::Keyword(Keyword::If)) {
            let saved_idx = p.idx;
            let if_tok = p.advance().expect_invariant("IF consumed");
            if let Some(exists_tok) = p.peek_non_trivia() {
                if matches!(exists_tok.kind, TokenKind::Keyword(Keyword::Exists)) {
                    let exists = p.advance().expect_invariant("EXISTS consumed");
                    if_exists_span = Some(Span {
                        start: if_tok.span.start,
                        end: exists.span.end,
                    });
                } else {
                    p.idx = saved_idx;
                }
            } else {
                p.idx = saved_idx;
            }
        }
    }

    // Pipe name (qualified identifier)
    let name_span = p.parse_qualified_name_span()?;

    let stmt_span = Span {
        start: drop_span.start,
        end: name_span.end,
    };
    Ok(AstStmt::DropPipe(Box::new(AstDropPipe {
        node_id: p.id_gen.next(),
        span: stmt_span,
        drop_span,
        pipe_span,
        if_exists_span,
        name_span,
    })))
}
