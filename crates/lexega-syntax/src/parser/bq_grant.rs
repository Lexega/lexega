// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! BigQuery `GRANT` and `REVOKE` typed parser.
//!
//! Parses `AstStmt::Grant` into typed [`AstGrant`], and `AstStmt::Revoke`
//! into typed [`AstRevoke`], for the BigQuery IAM-role grammar:
//!
//! ```text
//! GRANT `<role>` [, `<role>` ...]
//!   ON <resource_type> <resource_name>
//!   TO "<principal>" [, "<principal>" ...]
//! REVOKE `<role>` [, `<role>` ...]
//!   ON <resource_type> <resource_name>
//!   FROM "<principal>" [, "<principal>" ...]
//! ```
//!
//! `<role>` is a backtick-quoted IAM role (`\`roles/bigquery.dataViewer\``)
//! preserved verbatim on [`AstPrivilegeKind::Other`].
//!
//! `<resource_type>` is one of `SCHEMA` / `TABLE` / `VIEW` / etc. —
//! mapped to the corresponding [`AstObjectKind`] when recognized,
//! `Other { lexemes: [<class>] }` otherwise.
//!
//! `<principal>` is a string literal: `"user:..."`, `"group:..."`,
//! `"serviceAccount:..."`, `"allUsers"`, `"allAuthenticatedUsers"`,
//! `"domain:..."`. Each becomes one [`AstGrantee::Role`] with
//! `name_span` covering the string literal. Consumers that normalize
//! grantee names can treat `allUsers` and `allAuthenticatedUsers` as the
//! everyone-principal (`PUBLIC` in other dialects).
//!
//! No `WITH GRANT OPTION` clause exists in BigQuery IAM; the parser
//! does not look for it.

use crate::ast::{
    AstGrant, AstGrantObject, AstGrantShape, AstGrantee, AstObjectKind, AstPrivilege,
    AstPrivilegeGrantBody, AstPrivilegeKind, AstPrivilegeList, AstPrivilegeRevokeBody, AstRevoke,
    AstRevokeShape, AstStmt,
};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult};
use crate::lexer::token::{Span, TokenKind};
use crate::lexer::{Keyword, Punctuation};
use crate::parser::core::Parser;
use crate::parser::grant::{body_start_pos_after, current_position, expect_keyword};

/// Parse a BigQuery `GRANT ...` statement. Always succeeds: typed-parse
/// failure degrades the body to `AstGrantShape::Unparsed`.
pub(crate) fn parse_grant_bq(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("bq_grant")?;

    let grant_kw = expect_keyword(p, Keyword::Grant, "GRANT")?;
    let stmt_start = grant_kw.span.start;
    let keyword_span = grant_kw.span;
    let body_start_idx = p.idx;
    let body_start_pos = body_start_pos_after(grant_kw);

    let shape = match try_parse_privilege_body(p) {
        Ok(body) => AstGrantShape::Privilege(body),
        Err(_) => {
            p.idx = body_start_idx;
            let body_end = p
                .record_unparsed_secrets_of(|p| p.consume_statement_text())
                .end;
            AstGrantShape::Unparsed {
                body: crate::ast::UnreadText {
                    span: Span {
                        start: body_start_pos,
                        end: body_end,
                    },
                },
            }
        }
    };

    let span_end = current_position(p);

    Ok(AstStmt::Grant(Box::new(AstGrant {
        node_id: p.id_gen.next(),
        span: Span {
            start: stmt_start,
            end: span_end,
        },
        keyword_span,
        shape,
        semicolon_token: None,
    })))
}

/// Parse a BigQuery `REVOKE ...` statement. Always succeeds: typed-parse
/// failure degrades the body to `AstRevokeShape::Unparsed`.
pub(crate) fn parse_revoke_bq(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("bq_revoke")?;

    let revoke_kw = expect_keyword(p, Keyword::Revoke, "REVOKE")?;
    let stmt_start = revoke_kw.span.start;
    let keyword_span = revoke_kw.span;
    let body_start_idx = p.idx;
    let body_start_pos = body_start_pos_after(revoke_kw);

    let shape = match parse_bq_body(p, Keyword::From, "FROM") {
        Ok(body) => AstRevokeShape::Privilege(AstPrivilegeRevokeBody {
            privileges: body.privileges,
            objects: vec![body.object],
            implied_securable: None,
            grantees: body.grantees,
            grantor: None,
            for_operations: None,
        }),
        Err(_) => {
            p.idx = body_start_idx;
            let body_end = p
                .record_unparsed_secrets_of(|p| p.consume_statement_text())
                .end;
            AstRevokeShape::Unparsed {
                body: crate::ast::UnreadText {
                    span: Span {
                        start: body_start_pos,
                        end: body_end,
                    },
                },
            }
        }
    };

    let span_end = current_position(p);

    Ok(AstStmt::Revoke(Box::new(AstRevoke {
        node_id: p.id_gen.next(),
        span: Span {
            start: stmt_start,
            end: span_end,
        },
        keyword_span,
        option_for: None,
        shape,
        cascade_mode: None,
        semicolon_token: None,
    })))
}

fn try_parse_privilege_body(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeGrantBody> {
    let body = parse_bq_body(p, Keyword::To, "TO")?;
    Ok(AstPrivilegeGrantBody {
        privileges: body.privileges,
        objects: vec![body.object],
        implied_securable: None,
        grantees: body.grantees,
        // BigQuery IAM has no WITH GRANT OPTION equivalent.
        with_grant_option: None,
        grantor: None,
        for_operations: None,
    })
}

/// The roles, resource and principals of a `GRANT` or `REVOKE`.
struct BqBody {
    privileges: AstPrivilegeList,
    object: AstGrantObject,
    grantees: Vec<AstGrantee>,
}

/// `<roles> ON <resource> <keyword> <principals>`: `TO` for a `GRANT`,
/// `FROM` for a `REVOKE`.
fn parse_bq_body(p: &mut Parser<'_>, keyword: Keyword, written: &str) -> ParseResult<BqBody> {
    let privileges = parse_bq_role_list(p)?;
    expect_keyword(p, Keyword::On, "ON")?;
    let object = parse_bq_grant_object(p)?;
    expect_keyword(p, keyword, written)?;

    let mut grantees: Vec<AstGrantee> = Vec::new();
    grantees.push(parse_bq_grantee(p)?);
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        let _ = p.advance();
        grantees.push(parse_bq_grantee(p)?);
    }
    Ok(BqBody {
        privileges,
        object,
        grantees,
    })
}

// ---------------------------------------------------------------------------
// IAM role list — `roles/X`, comma-separated.
// ---------------------------------------------------------------------------

fn parse_bq_role_list(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeList> {
    let first_span = p.current_span();
    let mut privileges: Vec<AstPrivilege> = Vec::new();
    privileges.push(parse_bq_role(p)?);
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        let _ = p.advance();
        privileges.push(parse_bq_role(p)?);
    }
    let end = privileges
        .last()
        .expect_invariant("at least one role parsed")
        .span
        .end;
    Ok(AstPrivilegeList {
        all: None,
        privileges,
        span: Span {
            start: first_span.start,
            end,
        },
    })
}

fn parse_bq_role(p: &mut Parser<'_>) -> ParseResult<AstPrivilege> {
    let first = p.peek_non_trivia().ok_or_else(|| eof_err(p))?;
    if !p.can_be_identifier_token(first) {
        return Err(ParseError::new(
            first.span,
            ParseErrorKind::InvalidStatement {
                message: format!(
                    "Expected backticked IAM role, found '{}'",
                    first.lexeme(p.source)
                ),
            },
        ));
    }
    let consumed = p.advance().expect_invariant("role identifier");
    let lex = consumed.lexeme(p.source).to_string();
    Ok(AstPrivilege {
        kind: AstPrivilegeKind::Other { lexemes: vec![lex] },
        span: consumed.span,
    })
}

// ---------------------------------------------------------------------------
// Resource object — `<class> <name>`.
// ---------------------------------------------------------------------------

fn parse_bq_grant_object(p: &mut Parser<'_>) -> ParseResult<AstGrantObject> {
    let class_tok = p.peek_non_trivia().ok_or_else(|| eof_err(p))?;
    let class_lex = class_tok.lexeme(p.source).to_uppercase();
    let class_span = class_tok.span;
    let _ = p.advance();

    let object_kind = bq_class_to_object_kind(&class_lex);
    let name_span = p.parse_qualified_name_span()?;

    Ok(AstGrantObject::Single {
        object_kind,
        kind_span: Some(class_span),
        name_span,
        function_signature: None,
        class: None,
    })
}

fn bq_class_to_object_kind(class_lex: &str) -> AstObjectKind {
    match class_lex {
        "SCHEMA" => AstObjectKind::Schema,
        "TABLE" => AstObjectKind::Table,
        "VIEW" => AstObjectKind::View,
        "EXTERNAL TABLE" => AstObjectKind::ExternalTable,
        other => AstObjectKind::Other {
            lexemes: vec![other.to_string()],
        },
    }
}

// ---------------------------------------------------------------------------
// Grantee — string-literal IAM principal.
// ---------------------------------------------------------------------------

fn parse_bq_grantee(p: &mut Parser<'_>) -> ParseResult<AstGrantee> {
    let tok = p.peek_non_trivia().ok_or_else(|| eof_err(p))?;
    // BigQuery principals are string literals: "user:...", "group:...",
    // "serviceAccount:...", "domain:...", "allUsers", "allAuthenticatedUsers".
    let is_string = tok.kind.is_string_literal();
    if !is_string && !p.can_be_identifier_token(tok) {
        return Err(ParseError::new(
            tok.span,
            ParseErrorKind::InvalidStatement {
                message: format!(
                    "Expected BigQuery principal string, found '{}'",
                    tok.lexeme(p.source)
                ),
            },
        ));
    }
    let consumed = p.advance().expect_invariant("principal");
    // For string-literal principals, point `name_span` at the inner
    // content (between the quote delimiters). This keeps the downstream
    // `IdentName` clean (`"allUsers"` → normalized `"ALLUSERS"`, not
    // `"\"ALLUSERS\""`), so consumers can match the principal name without
    // escaping the outer quotes. Non-string identifiers
    // (the bare-name fallback) keep the full span.
    let name_span = if is_string {
        crate::parser::principal::inner_literal_span(consumed.span, p.source, p.dialect)
    } else {
        consumed.span
    };
    Ok(AstGrantee::Role {
        role_keyword_span: None,
        name_span,
    })
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

#[inline]
fn peek_token_kind(p: &mut Parser<'_>, want: TokenKind) -> bool {
    p.peek_non_trivia()
        .map(|t| std::mem::discriminant(&t.kind) == std::mem::discriminant(&want) && t.kind == want)
        .unwrap_or(false)
}

fn eof_err(p: &Parser<'_>) -> ParseError {
    ParseError::new(
        p.tokens
            .last()
            .map(|t| t.span)
            .unwrap_or(Span { start: 0, end: 0 }),
        ParseErrorKind::InvalidStatement {
            message: "Unexpected end of input in BigQuery GRANT".to_string(),
        },
    )
}
