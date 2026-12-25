// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! MySQL `GRANT` typed parser.
//!
//! Parses `AstStmt::Grant` into typed [`AstGrant`] for the MySQL grammar:
//!
//! ```text
//! GRANT { ALL [ PRIVILEGES ] | <permission> [ ,...n ] }
//!   ON [<object_type>] <priv_level>
//!   TO <user_or_role> [ ,...n ]
//!   [ WITH GRANT OPTION ]
//! ```
//!
//! `priv_level` cardinalities:
//! - `*.*` — server-wide. Projected to [`AstGrantObject::Account`].
//! - `db.*` and `*` — the level of a database: every object in it, those
//!   created later included; `*` is the database the statement runs in.
//!   Projected to [`AstGrantObject::DatabaseLevel`] of the object type, a
//!   table where none is written (MySQL's default object type).
//! - `db.tbl` or `tbl` — single named object. Projected to
//!   [`AstGrantObject::Single`] of the object type, a table where none is
//!   written.
//!
//! Grantees:
//! - `'user'@'host'` — captured as a single [`AstGrantee::Unqualified`]
//!   `name_span` covering both parts plus the `@` separator: a user or a
//!   role, which MySQL writes alike. Consumers that normalize grantee
//!   names can recognize the `'%'@'%'` wildcard form as the
//!   everyone-principal (`PUBLIC` in other dialects).
//! - bare identifier (`role_name`) — same shape, `name_span` covers the
//!   identifier only.
//!
//! A role grant, `GRANT <role> [, …] TO <user_or_role> [, …] [WITH ADMIN
//! OPTION]`, is [`AstGrantShape::Membership`].
//!
//! Per-column privileges (`SELECT (col1, col2)`) and the resource-limit
//! / role-default trailers (`MAX_QUERIES_PER_HOUR`, `AS user WITH ROLE ...`)
//! are not lifted into typed fields. The parser degrades to `Unparsed`
//! if it encounters those tokens.

use crate::ast::{
    AstAllPrivileges, AstGrant, AstGrantObject, AstGrantShape, AstGrantee, AstGrantor,
    AstObjectKind, AstPrivilege, AstPrivilegeGrantBody, AstPrivilegeKind, AstPrivilegeList,
    AstPrivilegeRevokeBody, AstRevoke, AstRevokeShape, AstRoleMembership, AstStmt,
};
use crate::error::{ExpectInvariant, ParseResult};
use crate::lexer::token::{Span, TokenKind};
use crate::lexer::{Keyword, Operator, Punctuation};
use crate::parser::core::{ends_statement, Parser};
use crate::parser::grant::{
    body_start_pos_after, consume_column_list, consume_role_option_list, consume_with_grant_option,
    current_position, expect_keyword,
};

/// Parse a MySQL `GRANT ...` statement. Always succeeds: typed-parse
/// failure degrades the body to `AstGrantShape::Unparsed`.
pub(crate) fn parse_grant_mysql(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("mysql_grant")?;

    let grant_kw = expect_keyword(p, Keyword::Grant, "GRANT")?;
    let stmt_start = grant_kw.span.start;
    let keyword_span = grant_kw.span;
    let body_start_idx = p.idx;
    let body_start_pos = body_start_pos_after(grant_kw);

    let shape = match try_parse_privilege_body(p) {
        Ok(body) => AstGrantShape::Privilege(body),
        Err(_) => {
            p.idx = body_start_idx;
            match try_parse_membership(p, Keyword::To, "TO") {
                Ok(membership) => AstGrantShape::Membership(membership),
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

fn try_parse_privilege_body(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeGrantBody> {
    let privileges = parse_mysql_privilege_list(p)?;
    expect_keyword(p, Keyword::On, "ON")?;
    let object = parse_mysql_grant_object(p, is_proxy(&privileges))?;
    expect_keyword(p, Keyword::To, "TO")?;
    let grantees = parse_mysql_grantee_list(p)?;

    let with_grant_option = consume_with_grant_option(p);
    let grantor = consume_grant_as(p)?;

    Ok(AstPrivilegeGrantBody {
        privileges,
        objects: vec![object],
        implied_securable: None,
        grantees,
        with_grant_option,
        grantor,
        for_operations: None,
    })
}

/// `<role> [, …] {TO | FROM} <user_or_role> [, …]`, a GRANT's with `[WITH
/// ADMIN OPTION]`: a role grant or revoke, read only when the statement
/// ends after it.
fn try_parse_membership(
    p: &mut Parser<'_>,
    separator: Keyword,
    label: &str,
) -> ParseResult<AstRoleMembership> {
    let mut roles = vec![parse_mysql_account(p)?];
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        let _ = p.advance();
        roles.push(parse_mysql_account(p)?);
    }
    expect_keyword(p, separator, label)?;
    let grantees = parse_mysql_grantee_list(p)?;
    let options =
        if separator == Keyword::To && peek_token_kind(p, TokenKind::Keyword(Keyword::With)) {
            consume_role_option_list(p).ok_or_else(|| eof_err(p))?
        } else {
            Vec::new()
        };
    expect_statement_end(p)?;
    Ok(AstRoleMembership {
        roles,
        grantees,
        options,
        grantor: None,
        unread: None,
    })
}

/// Parse a MySQL `REVOKE ...` statement. Always succeeds: typed-parse
/// failure degrades the body to `AstRevokeShape::Unparsed`.
///
/// ```text
/// REVOKE <privilege list> ON [<object_type>] <priv_level> FROM <user> [, …]
/// REVOKE ALL [PRIVILEGES], GRANT OPTION FROM <user> [, …]
/// REVOKE PROXY ON <user> FROM <user> [, …]
/// REVOKE <role> [, …] FROM <user_or_role> [, …]
/// ```
///
/// each with an optional `IF EXISTS` after `REVOKE` and `IGNORE UNKNOWN
/// USER` at its end.
pub(crate) fn parse_revoke_mysql(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("mysql_revoke")?;

    let revoke_kw = expect_keyword(p, Keyword::Revoke, "REVOKE")?;
    let stmt_start = revoke_kw.span.start;
    let keyword_span = revoke_kw.span;
    let body_start_pos = body_start_pos_after(revoke_kw);
    // `IF EXISTS`: no error for a privilege or role not granted.
    if let Some(past) = p.words_end(p.idx, &["IF", "EXISTS"]) {
        p.idx = past;
    }
    let body_start_idx = p.idx;

    let attempts: [fn(&mut Parser<'_>) -> ParseResult<AstRevokeShape>; 3] = [
        |p| try_parse_revoke_privilege_body(p).map(AstRevokeShape::Privilege),
        |p| try_parse_revoke_all_body(p).map(AstRevokeShape::Privilege),
        |p| try_parse_membership(p, Keyword::From, "FROM").map(AstRevokeShape::Membership),
    ];
    let mut shape = None;
    for attempt in attempts {
        p.idx = body_start_idx;
        if let Ok(read) = attempt(p) {
            shape = Some(read);
            break;
        }
    }
    let shape = match shape {
        Some(shape) => shape,
        None => {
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

fn try_parse_revoke_privilege_body(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeRevokeBody> {
    let privileges = parse_mysql_privilege_list(p)?;
    expect_keyword(p, Keyword::On, "ON")?;
    let object = parse_mysql_grant_object(p, is_proxy(&privileges))?;
    expect_keyword(p, Keyword::From, "FROM")?;
    let grantees = parse_mysql_grantee_list(p)?;
    expect_statement_end(p)?;
    Ok(AstPrivilegeRevokeBody {
        privileges,
        objects: vec![object],
        implied_securable: None,
        grantees,
        grantor: None,
        for_operations: None,
    })
}

/// `ALL [PRIVILEGES], GRANT OPTION FROM <user> [, …]`: every privilege at
/// every level, with no `ON`.
fn try_parse_revoke_all_body(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeRevokeBody> {
    let mut privileges = parse_mysql_privilege_list(p)?;
    if privileges.all.is_none() {
        return Err(eof_err(p));
    }
    if !peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        return Err(eof_err(p));
    }
    let _ = p.advance();
    let option = parse_one_mysql_privilege(p)?;
    if !matches!(&option.kind, AstPrivilegeKind::Other { lexemes } if lexemes == &["GRANT", "OPTION"])
    {
        return Err(eof_err(p));
    }
    privileges.span.end = option.span.end;
    expect_keyword(p, Keyword::From, "FROM")?;
    let grantees = parse_mysql_grantee_list(p)?;
    expect_statement_end(p)?;
    Ok(AstPrivilegeRevokeBody {
        privileges,
        objects: Vec::new(),
        implied_securable: None,
        grantees,
        grantor: None,
        for_operations: None,
    })
}

/// `AS <user> [WITH ROLE {DEFAULT | NONE | ALL [EXCEPT <role> [, …]] |
/// <role> [, …]}]`: the user the grant is made as, with the roles it
/// takes.
fn consume_grant_as(p: &mut Parser<'_>) -> ParseResult<Option<AstGrantor>> {
    if !peek_token_kind(p, TokenKind::Keyword(Keyword::As)) {
        return Ok(None);
    }
    let keyword_span = p.advance().expect_invariant("AS").span;
    let principal_name_span = parse_mysql_account(p)?;
    if let Some(past) = p.words_end(p.idx, &["WITH", "ROLE"]) {
        p.idx = past;
        if ["DEFAULT", "NONE"]
            .iter()
            .any(|word| peek_lexeme_eq(p, word))
        {
            let _ = p.advance();
        } else {
            if peek_token_kind(p, TokenKind::Keyword(Keyword::All)) {
                let _ = p.advance();
                if !peek_lexeme_eq(p, "EXCEPT") {
                    return Ok(Some(AstGrantor {
                        keyword_span,
                        principal_name_span,
                    }));
                }
                let _ = p.advance();
            }
            parse_mysql_account(p)?;
            while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
                let _ = p.advance();
                parse_mysql_account(p)?;
            }
        }
    }
    Ok(Some(AstGrantor {
        keyword_span,
        principal_name_span,
    }))
}

/// The privilege list is `PROXY` alone, whose object is a user.
fn is_proxy(privileges: &AstPrivilegeList) -> bool {
    matches!(
        privileges.privileges.as_slice(),
        [AstPrivilege { kind: AstPrivilegeKind::Other { lexemes }, .. }] if lexemes == &["PROXY"]
    )
}

/// Fails unless the statement ends here; a REVOKE's `IGNORE UNKNOWN USER`
/// may come first.
fn expect_statement_end(p: &mut Parser<'_>) -> ParseResult<()> {
    if let Some(past) = p.words_end(p.idx, &["IGNORE", "UNKNOWN", "USER"]) {
        p.idx = past;
    }
    match p.peek_non_trivia() {
        Some(tok) if !ends_statement(tok) => Err(crate::error::ParseError::new(
            tok.span,
            crate::error::ParseErrorKind::InvalidStatement {
                message: format!("Unexpected '{}'", tok.lexeme(p.source)),
            },
        )),
        Some(_) | None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Privilege list — handles `ALL [PRIVILEGES]` and named comma-list.
// ---------------------------------------------------------------------------

fn parse_mysql_privilege_list(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeList> {
    let start_span = p.current_span();

    if peek_token_kind(p, TokenKind::Keyword(Keyword::All)) {
        let all_tok = p.advance().expect_invariant("ALL keyword");
        let mut end = all_tok.span.end;
        let privileges_keyword = if peek_lexeme_eq(p, "PRIVILEGES") {
            let priv_tok = p.advance().expect_invariant("PRIVILEGES");
            end = priv_tok.span.end;
            true
        } else {
            false
        };
        let span = Span {
            start: all_tok.span.start,
            end,
        };
        return Ok(AstPrivilegeList {
            all: Some(AstAllPrivileges {
                privileges_keyword,
                span,
            }),
            privileges: Vec::new(),
            span,
        });
    }

    let mut privileges: Vec<AstPrivilege> = Vec::new();
    privileges.push(parse_one_mysql_privilege(p)?);
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        let _ = p.advance();
        privileges.push(parse_one_mysql_privilege(p)?);
    }
    let end = privileges
        .last()
        .expect_invariant("at least one privilege")
        .span
        .end;
    Ok(AstPrivilegeList {
        all: None,
        privileges,
        span: Span {
            start: start_span.start,
            end,
        },
    })
}

/// One privilege name; consumes contiguous identifier/keyword lexemes
/// until ON, comma, or end-of-list. Mirrors the Snowflake parser's
/// `parse_one_privilege` minus the privilege-name classification table.
fn parse_one_mysql_privilege(p: &mut Parser<'_>) -> ParseResult<AstPrivilege> {
    let first = p.peek_non_trivia().ok_or_else(|| eof_err(p))?;
    let start = first.span.start;
    let mut end = first.span.end;
    let mut lexemes: Vec<String> = Vec::new();

    while let Some(tok) = p.peek_non_trivia() {
        match tok.kind {
            TokenKind::Keyword(Keyword::On | Keyword::To | Keyword::From)
            | TokenKind::Punctuation(Punctuation::Comma)
            | TokenKind::Punctuation(Punctuation::Semi)
            | TokenKind::Eof => break,
            TokenKind::Identifier { .. } | TokenKind::Keyword(_) => {
                let consumed = p.advance().expect_invariant("identifier-like");
                lexemes.push(consumed.lexeme(p.source).to_uppercase());
                end = consumed.span.end;
            }
            _ => break,
        }
    }
    // `SELECT (a, b)`: the privilege on those columns only.
    if let Some(columns) = consume_column_list(p)? {
        end = columns.end;
    }
    Ok(AstPrivilege {
        kind: classify_mysql_privilege(&lexemes),
        span: Span { start, end },
    })
}

fn classify_mysql_privilege(lexemes: &[String]) -> AstPrivilegeKind {
    use AstPrivilegeKind::*;
    match lexemes.join(" ").as_str() {
        "SELECT" => Select,
        "INSERT" => Insert,
        "UPDATE" => Update,
        "DELETE" => Delete,
        "EXECUTE" => Execute,
        "REFERENCES" => References,
        "CREATE" => Create,
        "CREATE USER" => CreateUser,
        "CREATE ROLE" => CreateRole,
        "USAGE" => Usage,
        // Other MySQL-specific privileges (SUPER, RELOAD, REPLICATION SLAVE,
        // FILE, PROCESS, SHUTDOWN, GRANT OPTION, ...) preserve their
        // spelling in Other.
        _ => Other {
            lexemes: lexemes.to_vec(),
        },
    }
}

// ---------------------------------------------------------------------------
// Object (priv_level) — *.*  / db.*  / db.tbl / tbl
// ---------------------------------------------------------------------------

fn parse_mysql_grant_object(p: &mut Parser<'_>, proxy: bool) -> ParseResult<AstGrantObject> {
    // `PROXY ON <user>`: the object is an account.
    if proxy {
        let name_span = parse_mysql_account(p)?;
        return Ok(AstGrantObject::Single {
            object_kind: AstObjectKind::User,
            kind_span: None,
            name_span,
            function_signature: None,
            class: None,
        });
    }
    // `[TABLE | FUNCTION | PROCEDURE] <priv_level>`; a table where no type
    // is written.
    let object_types = [
        ("TABLE", AstObjectKind::Table),
        ("FUNCTION", AstObjectKind::Function),
        ("PROCEDURE", AstObjectKind::Procedure),
    ];
    let object_type = object_types
        .into_iter()
        .find(|(word, _)| peek_lexeme_eq(p, word))
        .map(|(_, kind)| {
            let tok = p.advance().expect_invariant("object type");
            (kind, tok.span)
        });
    let (object_kind, kind_span) = match object_type {
        Some((kind, span)) => (kind, Some(span)),
        None => (AstObjectKind::Table, None),
    };
    let first = p.peek_non_trivia().ok_or_else(|| eof_err(p))?;
    let first_kind = first.kind.clone();

    // `*.*` (server-wide) or `*` (the database the statement runs in).
    if matches!(first_kind, TokenKind::Operator(Operator::Star)) {
        let star_tok = p.advance().expect_invariant("star");
        let server_wide = peek_token_kind(p, TokenKind::Punctuation(Punctuation::Dot))
            && p.peek_ahead(1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::Star)));
        if !server_wide {
            return Ok(AstGrantObject::DatabaseLevel {
                kind: object_kind,
                kind_span,
                database: None,
            });
        }
        let _ = p.advance(); // .
        let star2 = p.advance().expect_invariant("trailing star");
        // Server-wide grant → Account tier.
        return Ok(AstGrantObject::Account {
            keyword_span: Span {
                start: star_tok.span.start,
                end: star2.span.end,
            },
        });
    }

    // <name> [.*]: the name, then `.*` (all in the database).
    let name_span = p.parse_object_name_span()?;
    let wildcard = peek_token_kind(p, TokenKind::Punctuation(Punctuation::Dot))
        && p.peek_ahead(1)
            .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::Star)));
    if wildcard {
        p.advance(); // .
        p.advance(); // *
        return Ok(AstGrantObject::DatabaseLevel {
            kind: object_kind,
            kind_span,
            database: Some(name_span),
        });
    }

    // `db.tbl` or bare `tbl`.
    Ok(AstGrantObject::Single {
        object_kind,
        kind_span,
        name_span,
        function_signature: None,
        class: None,
    })
}

// ---------------------------------------------------------------------------
// Grantee — 'user'@'host' or bare identifier.
// ---------------------------------------------------------------------------

fn parse_mysql_grantee_list(p: &mut Parser<'_>) -> ParseResult<Vec<AstGrantee>> {
    let mut grantees = vec![parse_mysql_grantee(p)?];
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        let _ = p.advance();
        grantees.push(parse_mysql_grantee(p)?);
    }
    Ok(grantees)
}

fn parse_mysql_grantee(p: &mut Parser<'_>) -> ParseResult<AstGrantee> {
    // A user or a role: MySQL writes both alike.
    Ok(AstGrantee::Unqualified {
        name_span: parse_mysql_account(p)?,
    })
}

/// A user or role name, `name` or `'user'@'host'`: its span.
fn parse_mysql_account(p: &mut Parser<'_>) -> ParseResult<Span> {
    let first = p.peek_non_trivia().ok_or_else(|| eof_err(p))?;
    let start = first.span.start;
    let mut end = first.span.end;

    let first_is_string = first.kind.is_string_literal();
    if !first_is_string && !p.can_be_identifier_token(first) {
        return Err(crate::error::ParseError::new(
            first.span,
            crate::error::ParseErrorKind::InvalidStatement {
                message: format!("Expected MySQL grantee, found '{}'", first.lexeme(p.source)),
            },
        ));
    }
    let _user = p.advance().expect_invariant("user");

    // Optional `@<host>` (MySQL `'user'@'host'`).
    if let Some((host_end, _)) = p.mysql_account_host_at(p.idx) {
        p.idx = host_end;
        end = p.tokens[host_end - 1].span.end;
    }

    Ok(Span { start, end })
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

#[inline]
fn peek_lexeme_eq(p: &mut Parser<'_>, expected: &str) -> bool {
    p.peek_non_trivia()
        .map(|t| t.lexeme(p.source).eq_ignore_ascii_case(expected))
        .unwrap_or(false)
}

fn eof_err(p: &Parser<'_>) -> crate::error::ParseError {
    crate::error::ParseError::new(
        p.tokens
            .last()
            .map(|t| t.span)
            .unwrap_or(Span { start: 0, end: 0 }),
        crate::error::ParseErrorKind::InvalidStatement {
            message: "Unexpected end of input in MySQL GRANT".to_string(),
        },
    )
}
