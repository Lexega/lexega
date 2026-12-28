// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Snowflake GRANT / REVOKE typed parser.
//!
//! Parses `AstStmt::Grant` / `AstStmt::Revoke` into typed structured shapes
//! (privilege list, object spec, grantee, options). A body it cannot type is
//! kept as the span-only `AstGrantShape::Unparsed` /
//! `AstRevokeShape::Unparsed`.
//!
//! ## Token-classification primer
//!
//! Most identifiers in GRANT / REVOKE syntax (`ROLE`, `USER`, `SHARE`,
//! `USAGE`, `MODIFY`, `OWNERSHIP`, `OPTION`, `PRIVILEGES`, `FUTURE`,
//! `CASCADE`, `RESTRICT`, …) lex as `Identifier { kind: Unquoted }`,
//! not as `Keyword(...)`. The matchers below use
//! `tok.lexeme(source).eq_ignore_ascii_case(...)` for these.
//!
//! Multi-word names (e.g. `ROW ACCESS POLICY`, `EXTERNAL VOLUME`,
//! `DATA METRIC FUNCTION`, `WITH GRANT OPTION`) split into 2-3 tokens
//! and must be composed at parse time. The classifiers in this module
//! use bounded N-token lookahead and longest-match.
//!
//! ## Failure semantics
//!
//! Each top-shape body parser returns `Result`. On `Err`, `parse_grant`
//! / `parse_revoke` roll the parser back to just past the leading
//! keyword and consume tokens up to the next semicolon/EOF as the
//! `Unparsed` placeholder. Customer SQL never fails to parse at the
//! statement level because GRANT / REVOKE was malformed — it merely
//! degrades to span-only.

use crate::ast::{
    AstAllPrivileges, AstCascadeMode, AstFunctionArgType, AstFunctionSignature, AstGrant,
    AstGrantObject, AstGrantOption, AstGrantShape, AstGrantee, AstGrantor, AstNamelessSecurable,
    AstObjectKind, AstObjectScope, AstOptionFor, AstOwnershipDisposition, AstOwnershipGrantBody,
    AstPrivilege, AstPrivilegeGrantBody, AstPrivilegeKind, AstPrivilegeList,
    AstPrivilegeRevokeBody, AstRevoke, AstRevokeShape, AstRoleGrantBody, AstRoleMembership,
    AstRoleOption, AstRoleOptionKind, AstStmt,
};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult};
use crate::lexer::token::{Span, Token, TokenKind};
use crate::lexer::{Keyword, Punctuation};
use crate::parser::core::Parser;

// ---------------------------------------------------------------------------
// Top-level entries.
// ---------------------------------------------------------------------------

/// Parse a `GRANT ...` statement. Always succeeds: typed-parse failure
/// degrades the body to `AstGrantShape::Unparsed`.
pub(crate) fn parse_grant(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("grant")?;

    let grant_kw = expect_keyword(p, Keyword::Grant, "GRANT")?;
    let stmt_start = grant_kw.span.start;
    let keyword_span = grant_kw.span;
    let body_start_idx = p.idx;
    let body_start_pos = body_start_pos_after(grant_kw);

    let shape = match try_parse_grant_shape(p) {
        Ok(shape) => shape,
        Err(_) => {
            // Roll back and consume to semicolon as Unparsed.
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
    })))
}

/// Parse a `REVOKE ...` statement. Always succeeds.
pub(crate) fn parse_revoke(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("revoke")?;

    let revoke_kw = expect_keyword(p, Keyword::Revoke, "REVOKE")?;
    let stmt_start = revoke_kw.span.start;
    let keyword_span = revoke_kw.span;

    let option_for = consume_option_for(p);

    let prefix_end_idx = p.idx;
    let prefix_end_pos = current_position(p);

    let shape = match try_parse_revoke_shape(p) {
        Ok(shape) => shape,
        Err(_) => {
            // Roll back to before the typed shape attempt (but after
            // `<option> OPTION FOR` if it was consumed).
            p.idx = prefix_end_idx;
            let body_end = p
                .record_unparsed_secrets_of(|p| p.consume_statement_text())
                .end;
            AstRevokeShape::Unparsed {
                body: crate::ast::UnreadText {
                    span: Span {
                        start: prefix_end_pos,
                        end: body_end,
                    },
                },
            }
        }
    };

    let cascade_mode = consume_cascade_mode(p);

    let span_end = current_position(p);

    Ok(AstStmt::Revoke(Box::new(AstRevoke {
        node_id: p.id_gen.next(),
        span: Span {
            start: stmt_start,
            end: span_end,
        },
        keyword_span,
        option_for,
        shape,
        cascade_mode,
    })))
}

// ---------------------------------------------------------------------------
// Shape dispatch.
// ---------------------------------------------------------------------------

fn try_parse_grant_shape(p: &mut Parser<'_>) -> ParseResult<AstGrantShape> {
    if peek_lexeme_eq(p, "OWNERSHIP") {
        consume_one(p)?; // OWNERSHIP
        let body = parse_ownership_body(p)?;
        return Ok(AstGrantShape::Ownership(body));
    }
    if peek_two_lexemes_eq(p, "DATABASE", "ROLE") {
        let body = parse_role_body(p, /* qualified= */ true, /* expect_to= */ true)?;
        return Ok(AstGrantShape::DatabaseRole(body));
    }
    if peek_lexeme_eq(p, "ROLE") {
        let body = parse_role_body(p, /* qualified= */ false, /* expect_to= */ true)?;
        return Ok(AstGrantShape::Role(body));
    }
    if peek_two_lexemes_eq(p, "APPLICATION", "ROLE") {
        let body = parse_role_body(p, /* qualified= */ true, /* expect_to= */ true)?;
        return Ok(AstGrantShape::Role(body));
    }
    let start = p.idx;
    match parse_privilege_grant_body(p) {
        Ok(body) => Ok(AstGrantShape::Privilege(body)),
        Err(error) => {
            p.idx = start;
            let membership = parse_membership_body(p, Keyword::To, "TO", /* revoke= */ false)
                .map_err(|_| error)?;
            Ok(AstGrantShape::Membership(membership))
        }
    }
}

fn try_parse_revoke_shape(p: &mut Parser<'_>) -> ParseResult<AstRevokeShape> {
    if peek_two_lexemes_eq(p, "DATABASE", "ROLE") {
        let body = parse_role_body(p, /* qualified= */ true, /* expect_to= */ false)?;
        return Ok(AstRevokeShape::DatabaseRole(body));
    }
    if peek_lexeme_eq(p, "ROLE") {
        let body = parse_role_body(p, /* qualified= */ false, /* expect_to= */ false)?;
        return Ok(AstRevokeShape::Role(body));
    }
    if peek_two_lexemes_eq(p, "APPLICATION", "ROLE") {
        let body = parse_role_body(p, /* qualified= */ true, /* expect_to= */ false)?;
        return Ok(AstRevokeShape::Role(body));
    }
    let start = p.idx;
    match parse_privilege_revoke_body(p) {
        Ok(body) => Ok(AstRevokeShape::Privilege(body)),
        Err(error) => {
            p.idx = start;
            let membership =
                parse_membership_body(p, Keyword::From, "FROM", /* revoke= */ true)
                    .map_err(|_| error)?;
            Ok(AstRevokeShape::Membership(membership))
        }
    }
}

// ---------------------------------------------------------------------------
// Body parsers.
// ---------------------------------------------------------------------------

fn parse_privilege_grant_body(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeGrantBody> {
    let privileges = parse_privilege_list(p)?;
    // Redshift's system permissions, granted to a role with no `ON`: on
    // the cluster.
    let (objects, implied_securable) = if peek_two_lexemes_eq(p, "TO", "ROLE") {
        (Vec::new(), Some(crate::ast::AstImpliedSecurable::Server))
    } else {
        expect_keyword(p, Keyword::On, "ON")?;
        (parse_privilege_objects(p, &privileges)?, None)
    };
    expect_keyword(p, Keyword::To, "TO")?;
    let grantees = parse_grantee_list(p)?;
    let for_operations = consume_for_operations(p);
    let with_grant_option = consume_with_grant_option(p);
    let grantor = consume_granted_by(p);
    Ok(AstPrivilegeGrantBody {
        privileges,
        objects,
        implied_securable,
        grantees,
        with_grant_option,
        grantor,
        for_operations,
    })
}

fn parse_privilege_revoke_body(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeRevokeBody> {
    let privileges = parse_privilege_list(p)?;
    // Redshift's system permissions, revoked from a role with no `ON`.
    let (objects, implied_securable) = if peek_two_lexemes_eq(p, "FROM", "ROLE") {
        (Vec::new(), Some(crate::ast::AstImpliedSecurable::Server))
    } else {
        expect_keyword(p, Keyword::On, "ON")?;
        (parse_privilege_objects(p, &privileges)?, None)
    };
    expect_keyword(p, Keyword::From, "FROM")?;
    let grantees = parse_grantee_list(p)?;
    let for_operations = consume_for_operations(p);
    let grantor = consume_granted_by(p);
    Ok(AstPrivilegeRevokeBody {
        privileges,
        objects,
        implied_securable,
        grantees,
        grantor,
        for_operations,
    })
}

/// The objects after `ON`. Redshift's `ASSUMEROLE` is on IAM roles: `ON
/// { '<role arn>' [, …] | DEFAULT | ALL }`.
fn parse_privilege_objects(
    p: &mut Parser<'_>,
    privileges: &AstPrivilegeList,
) -> ParseResult<Vec<AstGrantObject>> {
    let assume_role = matches!(
        privileges.privileges.as_slice(),
        [AstPrivilege { kind: AstPrivilegeKind::Other { lexemes }, .. }] if lexemes == &["ASSUMEROLE"]
    );
    if !assume_role {
        return parse_grant_object_list(p);
    }
    if peek_token_kind(p, TokenKind::Keyword(Keyword::All)) {
        let keyword_span = consume_one(p)?.span;
        return Ok(vec![AstGrantObject::All {
            kind: AstObjectKind::IamRole,
            keyword_span,
        }]);
    }
    if peek_lexeme_eq(p, "DEFAULT") {
        let keyword_span = consume_one(p)?.span;
        return Ok(vec![AstGrantObject::Default {
            kind: AstObjectKind::IamRole,
            keyword_span,
        }]);
    }
    let mut objects = Vec::new();
    loop {
        let name_span = consume_one(p)?.span;
        objects.push(AstGrantObject::Single {
            object_kind: AstObjectKind::IamRole,
            kind_span: None,
            name_span,
            function_signature: None,
            class: None,
        });
        if !peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
            return Ok(objects);
        }
        consume_one(p)?; // comma
    }
}

/// Redshift `FOR { ALL | COPY | UNLOAD | EXTERNAL FUNCTION | CREATE MODEL }
/// [, …]`, to the statement's end.
fn consume_for_operations(p: &mut Parser<'_>) -> Option<Span> {
    if !peek_token_kind(p, TokenKind::Keyword(Keyword::For)) {
        return None;
    }
    let start = consume_one(p).ok()?.span.start;
    let mut end = start;
    while let Some(tok) = p.peek_non_trivia() {
        let word = matches!(
            tok.kind,
            TokenKind::Identifier { .. } | TokenKind::Keyword(_)
        );
        let comma = tok.kind == TokenKind::Punctuation(Punctuation::Comma);
        if !word && !comma {
            break;
        }
        end = tok.span.end;
        p.advance();
    }
    Some(Span { start, end })
}

/// `grantee [, …]`.
pub(crate) fn parse_grantee_list(p: &mut Parser<'_>) -> ParseResult<Vec<AstGrantee>> {
    let mut grantees = vec![parse_grantee(p)?];
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        consume_one(p)?; // comma
        grantees.push(parse_grantee(p)?);
    }
    Ok(grantees)
}

fn parse_role_body(
    p: &mut Parser<'_>,
    qualified: bool,
    expect_to: bool,
) -> ParseResult<AstRoleGrantBody> {
    let role_keyword_span = if qualified {
        // DATABASE ROLE, APPLICATION ROLE
        let db_tok = consume_one(p)?;
        let role_tok = consume_one(p)?;
        Span {
            start: db_tok.span.start,
            end: role_tok.span.end,
        }
    } else {
        // ROLE
        let role_tok = consume_one(p)?;
        role_tok.span
    };

    let role_name_span = p.parse_principal_span()?;

    if expect_to {
        expect_keyword(p, Keyword::To, "TO")?;
    } else {
        expect_keyword(p, Keyword::From, "FROM")?;
    }

    let grantee = parse_grantee(p)?;
    let mut body = AstRoleGrantBody {
        role_keyword_span,
        role_name_span,
        grantee,
        grant_option: None,
        options: Vec::new(),
        expiration: None,
        reset_expiration: None,
    };
    // A grant's tail, each clause once, in any order.
    let mut options_read = false;
    if expect_to {
        loop {
            if body.grant_option.is_none() {
                if let Some(span) = consume_with_grant_option(p) {
                    body.grant_option = Some(span);
                    continue;
                }
            }
            if !options_read && peek_token_kind(p, TokenKind::Keyword(Keyword::With)) {
                if let Some(options) = consume_role_option_list(p) {
                    options_read = true;
                    body.options = options;
                    continue;
                }
            }
            if body.expiration.is_none() {
                if let Some(expiration) = consume_grant_expiration(p) {
                    body.expiration = Some(expiration);
                    continue;
                }
            }
            if body.reset_expiration.is_none() {
                if let Some(end) = p.words_end(p.idx, &["RESET", "EXPIRATION"]) {
                    let start = p.tokens[p.idx].span.start;
                    let finish = p.tokens[end - 1].span.end;
                    p.idx = end;
                    body.reset_expiration = Some(Span { start, end: finish });
                    continue;
                }
            }
            break;
        }
    }
    Ok(body)
}

/// Snowflake `FOR INTERVAL '<n unit>'` or `UNTIL '<timestamp>'` at the
/// current token, consumed: the end of a grant of a role to a user.
fn consume_grant_expiration(p: &mut Parser<'_>) -> Option<crate::ast::AstGrantExpiration> {
    let string_at = |p: &Parser<'_>, i: usize| {
        p.tokens
            .get(i)
            .filter(|t| t.kind.is_string_literal())
            .map(|t| t.span)
    };
    if let Some(at) = p.words_end(p.idx, &["FOR", "INTERVAL"]) {
        let interval = string_at(p, at)?;
        p.idx = at + 1;
        return Some(crate::ast::AstGrantExpiration::ForInterval { interval });
    }
    if p.word_at(p.idx, "UNTIL") {
        let timestamp = string_at(p, p.idx + 1)?;
        p.idx += 2;
        return Some(crate::ast::AstGrantExpiration::Until { timestamp });
    }
    None
}

/// `role [, …] {TO | FROM} grantee [, …]`, then a GRANT's `WITH <option>
/// [, …]` and `GRANTED BY <role>`. Text after them is kept as written to
/// the statement's end; a REVOKE's trailing `CASCADE` / `RESTRICT` is left
/// for it to read.
fn parse_membership_body(
    p: &mut Parser<'_>,
    separator: Keyword,
    label: &str,
    revoke: bool,
) -> ParseResult<AstRoleMembership> {
    let mut roles = vec![p.parse_object_name_span()?];
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        consume_one(p)?; // comma
        roles.push(p.parse_object_name_span()?);
    }
    expect_keyword(p, separator, label)?;
    let grantees = parse_grantee_list(p)?;
    let mut options = None;
    let mut grantor = None;
    loop {
        if !revoke && options.is_none() && peek_token_kind(p, TokenKind::Keyword(Keyword::With)) {
            match consume_role_option_list(p) {
                Some(list) => options = Some(list),
                None => break,
            }
        } else if grantor.is_none() && peek_two_lexemes_eq(p, "GRANTED", "BY") {
            match consume_granted_by(p) {
                Some(clause) => grantor = Some(clause),
                None => break,
            }
        } else {
            break;
        }
    }
    let unread = consume_membership_tail(p, revoke);
    Ok(AstRoleMembership {
        roles,
        grantees,
        options: options.unwrap_or_default(),
        grantor,
        unread: unread.map(|span| crate::ast::UnreadText { span }),
    })
}

/// `ADMIN`, `INHERIT` or `SET`, any case.
fn role_option_kind(word: &str) -> Option<AstRoleOptionKind> {
    match word {
        "ADMIN" => Some(AstRoleOptionKind::Admin),
        "INHERIT" => Some(AstRoleOptionKind::Inherit),
        "SET" => Some(AstRoleOptionKind::Set),
        _ => None,
    }
}

/// A REVOKE's `{GRANT | ADMIN | INHERIT | SET} OPTION FOR`, consumed.
pub(crate) fn consume_option_for(p: &mut Parser<'_>) -> Option<AstOptionFor> {
    let lexs = peek_lexemes_n(p, 3);
    let [(option, first), (word, _), (for_word, last)] = lexs.as_slice() else {
        return None;
    };
    if word != "OPTION" || for_word != "FOR" {
        return None;
    }
    let option = if option == "GRANT" {
        AstGrantOption::Grant
    } else {
        AstGrantOption::Role(role_option_kind(option)?)
    };
    let span = Span {
        start: first.start,
        end: last.end,
    };
    for _ in 0..3 {
        let _ = p.advance();
    }
    Some(AstOptionFor { option, span })
}

/// `WITH {ADMIN | INHERIT | SET} {OPTION | TRUE | FALSE} [, …]`: each
/// option. `None` when the clause is not that list, with nothing consumed.
pub(crate) fn consume_role_option_list(p: &mut Parser<'_>) -> Option<Vec<AstRoleOption>> {
    let start_idx = p.idx;
    consume_one(p).ok()?; // WITH
    let mut options = Vec::new();
    loop {
        let lexs = peek_lexemes_n(p, 2);
        let read = match lexs.as_slice() {
            [(kind, kind_span), (value, value_span)] => role_option_kind(kind).and_then(|kind| {
                let value = match value.as_str() {
                    "OPTION" | "TRUE" => true,
                    "FALSE" => false,
                    _ => return None,
                };
                Some(AstRoleOption {
                    kind,
                    value,
                    span: Span {
                        start: kind_span.start,
                        end: value_span.end,
                    },
                })
            }),
            _ => None,
        };
        let Some(option) = read else {
            p.idx = start_idx;
            return None;
        };
        let _ = p.advance();
        let _ = p.advance();
        options.push(option);
        if !peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
            break;
        }
        let _ = p.advance();
    }
    Some(options)
}

/// `GRANTED BY <role>`, the role a name or `CURRENT_ROLE`, `CURRENT_USER`
/// or `SESSION_USER`. `None` with nothing consumed when the clause is not
/// written or no role follows.
fn consume_granted_by(p: &mut Parser<'_>) -> Option<AstGrantor> {
    if !peek_two_lexemes_eq(p, "GRANTED", "BY") {
        return None;
    }
    let start_idx = p.idx;
    let granted = consume_one(p).ok()?.span;
    let by = consume_one(p).ok()?.span;
    let special = ["CURRENT_ROLE", "CURRENT_USER", "SESSION_USER"]
        .iter()
        .any(|word| peek_lexeme_eq(p, word));
    let role = if special {
        consume_one(p).ok().map(|tok| tok.span)
    } else {
        p.parse_object_name_span().ok()
    };
    match role {
        Some(principal_name_span) => Some(AstGrantor {
            keyword_span: Span {
                start: granted.start,
                end: by.end,
            },
            principal_name_span,
        }),
        None => {
            p.idx = start_idx;
            None
        }
    }
}

/// Consumes the tokens left to the statement's terminator, and with
/// `revoke` not a `CASCADE` / `RESTRICT` that ends the statement: their
/// span, if there are any.
fn consume_membership_tail(p: &mut Parser<'_>, revoke: bool) -> Option<Span> {
    let from = p.idx;
    let mut span: Option<Span> = None;
    while let Some(tok) = p.peek_non_trivia() {
        let ends = matches!(
            tok.kind,
            TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof
        );
        let cascade = revoke
            && ["CASCADE", "RESTRICT"]
                .iter()
                .any(|word| tok.lexeme(p.source).eq_ignore_ascii_case(word))
            && p.tokens.get(p.idx + 1).is_none_or(|next| {
                matches!(
                    next.kind,
                    TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof
                )
            });
        if ends || cascade {
            break;
        }
        let tok_span = tok.span;
        span = Some(Span {
            start: span.map_or(tok_span.start, |s| s.start),
            end: tok_span.end,
        });
        p.advance();
    }
    // The text is not read: its secrets are recorded as unparsed text's are.
    p.record_unparsed_secrets(from, p.idx);
    span
}

fn parse_ownership_body(p: &mut Parser<'_>) -> ParseResult<AstOwnershipGrantBody> {
    expect_keyword(p, Keyword::On, "ON")?;
    let object = parse_grant_object(p)?;
    expect_keyword(p, Keyword::To, "TO")?;
    let grantee = parse_grantee(p)?;
    let disposition = consume_ownership_disposition(p);
    Ok(AstOwnershipGrantBody {
        object,
        grantee,
        disposition,
    })
}

// ---------------------------------------------------------------------------
// Privilege list.
// ---------------------------------------------------------------------------

pub(crate) fn parse_privilege_list(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeList> {
    let start_span = p
        .peek_non_trivia()
        .map(|t| t.span)
        .ok_or_else(|| eof_err(p, "privilege"))?;

    // `ALL [ PRIVILEGES ]`?
    if peek_token_kind(p, TokenKind::Keyword(Keyword::All)) {
        let all_tok = consume_one(p)?;
        let mut end = all_tok.span.end;
        let privileges_keyword = if peek_lexeme_eq(p, "PRIVILEGES") {
            let priv_tok = consume_one(p)?;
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

    // Comma-separated privilege list.
    let mut privileges: Vec<AstPrivilege> = Vec::new();
    let first = parse_one_privilege(p)?;
    let mut end = first.span.end;
    privileges.push(first);

    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        consume_one(p)?; // comma
        let next = parse_one_privilege(p)?;
        end = next.span.end;
        privileges.push(next);
    }

    let span = Span {
        start: start_span.start,
        end,
    };
    Ok(AstPrivilegeList {
        all: None,
        privileges,
        span,
    })
}

fn parse_one_privilege(p: &mut Parser<'_>) -> ParseResult<AstPrivilege> {
    let first = p
        .peek_non_trivia()
        .ok_or_else(|| eof_err(p, "privilege name"))?;

    if !is_privilege_part(first) {
        return Err(invalid_stmt(
            first.span,
            format!(
                "Expected privilege name, found '{}'",
                first.lexeme(p.source)
            ),
        ));
    }

    let start = first.span.start;
    let mut end = first.span.end;
    let mut lexemes: Vec<String> = Vec::new();

    while let Some(tok) = p.peek_non_trivia() {
        if is_privilege_terminator(tok) {
            break;
        }
        if !is_privilege_part(tok) {
            break;
        }
        let consumed = p.advance().expect_invariant("peek confirmed");
        lexemes.push(consumed.lexeme(p.source).to_uppercase());
        end = consumed.span.end;
    }

    let kind = classify_privilege(&lexemes);
    // `SELECT (a, b)`: the privilege on those columns only.
    if let Some(columns) = consume_column_list(p)? {
        end = columns.end;
    }
    Ok(AstPrivilege {
        kind,
        span: Span { start, end },
    })
}

/// A parenthesized column list, `(a, b, …)`, where one comes next: its
/// span, the list consumed.
pub(crate) fn consume_column_list(p: &mut Parser<'_>) -> ParseResult<Option<Span>> {
    if !peek_token_kind(p, TokenKind::Punctuation(Punctuation::LParen)) {
        return Ok(None);
    }
    let open = consume_one(p)?;
    loop {
        let name = consume_one(p)?;
        if !is_privilege_part(name) {
            return Err(invalid_stmt(
                name.span,
                format!("Expected a column name, found '{}'", name.lexeme(p.source)),
            ));
        }
        let next = consume_one(p)?;
        match next.kind {
            TokenKind::Punctuation(Punctuation::Comma) => continue,
            TokenKind::Punctuation(Punctuation::RParen) => {
                return Ok(Some(Span {
                    start: open.span.start,
                    end: next.span.end,
                }))
            }
            _ => {
                return Err(invalid_stmt(
                    next.span,
                    format!("Expected ',' or ')', found '{}'", next.lexeme(p.source)),
                ))
            }
        }
    }
}

/// Predicate: tokens that may participate in a privilege name.
fn is_privilege_part(tok: &Token) -> bool {
    matches!(
        &tok.kind,
        TokenKind::Identifier { .. } | TokenKind::Keyword(_)
    )
}

/// Predicate: tokens that terminate a privilege name (followed by `ON`,
/// comma, or `WITH`). `TO` / `FROM` terminate server-tier T-SQL
/// permissions that omit the `ON` clause (`GRANT CONTROL SERVER TO x`), and
/// `FOR` a Databricks grant policy's (`GRANT EXECUTE FOR FUNCTIONS`); no
/// dialect's privilege name contains any of these words.
fn is_privilege_terminator(tok: &Token) -> bool {
    matches!(
        tok.kind,
        TokenKind::Keyword(Keyword::On)
            | TokenKind::Keyword(Keyword::With)
            | TokenKind::Keyword(Keyword::To)
            | TokenKind::Keyword(Keyword::From)
            | TokenKind::Keyword(Keyword::For)
            | TokenKind::Punctuation(Punctuation::Comma)
            | TokenKind::Punctuation(Punctuation::Semi)
            | TokenKind::Eof
    )
}

/// Classify a privilege name (uppercased lexemes joined by spaces) into
/// a typed `AstPrivilegeKind`. Unrecognized forms land in
/// `AstPrivilegeKind::Other`.
fn classify_privilege(lexemes: &[String]) -> AstPrivilegeKind {
    use AstPrivilegeKind::*;
    let joined: String = lexemes.join(" ");
    match joined.as_str() {
        // Data-level
        "SELECT" => Select,
        "INSERT" => Insert,
        "UPDATE" => Update,
        "DELETE" => Delete,
        "TRUNCATE" => Truncate,
        "REFERENCES" => References,
        // Schema/object-level
        "MODIFY" => Modify,
        "MONITOR" => Monitor,
        "OPERATE" => Operate,
        "USAGE" => Usage,
        "APPLY" => Apply,
        "EXECUTE" => Execute,
        "READ" => Read,
        "WRITE" => Write,
        // Databricks Unity Catalog
        "MANAGE" => Manage,
        "READ FILES" => ReadFiles,
        "WRITE FILES" => WriteFiles,
        "EXTERNAL USE LOCATION" => ExternalUseLocation,
        "EXTERNAL USE SCHEMA" => ExternalUseSchema,
        "CREATE STORAGE CREDENTIAL" => CreateStorageCredential,
        "CREATE EXTERNAL LOCATION" => CreateExternalLocation,
        "SET SHARE PERMISSION" => SetSharePermission,
        "BROWSE" => Browse,
        "ACCESS" => Access,
        "CREATE CATALOG" => CreateCatalog,
        "CREATE CONNECTION" => CreateConnection,
        "CREATE SERVICE CREDENTIAL" => CreateServiceCredential,
        "MANAGE ALLOWLIST" => ManageAllowlist,
        // Snowflake-special
        "OWNERSHIP" => Ownership,
        "MANAGE GRANTS" => ManageGrants,
        "APPLY MASKING POLICY" => ApplyMaskingPolicy,
        "APPLY ROW ACCESS POLICY" => ApplyRowAccessPolicy,
        "APPLY TAG" => ApplyTag,
        "APPLY AGGREGATION POLICY" => ApplyAggregationPolicy,
        "APPLY PROJECTION POLICY" => ApplyProjectionPolicy,
        "IMPORT SHARE" => ImportShare,
        "IMPORTED PRIVILEGES" => ImportedPrivileges,
        // CREATE <object>
        "CREATE TABLE" => CreateTable,
        "CREATE VIEW" => CreateView,
        "CREATE SCHEMA" => CreateSchema,
        "CREATE DATABASE" => CreateDatabase,
        "CREATE ROLE" => CreateRole,
        "CREATE USER" => CreateUser,
        "CREATE FUNCTION" => CreateFunction,
        "CREATE PROCEDURE" => CreateProcedure,
        "CREATE MASKING POLICY" => CreateMaskingPolicy,
        "CREATE ROW ACCESS POLICY" => CreateRowAccessPolicy,
        "CREATE NETWORK POLICY" => CreateNetworkPolicy,
        "CREATE SESSION POLICY" => CreateSessionPolicy,
        "CREATE PASSWORD POLICY" => CreatePasswordPolicy,
        "CREATE STAGE" => CreateStage,
        "CREATE WAREHOUSE" => CreateWarehouse,
        "CREATE TASK" => CreateTask,
        "CREATE PIPE" => CreatePipe,
        "CREATE EXTERNAL TABLE" => CreateExternalTable,
        "CREATE" => Create,
        _ => Other {
            lexemes: lexemes.to_vec(),
        },
    }
}

// ---------------------------------------------------------------------------
// Object spec (post-`ON`).
// ---------------------------------------------------------------------------

/// `ON <object> [, <name> …]`: a named object may be followed by more names
/// of its kind (`ON TABLE a, b`, `ON a, b`, `ON FUNCTION f(int), g(text)`),
/// and the scope of every object of a kind by more scopes (`ON ALL TABLES IN
/// SCHEMA a, b`).
fn parse_grant_object_list(p: &mut Parser<'_>) -> ParseResult<Vec<AstGrantObject>> {
    let first = parse_grant_object(p)?;
    let mut later = Vec::new();
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        later.push(match &first {
            AstGrantObject::Single { object_kind, .. } => {
                consume_one(p)?; // comma
                let name_span = p.parse_qualified_name_span()?;
                let signature = peek_token_kind(p, TokenKind::Punctuation(Punctuation::LParen))
                    .then(|| parse_function_signature(p))
                    .transpose()?;
                AstGrantObject::Single {
                    object_kind: object_kind.clone(),
                    kind_span: None,
                    name_span,
                    function_signature: signature,
                    class: None,
                }
            }
            AstGrantObject::AllInScope {
                kind,
                kind_span,
                scope,
            } => AstGrantObject::AllInScope {
                kind: kind.clone(),
                kind_span: *kind_span,
                scope: parse_later_scope(p, scope)?,
            },
            AstGrantObject::FutureInScope {
                kind,
                kind_span,
                scope,
            } => AstGrantObject::FutureInScope {
                kind: kind.clone(),
                kind_span: *kind_span,
                scope: parse_later_scope(p, scope)?,
            },
            // One object, no list of them.
            AstGrantObject::Account { .. }
            | AstGrantObject::Metastore { .. }
            | AstGrantObject::Nameless { .. }
            | AstGrantObject::DatabaseLevel { .. }
            | AstGrantObject::All { .. }
            | AstGrantObject::Default { .. } => break,
        });
    }
    let mut objects = vec![first];
    objects.append(&mut later);
    Ok(objects)
}

/// `, <name>` after the scope `first`: another of its kind.
fn parse_later_scope(p: &mut Parser<'_>, first: &AstObjectScope) -> ParseResult<AstObjectScope> {
    consume_one(p)?; // comma
    let name_span = p.parse_qualified_name_span()?;
    Ok(match *first {
        AstObjectScope::Database { keyword_span, .. } => AstObjectScope::Database {
            name_span,
            keyword_span,
        },
        AstObjectScope::Schema { keyword_span, .. } => AstObjectScope::Schema {
            name_span,
            keyword_span,
        },
        AstObjectScope::Catalog { keyword_span, .. } => AstObjectScope::Catalog {
            name_span,
            keyword_span,
        },
    })
}

fn parse_grant_object(p: &mut Parser<'_>) -> ParseResult<AstGrantObject> {
    // ON ACCOUNT
    if peek_lexeme_eq(p, "ACCOUNT") {
        let tok = consume_one(p)?;
        return Ok(AstGrantObject::Account {
            keyword_span: tok.span,
        });
    }
    // ON METASTORE (Databricks Unity Catalog metastore-tier singleton).
    if peek_lexeme_eq(p, "METASTORE") {
        let tok = consume_one(p)?;
        return Ok(AstGrantObject::Metastore {
            keyword_span: tok.span,
        });
    }
    // ON ANY FILE | ON ANONYMOUS FUNCTION (Databricks table ACLs): no name.
    for (first_word, second_word, securable) in [
        ("ANY", "FILE", AstNamelessSecurable::AnyFile),
        (
            "ANONYMOUS",
            "FUNCTION",
            AstNamelessSecurable::AnonymousFunction,
        ),
    ] {
        if !peek_lexeme_eq(p, first_word) {
            continue;
        }
        let at = p.idx;
        let first = consume_one(p)?;
        if peek_lexeme_eq(p, second_word) {
            let last = consume_one(p)?;
            return Ok(AstGrantObject::Nameless {
                securable,
                keyword_span: Span {
                    start: first.span.start,
                    end: last.span.end,
                },
            });
        }
        p.idx = at;
    }
    // ON ALL <plural> IN ...
    if peek_token_kind(p, TokenKind::Keyword(Keyword::All)) {
        consume_one(p)?; // ALL
        let (kind, kind_span) = parse_plural_object_kind(p)?;
        expect_keyword(p, Keyword::In, "IN")?;
        let scope = parse_object_scope(p)?;
        return Ok(AstGrantObject::AllInScope {
            kind,
            kind_span,
            scope,
        });
    }
    // ON FUTURE <plural> IN ...
    if peek_lexeme_eq(p, "FUTURE") {
        consume_one(p)?; // FUTURE
        let (kind, kind_span) = parse_plural_object_kind(p)?;
        expect_keyword(p, Keyword::In, "IN")?;
        let scope = parse_object_scope(p)?;
        return Ok(AstGrantObject::FutureInScope {
            kind,
            kind_span,
            scope,
        });
    }
    // ON <object_kind> <name>[(<args>)]
    //
    // Redshift / PostgreSQL also accept a bare relation name with no
    // object-kind keyword (`GRANT … ON sales TO …`), which defaults to a
    // TABLE/relation. Try the keyword form first; if no object-kind keyword is
    // recognized, fall back to an implicit TABLE so the statement parses fully.
    // Otherwise it degrades to `AstGrantShape::Unparsed`, which erases the
    // grantees (and with them any grant-to-PUBLIC recognition).
    // `parse_object_kind` does not consume tokens on its error path.
    // A word read as the object kind is the kind only where a name (for a
    // user or role, a principal's) starts after it; otherwise it is the
    // name itself, or its first part (`GRANT SELECT ON type TO …`,
    // `GRANT SELECT ON workspace.default.orders TO …`).
    let before_kind = p.idx;
    let kind = parse_object_kind(p).ok().filter(|(kind, _)| {
        let name_follows = match kind.is_principal() {
            true => p.principal_span_at(p.idx).is_some(),
            false => crate::parser::principal::next_non_trivia_idx(p.tokens, p.idx)
                .and_then(|at| p.name_span_at(at, crate::parser::core::NamePosition::Object))
                .is_some(),
        };
        if !name_follows {
            p.idx = before_kind;
        }
        name_follows
    });
    let (object_kind, kind_span) = match kind {
        Some((kind, span)) => (kind, Some(span)),
        None => (AstObjectKind::Table, None),
    };
    // A user or role is a principal, named as a principal is.
    let name_span = if object_kind.is_principal() {
        p.parse_principal_span()?
    } else {
        p.parse_qualified_name_span()?
    };
    let function_signature = if peek_token_kind(p, TokenKind::Punctuation(Punctuation::LParen)) {
        Some(parse_function_signature(p)?)
    } else {
        None
    };
    Ok(AstGrantObject::Single {
        object_kind,
        kind_span,
        name_span,
        function_signature,
        class: None,
    })
}

fn parse_object_scope(p: &mut Parser<'_>) -> ParseResult<AstObjectScope> {
    let first = p
        .peek_non_trivia()
        .ok_or_else(|| eof_err(p, "DATABASE, SCHEMA, or CATALOG"))?;
    let lex = first.lexeme(p.source);
    if lex.eq_ignore_ascii_case("DATABASE") {
        let kw = consume_one(p)?;
        let name_span = p.parse_qualified_name_span()?;
        Ok(AstObjectScope::Database {
            keyword_span: kw.span,
            name_span,
        })
    } else if lex.eq_ignore_ascii_case("SCHEMA") {
        let kw = consume_one(p)?;
        let name_span = p.parse_qualified_name_span()?;
        Ok(AstObjectScope::Schema {
            keyword_span: kw.span,
            name_span,
        })
    } else if lex.eq_ignore_ascii_case("CATALOG") {
        let kw = consume_one(p)?;
        let name_span = p.parse_qualified_name_span()?;
        Ok(AstObjectScope::Catalog {
            keyword_span: kw.span,
            name_span,
        })
    } else {
        Err(invalid_stmt(
            first.span,
            format!("Expected DATABASE, SCHEMA, or CATALOG, found '{}'", lex),
        ))
    }
}

/// The object kind written at the current token, consumed with its span.
/// Nothing is consumed where none is written.
fn parse_object_kind(p: &mut Parser<'_>) -> ParseResult<(AstObjectKind, Span)> {
    let found = p.object_kind_at(p.idx);
    take_kind(p, found, "object kind")
}

/// The kind whose plural is written at the current token, consumed with
/// its span.
fn parse_plural_object_kind(p: &mut Parser<'_>) -> ParseResult<(AstObjectKind, Span)> {
    let found = p.plural_object_kind_at(p.idx);
    take_kind(p, found, "plural object kind")
}

/// Consume the kind `found` ends at, or say none of `what` is written.
fn take_kind(
    p: &mut Parser<'_>,
    found: Option<(AstObjectKind, usize)>,
    what: &str,
) -> ParseResult<(AstObjectKind, Span)> {
    let Some((kind, end)) = found else {
        let here = p.peek_non_trivia().map(|t| t.span);
        return Err(match here {
            Some(span) => invalid_stmt(span, format!("Unrecognized {what}")),
            None => eof_err(p, what),
        });
    };
    let start = p.tokens[p.idx].span.start;
    let finish = p.tokens[end - 1].span.end;
    p.idx = end;
    Ok((kind, Span { start, end: finish }))
}

// ---------------------------------------------------------------------------
// Function signature parsing.
// ---------------------------------------------------------------------------

fn parse_function_signature(p: &mut Parser<'_>) -> ParseResult<AstFunctionSignature> {
    let signature = p.parse_routine_signature()?;
    let params = signature.params.map_err(|text| {
        ParseError::new(
            text.span,
            ParseErrorKind::InvalidStatement {
                message: "Expected each argument as [mode] [name] type".to_string(),
            },
        )
    })?;
    Ok(AstFunctionSignature {
        lparen_span: signature.lparen_span,
        rparen_span: signature.rparen_span,
        args: params
            .iter()
            .map(|param| AstFunctionArgType {
                span: param.type_span.unwrap_or(param.span),
            })
            .collect(),
    })
}

// ---------------------------------------------------------------------------
// Grantee.
// ---------------------------------------------------------------------------

pub(crate) fn parse_grantee(p: &mut Parser<'_>) -> ParseResult<AstGrantee> {
    if peek_two_lexemes_eq(p, "DATABASE", "ROLE") {
        let db_tok = consume_one(p)?;
        let role_tok = consume_one(p)?;
        let name_span = p.parse_principal_span()?;
        return Ok(AstGrantee::DatabaseRole {
            keyword_span: Span {
                start: db_tok.span.start,
                end: role_tok.span.end,
            },
            name_span,
        });
    }
    if peek_two_lexemes_eq(p, "APPLICATION", "ROLE") {
        let app_tok = consume_one(p)?;
        let role_tok = consume_one(p)?;
        let name_span = p.parse_principal_span()?;
        return Ok(AstGrantee::ApplicationRole {
            keyword_span: Span {
                start: app_tok.span.start,
                end: role_tok.span.end,
            },
            name_span,
        });
    }
    if peek_lexeme_eq(p, "ROLE") {
        let kw = consume_one(p)?;
        let name_span = p.parse_principal_span()?;
        return Ok(AstGrantee::Role {
            role_keyword_span: Some(kw.span),
            name_span,
        });
    }
    if peek_lexeme_eq(p, "USER") {
        let kw = consume_one(p)?;
        let name_span = p.parse_principal_span()?;
        return Ok(AstGrantee::User {
            keyword_span: kw.span,
            name_span,
        });
    }
    if peek_lexeme_eq(p, "SHARE") {
        let mut keyword_span = consume_one(p)?.span;
        let package = p.words_end(p.idx, &["IN", "APPLICATION", "PACKAGE"]);
        if let Some(past) = package {
            keyword_span.end = p.tokens[past - 1].span.end;
            p.idx = past;
        }
        let name_span = p.parse_principal_span()?;
        return Ok(AstGrantee::Share {
            keyword_span,
            name_span,
            application_package: package.is_some(),
        });
    }
    if peek_lexeme_eq(p, "RECIPIENT") && peek_lexemes_n(p, 2).len() == 2 {
        let kw = consume_one(p)?;
        let name_span = p.parse_principal_span()?;
        return Ok(AstGrantee::Recipient {
            keyword_span: kw.span,
            name_span,
        });
    }
    if peek_lexeme_eq(p, "APPLICATION") {
        let kw = consume_one(p)?;
        let name_span = p.parse_principal_span()?;
        return Ok(AstGrantee::Application {
            keyword_span: kw.span,
            name_span,
        });
    }
    // `GROUP <name>` — Redshift permission group (deprecated PG noise word).
    // In grantee position GROUP is unambiguous (no GROUP BY here).
    if peek_lexeme_eq(p, "GROUP") {
        let kw = consume_one(p)?;
        let name_span = p.parse_principal_span()?;
        return Ok(AstGrantee::Group {
            keyword_span: kw.span,
            name_span,
        });
    }
    // A grantee with no keyword (`TO r1`). A MySQL grantee is
    // `'user'@'host'`; consume an optional `@host` suffix so a REVOKE (or
    // GRANT routed here) from `'u'@'h'` parses instead of leaving the
    // `@host` dangling.
    let mut name_span = p.parse_principal_span()?;
    name_span.end = consume_optional_grantee_host(p, name_span.end);
    Ok(AstGrantee::Unqualified { name_span })
}

/// Consume an optional MySQL `@host` grantee suffix, returning the extended
/// span end. A no-op (returns `name_end`) when no `@host` follows — harmless
/// for non-MySQL grantees, where `@` never appears in grantee position.
fn consume_optional_grantee_host(p: &mut Parser<'_>, name_end: u32) -> u32 {
    match p.mysql_account_host_at(p.idx) {
        Some((end, _)) => {
            p.idx = end;
            p.tokens[end - 1].span.end
        }
        None => name_end,
    }
}

// ---------------------------------------------------------------------------
// Trailing-clause consumers.
// ---------------------------------------------------------------------------

pub(crate) fn consume_with_grant_option(p: &mut Parser<'_>) -> Option<Span> {
    if !peek_token_kind(p, TokenKind::Keyword(Keyword::With)) {
        return None;
    }
    let lexs = peek_lexemes_n(p, 3);
    if lexs.len() < 3 {
        return None;
    }
    if lexs[0].0 != "WITH" || lexs[1].0 != "GRANT" || lexs[2].0 != "OPTION" {
        return None;
    }
    let start = lexs[0].1.start;
    let end = lexs[2].1.end;
    for _ in 0..3 {
        let _ = p.advance();
    }
    Some(Span { start, end })
}

/// `GRANT OPTION FOR`, consumed.
pub(crate) fn consume_grant_option_for(p: &mut Parser<'_>) -> Option<AstOptionFor> {
    if !peek_lexeme_eq(p, "GRANT") {
        return None;
    }
    consume_option_for(p)
}

pub(crate) fn consume_cascade_mode(p: &mut Parser<'_>) -> Option<AstCascadeMode> {
    if peek_lexeme_eq(p, "RESTRICT") {
        let _ = p.advance();
        Some(AstCascadeMode::Restrict)
    } else if peek_lexeme_eq(p, "CASCADE") {
        let _ = p.advance();
        Some(AstCascadeMode::Cascade)
    } else {
        None
    }
}

fn consume_ownership_disposition(p: &mut Parser<'_>) -> Option<AstOwnershipDisposition> {
    let lexs = peek_lexemes_n(p, 3);
    if lexs.len() < 3 {
        return None;
    }
    let head = lexs[0].0.as_str();
    if (head == "COPY" || head == "REVOKE") && lexs[1].0 == "CURRENT" && lexs[2].0 == "GRANTS" {
        let disposition = if head == "COPY" {
            AstOwnershipDisposition::Copy
        } else {
            AstOwnershipDisposition::Revoke
        };
        for _ in 0..3 {
            let _ = p.advance();
        }
        return Some(disposition);
    }
    None
}

// ---------------------------------------------------------------------------
// Token-level helpers.
// ---------------------------------------------------------------------------

pub(crate) fn expect_keyword<'a>(
    p: &mut Parser<'a>,
    keyword: Keyword,
    label: &str,
) -> ParseResult<&'a Token> {
    let tok = p.peek_non_trivia().ok_or_else(|| eof_err(p, label))?;
    if !matches!(tok.kind, TokenKind::Keyword(k) if k == keyword) {
        let msg = format!(
            "Expected {} keyword, found '{}'",
            label,
            tok.lexeme(p.source)
        );
        return Err(invalid_stmt(tok.span, msg));
    }
    Ok(p.advance().expect_invariant("peek confirmed"))
}

fn consume_one<'a>(p: &mut Parser<'a>) -> ParseResult<&'a Token> {
    let _ = p.peek_non_trivia();
    p.advance().ok_or_else(|| eof_err(p, "token"))
}

pub(crate) fn peek_lexeme_eq(p: &mut Parser<'_>, expected: &str) -> bool {
    p.peek_non_trivia()
        .map(|t| t.lexeme(p.source).eq_ignore_ascii_case(expected))
        .unwrap_or(false)
}

fn peek_two_lexemes_eq(p: &mut Parser<'_>, first: &str, second: &str) -> bool {
    let lexs = peek_lexemes_n(p, 2);
    lexs.len() == 2
        && lexs[0].0.eq_ignore_ascii_case(first)
        && lexs[1].0.eq_ignore_ascii_case(second)
}

fn peek_token_kind(p: &mut Parser<'_>, want: TokenKind) -> bool {
    match p.peek_non_trivia() {
        Some(t) => {
            std::mem::discriminant(&t.kind) == std::mem::discriminant(&want) && t.kind == want
        }
        None => false,
    }
}

/// Peek up to `max` non-trivia, non-EOF tokens without mutating `p.idx`.
/// Returns each as `(uppercased lexeme, span)`.
fn peek_lexemes_n(p: &Parser<'_>, max: usize) -> Vec<(String, Span)> {
    let mut out: Vec<(String, Span)> = Vec::new();
    let mut i = p.idx;
    while out.len() < max && i < p.tokens.len() {
        let t = &p.tokens[i];
        i += 1;
        if matches!(
            t.kind,
            TokenKind::Eof | TokenKind::LineComment | TokenKind::BlockComment
        ) {
            continue;
        }
        out.push((t.lexeme(p.source).to_uppercase(), t.span));
    }
    out
}

#[inline]
pub(crate) fn current_position(p: &Parser<'_>) -> u32 {
    if let Some(prev) = p.idx.checked_sub(1).and_then(|i| p.tokens.get(i)) {
        prev.span.end
    } else {
        0
    }
}

#[inline]
pub(crate) fn body_start_pos_after(tok: &Token) -> u32 {
    tok.span.end
}

fn eof_err(p: &Parser<'_>, expected: &str) -> ParseError {
    ParseError::new(
        // Use the last token's span if available, else default.
        p.tokens
            .last()
            .map(|t| t.span)
            .unwrap_or(Span { start: 0, end: 0 }),
        ParseErrorKind::InvalidStatement {
            message: format!("Expected {} but reached end of input", expected),
        },
    )
}

fn invalid_stmt(span: Span, message: String) -> ParseError {
    ParseError::new(span, ParseErrorKind::InvalidStatement { message })
}
