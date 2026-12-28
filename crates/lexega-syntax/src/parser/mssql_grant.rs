// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! MSSQL T-SQL `GRANT` typed parser.
//!
//! Parses `AstStmt::Grant` into the typed [`AstGrant`] for the MSSQL grammar:
//!
//! ```text
//! GRANT { ALL [ PRIVILEGES ] | <permission> [ ,...n ] }
//!   [ ON [ <class>:: ] securable ]
//!   TO <principal> [ ,...n ]
//!   [ WITH GRANT OPTION ]
//!   [ AS <principal> ]
//! ```
//!
//! Three shape differences from Snowflake drive the dialect split:
//! - **Optional `ON` clause** — a permission written with no `ON` carries
//!   an empty `objects` vec, and the securable its names imply
//!   (`implied_securable`): the server for a server permission
//!   (`CONTROL SERVER`, `ALTER ANY LOGIN`, `VIEW ANY DATABASE`, …), else the
//!   database the statement runs in (`CONTROL`, `ALTER ANY USER`).
//! - **Class qualifier** — `LOGIN::sa`, `SCHEMA::dbo`, `OBJECT::dbo.t`,
//!   `USER::etl_user`, `DATABASE::db1`. The class lexeme is preserved on
//!   the produced `AstObjectKind` (typed for `SCHEMA` / `DATABASE`,
//!   `Other { lexemes: ["LOGIN"] }` / etc. for MSSQL-specific securables).
//! - **Multi-principal** — `TO p1, p2, p3`. Each principal becomes one
//!   entry in `body.grantees`.
//!
//! The `AS <principal>` ownership-delegation clause is kept on
//! `AstPrivilegeGrantBody` as [`AstGrantor`].
//!
//! ## Failure semantics
//!
//! Mirrors `mssql_deny.rs` / `grant.rs`: typed-parse failure rolls back
//! to just past the `GRANT` keyword, consumes to the next semicolon, and
//! emits `AstGrantShape::Unparsed`. Customer SQL never aborts at the
//! statement level due to a malformed GRANT.

use crate::ast::{
    AstGrant, AstGrantObject, AstGrantShape, AstGrantee, AstGrantor, AstImpliedSecurable,
    AstObjectKind, AstPrivilegeGrantBody, AstPrivilegeKind, AstPrivilegeList, AstSecurableClass,
    AstStmt,
};
use crate::error::{ExpectInvariant, ParseResult, ParseResultExt};
use crate::lexer::token::{Span, TokenKind};
use crate::lexer::{Keyword, Operator, Punctuation};
use crate::parser::core::Parser;
use crate::parser::grant::{
    body_start_pos_after, consume_column_list, consume_with_grant_option, current_position,
    expect_keyword, parse_grantee, parse_privilege_list,
};

/// Parse a T-SQL `GRANT ...` statement. Always succeeds: typed-parse
/// failure degrades the body to `AstGrantShape::Unparsed`.
pub(crate) fn parse_grant_mssql(p: &mut Parser<'_>) -> ParseResult<AstStmt> {
    let _depth = p.track_depth("mssql_grant")?;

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
    })))
}

/// Body parser: privileges → optional ON → required TO with multi-grantee
/// → optional WITH GRANT OPTION → optional AS principal.
fn try_parse_privilege_body(p: &mut Parser<'_>) -> ParseResult<AstPrivilegeGrantBody> {
    let privileges = parse_privilege_list(p)?;

    // A permission written with no ON is on the securable its names imply.
    let (objects, implied) = if peek_token_kind(p, TokenKind::Keyword(Keyword::On)) {
        let _on = p.advance().expect_invariant("ON token");
        let object = parse_mssql_grant_object(p)?;
        (vec![object], None)
    } else {
        (Vec::new(), Some(implied_securable(&privileges)))
    };

    expect_keyword(p, Keyword::To, "TO")?;

    let mut grantees: Vec<AstGrantee> = Vec::new();
    grantees.push(parse_grantee(p)?);
    while peek_token_kind(p, TokenKind::Punctuation(Punctuation::Comma)) {
        let _ = p.advance();
        grantees.push(parse_grantee(p)?);
    }

    let with_grant_option = consume_with_grant_option(p);

    // Optional trailing `AS <principal>`.
    let grantor = if peek_token_kind(p, TokenKind::Keyword(Keyword::As)) {
        let as_tok = p
            .advance()
            .ok_or_eof(p.current_span(), vec!["AS".to_string()])?;
        let principal_name_span = p.parse_principal_span()?;
        Some(AstGrantor {
            keyword_span: as_tok.span,
            principal_name_span,
        })
    } else {
        None
    };

    Ok(AstPrivilegeGrantBody {
        privileges,
        objects,
        implied_securable: implied,
        grantees,
        with_grant_option,
        grantor,
        for_operations: None,
    })
}

/// SQL Server's server permissions, as "GRANT Server Permissions" lists
/// them, each word upper-cased and one space apart.
const SERVER_PERMISSIONS: &[&str] = &[
    "ADMINISTER BULK OPERATIONS",
    "ALTER ANY AVAILABILITY GROUP",
    "ALTER ANY CONNECTION",
    "ALTER ANY CREDENTIAL",
    "ALTER ANY DATABASE",
    "ALTER ANY ENDPOINT",
    "ALTER ANY EVENT NOTIFICATION",
    "ALTER ANY EVENT SESSION",
    "ALTER ANY LINKED SERVER",
    "ALTER ANY LOGIN",
    "ALTER ANY SERVER AUDIT",
    "ALTER ANY SERVER ROLE",
    "ALTER RESOURCES",
    "ALTER SERVER STATE",
    "ALTER SETTINGS",
    "ALTER TRACE",
    "AUTHENTICATE SERVER",
    "CONNECT ANY DATABASE",
    "CONNECT SQL",
    "CONTROL SERVER",
    "CREATE ANY DATABASE",
    "CREATE AVAILABILITY GROUP",
    "CREATE DDL EVENT NOTIFICATION",
    "CREATE ENDPOINT",
    "CREATE LOGIN",
    "CREATE SERVER ROLE",
    "CREATE TRACE EVENT NOTIFICATION",
    "EXTERNAL ACCESS ASSEMBLY",
    "IMPERSONATE ANY LOGIN",
    "SELECT ALL USER SECURABLES",
    "SHUTDOWN",
    "UNSAFE ASSEMBLY",
    "VIEW ANY DATABASE",
    "VIEW ANY DEFINITION",
    "VIEW ANY PERFORMANCE DEFINITION",
    "VIEW ANY SECURITY DEFINITION",
    "VIEW SERVER PERFORMANCE STATE",
    "VIEW SERVER SECURITY STATE",
    "VIEW SERVER STATE",
];

/// The securable the permissions `privileges`, written with no `ON`, are
/// on: the server where one of them is a server permission (a statement
/// grants permissions of one class), else the database the statement runs
/// in. `ALL` with no `ON` is the database's.
pub(crate) fn implied_securable(privileges: &AstPrivilegeList) -> AstImpliedSecurable {
    let server = privileges.privileges.iter().any(|privilege| {
        if let AstPrivilegeKind::Other { lexemes } = &privilege.kind {
            SERVER_PERMISSIONS.contains(&lexemes.join(" ").as_str())
        } else {
            false
        }
    });
    if server {
        AstImpliedSecurable::Server
    } else {
        AstImpliedSecurable::CurrentDatabase
    }
}

/// Parse the MSSQL `[ <class>:: ] <name>` shape into an `AstGrantObject`.
///
/// Recognized classes:
/// - `SCHEMA::<name>` → [`AstObjectKind::Schema`]
/// - `DATABASE::<name>` → [`AstObjectKind::Database`]
/// - `USER::<name>` → [`AstObjectKind::User`]
/// - `ROLE::<name>` → [`AstObjectKind::Role`]
/// - `OBJECT::<name>` → [`AstObjectKind::SchemaObject`]
/// - any other class → [`AstObjectKind::Other`] with the class lexeme
///   preserved (e.g. `LOGIN::`, `SERVER ROLE::`)
/// - no class → [`AstObjectKind::SchemaObject`], T-SQL's default class
pub(crate) fn parse_mssql_grant_object(p: &mut Parser<'_>) -> ParseResult<AstGrantObject> {
    let (object_kind, kind_span, class) = if peek_two_lexemes_form_class_qualifier(p) {
        p.skip_trivia();
        let at = p.idx;
        let class_tok = p.advance().expect_invariant("class lexeme");
        let class_span = class_tok.span;
        let class_lex = class_tok.lexeme(p.source).to_uppercase();
        let _colon_colon = p.advance().expect_invariant("::");
        let kind = mssql_class_to_object_kind(&class_lex);
        (kind, Some(class_span), securable_class(p, at, at + 1))
    } else if let Some((kind, past)) = multi_word_class(p) {
        let at = p.idx;
        let class_span = match (p.tokens.get(p.idx), p.tokens.get(past - 1)) {
            (Some(first), Some(last)) => Some(Span {
                start: first.span.start,
                end: last.span.end,
            }),
            (Some(_) | None, Some(_) | None) => None,
        };
        p.idx = past;
        let _colon_colon = p.advance().expect_invariant("::");
        (kind, class_span, securable_class(p, at, past))
    } else {
        // No class qualifier — MSSQL defaults to OBJECT class.
        (
            AstObjectKind::SchemaObject,
            None,
            Some(AstSecurableClass::Object),
        )
    };

    // `USER::u` and `ROLE::r` name principals.
    let name_span = if object_kind.is_principal() {
        p.parse_principal_span()?
    } else {
        p.parse_qualified_name_span()?
    };
    // `ON dbo.t (a, b)`: the permission on those columns only.
    consume_column_list(p)?;

    Ok(AstGrantObject::Single {
        object_kind,
        kind_span,
        name_span,
        function_signature: None,
        class,
    })
}

/// The classes of securable SQL Server's `class::` forms write, by their
/// words ("Securables").
const SECURABLE_CLASSES: &[(&[&str], AstSecurableClass)] = &[
    (&["APPLICATION", "ROLE"], AstSecurableClass::ApplicationRole),
    (&["ASSEMBLY"], AstSecurableClass::Assembly),
    (&["ASYMMETRIC", "KEY"], AstSecurableClass::AsymmetricKey),
    (
        &["AVAILABILITY", "GROUP"],
        AstSecurableClass::AvailabilityGroup,
    ),
    (&["CERTIFICATE"], AstSecurableClass::Certificate),
    (&["CONTRACT"], AstSecurableClass::Contract),
    (&["DATABASE"], AstSecurableClass::Database),
    (
        &["DATABASE", "SCOPED", "CREDENTIAL"],
        AstSecurableClass::DatabaseScopedCredential,
    ),
    (&["ENDPOINT"], AstSecurableClass::Endpoint),
    (
        &["EXTERNAL", "LANGUAGE"],
        AstSecurableClass::ExternalLanguage,
    ),
    (&["EXTERNAL", "LIBRARY"], AstSecurableClass::ExternalLibrary),
    (&["FULLTEXT", "CATALOG"], AstSecurableClass::FulltextCatalog),
    (
        &["FULLTEXT", "STOPLIST"],
        AstSecurableClass::FulltextStoplist,
    ),
    (&["LOGIN"], AstSecurableClass::Login),
    (&["MESSAGE", "TYPE"], AstSecurableClass::MessageType),
    (&["OBJECT"], AstSecurableClass::Object),
    (
        &["REMOTE", "SERVICE", "BINDING"],
        AstSecurableClass::RemoteServiceBinding,
    ),
    (&["ROLE"], AstSecurableClass::Role),
    (&["ROUTE"], AstSecurableClass::Route),
    (&["SCHEMA"], AstSecurableClass::Schema),
    (
        &["SEARCH", "PROPERTY", "LIST"],
        AstSecurableClass::SearchPropertyList,
    ),
    (&["SERVER", "ROLE"], AstSecurableClass::ServerRole),
    (&["SERVICE"], AstSecurableClass::Service),
    (&["SYMMETRIC", "KEY"], AstSecurableClass::SymmetricKey),
    (&["TYPE"], AstSecurableClass::Type),
    (&["USER"], AstSecurableClass::User),
    (
        &["XML", "SCHEMA", "COLLECTION"],
        AstSecurableClass::XmlSchemaCollection,
    ),
];

/// The class the words from token `at` to `past` write, where they are one
/// of [`SECURABLE_CLASSES`] whole.
fn securable_class(p: &Parser<'_>, at: usize, past: usize) -> Option<AstSecurableClass> {
    SECURABLE_CLASSES
        .iter()
        .find(|(words, _)| p.words_end(at, words) == Some(past))
        .map(|(_, class)| *class)
}

/// A class of securable written in more than one word, then `::`, at the
/// parser's position (`SERVER ROLE::r`, `AVAILABILITY GROUP::ag`): its kind,
/// as [`Parser::object_kind_at`] reads the words, and the index past them.
fn multi_word_class(p: &Parser<'_>) -> Option<(AstObjectKind, usize)> {
    let (kind, past) = p.object_kind_at(p.idx)?;
    let qualified = p
        .tokens
        .get(past)
        .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::ColonColon)));
    (past > p.idx + 1 && qualified).then_some((kind, past))
}

/// Peek for the `<identifier>::` pattern that marks an MSSQL class
/// qualifier. Distinguishes `SCHEMA::dbo` (class-qualified) from `dbo.t`
/// (bare 2-part name).
fn peek_two_lexemes_form_class_qualifier(p: &mut Parser<'_>) -> bool {
    // First token must be identifier-like (keyword or identifier — MSSQL
    // class names like SCHEMA, DATABASE, OBJECT lex as keywords; LOGIN,
    // USER, ROLE may lex as identifiers).
    let first_ok = match p.peek_non_trivia() {
        Some(t) => matches!(t.kind, TokenKind::Identifier { .. } | TokenKind::Keyword(_)),
        None => return false,
    };
    if !first_ok {
        return false;
    }
    // Second token must be `::`.
    let mut i = p.idx;
    let mut skipped_first = false;
    while i < p.tokens.len() {
        let t = &p.tokens[i];
        i += 1;
        if matches!(
            t.kind,
            TokenKind::Eof | TokenKind::LineComment | TokenKind::BlockComment
        ) {
            continue;
        }
        if !skipped_first {
            skipped_first = true;
            continue;
        }
        return matches!(t.kind, TokenKind::Operator(Operator::ColonColon));
    }
    false
}

/// Map an MSSQL securable-class lexeme to an `AstObjectKind`. Unknown
/// classes preserve the original spelling in `Other`.
fn mssql_class_to_object_kind(class_lex: &str) -> AstObjectKind {
    match class_lex {
        "SCHEMA" => AstObjectKind::Schema,
        "DATABASE" => AstObjectKind::Database,
        "USER" => AstObjectKind::User,
        "ROLE" => AstObjectKind::Role,
        "OBJECT" => AstObjectKind::SchemaObject,
        other => AstObjectKind::Other {
            lexemes: vec![other.to_string()],
        },
    }
}

#[inline]
fn peek_token_kind(p: &mut Parser<'_>, want: TokenKind) -> bool {
    p.peek_non_trivia()
        .map(|t| std::mem::discriminant(&t.kind) == std::mem::discriminant(&want) && t.kind == want)
        .unwrap_or(false)
}
