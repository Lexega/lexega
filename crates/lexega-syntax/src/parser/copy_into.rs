// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! COPY INTO statement parsing.
//!
//! Handles both forms of COPY INTO:
//! - Load: `COPY INTO <table> FROM <stage> ...`
//! - Unload: `COPY INTO <stage> FROM <table/query> ...`
//!
//! Reference: <https://docs.snowflake.com/en/sql-reference/sql/copy-into-table>

use crate::ast::{
    AstCopyOption, AstSettingValueKind, AstStageCredentialOption, AstStageCredentialOptionValue,
};
use crate::lexer::{decode_string_literal, Keyword, Operator, Punctuation, TokenKind};
use crate::parser::core::{NamePosition, Parser};
use crate::parser::create_stage::try_parse_credential_option;
use crate::parser::set_operations::star_over_table;
use crate::parser::sql_stmt::{build_copy_into_span, build_select, build_table_ref};

/// Parse COPY INTO statement.
///
/// COPY INTO can take two forms:
/// 1. COPY INTO <table> FROM <stage/location> ...  (load data)
/// 2. COPY INTO <stage/location> FROM <table/query> ... (unload data)
///
/// This function determines which variant based on what follows the INTO keyword.
pub(crate) fn try_parse_copy_into_stmt_with_parser(
    p: &mut Parser<'_>,
) -> crate::error::ParseResult<crate::ast::AstStmt> {
    use crate::error::{ExpectInvariant, ParseError, ParseResultExt};

    let kw = p
        .advance()
        .ok_or_eof(p.current_span(), vec!["COPY".to_string()])?; // COPY
    let keyword_span = kw.span;

    // Expect INTO keyword
    let into_tok = p.peek_non_trivia().ok_or_else(|| {
        ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidSyntax {
                message: "COPY statement requires INTO keyword".to_string(),
            },
        )
    })?;

    if !into_tok.lexeme(p.source).eq_ignore_ascii_case("INTO") {
        return Err(ParseError::new(
            into_tok.span,
            crate::error::ParseErrorKind::InvalidSyntax {
                message: format!(
                    "Expected INTO after COPY, found '{}'",
                    into_tok.lexeme(p.source)
                ),
            },
        ));
    }

    p.advance()
        .expect_invariant("INTO keyword confirmed by prior validation");

    // Peek at the next token to determine variant
    // If it starts with @ it's a stage (location variant)
    // Otherwise, try to parse as table name (table variant)
    let next_tok = p.peek_non_trivia().ok_or_else(|| {
        ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidSyntax {
                message: "COPY INTO requires a target (table or location)".to_string(),
            },
        )
    })?;

    let is_location =
        next_tok.lexeme(p.source).starts_with('@') || next_tok.lexeme(p.source).starts_with('\'');

    if is_location {
        // COPY INTO <location> FROM <table/query>
        parse_copy_into_location(p, keyword_span)
    } else {
        // COPY INTO <table> FROM <stage/location>
        parse_copy_into_table(p, keyword_span)
    }
}

/// Parse COPY INTO <table> FROM <stage> variant
fn parse_copy_into_table(
    p: &mut Parser<'_>,
    _keyword_span: crate::lexer::Span,
) -> crate::error::ParseResult<crate::ast::AstStmt> {
    use crate::error::{ExpectInvariant, ParseError};

    // The statement's `FROM`, outside parentheses. With none, the statement
    // loads the table's own stage, and the table is its name with an
    // optional column list.
    let table_start_idx = p.idx;
    let from_at = {
        let mut depth = 0usize;
        let mut at = table_start_idx;
        loop {
            let Some(tok) = p.tokens.get(at) else {
                break None;
            };
            if matches!(
                tok.kind,
                TokenKind::Eof
                    | TokenKind::Punctuation(Punctuation::Semi)
                    | TokenKind::Operator(Operator::Pipe)
            ) {
                break None;
            }
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
            } else if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && tok.lexeme(p.source).eq_ignore_ascii_case("FROM") {
                break Some(at);
            }
            at += 1;
        }
    };
    let table_end_idx = match from_at {
        Some(at) => at,
        None => p
            .object_name_end(table_start_idx)
            .map(|name_end| p.parens_end(name_end).unwrap_or(name_end))
            .unwrap_or(table_start_idx),
    };
    p.idx = table_end_idx;

    // `name [(column, …) | BY POSITION]`: the name, then what follows it.
    let mut columns = Vec::new();
    let mut columns_span = None;
    let mut column_match = crate::ast::AstLoadColumnMatch::Unstated;
    let table_name = if table_end_idx > table_start_idx {
        let node_id = p.id_gen.next();
        let name_end = p.object_name_end(table_start_idx).filter(|&end| {
            end == table_end_idx
                || p.parens_end(end) == Some(table_end_idx)
                || p.words_end(end, &["BY", "POSITION"]) == Some(table_end_idx)
        });
        if let Some(end) = name_end.filter(|&end| end < table_end_idx) {
            if p.parens_end(end) == Some(table_end_idx) {
                columns = p.insert_column_entries(end, table_end_idx - 1);
                columns_span = p.tokens_span(end, table_end_idx);
            } else if let Some(clause) = p.tokens_span(end, table_end_idx) {
                column_match = crate::ast::AstLoadColumnMatch::Position(clause);
            }
        }
        p.object_ref_of_range(table_start_idx, name_end.unwrap_or(table_end_idx), node_id)
    } else {
        return Err(ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidSyntax {
                message: "COPY INTO requires a table name".to_string(),
            },
        ));
    };

    let from_keyword = from_at.map(|_| {
        p.advance()
            .expect_invariant("FROM found by the scan above")
            .span
    });

    // Parse FROM clause (stage/location and all options)
    // This includes: stage/location, FILES, PATTERN, FILE_FORMAT, copy options, VALIDATION_MODE
    let from_start_idx = p.idx;
    let source = match from_keyword {
        Some(_) => load_source(p, from_start_idx),
        None => {
            // The target's own stage: its parts are the target's.
            let stage = crate::ast::AstObjectRef {
                name_kind: crate::ast::AstTableNameKind::TableStage,
                node_id: p.id_gen.next(),
                ..table_name.clone()
            };
            let span = stage.span;
            let query =
                select_star_from(p, span, crate::ast::AstTableSource::Named(Box::new(stage)));
            Ok(crate::ast::AstLoadSource::TableStage(Box::new(query)))
        }
    };
    let mut validate_span = None;
    let mut schema_evolution_span = None;

    // The external location the load reads, written as a string after
    // `FROM` (`COPY INTO t FROM 's3://…'`) or as its query's one source
    // (`FROM (SELECT … FROM 's3://…')`).
    let location_span = match &source {
        Ok(crate::ast::AstLoadSource::Query(query)) => location_read_by(query),
        Ok(crate::ast::AstLoadSource::Files(_) | crate::ast::AstLoadSource::TableStage(_))
        | Err(_) => None,
    }
    .or_else(|| {
        p.tokens
            .get(from_start_idx)
            .filter(|tok| from_keyword.is_some() && tok.kind.is_string_literal())
            .map(|tok| tok.span)
    });
    let (from_location_url, from_location_url_span) = match location_span {
        Some(span) => (
            p.source
                .get(span.start as usize..span.end as usize)
                .and_then(|text| decode_string_literal(text, p.dialect))
                .map(|d| d.value),
            Some(span),
        ),
        None => (None, None),
    };
    let from_stage = from_keyword.and_then(|_| p.stage_ref_at(from_start_idx));
    let mut file_format_name = None;
    let mut credentials: Vec<AstStageCredentialOption> = Vec::new();
    let mut copy_options: Vec<AstCopyOption> = Vec::new();
    let mut depth: i32 = 0;
    while let Some(tok) = p.peek_non_trivia() {
        if depth == 0 && file_format_name.is_none() {
            file_format_name = file_format_name_at(p, p.idx);
        }
        // Databricks' `CREDENTIAL (…)`, `FORMAT_OPTIONS (…)`, `COPY_OPTIONS (…)`.
        if ["CREDENTIAL", "FORMAT_OPTIONS", "COPY_OPTIONS"]
            .iter()
            .any(|w| tok.lexeme(p.source).eq_ignore_ascii_case(w))
        {
            p.record_option_list_secrets(p.idx + 1);
        }
        // Databricks `WITH (CREDENTIAL (AWS_ACCESS_KEY = '…', …))`: the
        // temporary credentials the source is read with.
        if tok.lexeme(p.source).eq_ignore_ascii_case("CREDENTIAL") {
            if let Some(entries) = databricks_temporary_credentials(p) {
                credentials.extend(entries);
                continue;
            }
        }
        // Databricks `COPY_OPTIONS ('force' = 'true', …)`: each entry is a
        // copy option.
        if depth == 0 && tok.lexeme(p.source).eq_ignore_ascii_case("COPY_OPTIONS") {
            if let Some((entries, merges_schema)) = databricks_copy_options(p) {
                copy_options.extend(entries);
                schema_evolution_span = schema_evolution_span.or(merges_schema);
                continue;
            }
        }
        if tok.lexeme(p.source).eq_ignore_ascii_case("ENCRYPTION") {
            credentials.extend(encryption_credentials(p));
        }
        // Databricks `VALIDATE [ALL | <n> ROWS]`.
        if depth == 0 && tok.lexeme(p.source).eq_ignore_ascii_case("VALIDATE") {
            let past = p
                .words_end(p.idx + 1, &["ALL"])
                .or_else(|| {
                    p.tokens
                        .get(p.idx + 1)
                        .is_some_and(|t| t.kind.literal_kind().is_some())
                        .then(|| p.words_end(p.idx + 2, &["ROWS"]))
                        .flatten()
                })
                .unwrap_or(p.idx + 1);
            validate_span = p.tokens_span(p.idx, past);
        }
        match tok.kind {
            TokenKind::Eof
            | TokenKind::Punctuation(Punctuation::Semi)
            | TokenKind::Operator(Operator::Pipe) => break,
            // Loading straight from an external location embeds credentials
            // on the statement — same typed extraction (and redaction-span
            // recording) as the unload direction.
            TokenKind::Keyword(Keyword::Credentials) => {
                extract_inline_credentials(p, &mut credentials);
            }
            // Track nesting so a `NAME = VALUE` inside a parenthesized value
            // (FILE_FORMAT = (...)) or subquery isn't read as a top-level option.
            TokenKind::Punctuation(Punctuation::LParen) => {
                depth += 1;
                let _ = p.advance();
            }
            TokenKind::Punctuation(Punctuation::RParen) => {
                depth = depth.saturating_sub(1);
                let _ = p.advance();
            }
            _ if depth == 0 => {
                let option_at = p.idx;
                match try_parse_copy_option(p) {
                    Some(opt) => {
                        // `NAME = VALUE`: the value's first token is two past the name.
                        if p.word_at(option_at, "VALIDATION_MODE") {
                            validate_span = Some(opt.span);
                        } else if p.word_at(option_at, "MATCH_BY_COLUMN_NAME") {
                            column_match = if p.word_at(option_at + 2, "NONE") {
                                crate::ast::AstLoadColumnMatch::Position(opt.span)
                            } else {
                                crate::ast::AstLoadColumnMatch::Name(opt.span)
                            };
                        }
                        copy_options.push(opt);
                    }
                    None => {
                        let _ = p.advance();
                    }
                }
            }
            _ => {
                let _ = p.advance();
            }
        }
    }
    let from_end_idx = p.idx;
    if from_keyword.is_some() && from_end_idx == from_start_idx {
        return Err(ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidSyntax {
                message: "COPY INTO <table> FROM requires a stage or location".to_string(),
            },
        ));
    }
    // From `FROM`, or the first option where none is written, to the end.
    let from_span = from_keyword
        .map(|keyword| keyword.start)
        .or_else(|| (from_end_idx > from_start_idx).then(|| p.tokens[from_start_idx].span.start))
        .map(|start| crate::lexer::Span {
            start,
            end: p.tokens[from_end_idx - 1].span.end,
        });
    let span = build_copy_into_span(_keyword_span, p.tokens[from_end_idx - 1].span.end);

    // The opaque `from_span` preserves the full FROM clause byte-for-byte;
    // `copy_options` carries the typed `NAME = VALUE` settings extracted above.
    let options_span = None;

    Ok(crate::ast::AstStmt::CopyIntoTable {
        node_id: p.id_gen.next(),
        span,
        table_name,
        load: Box::new(crate::ast::AstLoad {
            columns,
            columns_span,
            column_match,
            source,
            validate_span,
            schema_evolution_span,
            location_url: from_location_url,
            location_url_span: from_location_url_span,
        }),
        from_keyword,
        from_span,
        options_span,
        copy_options,
        from_stage: from_stage.map(Box::new),
        file_format_name: file_format_name.map(Box::new),
        credentials,
    })
}

/// What the load whose source starts at token `at`, just past `FROM`,
/// reads, parsed in place: the parser's position is left at `at`, so the
/// option walk that follows still reads every token. A query that does not
/// parse, and a source that is no stage, location or query, is its text.
fn load_source(
    p: &mut Parser<'_>,
    at: usize,
) -> Result<crate::ast::AstLoadSource, crate::ast::UnreadText> {
    let source = load_source_in_place(p, at);
    p.idx = at;
    source
}

fn load_source_in_place(
    p: &mut Parser<'_>,
    at: usize,
) -> Result<crate::ast::AstLoadSource, crate::ast::UnreadText> {
    let Some(tok) = p.tokens.get(at).cloned() else {
        return Err(crate::ast::UnreadText {
            span: p.current_span(),
        });
    };
    let unread = |span: Option<crate::lexer::Span>| crate::ast::UnreadText {
        span: span.unwrap_or(tok.span),
    };
    // `( <query> )`.
    if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
        let close = p.parens_end(at);
        let parens = close.and_then(|past| p.tokens_span(at, past));
        p.idx = at + 1;
        let query = p.parse_statement();
        let closed = close.is_some_and(|past| p.idx + 1 == past);
        return match query {
            Ok(query) if closed => Ok(crate::ast::AstLoadSource::Query(Box::new(query))),
            Ok(_) | Err(_) => Err(unread(parens)),
        };
    }
    // `@stage[/path]`, `@~`, `@%t`, or a quoted location.
    let (span, source) = if tok.kind.is_string_literal() {
        let name = crate::ast::AstObjectRef {
            name_kind: crate::ast::AstTableNameKind::Location,
            node_id: p.id_gen.next(),
            span: tok.span,
            // A location, not a dotted name: no parts.
            parts: None,
            identifier: None,
        };
        (tok.span, crate::ast::AstTableSource::Named(Box::new(name)))
    } else if let Some((next, mut name)) = p
        .tokens
        .get(at + 1)
        .filter(|t| t.kind == TokenKind::Operator(Operator::Percent))
        .and_then(|_| p.object_ref_at(at + 2, p.id_gen.next()))
    {
        // A table's own stage, `@%t[/path]`.
        name.name_kind = crate::ast::AstTableNameKind::TableStage;
        let past = p.gapless_run_end(next, name.span.end);
        let span = p.tokens_span(at, past).unwrap_or(name.span);
        (span, crate::ast::AstTableSource::Named(Box::new(name)))
    } else if let Some(stage) = p.stage_ref_at(at) {
        let span = crate::lexer::Span {
            start: tok.span.start,
            end: stage.path.map_or(stage.name.span.end, |path| path.end),
        };
        let name = crate::ast::AstObjectRef {
            name_kind: crate::ast::AstTableNameKind::Stage,
            node_id: p.id_gen.next(),
            span,
            // A stage path: no parts; the stage's name is `stage.name`.
            parts: None,
            identifier: None,
        };
        let source = crate::ast::AstTableSource::Stage(Box::new(crate::ast::AstStageSource {
            name,
            stage,
            options: None,
        }));
        (span, source)
    } else if tok.kind == TokenKind::Unknown && tok.lexeme(p.source) == "@" {
        // The user's own stage, `@~[/path]`.
        let past = p.gapless_run_end(at + 1, tok.span.end);
        let span = p.tokens_span(at, past).unwrap_or(tok.span);
        let name = crate::ast::AstObjectRef {
            name_kind: crate::ast::AstTableNameKind::UserStage,
            node_id: p.id_gen.next(),
            span,
            // The user's stage: no name of its own.
            parts: None,
            identifier: None,
        };
        (span, crate::ast::AstTableSource::Named(Box::new(name)))
    } else {
        let past = p.object_name_end(at).unwrap_or(at + 1);
        return Err(unread(p.tokens_span(at, past)));
    };
    Ok(crate::ast::AstLoadSource::Files(Box::new(
        select_star_from(p, span, source),
    )))
}

/// The span of the storage location a load's query reads where that query
/// is a `SELECT` whose one source is a location written as a string.
fn location_read_by(query: &crate::ast::AstStmt) -> Option<crate::lexer::Span> {
    let crate::ast::AstStmt::Select(select) = query else {
        return None;
    };
    let [item] = select.from.as_slice() else {
        return None;
    };
    match &item.as_table_ref()?.source {
        crate::ast::AstTableSource::Named(name) => {
            (name.name_kind == crate::ast::AstTableNameKind::Location).then_some(name.span)
        }
        crate::ast::AstTableSource::Subquery(_)
        | crate::ast::AstTableSource::Values(_)
        | crate::ast::AstTableSource::Stage(_)
        | crate::ast::AstTableSource::TableFunction(_)
        | crate::ast::AstTableSource::RowsFrom(_)
        | crate::ast::AstTableSource::Joined(_)
        | crate::ast::AstTableSource::SemanticView(_) => None,
    }
}

/// `SELECT * FROM <source>`, its spans `span`: the rows a load reads from
/// files.
fn select_star_from(
    p: &mut Parser<'_>,
    span: crate::lexer::Span,
    source: crate::ast::AstTableSource,
) -> crate::ast::AstStmt {
    let table = Box::new(build_table_ref(
        p.id_gen.next(),
        span,
        source,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ));
    let (star, from) = star_over_table(p, table);
    let query = build_select(
        p.id_gen.next(),
        span,
        span,
        None,
        None,
        None,
        None,
        star,
        from,
        Vec::new(),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    crate::ast::AstStmt::Select(Box::new(query))
}

/// The file format named by `FILE_FORMAT = (FORMAT_NAME = name)` written at
/// token `at`.
fn file_format_name_at(p: &Parser<'_>, at: usize) -> Option<crate::ast::AstObjectRef> {
    let assigns = p
        .tokens
        .get(at + 1)
        .is_some_and(|t| t.kind == TokenKind::Operator(Operator::Eq))
        && p.tokens
            .get(at + 2)
            .is_some_and(|t| t.kind == TokenKind::Punctuation(Punctuation::LParen));
    if !(assigns && p.word_at(at, "FILE_FORMAT")) {
        return None;
    }
    p.format_name_in(at + 2)
}

/// Parse COPY INTO <location> FROM <table/query> variant.
///
/// Captures the location URL (when it's a quoted string literal) and any
/// inline `CREDENTIALS=(...)` clause within the statement body as typed
/// fields on the AST, so nothing downstream re-tokenizes.
fn parse_copy_into_location(
    p: &mut Parser<'_>,
    _keyword_span: crate::lexer::Span,
) -> crate::error::ParseResult<crate::ast::AstStmt> {
    use crate::error::{ExpectInvariant, ParseError};

    // Capture the location URL if the first non-trivia token after INTO
    // is a string literal (e.g. COPY INTO 's3://bucket/...').
    let (location_url, location_url_span) = match p.peek_non_trivia() {
        Some(tok) if tok.kind.is_string_literal() => (
            decode_string_literal(tok.lexeme(p.source), p.dialect).map(|d| d.value),
            Some(tok.span),
        ),
        _ => (None, None),
    };

    // Parse location (stage or external location)
    let into_start_idx = p.idx;
    let into_stage = p.stage_ref_at(into_start_idx);
    while let Some(tok) = p.peek_non_trivia() {
        if tok.lexeme(p.source).eq_ignore_ascii_case("FROM") {
            break;
        }
        match tok.kind {
            TokenKind::Eof
            | TokenKind::Punctuation(Punctuation::Semi)
            | TokenKind::Operator(Operator::Pipe) => break,
            _ => {
                let _ = p.advance();
            }
        }
    }
    let into_end_idx = p.idx;

    let into_span = if into_end_idx > into_start_idx {
        let first = &p.tokens[into_start_idx];
        let last = &p.tokens[into_end_idx - 1];
        crate::lexer::Span {
            start: first.span.start,
            end: last.span.end,
        }
    } else {
        return Err(ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidSyntax {
                message: "COPY INTO requires a location (stage or external location)".to_string(),
            },
        ));
    };

    // Expect FROM keyword
    let from_tok = p.peek_non_trivia().ok_or_else(|| {
        ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidSyntax {
                message: "COPY INTO <location> requires FROM clause".to_string(),
            },
        )
    })?;

    if !from_tok.lexeme(p.source).eq_ignore_ascii_case("FROM") {
        return Err(ParseError::new(
            from_tok.span,
            crate::error::ParseErrorKind::InvalidSyntax {
                message: format!(
                    "Expected FROM after location, found '{}'",
                    from_tok.lexeme(p.source)
                ),
            },
        ));
    }

    let from_tok = p
        .advance()
        .expect_invariant("FROM keyword confirmed by prior validation");
    let from_start = from_tok.span.start;

    // Parse FROM clause (table/query and all options). This includes:
    // table/query, PARTITION BY, FILE_FORMAT, copy options, VALIDATION_MODE,
    // HEADER, and (for external locations) CREDENTIALS / STORAGE_INTEGRATION.
    //
    // We hook the token walk to detect `CREDENTIALS = ( … )` and decompose
    // the body into typed `AstStageCredentialOption` entries; everything
    // else is consumed opaquely (preserved as `from_span` bytes).
    let from_start_idx = p.idx;

    // Capture the unload SOURCE (table or parenthesized subquery) structurally
    // before the opaque option walk below — so the egress point can analyze the
    // classification of the columns leaving the warehouse. The walk still spans
    // the whole FROM clause into `from_span`; on any shape we don't recognize,
    // `source` is None and behavior is unchanged (bytes remain in `from_span`).
    let source = parse_unload_source(p);

    let mut file_format_name = None;
    let mut credentials: Vec<AstStageCredentialOption> = Vec::new();
    let mut copy_options: Vec<AstCopyOption> = Vec::new();
    let mut depth: i32 = 0;
    while let Some(tok) = p.peek_non_trivia() {
        if depth == 0 && file_format_name.is_none() {
            file_format_name = file_format_name_at(p, p.idx);
        }
        if tok.lexeme(p.source).eq_ignore_ascii_case("ENCRYPTION") {
            credentials.extend(encryption_credentials(p));
        }
        match tok.kind {
            TokenKind::Eof
            | TokenKind::Punctuation(Punctuation::Semi)
            | TokenKind::Operator(Operator::Pipe) => break,
            // CREDENTIALS gets typed extraction; everything else that is a
            // `NAME = VALUE` at top level becomes a copy option.
            TokenKind::Keyword(Keyword::Credentials) => {
                extract_inline_credentials(p, &mut credentials);
            }
            TokenKind::Punctuation(Punctuation::LParen) => {
                depth += 1;
                let _ = p.advance();
            }
            TokenKind::Punctuation(Punctuation::RParen) => {
                depth = depth.saturating_sub(1);
                let _ = p.advance();
            }
            _ if depth == 0 => match try_parse_copy_option(p) {
                Some(opt) => copy_options.push(opt),
                None => {
                    let _ = p.advance();
                }
            },
            _ => {
                let _ = p.advance();
            }
        }
    }
    let from_end_idx = p.idx;

    let (from_span, span) = if from_end_idx > from_start_idx {
        let last = &p.tokens[from_end_idx - 1];
        let last_span_end = last.span.end;
        (
            crate::lexer::Span {
                start: from_start,
                end: last_span_end,
            },
            build_copy_into_span(_keyword_span, last_span_end),
        )
    } else {
        return Err(ParseError::new(
            p.current_span(),
            crate::error::ParseErrorKind::InvalidSyntax {
                message: "COPY INTO <location> FROM requires a table or query".to_string(),
            },
        ));
    };

    // The opaque `from_span` preserves the full FROM clause byte-for-byte;
    // `credentials` and `copy_options` carry the typed settings extracted above.
    let options_span = None;

    Ok(crate::ast::AstStmt::CopyIntoLocation {
        node_id: p.id_gen.next(),
        span,
        into_span,
        into_stage: into_stage.map(Box::new),
        file_format_name: file_format_name.map(Box::new),
        from_span,
        options_span,
        location_url,
        location_url_span,
        credentials,
        copy_options,
        source,
    })
}

/// Capture the unload source of `COPY INTO <location> FROM <source>`: a
/// parenthesized subquery `(<query>)` or a (qualified) table name. The
/// consumed tokens are part of the FROM clause the caller's option walk
/// continues over. A source that does not parse is its text, and the
/// parser's position is left where it was, so the walk reads every token.
fn parse_unload_source(
    p: &mut Parser<'_>,
) -> Result<crate::ast::AstUnloadSource, crate::ast::UnreadText> {
    let start = p.idx;
    let Some(tok) = p.tokens.get(start).cloned() else {
        return Err(crate::ast::UnreadText {
            span: p.current_span(),
        });
    };
    if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
        let parens = p
            .parens_end(start)
            .and_then(|past| p.tokens_span(start, past))
            .unwrap_or(tok.span);
        p.idx = start + 1;
        let Ok(stmt) = p.parse_statement() else {
            p.idx = start;
            return Err(crate::ast::UnreadText { span: parens });
        };
        // Consume the matching ) when present; tolerate absence (the option
        // walk resumes either way).
        if let Some(t) = p.peek_non_trivia() {
            if matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                let _ = p.advance();
            }
        }
        Ok(crate::ast::AstUnloadSource::Subquery(Box::new(stmt)))
    } else {
        let Some(name) = p.parse_object_ref_with_argument(NamePosition::Object) else {
            p.idx = start;
            return Err(crate::ast::UnreadText { span: tok.span });
        };
        let name_span = name.span;
        let table = Box::new(build_table_ref(
            p.id_gen.next(),
            name_span,
            crate::ast::AstTableSource::Named(Box::new(name)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        ));
        let (star, from) = star_over_table(p, table);
        let query = build_select(
            p.id_gen.next(),
            name_span,
            name_span,
            None,
            None,
            None,
            None,
            star,
            from,
            Vec::new(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        Ok(crate::ast::AstUnloadSource::Table {
            name_span,
            query: Box::new(crate::ast::AstStmt::Select(Box::new(query))),
        })
    }
}

/// The credentials of an `ENCRYPTION [=] ( KEY = VALUE … )` at the current
/// token (Snowflake's `ENCRYPTION = (…)`, Databricks' `WITH (ENCRYPTION
/// (…))`), read without consuming it: each entry a credential property
/// names (`MASTER_KEY`, a master key the files are encrypted with) as a
/// credential setting, read as a `CREDENTIALS` entry is; `TYPE` and
/// `KMS_KEY_ID` are not credentials. The caller reads the clause as it did.
fn encryption_credentials(p: &mut Parser<'_>) -> Vec<AstStageCredentialOption> {
    let start = p.idx;
    let open = match p.tokens.get(start + 1).map(|t| &t.kind) {
        Some(TokenKind::Operator(Operator::Eq)) => start + 2,
        Some(_) | None => start + 1,
    };
    let opens =
        p.tokens.get(open).map(|t| &t.kind) == Some(&TokenKind::Punctuation(Punctuation::LParen));
    let Some(close) = opens.then(|| p.closing_paren_index(open)).flatten() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    p.idx = open + 1;
    while p.idx < close {
        let names_credential = p.tokens.get(p.idx).is_some_and(|t| {
            crate::parser::core::is_credential_value_property(
                &t.lexeme(p.source).to_ascii_uppercase(),
            )
        });
        let entry = p.idx;
        match names_credential
            .then(|| try_parse_credential_option(p))
            .flatten()
        {
            Some(option) => found.push(option),
            None => p.idx = entry + 1,
        }
    }
    p.idx = start;
    found
}

/// Walk a `CREDENTIALS = ( KEY = VALUE … )` block at the current token
/// position. The caller has already verified the current token is the
/// `CREDENTIALS` keyword; this consumes through the matching `)`.
///
/// On shape divergence (missing `=`, missing `(`, unexpected tokens
/// inside the block), advances one token and returns — the outer loop
/// will resume scanning. This keeps zero-loss byte-preservation
/// intact: anything not matched as a typed option flows through as
/// opaque from-clause content.
fn extract_inline_credentials(p: &mut Parser<'_>, out: &mut Vec<AstStageCredentialOption>) {
    let _ = p.advance(); // consume CREDENTIALS keyword

    // Expect =
    match p.peek_non_trivia() {
        Some(t) if matches!(t.kind, TokenKind::Operator(Operator::Eq)) => {
            let _ = p.advance();
        }
        _ => return,
    }

    // Expect (
    match p.peek_non_trivia() {
        Some(t) if matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)) => {
            let _ = p.advance();
        }
        _ => return,
    }

    // Walk options until matching ).
    loop {
        let next = match p.peek_non_trivia() {
            Some(t) => t,
            None => return,
        };
        if matches!(next.kind, TokenKind::Punctuation(Punctuation::RParen)) {
            let _ = p.advance();
            return;
        }
        if matches!(next.kind, TokenKind::Punctuation(Punctuation::Comma)) {
            let _ = p.advance();
            continue;
        }
        match try_parse_credential_option(p) {
            Some(opt) => out.push(opt),
            None => {
                // Shape divergence inside the block — depth-walk to the
                // matching close paren and return.
                let mut depth = 1;
                while depth > 0 {
                    let t = match p.peek_non_trivia() {
                        Some(t) => t,
                        None => return,
                    };
                    if matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                        depth += 1;
                    } else if matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                        depth -= 1;
                        let _ = p.advance();
                        if depth == 0 {
                            return;
                        }
                        continue;
                    }
                    let _ = p.advance();
                }
                return;
            }
        }
    }
}

/// The entries of a Databricks `COPY_OPTIONS (<key> [=] <value>, …)` at the
/// current token, read as a property list ([`Parser::property_list_items`])
/// and consumed through its `)`; `None`, consuming nothing, where no list
/// follows the word or an entry has no value. A value's kind is its one
/// token's, `List` for a parenthesised value, and `Other` for any other.
fn databricks_copy_options(
    p: &mut Parser<'_>,
) -> Option<(Vec<AstCopyOption>, Option<crate::lexer::Span>)> {
    let (items, past) = p.property_list_items(p.idx + 1)?;
    // `'mergeSchema' = 'true'`: the load may add the columns its files hold.
    let decoded = |at: usize| {
        p.tokens
            .get(at)
            .filter(|tok| tok.kind.is_string_literal())
            .and_then(|tok| decode_string_literal(tok.lexeme(p.source), p.dialect))
            .map(|d| d.value)
    };
    let merges_schema = items
        .iter()
        .find(|item| {
            item.key_end == item.first + 1
                && item.end == item.value_at + 1
                && decoded(item.first).is_some_and(|key| key.eq_ignore_ascii_case("mergeSchema"))
                && (decoded(item.value_at).is_some_and(|v| v.eq_ignore_ascii_case("true"))
                    || p.word_at(item.value_at, "TRUE"))
        })
        .and_then(|item| p.tokens_span(item.first, item.end));
    let options = items
        .iter()
        .map(|item| {
            let value_span = p.tokens_span(item.value_at, item.end)?;
            let value_kind = if item.end == item.value_at + 1 {
                super::alter_session::setting_value_kind(&p.tokens[item.value_at], p.source)
            } else if p.parens_end(item.value_at) == Some(item.end) {
                AstSettingValueKind::List
            } else {
                AstSettingValueKind::Other
            };
            Some(AstCopyOption {
                node_id: p.id_gen.next(),
                span: p.tokens_span(item.first, item.end)?,
                name_span: p.tokens_span(item.first, item.key_end)?,
                value_span,
                value_kind,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    p.idx = past;
    Some((options, merges_schema))
}

/// The entries of a Databricks `CREDENTIAL (<key> = <value>, …)` at the
/// current token, read as a property list ([`Parser::property_list_items`])
/// and consumed through its `)`; `None`, consuming nothing, where no list
/// follows the word (a named credential) or an entry has no value. A value
/// written as one string is its text, a rendered placeholder or any other
/// value is not; the values were recorded for masking as the list was met.
fn databricks_temporary_credentials(p: &mut Parser<'_>) -> Option<Vec<AstStageCredentialOption>> {
    let (items, past) = p.property_list_items(p.idx + 1)?;
    let options = items
        .iter()
        .map(|item| {
            let span = p.tokens_span(item.first, item.end)?;
            let name_span = p.tokens_span(item.first, item.key_end)?;
            let value_span = p.tokens_span(item.value_at, item.end)?;
            let one_string =
                item.end == item.value_at + 1 && p.tokens[item.value_at].kind.is_string_literal();
            let value = if one_string && !p.span_overlaps_placeholder(value_span) {
                let written = p.tokens[item.value_at].lexeme(p.source);
                AstStageCredentialOptionValue::StringLiteral {
                    span: value_span,
                    text: decode_string_literal(written, p.dialect)
                        .map_or_else(|| written.to_string(), |d| d.value),
                }
            } else {
                AstStageCredentialOptionValue::Other { span: value_span }
            };
            Some(AstStageCredentialOption {
                node_id: p.id_gen.next(),
                span,
                name_span,
                value,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    p.idx = past;
    Some(options)
}

/// Try to parse a `NAME = VALUE` copy option at the current position.
///
/// On success, consumes through the value (a scalar token, or a full
/// `( … )` block for parenthesized values like `FILE_FORMAT = (...)`) and
/// returns the typed option. On shape divergence — the name isn't a word,
/// or no `=` follows — restores the position and returns `None`, so the
/// caller advances one token and the bytes flow through as opaque
/// from-clause content (zero-loss, mirroring `extract_inline_credentials`).
pub(crate) fn try_parse_copy_option(p: &mut Parser<'_>) -> Option<AstCopyOption> {
    let saved = p.idx;

    // Option name: an identifier or keyword token.
    let name_tok = p.peek_non_trivia()?;
    if !matches!(
        name_tok.kind,
        TokenKind::Identifier { .. } | TokenKind::Keyword(_)
    ) {
        return None;
    }
    let name_span = name_tok.span;
    let _ = p.advance();

    // Require `=`.
    match p.peek_non_trivia() {
        Some(t) if matches!(t.kind, TokenKind::Operator(Operator::Eq)) => {
            let _ = p.advance();
        }
        _ => {
            p.idx = saved;
            return None;
        }
    }

    // Value: a parenthesized block or a single scalar token.
    let (value_start, first_end, is_lparen, first_kind) = match p.peek_non_trivia() {
        Some(t) => (
            t.span.start,
            t.span.end,
            matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)),
            super::alter_session::setting_value_kind(t, p.source),
        ),
        None => {
            p.idx = saved;
            return None;
        }
    };

    let value_end = if is_lparen {
        let _ = p.advance(); // consume '('
        let mut depth = 1i32;
        let mut end = first_end;
        while depth > 0 {
            let (tok_end, is_l, is_r) = match p.peek_non_trivia() {
                Some(t) => (
                    t.span.end,
                    matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)),
                    matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)),
                ),
                None => break,
            };
            end = tok_end;
            let _ = p.advance();
            if is_l {
                depth += 1;
            } else if is_r {
                depth -= 1;
            }
        }
        end
    } else {
        let _ = p.advance();
        first_end
    };

    Some(AstCopyOption {
        node_id: p.id_gen.next(),
        span: crate::lexer::Span {
            start: name_span.start,
            end: value_end,
        },
        name_span,
        value_span: crate::lexer::Span {
            start: value_start,
            end: value_end,
        },
        value_kind: match is_lparen {
            true => AstSettingValueKind::List,
            false => first_kind,
        },
    })
}
