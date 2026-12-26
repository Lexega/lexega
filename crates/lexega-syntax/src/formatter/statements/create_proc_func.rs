// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! CREATE PROCEDURE and CREATE FUNCTION formatters
//!
//! Handles Snowflake stored procedure and UDF creation:
//! - CREATE [OR REPLACE] PROCEDURE
//! - CREATE [OR REPLACE] FUNCTION

use crate::ast::{
    AstCreateFunctionStmt, AstCreateProcedureStmt, AstFunctionDefinition, AstRoutineBody,
    AstRoutineLanguage, AstStmt,
};
use crate::error::ExpectInvariant;
use crate::formatter::config::ParamListStyle;
use crate::formatter::printer::Printer;
use crate::formatter::FormatterError;
use crate::lexer::Span;

/// Format CREATE PROCEDURE statement
///
/// Snowflake syntax:
/// ```sql
/// CREATE [OR REPLACE] PROCEDURE procedure_name(param1 TYPE, param2 TYPE)
///   RETURNS TYPE
///   [LANGUAGE SQL | JAVASCRIPT | PYTHON]
///   [EXECUTE AS CALLER | OWNER]
///   AS
/// $$
///   -- procedure body
/// $$;
/// ```
pub fn format_create_procedure(
    printer: &mut Printer,
    stmt: &AstCreateProcedureStmt,
) -> Result<(), FormatterError> {
    let span = stmt.span;
    let create_span = stmt.create_span;
    let or_clause = stmt.or_clause;
    let definer_span = stmt.definer.as_ref().map(|d| d.span);
    let temp_keyword_span = stmt.temp_keyword_span;
    let secure_keyword_span = stmt.secure_keyword_span;
    let procedure_keyword_span = stmt.procedure_keyword_span;
    let name_span = stmt.name_span;
    let params_span = stmt.params_span;
    let returns_span = stmt.returns_span;
    let language = &stmt.language;
    // CREATE keyword - use push_span for trivia preservation
    printer.push_keyword_span(create_span);

    // OR REPLACE (if present) - use push_span for trivia preservation
    if let Some(or_clause) = or_clause {
        printer.space();
        printer.push_span(or_clause.span);
    }

    // DEFINER = user (if present, MySQL) — emit verbatim between CREATE and
    // the object keyword so the clause round-trips byte-exact.
    if let Some(definer) = definer_span {
        printer.space();
        printer.push_span(definer);
    }

    // TEMP/TEMPORARY, SECURE (if present, Snowflake)
    for modifier in [temp_keyword_span, secure_keyword_span]
        .into_iter()
        .flatten()
    {
        printer.space();
        printer.push_keyword_span(modifier);
    }

    // PROCEDURE keyword - use push_span for trivia preservation
    printer.space();
    printer.push_keyword_span(procedure_keyword_span);
    if let Some(if_not_exists) = stmt.if_not_exists_span {
        printer.space();
        printer.push_span(if_not_exists);
    }
    printer.space();

    // Procedure name, identifier-cased, and its parameters. Where no
    // RETURNS follows, the text from them to the body is copied as written,
    // so they leave the comments after them to that copy: each is printed
    // once, where it is written. T-SQL's parameters written without
    // parentheses are copied from the name on, comments and spacing alike.
    let head_copied = returns_span.is_none();
    match params_span {
        Some(params) if !stmt.params_parenthesized => {
            printer.push_identifier_span_leaving_trailing(name_span);
            printer.push_source_until(params.end);
        }
        Some(params) => {
            printer.push_identifier_span_v2(name_span);
            if head_copied {
                printer.push_span_as_written(params);
            } else {
                format_param_list(printer, params)?;
            }
        }
        None if head_copied => printer.push_identifier_span_leaving_trailing(name_span),
        None => printer.push_identifier_span_v2(name_span),
    }

    // The clauses start at RETURNS, or after the parameters where none is
    // written.
    let clauses_start =
        returns_span.map_or_else(|| params_span.map_or(name_span.end, |p| p.end), |r| r.start);

    // Emit comments between params closing paren and RETURNS
    printer.emit_trivia_until(clauses_start, false);

    // RETURNS clause - emit from RETURNS up to (but not including) opening delimiter
    // Only emit extra newline when there's actual RETURNS content; with no
    // RETURNS, the text up to the body (`AS` included) is copied as written.
    if returns_span.is_some() {
        printer.newline();
    }

    // Staged code writes no body: the clauses run to the statement's end.
    let Some(body) = stmt.code.body() else {
        printer.push_raw_source(Span {
            start: clauses_start,
            end: span.end,
        });
        return Ok(());
    };
    format_routine_body(printer, span, clauses_start, language, body)
}

/// Prints a procedure's text from `clauses_start` (its `RETURNS` clause, or
/// what follows its parameters) to the end of `span`: the clauses, `body`
/// and what follows it.
fn format_routine_body(
    printer: &mut Printer,
    span: Span,
    clauses_start: u32,
    language: &AstRoutineLanguage,
    body: &AstRoutineBody,
) -> Result<(), FormatterError> {
    let opening_delimiter_token = body.opening_delimiter_token;
    let closing_delimiter_token = body.closing_delimiter_token;
    let opening_delimiter = opening_delimiter_token.map(|opening_token_id| {
        printer
            .get_token_by_id(opening_token_id)
            .expect_invariant("opening delimiter token should exist")
            .span
    });
    // Where the body's text starts and ends. A body with no text sits after
    // its opening delimiter, or at the statement's end.
    let (body_start, body_end) = match body.span {
        Some(text) => (text.start, text.end),
        None => {
            let at = opening_delimiter.map_or(span.end, |delimiter| delimiter.end);
            (at, at)
        }
    };

    // If we have an opening delimiter token, get its span to know where to stop
    let opening_delim_start = opening_delimiter.map_or(body_start, |delimiter| delimiter.start);

    // Emit the clauses up to the body as written, from where the printing
    // before them stopped: comments already printed are not copied again,
    // and the body's first token keeps the comments after it.
    if printer.get_source_position() < clauses_start {
        printer.set_source_position(clauses_start);
    }
    printer.push_source_until(opening_delim_start);

    // The body laid out as SQL statements. One written against a delimiter
    // (`$$BEGIN`, `END$$`) is copied as written: its layout would set them
    // apart.
    let closing_delimiter = closing_delimiter_token.map(|closing_token_id| {
        printer
            .get_token_by_id(closing_token_id)
            .expect_invariant("closing delimiter token should exist")
            .span
    });
    let source = printer.source().as_bytes();
    let space_at = |at: usize| source.get(at).is_some_and(u8::is_ascii_whitespace);
    let set_apart = opening_delimiter.is_none_or(|delimiter| space_at(delimiter.end as usize))
        && closing_delimiter.is_none_or(|delimiter| {
            (delimiter.start as usize)
                .checked_sub(1)
                .is_some_and(space_at)
        });
    let laid_out = formatted_body(language, body).filter(|_| set_apart);

    // Check if original SQL has $$ delimiters and emit opening delimiter if present
    let has_dollar_delimiters = if let Some(opening_token_id) = opening_delimiter_token {
        let token = printer
            .get_token_by_id(opening_token_id)
            .expect_invariant("opening delimiter token should exist");

        // Advance source position to skip leading trivia that was already emitted
        // as part of returns_clause_span (e.g., comments between AS and $$)
        printer.set_source_position(token.span.start);

        // Emit opening delimiter using CST token for proper trailing trivia
        // handling; a body copied as written is copied with it.
        if laid_out.is_some() {
            printer.push_token_id(opening_token_id);
        }
        true
    } else {
        // No opening delimiter token ⇒ not a dollar-quoted body. A `$$`/`$tag$`
        // body is always lexed as a delimiter token and captured by the parser,
        // so a substring scan here would be both dead and wrong for tagged
        // delimiters (it only matched the bare `$$` form).
        false
    };

    match laid_out {
        Some(stmt) => {
            // The block's own layout; the Block formatter indents it.
            printer.newline();
            crate::formatter::statements::format_scripting_statement(printer, stmt)?;

            // After body formatting, emit everything from the closing $$ through span.end
            // as raw source. This preserves closing delimiter, any post-body clauses
            // (e.g., PG's LANGUAGE plpgsql), and the trailing semicolon with exact spacing.
            if has_dollar_delimiters {
                if let Some(closing_token_id) = closing_delimiter_token {
                    let closing_token = printer
                        .get_token_by_id(closing_token_id)
                        .expect_invariant("closing delimiter token should exist");
                    let remainder_start = closing_token.span.start;
                    // Emit newline before closing delimiter, then raw source for the rest
                    printer.newline();
                    printer.set_source_position(remainder_start);
                    printer.push_raw_source(Span {
                        start: remainder_start,
                        end: span.end,
                    });
                } else {
                    printer.newline();
                    printer.emit_all_tokens_until(span.end);
                }
            } else {
                printer.emit_all_tokens_until(span.end);
            }
        }
        None => {
            // A body the formatter does not lay out is copied as written
            // through the end of the statement: its bytes, the break and
            // indentation before its closing delimiter, and a clause after
            // it (`$$ LANGUAGE plv8`) are the source's whatever line break
            // the file is written with.
            let copied_end = match closing_delimiter_token {
                Some(closing_token_id) => Some(
                    printer
                        .get_token_by_id(closing_token_id)
                        .expect_invariant("closing delimiter token should exist")
                        .span
                        .end,
                ),
                None => (!has_dollar_delimiters).then_some(body_end),
            };
            let copied_start = opening_delimiter.map_or(body_start, |delimiter| delimiter.start);
            match copied_end {
                Some(end) => printer.push_raw_source(Span {
                    start: copied_start,
                    end: end.max(span.end),
                }),
                None => {
                    printer.push_raw_source(Span {
                        start: copied_start,
                        end: body_end,
                    });
                    printer.newline();
                    printer.emit_all_tokens_until(span.end);
                }
            }
        }
    }

    Ok(())
}

/// The body the formatter lays out as SQL statements: one in SQL
/// (`language`) that the parser read as a block, with no text left over.
/// `None` for any other body, which is copied as written: one in another
/// language, a string, or SQL the parser did not read (a T-SQL statement
/// list, a dollar-quoted body that is not one block, text after its block).
pub(crate) fn formatted_body<'s>(
    language: &AstRoutineLanguage,
    body: &'s AstRoutineBody,
) -> Option<&'s AstStmt> {
    body.stmt.as_deref().filter(|_| {
        *language == AstRoutineLanguage::Sql && body.unread.is_none() && body.literal.is_none()
    })
}

/// Format CREATE FUNCTION statement
///
/// Snowflake syntax:
/// ```sql
/// CREATE [OR REPLACE] [SECURE] FUNCTION function_name(param1 TYPE, param2 TYPE)
///   RETURNS TYPE
///   [LANGUAGE SQL | JAVASCRIPT | PYTHON | JAVA | SCALA]
///   [IMMUTABLE | VOLATILE]
///   [MEMOIZABLE]
///   [COMMENT = 'comment']
///   AS
/// $$
///   -- function body
/// $$;
/// ```
pub fn format_create_function(
    printer: &mut Printer,
    stmt: &AstCreateFunctionStmt,
) -> Result<(), FormatterError> {
    let span = stmt.span;
    let create_span = stmt.create_span;
    let or_clause = stmt.or_clause;
    let definer_span = stmt.definer.as_ref().map(|d| d.span);
    let temp_keyword_span = stmt.temp_keyword_span;
    let secure_keyword_span = stmt.secure_keyword_span;
    let aggregate_keyword_span = stmt.aggregate_keyword_span;
    let function_keyword_span = stmt.function_keyword_span;
    let if_not_exists_span = stmt.if_not_exists_span;
    let name_span = stmt.name_span;
    // CREATE keyword
    printer.push_keyword_span(create_span);

    // OR REPLACE (if present)
    if let Some(or_clause) = or_clause {
        printer.space();
        printer.push_span(or_clause.span);
    }

    // DEFINER = user (if present, MySQL) — emit verbatim before the object
    // keyword so the clause round-trips byte-exact.
    if let Some(definer) = definer_span {
        printer.space();
        printer.push_span(definer);
    }

    // TEMP/TEMPORARY (if present)
    if let Some(temp_span) = temp_keyword_span {
        printer.space();
        printer.push_keyword_span(temp_span);
    }

    // SECURE (if present, Snowflake)
    if let Some(secure) = secure_keyword_span {
        printer.space();
        printer.push_keyword_span(secure);
    }

    // AGGREGATE (if present, BigQuery UDAF)
    if let Some(agg_span) = aggregate_keyword_span {
        printer.space();
        printer.push_span(agg_span);
    }

    // FUNCTION keyword
    printer.space();
    printer.push_keyword_span(function_keyword_span);

    // IF NOT EXISTS (if present)
    if let Some(ine) = if_not_exists_span {
        printer.space();
        printer.push_span(ine);
    }

    printer.space();

    // Function name
    printer.push_identifier_span_v2(name_span);

    // Parameters, then everything after them (RETURNS, LANGUAGE, AS, $$,
    // body, $$), emitted as raw source to preserve exact formatting. A
    // class function writes no parameters: its `AS '<class>'` follows the
    // name.
    let remainder_start = match &stmt.definition {
        AstFunctionDefinition::Routine(routine) => {
            format_param_list(printer, routine.params_span)?;
            routine.params_span.end
        }
        AstFunctionDefinition::Class(_) => name_span.end,
    };
    let remainder_span = Span {
        start: remainder_start,
        end: span.end,
    };
    printer.push_raw_source(remainder_span);

    Ok(())
}

/// Format CREATE [OR REPLACE] TABLE FUNCTION [IF NOT EXISTS] statement (BigQuery TVF)
///
/// Emits CREATE, optional OR REPLACE, TABLE FUNCTION, optional IF NOT EXISTS,
/// name, parameters, then everything after params as raw source (RETURNS TABLE<...>,
/// OPTIONS, AS query).
pub fn format_create_table_function(
    printer: &mut Printer,
    span: Span,
    create_span: Span,
    or_replace_span: Option<Span>,
    temp_keyword_span: Option<Span>,
    table_keyword_span: Span,
    function_keyword_span: Span,
    if_not_exists_span: Option<Span>,
    name_span: Span,
    params_span: Span,
) -> Result<(), FormatterError> {
    // CREATE keyword
    printer.push_keyword_span(create_span);

    // OR REPLACE (if present)
    if let Some(or_replace) = or_replace_span {
        printer.space();
        printer.push_span(or_replace);
    }

    // TEMP/TEMPORARY (if present)
    if let Some(temp_span) = temp_keyword_span {
        printer.space();
        printer.push_keyword_span(temp_span);
    }

    // TABLE keyword
    printer.space();
    printer.push_keyword_span(table_keyword_span);

    // FUNCTION keyword
    printer.space();
    printer.push_keyword_span(function_keyword_span);

    // IF NOT EXISTS (if present)
    if let Some(ine) = if_not_exists_span {
        printer.space();
        printer.push_span(ine);
    }

    // Function name
    printer.space();
    printer.push_identifier_span_v2(name_span);

    // Parameters
    format_param_list(printer, params_span)?;

    // Everything after params (RETURNS TABLE<...>, OPTIONS, AS, body)
    // Emit as raw source to preserve exact formatting
    let remainder_span = Span {
        start: params_span.end,
        end: span.end,
    };
    printer.push_raw_source(remainder_span);

    Ok(())
}

/// Emit a parameter list. The list is a single span, so every
/// `create_proc_func_params_style` writes it as in the source.
fn format_param_list(printer: &mut Printer, params_span: Span) -> Result<(), FormatterError> {
    match printer.config().create_proc_func_params_style {
        ParamListStyle::Inline | ParamListStyle::OnePerLine | ParamListStyle::Threshold(_) => {
            // push_span preserves trailing trivia.
            printer.push_span(params_span);
        }
    }

    Ok(())
}
