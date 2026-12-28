// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Multi-table INSERT formatter
//!
//! Handles Snowflake multi-table INSERT statements:
//! - INSERT ALL - unconditional multi-target insert
//! - INSERT FIRST/ALL WHEN - conditional multi-target insert

use crate::ast::{
    AstMultiInsert, AstMultiInsertIntoClause, AstMultiInsertMode, AstMultiInsertWhenClause,
};
use crate::formatter::printer::Printer;
use crate::formatter::FormatterError;
use crate::lexer::Span;

/// Format multi-table INSERT statement
///
/// Snowflake syntax:
/// ```sql
/// INSERT [OVERWRITE] ALL
///   INTO table1 VALUES (...)
///   INTO table2 (cols) VALUES (...)
///   SELECT ...;
///
/// INSERT [OVERWRITE] FIRST
///   WHEN condition1 THEN
///     INTO table1 VALUES (...)
///   WHEN condition2 THEN
///     INTO table2 VALUES (...)
///   ELSE
///     INTO table3 VALUES (...)
///   SELECT ...;
/// ```
pub fn format_multi_insert(
    printer: &mut Printer,
    multi_insert: &AstMultiInsert,
) -> Result<(), FormatterError> {
    // INSERT keyword
    printer.emit_comments_before(multi_insert.keyword_span.start);
    printer.push_keyword("INSERT");

    // OVERWRITE (if present)
    if let Some(overwrite_span) = multi_insert.overwrite_span {
        printer.emit_comments_before(overwrite_span.start);
        printer.space();
        printer.push_keyword("OVERWRITE");
    }

    // ALL or FIRST keyword
    printer.emit_comments_before(multi_insert.mode_span.start);
    printer.space();
    // `INSERT ALL INTO … INTO …`, or `INSERT {ALL | FIRST} WHEN … THEN INTO …`
    match multi_insert.mode {
        AstMultiInsertMode::UnconditionalAll => {
            printer.push_keyword("ALL");
            for into_clause in &multi_insert.into_clauses {
                format_into_clause(printer, into_clause)?;
            }
        }
        AstMultiInsertMode::ConditionalFirst => {
            printer.push_keyword("FIRST");
            format_when_clauses(printer, multi_insert)?;
        }
        AstMultiInsertMode::ConditionalAll => {
            printer.push_keyword("ALL");
            format_when_clauses(printer, multi_insert)?;
        }
    }

    // Trailing subquery (SELECT ...) - recursively format it
    if let Some(subquery) = &multi_insert.subquery {
        printer.emit_comments_before(subquery.span().start);
        printer.newline();

        // Recursively format the SELECT statement
        super::format_select(printer, subquery)?;
    }

    Ok(())
}

/// The branches of a conditional insert: each `WHEN`, and the `ELSE`.
fn format_when_clauses(
    printer: &mut Printer,
    multi_insert: &AstMultiInsert,
) -> Result<(), FormatterError> {
    for when_clause in &multi_insert.when_clauses {
        format_when_clause(printer, when_clause)?;
    }
    // ELSE clause (if present)
    if !multi_insert.else_into_clauses.is_empty() {
        printer.newline();
        printer.push_keyword("ELSE");
        for into_clause in &multi_insert.else_into_clauses {
            format_into_clause(printer, into_clause)?;
        }
    }
    Ok(())
}

/// Format a single INTO clause
fn format_into_clause(
    printer: &mut Printer,
    into_clause: &AstMultiInsertIntoClause,
) -> Result<(), FormatterError> {
    printer.emit_comments_before(into_clause.into_span.start);
    printer.newline();

    if printer.config().multi_insert_into_indent {
        printer.indent_up();
    }

    // INTO keyword
    printer.push_keyword("INTO");

    // Target table
    if let Some(table_span) = into_clause.target_table.as_ref().map(|t| t.span) {
        printer.emit_comments_before(table_span.start);
        printer.space();
        printer.push_span(table_span);
    }

    // Column list (if present)
    if let Some(columns_span) = into_clause.columns_span {
        printer.emit_comments_before(columns_span.start);
        printer.space();
        printer.push_span(columns_span);
    }

    // VALUES clause (if present), from the keyword through the last row
    if let Some(keyword) = into_clause.values_keyword_span {
        let values_span = Span {
            start: keyword.start,
            end: into_clause
                .values_rows_spans
                .last()
                .map_or(keyword.end, |row| row.end),
        };
        printer.emit_comments_before(values_span.start);

        if printer.config().multi_insert_values_on_newline {
            printer.newline();
            if printer.config().multi_insert_into_indent {
                printer.indent_up();
            }
        } else {
            printer.space();
        }

        printer.push_span(values_span);

        if printer.config().multi_insert_values_on_newline
            && printer.config().multi_insert_into_indent
        {
            printer.indent_down();
        }
    }

    if printer.config().multi_insert_into_indent {
        printer.indent_down();
    }
    Ok(())
}

/// Format a WHEN ... THEN ... INTO clause
fn format_when_clause(
    printer: &mut Printer,
    when_clause: &AstMultiInsertWhenClause,
) -> Result<(), FormatterError> {
    printer.emit_comments_before(when_clause.when_span.start);
    printer.newline();

    if printer.config().multi_insert_when_indent {
        printer.indent_up();
    }

    // WHEN keyword
    printer.push_keyword("WHEN");

    // Condition
    let condition = when_clause.condition.span();
    printer.emit_comments_before(condition.start);
    printer.space();
    printer.push_span(condition);

    // THEN keyword
    printer.emit_comments_before(when_clause.then_span.start);
    printer.space();
    printer.push_keyword("THEN");

    // INTO clauses for this WHEN
    for into_clause in &when_clause.into_clauses {
        format_into_clause(printer, into_clause)?;
    }

    if printer.config().multi_insert_when_indent {
        printer.indent_down();
    }

    Ok(())
}
