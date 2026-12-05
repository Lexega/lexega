// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! SHOW and DESCRIBE statement formatters

use crate::ast::{AstDescribe, AstShow};
use crate::formatter::printer::Printer;
use crate::formatter::FormatterError;

/// Format SHOW statement
///
/// Examples:
/// - SHOW TABLES
/// - SHOW TABLES IN schema_name
/// - SHOW TABLES LIKE 'user%'
/// - SHOW VIEWS IN DATABASE mydb
pub fn format_show(printer: &mut Printer, show: &AstShow) -> Result<(), FormatterError> {
    // SHOW keyword - use push_keyword_span for trivia preservation
    printer.push_keyword_span(show.keyword_span);
    printer.space();

    // TERSE (optional) - use push_span for trivia preservation
    if let Some(terse_span) = show.terse_span {
        printer.push_span(terse_span);
        printer.space();
    }

    // HISTORY, where written before the object phrase or after it.
    let history_after = matches!(
        (show.history_span, show.object_span),
        (Some(history), Some(object)) if history.start > object.start
    );
    if let Some(history_span) = show.history_span.filter(|_| !history_after) {
        printer.push_span(history_span);
        printer.space();
    }

    // Object phrase (TABLES, VIEWS, CREATE TABLE t, COLUMNS FROM t): its
    // keywords cased, the names in it as written.
    if let Some(obj_span) = show.object_span {
        printer.push_words_span(obj_span);
    }
    if let Some(history_span) = show.history_span.filter(|_| history_after) {
        printer.space();
        printer.push_span(history_span);
    }

    // The pattern, with its `LIKE` where written: before the IN scope, or
    // after it.
    let pattern_after_scope = matches!(
        (show.like_pattern_span, show.in_span),
        (Some(pattern), Some(scope)) if pattern.start > scope.start
    );
    let push_pattern = |printer: &mut Printer| {
        if let Some(pattern) = show.like_pattern_span {
            if let Some(like) = show.like_span {
                printer.space();
                printer.push_keyword_span(like);
            }
            printer.space();
            printer.push_span(pattern); // String literal - preserve original case
        }
    };
    if !pattern_after_scope {
        push_pattern(printer);
    }

    // IN clause - use push_span for trivia preservation
    if let Some(in_kw_span) = show.in_span {
        printer.space();
        printer.push_span(in_kw_span);
        printer.space();

        // IN scope (DATABASE mydb, SCHEMA myschema, etc.) - use push_span for trivia preservation
        if let Some(scope_span) = show.in_scope_span {
            printer.push_span(scope_span);
        }
    }
    // `IN <table> IN <schema>`, as written.
    if let Some(table_schema) = show.table_schema_span {
        printer.space();
        printer.push_span(table_schema);
    }
    if pattern_after_scope {
        push_pattern(printer);
    }
    // `PARTITION (…)`, as written.
    if let Some(partition) = show.partition_span {
        printer.space();
        printer.push_span(partition);
    }

    // STARTS WITH clause, as written: its span holds the keywords too.
    if let Some(starts_span) = show.starts_with_span {
        printer.space();
        printer.push_span(starts_span);
    }

    // LIMIT clause - use push_span for trivia preservation
    if let Some(limit_span) = show.limit_span {
        printer.space();
        printer.push_keyword("LIMIT");
        printer.space();
        printer.push_span(limit_span); // Number literal - preserve original
    }

    // LIMIT FROM clause (LIMIT n FROM m) - use push_span for trivia preservation
    if let Some(from_span) = show.limit_from_span {
        printer.space();
        printer.push_keyword("FROM");
        printer.space();
        printer.push_span(from_span); // Number literal - preserve original
    }

    Ok(())
}

/// Format DESCRIBE statement
///
/// Examples:
/// - DESCRIBE TABLE users
/// - DESCRIBE VIEW user_view
/// - DESC FUNCTION my_udf
pub fn format_describe(
    printer: &mut Printer,
    describe: &AstDescribe,
) -> Result<(), FormatterError> {
    // DESCRIBE or DESC keyword - use push_keyword_span for trivia preservation
    printer.push_keyword_span(describe.keyword_span);
    printer.space();

    // Object phrase (TABLE my_table, VIEW my_view, etc.) - use push_span for trivia preservation
    if let Some(obj_span) = describe.object_span {
        printer.push_span(obj_span);
    }

    // TYPE clause - use push_span for trivia preservation
    if let Some(type_span) = describe.type_clause_span {
        printer.space();
        printer.push_span(type_span);
    }

    Ok(())
}
