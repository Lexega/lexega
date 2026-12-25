// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Formatter for `DROP TRIGGER`: keywords from the CST tokens (cased by the
//! configuration), names and the table as written.

use crate::ast::types::{AstDropTrigger, AstTriggerOn};
use crate::formatter::printer::Printer;
use crate::formatter::FormatterError;

/// Format a `DROP TRIGGER` statement.
pub fn format_drop_trigger(
    printer: &mut Printer,
    stmt: &AstDropTrigger,
) -> Result<(), FormatterError> {
    let Some(syntax) = stmt
        .syntax_id
        .and_then(|id| printer.get_drop_trigger_stmt(id))
    else {
        printer.push_span(stmt.span);
        return Ok(());
    };

    printer.push_keyword_token_id(syntax.drop_keyword);
    if let Some(event_keyword) = syntax.event_keyword {
        printer.space();
        printer.push_keyword_token_id(event_keyword);
    }
    printer.space();
    printer.push_keyword_token_id(syntax.trigger_keyword);
    if let (Some(if_keyword), Some(exists_keyword)) = (syntax.if_keyword, syntax.exists_keyword) {
        printer.space();
        printer.push_keyword_token_id(if_keyword);
        printer.space();
        printer.push_keyword_token_id(exists_keyword);
    }
    printer.space();
    printer.push_span(syntax.names_span);
    if let Some(on_keyword) = syntax.on_keyword {
        printer.space();
        printer.push_keyword_token_id(on_keyword);
        match stmt.on {
            Some(AstTriggerOn::Table(table)) => {
                printer.space();
                printer.push_span(table);
            }
            Some(AstTriggerOn::Database | AstTriggerOn::AllServer) | None => {
                for word in &syntax.on_scope_keywords {
                    printer.space();
                    printer.push_keyword_token_id(*word);
                }
            }
        }
    }
    if let Some(cascade_keyword) = syntax.cascade_keyword {
        printer.space();
        printer.push_keyword_token_id(cascade_keyword);
    }
    Ok(())
}
