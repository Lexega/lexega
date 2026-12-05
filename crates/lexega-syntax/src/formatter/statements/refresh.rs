// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use crate::ast::types::AstRefresh;
use crate::formatter::printer::Printer;
use crate::formatter::FormatterError;

/// Format `REFRESH`: each clause as written, one space apart. A statement
/// holding text the parser did not read is written as it stands.
pub fn format_refresh(printer: &mut Printer, stmt: &AstRefresh) -> Result<(), FormatterError> {
    let syntax = stmt
        .syntax_id
        .filter(|_| stmt.unread.is_empty())
        .and_then(|id| printer.get_refresh_stmt(id).copied());
    let Some(syntax) = syntax else {
        printer.push_span(stmt.span);
        return Ok(());
    };
    printer.push_keyword_token_id(syntax.refresh_keyword);
    let clauses = [
        stmt.object_span,
        stmt.concurrently,
        stmt.name.as_ref().map(|name| name.span),
        stmt.path,
        stmt.with_data.map(|data| data.span),
        stmt.full,
        stmt.predicate.as_ref().map(|predicate| predicate.span),
        stmt.mode.map(|(_, span)| span),
        stmt.resolve_dbfs_location,
    ];
    for span in clauses.into_iter().flatten() {
        printer.space();
        printer.push_span(span);
    }
    Ok(())
}
