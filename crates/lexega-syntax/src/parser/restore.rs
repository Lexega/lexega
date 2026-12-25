// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for the T-SQL `RESTORE { DATABASE | LOG }` statement.
//!
//! `RESTORE { DATABASE | LOG } <name> FROM { DISK | URL | TAPE } = '...'
//!  [, ...] [WITH <options>]`
//!
//! Counterpart of [`crate::parser::backup`]. Recognition needs what is
//! restored (database vs log), the source device class, and whether
//! `WITH REPLACE` is present. The source literal is intentionally never
//! surfaced — restore URLs commonly embed SAS credentials.
//!
//! Dispatch disambiguates this from the Databricks time-travel
//! `RESTORE [TABLE] <name> TO {TIMESTAMP|VERSION} AS OF` via
//! `is_mssql_restore_at` (the next significant token is `DATABASE`/`LOG`).
//!
//! Token reference (`--debug-tokens`, mssql dialect):
//!   RESTORE / DATABASE / LOG / DISK / TAPE → Identifier (not Keyword!)
//!   FROM / URL / WITH / REPLACE            → Keyword

use crate::ast::types::{AstMssqlRestore, AstMssqlRestoreSource, AstMssqlRestoreTarget, AstStmt};
use crate::error::{ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::token::Token;
use crate::lexer::{Keyword, Punctuation, Span, TokenKind};
use crate::parser::core::Parser;

/// Disambiguation guard: a statement-leading `RESTORE` identifier introduces a
/// T-SQL RESTORE statement only when the next significant token is `DATABASE`
/// or `LOG` (both Identifiers in our lexer). Otherwise it is the Databricks
/// time-travel `RESTORE [TABLE] … TO {TIMESTAMP|VERSION}` form.
pub(crate) fn is_mssql_restore_at(tokens: &[Token], idx: usize, source: &str) -> bool {
    let mut i = idx + 1;
    while i < tokens.len() {
        let kind = &tokens[i].kind;
        if matches!(
            kind,
            TokenKind::LineComment | TokenKind::BlockComment | TokenKind::Eof
        ) {
            i += 1;
            continue;
        }
        let lex = tokens[i].lexeme(source);
        return lex.eq_ignore_ascii_case("DATABASE") || lex.eq_ignore_ascii_case("LOG");
    }
    false
}

impl<'a> Parser<'a> {
    pub(crate) fn try_parse_mssql_restore_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("restore_db")?;
        let start_span = self.current_span();
        let start_idx = self.idx;

        // 1. RESTORE keyword (Identifier in our lexer).
        let restore_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["RESTORE".to_string()])?;
        let restore_keyword_span = restore_tok.span;
        let start = restore_tok.span.start;

        // 2. Target: DATABASE | LOG. The dispatch guard guarantees one of these.
        let target_tok = self.advance().ok_or_eof(
            self.current_span(),
            vec!["DATABASE".to_string(), "LOG".to_string()],
        )?;
        let target_lex = target_tok.lexeme(self.source);
        let target_span = target_tok.span;
        let target = if target_lex.eq_ignore_ascii_case("DATABASE") {
            AstMssqlRestoreTarget::Database
        } else if target_lex.eq_ignore_ascii_case("LOG") {
            AstMssqlRestoreTarget::Log
        } else {
            let msg = format!(
                "Unsupported RESTORE form 'RESTORE {target_lex}' (expected DATABASE or LOG)"
            );
            return Err(ParseError::new(
                target_span,
                ParseErrorKind::InvalidStatement { message: msg },
            ));
        };

        // 3. Object name (possibly qualified).
        let name_span = self.parse_qualified_name_span()?;

        // 4. A bare `RESTORE DATABASE <name> [WITH ...]` (no FROM) is valid —
        //    recovery-only / bringing a database online. Stop scanning for a
        //    source at WITH or statement end; otherwise skip up to FROM (past
        //    the files, filegroups or pages restored, where the dialect needs
        //    no terminator).
        let files_bound = self.clauses_bound(self.restore_files_end(self.idx));
        let mut has_from = false;
        loop {
            let tok = self.peek_non_trivia().ok_or_else(|| {
                ParseError::new(
                    self.current_span(),
                    ParseErrorKind::InvalidStatement {
                        message: "Unexpected end of RESTORE statement".to_string(),
                    },
                )
            })?;
            if matches!(tok.kind, TokenKind::Keyword(Keyword::From)) {
                has_from = true;
                break;
            }
            if matches!(
                tok.kind,
                TokenKind::Keyword(Keyword::With)
                    | TokenKind::Punctuation(Punctuation::Semi)
                    | TokenKind::Eof
            ) || self.idx >= files_bound
            {
                break;
            }
            self.advance()
                .ok_or_eof(self.current_span(), vec!["FROM".to_string()])?;
        }

        // 5. Source device class (only when a FROM clause is present; the
        //    recovery-only form names no source device).
        let mut source = None;
        let mut end = name_span.end;
        if has_from {
            self.advance()
                .ok_or_eof(self.current_span(), vec!["FROM".to_string()])?;
            let src_tok = self.advance().ok_or_eof(
                self.current_span(),
                vec!["DISK".to_string(), "URL".to_string(), "TAPE".to_string()],
            )?;
            let src_span = src_tok.span;
            let kind = if matches!(src_tok.kind, TokenKind::Keyword(Keyword::Url)) {
                AstMssqlRestoreSource::Url
            } else {
                let lex = src_tok.lexeme(self.source);
                if lex.eq_ignore_ascii_case("DISK") {
                    AstMssqlRestoreSource::Disk
                } else if lex.eq_ignore_ascii_case("TAPE") {
                    AstMssqlRestoreSource::Tape
                } else {
                    let msg =
                        format!("Unsupported RESTORE source '{lex}' (expected DISK, URL or TAPE)");
                    return Err(ParseError::new(
                        src_span,
                        ParseErrorKind::InvalidStatement { message: msg },
                    ));
                }
            };
            source = Some(kind);
            end = src_span.end;
        }

        // 6. Consume the remainder of the statement (`= '<device>'`, additional
        //    comma sources, WITH <options>) up to a depth-0 semicolon or EOF,
        //    or where the grammar ends if the dialect needs no terminator,
        //    recording whether WITH REPLACE is present.
        let devices_end = if has_from {
            self.device_list_rest_end(self.idx)
        } else {
            self.idx
        };
        let grammar_end = self
            .with_list_end(devices_end, |j| self.restore_option_end(j))
            .unwrap_or(devices_end);
        let bound = self.clauses_bound(grammar_end);
        let mut replace = false;
        let mut depth: u32 = 0;
        while let Some(tok) = self.peek_non_trivia().filter(|_| self.idx < bound) {
            match tok.kind {
                TokenKind::Punctuation(Punctuation::Semi) if depth == 0 => break,
                TokenKind::Eof => break,
                TokenKind::Punctuation(Punctuation::LParen) => depth += 1,
                TokenKind::Punctuation(Punctuation::RParen) => depth = depth.saturating_sub(1),
                TokenKind::Keyword(Keyword::Replace) => replace = true,
                _ => {}
            }
            let t = self
                .advance()
                .ok_or_eof(self.current_span(), vec![";".to_string()])?;
            end = t.span.end;
        }
        // `WITH PASSWORD | MEDIAPASSWORD = '…'`.
        self.record_secret_literals(start_idx, self.idx);

        let stmt_span = Span { start, end };
        let ast = AstMssqlRestore {
            node_id: self.id_gen.next(),
            span: stmt_span,
            restore_keyword_span,
            target,
            name_span,
            source,
            replace,
        };
        Ok(AstStmt::MssqlRestore(Box::new(ast)))
    }

    /// The index past the files, filegroups or pages restored at `i`:
    /// `{ FILE | FILEGROUP | PAGE } = value` or `READ_WRITE_FILEGROUPS`,
    /// comma-separated; `i` where there are none.
    fn restore_files_end(&self, i: usize) -> usize {
        self.comma_list_end(i, |j| {
            self.any_words_end(j, &[&["FILE"], &["FILEGROUP"], &["PAGE"]])
                .and_then(|k| self.eq_value_end(k))
                .or_else(|| self.words_end(j, &["READ_WRITE_FILEGROUPS"]))
        })
        .unwrap_or(i)
    }

    /// The index past what a `RESTORE` that only reads a backup writes at `i`,
    /// after its keyword: `{ HEADERONLY | … } FROM device [, …] [WITH option
    /// [, …]]`. `None` where that is not written there.
    pub(crate) fn restore_only_end(&self, i: usize) -> Option<usize> {
        let devices = self.any_words_end(
            i,
            &[
                &["HEADERONLY", "FROM"],
                &["FILELISTONLY", "FROM"],
                &["LABELONLY", "FROM"],
                &["VERIFYONLY", "FROM"],
                &["REWINDONLY", "FROM"],
            ],
        )?;
        let end = self.comma_list_end(devices, |j| self.backup_device_end(j))?;
        Some(
            self.with_list_end(end, |j| self.restore_option_end(j))
                .unwrap_or(end),
        )
    }

    /// The index past a RESTORE option at `i`: `MOVE value TO value`, or
    /// `name [= value [AFTER value]] [(…)]`.
    fn restore_option_end(&self, i: usize) -> Option<usize> {
        if let Some(moved) = self.words_end(i, &["MOVE"]) {
            let to = self.words_end(self.option_value_end(moved)?, &["TO"])?;
            return self.option_value_end(to);
        }
        let end = self.option_item_end(i)?;
        Some(
            self.words_end(end, &["AFTER"])
                .and_then(|after| self.option_value_end(after))
                .unwrap_or(end),
        )
    }
}
