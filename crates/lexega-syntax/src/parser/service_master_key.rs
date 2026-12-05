// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for the T-SQL `ALTER SERVICE MASTER KEY` statement:
//! `ALTER SERVICE MASTER KEY { [FORCE] REGENERATE | WITH { OLD_ACCOUNT = '…',
//! OLD_PASSWORD = '…' | NEW_ACCOUNT = '…', NEW_PASSWORD = '…' } }`.
//!
//! The Service Master Key (SMK) is the root of the SQL Server encryption
//! hierarchy. `REGENERATE` re-keys it (and re-encrypts everything below);
//! `FORCE REGENERATE` does so even when some material can no longer be
//! decrypted — discarding it irreversibly. The `WITH … _ACCOUNT / _PASSWORD`
//! form rotates the Windows service-account credentials that protect the SMK.
//!
//! Recognition captures the operation, whether it is forced, and each inline
//! password literal. The account-name operands carry nothing a rule reads:
//! they are read and not kept. Each password's content is recorded as a
//! redaction span.
//!
//! `SERVICE` / `MASTER` / `REGENERATE` / `FORCE` / `OLD_PASSWORD` /
//! `NEW_PASSWORD` are Identifiers in our lexer.

use crate::ast::types::{AstMssqlAlterServiceMasterKey, AstStmt, ServiceMasterKeyOperation};
use crate::error::{ParseResult, ParseResultExt};
use crate::lexer::Span;
use crate::parser::core::Parser;

impl<'a> Parser<'a> {
    /// `ALTER SERVICE MASTER KEY …` — dispatched on `ALTER SERVICE` + next ==
    /// `MASTER`.
    pub(crate) fn try_parse_alter_service_master_key(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("alter_service_master_key")?;
        let start_span = self.current_span();
        let alter_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["ALTER".to_string()])?;
        let start = alter_tok.span.start;
        let mut end = alter_tok.span.end;

        // Only the governance-bearing primitives are kept of what is written.
        self.skip_trivia();
        let past = self.service_master_key_end(self.idx);
        let mut regenerate = false;
        let mut force = false;
        let mut account_change = false;
        let mut password_literal_spans = Vec::new();
        while self.idx < past {
            let tok = &self.tokens[self.idx];
            let lx = tok.lexeme(self.source);
            if lx.eq_ignore_ascii_case("REGENERATE") {
                regenerate = true;
            } else if lx.eq_ignore_ascii_case("FORCE") {
                force = true;
            } else if lx.eq_ignore_ascii_case("OLD_ACCOUNT")
                || lx.eq_ignore_ascii_case("NEW_ACCOUNT")
            {
                account_change = true;
            } else if lx.eq_ignore_ascii_case("OLD_PASSWORD")
                || lx.eq_ignore_ascii_case("NEW_PASSWORD")
            {
                account_change = true;
                password_literal_spans.extend(self.password_literal_after(self.idx));
            }
            end = tok.span.end;
            self.idx += 1;
        }

        // REGENERATE (forced or not) is the rotation form; otherwise the
        // `WITH … _ACCOUNT/_PASSWORD` credential-rotation form.
        let operation = if regenerate {
            ServiceMasterKeyOperation::Regenerate
        } else if account_change {
            ServiceMasterKeyOperation::AccountChange
        } else {
            ServiceMasterKeyOperation::Regenerate
        };

        let stmt_span = Span { start, end };
        let ast = AstMssqlAlterServiceMasterKey {
            node_id: self.id_gen.next(),
            span: stmt_span,
            operation,
            force,
            password_literal_spans,
        };
        Ok(AstStmt::MssqlAlterServiceMasterKey(Box::new(ast)))
    }

    /// The index past `SERVICE MASTER KEY` at `i` and what follows it:
    /// `[FORCE] REGENERATE`, or `WITH option = value [, option = value]*`.
    fn service_master_key_end(&self, i: usize) -> usize {
        const OPTIONS: &[&[&str]] = &[
            &["OLD_ACCOUNT"],
            &["OLD_PASSWORD"],
            &["NEW_ACCOUNT"],
            &["NEW_PASSWORD"],
        ];
        let Some(key) = self.words_end(i, &["SERVICE", "MASTER", "KEY"]) else {
            return i;
        };
        let option = |at: usize| self.eq_value_end(self.any_words_end(at, OPTIONS)?);
        self.any_words_end(key, &[&["REGENERATE"], &["FORCE", "REGENERATE"]])
            .or_else(|| self.with_list_end(key, option))
            .unwrap_or(key)
    }
}
