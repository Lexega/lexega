// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for the T-SQL `ALTER SERVER CONFIGURATION SET …` statement
//! (SQL Server instance-level reconfiguration).
//!
//! `ALTER SERVER CONFIGURATION
//!    SET { PROCESS AFFINITY … | DIAGNOSTICS LOG … | BUFFER POOL EXTENSION … |
//!          HADR CLUSTER CONTEXT = … | FAILOVER CLUSTER PROPERTY … |
//!          SOFTNUMA { ON | OFF } | MEMORY_OPTIMIZED … }`
//!
//! Unrelated to SQL/MED foreign servers — this changes the database engine
//! instance configuration. Recognition lifts the configuration *subsystem*
//! (the first word after `SET`) as the discriminator; its value is read and
//! not kept. Dispatched from the `ALTER SERVER CONFIGURATION` arm in
//! `core.rs`.

use crate::ast::types::{AstMssqlAlterServerConfiguration, AstStmt};
use crate::error::{ParseResult, ParseResultExt};
use crate::lexer::{Operator, Span, TokenKind};
use crate::parser::core::Parser;

impl<'a> Parser<'a> {
    pub(crate) fn try_parse_mssql_alter_server_configuration(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("alter_server_configuration")?;
        let start_span = self.current_span();

        // ALTER SERVER CONFIGURATION (the dispatch guard guarantees all three).
        let alter_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["ALTER".to_string()])?;
        let start = alter_tok.span.start;
        self.advance()
            .ok_or_eof(self.current_span(), vec!["SERVER".to_string()])?;
        let config_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["CONFIGURATION".to_string()])?;

        // The first word after SET is the configuration subsystem (the
        // recognition discriminator). Of a setting not known, only that word
        // is the statement's.
        self.skip_trivia();
        let first = self.idx;
        let set = self.words_end(first, &["SET"]);
        let subsystem = set.filter(|&at| self.is_word_at(at) && !self.leads_statement(at));
        let past = subsystem
            .map(|at| self.server_setting_end(at).unwrap_or(at + 1))
            .or(set)
            .unwrap_or(first);
        let subsystem_span = subsystem.and_then(|at| self.tokens_span(at, at + 1));
        self.idx = past;
        let end = self
            .tokens_span(first, past)
            .map_or(config_tok.span.end, |read| read.end);

        let stmt_span = Span { start, end };
        let ast = AstMssqlAlterServerConfiguration {
            node_id: self.id_gen.next(),
            span: stmt_span,
            subsystem_span,
        };
        Ok(AstStmt::MssqlAlterServerConfiguration(Box::new(ast)))
    }

    /// The index past the setting `ALTER SERVER CONFIGURATION SET` writes at
    /// `i`; `None` for one not known.
    fn server_setting_end(&self, i: usize) -> Option<usize> {
        let eq = |at: usize| {
            self.tokens
                .get(at)
                .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::Eq)))
                .then_some(at + 1)
        };
        let switch = |at: usize| self.any_words_end(at, &[&["ON"], &["OFF"]]);
        let switch_with_options = |at: usize| {
            let end = switch(at)?;
            Some(self.parens_end(end).unwrap_or(end))
        };
        let property = |at: usize| match self.is_word_at(at) {
            true => self.eq_value_end(at + 1),
            false => None,
        };
        if let Some(at) = self.words_end(i, &["PROCESS", "AFFINITY"]) {
            let ids = self
                .any_words_end(at, &[&["CPU"], &["NUMANODE"]])
                .and_then(eq)?;
            let range = |at: usize| {
                let end = self.number_end(at)?;
                let to = self.words_end(end, &["TO"]);
                Some(to.and_then(|to| self.number_end(to)).unwrap_or(end))
            };
            return self
                .words_end(ids, &["AUTO"])
                .or_else(|| self.comma_list_end(ids, range));
        }
        if let Some(at) = self.words_end(i, &["DIAGNOSTICS", "LOG"]) {
            let sized = || {
                let end = property(at)?;
                Some(self.words_end(end, &["MB"]).unwrap_or(end))
            };
            return switch(at).or_else(sized);
        }
        if let Some(at) = self.words_end(i, &["FAILOVER", "CLUSTER", "PROPERTY"]) {
            return property(at);
        }
        if let Some(at) = self.words_end(i, &["HADR", "CLUSTER", "CONTEXT"]) {
            return self.eq_value_end(at);
        }
        if let Some(at) = self.words_end(i, &["BUFFER", "POOL", "EXTENSION"]) {
            return switch_with_options(at);
        }
        if let Some(at) = self.words_end(i, &["MEMORY_OPTIMIZED"]) {
            let feature = self
                .any_words_end(at, &[&["TEMPDB_METADATA"], &["HYBRID_BUFFER_POOL"]])
                .and_then(eq);
            return switch_with_options(feature.unwrap_or(at));
        }
        let at = self.any_words_end(
            i,
            &[
                &["SOFTNUMA"],
                &["HARDWARE_OFFLOAD"],
                &["SUSPEND_FOR_SNAPSHOT_BACKUP"],
            ],
        )?;
        switch_with_options(eq(at).unwrap_or(at))
    }
}
