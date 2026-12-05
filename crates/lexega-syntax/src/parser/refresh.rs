// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! `REFRESH`, as PostgreSQL, Redshift and Databricks write it: one statement,
//! each clause read whichever dialect writes it.

use crate::ast::types::{
    AstRefresh, AstRefreshData, AstRefreshObject, AstRefreshPredicate, AstStmt,
};
use crate::ast::AstRefreshMode;
use crate::error::{ParseError, ParseErrorKind, ParseResult};
use crate::lexer::{Span, TokenKind};
use crate::parser::core::Parser;
use crate::syntax::SyntaxRefreshStmt;

impl<'a> Parser<'a> {
    /// Parse `REFRESH { MATERIALIZED VIEW | STREAMING TABLE } [CONCURRENTLY]
    /// <name> [WITH [NO] DATA] [FULL] [WHERE <predicate>] [SYNC | ASYNC]`,
    /// `REFRESH FOREIGN { CATALOG | SCHEMA | TABLE } <name> [RESOLVE DBFS
    /// LOCATION]`, `REFRESH { TABLE | FUNCTION } <name>` and `REFRESH
    /// '<path>'`. Text after the clauses read, or a clause written out of
    /// this order, is kept unread.
    pub(crate) fn try_parse_refresh_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("refresh")?;
        let first = self.idx;
        let start = self.tokens[first].span.start;
        let end_idx = self.statement_end(first);
        let malformed = |p: &Self, message: &str| {
            ParseError::new(
                p.tokens[first].span,
                ParseErrorKind::InvalidStatement {
                    message: message.to_string(),
                },
            )
        };
        let kind = self
            .object_kind_at(first + 1)
            .filter(|(_, past)| *past <= end_idx)
            .and_then(|(kind, past)| {
                AstRefreshObject::try_from(&kind)
                    .ok()
                    .map(|object| (object, past))
            });
        let path_written = first + 1 < end_idx && self.tokens[first + 1].kind.is_string_literal();
        let (object, object_span, mut read_to) = match (kind, path_written) {
            (Some((object, past)), _) => (object, Some(self.span_of(first + 1, past)), past),
            (None, true) => (AstRefreshObject::Path, None, first + 1),
            (None, false) => return Err(malformed(self, "REFRESH names nothing it refreshes")),
        };
        let concurrently = self.take_words(&mut read_to, end_idx, &["CONCURRENTLY"]);
        let (name, path) = match object {
            AstRefreshObject::Path => {
                let path = self.tokens[read_to].span;
                read_to += 1;
                (None, Some(path))
            }
            AstRefreshObject::MaterializedView
            | AstRefreshObject::StreamingTable
            | AstRefreshObject::ForeignCatalog
            | AstRefreshObject::ForeignSchema
            | AstRefreshObject::ForeignTable
            | AstRefreshObject::Table
            | AstRefreshObject::Function => {
                let node_id = self.id_gen.next();
                let (past, name) = self
                    .object_ref_at(read_to, node_id)
                    .filter(|(past, _)| *past <= end_idx)
                    .ok_or_else(|| {
                        malformed(self, "expected the name of what REFRESH refreshes")
                    })?;
                read_to = past;
                (Some(name), None)
            }
        };
        let with_data = match self.take_words(&mut read_to, end_idx, &["WITH", "NO", "DATA"]) {
            Some(span) => Some(AstRefreshData {
                populate: false,
                span,
            }),
            None => self
                .take_words(&mut read_to, end_idx, &["WITH", "DATA"])
                .map(|span| AstRefreshData {
                    populate: true,
                    span,
                }),
        };
        let full = self.take_words(&mut read_to, end_idx, &["FULL"]);
        let mut predicate = None;
        if read_to < end_idx && self.word_at(read_to, "WHERE") {
            let where_at = read_to;
            self.idx = where_at + 1;
            if let Ok(expr) = self.parse_expr() {
                if self.idx <= end_idx {
                    read_to = self.idx;
                    predicate = Some(AstRefreshPredicate {
                        span: self.span_of(where_at, read_to),
                        expr: Box::new(expr),
                    });
                }
            }
        }
        let mode = match self.take_words(&mut read_to, end_idx, &["SYNC"]) {
            Some(span) => Some((AstRefreshMode::Sync, span)),
            None => self
                .take_words(&mut read_to, end_idx, &["ASYNC"])
                .map(|span| (AstRefreshMode::Async, span)),
        };
        let resolve_dbfs_location =
            self.take_words(&mut read_to, end_idx, &["RESOLVE", "DBFS", "LOCATION"]);
        let unread = self.unread_between(read_to, end_idx).into_iter().collect();
        let end = self.tokens[first..end_idx]
            .iter()
            .rev()
            .find(|t| !matches!(t.kind, TokenKind::Eof))
            .map_or(self.tokens[first].span.end, |t| t.span.end);
        self.idx = end_idx;
        let span = Span { start, end };
        let syntax_id = self.syntax_arena.alloc_refresh_stmt(SyntaxRefreshStmt {
            refresh_keyword: self.token_id_at(first),
            span,
        });
        Ok(AstStmt::Refresh(Box::new(AstRefresh {
            node_id: self.id_gen.next(),
            span,
            syntax_id: Some(syntax_id),
            object,
            object_span,
            concurrently,
            name,
            path,
            with_data,
            full,
            predicate,
            mode,
            resolve_dbfs_location,
            unread,
        })))
    }

    /// The span of `words` written at `*read_to`, before `end_idx`; `*read_to`
    /// moves past them.
    fn take_words(&self, read_to: &mut usize, end_idx: usize, words: &[&str]) -> Option<Span> {
        let past = self
            .words_end(*read_to, words)
            .filter(|past| *past <= end_idx)?;
        let span = self.span_of(*read_to, past);
        *read_to = past;
        Some(span)
    }

    /// The span of the tokens `from..to`, `to` past `from`.
    fn span_of(&self, from: usize, to: usize) -> Span {
        Span {
            start: self.tokens[from].span.start,
            end: self.tokens[to - 1].span.end,
        }
    }
}
