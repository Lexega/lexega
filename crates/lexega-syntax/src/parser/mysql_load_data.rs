// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for the MySQL `LOAD DATA … INFILE` statement (bulk file ingestion).
//!
//! `LOAD DATA [LOW_PRIORITY | CONCURRENT] [LOCAL] INFILE '<path>'
//!    [REPLACE | IGNORE] INTO TABLE tbl_name [PARTITION (...)]
//!    [CHARACTER SET cs] [{FIELDS|COLUMNS} ...] [LINES ...] [IGNORE n LINES]
//!    [(col, ...)] [SET col = expr, ...]`
//!
//! Distinct grammar from BigQuery's `LOAD DATA … FROM FILES(...)`. Recognition
//! lifts the `LOCAL` modifier (client-side vs server-side file read — the
//! security-relevant axis), the `INFILE` path, `REPLACE`, and the `INTO TABLE`
//! target; the framing clauses (FIELDS / LINES / etc.) are consumed but not
//! modelled.
//! Dispatched from the `LOAD` arm in `core.rs` when `is_mysql_load_data_at`
//! sees an `INFILE` marker ahead — otherwise it is BigQuery's LOAD DATA.

use crate::ast::types::{AstDuplicateRows, AstLoadAssignment, AstMysqlLoadData, AstStmt};
use crate::error::{ParseResult, ParseResultExt};
use crate::lexer::token::Token;
use crate::lexer::{Keyword, LiteralKind, Operator, Punctuation, Span, TokenKind};
use crate::parser::core::{NamePosition, Parser};

/// Disambiguation guard: a statement-leading `LOAD DATA` is the MySQL `INFILE`
/// form when an `INFILE` token appears (past the optional `LOW_PRIORITY` /
/// `CONCURRENT` / `LOCAL` modifiers) before the first depth-0 terminator —
/// otherwise it is BigQuery's `FROM FILES(...)` form. Scans significant tokens
/// from `idx` (the LOAD position).
pub(crate) fn is_mysql_load_data_at(tokens: &[Token], idx: usize, source: &str) -> bool {
    // Skip LOAD, DATA, then the optional priority + LOCAL modifiers; the next
    // word must be INFILE. Stop at a depth-0 terminator / FROM (BQ marker).
    let mut i = idx;
    let mut seen_data = false;
    while i < tokens.len() {
        match tokens[i].kind {
            TokenKind::Eof => return false,
            TokenKind::Punctuation(Punctuation::Semi) => return false,
            TokenKind::Keyword(Keyword::From) => return false,
            TokenKind::LineComment | TokenKind::BlockComment => {
                i += 1;
                continue;
            }
            _ => {}
        }
        let lx = tokens[i].lexeme(source);
        if lx.eq_ignore_ascii_case("INFILE") {
            return true;
        }
        if !seen_data {
            // Require the leading LOAD DATA before scanning modifiers.
            if lx.eq_ignore_ascii_case("DATA") {
                seen_data = true;
            }
            i += 1;
            continue;
        }
        // After DATA, only the priority / LOCAL modifiers may precede INFILE.
        if lx.eq_ignore_ascii_case("LOW_PRIORITY")
            || lx.eq_ignore_ascii_case("CONCURRENT")
            || lx.eq_ignore_ascii_case("LOCAL")
            || lx.eq_ignore_ascii_case("LOAD")
        {
            i += 1;
            continue;
        }
        return false;
    }
    false
}

impl<'a> Parser<'a> {
    pub(crate) fn try_parse_mysql_load_data(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("mysql_load_data")?;

        // LOAD DATA (the dispatch guard guarantees both).
        let load_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["LOAD".to_string()])?;
        let start = load_tok.span.start;
        let data_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["DATA".to_string()])?;
        let keyword_span = Span {
            start,
            end: data_tok.span.end,
        };

        // Optional LOW_PRIORITY | CONCURRENT.
        if self
            .peek_non_trivia()
            .map(|t| {
                let lx = t.lexeme(self.source);
                lx.eq_ignore_ascii_case("LOW_PRIORITY") || lx.eq_ignore_ascii_case("CONCURRENT")
            })
            .unwrap_or(false)
        {
            self.advance();
        }

        // Optional LOCAL.
        let mut local = false;
        if self
            .peek_non_trivia()
            .map(|t| t.lexeme(self.source).eq_ignore_ascii_case("LOCAL"))
            .unwrap_or(false)
        {
            local = true;
            self.advance();
        }

        // INFILE '<path>'.
        self.advance()
            .ok_or_eof(self.current_span(), vec!["INFILE".to_string()])?;
        self.skip_trivia();
        let path = self.one_literal_at(self.idx);
        let path_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["file path".to_string()])?;
        let infile_path_span = path_tok.span;
        // A string a template writes into is more than one token.
        self.idx = path.map_or(self.idx, |path| path.past);

        // `[COUNT n] [IN PRIMARY KEY ORDER]` (a bulk load), then
        // `[REPLACE | IGNORE] INTO TABLE <name>`.
        let count = self.words_end(self.idx, &["COUNT"]);
        self.idx = count
            .and_then(|n| self.load_number_end(n))
            .unwrap_or(self.idx);
        self.idx = self
            .words_end(self.idx, &["IN", "PRIMARY", "KEY", "ORDER"])
            .unwrap_or(self.idx);
        let past = self
            .any_words_end(self.idx, &[&["REPLACE"], &["IGNORE"]])
            .filter(|&into| self.words_end(into, &["INTO", "TABLE"]).is_some());
        let written = past.and_then(|past| self.tokens_span(self.idx, past));
        let duplicates = written.map(|at| match self.word_at(self.idx, "REPLACE") {
            true => AstDuplicateRows::Replace(at),
            false => AstDuplicateRows::Ignore(at),
        });
        self.idx = past.unwrap_or(self.idx);
        let mut target_table_span: Option<Span> = None;
        if let Some(table) = self.words_end(self.idx, &["INTO", "TABLE"]) {
            self.idx = table;
            target_table_span = self.take_name_span(NamePosition::Object);
        }

        // Where the `SET` clause's assignments start: the clause is last.
        let mut set_from: Option<u32> = None;
        let mut set: Vec<AstLoadAssignment> = Vec::new();
        if target_table_span.is_some() {
            while let Some(past) = self.load_clause_end(self.idx) {
                self.idx = past;
            }
            if let Some(first) = self.words_end(self.idx, &["SET"]) {
                set = self.load_assignments(first);
                if !set.is_empty() {
                    set_from = self.tokens.get(first).map(|t| t.span.start);
                    // The value each assignment writes into a column of the table.
                    self.record_column_assignment_secrets(first, self.idx);
                }
            }
        }
        let end = self
            .last_consumed_span()
            .map_or(path_tok.span.end, |last| last.end);
        let span = Span { start, end };
        let ast = AstMysqlLoadData {
            node_id: self.id_gen.next(),
            span,
            keyword_span,
            local,
            infile_path_span,
            duplicates,
            target_table_span,
            set_span: set_from
                .filter(|from| *from < end)
                .map(|from| Span { start: from, end }),
            set,
        };
        Ok(AstStmt::MysqlLoadData(Box::new(ast)))
    }

    /// The assignments `col = {expr | DEFAULT}` from token `first`, apart by
    /// commas, up to the first that does not read; the parser is left past the
    /// last, where there is one.
    fn load_assignments(&mut self, first: usize) -> Vec<AstLoadAssignment> {
        let punctuated = |p: &Self, at: usize, kind: TokenKind| {
            p.tokens.get(at).filter(|t| t.kind == kind).map(|_| at + 1)
        };
        let mut set = Vec::new();
        let mut at = Some(first);
        while let Some(column) = at {
            let eq = TokenKind::Operator(Operator::Eq);
            let Some(past_name) = self.object_name_end(column) else {
                break;
            };
            let Some(from) = punctuated(self, past_name, eq) else {
                break;
            };
            // `DEFAULT(c)` is a call.
            let default = self
                .words_end(from, &["DEFAULT"])
                .filter(|&past| self.parens_end(past).is_none());
            let (value, past) = match default {
                Some(past) => (None, past),
                None => {
                    let Some(past) = self.read_end(from, |p| p.parse_expr()) else {
                        break;
                    };
                    let before = std::mem::replace(&mut self.idx, from);
                    let Ok(value) = self.parse_expr() else {
                        self.idx = before;
                        break;
                    };
                    (Some(Box::new(value)), past)
                }
            };
            let spans = self
                .tokens_span(column, past_name)
                .zip(self.tokens_span(column, past));
            let Some((column_span, span)) = spans else {
                break;
            };
            self.idx = past;
            set.push(AstLoadAssignment {
                node_id: self.id_gen.next(),
                column_span,
                value,
                span,
            });
            at = punctuated(self, past, TokenKind::Punctuation(Punctuation::Comma));
        }
        set
    }

    /// The index past the number at `i`, or the word a template writes for
    /// one.
    fn load_number_end(&self, i: usize) -> Option<usize> {
        let number = self
            .tokens
            .get(i)
            .is_some_and(|t| matches!(t.kind, TokenKind::Literal(LiteralKind::Number)));
        match number {
            true => Some(i + 1),
            false => self.template_word_end(i),
        }
    }

    /// The index past the clause at `i` written after a `LOAD DATA` or
    /// `LOAD XML`'s table, but for `SET`.
    fn load_clause_end(&self, i: usize) -> Option<usize> {
        let string = |at: usize| self.literal_end(at);
        // The last of a run of options `<words> <string>`, at least one.
        let strings = |from: usize, options: &[&[&str]]| {
            let option = |at: usize| self.any_words_end(at, options).and_then(string);
            let mut end = option(from)?;
            while let Some(next) = option(end) {
                end = next;
            }
            Some(end)
        };
        let punctuation = |at: usize, mark: Punctuation| {
            let is = |t: &Token| t.kind == TokenKind::Punctuation(mark);
            self.tokens.get(at).filter(|t| is(t)).map(|_| at + 1)
        };
        // `(item, …)`, each item read by `item`.
        let list = |open: usize, item: &dyn Fn(usize) -> Option<usize>| {
            let first = punctuation(open, Punctuation::LParen)?;
            punctuation(self.comma_list_end(first, item)?, Punctuation::RParen)
        };
        if let Some(open) = self.words_end(i, &["PARTITION"]) {
            // A bulk load gives each partition its files.
            return list(open, &|at| {
                let name = self.object_name_end(at)?;
                let files = self
                    .words_end(name, &["FILES"])
                    .and_then(|n| self.load_number_end(n));
                let Some(first) = files else {
                    return Some(name);
                };
                let last = self
                    .words_end(first, &["TO"])
                    .and_then(|n| self.load_number_end(n));
                Some(last.unwrap_or(first))
            });
        }
        if let Some(charset) = self.words_end(i, &["CHARACTER", "SET"]) {
            return string(charset).or_else(|| self.object_name_end(charset));
        }
        if let Some(value) = self.any_words_end(
            i,
            &[&["COMPRESSION"], &["PARALLEL"], &["MEMORY"], &["ALGORITHM"]],
        ) {
            return self.eq_value_end(value);
        }
        if let Some(tag) = self.words_end(i, &["ROWS", "IDENTIFIED", "BY"]) {
            return string(tag);
        }
        if let Some(options) = self.any_words_end(i, &[&["FIELDS"], &["COLUMNS"]]) {
            return strings(
                options,
                &[
                    &["TERMINATED", "BY"],
                    &["OPTIONALLY", "ENCLOSED", "BY"],
                    &["ENCLOSED", "BY"],
                    &["ESCAPED", "BY"],
                ],
            );
        }
        if let Some(options) = self.words_end(i, &["LINES"]) {
            return strings(options, &[&["STARTING", "BY"], &["TERMINATED", "BY"]]);
        }
        if let Some(count) = self.words_end(i, &["IGNORE"]) {
            let past = self.load_number_end(count)?;
            return self.any_words_end(past, &[&["LINES"], &["ROWS"]]);
        }
        list(i, &|at| self.object_name_end(at))
    }
}
