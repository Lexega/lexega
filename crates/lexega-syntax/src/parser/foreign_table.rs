// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for the SQL/MED `CREATE FOREIGN TABLE` statement (PostgreSQL FDW).
//!
//! `CREATE FOREIGN TABLE [IF NOT EXISTS] name
//!  ( [column_def [, …]] ) SERVER name [OPTIONS (…)]`
//! `CREATE FOREIGN TABLE [IF NOT EXISTS] name
//!  PARTITION OF parent { FOR VALUES … | DEFAULT } SERVER name [OPTIONS (…)]`
//!
//! Exposes a remote relation locally; queries against it reach the foreign
//! server across the instance boundary. Recognition lifts the server name,
//! whether the table is a partition, and whether an OPTIONS bag is present.
//! Column definitions are not governance-relevant — the reader scans past
//! them (and the partition clause) to the depth-0 `SERVER` operand, which
//! covers both forms uniformly.
//!
//! Dispatched from the `CREATE FOREIGN TABLE` arm in `core.rs` (gated on the
//! `TABLE` keyword so it wins over the Databricks `CREATE FOREIGN CATALOG`).
//!
//! Token reference (`--debug-tokens`, postgresql dialect):
//!   FOREIGN / TABLE / IF / NOT / EXISTS / PARTITION → Keyword
//!   SERVER / OPTIONS / column names                 → Identifier

use crate::ast::types::{AstCreateForeignTable, AstStmt};
use crate::error::{ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Punctuation, Span, TokenKind};
use crate::parser::core::Parser;

impl<'a> Parser<'a> {
    pub(crate) fn try_parse_create_foreign_table(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("create_foreign_table")?;
        let result = (|| {
            let create_span = self.current_span();
            // 1. CREATE FOREIGN TABLE. The dispatch guard guarantees all three.
            let create_tok = self
                .advance()
                .ok_or_eof(self.current_span(), vec!["CREATE".to_string()])?;
            let start = create_tok.span.start;
            self.advance()
                .ok_or_eof(self.current_span(), vec!["FOREIGN".to_string()])?;
            self.advance()
                .ok_or_eof(self.current_span(), vec!["TABLE".to_string()])?;

            // 2. Optional IF NOT EXISTS.
            let if_not_exists = self.parse_optional_if_not_exists()?.is_some();

            // 3. Table name (possibly qualified).
            let name_start_idx = self.idx;
            let name_span = self.parse_qualified_name_span()?;
            let name_id = self.id_gen.next();
            let name = self.object_ref_of_range(name_start_idx, self.idx, name_id);

            // 4. The columns: `PARTITION OF parent [(…)] <bound>`, or the
            //    list, then the tables it inherits.
            let mut elements = None;
            let mut partition_of = None;
            let mut partition_bound = None;
            if let Some(clause) = self.partition_of_at(self.idx) {
                elements = clause
                    .columns_open
                    .and_then(|open| self.table_elements_at(open))
                    .map(|(_, elements)| elements);
                partition_of = Some(clause.parent);
                partition_bound = clause.bound;
                self.idx = clause.next;
            } else if let Some((past, list)) = self.table_elements_at(self.idx) {
                elements = Some(list);
                self.idx = past;
            }
            let mut inherits = Vec::new();
            if self.word_at(self.idx, "INHERITS") {
                if let Some(past) = self.parens_end(self.idx + 1) {
                    inherits = self.object_ref_list_at(self.idx + 1);
                    self.idx = past;
                }
            }

            //    Whatever else stands before the depth-0 `SERVER` is unread.
            let rest_from = self.idx;
            let unread;
            let mut depth: u32 = 0;
            let server_span;
            loop {
                let tok = self.peek_non_trivia().ok_or_else(|| {
                    ParseError::new(
                        self.current_span(),
                        ParseErrorKind::InvalidStatement {
                            message: "Expected SERVER in CREATE FOREIGN TABLE".to_string(),
                        },
                    )
                })?;
                match tok.kind {
                    TokenKind::Punctuation(Punctuation::LParen) => depth += 1,
                    TokenKind::Punctuation(Punctuation::RParen) => depth = depth.saturating_sub(1),
                    TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof => {
                        return Err(ParseError::new(
                            tok.span,
                            ParseErrorKind::InvalidStatement {
                                message: "CREATE FOREIGN TABLE missing SERVER clause".to_string(),
                            },
                        ));
                    }
                    _ if depth == 0 && tok.lexeme(self.source).eq_ignore_ascii_case("SERVER") => {
                        unread = self
                            .tokens_span(rest_from, self.idx)
                            .map(|span| crate::ast::UnreadText { span });
                        // Consume SERVER, then read the server name.
                        self.advance()
                            .ok_or_eof(self.current_span(), vec!["SERVER".to_string()])?;
                        server_span = self.parse_qualified_name_span()?;
                        break;
                    }
                    _ => {}
                }
                self.advance()
                    .ok_or_eof(self.current_span(), vec!["SERVER".to_string()])?;
            }
            let mut end = server_span.end;

            // 5. Optional OPTIONS ( … ) — consume the balanced paren group,
            //    noting presence. Values can name remote schemas/tables but are
            //    not surfaced.
            let mut options_present = false;
            let has_options = self
                .peek_non_trivia()
                .map(|t| t.lexeme(self.source).eq_ignore_ascii_case("OPTIONS"))
                .unwrap_or(false);
            if has_options {
                options_present = true;
                self.advance()
                    .ok_or_eof(self.current_span(), vec!["OPTIONS".to_string()])?;
                self.record_option_list_secrets(self.idx);
                let lparen = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["(".to_string()])?;
                if !matches!(lparen.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                    return Err(ParseError::new(
                        lparen.span,
                        ParseErrorKind::InvalidStatement {
                            message: "Expected ( after OPTIONS in CREATE FOREIGN TABLE".to_string(),
                        },
                    ));
                }
                end = lparen.span.end;
                let mut odepth: u32 = 1;
                while odepth > 0 {
                    let t = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec![")".to_string()])?;
                    end = t.span.end;
                    match t.kind {
                        TokenKind::Punctuation(Punctuation::LParen) => odepth += 1,
                        TokenKind::Punctuation(Punctuation::RParen) => {
                            odepth = odepth.saturating_sub(1)
                        }
                        _ => {}
                    }
                }
            }

            Ok(AstStmt::CreateForeignTable(Box::new(
                AstCreateForeignTable {
                    node_id: self.id_gen.next(),
                    span: Span { start, end },
                    create_span,
                    name_span,
                    name,
                    if_not_exists,
                    elements,
                    partition_of,
                    partition_bound,
                    inherits,
                    unread,
                    server_span,
                    options_present,
                },
            )))
        })();
        result
    }
}
