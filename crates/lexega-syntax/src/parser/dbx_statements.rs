// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parsers for Databricks-specific SQL statements.
//!
//! - `OPTIMIZE table_name [FULL] [WHERE predicate] [ZORDER BY (col1, ...)]`
//! - `DESCRIBE HISTORY table_name`
//! - `RESTORE [TABLE] table_name [TO] {TIMESTAMP AS OF expr | VERSION AS OF int}`
//! - `CACHE [LAZY] TABLE table_name [OPTIONS (...)] [[AS] query]`
//! - `UNCACHE TABLE [IF EXISTS] table_name`
//!
//! Each parser extracts real structural fields and builds both AST and CST
//! nodes so that the formatter can emit individual tokens with proper
//! keyword casing and spacing.

use crate::ast::types::{
    AstCacheTable, AstCreateFlow, AstDescribeHistory, AstFlowCdcOptions, AstFlowChanges,
    AstFlowColumns, AstFlowIgnoreNullUpdates, AstFlowMode, AstFlowSource, AstFlowStorage,
    AstIdentifier, AstObjectRef, AstOptimize, AstRepairTable, AstRestore, AstRestoreTimeTravel,
    AstStmt, AstUncacheTable, RepairPartitionsMode, RestoreTimeTravelKind, UnreadText,
};
use crate::ast::{AstOrClause, AstOrWord};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Punctuation, Span, TokenKind};
use crate::parser::core::Parser;
use crate::syntax::{SyntaxDescribeHistoryStmt, SyntaxOptimizeStmt, SyntaxRestoreStmt};

/// What a Databricks policy statement's head does ([`Parser::abac_policy_head`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AbacPolicyHead {
    Create { or_clause: Option<AstOrClause> },
    Drop,
}

impl<'a> Parser<'a> {
    // -----------------------------------------------------------------------
    // OPTIMIZE table_name [FULL] [WHERE predicate] [ZORDER BY (col1, ...)]
    // -----------------------------------------------------------------------

    /// Parse Databricks OPTIMIZE statement.
    ///
    /// Token reference (from --debug-tokens):
    ///   OPTIMIZE  → Identifier (not a Keyword!)
    ///   FULL      → Keyword(Full)
    ///   WHERE     → Keyword(Where)
    ///   ZORDER    → Identifier (not a Keyword!)
    ///   BY        → Keyword(By)
    pub(crate) fn try_parse_optimize_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("optimize")?;
        let start_span = self.current_span();

        // 1. OPTIMIZE keyword (Identifier in our lexer)
        let optimize_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["OPTIMIZE".to_string()])?;
        let optimize_keyword_id = self.last_token_id();
        let optimize_keyword_span = optimize_tok.span;
        let start = optimize_tok.span.start;

        // 2. Table name (required, possibly qualified: catalog.schema.table)
        let table_name_span = self.parse_qualified_name_span()?;
        let mut end = table_name_span.end;

        // 3. Optional FULL keyword
        let mut full_keyword_span = None;
        let mut full_keyword_id = None;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Full)) {
                let t = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["FULL".to_string()])?;
                full_keyword_span = Some(t.span);
                full_keyword_id = Some(self.last_token_id());
                end = t.span.end;
            }
        }

        // 4. Optional WHERE clause
        let mut where_keyword_span = None;
        let mut where_keyword_id = None;
        let mut where_predicate = None;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Where)) {
                let t = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["WHERE".to_string()])?;
                where_keyword_span = Some(t.span);
                where_keyword_id = Some(self.last_token_id());

                // Parse predicate expression — stops naturally before ZORDER/semicolon
                let expr = self.parse_expr()?;
                end = expr.span().end;
                where_predicate = Some(Box::new(expr));
            }
        }

        // 5. Optional ZORDER BY (col1, col2, ...)
        let mut zorder_keyword_span = None;
        let mut zorder_keyword_id = None;
        let mut by_keyword_span = None;
        let mut by_keyword_id = None;
        let mut zorder_columns: Vec<Span> = Vec::new();
        let mut zorder_columns_span = None;
        let mut zorder_l_paren_id = None;
        let mut zorder_r_paren_id = None;

        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Identifier { .. })
                && tok.lexeme(self.source).eq_ignore_ascii_case("ZORDER")
            {
                let t = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["ZORDER".to_string()])?;
                zorder_keyword_span = Some(t.span);
                zorder_keyword_id = Some(self.last_token_id());
                end = t.span.end;

                // BY keyword (required after ZORDER)
                if let Some(by_tok) = self.peek_non_trivia() {
                    if matches!(by_tok.kind, TokenKind::Keyword(Keyword::By)) {
                        let b = self
                            .advance()
                            .ok_or_eof(self.current_span(), vec!["BY".to_string()])?;
                        by_keyword_span = Some(b.span);
                        by_keyword_id = Some(self.last_token_id());
                        end = b.span.end;
                    }
                }

                // Parse parenthesized column list: (col1, col2, ...)
                if let Some(lp_tok) = self.peek_non_trivia() {
                    if matches!(lp_tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                        let lp = self
                            .advance()
                            .ok_or_eof(self.current_span(), vec!["(".to_string()])?;
                        zorder_l_paren_id = Some(self.last_token_id());
                        let cols_start = lp.span.start;
                        end = lp.span.end;

                        // Parse comma-separated column names
                        while let Some(peek) = self.peek_non_trivia() {
                            if matches!(peek.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                                break;
                            }
                            if matches!(peek.kind, TokenKind::Eof) {
                                break;
                            }

                            // Parse column name (possibly qualified)
                            let col_span = self.parse_qualified_name_span()?;
                            zorder_columns.push(col_span);
                            end = col_span.end;

                            // Skip comma if present
                            if let Some(comma_tok) = self.peek_non_trivia() {
                                if matches!(
                                    comma_tok.kind,
                                    TokenKind::Punctuation(Punctuation::Comma)
                                ) {
                                    let c = self
                                        .advance()
                                        .ok_or_eof(self.current_span(), vec![",".to_string()])?;
                                    end = c.span.end;
                                }
                            }
                        }

                        // Closing paren
                        if let Some(rparen) = self.peek_non_trivia() {
                            if matches!(rparen.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                                let rp = self
                                    .advance()
                                    .ok_or_eof(self.current_span(), vec![")".to_string()])?;
                                zorder_r_paren_id = Some(self.last_token_id());
                                end = rp.span.end;
                            }
                        }

                        zorder_columns_span = Some(Span {
                            start: cols_start,
                            end,
                        });
                    } else {
                        // ZORDER BY without parens: ZORDER BY col1, col2
                        while let Some(peek) = self.peek_non_trivia() {
                            if matches!(
                                peek.kind,
                                TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof
                            ) {
                                break;
                            }
                            // Stop if we see something clearly not a column name
                            if matches!(peek.kind, TokenKind::Keyword(_))
                                && !matches!(peek.kind, TokenKind::Keyword(Keyword::As))
                            {
                                // Keywords generally can be identifiers after dot,
                                // but if we're not after a dot, this is likely
                                // a clause boundary.
                                break;
                            }

                            let col_span = self.parse_qualified_name_span()?;
                            let col_start_for_span = if zorder_columns.is_empty() {
                                col_span.start
                            } else {
                                zorder_columns_span
                                    .map(|s: Span| s.start)
                                    .unwrap_or(col_span.start)
                            };
                            zorder_columns.push(col_span);
                            end = col_span.end;
                            zorder_columns_span = Some(Span {
                                start: col_start_for_span,
                                end,
                            });

                            // Skip comma if present
                            if let Some(comma_tok) = self.peek_non_trivia() {
                                if matches!(
                                    comma_tok.kind,
                                    TokenKind::Punctuation(Punctuation::Comma)
                                ) {
                                    let c = self
                                        .advance()
                                        .ok_or_eof(self.current_span(), vec![",".to_string()])?;
                                    end = c.span.end;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Build spans
        let stmt_span = Span { start, end };

        // Build CST node
        let syntax_node = SyntaxOptimizeStmt {
            optimize_keyword: optimize_keyword_id,
            table_name_span,
            full_keyword: full_keyword_id,
            where_keyword: where_keyword_id,
            zorder_keyword: zorder_keyword_id,
            by_keyword: by_keyword_id,
            zorder_l_paren: zorder_l_paren_id,
            zorder_r_paren: zorder_r_paren_id,
            stmt_span,
        };
        let syntax_id = self.syntax_arena.alloc_optimize_stmt(syntax_node);

        // Build AST node
        let ast = AstOptimize {
            node_id: self.id_gen.next(),
            span: stmt_span,
            syntax_id: Some(syntax_id),
            optimize_keyword_span,
            table_name_span,
            full_keyword_span,
            where_predicate,
            where_keyword_span,
            zorder_keyword_span,
            zorder_by_keyword_span: by_keyword_span,
            zorder_columns,
            zorder_columns_span,
        };
        Ok(AstStmt::Optimize(Box::new(ast)))
    }

    // -----------------------------------------------------------------------
    // DESCRIBE HISTORY table_name
    // -----------------------------------------------------------------------

    /// Parse Databricks DESCRIBE HISTORY statement.
    ///
    /// Token reference (from --debug-tokens):
    ///   DESCRIBE  → Keyword(Describe)
    ///   DESC      → Identifier (alias for DESCRIBE)
    ///   HISTORY   → Identifier (not a Keyword!)
    ///   table     → Identifier
    ///   .         → Punctuation(Dot)
    pub(crate) fn try_parse_describe_history_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("describe_history")?;
        let start_span = self.current_span();

        // 1. DESCRIBE / DESC keyword
        let describe_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["DESCRIBE".to_string()])?;
        let describe_keyword_id = self.last_token_id();
        let describe_keyword_span = describe_tok.span;
        let start = describe_tok.span.start;

        // 2. HISTORY keyword (Identifier in our lexer)
        let history_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["HISTORY".to_string()])?;
        let history_keyword_id = self.last_token_id();
        let history_keyword_span = history_tok.span;

        // 3. Table name (required, possibly qualified: catalog.schema.table)
        let table_name_span = self.parse_qualified_name_span()?;

        // 4. Optional `LIMIT <n>`.
        let limit_span = self
            .words_end(self.idx, &["LIMIT"])
            .and_then(|i| self.tokens.get(i))
            .filter(|t| {
                matches!(
                    t.kind,
                    TokenKind::Literal(crate::lexer::LiteralKind::Number)
                )
            })
            .map(|t| t.span);
        if limit_span.is_some() {
            self.idx += 2;
        }
        let end = limit_span.map_or(table_name_span.end, |limit| limit.end);

        // Build spans
        let stmt_span = Span { start, end };

        // Build CST node
        let syntax_node = SyntaxDescribeHistoryStmt {
            describe_keyword: describe_keyword_id,
            history_keyword: history_keyword_id,
            table_name_span,
            stmt_span,
        };
        let syntax_id = self.syntax_arena.alloc_describe_history_stmt(syntax_node);

        // Build AST node
        let ast = AstDescribeHistory {
            node_id: self.id_gen.next(),
            span: stmt_span,
            syntax_id: Some(syntax_id),
            describe_keyword_span,
            history_keyword_span,
            table_name_span,
            limit_span,
        };
        Ok(AstStmt::DescribeHistory(Box::new(ast)))
    }

    // -----------------------------------------------------------------------
    // RESTORE [TABLE] table_name [TO] {TIMESTAMP AS OF expr | VERSION AS OF int}
    // -----------------------------------------------------------------------

    /// Parse Databricks RESTORE statement.
    ///
    /// Token reference (from --debug-tokens):
    ///   RESTORE   → Identifier (not a Keyword!)
    ///   TABLE     → Keyword(Table) — optional
    ///   TO        → Keyword(To) — optional
    ///   TIMESTAMP → Identifier (not a Keyword!)
    ///   VERSION   → Identifier (not a Keyword!)
    ///   AS        → Keyword(As)
    ///   OF        → Keyword(Of)
    pub(crate) fn try_parse_restore_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("restore")?;
        let start_span = self.current_span();

        // 1. RESTORE keyword (Identifier in our lexer)
        let restore_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["RESTORE".to_string()])?;
        let restore_keyword_id = self.last_token_id();
        let restore_keyword_span = restore_tok.span;
        let start = restore_tok.span.start;

        // 2. Optional TABLE keyword
        let mut table_keyword_span = None;
        let mut table_keyword_id = None;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Table)) {
                let t = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["TABLE".to_string()])?;
                table_keyword_span = Some(t.span);
                table_keyword_id = Some(self.last_token_id());
            }
        }

        // 3. Table name (required, possibly qualified: catalog.schema.table)
        let table_name_span = self.parse_qualified_name_span()?;

        // 4. Optional TO keyword
        let mut to_keyword_span = None;
        let mut to_keyword_id = None;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::To)) {
                let t = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["TO".to_string()])?;
                to_keyword_span = Some(t.span);
                to_keyword_id = Some(self.last_token_id());
            }
        }

        // 5. Time travel clause: TIMESTAMP AS OF expr | VERSION AS OF int
        let tt_tok = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected TIMESTAMP or VERSION after RESTORE table".to_string(),
                },
            )
        })?;

        let tt_lexeme = tt_tok.lexeme(self.source).to_ascii_uppercase();
        let time_travel_kind = match tt_lexeme.as_str() {
            "TIMESTAMP" => RestoreTimeTravelKind::TimestampAsOf,
            "VERSION" => RestoreTimeTravelKind::VersionAsOf,
            _ => {
                return Err(ParseError::new(
                    tt_tok.span,
                    ParseErrorKind::InvalidStatement {
                        message: format!(
                            "Expected TIMESTAMP or VERSION, found '{}'",
                            tt_tok.lexeme(self.source)
                        ),
                    },
                ));
            }
        };

        // Consume TIMESTAMP/VERSION
        let tt_keyword_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["TIMESTAMP/VERSION".to_string()])?;
        let time_travel_keyword_id = self.last_token_id();
        let tt_keyword_span = tt_keyword_tok.span;
        let tt_start = tt_keyword_tok.span.start;

        // 6. AS keyword (required)
        let as_tok = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected AS after TIMESTAMP/VERSION".to_string(),
                },
            )
        })?;
        if !matches!(as_tok.kind, TokenKind::Keyword(Keyword::As)) {
            return Err(ParseError::new(
                as_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!("Expected AS, found '{}'", as_tok.lexeme(self.source)),
                },
            ));
        }
        let as_tok = self.advance().expect_invariant("AS checked above");
        let as_keyword_id = self.last_token_id();
        let as_keyword_span = as_tok.span;

        // 7. OF keyword (required)
        let of_tok = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected OF after AS".to_string(),
                },
            )
        })?;
        if !matches!(of_tok.kind, TokenKind::Keyword(Keyword::Of)) {
            return Err(ParseError::new(
                of_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!("Expected OF, found '{}'", of_tok.lexeme(self.source)),
                },
            ));
        }
        let of_tok = self.advance().expect_invariant("OF checked above");
        let of_keyword_id = self.last_token_id();
        let of_keyword_span = of_tok.span;

        // 8. Parse the value expression (timestamp expression or version number)
        let value_expr = self.parse_expr()?;
        let value_end = value_expr.span().end;

        let time_travel_span = Span {
            start: tt_start,
            end: value_end,
        };

        let time_travel = AstRestoreTimeTravel {
            kind: time_travel_kind,
            keyword_span: tt_keyword_span,
            as_keyword_span,
            of_keyword_span,
            value: Box::new(value_expr),
            span: time_travel_span,
        };

        // Build full statement span
        let stmt_span = Span {
            start,
            end: value_end,
        };

        // Build CST node
        let syntax_node = SyntaxRestoreStmt {
            restore_keyword: restore_keyword_id,
            table_keyword: table_keyword_id,
            table_name_span,
            to_keyword: to_keyword_id,
            time_travel_keyword: time_travel_keyword_id,
            as_keyword: as_keyword_id,
            of_keyword: of_keyword_id,
            stmt_span,
        };
        let syntax_id = self.syntax_arena.alloc_restore_stmt(syntax_node);

        // Build AST node
        let ast = AstRestore {
            node_id: self.id_gen.next(),
            span: stmt_span,
            syntax_id: Some(syntax_id),
            restore_keyword_span,
            table_keyword_span,
            table_name_span,
            to_keyword_span,
            time_travel,
        };
        Ok(AstStmt::Restore(Box::new(ast)))
    }

    // -----------------------------------------------------------------------
    // CACHE [LAZY] TABLE table_name [OPTIONS ('key' [=] 'val')] [[AS] query]
    // -----------------------------------------------------------------------

    /// Parse Databricks CACHE TABLE statement.
    ///
    /// Token reference (from --debug-tokens):
    ///   CACHE   → Identifier (not a Keyword!)
    ///   LAZY    → Identifier (not a Keyword!)
    ///   TABLE   → Keyword(Table)
    ///   OPTIONS → Identifier (not a Keyword!)
    ///   AS      → Keyword(As)
    ///   SELECT  → Keyword(Select) (the cached query)
    pub(crate) fn try_parse_cache_table_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("cache_table")?;
        let start_span = self.current_span();

        // 1. CACHE keyword (Identifier in our lexer)
        let cache_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["CACHE".to_string()])?;
        let cache_keyword_span = cache_tok.span;
        let start = cache_tok.span.start;

        // 2. Optional LAZY keyword (Identifier)
        let mut lazy_keyword_span = None;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Identifier { .. })
                && tok.lexeme(self.source).eq_ignore_ascii_case("LAZY")
            {
                let t = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["LAZY".to_string()])?;
                lazy_keyword_span = Some(t.span);
            }
        }

        // 3. TABLE keyword (required)
        let table_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["TABLE".to_string()])?;
        if !matches!(table_tok.kind, TokenKind::Keyword(Keyword::Table)) {
            return Err(ParseError::new(
                table_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected TABLE keyword after CACHE, found '{}'",
                        table_tok.lexeme(self.source)
                    ),
                },
            ));
        }
        let table_keyword_span = table_tok.span;

        // 4. Table name (required, possibly qualified: catalog.schema.table)
        let table_name_span = self.parse_qualified_name_span()?;
        let mut end = table_name_span.end;

        // 5. Optional OPTIONS clause: OPTIONS ('storageLevel' [=] 'value')
        let mut options_span = None;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Identifier { .. })
                && tok.lexeme(self.source).eq_ignore_ascii_case("OPTIONS")
            {
                let options_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["OPTIONS".to_string()])?;
                let options_start = options_tok.span.start;
                self.record_option_list_secrets(self.idx);

                // Expect LParen
                let lp_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["(".to_string()])?;
                if !matches!(lp_tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                    return Err(ParseError::new(
                        lp_tok.span,
                        ParseErrorKind::InvalidStatement {
                            message: "Expected '(' after OPTIONS".to_string(),
                        },
                    ));
                }

                // The options close before their statement ends.
                let close = self.closing_paren_or_err(self.idx - 1)?;
                self.idx = close + 1;
                end = self.tokens[close].span.end;

                options_span = Some(Span {
                    start: options_start,
                    end,
                });
            }
        }

        // 6. Optional AS keyword + query, or bare query (SELECT ...)
        let mut as_keyword_span = None;
        let mut query = None;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::As)) {
                let as_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["AS".to_string()])?;
                as_keyword_span = Some(as_tok.span);

                // Parse the query (SELECT, WITH, or parenthesized subquery)
                let q = self.try_parse_set_or_select_stmt()?;
                end = q.span().end;
                query = Some(Box::new(q));
            } else if matches!(
                tok.kind,
                TokenKind::Keyword(Keyword::Select)
                    | TokenKind::Keyword(Keyword::With)
                    | TokenKind::Punctuation(Punctuation::LParen)
            ) {
                // Bare query without AS
                let q = self.try_parse_set_or_select_stmt()?;
                end = q.span().end;
                query = Some(Box::new(q));
            }
        }

        let stmt_span = Span { start, end };

        let ast = AstCacheTable {
            node_id: self.id_gen.next(),
            span: stmt_span,
            cache_keyword_span,
            lazy_keyword_span,
            table_keyword_span,
            table_name_span,
            options_span,
            as_keyword_span,
            query,
        };
        Ok(AstStmt::CacheTable(Box::new(ast)))
    }

    // -----------------------------------------------------------------------
    // UNCACHE TABLE [IF EXISTS] table_name
    // -----------------------------------------------------------------------

    /// Parse Databricks UNCACHE TABLE statement.
    ///
    /// Token reference (from --debug-tokens):
    ///   UNCACHE → Identifier (not a Keyword!)
    ///   TABLE   → Keyword(Table)
    ///   IF      → Keyword(If)
    ///   EXISTS  → Keyword(Exists)
    pub(crate) fn try_parse_uncache_table_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("uncache_table")?;
        let start_span = self.current_span();

        // 1. UNCACHE keyword (Identifier in our lexer)
        let uncache_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["UNCACHE".to_string()])?;
        let uncache_keyword_span = uncache_tok.span;
        let start = uncache_tok.span.start;

        // 2. TABLE keyword (required)
        let table_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["TABLE".to_string()])?;
        if !matches!(table_tok.kind, TokenKind::Keyword(Keyword::Table)) {
            return Err(ParseError::new(
                table_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected TABLE keyword after UNCACHE, found '{}'",
                        table_tok.lexeme(self.source)
                    ),
                },
            ));
        }
        let table_keyword_span = table_tok.span;

        // 3. Optional IF EXISTS
        let mut if_exists = false;
        let mut if_exists_span = None;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::If)) {
                let if_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["IF".to_string()])?;
                let if_start = if_tok.span.start;

                // Expect EXISTS
                let exists_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["EXISTS".to_string()])?;
                if !matches!(exists_tok.kind, TokenKind::Keyword(Keyword::Exists)) {
                    return Err(ParseError::new(
                        exists_tok.span,
                        ParseErrorKind::InvalidStatement {
                            message: format!(
                                "Expected EXISTS after IF, found '{}'",
                                exists_tok.lexeme(self.source)
                            ),
                        },
                    ));
                }
                if_exists = true;
                if_exists_span = Some(Span {
                    start: if_start,
                    end: exists_tok.span.end,
                });
            }
        }

        // 4. Table name (required, possibly qualified: catalog.schema.table)
        let table_name_span = self.parse_qualified_name_span()?;
        let end = table_name_span.end;

        let stmt_span = Span { start, end };

        let ast = AstUncacheTable {
            node_id: self.id_gen.next(),
            span: stmt_span,
            uncache_keyword_span,
            table_keyword_span,
            if_exists,
            if_exists_span,
            table_name_span,
        };
        Ok(AstStmt::UncacheTable(Box::new(ast)))
    }

    // -----------------------------------------------------------------------
    // [MSCK] REPAIR TABLE table_identifier [{ADD|DROP|SYNC} PARTITIONS]
    // -----------------------------------------------------------------------

    /// Parse SparkSQL / Databricks REPAIR TABLE statement.
    ///
    /// Token reference (--debug-tokens --dialect databricks):
    ///   MSCK       → Identifier (not a Keyword!)
    ///   REPAIR     → Identifier (not a Keyword!)
    ///   TABLE      → Keyword(Table)
    ///   ADD        → Identifier (not a Keyword!)
    ///   DROP       → Keyword(Drop)
    ///   SYNC       → Identifier (not a Keyword!)
    ///   PARTITIONS → Identifier (not a Keyword!)
    pub(crate) fn try_parse_repair_table_stmt(&mut self) -> ParseResult<AstStmt> {
        self.try_parse_repair_table_stmt_impl(false)
    }

    /// Parse SparkSQL / Databricks MSCK REPAIR TABLE statement.
    pub(crate) fn try_parse_msck_repair_table_stmt(&mut self) -> ParseResult<AstStmt> {
        self.try_parse_repair_table_stmt_impl(true)
    }

    fn try_parse_repair_table_stmt_impl(&mut self, has_msck_prefix: bool) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("repair_table")?;
        let start_span = self.current_span();

        let mut start = start_span.start;

        let mut msck_keyword_span = None;

        if has_msck_prefix {
            let msck_tok = self
                .advance()
                .ok_or_eof(start_span, vec!["MSCK".to_string()])?;
            msck_keyword_span = Some(msck_tok.span);
            start = msck_tok.span.start;

            // Expect REPAIR next (Identifier)
            let repair_peek = self.peek_non_trivia().ok_or_else(|| {
                ParseError::new(
                    self.current_span(),
                    ParseErrorKind::InvalidStatement {
                        message: "Expected REPAIR after MSCK".to_string(),
                    },
                )
            })?;
            if !(matches!(repair_peek.kind, TokenKind::Identifier { .. })
                && repair_peek
                    .lexeme(self.source)
                    .eq_ignore_ascii_case("REPAIR"))
            {
                return Err(ParseError::new(
                    repair_peek.span,
                    ParseErrorKind::InvalidStatement {
                        message: "Expected REPAIR after MSCK".to_string(),
                    },
                ));
            }
        }

        // REPAIR keyword (Identifier)
        let repair_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["REPAIR".to_string()])?;
        let repair_keyword_span = repair_tok.span;
        if !has_msck_prefix {
            start = repair_tok.span.start;
        }

        // TABLE keyword (required)
        let table_peek = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected TABLE after REPAIR".to_string(),
                },
            )
        })?;
        if !matches!(table_peek.kind, TokenKind::Keyword(Keyword::Table)) {
            return Err(ParseError::new(
                table_peek.span,
                ParseErrorKind::InvalidStatement {
                    message: "Expected TABLE after REPAIR".to_string(),
                },
            ));
        }
        let table_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["TABLE".to_string()])?;
        let table_keyword_span = table_tok.span;

        // table_identifier (1/2/3-part)
        let table_name_span = self.parse_qualified_name_span()?;
        let mut end = table_name_span.end;

        // Optional: {ADD|DROP|SYNC} PARTITIONS
        let mut partitions_mode = None;
        let mut partitions_mode_span = None;
        let mut partitions_keyword_span = None;

        // Databricks: SYNC METADATA
        if let Some(past) = self.words_end(self.idx, &["SYNC", "METADATA"]) {
            partitions_mode = Some(RepairPartitionsMode::SyncMetadata);
            partitions_mode_span = Some(Span {
                start: self.tokens[self.idx].span.start,
                end: self.tokens[past - 1].span.end,
            });
            end = self.tokens[past - 1].span.end;
            self.idx = past;
        }

        if let Some(tok) = self.peek_non_trivia().filter(|_| partitions_mode.is_none()) {
            // If we see a semicolon or EOF, there is no suffix
            if !matches!(
                tok.kind,
                TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof
            ) {
                let is_add = matches!(tok.kind, TokenKind::Identifier { .. })
                    && tok.lexeme(self.source).eq_ignore_ascii_case("ADD");
                let is_sync = matches!(tok.kind, TokenKind::Identifier { .. })
                    && tok.lexeme(self.source).eq_ignore_ascii_case("SYNC");
                let is_drop = matches!(tok.kind, TokenKind::Keyword(Keyword::Drop))
                    || tok.lexeme(self.source).eq_ignore_ascii_case("DROP");

                if is_add || is_drop || is_sync {
                    let action_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec!["ADD/DROP/SYNC".to_string()])?;
                    partitions_mode_span = Some(action_tok.span);

                    partitions_mode = Some(if is_add {
                        RepairPartitionsMode::Add
                    } else if is_sync {
                        RepairPartitionsMode::Sync
                    } else {
                        RepairPartitionsMode::Drop
                    });

                    // Expect PARTITIONS next
                    let part_peek = self.peek_non_trivia().ok_or_else(|| {
                        ParseError::new(
                            self.current_span(),
                            ParseErrorKind::InvalidStatement {
                                message: "Expected PARTITIONS after ADD/DROP/SYNC".to_string(),
                            },
                        )
                    })?;
                    if !(matches!(part_peek.kind, TokenKind::Identifier { .. })
                        && part_peek
                            .lexeme(self.source)
                            .eq_ignore_ascii_case("PARTITIONS"))
                    {
                        return Err(ParseError::new(
                            part_peek.span,
                            ParseErrorKind::InvalidStatement {
                                message: "Expected PARTITIONS after ADD/DROP/SYNC".to_string(),
                            },
                        ));
                    }
                    let part_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec!["PARTITIONS".to_string()])?;
                    partitions_keyword_span = Some(part_tok.span);
                    end = part_tok.span.end;
                }
            }
        }

        let stmt_span = Span { start, end };

        let ast = AstRepairTable {
            node_id: self.id_gen.next(),
            span: stmt_span,
            msck_keyword_span,
            repair_keyword_span,
            table_keyword_span,
            table_name_span,
            partitions_mode,
            partitions_mode_span,
            partitions_keyword_span,
        };
        Ok(AstStmt::RepairTable(Box::new(ast)))
    }

    /// Whether a Databricks command this reader reads whole starts at `i`
    /// ([`Self::try_parse_dbx_command`]).
    pub(crate) fn dbx_command_at(&self, i: usize) -> bool {
        self.any_words_end(
            i,
            &[
                &["SET", "TAG", "ON"],
                &["UNSET", "TAG", "ON"],
                &["CREATE", "WIDGET"],
                &["REMOVE", "WIDGET"],
                &["CACHE", "SELECT"],
                &["CLEAR", "CACHE"],
                &["INSERT", "OVERWRITE", "DIRECTORY"],
                &["INSERT", "OVERWRITE", "LOCAL", "DIRECTORY"],
                &["CONVERT", "TO", "DELTA"],
                &["REORG", "TABLE"],
                &["SYNC", "TABLE"],
                &["SYNC", "SCHEMA"],
                &["ADD", "JAR"],
                &["ADD", "JARS"],
                &["ADD", "FILE"],
                &["ADD", "FILES"],
                &["ADD", "ARCHIVE"],
                &["ADD", "ARCHIVES"],
                &["CREATE", "RECIPIENT"],
                &["ALTER", "RECIPIENT"],
                &["ALTER", "PROVIDER"],
                &["CREATE", "BLOOMFILTER", "INDEX"],
                &["DROP", "BLOOMFILTER", "INDEX"],
                &["LIST", "JAR"],
                &["LIST", "JARS"],
                &["LIST", "FILE"],
                &["LIST", "FILES"],
                &["LIST", "ARCHIVE"],
                &["LIST", "ARCHIVES"],
            ],
        )
        .is_some()
            || self.abac_policy_head(i).is_some()
            || self
                .any_words_end(i, &[&["LOAD", "DATA", "INPATH"], &["LOAD", "DATA", "LOCAL", "INPATH"]])
                .is_some()
            || self.words_end(i, &["FSCK", "REPAIR", "TABLE"]).is_some()
            // MySQL's `ANALYZE TABLE t` computes nothing it names; Databricks'
            // form says what it computes.
            || (self.any_words_end(i, &[&["ANALYZE", "TABLE"], &["ANALYZE", "TABLES"]]).is_some()
                && self.word_in_statement(i, "COMPUTE"))
            || (self.words_end(i, &["MSCK", "REPAIR"]).is_some()
                && self.word_in_statement(i, "PRIVILEGES"))
            || (self.word_at(i, "GENERATE")
                && self.is_word_at(i + 1)
                && self.words_end(i + 2, &["FOR", "TABLE"]).is_some())
    }

    /// A Databricks `CREATE [OR REPLACE] POLICY <name> ON <securable>` or
    /// `DROP POLICY <name> ON <securable>` at `i`: the index of the policy's
    /// name and what the head does. PostgreSQL's `… POLICY <name> ON
    /// <table>` names no securable keyword and is not one.
    pub(crate) fn abac_policy_head(&self, i: usize) -> Option<(usize, AbacPolicyHead)> {
        let (name_at, create) = match self.words_end(i, &["CREATE"]) {
            Some(after_create) => {
                let or_replace = self
                    .or_clause_at(after_create)
                    .filter(|(_, word)| *word == AstOrWord::Replace);
                let at = or_replace.map_or(after_create, |(past, _)| past);
                let or_clause = or_replace.and_then(|(past, word)| {
                    Some(AstOrClause {
                        word,
                        span: Span {
                            start: self.tokens.get(after_create)?.span.start,
                            end: self.tokens.get(past.checked_sub(1)?)?.span.end,
                        },
                    })
                });
                (
                    self.words_end(at, &["POLICY"])?,
                    AbacPolicyHead::Create { or_clause },
                )
            }
            None => (
                self.words_end(i, &["DROP", "POLICY"])?,
                AbacPolicyHead::Drop,
            ),
        };
        if !self.is_word_at(name_at) || !self.word_at(name_at + 1, "ON") {
            return None;
        }
        let (past, kind) = self.abac_securable_at(name_at + 2)?;
        let named = kind == crate::ast::AstAbacSecurableKind::Metastore
            || (self.is_word_at(past)
                && !["USING", "AS", "FOR", "TO", "WITH"]
                    .iter()
                    .any(|word| self.word_at(past, word)));
        named.then_some((name_at, create))
    }

    /// The securable keywords of a Databricks policy at `i`: the index past
    /// them and the kind they name.
    fn abac_securable_at(&self, i: usize) -> Option<(usize, crate::ast::AstAbacSecurableKind)> {
        let (kind, past) = self.object_kind_at(i)?;
        crate::ast::AstAbacSecurableKind::try_from(&kind)
            .ok()
            .map(|securable| (past, securable))
    }

    /// A Databricks command read whole ([`crate::ast::AstDbxCommandKind`]).
    pub(crate) fn try_parse_dbx_command(&mut self) -> ParseResult<AstStmt> {
        use crate::ast::{AstDbxCommand, AstDbxCommandKind, AstTagSecurable};
        let _depth = self.track_depth("dbx_command")?;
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
        let name_at = |p: &mut Self, at: usize| -> ParseResult<(usize, AstObjectRef)> {
            let node_id = p.id_gen.next();
            p.object_ref_at(at, node_id)
                .ok_or_else(|| malformed(p, "expected an object name"))
        };
        // Each command reads its words in order: `read_to` is the index past
        // the last token it read. Text it did not read, between two parts it
        // read or after them, is the command's unread text.
        let mut unread: Vec<crate::ast::UnreadText> = Vec::new();
        let (kind, read_to) = if let Some(at) = self
            .words_end(first, &["SET", "TAG", "ON"])
            .or_else(|| self.words_end(first, &["UNSET", "TAG", "ON"]))
        {
            let unset = self.word_at(first, "UNSET");
            let (name_first, securable) = self
                .object_kind_at(at)
                .and_then(|(kind, next)| {
                    AstTagSecurable::try_from(&kind)
                        .ok()
                        .map(|securable| (next, securable))
                })
                .ok_or_else(|| malformed(self, "expected the kind of object a tag is on"))?;
            let (key_at, mut object) = name_at(self, name_first)?;
            let mut column = None;
            if securable == AstTagSecurable::Column {
                // `<relation>.<column>`: the last part is the column.
                if key_at >= name_first + 3 {
                    column = Some(self.tokens[key_at - 1].span);
                    let node_id = self.id_gen.next();
                    object = self.object_ref_of_range(name_first, key_at - 2, node_id);
                }
            }
            let key = self
                .tokens
                .get(key_at)
                .filter(|_| key_at < end_idx)
                .map(|t| t.span)
                .ok_or_else(|| malformed(self, "expected a tag key"))?;
            let value = self
                .tokens
                .get(key_at + 1)
                .filter(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Eq)))
                .and_then(|_| self.tokens.get(key_at + 2))
                .filter(|_| key_at + 2 < end_idx)
                .map(|t| t.span);
            let read_to = if value.is_some() {
                key_at + 3
            } else {
                key_at + 1
            };
            (
                AstDbxCommandKind::Tag {
                    unset,
                    securable,
                    object,
                    column,
                    key,
                    value,
                },
                read_to,
            )
        } else if let Some(at) = self.words_end(first, &["CREATE", "WIDGET"]) {
            // `<type> <name>`
            let name = self
                .tokens
                .get(at + 1)
                .filter(|_| self.is_word_at(at) && at + 1 < end_idx)
                .map(|t| t.span)
                .ok_or_else(|| malformed(self, "expected a widget type and name"))?;
            let mut next = at + 2;
            let default = self.words_end(next, &["DEFAULT"]).and_then(|v| {
                self.tokens.get(v).filter(|_| v < end_idx).map(|t| {
                    next = v + 1;
                    t.span
                })
            });
            let (choices, read_to) = match self.words_end(next, &["CHOICES"]) {
                Some(query_at) => {
                    self.idx = query_at;
                    let query = self.try_parse_set_or_select_stmt()?;
                    (Some(Box::new(query)), self.idx)
                }
                None => (None, next),
            };
            (
                AstDbxCommandKind::CreateWidget {
                    name,
                    default,
                    choices,
                },
                read_to,
            )
        } else if let Some(at) = self.words_end(first, &["REMOVE", "WIDGET"]) {
            let name = self
                .tokens
                .get(at)
                .filter(|_| at < end_idx)
                .map(|t| t.span)
                .ok_or_else(|| malformed(self, "expected a widget name"))?;
            (AstDbxCommandKind::RemoveWidget { name }, at + 1)
        } else if let Some(at) = self.words_end(first, &["CACHE"]) {
            self.idx = at;
            let query = self.try_parse_set_or_select_stmt()?;
            (
                AstDbxCommandKind::CacheSelect {
                    query: Box::new(query),
                },
                self.idx,
            )
        } else if let Some(past) = self.words_end(first, &["CLEAR", "CACHE"]) {
            (AstDbxCommandKind::ClearCache, past)
        } else if let Some(mut at) = self.words_end(first, &["INSERT", "OVERWRITE"]) {
            let local = self.word_at(at, "LOCAL");
            if local {
                at += 1;
            }
            at = self
                .words_end(at, &["DIRECTORY"])
                .ok_or_else(|| malformed(self, "expected DIRECTORY"))?;
            let path = self
                .tokens
                .get(at)
                .filter(|t| at < end_idx && t.kind.is_string_literal())
                .map(|t| t.span);
            if path.is_some() {
                at += 1;
            }
            // `USING <format> [OPTIONS (…)]` or Hive's `STORED AS <format>`;
            // Hive's `ROW FORMAT …` is not read.
            let mut format = None;
            if self.word_at(at, "USING") && at + 1 < end_idx {
                format = Some(self.tokens[at + 1].span);
                at += 2;
            } else if let Some(word) = self
                .words_end(at, &["STORED", "AS"])
                .filter(|word| *word < end_idx)
            {
                format = Some(self.tokens[word].span);
                at = word + 1;
            }
            let mut options = Vec::new();
            if let Some(open) = self.words_end(at, &["OPTIONS"]) {
                self.record_property_list_secrets(open);
                if let Some(past) = self.parens_end(open) {
                    options = self.property_list_entries(open);
                    at = past;
                }
            }
            let rows_at = (at..end_idx).find(|i| {
                crate::parser::set_operations::query_starts_at(self, *i)
                    || self.word_at(*i, "VALUES")
            });
            let Some(rows_at) = rows_at else {
                return Err(malformed(self, "expected the rows a directory is written"));
            };
            unread.extend(self.unread_between(at, rows_at));
            self.idx = rows_at;
            let source = if self
                .peek()
                .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Values)))
            {
                self.try_parse_values_query_stmt()?
            } else {
                self.try_parse_set_or_select_stmt()?
            };
            (
                AstDbxCommandKind::InsertDirectory {
                    local,
                    path,
                    format,
                    options,
                    source: Some(Box::new(source)),
                },
                self.idx,
            )
        } else if let Some(at) = self.words_end(first, &["CONVERT", "TO", "DELTA"]) {
            let (mut read_to, table) = name_at(self, at)?;
            let no_statistics = match self.words_end(read_to, &["NO", "STATISTICS"]) {
                Some(past) => {
                    read_to = past;
                    true
                }
                None => false,
            };
            let mut partition_columns = Vec::new();
            if let Some(open) = self.words_end(read_to, &["PARTITIONED", "BY"]) {
                if let Some((columns, past)) = self.dbx_column_definitions(open, end_idx) {
                    partition_columns = columns;
                    read_to = past;
                }
            }
            (
                AstDbxCommandKind::ConvertToDelta {
                    table,
                    no_statistics,
                    partition_columns,
                },
                read_to,
            )
        } else if let Some(at) = self.words_end(first, &["REORG", "TABLE"]) {
            use crate::ast::AstReorgApply as A;
            let (mut read_to, table) = name_at(self, at)?;
            let mut predicate = None;
            if self.word_at(read_to, "WHERE") {
                self.idx = read_to + 1;
                if let Ok(expr) = self.parse_expr() {
                    read_to = self.idx;
                    predicate = Some(Box::new(expr));
                }
            }
            let listed = |p: &mut Self, open: usize| {
                p.parens_end(open)
                    .map(|past| (p.property_list_entries(open), past))
            };
            let apply = if let Some(past) = self.words_end(read_to, &["APPLY", "(", "PURGE", ")"]) {
                read_to = past;
                Some(A::Purge)
            } else if let Some(past) = self.words_end(read_to, &["APPLY", "(", "CHECKPOINT", ")"]) {
                read_to = past;
                Some(A::Checkpoint)
            } else if let Some((properties, past)) = self
                .words_end(read_to, &["APPLY", "(", "UPGRADE", "UNIFORM"])
                .and_then(|open| listed(self, open))
            {
                let close = self.words_end(past, &[")"]);
                read_to = close.unwrap_or(past);
                close.map(|_| A::UpgradeUniform { properties })
            } else if let Some((properties, past)) = self
                .words_end(read_to, &["APPLY", "(", "SET", "PARQUET"])
                .and_then(|open| listed(self, open))
            {
                let close = self.words_end(past, &[")"]);
                read_to = close.unwrap_or(past);
                close.map(|_| A::SetParquet { properties })
            } else {
                None
            };
            (
                AstDbxCommandKind::Reorg {
                    table,
                    predicate,
                    apply,
                },
                read_to,
            )
        } else if let Some(at) = self
            .words_end(first, &["SYNC", "TABLE"])
            .or_else(|| self.words_end(first, &["SYNC", "SCHEMA"]))
        {
            let schema = self.word_at(first + 1, "SCHEMA");
            let (mut read_to, target) = name_at(self, at)?;
            let as_external = match self.words_end(read_to, &["AS", "EXTERNAL"]) {
                Some(past) => {
                    read_to = past;
                    true
                }
                None => false,
            };
            let source = match self.words_end(read_to, &["FROM"]) {
                Some(from) => {
                    let (after, source) = name_at(self, from)?;
                    read_to = after;
                    Some(source)
                }
                None => None,
            };
            let owner = match self
                .words_end(read_to, &["SET", "OWNER"])
                .and_then(|at| self.principal_span_at(at))
            {
                Some((past, principal)) if past <= end_idx => {
                    read_to = past;
                    Some(principal)
                }
                Some(_) | None => None,
            };
            let dry_run = match self.words_end(read_to, &["DRY", "RUN"]) {
                Some(past) => {
                    read_to = past;
                    true
                }
                None => false,
            };
            (
                AstDbxCommandKind::Sync {
                    schema,
                    target,
                    as_external,
                    source,
                    owner,
                    dry_run,
                },
                read_to,
            )
        } else if let Some(at) = self.words_end(first, &["ANALYZE", "TABLES"]) {
            let mut read_to = at;
            let schema = match self.any_words_end(at, &[&["IN"], &["FROM"]]) {
                Some(schema_at) => {
                    let (after, schema) = name_at(self, schema_at)?;
                    read_to = after;
                    Some(schema)
                }
                None => None,
            };
            let (compute, past) = self.dbx_analyze_compute(read_to, end_idx);
            (
                AstDbxCommandKind::Analyze {
                    table: None,
                    schema,
                    partition: Vec::new(),
                    compute,
                },
                past,
            )
        } else if let Some(at) = self.words_end(first, &["ANALYZE", "TABLE"]) {
            let (mut read_to, table) = name_at(self, at)?;
            let mut partition = Vec::new();
            if let Some(open) = self.words_end(read_to, &["PARTITION"]) {
                if let Some(past) = self.parens_end(open) {
                    partition = self.property_list_entries(open);
                    read_to = past;
                }
            }
            let (compute, past) = self.dbx_analyze_compute(read_to, end_idx);
            (
                AstDbxCommandKind::Analyze {
                    table: Some(table),
                    schema: None,
                    partition,
                    compute,
                },
                past,
            )
        } else if let Some(at) = self.words_end(first, &["FSCK", "REPAIR", "TABLE"]) {
            use crate::ast::AstFsckMode as M;
            let (mut read_to, table) = name_at(self, at)?;
            let mode = if let Some(past) = self.words_end(read_to, &["METADATA", "ONLY"]) {
                read_to = past;
                Some(M::MetadataOnly)
            } else if let Some(past) = self.words_end(read_to, &["VERIFY", "ALL", "FILES"]) {
                read_to = past;
                Some(M::VerifyAllFiles)
            } else if let Some(from) =
                self.words_end(read_to, &["VERIFY", "FILES", "MODIFIED", "BETWEEN"])
            {
                // `<start> AND <end>`, each the tokens written there.
                let and = (from..end_idx).find(|&i| self.word_at(i, "AND"));
                match and {
                    Some(and) if and > from && and + 1 < end_idx => {
                        let stop = (and + 1..end_idx)
                            .find(|&i| self.words_end(i, &["DRY", "RUN"]).is_some())
                            .unwrap_or(end_idx);
                        read_to = stop;
                        let text = |p: &Self, from: usize, to: usize| Span {
                            start: p.tokens[from].span.start,
                            end: p.tokens[to - 1].span.end,
                        };
                        Some(M::VerifyFilesModifiedBetween {
                            start: text(self, from, and),
                            end: text(self, and + 1, stop),
                        })
                    }
                    Some(_) | None => None,
                }
            } else {
                None
            };
            let dry_run = match self.words_end(read_to, &["DRY", "RUN"]) {
                Some(past) => {
                    read_to = past;
                    true
                }
                None => false,
            };
            (
                AstDbxCommandKind::FsckRepair {
                    table,
                    mode,
                    dry_run,
                },
                read_to,
            )
        } else if let Some(at) = self.words_end(first, &["MSCK", "REPAIR"]) {
            let (object, mut read_to) =
                match self.any_words_end(at, &[&["TABLE"], &["SCHEMA"], &["DATABASE"]]) {
                    Some(name_first) => {
                        let (after, object) = name_at(self, name_first)?;
                        (Some(object), after)
                    }
                    None => match self.words_end(at, &["ANONYMOUS", "FUNCTION"]) {
                        Some(past) => (None, past),
                        None => {
                            return Err(malformed(
                                self,
                                "expected TABLE, SCHEMA or ANONYMOUS FUNCTION",
                            ))
                        }
                    },
                };
            if let Some(past) = self.words_end(read_to, &["PRIVILEGES"]) {
                read_to = past;
            }
            (AstDbxCommandKind::RepairPrivileges { object }, read_to)
        } else if let Some(mut at) = self.words_end(first, &["LOAD", "DATA"]) {
            let local = self.word_at(at, "LOCAL");
            if local {
                at += 1;
            }
            at = self
                .words_end(at, &["INPATH"])
                .ok_or_else(|| malformed(self, "expected INPATH"))?;
            let path = self
                .tokens
                .get(at)
                .filter(|t| at < end_idx && t.kind.is_string_literal())
                .map(|t| t.span)
                .ok_or_else(|| malformed(self, "expected the path to load"))?;
            at += 1;
            let overwrite = self.word_at(at, "OVERWRITE");
            if overwrite {
                at += 1;
            }
            let table_at = self
                .words_end(at, &["INTO", "TABLE"])
                .ok_or_else(|| malformed(self, "expected INTO TABLE"))?;
            let (mut read_to, table) = name_at(self, table_at)?;
            let mut partition = Vec::new();
            if let Some(open) = self.words_end(read_to, &["PARTITION"]) {
                if let Some(past) = self.parens_end(open) {
                    partition = self.property_list_entries(open);
                    read_to = past;
                }
            }
            (
                AstDbxCommandKind::LoadData {
                    local,
                    path,
                    overwrite,
                    table,
                    partition,
                },
                read_to,
            )
        } else if let Some((name_index, head)) = self.abac_policy_head(first) {
            use crate::ast::{AstAbacSecurable, AstAbacSecurableKind};
            let name = self.tokens[name_index].span;
            let (past, securable) = self
                .abac_securable_at(name_index + 2)
                .ok_or_else(|| malformed(self, "expected the securable a policy is on"))?;
            let (at, securable_name) = if securable == AstAbacSecurableKind::Metastore {
                (past, None)
            } else {
                let (after, named) = name_at(self, past)?;
                (after, Some(named))
            };
            let on = AstAbacSecurable {
                kind: securable,
                name: securable_name,
            };
            match head {
                AbacPolicyHead::Drop => (AstDbxCommandKind::DropPolicy { name, on }, at),
                AbacPolicyHead::Create { or_clause } => {
                    let (policy, read_to) =
                        self.dbx_create_policy(at, end_idx, or_clause, name, on)?;
                    (AstDbxCommandKind::CreatePolicy(Box::new(policy)), read_to)
                }
            }
        } else if self.word_at(first, "ADD") || self.word_at(first, "LIST") {
            use crate::ast::AstResourceKind as R;
            let list = self.word_at(first, "LIST");
            const KINDS: &[(&str, R)] = &[
                ("JAR", R::Jar),
                ("JARS", R::Jar),
                ("FILE", R::File),
                ("FILES", R::File),
                ("ARCHIVE", R::Archive),
                ("ARCHIVES", R::Archive),
            ];
            let kind = KINDS
                .iter()
                .find_map(|(word, kind)| self.word_at(first + 1, word).then_some(*kind))
                .ok_or_else(|| malformed(self, "expected JAR, FILE or ARCHIVE"))?;
            // A path is a string, or the tokens written against one another
            // (`/tmp/test.jar`).
            let mut paths: Vec<Span> = Vec::new();
            let mut previous_end: Option<u32> = None;
            for tok in &self.tokens[first + 2..end_idx] {
                let quoted = tok.kind.is_string_literal();
                match paths.last_mut() {
                    Some(last) if !quoted && previous_end == Some(tok.span.start) => {
                        last.end = tok.span.end
                    }
                    Some(_) | None => paths.push(tok.span),
                }
                previous_end = (!quoted).then_some(tok.span.end);
            }
            if list {
                // `LIST JAR [<path> …]`: what the session holds, or of it
                // those at the paths written.
                (AstDbxCommandKind::ListResources { kind, paths }, end_idx)
            } else if paths.is_empty() {
                return Err(malformed(self, "expected a path to add"));
            } else {
                (AstDbxCommandKind::AddResource { kind, paths }, end_idx)
            }
        } else if let Some(mut at) = self.words_end(first, &["CREATE", "RECIPIENT"]) {
            let if_not_exists = match self.words_end(at, &["IF", "NOT", "EXISTS"]) {
                Some(past) => {
                    at = past;
                    true
                }
                None => false,
            };
            let (mut read_to, name) = name_at(self, at)?;
            let string_at = |p: &Self, i: usize| {
                p.tokens
                    .get(i)
                    .filter(|t| i < end_idx && t.kind.is_string_literal())
            };
            let using_id = self
                .words_end(read_to, &["USING", "ID"])
                .and_then(|value| string_at(self, value).map(|t| (value, t.span)))
                .map(|(value, span)| {
                    read_to = value + 1;
                    span
                });
            let comment = self
                .words_end(read_to, &["COMMENT"])
                .and_then(|value| string_at(self, value).map(|t| (value, t.span)))
                .map(|(value, span)| {
                    read_to = value + 1;
                    span
                });
            let mut properties = Vec::new();
            if let Some(open) = self.words_end(read_to, &["PROPERTIES"]) {
                self.record_property_list_secrets(open);
                if let Some(past) = self.parens_end(open) {
                    properties = self.property_list_entries(open);
                    read_to = past;
                }
            }
            (
                AstDbxCommandKind::CreateRecipient {
                    name,
                    if_not_exists,
                    using_id,
                    comment,
                    properties,
                },
                read_to,
            )
        } else if let Some(at) = self.words_end(first, &["ALTER", "RECIPIENT"]) {
            use crate::ast::AstAlterRecipientAction as A;
            let (mut read_to, name) = name_at(self, at)?;
            let action = if let Some(to) = self.words_end(read_to, &["RENAME", "TO"]) {
                let (after, renamed) = name_at(self, to)?;
                read_to = after;
                Some(A::RenameTo(renamed))
            } else if let Some((past, principal)) = self
                .words_end(read_to, &["SET", "OWNER", "TO"])
                .or_else(|| self.words_end(read_to, &["OWNER", "TO"]))
                .and_then(|at| self.principal_span_at(at))
                .filter(|(past, _)| *past <= end_idx)
            {
                read_to = past;
                Some(A::OwnerTo { principal })
            } else if let Some(open) = self.words_end(read_to, &["SET", "PROPERTIES"]) {
                self.record_property_list_secrets(open);
                self.parens_end(open).map(|past| {
                    read_to = past;
                    A::SetProperties(self.property_list_entries(open))
                })
            } else if let Some(open) = self.words_end(read_to, &["UNSET", "PROPERTIES"]) {
                self.parens_end(open).map(|past| {
                    read_to = past;
                    A::UnsetProperties(
                        self.property_list_entries(open)
                            .into_iter()
                            .map(|entry| entry.key_span)
                            .collect(),
                    )
                })
            } else {
                None
            };
            (AstDbxCommandKind::AlterRecipient { name, action }, read_to)
        } else if let Some(at) = self.words_end(first, &["ALTER", "PROVIDER"]) {
            use crate::ast::AstAlterProviderAction as A;
            let (mut read_to, name) = name_at(self, at)?;
            let action = if let Some(to) = self.words_end(read_to, &["RENAME", "TO"]) {
                let (after, renamed) = name_at(self, to)?;
                read_to = after;
                Some(A::RenameTo(renamed))
            } else if let Some((past, principal)) = self
                .words_end(read_to, &["SET", "OWNER", "TO"])
                .or_else(|| self.words_end(read_to, &["OWNER", "TO"]))
                .and_then(|at| self.principal_span_at(at))
                .filter(|(past, _)| *past <= end_idx)
            {
                read_to = past;
                Some(A::OwnerTo { principal })
            } else {
                None
            };
            (AstDbxCommandKind::AlterProvider { name, action }, read_to)
        } else if let Some(at) = self.words_end(first, &["CREATE", "BLOOMFILTER", "INDEX", "ON"]) {
            let at = self.words_end(at, &["TABLE"]).unwrap_or(at);
            let (mut read_to, table) = name_at(self, at)?;
            let mut columns = Vec::new();
            if let Some(open) = self.words_end(read_to, &["FOR", "COLUMNS"]) {
                if let Some((listed, past)) = self.bloom_filter_columns(open, end_idx) {
                    columns = listed;
                    read_to = past;
                }
            }
            let mut options = Vec::new();
            if let Some(open) = self.words_end(read_to, &["OPTIONS"]) {
                if let Some(past) = self.parens_end(open).filter(|past| *past <= end_idx) {
                    options = self.property_list_entries(open);
                    read_to = past;
                }
            }
            (
                AstDbxCommandKind::CreateBloomFilterIndex {
                    table,
                    columns,
                    options,
                },
                read_to,
            )
        } else if let Some(at) = self.words_end(first, &["DROP", "BLOOMFILTER", "INDEX", "ON"]) {
            let at = self.words_end(at, &["TABLE"]).unwrap_or(at);
            let (mut read_to, table) = name_at(self, at)?;
            let mut columns = Vec::new();
            if let Some(open) = self.words_end(read_to, &["FOR", "COLUMNS"]) {
                if let Some((listed, past)) = self.bloom_filter_columns(open, end_idx) {
                    columns = listed;
                    read_to = past;
                }
            }
            (
                AstDbxCommandKind::DropBloomFilterIndex { table, columns },
                read_to,
            )
        } else if let Some(at) = self.words_end(first + 2, &["FOR", "TABLE"]) {
            let mode = self.tokens[first + 1].span;
            let (read_to, table) = name_at(self, at)?;
            (AstDbxCommandKind::Generate { mode, table }, read_to)
        } else {
            return Err(malformed(self, "expected a Databricks command"));
        };
        // A query the command holds may read past its zero-width end at the
        // end of the input.
        unread.extend(self.unread_between(read_to.min(end_idx), end_idx));
        let end = self.tokens[first..end_idx]
            .iter()
            .rev()
            .find(|t| !matches!(t.kind, TokenKind::Eof))
            .map_or(self.tokens[first].span.end, |t| t.span.end);
        self.idx = end_idx;
        Ok(AstStmt::DbxCommand(Box::new(AstDbxCommand {
            node_id: self.id_gen.next(),
            span: Span { start, end },
            kind,
            unread,
        })))
    }

    /// The body of a Databricks `CREATE POLICY` after its securable, from
    /// `at`, read in the order written: the policy, and the index past what
    /// was read.
    fn dbx_create_policy(
        &mut self,
        at: usize,
        end_idx: usize,
        or_clause: Option<AstOrClause>,
        name: Span,
        on: crate::ast::AstAbacSecurable,
    ) -> ParseResult<(crate::ast::AstAbacPolicy, usize)> {
        use crate::ast::AstAbacPolicyKind as K;
        use crate::parser::grant::{parse_grantee_list, parse_privilege_list};
        self.idx = at;
        let string_at = |p: &Self, i: usize| i < end_idx && p.tokens[i].kind.is_string_literal();
        let mut comment = None;
        if self.word_at(self.idx, "COMMENT") && string_at(self, self.idx + 1) {
            comment = Some(self.tokens[self.idx + 1].span);
            self.idx += 2;
        }
        // A row filter or column mask names its function first; a grant
        // policy names its principals first.
        let function = if let Some(next) = self.words_end(self.idx, &["ROW", "FILTER"]) {
            self.idx = next;
            Some((true, self.parse_required_object_ref()?))
        } else if let Some(next) = self.words_end(self.idx, &["COLUMN", "MASK"]) {
            self.idx = next;
            Some((false, self.parse_required_object_ref()?))
        } else {
            None
        };
        let mut principals = Vec::new();
        if self.word_at(self.idx, "TO") {
            self.advance();
            principals = parse_grantee_list(self)?;
        }
        let mut except = Vec::new();
        if self.word_at(self.idx, "EXCEPT") {
            self.advance();
            except = parse_grantee_list(self)?;
        }
        let mut kind = match function {
            Some((true, function)) => K::RowFilter { function },
            Some((false, function)) => K::ColumnMask {
                function,
                column: None,
            },
            None if self.word_at(self.idx, "GRANT") => {
                self.advance();
                K::Grant {
                    privileges: parse_privilege_list(self)?,
                }
            }
            None => {
                return Err(ParseError::new(
                    self.current_span(),
                    ParseErrorKind::InvalidStatement {
                        message: "expected ROW FILTER, COLUMN MASK or GRANT in a policy"
                            .to_string(),
                    },
                ))
            }
        };
        // `FOR <kind>`: its words (`TABLES`, `MODEL SERVICES`) up to the
        // clause after them.
        let mut for_kind = None;
        if self.word_at(self.idx, "FOR") {
            let first = self.idx + 1;
            let mut past = first;
            while past < end_idx
                && self.is_word_at(past)
                && !["WHEN", "MATCH", "ON", "USING"]
                    .iter()
                    .any(|word| self.word_at(past, word))
            {
                past += 1;
            }
            if past > first {
                for_kind = Some(Span {
                    start: self.tokens[first].span.start,
                    end: self.tokens[past - 1].span.end,
                });
                self.idx = past;
            }
        }
        let mut when = None;
        if self.word_at(self.idx, "WHEN") {
            self.advance();
            when = Some(Box::new(self.parse_expr()?));
        }
        let mut match_columns = Vec::new();
        if let Some(next) = self.words_end(self.idx, &["MATCH", "COLUMNS"]) {
            self.idx = next;
            loop {
                let condition = self.parse_expr()?;
                if self.word_at(self.idx, "AS") {
                    self.advance();
                }
                let mut alias = None;
                if self.idx < end_idx
                    && self.is_word_at(self.idx)
                    && !self.word_at(self.idx, "ON")
                    && !self.word_at(self.idx, "USING")
                {
                    alias = Some(self.tokens[self.idx].span);
                    self.idx += 1;
                }
                match_columns.push(crate::ast::AstAbacMatch { condition, alias });
                if self
                    .peek_non_trivia()
                    .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)))
                {
                    self.advance();
                } else {
                    break;
                }
            }
        }
        if let Some(alias) = self.words_end(self.idx, &["ON", "COLUMN"]) {
            if let (K::ColumnMask { column, .. }, true) = (&mut kind, alias < end_idx) {
                *column = Some(self.tokens[alias].span);
                self.idx = alias + 1;
            }
        }
        let mut using_columns = Vec::new();
        if let Some(open) = self.words_end(self.idx, &["USING", "COLUMNS", "("]) {
            self.idx = open;
            loop {
                using_columns.push(self.parse_expr()?);
                if self
                    .peek_non_trivia()
                    .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)))
                {
                    self.advance();
                } else {
                    break;
                }
            }
            if self
                .peek_non_trivia()
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)))
            {
                self.advance();
            }
        }
        let policy = crate::ast::AstAbacPolicy {
            or_clause,
            name,
            on,
            comment,
            kind,
            principals,
            except,
            for_kind,
            when,
            match_columns,
            using_columns,
        };
        Ok((policy, self.idx))
    }

    /// The text of the tokens `from..to` of a statement, unread; none where
    /// there are none.
    pub(crate) fn unread_between(&self, from: usize, to: usize) -> Option<crate::ast::UnreadText> {
        (from < to).then(|| crate::ast::UnreadText {
            span: Span {
                start: self.tokens[from].span.start,
                end: self.tokens[to - 1].span.end,
            },
        })
    }

    /// The columns of `FOR COLUMNS (…)` whose `(` is at `open`, each a name
    /// with its `OPTIONS (…)`, and the index past the list; none where an
    /// entry is not read whole or the list runs past `end_idx`.
    fn bloom_filter_columns(
        &mut self,
        open: usize,
        end_idx: usize,
    ) -> Option<(Vec<crate::ast::AstBloomFilterColumn>, usize)> {
        let past = self.parens_end(open).filter(|past| *past <= end_idx)?;
        let close = past - 1;
        let mut columns = Vec::new();
        let mut at = open + 1;
        while at < close {
            if !self.is_word_at(at) {
                return None;
            }
            let name = self.tokens[at].span;
            at += 1;
            let mut options = Vec::new();
            if let Some(list) = self.words_end(at, &["OPTIONS"]) {
                let after = self.parens_end(list).filter(|after| *after <= close)?;
                options = self.property_list_entries(list);
                at = after;
            }
            columns.push(crate::ast::AstBloomFilterColumn { name, options });
            match self.tokens.get(at) {
                Some(t) if at < close && t.kind == TokenKind::Punctuation(Punctuation::Comma) => {
                    at += 1
                }
                Some(_) | None if at == close => {}
                Some(_) | None => return None,
            }
        }
        (!columns.is_empty()).then_some((columns, past))
    }

    /// The column definitions of the list whose `(` is the token at `open`,
    /// and the index past its `)`; none where no list of definitions is
    /// written there, read to its `)` before `end_idx`.
    fn dbx_column_definitions(
        &mut self,
        open: usize,
        end_idx: usize,
    ) -> Option<(Vec<crate::ast::AstAlterTableColumnDef>, usize)> {
        let past = self.parens_end(open).filter(|past| *past <= end_idx)?;
        let saved = self.idx;
        self.idx = open + 1;
        let mut columns = Vec::new();
        while self.idx < past - 1 {
            let Ok(column) = self.parse_column_definition() else {
                self.idx = saved;
                return None;
            };
            columns.push(column);
            if self
                .peek_non_trivia()
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)))
            {
                self.advance();
            } else {
                break;
            }
        }
        let read_whole = self.idx == past - 1;
        self.idx = saved;
        read_whole.then_some((columns, past))
    }

    /// What `COMPUTE …` at `at` computes, and the index past what was read;
    /// none, and `at`, where no `COMPUTE` clause is read there.
    fn dbx_analyze_compute(
        &self,
        at: usize,
        end_idx: usize,
    ) -> (Option<crate::ast::AstAnalyzeCompute>, usize) {
        use crate::ast::{AstAnalyzeCompute as C, AstStatisticsScope as S};
        if let Some(past) = self.words_end(at, &["COMPUTE", "STORAGE", "METRICS"]) {
            return (Some(C::StorageMetrics), past);
        }
        let (delta, statistics) = match self
            .words_end(at, &["COMPUTE", "DELTA", "STATISTICS"])
            .map(|past| (true, past))
            .or_else(|| {
                self.words_end(at, &["COMPUTE", "STATISTICS"])
                    .map(|past| (false, past))
            }) {
            Some(found) => found,
            None => return (None, at),
        };
        let (scope, past) = if let Some(past) = self.words_end(statistics, &["NOSCAN"]) {
            (S::NoScan, past)
        } else if let Some(past) = self.words_end(statistics, &["FOR", "ALL", "COLUMNS"]) {
            (S::AllColumns, past)
        } else if let Some(mut next) = self.words_end(statistics, &["FOR", "COLUMNS"]) {
            let mut columns = Vec::new();
            while next < end_idx && self.is_word_at(next) {
                columns.push(self.tokens[next].span);
                next += 1;
                match self.tokens.get(next) {
                    Some(t)
                        if next < end_idx
                            && matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)) =>
                    {
                        next += 1
                    }
                    Some(_) | None => break,
                }
            }
            (S::Columns(columns), next)
        } else {
            (S::Table, statistics)
        };
        (Some(C::Statistics { delta, scope }), past)
    }

    /// The name of a flow, its target or its source, consumed; one string
    /// literal standing for it is consumed and held as no name.
    fn flow_object(&mut self) -> ParseResult<Option<AstObjectRef>> {
        let literal = self
            .peek_non_trivia()
            .is_some_and(|t| t.kind.is_string_literal());
        if literal {
            self.advance();
            return Ok(None);
        }
        self.parse_required_object_ref().map(Some)
    }

    /// The source after `FROM`: a relation, or `STREAM(t)`, whose `t` is the
    /// name held when the parentheses hold only one name, or the table
    /// function call they hold; what they hold otherwise is kept in
    /// `unread`.
    fn flow_source(&mut self, unread: &mut Vec<UnreadText>) -> ParseResult<AstFlowSource> {
        let Some(src_peek) = self.peek_non_trivia() else {
            return Ok(AstFlowSource::Relation(None));
        };
        let is_stream = matches!(src_peek.kind, TokenKind::Identifier { .. })
            && src_peek.lexeme(self.source).eq_ignore_ascii_case("STREAM");
        if !is_stream {
            return self.flow_object().map(AstFlowSource::Relation);
        }
        self.advance()
            .ok_or_eof(self.current_span(), vec!["STREAM".to_string()])?;
        let Some(lp) = self.peek_non_trivia() else {
            return Ok(AstFlowSource::Relation(None));
        };
        if !matches!(lp.kind, TokenKind::Punctuation(Punctuation::LParen)) {
            return Ok(AstFlowSource::Relation(None));
        }
        let open = self.idx;
        let node_id = self.id_gen.next();
        let held = self
            .object_ref_at(open + 1, node_id)
            .filter(|(end, _)| self.closing_paren_index(open) == Some(*end))
            .map(|(_, name)| name);
        // A call's arguments record no secrets.
        let call = match (&held, self.closing_paren_index(open)) {
            (None, Some(close)) => {
                self.without_recording_secrets(|p| p.expr_of_tokens(open + 1, close))
            }
            (Some(_), _) | (None, None) => None,
        };
        self.consume_balanced_parens()?;
        if let Some(call) = call {
            return Ok(AstFlowSource::StreamCall(Box::new(call)));
        }
        if held.is_none() {
            unread.push(self.parenthesized_text(open, self.idx));
        }
        Ok(AstFlowSource::Relation(held))
    }

    /// The text inside the parentheses at tokens `open..past`, or the
    /// parentheses where nothing is inside them.
    fn parenthesized_text(&self, open: usize, past: usize) -> UnreadText {
        let (first, last) = match open + 1 < past - 1 {
            true => (open + 1, past - 2),
            false => (open, past - 1),
        };
        UnreadText {
            span: Span {
                start: self.tokens[first].span.start,
                end: self.tokens[last].span.end,
            },
        }
    }

    /// What follows a change flow's `FROM`: a relation or `STREAM(t)`
    /// ([`Self::flow_source`]), or `SNAPSHOT (<query>) [WITH VERSION
    /// (<query>)]`.
    fn flow_source_or_snapshot(
        &mut self,
        unread: &mut Vec<UnreadText>,
    ) -> ParseResult<AstFlowSource> {
        let open = self.idx + 1;
        let past = self
            .words_end(self.idx, &["SNAPSHOT"])
            .and_then(|_| self.parens_end(open));
        let Some(past) = past else {
            return self.flow_source(unread);
        };
        let query = self.flow_query(open, past);
        let version = self
            .words_end(self.idx, &["WITH", "VERSION"])
            .and_then(|at| Some((at, self.parens_end(at)?)))
            // The version's query records no secrets.
            .map(|(at, past)| self.without_recording_secrets(|p| p.flow_query(at, past)));
        Ok(AstFlowSource::Snapshot { query, version })
    }

    /// The query in the parentheses at tokens `open..past`, consumed with
    /// them; the text inside, unread, where it is not one query.
    fn flow_query(&mut self, open: usize, past: usize) -> Result<Box<AstStmt>, UnreadText> {
        self.idx = open + 1;
        let query = self
            .try_parse_set_or_select_stmt()
            .ok()
            .filter(|_| self.idx == past - 1);
        self.idx = past;
        match query {
            Some(query) => Ok(Box::new(query)),
            None => Err(self.parenthesized_text(open, past)),
        }
    }

    /// A change flow from its target on: `<target> FROM <source> KEYS
    /// (<column>, …) [<clause> …]`, to the statement's end, which is
    /// returned with it. Without `targeted` it starts at `FROM`: the flow a
    /// streaming table defines writes the table.
    fn flow_changes(
        &mut self,
        context: &str,
        targeted: bool,
    ) -> ParseResult<(AstFlowChanges, u32)> {
        let target = if targeted { self.flow_object()? } else { None };

        let from_peek = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: format!("Expected FROM in {context} statement"),
                },
            )
        })?;
        if !matches!(from_peek.kind, TokenKind::Keyword(Keyword::From)) {
            return Err(ParseError::new(
                from_peek.span,
                ParseErrorKind::InvalidStatement {
                    message: format!("Expected FROM in {context} statement"),
                },
            ));
        }
        self.advance()
            .ok_or_eof(self.current_span(), vec!["FROM".to_string()])?;

        // Source can be STREAM(...), a regular relation or a snapshot query.
        let mut unread = Vec::new();
        let source = self.flow_source_or_snapshot(&mut unread)?;

        // KEYS (...) is required
        let keys_peek = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: format!("Expected KEYS clause in {context} statement"),
                },
            )
        })?;
        if !(matches!(keys_peek.kind, TokenKind::Identifier { .. })
            && keys_peek.lexeme(self.source).eq_ignore_ascii_case("KEYS"))
        {
            return Err(ParseError::new(
                keys_peek.span,
                ParseErrorKind::InvalidStatement {
                    message: format!("Expected KEYS clause in {context} statement"),
                },
            ));
        }
        let keys_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["KEYS".to_string()])?;
        let mut end = keys_tok.span.end;
        let mut keys = Vec::new();
        if let Some(lp) = self.peek_non_trivia() {
            if !matches!(lp.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                return Err(ParseError::new(
                    lp.span,
                    ParseErrorKind::InvalidStatement {
                        message: format!("Expected parenthesized KEYS list in {context} statement"),
                    },
                ));
            }
            let open = self.idx;
            match self.flow_parenthesized_names() {
                Some(names) => keys = names,
                None => {
                    self.consume_balanced_parens()?;
                    unread.push(self.parenthesized_text(open, self.idx));
                }
            }
            if let Some(close) = self.idx.checked_sub(1).and_then(|at| self.tokens.get(at)) {
                end = close.span.end;
            }
        }

        let past = self.statement_end(self.idx);
        let options = self.flow_cdc_options(past, &mut unread);
        if let Some(last) = self.idx.checked_sub(1).and_then(|at| self.tokens.get(at)) {
            end = end.max(last.span.end);
        }
        Ok((
            AstFlowChanges {
                target,
                source,
                keys,
                options,
                unread,
            },
            end,
        ))
    }

    /// The clauses of a change flow after its `KEYS (…)`, read from the
    /// current token to token `past`, in any order. Text that is no clause,
    /// a clause written a second time and what a clause leaves are kept in
    /// `unread`. A flow's options record no secrets.
    fn flow_cdc_options(&mut self, past: usize, unread: &mut Vec<UnreadText>) -> AstFlowCdcOptions {
        let mut options = AstFlowCdcOptions::default();
        let all = self.tokens;
        let Some(region) = all.get(..past) else {
            return options;
        };
        self.tokens = region;
        self.without_recording_secrets(|p| {
            while p.idx < past {
                let at = p.idx;
                if p.flow_cdc_clause(&mut options) {
                    continue;
                }
                p.idx = p.next_flow_clause(p.parens_end(at).unwrap_or(at + 1), past);
                unread.extend(p.tokens_span(at, p.idx).map(|span| UnreadText { span }));
            }
        });
        self.tokens = all;
        options
    }

    /// The index of the first token from `i` before `past`, outside any
    /// parentheses, where a change flow's clause starts; `past` where none
    /// does.
    fn next_flow_clause(&self, i: usize, past: usize) -> usize {
        let mut at = i;
        while at < past {
            if FLOW_CLAUSES
                .iter()
                .any(|(words, _)| self.words_end(at, words).is_some())
            {
                return at;
            }
            at = self.parens_end(at).unwrap_or(at + 1);
        }
        past
    }

    /// One change flow clause at the current token, consumed, its part of
    /// `options` filled; `false`, consuming nothing, where no clause starts
    /// here, it was read before, or what follows its words is not its value.
    fn flow_cdc_clause(&mut self, options: &mut AstFlowCdcOptions) -> bool {
        /// Fills `slot` with what `read` reads, where it is empty.
        fn fill<T>(slot: &mut Option<T>, read: impl FnOnce() -> Option<T>) -> bool {
            if slot.is_some() {
                return false;
            }
            *slot = read();
            slot.is_some()
        }
        let at = self.idx;
        let Some((body, clause)) = FLOW_CLAUSES
            .iter()
            .find_map(|(words, clause)| Some((self.words_end(at, words)?, *clause)))
        else {
            return false;
        };
        let past = self.tokens.len();
        self.idx = body;
        let read = match clause {
            FlowClause::IgnoreNullUpdates => fill(&mut options.ignore_null_updates, || {
                let on = match self.words_end(body, &["ON"]) {
                    Some(columns) => {
                        self.idx = columns;
                        Some(self.flow_columns()?)
                    }
                    None => None,
                };
                Some(AstFlowIgnoreNullUpdates { on })
            }),
            FlowClause::ApplyAsDelete => fill(&mut options.apply_as_delete, || self.flow_expr()),
            FlowClause::ApplyAsTruncate => {
                fill(&mut options.apply_as_truncate, || self.flow_expr())
            }
            FlowClause::SequenceBy => fill(&mut options.sequence_by, || {
                self.idx = at;
                self.take_sequence_by(past).map(Box::new)
            }),
            FlowClause::SystemSequenceBy => fill(&mut options.system_sequence_by, || {
                self.idx = at + 1;
                self.take_sequence_by(past).map(Box::new)
            }),
            FlowClause::ColumnsToUpdate => {
                fill(&mut options.columns_to_update, || self.flow_column_name())
            }
            FlowClause::Columns => fill(&mut options.columns, || self.flow_columns()),
            FlowClause::StoredAs => fill(&mut options.stored_as, || self.flow_storage()),
            FlowClause::TrackHistory => fill(&mut options.track_history, || self.flow_columns()),
        };
        if !read {
            self.idx = at;
        }
        read
    }

    /// An expression at the current token, consumed.
    fn flow_expr(&mut self) -> Option<Box<crate::ast::AstExpr>> {
        self.try_read(|p| p.parse_expr_without_recovery())
            .map(Box::new)
    }

    /// `SCD TYPE <n>` or `BITEMPORAL` at the current token, consumed.
    fn flow_storage(&mut self) -> Option<AstFlowStorage> {
        if self.word_at(self.idx, "BITEMPORAL") {
            self.idx += 1;
            return Some(AstFlowStorage::Bitemporal);
        }
        let number = self.words_end(self.idx, &["SCD", "TYPE"])?;
        let span = self
            .tokens
            .get(number)
            .filter(|t| {
                matches!(
                    t.kind,
                    TokenKind::Literal(crate::lexer::LiteralKind::Number)
                )
            })?
            .span;
        self.idx = number + 1;
        Some(AstFlowStorage::ScdType(span))
    }

    /// `* [EXCEPT (<column>, …)]`, `(<column>, …)` or `<column>, …` at the
    /// current token, consumed.
    fn flow_columns(&mut self) -> Option<AstFlowColumns> {
        let star = self
            .tokens
            .get(self.idx)
            .is_some_and(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Star)));
        if !star {
            let opens = self
                .tokens
                .get(self.idx)
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
            return match opens {
                true => self.flow_parenthesized_names(),
                false => self.flow_column_names(),
            }
            .map(AstFlowColumns::Listed);
        }
        self.idx += 1;
        let except = match self.word_at(self.idx, "EXCEPT") {
            true => {
                self.idx += 1;
                Some(self.flow_parenthesized_names()?)
            }
            false => None,
        };
        Some(AstFlowColumns::All { except })
    }

    /// `(<column> [, …])` at the current token, consumed whole; `None`,
    /// consuming nothing, where the parentheses hold anything else.
    fn flow_parenthesized_names(&mut self) -> Option<Vec<AstIdentifier>> {
        let open = self.idx;
        let past = self.parens_end(open)?;
        self.idx = open + 1;
        let names = self.flow_column_names().filter(|_| self.idx == past - 1);
        self.idx = match names {
            Some(_) => past,
            None => open,
        };
        names
    }

    /// `<column> [, <column> …]` at the current token, consumed.
    fn flow_column_names(&mut self) -> Option<Vec<AstIdentifier>> {
        let mut names = vec![self.flow_column_name()?];
        while self
            .tokens
            .get(self.idx)
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)))
        {
            self.idx += 1;
            match self.flow_column_name() {
                Some(name) => names.push(name),
                None => {
                    self.idx -= 1;
                    break;
                }
            }
        }
        Some(names)
    }

    /// A column's name at the current token, consumed.
    fn flow_column_name(&mut self) -> Option<AstIdentifier> {
        let tok = self
            .tokens
            .get(self.idx)
            .filter(|t| self.can_be_identifier_token(t))?;
        let name = AstIdentifier {
            node_id: self.id_gen.next(),
            span: tok.span,
            kind: crate::ast::AstIdentifierKind::of(&tok.kind),
            templated: None,
        };
        self.idx += 1;
        Some(name)
    }

    /// A Databricks streaming table's `FLOW` clause at the current token:
    /// `FLOW AUTO CDC [ONCE] FROM …` to its last clause, or the head of an
    /// insert flow before its query: `FLOW INSERT [ONCE] BY NAME`, `FLOW
    /// REPLACE WHERE <condition> BY NAME` or `FLOW REPLACE USING (…)
    /// SEQUENCE BY <column> BY NAME`.
    pub(crate) fn table_flow(&mut self) -> ParseResult<crate::ast::AstTableFlow> {
        use crate::ast::{AstTableFlow, AstTableFlowKind};
        let flow = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["FLOW".to_string()])?;
        let start = flow.span.start;
        if self.word_at(self.idx, "AUTO") {
            if !self.word_at(self.idx + 1, "CDC") {
                return Err(ParseError::new(
                    self.current_span(),
                    ParseErrorKind::InvalidStatement {
                        message: "Expected CDC after FLOW AUTO".to_string(),
                    },
                ));
            }
            self.idx += 2;
            let once = self.word_at(self.idx, "ONCE");
            if once {
                self.idx += 1;
            }
            let (changes, end) = self.flow_changes("CREATE STREAMING TABLE … FLOW", false)?;
            return Ok(AstTableFlow {
                span: Span { start, end },
                kind: AstTableFlowKind::AutoCdc {
                    once,
                    changes: Box::new(changes),
                },
            });
        }
        let (once, replace) = if self.word_at(self.idx, "INSERT") {
            self.idx += 1;
            let once = self.word_at(self.idx, "ONCE");
            if once {
                self.idx += 1;
            }
            (once, None)
        } else {
            (false, self.parse_insert_replace()?)
        };
        let past = self.words_end(self.idx, &["BY", "NAME"]).ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected BY NAME before a FLOW clause's query".to_string(),
                },
            )
        })?;
        let end = self.tokens[past - 1].span.end;
        self.idx = past;
        Ok(AstTableFlow {
            span: Span { start, end },
            kind: AstTableFlowKind::Insert { once, replace },
        })
    }

    /// Parse Databricks Lakeflow CREATE FLOW statement.
    ///
    /// Supported heads:
    /// - CREATE FLOW <name> [COMMENT '…'] AS AUTO CDC [ONCE] INTO <target> ...
    /// - CREATE FLOW <name> AS APPLY CHANGES INTO <target> ...
    /// - CREATE FLOW <name> AS INSERT [ONCE] INTO <target> BY NAME ...
    pub(crate) fn try_parse_create_flow_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("create_flow")?;

        let create_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["CREATE".to_string()])?;
        let start = create_tok.span.start;
        let or_clause = self.parse_or_clause(&[AstOrWord::Replace, AstOrWord::Refresh])?;

        // FLOW keyword (identifier in current lexer)
        let flow_peek = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected FLOW after CREATE".to_string(),
                },
            )
        })?;
        if !(matches!(flow_peek.kind, TokenKind::Identifier { .. })
            && flow_peek.lexeme(self.source).eq_ignore_ascii_case("FLOW"))
        {
            return Err(ParseError::new(
                flow_peek.span,
                ParseErrorKind::InvalidStatement {
                    message: "Expected FLOW after CREATE".to_string(),
                },
            ));
        }
        self.advance()
            .ok_or_eof(self.current_span(), vec!["FLOW".to_string()])?;

        // Flow name
        let name = self.flow_object()?;

        // COMMENT '<text>'
        let comment = match self.word_at(self.idx, "COMMENT") {
            true => {
                let text = self.tokens.get(self.idx + 1).map(|t| t.span);
                self.idx += 2;
                text
            }
            false => None,
        };

        // AS
        let as_peek = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected AS in CREATE FLOW statement".to_string(),
                },
            )
        })?;
        if !matches!(as_peek.kind, TokenKind::Keyword(Keyword::As)) {
            return Err(ParseError::new(
                as_peek.span,
                ParseErrorKind::InvalidStatement {
                    message: "Expected AS in CREATE FLOW statement".to_string(),
                },
            ));
        }
        self.advance()
            .ok_or_eof(self.current_span(), vec!["AS".to_string()])?;

        // INSERT [ONCE] INTO <target> BY NAME [REPLACE …] <query>: the
        // insert the flow runs.
        if self
            .peek_non_trivia()
            .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Insert)))
        {
            let insert = self.try_parse_insert_stmt_in_mode()?;
            let stmt = AstCreateFlow {
                node_id: self.id_gen.next(),
                or_clause: or_clause.clause(),
                span: Span {
                    start,
                    end: insert.span().end,
                },
                name,
                comment,
                mode: AstFlowMode::Insert(Box::new(insert)),
            };
            return Ok(AstStmt::CreateFlow(Box::new(stmt)));
        }

        // AUTO CDC [ONCE] INTO | APPLY CHANGES INTO
        let mut once = false;
        let mode_start = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message:
                        "Expected AUTO CDC INTO or APPLY CHANGES INTO in CREATE FLOW statement"
                            .to_string(),
                },
            )
        })?;
        let auto_cdc = matches!(mode_start.kind, TokenKind::Keyword(Keyword::Auto));

        if auto_cdc {
            self.advance()
                .ok_or_eof(self.current_span(), vec!["AUTO".to_string()])?;

            let cdc_peek = self.peek_non_trivia().ok_or_else(|| {
                ParseError::new(
                    self.current_span(),
                    ParseErrorKind::InvalidStatement {
                        message: "Expected CDC after AUTO".to_string(),
                    },
                )
            })?;
            if !(matches!(cdc_peek.kind, TokenKind::Identifier { .. })
                && cdc_peek.lexeme(self.source).eq_ignore_ascii_case("CDC"))
            {
                return Err(ParseError::new(
                    cdc_peek.span,
                    ParseErrorKind::InvalidStatement {
                        message: "Expected CDC after AUTO".to_string(),
                    },
                ));
            }
            self.advance()
                .ok_or_eof(self.current_span(), vec!["CDC".to_string()])?;
            if self.word_at(self.idx, "ONCE") {
                self.idx += 1;
                once = true;
            }
        } else if matches!(mode_start.kind, TokenKind::Identifier { .. })
            && mode_start.lexeme(self.source).eq_ignore_ascii_case("APPLY")
        {
            self.advance()
                .ok_or_eof(self.current_span(), vec!["APPLY".to_string()])?;

            let changes_peek = self.peek_non_trivia().ok_or_else(|| {
                ParseError::new(
                    self.current_span(),
                    ParseErrorKind::InvalidStatement {
                        message: "Expected CHANGES after APPLY".to_string(),
                    },
                )
            })?;
            if !(matches!(changes_peek.kind, TokenKind::Identifier { .. })
                && changes_peek
                    .lexeme(self.source)
                    .eq_ignore_ascii_case("CHANGES"))
            {
                return Err(ParseError::new(
                    changes_peek.span,
                    ParseErrorKind::InvalidStatement {
                        message: "Expected CHANGES after APPLY".to_string(),
                    },
                ));
            }
            self.advance()
                .ok_or_eof(self.current_span(), vec!["CHANGES".to_string()])?;
        } else {
            return Err(ParseError::new(
                mode_start.span,
                ParseErrorKind::InvalidStatement {
                    message:
                        "Expected AUTO CDC INTO or APPLY CHANGES INTO in CREATE FLOW statement"
                            .to_string(),
                },
            ));
        }

        let into_peek = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected INTO in CREATE FLOW statement".to_string(),
                },
            )
        })?;
        if !matches!(into_peek.kind, TokenKind::Keyword(Keyword::Into)) {
            return Err(ParseError::new(
                into_peek.span,
                ParseErrorKind::InvalidStatement {
                    message: "Expected INTO in CREATE FLOW statement".to_string(),
                },
            ));
        }
        self.advance()
            .ok_or_eof(self.current_span(), vec!["INTO".to_string()])?;

        let (changes, end) = self.flow_changes("CREATE FLOW", true)?;
        let changes = Box::new(changes);
        let stmt = AstCreateFlow {
            node_id: self.id_gen.next(),
            or_clause: or_clause.clause(),
            span: Span { start, end },
            name,
            comment,
            mode: match auto_cdc {
                true => AstFlowMode::AutoCdc { once, changes },
                false => AstFlowMode::ApplyChanges(changes),
            },
        };
        Ok(AstStmt::CreateFlow(Box::new(stmt)))
    }

    /// Parse legacy Databricks Lakeflow APPLY CHANGES INTO statement.
    ///
    /// Form:
    /// APPLY CHANGES INTO <target>
    /// FROM <source>
    /// KEYS (...)
    /// [optional clauses...]
    pub(crate) fn try_parse_apply_changes_into_stmt(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("apply_changes_into")?;

        let apply_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["APPLY".to_string()])?;
        let start = apply_tok.span.start;

        let changes_peek = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected CHANGES after APPLY".to_string(),
                },
            )
        })?;
        if !(matches!(changes_peek.kind, TokenKind::Identifier { .. })
            && changes_peek
                .lexeme(self.source)
                .eq_ignore_ascii_case("CHANGES"))
        {
            return Err(ParseError::new(
                changes_peek.span,
                ParseErrorKind::InvalidStatement {
                    message: "Expected CHANGES after APPLY".to_string(),
                },
            ));
        }
        self.advance()
            .ok_or_eof(self.current_span(), vec!["CHANGES".to_string()])?;

        let into_peek = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected INTO after APPLY CHANGES".to_string(),
                },
            )
        })?;
        if !matches!(into_peek.kind, TokenKind::Keyword(Keyword::Into)) {
            return Err(ParseError::new(
                into_peek.span,
                ParseErrorKind::InvalidStatement {
                    message: "Expected INTO after APPLY CHANGES".to_string(),
                },
            ));
        }
        self.advance()
            .ok_or_eof(self.current_span(), vec!["INTO".to_string()])?;

        let (changes, end) = self.flow_changes("APPLY CHANGES INTO", true)?;
        let stmt = AstCreateFlow {
            node_id: self.id_gen.next(),
            or_clause: None,
            span: Span { start, end },
            name: None,
            comment: None,
            mode: AstFlowMode::ApplyChanges(Box::new(changes)),
        };
        Ok(AstStmt::CreateFlow(Box::new(stmt)))
    }
}

/// A clause of a change flow after `KEYS (…)`.
#[derive(Debug, Clone, Copy)]
enum FlowClause {
    IgnoreNullUpdates,
    ApplyAsDelete,
    ApplyAsTruncate,
    SequenceBy,
    SystemSequenceBy,
    ColumnsToUpdate,
    Columns,
    StoredAs,
    TrackHistory,
}

/// The words that start each change flow clause, the longer of two that
/// share a first word first.
const FLOW_CLAUSES: &[(&[&str], FlowClause)] = &[
    (
        &["IGNORE", "NULL", "UPDATES"],
        FlowClause::IgnoreNullUpdates,
    ),
    (
        &["APPLY", "AS", "DELETE", "WHEN"],
        FlowClause::ApplyAsDelete,
    ),
    (
        &["APPLY", "AS", "TRUNCATE", "WHEN"],
        FlowClause::ApplyAsTruncate,
    ),
    (&["SEQUENCE", "BY"], FlowClause::SequenceBy),
    (&["SYSTEM", "SEQUENCE", "BY"], FlowClause::SystemSequenceBy),
    (&["COLUMNS", "TO", "UPDATE"], FlowClause::ColumnsToUpdate),
    (&["COLUMNS"], FlowClause::Columns),
    (&["STORED", "AS"], FlowClause::StoredAs),
    (&["TRACK", "HISTORY", "ON"], FlowClause::TrackHistory),
];
