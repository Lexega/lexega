// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

use crate::ast::AstOrWord;
use crate::ast::*;
use crate::error::{ExpectInvariant, ParseError};
use crate::lexer::{Keyword, Punctuation, TokenKind};
use crate::parser::Parser;
use crate::Span;

/// Result of parsing an INSERT body (VALUES or SELECT query)
struct InsertBodyParsed {
    values_node_id: NodeId,
    body_span: Option<Span>,
    source_kind: AstInsertSourceKind,
    values_span: Option<Span>,
    values_keyword_span: Option<Span>,
    values_rows_spans: Vec<Span>,
    values_rows: Vec<Vec<AstExpr>>,
    query_span: Option<Span>,
    query: Option<Box<AstStmt>>,
    default_values_span: Option<Span>,
    set_clause_span: Option<Span>,
    set_assignments: Vec<(String, AstExpr)>,
    values_row_constructor: bool,
    execute: Option<Box<AstStmt>>,
}

/// Result of parsing the INSERT/REPLACE target (INTO, table, PARTITION,
/// table hints, column list).
struct InsertTargetParsed {
    target_table: Option<AstObjectRef>,
    target_node_id: NodeId,
    target_alias_span: Option<Span>,
    /// The call, where the target is a rowset function.
    target_call: Option<Box<AstExpr>>,
    partition_span: Option<Span>,
    partition: Option<crate::ast::AstInsertPartition>,
    columns_span: Option<Span>,
    columns: Vec<AstExpr>,
    column_count: Option<usize>,
    /// `BY NAME` in place of the column list (Databricks).
    by_name_span: Option<Span>,
    end: u32,
    into_span: Option<Span>,
    /// `TABLE` before the target (Databricks).
    table_keyword_span: Option<Span>,
    table_hints: Option<Box<crate::ast::AstTableHintClause>>,
    /// `ONCE` after `INTO` (Databricks, in a flow: `INSERT INTO ONCE t`).
    once_span: Option<Span>,
    /// Snowflake's `[USING …] DELETING WHERE …`, written before the column
    /// list.
    deleting: Option<crate::ast::AstInsertReplace>,
}

/// Whether a DML target's grammar lets PostgreSQL's `*` follow its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DescendantsStar {
    /// `name *`: the table and those that inherit from it.
    Read,
    No,
}

/// Whether a DML target's grammar lets its alias follow the name without `AS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DmlTargetAlias {
    /// `name AS alias` only (INSERT, REPLACE).
    AfterAs,
    /// `name [AS] alias` (MERGE).
    AsOptional,
}

/// Index just past the `)` that closes the `(` at `open`.
fn closing_paren_end(toks: &[crate::lexer::Token], open: usize) -> Option<usize> {
    let mut depth: usize = 0;
    for (i, t) in toks.iter().enumerate().skip(open) {
        if matches!(
            t.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
        ) {
            depth += 1;
        } else if matches!(
            t.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
        ) {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i + 1);
            }
        }
    }
    None
}

impl<'a> Parser<'a> {
    /// The target of a DML statement whose tokens are
    /// `self.tokens[start..end]` (`start < end`), read as `name [WITH
    /// (hints)] [[AS] alias]` ([`Self::object_ref_at`] reads `name`), and
    /// its alias, with the argument of a first part `IDENTIFIER(…)`. A range
    /// of any other shape is a target whose span covers the whole range,
    /// with no parts and no alias. The target carries `node_id`.
    pub(crate) fn dml_target(
        &mut self,
        start: usize,
        end: usize,
        form: DmlTargetAlias,
        node_id: NodeId,
    ) -> (crate::ast::AstObjectRef, Option<Span>) {
        let (target, alias, _) =
            self.dml_target_read(start, end, form, DescendantsStar::No, node_id);
        (target, alias)
    }

    /// [`Self::dml_target`], and PostgreSQL's `*` after the name where
    /// `star` lets the grammar write one.
    pub(crate) fn dml_target_read(
        &mut self,
        start: usize,
        end: usize,
        form: DmlTargetAlias,
        star: DescendantsStar,
        node_id: NodeId,
    ) -> (crate::ast::AstObjectRef, Option<Span>, Option<Span>) {
        let read = self
            .object_ref_at(start, node_id)
            .filter(|(name_end, _)| *name_end <= end)
            .and_then(|(name_end, name)| {
                let descendants = match star {
                    DescendantsStar::Read => self
                        .tokens
                        .get(name_end)
                        .filter(|_| name_end < end)
                        .filter(|t| {
                            matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Star))
                        })
                        .map(|t| t.span),
                    DescendantsStar::No => None,
                };
                let alias_at = name_end + usize::from(descendants.is_some());
                let alias = self.dml_target_alias_after(alias_at, end, form)?;
                Some((name, alias, descendants))
            });
        match read {
            Some((mut target, alias, descendants)) => {
                // The argument of a first part `IDENTIFIER(…)`.
                if let Some((_, arguments)) = self.identifier_arguments_at(start) {
                    target.set_identifier_args(arguments);
                }
                (target, alias, descendants)
            }
            // Not a name with an alias: the range is not one name either.
            None => (self.object_ref_of_range(start, end, node_id), None, None),
        }
    }

    /// The table hints written on the DML target whose tokens are
    /// `self.tokens[start..end]`, after its name: `name WITH (hints) …`
    /// ([`Self::try_parse_table_hint_clause`]). The parser is left where it
    /// was.
    pub(crate) fn dml_target_hints(
        &mut self,
        start: usize,
        end: usize,
    ) -> crate::error::ParseResult<Option<Box<crate::ast::AstTableHintClause>>> {
        let Some(name_end) = self
            .object_name_end(start)
            .filter(|&name_end| name_end < end)
        else {
            return Ok(None);
        };
        let resume = self.idx;
        self.idx = name_end;
        let hints =
            self.try_parse_table_hint_clause(crate::parser::table_ref::HintIntroducer::With);
        self.idx = resume;
        Ok(hints?.filter(|clause| clause.span.end <= self.tokens[end - 1].span.end))
    }

    /// What follows a DML target's name in `self.tokens[i..end]`: nothing or
    /// `WITH (hints)` alone (`Some(None)`), or `[WITH (hints)] [AS] alias`
    /// (`Some(Some(alias))`;
    /// `AS` required under [`DmlTargetAlias::AfterAs`]). `None` for any
    /// other shape.
    fn dml_target_alias_after(
        &self,
        mut i: usize,
        end: usize,
        form: DmlTargetAlias,
    ) -> Option<Option<Span>> {
        if i == end {
            return Some(None);
        }
        let toks = self.tokens.get(..end)?;
        let kind_at = |i: usize| toks.get(i).map(|t| &t.kind);

        // T-SQL table hints: `WITH (HOLDLOCK)`.
        if matches!(kind_at(i), Some(TokenKind::Keyword(Keyword::With)))
            && matches!(
                kind_at(i + 1),
                Some(TokenKind::Punctuation(crate::lexer::Punctuation::LParen))
            )
        {
            i = closing_paren_end(toks, i + 1)?;
            // The hints and the alias are independent.
            if i == end {
                return Some(None);
            }
        }

        let has_as = matches!(kind_at(i), Some(TokenKind::Keyword(Keyword::As)));
        if has_as {
            i += 1;
        } else if form == DmlTargetAlias::AfterAs {
            return None;
        }
        let [alias] = toks.get(i..)? else {
            return None;
        };
        self.can_be_label(
            i,
            crate::dialect::LabelPosition::TableAlias { after_as: has_as },
        )
        .then_some(Some(alias.span))
    }

    fn parse_values_row(&mut self) -> crate::error::ParseResult<Option<(Vec<AstExpr>, Span)>> {
        // Expect opening paren
        let lparen = match self.peek() {
            Some(t) => t,
            None => return Ok(None),
        };
        if !matches!(
            lparen.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
        ) {
            return Err(ParseError::unexpected_token(
                lparen.span,
                vec!["(".to_string()],
                Parser::token_description(lparen, self.source),
            ));
        }
        let lparen_tok = match self.advance() {
            Some(t) => t,
            None => return Ok(None),
        };
        let start = lparen_tok.span.start;

        let mut exprs = Vec::new();

        // Check for empty row: ()
        if let Some(rp) = self.peek() {
            if matches!(
                rp.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            ) {
                let rparen = match self.advance() {
                    Some(t) => t,
                    None => return Ok(None),
                };
                return Ok(Some((
                    exprs,
                    Span {
                        start,
                        end: rparen.span.end,
                    },
                )));
            }
        }

        // Parse comma-separated expressions
        loop {
            // Parse expression (could be DEFAULT, NULL, or any expression)
            let expr = if let Some(tok) = self.peek() {
                match &tok.kind {
                    TokenKind::Keyword(Keyword::Default) => {
                        let default_tok = match self.advance() {
                            Some(t) => t,
                            None => return Ok(None),
                        };
                        // `DEFAULT` where a value goes: the column's default.
                        AstExpr::Ident {
                            node_id: self.id_gen.next(),
                            column_ref: crate::ast::AstColumnRef {
                                node_id: self.id_gen.next(),
                                qualifier: None,
                                name: AstIdentifier {
                                    node_id: self.id_gen.next(),
                                    span: default_tok.span,
                                    kind: crate::ast::AstIdentifierKind::Default,
                                    templated: None,
                                },
                                outer_join_marker: None,
                            },
                        }
                    }
                    TokenKind::Keyword(Keyword::Null) => {
                        let null_tok = match self.advance() {
                            Some(t) => t,
                            None => return Ok(None),
                        };
                        AstExpr::Literal {
                            node_id: self.id_gen.next(),
                            literal: crate::ast::AstLiteral::Null {
                                span: null_tok.span,
                            },
                        }
                    }
                    _ => self.parse_expr()?,
                }
            } else {
                return Ok(None);
            };

            exprs.push(expr);

            // Check for comma (more expressions) or closing paren
            if let Some(next) = self.peek() {
                match &next.kind {
                    TokenKind::Punctuation(crate::lexer::Punctuation::Comma) => {
                        self.advance();
                        continue;
                    }
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                        let rparen = match self.advance() {
                            Some(t) => t,
                            None => return Ok(None),
                        };
                        return Ok(Some((
                            exprs,
                            Span {
                                start,
                                end: rparen.span.end,
                            },
                        )));
                    }
                    _ => {
                        return Err(ParseError::unexpected_token(
                            next.span,
                            vec![",".to_string(), ")".to_string()],
                            Parser::token_description(next, self.source),
                        ));
                    }
                }
            } else {
                return Ok(None);
            }
        }
    }

    /// Helper to parse INSERT target table and optional column list.
    /// Whether the token at `i` names, bare, a rowset function of the
    /// dialect's routines: one that reads another server's rows as a table.
    fn rowset_function_at(&self, i: usize) -> bool {
        let Some(tok) = self.tokens.get(i) else {
            return false;
        };
        let written = tok.lexeme(self.source);
        let parts = crate::dialect::normalize_routine_name_in(self.dialect, &[written]);
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        self.dialect.system_routine(&parts).is_some()
            && self.dialect.is_table_valued_function(written)
    }

    /// Whether a Databricks `REPLACE WHERE`, `REPLACE USING (…)` or
    /// `REPLACE ON` clause of an INSERT starts at `i`.
    /// Whether Snowflake's `[USING (<query>) [AS] <name>] DELETING WHERE`
    /// starts at `i`.
    fn insert_deleting_at(&self, i: usize) -> bool {
        if self.words_end(i, &["DELETING", "WHERE"]).is_some() {
            return true;
        }
        if !self.word_at(i, "USING") || !crate::parser::set_operations::query_starts_at(self, i + 2)
        {
            return false;
        }
        let Some(close) = self.parens_end(i + 1) else {
            return false;
        };
        let name = self.words_end(close, &["AS"]).unwrap_or(close);
        self.is_word_at(name) && self.words_end(name + 1, &["DELETING", "WHERE"]).is_some()
    }

    /// Snowflake's `[USING (<query>) [AS] <name>] DELETING WHERE
    /// (<condition>)` at the current token, consumed.
    fn parse_insert_deleting(
        &mut self,
    ) -> crate::error::ParseResult<Option<crate::ast::AstInsertReplace>> {
        if !self.insert_deleting_at(self.idx) {
            return Ok(None);
        }
        let start = self.tokens[self.idx].span.start;
        let using = if self.word_at(self.idx, "USING") {
            // `USING (`, then the query and its `)`.
            self.idx += 2;
            let query = self.parse_statement()?;
            let closes = self.tokens.get(self.idx).is_some_and(|t| {
                matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                )
            });
            if !closes {
                return Err(ParseError::new(
                    self.current_span(),
                    crate::error::ParseErrorKind::InvalidSyntax {
                        message: "Expected ) after the USING query".to_string(),
                    },
                ));
            }
            self.idx += 1;
            if self.word_at(self.idx, "AS") {
                self.idx += 1;
            }
            let tok = &self.tokens[self.idx];
            let name = crate::ast::AstIdentifier {
                node_id: self.id_gen.next(),
                span: tok.span,
                kind: crate::ast::AstIdentifierKind::of(&tok.kind),
                templated: None,
            };
            self.idx += 1;
            Some(crate::ast::AstInsertUsingQuery {
                node_id: self.id_gen.next(),
                span: Span {
                    start,
                    end: name.span.end,
                },
                name,
                query: Box::new(query),
            })
        } else {
            None
        };
        // `DELETING WHERE`, then the condition.
        self.idx += 2;
        let condition = self.parse_expr()?;
        Ok(Some(crate::ast::AstInsertReplace::Deleting {
            span: Span {
                start,
                end: condition.span().end,
            },
            using,
            condition: Box::new(condition),
        }))
    }

    fn insert_replace_at(&self, i: usize) -> bool {
        self.word_at(i, "REPLACE")
            && (self.word_at(i + 1, "WHERE")
                || self.word_at(i + 1, "ON")
                || (self.word_at(i + 1, "USING") && self.parens_end(i + 2).is_some()))
    }

    /// The index past the condition of a `REPLACE ON` that starts at `i`:
    /// where the statement's source starts. The source is a query's first
    /// word outside any parentheses, or a parenthesized query written
    /// straight after an operand that ends the statement, with or without
    /// an alias (`t.k = s.k (SELECT …) s`). One after an operator or a
    /// keyword (`= (SELECT …)`, `IN (SELECT …)`) is the condition's own, as
    /// is a call's argument list (`coalesce((SELECT …), 0)`).
    fn replace_on_condition_end(&self, i: usize) -> usize {
        use crate::lexer::Punctuation;
        let ends_statement = |j: usize| {
            self.tokens.get(j).is_none_or(|t| {
                matches!(
                    t.kind,
                    TokenKind::Eof | TokenKind::Punctuation(Punctuation::Semi)
                )
            })
        };
        let source_group_at = |open: usize| {
            let Some(close_end) = self.parens_end(open) else {
                return false;
            };
            let alias_at = close_end + usize::from(self.word_at(close_end, "AS"));
            crate::parser::set_operations::query_starts_at(self, open + 1)
                && (ends_statement(close_end)
                    || (self
                        .tokens
                        .get(alias_at)
                        .is_some_and(|t| matches!(t.kind, TokenKind::Identifier { .. }))
                        && ends_statement(alias_at + 1)))
        };
        let mut depth = 0usize;
        let mut at = i;
        while let Some(tok) = self.tokens.get(at) {
            let kind = &tok.kind;
            if ends_statement(at) {
                break;
            }
            if matches!(kind, TokenKind::Punctuation(Punctuation::RParen)) {
                depth = depth.saturating_sub(1);
            } else if matches!(kind, TokenKind::Punctuation(Punctuation::LParen)) {
                // An operand: a name, a literal or a group, a keyword
                // standing as a name included (`s.id`, `ID` a keyword).
                let after_operand = at > i && {
                    let before = &self.tokens[at - 1];
                    let after_dot = at - 1 > i
                        && matches!(
                            self.tokens[at - 2].kind,
                            TokenKind::Punctuation(Punctuation::Dot)
                        );
                    matches!(
                        before.kind,
                        TokenKind::Identifier { .. }
                            | TokenKind::Literal(_)
                            | TokenKind::Punctuation(Punctuation::RParen)
                    ) || (after_dot && self.can_be_identifier_after_dot_token(before))
                        || self.can_be_identifier_token(before)
                };
                if depth == 0 && after_operand && source_group_at(at) {
                    break;
                }
                depth += 1;
            } else if depth == 0
                && at > i
                && matches!(
                    kind,
                    TokenKind::Keyword(
                        Keyword::Select | Keyword::With | Keyword::Values | Keyword::Table
                    )
                )
            {
                break;
            }
            at += 1;
        }
        at
    }

    /// A `SEQUENCE BY <expr>` at the current token, consumed: the
    /// expression, read from the tokens before `past`. `None`, consuming
    /// nothing, where none is written or no expression follows. A change
    /// flow applies its changes in that order; an insert's `REPLACE USING`
    /// keeps the row of each key that comes last in it. It records no
    /// secrets.
    pub(crate) fn take_sequence_by(&mut self, past: usize) -> Option<crate::ast::AstExpr> {
        let first = self.words_end(self.idx, &["SEQUENCE", "BY"])?;
        if past > self.tokens.len() {
            return None;
        }
        let at = self.idx;
        self.idx = first;
        let expr = self.with_hard_limit(past, |p| {
            p.without_recording_secrets(|p| p.try_read(|p| p.parse_expr_without_recovery()))
        });
        if expr.is_none() {
            self.idx = at;
        }
        expr
    }

    /// The `REPLACE WHERE | USING | ON` clause at the current token,
    /// consumed.
    pub(crate) fn parse_insert_replace(
        &mut self,
    ) -> crate::error::ParseResult<Option<crate::ast::AstInsertReplace>> {
        use crate::ast::AstInsertReplace;
        if !self.insert_replace_at(self.idx) {
            return Ok(None);
        }
        let start = self.tokens[self.idx].span.start;
        if self.word_at(self.idx + 1, "WHERE") {
            self.idx += 2;
            let condition = self.parse_expr()?;
            return Ok(Some(AstInsertReplace::Where {
                span: Span {
                    start,
                    end: condition.span().end,
                },
                condition: Box::new(condition),
            }));
        }
        if self.word_at(self.idx + 1, "USING") {
            let open = self.idx + 2;
            let close = self.parens_end(open).unwrap_or(open + 1);
            let names: Vec<Span> = self.tokens[open + 1..close - 1]
                .iter()
                .filter(|t| matches!(t.kind, TokenKind::Identifier { .. } | TokenKind::Keyword(_)))
                .map(|t| t.span)
                .collect();
            let columns = names
                .into_iter()
                .filter_map(|name| self.expr_written_at(name))
                .collect();
            let mut end = self.tokens[close - 1].span.end;
            self.idx = close;
            // A flow's `SEQUENCE BY <column>`, which the source follows.
            let source = self.replace_on_condition_end(close + 2);
            let sequence_by = self.take_sequence_by(source).map(Box::new);
            if let Some(column) = &sequence_by {
                end = column.span().end;
            }
            return Ok(Some(AstInsertReplace::Using {
                span: Span { start, end },
                columns,
                sequence_by,
            }));
        }
        let first = self.idx + 2;
        let past = self.replace_on_condition_end(first);
        let Some(condition) = self.expr_of_tokens(first, past) else {
            return Err(crate::error::ParseError::new(
                self.tokens[self.idx + 1].span,
                crate::error::ParseErrorKind::MissingClause {
                    clause: "REPLACE ON requires a condition before the source".to_string(),
                },
            ));
        };
        self.idx = past;
        Ok(Some(AstInsertReplace::On {
            span: Span {
                start,
                end: condition.span().end,
            },
            condition: Box::new(condition),
        }))
    }

    /// `once_after_into`: the statement may write `ONCE` after `INTO`, as a
    /// Databricks flow's `INSERT` may.
    fn parse_insert_target_and_columns(
        &mut self,
        span_end: u32,
        overwrite: bool,
        once_after_into: bool,
    ) -> crate::error::ParseResult<InsertTargetParsed> {
        let mut target_table: Option<AstObjectRef> = None;
        let target_node_id = self.id_gen.next();
        let mut target_alias_span: Option<Span> = None;
        let mut partition_span: Option<Span> = None;
        let mut target_call: Option<Box<AstExpr>> = None;
        let mut columns_span: Option<Span> = None;
        let mut column_count: Option<usize> = None;
        let mut updated_end = span_end;
        let mut into_span: Option<Span> = None;
        let mut table_hints: Option<Box<crate::ast::AstTableHintClause>> = None;

        // Expect INTO next, but stay tolerant if it's missing.
        let mut has_into = false;
        if let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Into)) {
                let into_tok = self
                    .advance()
                    .expect_invariant("INTO keyword confirmed by peek");
                into_span = Some(into_tok.span);
                has_into = true;
            }
        }

        // `INTO ONCE <target>`: the word `ONCE` is the keyword where the
        // target's name follows it; otherwise it is the target's name, as
        // where a reserved word or a clause that follows a target comes next
        // (`BY NAME`, `PARTITION`, `REPLACE WHERE | USING | ON`).
        let mut once_span: Option<Span> = None;
        if once_after_into && has_into && self.word_at(self.idx, "ONCE") {
            let after = crate::parser::principal::next_non_trivia_idx(self.tokens, self.idx + 1);
            let clause_follows = |at: usize| {
                self.words_end(at, &["BY", "NAME"]).is_some()
                    || self.word_at(at, "PARTITION")
                    || ["WHERE", "USING", "ON"]
                        .iter()
                        .any(|word| self.words_end(at, &["REPLACE", word]).is_some())
            };
            // What may follow a target: its column list, a clause of it, the
            // query or values that fill it, or the statement's end. A name
            // after `ONCE` followed by anything else (`INSERT INTO once
            // SELECT 1`, where `SELECT 1` would be a name and a literal) is
            // no target.
            let follows_a_target = |at: Option<usize>| match at {
                None => true,
                Some(at) => {
                    let punctuation = |mark: Punctuation| {
                        self.tokens
                            .get(at)
                            .is_some_and(|tok| tok.kind == TokenKind::Punctuation(mark))
                    };
                    punctuation(Punctuation::Semi)
                        || punctuation(Punctuation::LParen)
                        || clause_follows(at)
                        || ["SELECT", "VALUES", "WITH", "TABLE", "FROM"]
                            .iter()
                            .any(|word| self.word_at(at, word))
                }
            };
            let name_follows = after
                .filter(|at| !clause_follows(*at))
                .and_then(|at| self.name_span_at(at, crate::parser::core::NamePosition::Object))
                .is_some_and(|(next, _)| {
                    follows_a_target(crate::parser::principal::next_non_trivia_idx(
                        self.tokens,
                        next,
                    ))
                });
            if name_follows {
                let once = self.advance().expect_invariant("ONCE confirmed by word_at");
                once_span = Some(once.span);
                updated_end = once.span.end;
            }
        }

        // Databricks: `TABLE` before the target, and `INSERT OVERWRITE`
        // naming its target without `INTO`.
        let mut table_keyword_span: Option<Span> = None;
        let table_keyword = self.dialect.supports_insert_table_keyword();
        if table_keyword && (has_into || overwrite) {
            if let Some(tok) = self.peek() {
                if matches!(tok.kind, TokenKind::Keyword(Keyword::Table)) {
                    let table_tok = self
                        .advance()
                        .expect_invariant("TABLE keyword confirmed by peek");
                    table_keyword_span = Some(table_tok.span);
                    updated_end = table_tok.span.end;
                }
            }
        }

        // `INSERT OVERWRITE [LOCAL] DIRECTORY` writes files, and names no
        // table.
        let names_directory = self.word_at(self.idx, "DIRECTORY")
            || (self.word_at(self.idx, "LOCAL") && self.word_at(self.idx + 1, "DIRECTORY"));

        // Capture target table span. MySQL also allows the table directly
        // after INSERT/REPLACE (no INTO).
        if has_into
            || self.dialect.supports_insert_optional_into()
            || (table_keyword && overwrite && !names_directory)
        {
            let stop_at_set = self.dialect.supports_insert_set_form();
            let stop_at_partition = self.dialect.supports_insert_partition_clause();
            let stop_at_value = self.dialect.supports_insert_value_synonym();
            let stop_at_exec = self.dialect.supports_exec_procedure_call();
            // Consume tokens up to LParen, VALUES, SELECT, WITH (hints), or
            // a dialect-gated clause head (SET / PARTITION / VALUE-synonym /
            // EXEC[UTE]).
            let start_idx = self.idx;
            // The name first: its own parentheses (`IDENTIFIER(…)`) are not
            // the column list.
            if let Some(next) = self.object_name_end(start_idx) {
                self.idx = next;
            }
            while let Some(t) = self.peek() {
                // A `REPLACE WHERE | USING | ON` clause, or `BY NAME`,
                // follows the target.
                if self.insert_replace_at(self.idx)
                    || self.insert_deleting_at(self.idx)
                    || self.words_end(self.idx, &["BY", "NAME"]).is_some()
                {
                    break;
                }
                match &t.kind {
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    | TokenKind::Keyword(Keyword::Values)
                    | TokenKind::Keyword(Keyword::Default)
                    | TokenKind::Keyword(Keyword::Select)
                    | TokenKind::Keyword(Keyword::With) => break,
                    TokenKind::Keyword(Keyword::Set) if stop_at_set => break,
                    TokenKind::Keyword(Keyword::Partition) if stop_at_partition => break,
                    TokenKind::Keyword(Keyword::Execute) if stop_at_exec => break,
                    TokenKind::Identifier { .. }
                        if stop_at_exec && t.lexeme(self.source).eq_ignore_ascii_case("EXEC") =>
                    {
                        break
                    }
                    // A pipe query written from its FROM list heads the source.
                    TokenKind::Keyword(Keyword::From) if self.dialect.supports_pipe_syntax() => {
                        break
                    }
                    // `INSERT ... TABLE tbl` (MySQL, PostgreSQL) — TABLE heads a query
                    // source, not part of the target name.
                    TokenKind::Keyword(Keyword::Table)
                        if self.dialect.supports_table_query_statement() =>
                    {
                        break
                    }
                    // `VALUE` synonym lexes as an identifier; only a clause
                    // head when directly followed by '('.
                    TokenKind::Identifier {
                        kind: crate::lexer::IdentifierKind::Unquoted,
                        ..
                    } if stop_at_value
                        && t.lexeme(self.source).eq_ignore_ascii_case("VALUE")
                        && self.peek_ahead(1).is_some_and(|n| {
                            matches!(
                                n.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                            )
                        }) =>
                    {
                        break
                    }
                    TokenKind::Eof | TokenKind::Punctuation(crate::lexer::Punctuation::Semi) => {
                        break
                    }
                    _ => {
                        let _ = self.advance();
                    }
                }
            }
            let end_idx = self.idx;
            if end_idx > start_idx {
                updated_end = self.tokens[end_idx - 1].span.end;
                let name_node_id = self.id_gen.next();
                let (mut target, alias) =
                    self.dml_target(start_idx, end_idx, DmlTargetAlias::AfterAs, name_node_id);
                // A rowset function the dialect defines, called as the
                // target: its call, and the names after it, are the target.
                if end_idx == start_idx + 1 && self.rowset_function_at(start_idx) {
                    if let Some(past) = self.parens_end(self.idx) {
                        // The call alone: `OPENQUERY(srv, 'q')`, `OPENROWSET(…)`.
                        let resume = self.idx;
                        self.idx = start_idx;
                        target_call = match self.parse_expr() {
                            Ok(call) if self.idx == past => Some(Box::new(call)),
                            Ok(_) | Err(_) => None,
                        };
                        self.idx = resume;
                        // `OPENDATASOURCE(…).db.schema.table`: the name
                        // after the call's `.`, read by the shared reader.
                        let member = self.tokens.get(past).is_some_and(|t| {
                            matches!(
                                t.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::Dot)
                            )
                        });
                        let end = member
                            .then(|| self.object_name_end(past + 1))
                            .flatten()
                            .unwrap_or(past);
                        self.idx = end;
                        updated_end = self.tokens[end - 1].span.end;
                        target.span.end = updated_end;
                        target.parts = None;
                        target.name_kind = crate::ast::AstTableNameKind::Rowset;
                    }
                }
                target_table = Some(target);
                target_alias_span = alias;
            }
        }

        // Snowflake: `[USING …] DELETING WHERE (…)`, before the column list.
        let deleting = self.parse_insert_deleting()?;
        if let Some(clause) = &deleting {
            updated_end = clause.span().end;
        }

        // MySQL `PARTITION (p, …)`, Databricks `PARTITION (k [= v], …)`,
        // between the target and the column list.
        let mut partition = None;
        if self.dialect.supports_insert_partition_clause()
            && self
                .peek()
                .is_some_and(|tok| matches!(tok.kind, TokenKind::Keyword(Keyword::Partition)))
        {
            let clause = self.parse_insert_partition()?;
            partition_span = Some(clause.span);
            updated_end = clause.span.end;
            partition = Some(clause);
        }

        // MSSQL: Parse optional table hints, e.g. INSERT INTO t WITH (TABLOCK) (col1, col2)
        // This must be parsed BEFORE the column list since hints come first.
        let hints =
            self.try_parse_table_hint_clause(crate::parser::table_ref::HintIntroducer::With)?;
        if let Some(h) = hints {
            updated_end = h.span.end;
            table_hints = Some(h);
        }

        // Optional column list starting with '('. Capture up to matching ')' and count columns.
        // A `(` that opens a query (`INSERT INTO t (SELECT …)`) is the source.
        let mut list_open: Option<usize> = None;
        if let Some(tok) = self.peek() {
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            ) && !crate::parser::set_operations::query_starts_at(self, self.idx)
            {
                list_open = Some(self.idx);
                let start = tok.span.start;
                let mut depth: usize = 0;
                let mut col_count: usize = 0;
                let mut seen_content = false; // Track if we've seen content in current column

                while let Some(t) = self.advance() {
                    match t.kind {
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                            depth += 1;
                            if depth == 1 {
                                // First lparen, reset for counting
                                col_count = 0;
                                seen_content = false;
                            }
                        }
                        TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                            depth -= 1;
                            if depth == 0 {
                                // Closing the column list
                                if seen_content {
                                    col_count += 1; // Count the last column
                                }
                                columns_span = Some(Span {
                                    start,
                                    end: t.span.end,
                                });
                                column_count = Some(col_count);
                                updated_end = t.span.end;
                                break;
                            }
                        }
                        TokenKind::Punctuation(crate::lexer::Punctuation::Comma) => {
                            if depth == 1 && seen_content {
                                col_count += 1; // Count this column
                                seen_content = false;
                            }
                        }
                        _ => {
                            if depth == 1 {
                                seen_content = true; // We've seen content for this column
                            }
                        }
                    }
                }
            }
        }

        let columns = match (list_open, columns_span) {
            (Some(open), Some(_)) => self.insert_column_entries(open, self.idx - 1),
            (Some(_), None) | (None, Some(_)) | (None, None) => Vec::new(),
        };

        // Databricks: `BY NAME` in place of the column list.
        let by_name_span = match (columns_span, self.words_end(self.idx, &["BY", "NAME"])) {
            (None, Some(past)) => {
                let clause = Span {
                    start: self.tokens[self.idx].span.start,
                    end: self.tokens[past - 1].span.end,
                };
                self.idx = past;
                updated_end = clause.end;
                Some(clause)
            }
            (Some(_), Some(_)) | (Some(_), None) | (None, None) => None,
        };

        Ok(InsertTargetParsed {
            target_table,
            target_node_id,
            target_alias_span,
            target_call,
            partition_span,
            partition,
            columns_span,
            columns,
            column_count,
            by_name_span,
            end: updated_end,
            into_span,
            table_keyword_span,
            table_hints,
            once_span,
            deleting,
        })
    }

    /// Helper to parse INSERT body (VALUES or SELECT query) using natural descent.
    fn parse_insert_body_natural(&mut self) -> crate::error::ParseResult<InsertBodyParsed> {
        use crate::error::{ExpectInvariant, ParseError, ParseErrorKind};

        let values_node_id = self.id_gen.next();
        let mut source_kind = AstInsertSourceKind::Unknown;
        let mut values_span: Option<Span> = None;
        let mut values_keyword_span: Option<Span> = None;
        let mut values_rows_spans: Vec<Span> = Vec::new();
        let mut values_rows: Vec<Vec<AstExpr>> = Vec::new();
        let mut query_span: Option<Span> = None;
        let mut query: Option<Box<AstStmt>> = None;
        let mut default_values_span: Option<Span> = None;
        let mut values_row_constructor = false;
        let mut execute: Option<Box<AstStmt>> = None;
        let body_start: u32;
        let mut body_end: Option<u32> = None;

        // Check what comes next: DEFAULT VALUES, VALUES, SET, SELECT/WITH or EXEC
        let Some(tok) = self.peek() else {
            return Ok(InsertBodyParsed {
                values_node_id,
                body_span: None,
                source_kind,
                values_span,
                values_keyword_span,
                values_rows_spans,
                values_rows,
                query_span,
                query,
                default_values_span,
                set_clause_span: None,
                set_assignments: Vec::new(),
                values_row_constructor: false,
                execute: None,
            });
        };

        // MySQL: INSERT/REPLACE ... SET col = expr, ...
        if matches!(tok.kind, TokenKind::Keyword(Keyword::Set))
            && self.dialect.supports_insert_set_form()
        {
            let (set_span, assignments) = self.parse_insert_set_assignments()?;
            return Ok(InsertBodyParsed {
                values_node_id,
                body_span: Some(set_span),
                source_kind: AstInsertSourceKind::SetAssignments,
                values_span: None,
                values_keyword_span: None,
                values_rows_spans: Vec::new(),
                values_rows: Vec::new(),
                query_span: None,
                query: None,
                default_values_span: None,
                set_clause_span: Some(set_span),
                set_assignments: assignments,
                values_row_constructor: false,
                execute: None,
            });
        }

        // PostgreSQL: DEFAULT VALUES (check before plain VALUES)
        if matches!(tok.kind, TokenKind::Keyword(Keyword::Default)) {
            // Look ahead: DEFAULT must be followed by VALUES
            let next_after = self.peek_ahead(1);
            if next_after.is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Values))) {
                let default_tok = self.advance().expect_invariant("DEFAULT confirmed by peek");
                let values_tok = self
                    .advance()
                    .expect_invariant("VALUES confirmed by peek_ahead");
                let dv_span = Span {
                    start: default_tok.span.start,
                    end: values_tok.span.end,
                };
                source_kind = AstInsertSourceKind::DefaultValues;
                default_values_span = Some(dv_span);

                let body_span = Some(dv_span);
                return Ok(InsertBodyParsed {
                    values_node_id,
                    body_span,
                    source_kind,
                    values_span,
                    values_keyword_span,
                    values_rows_spans,
                    values_rows,
                    query_span,
                    query,
                    default_values_span,
                    set_clause_span: None,
                    set_assignments: Vec::new(),
                    values_row_constructor: false,
                    execute: None,
                });
            }
        }

        // MySQL: `VALUE` synonym lexes as an identifier; a clause head only
        // when directly followed by '('.
        let is_value_synonym = self.dialect.supports_insert_value_synonym()
            && matches!(
                tok.kind,
                TokenKind::Identifier {
                    kind: crate::lexer::IdentifierKind::Unquoted,
                    ..
                }
            )
            && tok.lexeme(self.source).eq_ignore_ascii_case("VALUE")
            && self.peek_ahead(1).is_some_and(|n| {
                matches!(
                    n.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                )
            });

        if matches!(tok.kind, TokenKind::Keyword(Keyword::Values)) || is_value_synonym {
            // VALUES-based INSERT
            source_kind = AstInsertSourceKind::Values;
            let values_from = (self.idx, self.recovery_errors.len());
            let values_tok = self.advance().expect_invariant("VALUES keyword after peek");
            values_keyword_span = Some(values_tok.span);
            body_start = values_tok.span.start;
            values_span = Some(Span {
                start: values_tok.span.start,
                end: values_tok.span.end,
            });

            // Parse VALUES rows naturally with column count validation
            let mut first_row_col_count: Option<usize> = None;
            let mut row_number = 0;

            while let Some(next) = self.peek() {
                // MySQL 8.0.19: VALUES ROW(...), ROW(...) — consume the ROW
                // keyword when directly followed by '('.
                let mut row_kw_start: Option<u32> = None;
                if matches!(next.kind, TokenKind::Keyword(Keyword::Row))
                    && self.peek_ahead(1).is_some_and(|n| {
                        matches!(
                            n.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                        )
                    })
                {
                    let row_tok = self
                        .advance()
                        .expect_invariant("ROW keyword confirmed by peek");
                    row_kw_start = Some(row_tok.span.start);
                    values_row_constructor = true;
                }

                // A row of one expression without parentheses, where the
                // dialect writes one.
                if let Some(expr) = (row_kw_start.is_none() && !is_value_synonym)
                    .then(|| self.bare_values_row())
                    .flatten()
                {
                    row_number += 1;
                    body_end = Some(expr.span().end);
                    values_rows_spans.push(expr.span());
                    values_rows.push(vec![expr]);
                    if self.peek().is_some_and(|comma| {
                        matches!(
                            comma.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                        )
                    }) {
                        let _ = self.advance(); // consume comma
                        continue;
                    }
                    break;
                }

                // Check if next token is opening paren (start of row)
                if !matches!(
                    self.peek().map(|t| &t.kind),
                    Some(TokenKind::Punctuation(crate::lexer::Punctuation::LParen))
                ) {
                    // Not a row, done with VALUES
                    break;
                }

                row_number += 1;

                // Parse this row naturally
                if let Some((exprs, row_span)) = self.parse_values_row()? {
                    let row_span = match row_kw_start {
                        Some(start) => Span {
                            start,
                            end: row_span.end,
                        },
                        None => row_span,
                    };
                    body_end = Some(row_span.end);
                    values_rows_spans.push(row_span);

                    // Store the parsed expressions
                    let col_count = exprs.len();
                    values_rows.push(exprs.clone());

                    // Track column count for first row (used by formatter, not validation)
                    if first_row_col_count.is_none() {
                        first_row_col_count = Some(col_count);
                    }

                    // Check for comma (more rows)
                    if let Some(comma) = self.peek() {
                        if matches!(
                            comma.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                        ) {
                            let _ = self.advance(); // consume comma
                            continue;
                        }
                    }
                    // No comma, done with rows
                    break;
                } else {
                    // Failed to parse row
                    return Err(ParseError::new(
                        self.current_span(),
                        ParseErrorKind::InvalidSyntax {
                            message: format!("Failed to parse VALUES row {}", row_number),
                        },
                    ));
                }
            }

            // Update values_span to cover all rows
            if let Some(end) = body_end {
                values_span = Some(Span {
                    start: values_tok.span.start,
                    end,
                });
            }

            // `VALUES (…) UNION SELECT …`: the rows are a query's first
            // operand; the source is read again as that query.
            if !is_value_synonym
                && self
                    .peek()
                    .is_some_and(|t| crate::parser::sql_stmt::is_set_op_keyword(&t.kind).is_some())
            {
                self.idx = values_from.0;
                self.recovery_errors.truncate(values_from.1);
                let stmt = self.try_parse_set_or_select_stmt()?;
                source_kind = AstInsertSourceKind::Query;
                values_keyword_span = None;
                values_span = None;
                values_rows_spans.clear();
                values_rows.clear();
                values_row_constructor = false;
                body_end = Some(stmt.span().end);
                query_span = Some(stmt.span());
                query = Some(Box::new(stmt));
            }
        } else if crate::parser::set_operations::query_starts_at(self, self.idx) {
            // Query-based INSERT (incl. `INSERT ... TABLE tbl`)
            source_kind = AstInsertSourceKind::Query;
            body_start = tok.span.start;

            // Parse the SELECT/WITH query naturally
            // Use try_parse_stmt_core to handle WITH...SELECT or plain SELECT
            match self.parse_statement() {
                Ok(stmt) => {
                    let stmt_span = stmt.span();
                    body_end = Some(stmt_span.end);
                    query_span = Some(stmt_span);
                    query = Some(Box::new(stmt));
                }
                Err(e) => {
                    return Err(e);
                }
            }
        } else if self.dialect.supports_exec_procedure_call()
            && (matches!(tok.kind, TokenKind::Keyword(Keyword::Execute))
                || matches!(tok.kind, TokenKind::Identifier { .. })
                    && tok.lexeme(self.source).eq_ignore_ascii_case("EXEC"))
        {
            // T-SQL `INSERT … EXEC[UTE] …`: the rows the EXEC statement
            // returns, read by the statement's own reader.
            source_kind = AstInsertSourceKind::Execute;
            body_start = tok.span.start;
            let stmt = self.try_parse_mssql_exec_stmt()?;
            body_end = Some(stmt.span().end);
            execute = Some(Box::new(stmt));
        } else {
            // Unknown/unsupported
            return Ok(InsertBodyParsed {
                values_node_id,
                body_span: None,
                source_kind,
                values_span,
                values_keyword_span,
                values_rows_spans,
                values_rows,
                query_span,
                query,
                default_values_span,
                set_clause_span: None,
                set_assignments: Vec::new(),
                values_row_constructor: false,
                execute: None,
            });
        }

        let body_span = body_end.map(|end| Span {
            start: body_start,
            end,
        });

        Ok(InsertBodyParsed {
            values_node_id,
            body_span,
            source_kind,
            values_span,
            values_keyword_span,
            values_rows_spans,
            values_rows,
            query_span,
            query,
            default_values_span,
            set_clause_span: None,
            set_assignments: Vec::new(),
            values_row_constructor,
            execute,
        })
    }

    /// Parse MySQL `SET col = expr, ...` assignments (INSERT/REPLACE SET
    /// form). Returns the clause span (SET through last expression) and the
    /// parsed assignments. Caller has confirmed the SET keyword via peek.
    fn parse_insert_set_assignments(
        &mut self,
    ) -> crate::error::ParseResult<(Span, Vec<(String, AstExpr)>)> {
        use crate::error::ExpectInvariant;

        let set_tok = self
            .advance()
            .expect_invariant("SET keyword confirmed by peek");
        let mut end = set_tok.span.end;
        let mut assignments: Vec<(String, AstExpr)> = Vec::new();

        loop {
            // Column name (identifier or keyword used as identifier).
            let col_name = match self.peek() {
                Some(tok)
                    if matches!(
                        tok.kind,
                        TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                    ) =>
                {
                    let name = tok.lexeme(self.source).to_string();
                    self.advance();
                    name
                }
                _ => break,
            };

            // Expect '='
            match self.peek() {
                Some(tok)
                    if matches!(tok.kind, TokenKind::Operator(crate::lexer::Operator::Eq)) =>
                {
                    self.advance();
                }
                _ => {
                    return Err(ParseError::new(
                        self.current_span(),
                        crate::error::ParseErrorKind::InvalidStatement {
                            message: format!(
                                "Expected '=' after column name '{}' in SET assignment",
                                col_name
                            ),
                        },
                    ));
                }
            }

            let expr = self.parse_expr()?;
            end = expr.span().end;
            assignments.push((col_name, expr));

            match self.peek() {
                Some(tok)
                    if matches!(
                        tok.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                    ) =>
                {
                    self.advance();
                }
                _ => break,
            }
        }

        Ok((
            Span {
                start: set_tok.span.start,
                end,
            },
            assignments,
        ))
    }

    /// Parse MySQL `ON DUPLICATE KEY UPDATE col = expr, ...`. Rewinds and
    /// returns None when the lookahead is not exactly ON DUPLICATE KEY
    /// UPDATE (DUPLICATE lexes as an identifier between three keywords).
    fn try_parse_on_duplicate_key_update(
        &mut self,
    ) -> crate::error::ParseResult<Option<crate::ast::AstOnDuplicateKeyUpdate>> {
        use crate::error::ExpectInvariant;

        let saved_idx = self.idx;
        let on_tok = match self.peek() {
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::On)) => self
                .advance()
                .expect_invariant("ON keyword confirmed by peek"),
            _ => return Ok(None),
        };

        // DUPLICATE (identifier), KEY, UPDATE — rewind on any mismatch.
        match self.peek() {
            Some(tok)
                if matches!(tok.kind, TokenKind::Identifier { .. })
                    && tok.lexeme(self.source).eq_ignore_ascii_case("DUPLICATE") =>
            {
                self.advance();
            }
            _ => {
                self.idx = saved_idx;
                return Ok(None);
            }
        }
        match self.peek() {
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Key)) => {
                self.advance();
            }
            _ => {
                self.idx = saved_idx;
                return Ok(None);
            }
        }
        let update_tok = match self.peek() {
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Update)) => {
                self.advance().expect_invariant("UPDATE confirmed by peek")
            }
            _ => {
                self.idx = saved_idx;
                return Ok(None);
            }
        };

        let keywords_span = Span {
            start: on_tok.span.start,
            end: update_tok.span.end,
        };

        // Assignments: col = expr, ... (RHS may use VALUES(col) / alias.col).
        let mut assignments: Vec<(String, AstExpr)> = Vec::new();
        let mut end = keywords_span.end;
        loop {
            let col_name = match self.peek() {
                Some(tok)
                    if matches!(
                        tok.kind,
                        TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                    ) =>
                {
                    let name = tok.lexeme(self.source).to_string();
                    self.advance();
                    name
                }
                _ => break,
            };

            match self.peek() {
                Some(tok)
                    if matches!(tok.kind, TokenKind::Operator(crate::lexer::Operator::Eq)) =>
                {
                    self.advance();
                }
                _ => {
                    return Err(ParseError::new(
                        self.current_span(),
                        crate::error::ParseErrorKind::InvalidStatement {
                            message: format!(
                                "Expected '=' after column name '{}' in ON DUPLICATE KEY UPDATE",
                                col_name
                            ),
                        },
                    ));
                }
            }

            let expr = self.parse_expr()?;
            end = expr.span().end;
            assignments.push((col_name, expr));

            match self.peek() {
                Some(tok)
                    if matches!(
                        tok.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                    ) =>
                {
                    self.advance();
                }
                _ => break,
            }
        }

        Ok(Some(crate::ast::AstOnDuplicateKeyUpdate {
            node_id: self.id_gen.next(),
            span: Span {
                start: keywords_span.start,
                end,
            },
            keywords_span,
            assignments,
        }))
    }

    /// Parse an INSERT statement with Result-based error handling.
    /// Automatically detects and routes to multi-insert parser if ALL/FIRST is present.
    pub(crate) fn try_parse_insert_stmt_in_mode(&mut self) -> crate::error::ParseResult<AstStmt> {
        use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResultExt};

        let kw = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["INSERT".to_string()])?; // INSERT
        let keyword_span = kw.span;
        if self.dialect.insert_takes_bulk() && self.word_at(self.idx, "BULK") {
            return self.parse_insert_bulk(keyword_span);
        }
        let mut span = keyword_span;
        let mut overwrite_span: Option<Span> = None;
        let mut replace_span: Option<Span> = None;

        // MySQL: LOW_PRIORITY / HIGH_PRIORITY / IGNORE modifiers. These lex
        // as unquoted identifiers and are MySQL reserved words, so lexeme
        // matching cannot collide with a table name.
        let (priority, ignore_span) = if self.dialect.supports_insert_modifiers() {
            let (p, i, end) = self.parse_insert_modifiers(span.end);
            span.end = end;
            (p, i)
        } else {
            (None, None)
        };
        let top = match self.dialect.insert_takes_top() {
            true => self.try_parse_top_clause()?,
            false => None,
        };
        if let Some(top) = &top {
            span.end = top.span.end;
        }

        // Databricks: WITH SCHEMA EVOLUTION, before INTO or OVERWRITE.
        let with_schema_evolution_span = self
            .words_end(self.idx, &["WITH", "SCHEMA", "EVOLUTION"])
            .map(|end| Span {
                start: self.tokens[self.idx].span.start,
                end: self.tokens[end - 1].span.end,
            });
        if let Some(clause) = with_schema_evolution_span {
            self.idx += 3;
            span.end = clause.end;
        }

        // Databricks, in a flow: INSERT ONCE INTO.
        let once_span = self
            .words_end(self.idx, &["ONCE", "INTO"])
            .map(|_| self.tokens[self.idx].span);
        if let Some(once) = once_span {
            self.idx += 1;
            span.end = once.end;
        }

        // Optional OVERWRITE keyword
        if let Some(tok) = self.peek() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("OVERWRITE") {
                let ow = self
                    .advance()
                    .expect_invariant("OVERWRITE keyword confirmed by peek");
                overwrite_span = Some(ow.span);
                span.end = ow.span.end;
            }
        }

        // Optional OR REPLACE (Databricks: INSERT OR REPLACE INTO ...)
        if overwrite_span.is_none() {
            replace_span = self.parse_or_clause(&[AstOrWord::Replace])?.or_replace();
            if let Some(clause) = replace_span {
                span.end = clause.end;
            }
        }

        // DETECTION: Check if this is a multi-table INSERT (ALL/FIRST)
        if let Some(tok) = self.peek() {
            if matches!(
                tok.kind,
                TokenKind::Keyword(Keyword::All) | TokenKind::Keyword(Keyword::First)
            ) {
                // This is a multi-insert. Rewind and delegate to multi-insert parser.
                self.idx = self.idx.saturating_sub(1); // Back up past INSERT
                if overwrite_span.is_some() {
                    self.idx = self.idx.saturating_sub(1); // Back up past OVERWRITE too
                }

                return self.try_parse_multi_insert_stmt();
            }
        }

        // Parse target table, optional PARTITION selection, optional table
        // hints, and optional column list
        let target =
            self.parse_insert_target_and_columns(span.end, overwrite_span.is_some(), true)?;
        let InsertTargetParsed {
            target_table,
            target_node_id,
            target_alias_span,
            target_call,
            partition_span,
            partition,
            columns_span,
            columns,
            column_count: _column_count,
            by_name_span,
            end: updated_end,
            into_span: into_kw_span,
            table_keyword_span,
            table_hints,
            once_span: once_after_into,
            deleting,
        } = target;
        span.end = updated_end;

        // VALIDATION: INSERT statement requires INTO with target table
        if target_table.is_none() {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::MissingClause {
                    clause: "INSERT statement requires INTO clause with target table".to_string(),
                },
            ));
        }

        // Databricks: REPLACE WHERE | USING | ON before the source.
        let replace = match deleting {
            Some(clause) => Some(clause),
            None => self.parse_insert_replace()?,
        };
        if let Some(clause) = &replace {
            span.end = span.end.max(clause.span().end);
        }

        // PostgreSQL: Parse optional OVERRIDING { SYSTEM | USER } VALUE
        let mut overriding_value_span: Option<crate::Span> = None;
        if let Some(tok) = self.peek() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("OVERRIDING") {
                let ov_tok = self
                    .advance()
                    .expect_invariant("OVERRIDING confirmed by peek");
                let ov_start = ov_tok.span.start;
                // Expect SYSTEM or USER
                let _kind_tok = self.advance().ok_or_eof(
                    self.current_span(),
                    vec!["SYSTEM".to_string(), "USER".to_string()],
                )?;
                // Expect VALUE (singular, not VALUES)
                let value_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["VALUE".to_string()])?;
                let ov_span = crate::Span {
                    start: ov_start,
                    end: value_tok.span.end,
                };
                overriding_value_span = Some(ov_span);
                span.end = ov_span.end;
            }
        }

        // MSSQL: Parse optional OUTPUT clause before VALUES/SELECT body
        let output = self.try_parse_output_clause(&[
            Keyword::Values,
            Keyword::Select,
            Keyword::With,
            Keyword::Default,
            Keyword::Returning,
        ])?;
        if let Some(ref out) = output {
            span.end = out.span.end;
        }

        // Parse body naturally: VALUES or SELECT query
        let body_start = self.current_span().end;
        let body = self.parse_insert_body_natural()?;

        if let Some(ref bs) = body.body_span {
            span.end = bs.end;
        }

        // VALIDATION: INSERT requires VALUES, DEFAULT VALUES, or SELECT
        if body.body_span.is_none()
            && !matches!(body.source_kind, AstInsertSourceKind::DefaultValues)
        {
            return Err(ParseError::new(
                Span {
                    start: body_start,
                    end: body_start,
                },
                ParseErrorKind::MissingClause {
                    clause: "INSERT statement requires VALUES clause or SELECT query".to_string(),
                },
            ));
        }

        // Column list and VALUES counts tracked but not validated
        // Snowflake runtime will validate column count matching

        // MySQL 8.0.19 row alias: VALUES (...) AS alias [(col, ...)].
        // Only valid after a VALUES body; rewinds if AS is not followed by
        // an identifier.
        let mut row_alias_span: Option<Span> = None;
        let mut row_alias: Option<crate::ast::AstInsertRowAlias> = None;
        if matches!(body.source_kind, AstInsertSourceKind::Values) {
            if let Some(tok) = self.peek() {
                if matches!(tok.kind, TokenKind::Keyword(Keyword::As)) {
                    let saved_idx = self.idx;
                    let as_tok = self.advance().expect_invariant("AS confirmed by peek");
                    match self.peek() {
                        Some(alias_tok)
                            if matches!(alias_tok.kind, TokenKind::Identifier { .. }) =>
                        {
                            let alias = self
                                .advance()
                                .expect_invariant("alias identifier confirmed by peek");
                            let mut alias_end = alias.span.end;
                            let alias = crate::ast::AstIdentifier {
                                node_id: self.id_gen.next(),
                                span: alias.span,
                                kind: crate::ast::AstIdentifierKind::Name,
                                templated: None,
                            };
                            let mut columns: Vec<crate::ast::AstIdentifier> = Vec::new();
                            // Optional column-alias list: (x, y)
                            if let Some(lp) = self.peek() {
                                if matches!(
                                    lp.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                                ) {
                                    let mut depth: usize = 0;
                                    while let Some(t) = self.advance() {
                                        match t.kind {
                                            TokenKind::Punctuation(
                                                crate::lexer::Punctuation::LParen,
                                            ) => depth += 1,
                                            TokenKind::Punctuation(
                                                crate::lexer::Punctuation::RParen,
                                            ) => {
                                                depth -= 1;
                                                if depth == 0 {
                                                    alias_end = t.span.end;
                                                    break;
                                                }
                                            }
                                            TokenKind::Identifier { .. }
                                            | TokenKind::Keyword(_)
                                                if depth == 1 =>
                                            {
                                                columns.push(crate::ast::AstIdentifier {
                                                    node_id: self.id_gen.next(),
                                                    span: t.span,
                                                    kind: crate::ast::AstIdentifierKind::Name,
                                                    templated: None,
                                                });
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            row_alias_span = Some(Span {
                                start: as_tok.span.start,
                                end: alias_end,
                            });
                            row_alias = Some(crate::ast::AstInsertRowAlias { alias, columns });
                            span.end = alias_end;
                        }
                        _ => {
                            self.idx = saved_idx;
                        }
                    }
                }
            }
        }

        // Parse optional ON CONFLICT clause (PostgreSQL upsert)
        let on_conflict = self.try_parse_on_conflict()?;
        if let Some(ref oc) = on_conflict {
            span.end = oc.span.end;
        }

        // Parse optional ON DUPLICATE KEY UPDATE clause (MySQL upsert).
        // Disjoint from ON CONFLICT — both rewind cleanly on mismatch.
        let on_duplicate_key_update = self.try_parse_on_duplicate_key_update()?;
        if let Some(ref odku) = on_duplicate_key_update {
            span.end = odku.span.end;
        }

        // Parse optional RETURNING clause (PostgreSQL)
        let returning = self.try_parse_returning()?;
        if let Some(ref ret) = returning {
            span.end = ret.span.end;
        }

        let mut stmt = crate::parser::sql_stmt::build_insert(
            self.id_gen.next(),
            span,
            keyword_span,
            overwrite_span,
            target_table,
            target_node_id,
            target_alias_span,
            columns_span,
            body.body_span,
            body.source_kind,
            body.values_node_id,
            body.values_span,
            body.values_rows_spans,
            body.values_rows,
            body.query_span,
            body.query,
        );
        stmt.into_span = into_kw_span;
        stmt.table_keyword_span = table_keyword_span;
        stmt.columns = columns;
        stmt.by_name_span = by_name_span;
        stmt.values_keyword_span = body.values_keyword_span;
        stmt.execute = body.execute;
        stmt.output = output;
        stmt.returning = returning;
        stmt.on_conflict = on_conflict;
        stmt.overriding_value_span = overriding_value_span;
        stmt.default_values_span = body.default_values_span;
        stmt.replace_span = replace_span;
        stmt.table_hints = table_hints;
        stmt.priority = priority;
        stmt.ignore_span = ignore_span;
        stmt.top = top;
        stmt.partition_span = partition_span;
        stmt.partition = partition;
        stmt.target_call = target_call;
        stmt.row_alias_span = row_alias_span;
        stmt.row_alias = row_alias;
        stmt.set_clause_span = body.set_clause_span;
        stmt.set_assignments = body.set_assignments;
        stmt.on_duplicate_key_update = on_duplicate_key_update;
        stmt.values_row_constructor = body.values_row_constructor;
        stmt.with_schema_evolution_span = with_schema_evolution_span;
        stmt.once_span = once_span.or(once_after_into);
        // The alias of a parenthesized query a `REPLACE ON` reads.
        if matches!(replace, Some(crate::ast::AstInsertReplace::On { .. }))
            && matches!(stmt.source_kind, AstInsertSourceKind::Query)
        {
            let at = self.words_end(self.idx, &["AS"]).unwrap_or(self.idx);
            let alias = self.tokens.get(at).filter(|t| {
                matches!(t.kind, TokenKind::Identifier { .. })
                    && self.tokens[self.idx - 1].kind
                        == TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            });
            if let Some(alias) = alias {
                stmt.source_alias_span = Some(Span {
                    start: self.tokens[self.idx].span.start,
                    end: alias.span.end,
                });
                stmt.source_alias_name_span = Some(alias.span);
                stmt.span.end = alias.span.end;
                self.idx = at + 1;
            }
        }
        stmt.replace = replace;
        Ok(AstStmt::Insert(Box::new(stmt)))
    }

    /// `BULK name (column_definition, …) [WITH (option, …)]` after T-SQL's
    /// `INSERT`. A definition list that holds anything but columns does not
    /// parse.
    fn parse_insert_bulk(&mut self, keyword_span: Span) -> crate::error::ParseResult<AstStmt> {
        use crate::error::{ExpectInvariant, ParseError, ParseErrorKind};
        let invalid = |at: Span, message: &str| {
            ParseError::new(
                at,
                ParseErrorKind::InvalidSyntax {
                    message: message.to_string(),
                },
            )
        };
        let bulk_span = self.advance().expect_invariant("BULK after word_at").span;
        let target_node_id = self.id_gen.next();
        let target = self.parse_object_ref()?;
        let open = self.idx;
        let close = self
            .parens_end(open)
            .ok_or_else(|| invalid(self.current_span(), "Expected ( column definitions )"))?;
        let elements = self.parse_create_table_columns_and_constraints(open + 1, close - 1);
        let columns_span = self
            .tokens_span(open, close)
            .expect_invariant("the definitions' parentheses");
        let only_columns = elements.constraints.is_empty()
            && elements.like_elements.is_empty()
            && elements.periods.is_empty()
            && !elements.columns.is_empty();
        if !only_columns {
            return Err(invalid(columns_span, "Expected column definitions only"));
        }
        self.idx = close;
        let mut span = Span {
            start: keyword_span.start,
            end: columns_span.end,
        };
        let options = self
            .words_end(self.idx, &["WITH"])
            .and_then(|open| Some((open, self.parens_end(open)?)));
        let (options, options_span) = match options {
            Some((open, past)) => {
                let entries = self.property_list_entries(open);
                let options_span = self.tokens_span(self.idx, past);
                self.idx = past;
                (entries, options_span)
            }
            None => (Vec::new(), None),
        };
        if let Some(options) = options_span {
            span.end = options.end;
        }
        let mut stmt = crate::parser::sql_stmt::build_insert(
            self.id_gen.next(),
            span,
            keyword_span,
            None,
            Some(target),
            target_node_id,
            None,
            None,
            None,
            AstInsertSourceKind::Bulk,
            self.id_gen.next(),
            None,
            Vec::new(),
            Vec::new(),
            None,
            None,
        );
        stmt.bulk = Some(Box::new(crate::ast::AstInsertBulk {
            bulk_span,
            columns: elements.columns,
            columns_span,
            options,
            options_span,
        }));
        Ok(AstStmt::Insert(Box::new(stmt)))
    }

    /// Consume MySQL INSERT/REPLACE modifiers (LOW_PRIORITY / HIGH_PRIORITY /
    /// IGNORE). Returns (priority, ignore_span, updated_end). Caller has
    /// checked `supports_insert_modifiers()`.
    fn parse_insert_modifiers(
        &mut self,
        span_end: u32,
    ) -> (Option<crate::ast::AstInsertPriority>, Option<Span>, u32) {
        let mut priority: Option<crate::ast::AstInsertPriority> = None;
        let mut ignore_span: Option<Span> = None;
        let mut end = span_end;

        while let Some(tok) = self.peek() {
            if !matches!(
                tok.kind,
                TokenKind::Identifier {
                    kind: crate::lexer::IdentifierKind::Unquoted,
                    ..
                }
            ) {
                break;
            }
            let lex = tok.lexeme(self.source);
            if priority.is_none() && lex.eq_ignore_ascii_case("LOW_PRIORITY") {
                let t = self
                    .advance()
                    .expect_invariant("LOW_PRIORITY confirmed by peek");
                priority = Some(crate::ast::AstInsertPriority::Low { span: t.span });
                end = t.span.end;
            } else if priority.is_none() && lex.eq_ignore_ascii_case("HIGH_PRIORITY") {
                let t = self
                    .advance()
                    .expect_invariant("HIGH_PRIORITY confirmed by peek");
                priority = Some(crate::ast::AstInsertPriority::High { span: t.span });
                end = t.span.end;
            } else if ignore_span.is_none() && lex.eq_ignore_ascii_case("IGNORE") {
                let t = self.advance().expect_invariant("IGNORE confirmed by peek");
                ignore_span = Some(t.span);
                end = t.span.end;
            } else {
                break;
            }
        }

        (priority, ignore_span, end)
    }

    /// Parse a MySQL REPLACE statement (row-level delete-then-insert).
    ///
    /// REPLACE [LOW_PRIORITY] [INTO] tbl [PARTITION (...)]
    ///     { [(cols)] {VALUES|VALUE} (...), ... | SET col = expr, ... | SELECT ... }
    ///
    /// No IGNORE, no ON DUPLICATE KEY UPDATE, no row alias.
    pub(crate) fn try_parse_replace_into_stmt(&mut self) -> crate::error::ParseResult<AstStmt> {
        use crate::error::{ParseError, ParseErrorKind, ParseResultExt};

        let kw = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["REPLACE".to_string()])?; // REPLACE
        let keyword_span = kw.span;
        let mut span = keyword_span;

        let priority = if self.dialect.supports_insert_modifiers() {
            let (p, _ignore, end) = self.parse_insert_modifiers(span.end);
            span.end = end;
            p
        } else {
            None
        };

        let target = self.parse_insert_target_and_columns(span.end, false, false)?;
        let InsertTargetParsed {
            target_table,
            target_node_id,
            target_alias_span,
            target_call: _,
            partition_span,
            partition,
            columns_span,
            columns,
            column_count: _column_count,
            by_name_span,
            end: updated_end,
            into_span,
            table_keyword_span: _table_keyword_span,
            table_hints: _table_hints,
            once_span: _,
            deleting: _,
        } = target;
        span.end = updated_end;

        if target_table.is_none() {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::MissingClause {
                    clause: "REPLACE statement requires a target table".to_string(),
                },
            ));
        }
        if let Some(by_name) = by_name_span {
            return Err(ParseError::new(
                by_name,
                ParseErrorKind::InvalidStatement {
                    message: "REPLACE takes a column list, not BY NAME".to_string(),
                },
            ));
        }

        let body_start = self.current_span().end;
        let body = self.parse_insert_body_natural()?;
        if let Some(ref bs) = body.body_span {
            span.end = bs.end;
        }

        if body.body_span.is_none() {
            return Err(ParseError::new(
                Span {
                    start: body_start,
                    end: body_start,
                },
                ParseErrorKind::MissingClause {
                    clause: "REPLACE statement requires VALUES, SET, or a SELECT query".to_string(),
                },
            ));
        }

        Ok(AstStmt::ReplaceInto(Box::new(crate::ast::AstReplaceInto {
            node_id: self.id_gen.next(),
            span,
            keyword_span,
            priority,
            into_span,
            target_table,
            target_node_id,
            target_alias_span,
            partition_span,
            partition,
            columns_span,
            columns,
            body_span: body.body_span,
            source_kind: body.source_kind,
            values_node_id: body.values_node_id,
            values_span: body.values_span,
            values_keyword_span: body.values_keyword_span,
            values_rows_spans: body.values_rows_spans,
            values_rows: body.values_rows,
            values_row_constructor: body.values_row_constructor,
            query_span: body.query_span,
            query: body.query,
            set_clause_span: body.set_clause_span,
            set_assignments: body.set_assignments,
        })))
    }

    /// `PARTITION ( item, … )` after an `INSERT`'s or a `REPLACE`'s target:
    /// each item a name, with `= value` where one is written.
    pub(crate) fn parse_insert_partition(
        &mut self,
    ) -> crate::error::ParseResult<crate::ast::AstInsertPartition> {
        use crate::lexer::{Operator, Punctuation};
        let keyword = self
            .advance()
            .expect_invariant("PARTITION keyword confirmed by the caller");
        let start = keyword.span.start;
        let expected = |p: &Self, what: &str| {
            ParseError::new(
                p.current_span(),
                crate::error::ParseErrorKind::InvalidSyntax {
                    message: format!("PARTITION ( … ) expects {what}"),
                },
            )
        };
        if !self
            .peek()
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
        {
            return Err(expected(self, "`(`"));
        }
        self.advance();
        let mut items = Vec::new();
        loop {
            if !self.is_word_at(self.idx) {
                return Err(expected(self, "a name"));
            }
            let name = self.advance().expect_invariant("a word checked above").span;
            let value = match self
                .peek()
                .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::Eq)))
            {
                true => {
                    self.advance();
                    Some(self.parse_expr()?)
                }
                false => None,
            };
            items.push(crate::ast::AstInsertPartitionItem { name, value });
            if self
                .peek()
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)))
            {
                self.advance();
                continue;
            }
            if self
                .peek()
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)))
            {
                let close = self.advance().expect_invariant("`)` peeked above");
                return Ok(crate::ast::AstInsertPartition {
                    span: Span {
                        start,
                        end: close.span.end,
                    },
                    items,
                });
            }
            return Err(expected(self, "`,` or `)`"));
        }
    }

    /// Helper to parse a WHEN clause in multi-insert.
    fn parse_multi_insert_when_clause(
        &mut self,
    ) -> crate::error::ParseResult<(AstMultiInsertWhenClause, u32)> {
        use crate::error::ParseResultExt;
        let when_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["WHEN".to_string()])?;
        let when_span = when_tok.span;

        // Parse condition until THEN
        let cond_start_idx = self.idx;
        while let Some(t) = self.peek() {
            if t.lexeme(self.source).eq_ignore_ascii_case("THEN") {
                break;
            }
            let _ = self.advance();
        }
        let cond_end_idx = self.idx;
        let mut condition_span: Option<Span> = None;
        if cond_end_idx > cond_start_idx {
            let first = &self.tokens[cond_start_idx];
            let last = &self.tokens[cond_end_idx - 1];
            condition_span = Some(Span {
                start: first.span.start,
                end: last.span.end,
            });
        }

        let then_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["THEN".to_string()])?;
        let then_span = then_tok.span;
        let mut span_end = then_span.end;

        // Parse one or more INTO clauses
        let mut w_into = Vec::new();
        while self
            .peek()
            .is_some_and(|next| matches!(next.kind, TokenKind::Keyword(Keyword::Into)))
        {
            let into = self.parse_multi_insert_into_clause()?;
            span_end = multi_insert_into_end(&into);
            w_into.push(into);
        }

        Ok((
            AstMultiInsertWhenClause {
                node_id: self.id_gen.next(),
                when_span,
                condition_span,
                then_span,
                into_clauses: w_into,
            },
            span_end,
        ))
    }

    /// Helper to parse ELSE INTO clauses in multi-insert.
    fn parse_multi_insert_else_clauses(
        &mut self,
    ) -> crate::error::ParseResult<(Vec<AstMultiInsertIntoClause>, u32)> {
        let else_tok = self.advance().expect_invariant(
            "ELSE keyword confirmed before calling parse_multi_insert_else_clauses",
        );
        let mut span_end = else_tok.span.end;
        let mut else_into_clauses = Vec::new();

        while self
            .peek()
            .is_some_and(|next| matches!(next.kind, TokenKind::Keyword(Keyword::Into)))
        {
            let into = self.parse_multi_insert_into_clause()?;
            span_end = multi_insert_into_end(&into);
            else_into_clauses.push(into);
        }

        Ok((else_into_clauses, span_end))
    }

    /// Parse a multi-table INSERT statement with Result-based error handling.
    /// Handles: INSERT [OVERWRITE] {ALL|FIRST} INTO ... INTO ... SELECT ...
    pub(crate) fn try_parse_multi_insert_stmt(&mut self) -> crate::error::ParseResult<AstStmt> {
        use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResultExt};

        let kw = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["INSERT".to_string()])?; // INSERT
        let keyword_span = kw.span;
        let mut span = keyword_span;
        let mut overwrite_span: Option<Span> = None;

        // Optional OVERWRITE
        if let Some(tok) = self.peek() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("OVERWRITE") {
                let ow = self
                    .advance()
                    .expect_invariant("OVERWRITE keyword confirmed by peek");
                overwrite_span = Some(ow.span);
                span.end = ow.span.end;
            }
        }

        // Mode: ALL or FIRST (required)
        let mode_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["ALL or FIRST".to_string()])?;
        let mode_span = mode_tok.span;
        let written_mode = match &mode_tok.kind {
            TokenKind::Keyword(Keyword::All) => AstMultiInsertMode::UnconditionalAll,
            TokenKind::Keyword(Keyword::First) => AstMultiInsertMode::ConditionalFirst,
            _ => {
                return Err(ParseError::new(
                    mode_tok.span,
                    ParseErrorKind::InvalidSyntax {
                        message: format!(
                            "Expected ALL or FIRST after INSERT [OVERWRITE], found: {}",
                            mode_tok.lexeme(self.source)
                        ),
                    },
                ));
            }
        };
        span.end = mode_span.end;

        let mut into_clauses = Vec::new();
        let mut when_clauses = Vec::new();
        let mut else_into_clauses = Vec::new();

        // Parse INTO/WHEN/ELSE blocks until we hit the subquery (SELECT)
        while let Some(tok) = self.peek() {
            match &tok.kind {
                TokenKind::Keyword(Keyword::Into) => {
                    let into = self.parse_multi_insert_into_clause()?;
                    span.end = multi_insert_into_end(&into);
                    into_clauses.push(into);
                }
                TokenKind::Keyword(Keyword::When) => {
                    let (when_clause, end) = self.parse_multi_insert_when_clause()?;
                    span.end = end;
                    when_clauses.push(when_clause);
                }
                TokenKind::Keyword(Keyword::Else) => {
                    let (else_clauses, end) = self.parse_multi_insert_else_clauses()?;
                    span.end = end;
                    else_into_clauses = else_clauses;
                }
                TokenKind::Keyword(Keyword::Select) => break,
                _ => {
                    let _ = self.advance();
                }
            }
        }

        // Parse trailing subquery (SELECT statement)
        let mut subquery: Option<Box<crate::ast::AstStmt>> = None;
        if let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Select)) {
                if let Ok(select) = self.try_parse_set_or_select_stmt() {
                    span.end = select.span().end;
                    subquery = Some(Box::new(select));
                }
            }
        }

        let stmt = AstMultiInsert {
            node_id: self.id_gen.next(),
            span,
            keyword_span,
            overwrite_span,
            // `ALL` with `WHEN` branches writes each row to every branch
            // whose condition holds; with none, to every `INTO`.
            mode: match (written_mode, when_clauses.is_empty()) {
                (AstMultiInsertMode::UnconditionalAll, true) => {
                    AstMultiInsertMode::UnconditionalAll
                }
                (AstMultiInsertMode::UnconditionalAll, false)
                | (AstMultiInsertMode::ConditionalAll, _) => AstMultiInsertMode::ConditionalAll,
                (AstMultiInsertMode::ConditionalFirst, _) => AstMultiInsertMode::ConditionalFirst,
            },
            mode_span,
            into_clauses,
            when_clauses,
            else_into_clauses,
            subquery,
        };
        Ok(AstStmt::MultiInsert(Box::new(stmt)))
    }

    fn parse_multi_insert_into_clause(
        &mut self,
    ) -> crate::error::ParseResult<AstMultiInsertIntoClause> {
        use crate::error::ParseResultExt;
        let into_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["INTO".to_string()])?;
        let into_span = into_tok.span;
        let mut target_table: Option<AstObjectRef> = None;
        let mut columns_span: Option<Span> = None;

        // Capture target table until we see '(', VALUES, WHEN/ELSE, or SELECT.
        let start_idx = self.idx;
        while let Some(t) = self.peek() {
            match &t.kind {
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                | TokenKind::Keyword(Keyword::Values)
                | TokenKind::Keyword(Keyword::When)
                | TokenKind::Keyword(Keyword::Else)
                | TokenKind::Keyword(Keyword::Select)
                | TokenKind::Keyword(Keyword::Into)
                | TokenKind::Eof
                | TokenKind::Punctuation(crate::lexer::Punctuation::Semi) => break,
                _ => {
                    let _ = self.advance();
                }
            }
        }
        let end_idx = self.idx;
        if end_idx > start_idx {
            let node_id = self.id_gen.next();
            let (target, _) = self.dml_target(start_idx, end_idx, DmlTargetAlias::AfterAs, node_id);
            target_table = Some(target);
        }

        // Optional column list starting with '('.
        let mut columns: Vec<AstExpr> = Vec::new();
        if let Some(tok) = self.peek() {
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            ) {
                let open = self.idx;
                let start = tok.span.start;
                let mut depth: usize = 0;
                while let Some(t) = self.advance() {
                    match t.kind {
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => depth += 1,
                        TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                            depth -= 1;
                            if depth == 0 {
                                columns_span = Some(Span {
                                    start,
                                    end: t.span.end,
                                });
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if columns_span.is_some() {
                    columns = self.insert_column_entries(open, self.idx - 1);
                }
            }
        }

        // Optional VALUES clause: its rows, read as an INSERT's are.
        let mut values_keyword_span: Option<Span> = None;
        let mut values_rows_spans: Vec<Span> = Vec::new();
        let mut values_rows: Vec<Vec<AstExpr>> = Vec::new();
        if let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Values)) {
                values_keyword_span = Some(tok.span);
                let _ = self.advance(); // VALUES
                while let Some((row, row_span)) = self.parse_values_row()? {
                    values_rows.push(row);
                    values_rows_spans.push(row_span);
                    let more = self.peek().is_some_and(|t| {
                        matches!(
                            t.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                        )
                    });
                    if !more {
                        break;
                    }
                    let _ = self.advance(); // ,
                }
            }
        }

        Ok(AstMultiInsertIntoClause {
            node_id: self.id_gen.next(),
            into_span,
            target_table,
            columns_span,
            columns,
            values_keyword_span,
            values_rows_spans,
            values_rows,
        })
    }

    /// The entries of the column list whose `(` is the token at `open` and
    /// whose `)` is the token at `close`, each read as a MERGE insert's
    /// column is. Empty where an entry is not one expression. The parser is
    /// left where it was.
    pub(crate) fn insert_column_entries(&mut self, open: usize, close: usize) -> Vec<AstExpr> {
        let resume = self.idx;
        self.idx = open + 1;
        let mut entries = Vec::new();
        let mut complete = self.idx == close;
        while !complete {
            let Ok(entry) = self.parse_primary_expr_in_mode() else {
                break;
            };
            entries.push(entry);
            complete = self.idx == close;
            let separated = self.idx < close
                && self.peek().is_some_and(|t| {
                    matches!(
                        t.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                    )
                });
            if !complete && !separated {
                break;
            }
            if separated {
                self.idx += 1;
            }
        }
        self.idx = resume;
        if complete {
            entries
        } else {
            Vec::new()
        }
    }

    /// Parse optional ON CONFLICT clause (PostgreSQL upsert).
    ///
    /// Syntax:
    ///   ON CONFLICT [ (column, ...) | ON CONSTRAINT constraint_name ]
    ///     DO NOTHING | DO UPDATE SET col = expr, ... [ WHERE condition ]
    ///
    /// Returns None if no ON CONFLICT clause is found.
    fn try_parse_on_conflict(&mut self) -> crate::error::ParseResult<Option<AstOnConflict>> {
        // Check for ON keyword followed by CONFLICT identifier
        let _on_tok = match self.peek() {
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::On)) => tok,
            _ => return Ok(None),
        };

        // Peek ahead to check if this is ON CONFLICT (not just ON something else)
        let saved_idx = self.idx;
        let on_tok_saved = self.advance().expect_invariant("ON keyword after peek");
        let on_start = on_tok_saved.span.start;

        match self.peek() {
            Some(tok)
                if matches!(tok.kind, TokenKind::Identifier { .. })
                    && tok.lexeme(self.source).eq_ignore_ascii_case("CONFLICT") =>
            {
                self.advance(); // consume CONFLICT
            }
            _ => {
                // Not ON CONFLICT — rewind
                self.idx = saved_idx;
                return Ok(None);
            }
        }

        let on_conflict_span = Span {
            start: on_start,
            end: self.tokens[self.idx - 1].span.end,
        };

        // Parse optional conflict target: (columns) or ON CONSTRAINT name
        let target = self.parse_conflict_target()?;

        // Parse DO NOTHING or DO UPDATE SET ...
        // Expect DO keyword
        let do_tok = match self.peek() {
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Do)) => {
                self.advance().expect_invariant("DO keyword")
            }
            _ => {
                return Err(ParseError::new(
                    self.current_span(),
                    crate::error::ParseErrorKind::InvalidStatement {
                        message: "Expected DO after ON CONFLICT target".to_string(),
                    },
                ));
            }
        };

        // Check for NOTHING or UPDATE
        let action = match self.peek() {
            Some(tok)
                if matches!(tok.kind, TokenKind::Identifier { .. })
                    && tok.lexeme(self.source).eq_ignore_ascii_case("NOTHING") =>
            {
                let nothing_tok = self.advance().expect_invariant("NOTHING");
                AstConflictAction::DoNothing(Span {
                    start: do_tok.span.start,
                    end: nothing_tok.span.end,
                })
            }
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Update)) => {
                let update_tok = self.advance().expect_invariant("UPDATE");

                // Expect SET
                match self.peek() {
                    Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Set)) => {
                        self.advance(); // consume SET
                    }
                    _ => {
                        return Err(ParseError::new(
                            self.current_span(),
                            crate::error::ParseErrorKind::InvalidStatement {
                                message: "Expected SET after DO UPDATE".to_string(),
                            },
                        ));
                    }
                }

                // The SET items, read as an UPDATE's are.
                let set_items = crate::parser::sql_stmt::parse_update_set_assignments(self)?;

                // Parse optional WHERE clause
                let where_clause = match self.peek() {
                    Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Where)) => {
                        self.advance(); // consume WHERE
                        Some(Box::new(self.parse_expr()?))
                    }
                    _ => None,
                };

                let do_update_span = Span {
                    start: do_tok.span.start,
                    end: where_clause
                        .as_ref()
                        .map(|w| w.span().end)
                        .or_else(|| set_items.last().map(|a| a.span.end))
                        .unwrap_or(update_tok.span.end),
                };

                AstConflictAction::DoUpdate {
                    do_update_span,
                    set_items,
                    where_clause,
                }
            }
            _ => {
                return Err(ParseError::new(
                    self.current_span(),
                    crate::error::ParseErrorKind::InvalidStatement {
                        message: "Expected NOTHING or UPDATE after DO".to_string(),
                    },
                ));
            }
        };

        let span_end = match &action {
            AstConflictAction::DoNothing(s) => s.end,
            AstConflictAction::DoUpdate { do_update_span, .. } => do_update_span.end,
        };

        Ok(Some(AstOnConflict {
            node_id: self.id_gen.next(),
            on_conflict_span,
            target,
            action,
            span: Span {
                start: on_start,
                end: span_end,
            },
        }))
    }

    /// Parse conflict target: (column_or_expr_list) [WHERE predicate] or ON CONSTRAINT constraint_name
    ///
    /// PostgreSQL grammar:
    ///   conflict_target:
    ///       ( { index_column_name | ( index_expression ) } [ COLLATE collation ] [ opclass ] [, ...] ) [ WHERE index_predicate ]
    ///       ON CONSTRAINT constraint_name
    fn parse_conflict_target(&mut self) -> crate::error::ParseResult<Option<AstConflictTarget>> {
        match self.peek() {
            // (column_or_expr, ...)
            Some(tok)
                if matches!(
                    tok.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                ) =>
            {
                self.advance(); // consume (
                let mut items: Vec<AstConflictTargetItem> = Vec::new();
                loop {
                    match self.peek() {
                        Some(tok)
                            if matches!(
                                tok.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                            ) =>
                        {
                            self.advance(); // consume )
                            break;
                        }
                        Some(tok)
                            if matches!(
                                tok.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                            ) =>
                        {
                            self.advance(); // consume comma
                        }
                        Some(_) => {
                            let item = self.parse_conflict_target_item()?;
                            items.push(item);
                        }
                        None => {
                            return Err(ParseError::new(
                                self.current_span(),
                                crate::error::ParseErrorKind::InvalidStatement {
                                    message: "Unexpected end of input in ON CONFLICT target"
                                        .to_string(),
                                },
                            ));
                        }
                    }
                }

                // Parse optional WHERE predicate (for partial index inference)
                let where_predicate = match self.peek() {
                    Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Where)) => {
                        self.advance(); // consume WHERE
                        Some(Box::new(self.parse_expr()?))
                    }
                    _ => None,
                };

                Ok(Some(AstConflictTarget::Columns {
                    items,
                    where_predicate,
                }))
            }
            // ON CONSTRAINT constraint_name
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::On)) => {
                let saved = self.idx;
                self.advance(); // consume ON
                match self.peek() {
                    Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::Constraint)) => {
                        self.advance(); // consume CONSTRAINT
                        match self.peek() {
                            Some(tok)
                                if matches!(
                                    tok.kind,
                                    TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                                ) =>
                            {
                                let name = tok.lexeme(self.source).to_string();
                                self.advance();
                                Ok(Some(AstConflictTarget::Constraint(name)))
                            }
                            _ => Err(ParseError::new(
                                self.current_span(),
                                crate::error::ParseErrorKind::InvalidStatement {
                                    message: "Expected constraint name after ON CONSTRAINT"
                                        .to_string(),
                                },
                            )),
                        }
                    }
                    _ => {
                        // Not ON CONSTRAINT — rewind
                        self.idx = saved;
                        Ok(None)
                    }
                }
            }
            _ => Ok(None),
        }
    }

    /// Parse a single item inside ON CONFLICT ( ... ).
    ///
    /// An item is one of:
    /// - A plain column name (identifier)
    /// - An expression: either a function call `LOWER(email)` or a parenthesized expression `(a + b)`
    ///
    /// Each item may optionally be followed by COLLATE collation_name and/or an opclass name.
    fn parse_conflict_target_item(&mut self) -> crate::error::ParseResult<AstConflictTargetItem> {
        let start_span = self.current_span();

        // Detect whether this is an expression item:
        // 1. LParen = parenthesized expression like (a + b)
        // 2. Identifier followed by LParen = function call like LOWER(email)
        // 3. Identifier NOT followed by LParen = plain column name
        let (kind, item_end) = match self.peek() {
            // Case 1: Parenthesized expression — (a + b)
            Some(tok)
                if matches!(
                    tok.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                ) =>
            {
                let expr = self.parse_expr()?;
                let end = expr.span().end;
                (AstConflictTargetItemKind::Expression(Box::new(expr)), end)
            }
            // Case 2/3: Identifier — could be column name or function call
            Some(tok)
                if matches!(
                    tok.kind,
                    TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                ) =>
            {
                // Peek ahead to see if next is LParen (function call)
                let saved = self.idx;
                let ident_tok = self.advance().expect_invariant("identifier");
                let ident_name = ident_tok.lexeme(self.source).to_string();
                let ident_end = ident_tok.span.end;

                match self.peek() {
                    Some(next)
                        if matches!(
                            next.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                        ) =>
                    {
                        // Function call — rewind and parse as expression
                        self.idx = saved;
                        let expr = self.parse_expr()?;
                        let end = expr.span().end;
                        (AstConflictTargetItemKind::Expression(Box::new(expr)), end)
                    }
                    _ => {
                        // Plain column name
                        (AstConflictTargetItemKind::Column(ident_name), ident_end)
                    }
                }
            }
            _ => {
                return Err(ParseError::new(
                    self.current_span(),
                    crate::error::ParseErrorKind::InvalidStatement {
                        message: "Expected column name or expression in ON CONFLICT target"
                            .to_string(),
                    },
                ));
            }
        };

        // Parse optional COLLATE collation_name
        let collation = match self.peek() {
            Some(tok)
                if matches!(tok.kind, TokenKind::Identifier { .. })
                    && tok.lexeme(self.source).eq_ignore_ascii_case("COLLATE") =>
            {
                self.advance(); // consume COLLATE
                match self.peek() {
                    Some(tok)
                        if matches!(
                            tok.kind,
                            TokenKind::Identifier { .. }
                                | TokenKind::Keyword(_)
                                | TokenKind::Literal(_)
                        ) =>
                    {
                        let name = tok.lexeme(self.source).to_string();
                        self.advance();
                        Some(name)
                    }
                    _ => {
                        return Err(ParseError::new(
                            self.current_span(),
                            crate::error::ParseErrorKind::InvalidStatement {
                                message: "Expected collation name after COLLATE".to_string(),
                            },
                        ));
                    }
                }
            }
            _ => None,
        };

        // Opclass parsing is intentionally skipped — it's extremely rare in practice
        // and ambiguous to detect (just an identifier). The formatter is span-based
        // so opclass text is preserved in the output regardless.
        let opclass = None;

        let has_collation = collation.is_some();
        let span_end = self
            .tokens
            .get(self.idx.saturating_sub(1))
            .map(|t| t.span.end)
            .unwrap_or(item_end);

        Ok(AstConflictTargetItem {
            kind,
            collation,
            opclass,
            span: Span {
                start: start_span.start,
                end: if has_collation { span_end } else { item_end },
            },
        })
    }
}

/// Where a multi-table `INSERT`'s `INTO` clause ends: its last row, the
/// `VALUES` keyword, the column list, the target or `INTO`.
fn multi_insert_into_end(into: &AstMultiInsertIntoClause) -> u32 {
    into.values_rows_spans
        .last()
        .copied()
        .or(into.values_keyword_span)
        .or(into.columns_span)
        .or(into.target_table.as_ref().map(|t| t.span))
        .unwrap_or(into.into_span)
        .end
}
