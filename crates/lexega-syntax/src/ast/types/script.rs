// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A script and its scripting statements: blocks, `IF`, `CASE`, loops.

use super::*;
use crate::lexer::Span;

/// A multi-statement script.
///
/// Container for multiple SQL and/or Snowflake Scripting statements parsed
/// from a single source. Statements may be a mix of DML, DDL, and scripting
/// control flow.

#[derive(Debug, Clone)]
pub struct AstScript {
    pub node_id: crate::ast::NodeId,
    pub stmts: Vec<AstStmt>,
    /// Typed syntax arena - owns all structural tokens (parens, keywords, etc.)
    /// The AST nodes reference syntax nodes by ID; formatter looks up tokens here.
    pub syntax_arena: crate::syntax::SyntaxArena,
    /// Byte-spans of secret values (credential properties, password literals)
    /// found while parsing. Output surfaces mask these so a credential value
    /// is never reproduced in a finding preview / evidence / SARIF snippet.
    pub redaction_spans: Vec<Span>,
    /// Byte-spans of the variables and placeholders written where a
    /// statement takes a secret (`PASSWORD = @pw`, `= :pw`, `= ?`): the
    /// name is shown, what the variable holds is the secret.
    pub secret_places: Vec<crate::secrets::SecretPlace>,
    /// The template blocks whose text a template holds or passes on rather
    /// than writes into the SQL (`{% set x %}…{% endset %}`,
    /// `{% filter f %}…{% endfilter %}`, `{% call m() %}…{% endcall %}`),
    /// in source order.
    pub template_blocks: Vec<TemplateBlock>,
    /// Byte-spans of the comments the lexer read in the source, in source
    /// order. Output surfaces leave them out of every quote of a statement.
    pub comment_spans: Vec<Span>,
    /// Each dollar-quoted routine body (`AS $$ … $$`, `DO $$ … $$`),
    /// delimiters included, that the parser read as the statements of a
    /// routine whose language is SQL, in source order. Every other
    /// dollar-quoted text is a string: a body in another language, one that
    /// does not parse, or a value.
    pub read_bodies: Vec<Span>,
    /// Statements the parser stopped reading before their end, at a token
    /// it does not bind, in source order.
    pub cut_statements: Vec<CutStatement>,
    /// The source as it reads, where that is not the source: every span of
    /// the script is of it.
    pub as_read: Option<AsRead>,
}

impl AstScript {
    /// The text the script's spans are of, `source` being the one it was
    /// parsed from ([`AsRead`]).
    pub fn text<'a>(&'a self, source: &'a str) -> &'a str {
        self.as_read.as_ref().map_or(source, AsRead::text)
    }

    /// `spans`, spans of the source, as spans of the text ([`Self::text`]).
    pub fn read_spans<'a>(&self, spans: &'a [Span]) -> std::borrow::Cow<'a, [Span]> {
        match &self.as_read {
            Some(read) => spans.iter().map(|&span| read.read(span)).collect(),
            None => std::borrow::Cow::Borrowed(spans),
        }
    }
}

/// A source as it reads. In a routine's body written as a string literal
/// (`AS 'BEGIN … ''it''''s'' … END'`) the source writes a token that holds a
/// quote or a backslash escaped. Here each token of such a body stands as SQL
/// writes it, from where it starts, and the rest of what writes it is spaces:
/// the text is as long as the source, with its lines, and the same outside
/// those bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsRead {
    text: std::sync::Arc<str>,
    /// The tokens the source writes escaped, in source order: first those of
    /// the script's bodies, then those of the bodies in them, whose place in
    /// the source is their place in the text of the body around.
    levels: std::sync::Arc<[Vec<EscapedToken>]>,
}

impl AsRead {
    pub(crate) fn new(text: String, escaped: Vec<(usize, EscapedToken)>) -> Self {
        let mut levels: Vec<Vec<EscapedToken>> = Vec::new();
        for (depth, token) in escaped {
            if levels.len() <= depth {
                levels.resize_with(depth + 1, Vec::new);
            }
            levels[depth].push(token);
        }
        for level in &mut levels {
            // A body read twice gives its tokens twice.
            level.sort_by_key(|token| token.start);
            level.dedup_by_key(|token| token.start);
        }
        Self {
            text: text.into(),
            levels: levels.into(),
        }
    }

    /// The text.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Where the source writes the text at `span`.
    pub fn written(&self, span: Span) -> Span {
        self.levels
            .iter()
            .rev()
            .fold(span, |span, level| EscapedToken::written(level, span))
    }

    /// Where the text holds what the source writes at `span`.
    pub fn read(&self, span: Span) -> Span {
        self.levels
            .iter()
            .fold(span, |span, level| EscapedToken::read(level, span))
    }
}

/// A token the source writes escaped, as it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EscapedToken {
    /// Where it starts, in the source and as it reads.
    start: u32,
    /// Where it ends as it reads.
    end: u32,
    /// Where each of its characters starts as it reads, and where the source
    /// writes it.
    characters: Vec<(u32, Span)>,
}

impl EscapedToken {
    /// The token spelled `spelled` from `start` on, each of whose
    /// `characters` is at an offset in it.
    pub(crate) fn new(start: u32, spelled: &str, characters: Vec<(u32, Span)>) -> Self {
        Self {
            start,
            end: start + spelled.len() as u32,
            characters: characters
                .into_iter()
                .map(|(offset, written)| (start + offset, written))
                .collect(),
        }
    }

    /// Where it is as it reads.
    pub(crate) fn span(&self) -> Span {
        Span {
            start: self.start,
            end: self.end,
        }
    }

    /// Where the source writes the text at `span`, `tokens` in source order.
    pub(crate) fn written(tokens: &[Self], span: Span) -> Span {
        // The character holding the byte at `at`.
        let holding = |at: u32| {
            let after = tokens.partition_point(|token| token.start <= at);
            let token = tokens.get(after.checked_sub(1)?)?;
            let within = token.characters.partition_point(|(from, _)| *from <= at);
            (at < token.end)
                .then(|| token.characters.get(within.checked_sub(1)?))
                .flatten()
        };
        let start = holding(span.start).map_or(span.start, |(_, written)| written.start);
        let end = match span.end.checked_sub(1).filter(|last| *last >= span.start) {
            Some(last) => holding(last).map_or(span.end, |(_, written)| written.end),
            None => start,
        };
        Span { start, end }
    }

    /// Where the text holds what the source writes at `span`, `tokens` in
    /// source order.
    pub(crate) fn read(tokens: &[Self], span: Span) -> Span {
        // The place as it reads of the character written over the byte at
        // `at`: its start and its end.
        let holding = |at: u32| {
            let after = tokens.partition_point(|token| token.start <= at);
            let token = tokens.get(after.checked_sub(1)?)?;
            let next = token
                .characters
                .partition_point(|(_, written)| written.start <= at);
            let (start, written) = token.characters.get(next.checked_sub(1)?)?;
            let end = token
                .characters
                .get(next)
                .map_or(token.end, |(from, _)| *from);
            (at < written.end).then_some((*start, end))
        };
        let start = holding(span.start).map_or(span.start, |(start, _)| start);
        let end = match span.end.checked_sub(1).filter(|last| *last >= span.start) {
            Some(last) => holding(last).map_or(span.end, |(_, end)| end),
            None => start,
        };
        Span { start, end }
    }
}

/// A statement read up to a token the parser does not bind. The text from
/// that token on is the statement's own; the script holds it as the
/// `OpaqueContent` node after the statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CutStatement {
    /// The statement as read.
    pub stmt: crate::ast::NodeId,
    /// The unread rest of it.
    pub tail: Span,
}

/// Snowflake Scripting Block statement: BEGIN...END with optional DECLARE and EXCEPTION
#[derive(Debug, Clone)]
pub struct AstBlockStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Optional label before BEGIN (e.g., `my_label: BEGIN`), covers `my_label:`
    pub label_span: Option<Span>,
    /// Optional label after END (e.g., `END my_label`), covers `my_label`
    pub end_label_span: Option<Span>,
    /// The label `label_span` names.
    pub label: Option<AstLabel>,
    /// Span covering the DECLARE keyword (if present)
    pub declare_span: Option<Span>,
    /// TokenId for the DECLARE keyword (if present)
    pub declare_token: Option<crate::cst::TokenId>,
    /// Span covering the BEGIN keyword
    pub begin_span: Span,
    /// TokenId for the BEGIN keyword
    pub begin_token: Option<crate::cst::TokenId>,
    /// Span covering the ATOMIC keyword (Databricks: BEGIN ATOMIC ... END)
    pub atomic_span: Option<Span>,
    /// Span covering `NOT ATOMIC` (Databricks' default, written:
    /// BEGIN NOT ATOMIC ... END)
    pub not_atomic_span: Option<Span>,
    /// Declarations that appear in the DECLARE header section
    /// of a Snowflake Scripting block, i.e. before BEGIN.
    pub decls: Vec<AstStmt>,
    /// Statements that appear inside the BEGIN ... END body.
    pub body: Vec<AstStmt>,
    /// Optional EXCEPTION section for the block. When present,
    /// this models the `EXCEPTION` keyword and its WHEN clauses
    /// as a shallow span-only node so that callers can see
    /// exception handlers without needing a full scripting AST.
    pub exception: Option<AstExceptionSection>,
    /// Span covering the END keyword
    pub end_span: Option<Span>,
    /// TokenId for the END keyword
    pub end_token: Option<crate::cst::TokenId>,
    /// TokenId for the semicolon after END (when block is nested inside another block)
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// Snowflake Scripting IF statement: IF...ELSEIF...ELSE...END IF
#[derive(Debug, Clone)]
pub struct AstIfStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    pub branches: Vec<IfBranch>,
    /// Span of the ELSE keyword, if present
    pub else_span: Option<Span>,
    /// TokenId for the ELSE keyword
    pub else_token: Option<crate::cst::TokenId>,
    pub else_body: Vec<AstStmt>,
    /// Span covering the END IF keywords
    pub end_span: Option<Span>,
    /// TokenId for the END keyword
    pub end_token: Option<crate::cst::TokenId>,
    /// TokenId for the IF keyword after END
    pub end_if_token: Option<crate::cst::TokenId>,
    /// TokenId for the semicolon after END IF
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// Snowflake Scripting CASE statement: CASE...WHEN...ELSE...END CASE
#[derive(Debug, Clone)]
pub struct AstCaseStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Span covering the CASE keyword
    pub case_span: Span,
    /// TokenId for the CASE keyword
    pub case_token: Option<crate::cst::TokenId>,
    /// The simple CASE's operand; None for a searched CASE. An
    /// `AstExpr::Error` over its text where it does not parse.
    pub operand: Option<Box<AstExpr>>,
    /// Optional operand span for simple CASE; None for searched CASE.
    pub operand_span: Option<Span>,
    /// WHEN branches with condition/value and body spans.
    pub branches: Vec<CaseBranch>,
    /// Span of the ELSE keyword, if present
    pub else_span: Option<Span>,
    /// TokenId for the ELSE keyword
    pub else_token: Option<crate::cst::TokenId>,
    /// Optional ELSE body statements.
    pub else_body: Vec<AstStmt>,
    /// Span covering the END CASE keywords
    pub end_span: Option<Span>,
    /// TokenId for the END keyword
    pub end_token: Option<crate::cst::TokenId>,
    /// TokenId for the CASE keyword after END
    pub end_case_token: Option<crate::cst::TokenId>,
    /// TokenId for the semicolon after END CASE
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// FOR loop statement (Snowflake Scripting).
/// Extracted to reduce AstStmt enum size.
#[derive(Debug, Clone)]
pub struct AstForStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Optional label before FOR (e.g., `my_label: FOR`), covers `my_label:`
    pub label_span: Option<Span>,
    /// Optional label after END FOR (e.g., `END FOR my_label`), covers `my_label`
    pub end_label_span: Option<Span>,
    /// The label `label_span` names.
    pub label: Option<AstLabel>,
    /// Span covering the FOR keyword
    pub for_span: Span,
    /// TokenId for the FOR keyword
    pub for_token: Option<crate::cst::TokenId>,
    /// The loop variable as written (a word, or Databricks'
    /// `IDENTIFIER(…)`); `None` for Databricks' `FOR query DO`, which
    /// names none.
    pub loop_var_span: Option<Span>,
    /// PL/pgSQL's further targets after the first (`FOR a, b IN query`):
    /// each a variable the loop assigns a column of each row to, in order.
    pub more_targets: Vec<Span>,
    /// Span covering the IN or AS keyword after the variable
    pub in_span: Option<Span>,
    /// TokenId for the IN or AS keyword
    pub in_token: Option<crate::cst::TokenId>,
    pub range_or_cursor_span: Span,
    /// What the loop iterates, read from `range_or_cursor_span`.
    pub iterates: AstForIterable,
    /// Span covering loop-body opener keyword (`DO` or `LOOP`)
    pub body_keyword_span: Span,
    /// TokenId for loop-body opener keyword (`DO` or `LOOP`)
    pub body_keyword_token: Option<crate::cst::TokenId>,
    pub body: Vec<AstStmt>,
    /// Span covering the END FOR keywords
    pub end_span: Option<Span>,
    /// TokenId for the END keyword
    pub end_token: Option<crate::cst::TokenId>,
    /// TokenId for the FOR or LOOP keyword after END
    pub end_for_token: Option<crate::cst::TokenId>,
    /// TokenId for the semicolon after END FOR
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// What a FOR loop iterates: the header between `IN` (or `AS`) and `DO` /
/// `LOOP`.
#[derive(Debug, Clone)]
pub enum AstForIterable {
    /// A range of integers, `[REVERSE] low {TO | ..} high [BY step]`.
    Range {
        /// `REVERSE` is written before the bounds.
        reverse: bool,
        /// The first bound.
        low: Box<AstExpr>,
        /// The second bound.
        high: Box<AstExpr>,
        /// The `BY` step, where one is written.
        step: Option<Box<AstExpr>>,
    },
    /// The rows of a query (written bare or in parentheses), or of the
    /// dynamic SQL an `EXECUTE …` statement runs.
    Query(Box<AstStmt>),
    /// Anything else the loop reads one expression for: a cursor, a result
    /// set, a cursor called with arguments. A header that does not parse is
    /// an [`AstExpr::Error`] covering it.
    Expr(Box<AstExpr>),
}

/// PostgreSQL PL/pgSQL `FOREACH target [SLICE n] IN ARRAY expr LOOP … END LOOP`.
/// Distinct from [`AstForStmt`] because it parses the iterated collection as a
/// real expression and carries the optional SLICE depth. FOREACH / ARRAY /
/// SLICE are non-reserved identifiers recognized by lexeme at parse time.
#[derive(Debug, Clone)]
pub struct AstForEachStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Optional label before FOREACH (`<<my_label>>`), covering it.
    pub label_span: Option<Span>,
    /// Optional trailing label after `END LOOP` (covers the bare label ident).
    pub end_label_span: Option<Span>,
    /// The label `label_span`, else `end_label_span`, names.
    pub label: Option<AstLabel>,
    /// Span covering the FOREACH lexeme.
    pub foreach_span: Span,
    /// TokenId for the FOREACH lexeme.
    pub foreach_token: Option<crate::cst::TokenId>,
    /// The loop target variable.
    pub loop_var_span: Span,
    /// Optional `SLICE` keyword span (PG array-slice iteration).
    pub slice_span: Option<Span>,
    /// Optional slice-depth integer literal span (present iff `slice_span`).
    pub slice_count_span: Option<Span>,
    /// Span covering the IN keyword.
    pub in_span: Span,
    /// TokenId for the IN keyword.
    pub in_token: Option<crate::cst::TokenId>,
    /// Span covering the ARRAY lexeme.
    pub array_span: Span,
    /// TokenId for the ARRAY lexeme.
    pub array_token: Option<crate::cst::TokenId>,
    /// The parsed array expression being iterated.
    pub array_expr: Box<AstExpr>,
    /// Span covering the LOOP body-opener keyword.
    pub body_keyword_span: Span,
    /// TokenId for the LOOP body-opener keyword.
    pub body_keyword_token: Option<crate::cst::TokenId>,
    pub body: Vec<AstStmt>,
    /// Span covering the `END LOOP` keywords.
    pub end_span: Option<Span>,
    /// TokenId for the END keyword.
    pub end_token: Option<crate::cst::TokenId>,
    /// TokenId for the LOOP keyword after END.
    pub end_loop_token: Option<crate::cst::TokenId>,
    /// TokenId for the semicolon after END LOOP.
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// WHILE loop statement (Snowflake Scripting).
/// Extracted to reduce AstStmt enum size.
#[derive(Debug, Clone)]
pub struct AstWhileStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Optional label before WHILE (e.g., `my_label: WHILE`), covers `my_label:`
    pub label_span: Option<Span>,
    /// Optional label after END WHILE (e.g., `END WHILE my_label`), covers `my_label`
    pub end_label_span: Option<Span>,
    /// The label `label_span` names.
    pub label: Option<AstLabel>,
    /// Span covering the WHILE keyword
    pub while_span: Span,
    /// TokenId for the WHILE keyword
    pub while_token: Option<crate::cst::TokenId>,
    /// TokenId for opening parenthesis (if present - optional for BigQuery)
    pub lparen_token: Option<crate::cst::TokenId>,
    /// Parsed condition expression
    pub condition: Box<AstExpr>,
    /// Span covering the condition inside parentheses, from the first
    /// token after '(' up to the token before the closing ')'.
    pub condition_span: Span,
    /// TokenId for closing parenthesis (if present - optional for BigQuery)
    pub rparen_token: Option<crate::cst::TokenId>,
    /// Span covering loop-body opener keyword (`DO` or `LOOP`)
    pub body_keyword_span: Span,
    /// TokenId for loop-body opener keyword (`DO` or `LOOP`)
    pub body_keyword_token: Option<crate::cst::TokenId>,
    /// Statements that appear inside the WHILE body.
    pub body: Vec<AstStmt>,
    /// Span covering the END WHILE keywords
    pub end_span: Option<Span>,
    /// TokenId for the END keyword
    pub end_token: Option<crate::cst::TokenId>,
    /// TokenId for the WHILE or LOOP keyword after END
    pub end_while_token: Option<crate::cst::TokenId>,
    /// TokenId for the semicolon after END WHILE
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// REPEAT loop statement (Snowflake Scripting).
/// Extracted to reduce AstStmt enum size.
#[derive(Debug, Clone)]
pub struct AstRepeatStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Optional label before REPEAT (e.g., `my_label: REPEAT`), covers `my_label:`
    pub label_span: Option<Span>,
    /// Optional label after END REPEAT (e.g., `END REPEAT my_label`), covers `my_label`
    pub end_label_span: Option<Span>,
    /// The label `label_span` names.
    pub label: Option<AstLabel>,
    /// Span covering the REPEAT keyword
    pub repeat_span: Span,
    /// TokenId for the REPEAT keyword
    pub repeat_token: Option<crate::cst::TokenId>,
    /// Statements that appear inside the REPEAT body.
    pub body: Vec<AstStmt>,
    /// Span covering the UNTIL keyword
    pub until_span: Span,
    /// TokenId for the UNTIL keyword
    pub until_token: Option<crate::cst::TokenId>,
    /// The condition after UNTIL; an `AstExpr::Error` over its text where it
    /// does not parse.
    pub until_condition: Box<AstExpr>,
    /// Span covering the UNTIL condition inside parentheses, including parens
    pub until_condition_span: Span,
    /// Span covering the END REPEAT keywords
    pub end_span: Option<Span>,
    /// TokenId for the END keyword
    pub end_token: Option<crate::cst::TokenId>,
    /// TokenId for the REPEAT keyword after END
    pub end_repeat_token: Option<crate::cst::TokenId>,
    /// TokenId for the semicolon after END REPEAT
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// LOOP statement (Snowflake Scripting).
/// Extracted to reduce AstStmt enum size.
#[derive(Debug, Clone)]
pub struct AstLoopStmt {
    pub node_id: crate::ast::NodeId,
    pub span: Span,
    /// Optional label before LOOP (e.g., `my_label: LOOP`), covers `my_label:`
    pub label_span: Option<Span>,
    /// Optional label after END LOOP (e.g., `END LOOP my_label`), covers `my_label`
    pub end_label_span: Option<Span>,
    /// The label `label_span` names.
    pub label: Option<AstLabel>,
    /// Span covering the LOOP keyword
    pub loop_span: Span,
    /// TokenId for the LOOP keyword
    pub loop_token: Option<crate::cst::TokenId>,
    /// Statements that appear inside the LOOP body.
    pub body: Vec<AstStmt>,
    /// Span covering the END LOOP keywords
    pub end_span: Option<Span>,
    /// TokenId for the END keyword
    pub end_token: Option<crate::cst::TokenId>,
    /// TokenId for the LOOP keyword after END
    pub end_loop_token: Option<crate::cst::TokenId>,
    /// TokenId for the semicolon after END LOOP
    pub semicolon_token: Option<crate::cst::TokenId>,
}

/// What a sqlcmd command line does ([`AstStmt::SqlcmdCommand`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlcmdAction {
    /// Sets or shows the client's state, sending nothing to the server:
    /// `:setvar`, `:listvar`, `:on error`, `:out`, `:error`, `:perftrace`,
    /// `:xml`, `:help`, `:list`, `:serverlist`, `:reset`, `:quit`, `:exit`
    /// and `:exit()`. What its arguments name, as written: the variable
    /// `:setvar` names, the file `:out`, `:error` or `:perftrace` writes
    /// to, the choice `:on error` or `:xml` takes; never `:setvar`'s value.
    Client { named: Option<Span> },
    /// `:r file`: reads the file's statements and commands into the batch.
    /// The file as written, where one is.
    Include { file_span: Option<Span> },
    /// `:connect server …`: runs the batch on `server`, where one is
    /// written first as a name: not an option, nor a connection string.
    Connect { server_span: Option<Span> },
    /// `[:]!! command`: runs an operating-system command.
    OsCommand,
    /// `:ed`: runs the editor `SQLCMDEDITOR` names on the batch, which sends
    /// what the editor leaves.
    Edit,
    /// `:exit(query)`: sends the query, inside the parentheses, with the
    /// batch.
    ExitQuery { query_span: Span },
}
