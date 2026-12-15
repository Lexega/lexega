// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for MSSQL `EXEC` / `EXECUTE` procedure call and dynamic SQL statements.
//!
//! Three main forms:
//!   1. Procedure call: `EXEC[UTE] [schema.]proc_name [@p1 = val1, ...]`, or,
//!      as a batch's first statement, `[schema.]proc_name [args]`
//!   2. Return capture: `EXEC[UTE] @ret = [schema.]proc_name [args]`
//!   3. Dynamic SQL:    `EXEC[UTE] (string_expression [, value ...]) [AS …] [AT …]`

use crate::ast::types::{
    AstImpersonationPrincipalKind, AstMssqlExec, AstMssqlExecRunAs, AstMssqlExecuteAs,
};
use crate::ast::AstStmt;
use crate::error::{ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Punctuation, Span, TokenKind};
use crate::parser::core::{NamePosition, Parser};

impl<'a> Parser<'a> {
    /// Parse an MSSQL `EXEC` or `EXECUTE` statement.
    ///
    /// Called when the current token is `Identifier "EXEC"` or `Keyword(Execute)`.
    /// The token has NOT been consumed yet.
    pub(crate) fn try_parse_mssql_exec_stmt(&mut self) -> ParseResult<AstStmt> {
        // 1. Consume EXEC or EXECUTE keyword
        let exec_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected EXEC or EXECUTE keyword".to_string(),
                },
            )
        })?;
        let stmt_start = exec_tok.span.start;
        let exec_keyword_span = exec_tok.span;

        // 2. Peek to determine which form we have
        let next = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "EXEC requires procedure name or expression".to_string(),
                },
            )
        })?;

        // Form 3: Dynamic SQL — EXEC ('string expression')
        if matches!(next.kind, TokenKind::Punctuation(Punctuation::LParen)) {
            return self.parse_mssql_exec_dynamic(stmt_start, exec_keyword_span);
        }

        // Form 4: Impersonation — EXEC[UTE] AS { LOGIN | USER } = ...
        if matches!(next.kind, TokenKind::Keyword(Keyword::As)) {
            return self.parse_mssql_execute_as(stmt_start);
        }

        // Determine if this is Form 2 (return value capture): EXEC @ret = proc ...
        // Peek: if we see @variable followed by =, that's the return capture form.
        let mut return_var_span: Option<Span> = None;
        if matches!(
            next.kind,
            TokenKind::Identifier {
                kind: crate::lexer::IdentifierKind::AtVariable,
                ..
            }
        ) {
            // Save position and look ahead for '='
            let saved = self.idx;
            let var_tok = self
                .advance()
                .ok_or_eof(self.current_span(), vec!["@variable".to_string()])?;
            let var_span = var_tok.span;
            if let Some(eq_tok) = self.peek_non_trivia() {
                if matches!(eq_tok.kind, TokenKind::Operator(crate::lexer::Operator::Eq)) {
                    // Form 2: return value capture
                    self.advance(); // consume '='
                    return_var_span = Some(var_span);
                    // Now the next token should be the procedure name
                } else {
                    // Not Form 2 — restore position, this @var is the first arg
                    self.idx = saved;
                }
            } else {
                self.idx = saved;
            }
        }

        self.parse_mssql_procedure_call(stmt_start, Some(exec_keyword_span), return_var_span)
    }

    /// The procedure call the first statement of a T-SQL batch makes by its
    /// name alone, `[schema.]proc_name [args]`: the call `EXEC` makes,
    /// without the keyword. The current token starts the name.
    pub(crate) fn parse_mssql_bare_procedure_call(&mut self) -> ParseResult<AstStmt> {
        let stmt_start = self.current_span().start;
        self.parse_mssql_procedure_call(stmt_start, None, None)
    }

    /// Form 1 or Form 2 from the procedure's name on: its qualified name,
    /// then its arguments.
    fn parse_mssql_procedure_call(
        &mut self,
        stmt_start: u32,
        exec_keyword_span: Option<Span>,
        return_var_span: Option<Span>,
    ) -> ParseResult<AstStmt> {
        // Form 1 or Form 2: parse qualified procedure name
        //   Dot-separated: ident [.ident [.ident]]
        let proc_first = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "EXEC requires procedure name".to_string(),
                },
            )
        })?;

        // The qualified name (`master..xp_cmdshell` omits a part); its last
        // part is the procedure's own name.
        let name = self.parse_object_ref().map_err(|_| {
            ParseError::new(
                proc_first.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected procedure name, found {}",
                        Parser::token_description(proc_first, self.source)
                    ),
                },
            )
        })?;
        let procedure_name_span = name.span;
        let base_name_span = name
            .parts
            .iter()
            .flatten()
            .flatten()
            .last()
            .map_or(name.span, crate::ast::AstNamePart::span);
        // A variable alone names the procedure by its value.
        let variable = procedure_name_span == proc_first.span
            && matches!(
                &proc_first.kind,
                TokenKind::Identifier {
                    kind: crate::lexer::token::IdentifierKind::AtVariable,
                    ..
                }
            );
        let target = match variable {
            true => crate::ast::AstExecTarget::Variable {
                span: procedure_name_span,
            },
            false => crate::ast::AstExecTarget::Procedure {
                name_span: procedure_name_span,
                base_name_span,
            },
        };

        // Parse arguments (everything until ; or EOF or statement boundary)
        let (args_span, mut args) = self.parse_mssql_exec_args()?;
        // A call by the procedure's name alone is one only where the
        // statement reads whole as one: arguments up to a `;`, the end, or a
        // statement's start, `WITH` options after them.
        if exec_keyword_span.is_none() {
            let after = self
                .with_list_end(self.idx, |k| self.exec_option_end(k))
                .unwrap_or(self.idx);
            let ends = crate::parser::principal::next_non_trivia_idx(self.tokens, after)
                .and_then(|at| self.tokens.get(at))
                .is_none_or(|tok| {
                    matches!(tok.kind, TokenKind::Punctuation(Punctuation::Semi))
                        || self.should_stop_scan_at_statement_start(tok)
                });
            if !ends {
                return Err(ParseError::new(
                    proc_first.span,
                    ParseErrorKind::InvalidStatement {
                        message: format!(
                            "Unexpected token '{}' at start of statement. Expected a SQL keyword (SELECT, INSERT, UPDATE, CREATE, etc.)",
                            proc_first.lexeme(self.source)
                        ),
                    },
                ));
            }
        }
        let text = |span: Span| {
            self.source
                .get(span.start as usize..span.end as usize)
                .unwrap_or("")
        };
        let written: Vec<&str> = match &name.parts {
            Some(parts) => parts
                .iter()
                .map(|part| part.as_ref().map_or("", |part| text(part.span())))
                .collect(),
            None => vec![text(base_name_span)],
        };
        let procedure = crate::dialect::normalize_routine_name_in(self.dialect, &written);
        let procedure: Vec<&str> = procedure.iter().map(String::as_str).collect();
        let secrets = self.record_call_argument_secrets(&procedure, &args);
        self.template_placeholder_arguments(&mut args, &secrets);

        let end = self
            .read_exec_options()
            .unwrap_or(args_span.map(|s| s.end).unwrap_or(procedure_name_span.end));

        Ok(AstStmt::MssqlExec(Box::new(AstMssqlExec {
            node_id: self.id_gen.next(),
            span: Span {
                start: stmt_start,
                end,
            },
            exec_keyword_span,
            return_var_span,
            target,
            args_span,
            at_linked_server_span: None,
            at_data_source_span: None,
            run_as: None,
            args: Ok(args),
        })))
    }

    /// Parse dynamic SQL form: `EXEC ('string expression' [+ @var ...]
    /// [, value | @var [OUTPUT] ...]) [AS { LOGIN | USER } = 'name']
    /// [AT linked_server] [AT DATA_SOURCE name]`
    ///
    /// The opening `(` has NOT been consumed.
    fn parse_mssql_exec_dynamic(
        &mut self,
        stmt_start: u32,
        exec_keyword_span: Span,
    ) -> ParseResult<AstStmt> {
        let lparen = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["(".to_string()])?; // consume '('
        let args_start = lparen.span.start;
        let mut args_end = lparen.span.end;

        // The expression whose text runs is typed, so its concat/format
        // shape and splice positions are visible as they are for
        // `sp_executesql` and `EXECUTE IMMEDIATE`; the values after it are
        // a pass-through command's, bound to its `?` markers. Content that
        // is not that list is kept unread, up to the `)` that closes it.
        let after_lparen = self.idx;
        let args = match self.exec_dynamic_list() {
            Some(typed_args) => {
                let rparen = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec![")".to_string()])?;
                args_end = rparen.span.end;
                Ok(typed_args)
            }
            None => {
                self.idx = after_lparen;
                let text = self.consume_unread_list_rest();
                if let Some(text) = text {
                    args_end = text.end;
                }
                if let Some(rparen) = self
                    .peek_non_trivia()
                    .filter(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)))
                {
                    self.advance();
                    args_end = rparen.span.end;
                }
                text.map_or(Ok(Vec::new()), |span| Err(crate::ast::UnreadText { span }))
            }
        };

        let args_span = Span {
            start: args_start,
            end: args_end,
        };

        let mut stmt_end = args_end;
        let run_as = self.exec_run_as();
        if let Some(run_as) = run_as {
            stmt_end = run_as.span.end;
        }

        // Optional `AT <linked_server>` clause: the dynamic SQL executes
        // on the remote linked server. `AT` is an Identifier token, not a
        // keyword. The server name is a single identifier (qualified
        // linked-server names are not valid here).
        let mut at_linked_server_span: Option<Span> = None;
        if let Some(at_tok) = self
            .peek_non_trivia()
            .filter(|_| self.exec_at_data_source_end().is_none())
        {
            if matches!(at_tok.kind, TokenKind::Identifier { .. })
                && at_tok.lexeme(self.source).eq_ignore_ascii_case("AT")
            {
                self.advance(); // consume AT
                let server = self
                    .peek_non_trivia()
                    .ok_or_eof(self.current_span(), vec!["linked server name".to_string()])?;
                let Some(server_span) = self.take_name_span(NamePosition::Object) else {
                    return Err(ParseError::new(
                        server.span,
                        ParseErrorKind::InvalidStatement {
                            message: format!(
                                "Expected linked server name after AT, found {}",
                                Parser::token_description(server, self.source)
                            ),
                        },
                    ));
                };
                at_linked_server_span = Some(server_span);
                stmt_end = server_span.end;
            }
        }
        let mut at_data_source_span: Option<Span> = None;
        if let Some((name_at, past)) = self.exec_at_data_source_end() {
            self.idx = past;
            let name = self.tokens_span(name_at, past);
            if let Some(name) = name {
                stmt_end = name.end;
            }
            at_data_source_span = name;
        }
        if let Some(options_end) = self.read_exec_options() {
            stmt_end = options_end;
        }

        Ok(AstStmt::MssqlExec(Box::new(AstMssqlExec {
            node_id: self.id_gen.next(),
            span: Span {
                start: stmt_start,
                end: stmt_end,
            },
            exec_keyword_span: Some(exec_keyword_span),
            return_var_span: None,
            target: crate::ast::AstExecTarget::Text,
            args_span: Some(args_span),
            at_linked_server_span,
            at_data_source_span,
            run_as,
            args,
        })))
    }

    /// The dynamic `EXEC (…)` list at the current token, consumed up to the
    /// `)` that closes it (left unconsumed): the expression whose text runs,
    /// then each value a pass-through command binds after a comma
    /// ([`Self::exec_bound_value`]). `None` where the text is not that list.
    fn exec_dynamic_list(&mut self) -> Option<Vec<crate::ast::AstCallArg>> {
        let start = self.peek_non_trivia()?.span.start;
        let command = self.parse_expr().ok()?;
        let end = command.span().end;
        // A rendered-template placeholder inside the executed string is an
        // injection splice; mark it so the dynamic-SQL classifier treats the
        // arg as dynamic, not a clean literal.
        let command = self.promote_placeholder_dynamic_sql_arg(command);
        let mut args = vec![crate::ast::AstCallArg {
            node_id: self.id_gen.next(),
            span: Span { start, end },
            name: None,
            name_op_span: None,
            value: command,
        }];
        loop {
            let next = self.peek_non_trivia()?;
            if matches!(next.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                return Some(args);
            }
            if !matches!(next.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                return None;
            }
            self.advance();
            args.push(self.exec_bound_value()?);
        }
    }

    /// One value a pass-through command binds, `value` or `@variable
    /// [OUTPUT]`, consumed. `None` for other text: a named argument
    /// (`@p = value`) is not one.
    fn exec_bound_value(&mut self) -> Option<crate::ast::AstCallArg> {
        let first = self.peek_non_trivia()?;
        let at = self.idx;
        let variable = matches!(
            first.kind,
            TokenKind::Identifier {
                kind: crate::lexer::IdentifierKind::AtVariable,
                ..
            }
        );
        if variable {
            self.advance();
            let named = self
                .peek_non_trivia()
                .is_some_and(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Eq)));
            self.idx = at;
            if named {
                return None;
            }
        }
        let value = self.parse_expr().ok()?;
        let mut end = value.span().end;
        // `OUTPUT` (or `OUT`) follows a variable written alone.
        if variable && end == first.span.end {
            self.skip_trivia();
            if self.word_at(self.idx, "OUTPUT") || self.word_at(self.idx, "OUT") {
                let modifier = self.advance()?;
                end = modifier.span.end;
            }
        }
        Some(crate::ast::AstCallArg {
            node_id: self.id_gen.next(),
            span: Span {
                start: first.span.start,
                end,
            },
            name: None,
            name_op_span: None,
            value,
        })
    }

    /// The dynamic form's `AS { LOGIN | USER } = 'name'` at the current
    /// token, consumed; `None`, consuming nothing, where it is not written
    /// there.
    fn exec_run_as(&mut self) -> Option<AstMssqlExecRunAs> {
        self.skip_trivia();
        let at = self.idx;
        let as_tok = self.tokens.get(at).filter(|_| self.word_at(at, "AS"))?;
        let principal_kind = if self.word_at(at + 1, "LOGIN") {
            AstImpersonationPrincipalKind::Login
        } else if self.word_at(at + 1, "USER") {
            AstImpersonationPrincipalKind::User
        } else {
            return None;
        };
        let eq = self
            .tokens
            .get(at + 2)
            .is_some_and(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Eq)));
        let name = self
            .tokens
            .get(at + 3)
            .filter(|t| eq && t.kind.is_string_literal())?;
        self.idx = at + 4;
        Some(AstMssqlExecRunAs {
            span: Span {
                start: as_tok.span.start,
                end: name.span.end,
            },
            principal_kind,
            principal_span: name.span,
        })
    }

    /// Where `AT DATA_SOURCE <name>` is written at the current token: the
    /// index of the name and the index past it.
    fn exec_at_data_source_end(&self) -> Option<(usize, usize)> {
        let name_at = self.words_end(self.idx, &["AT", "DATA_SOURCE"])?;
        let (past, _) = self.name_span_at(name_at, NamePosition::Object)?;
        Some((name_at, past))
    }

    /// Parse the argument list for `EXEC proc_name [args]`.
    ///
    /// Arguments are comma-separated and can be:
    ///   - Positional: `value`
    ///   - Named: `@param = value`
    ///   - With OUTPUT: `@param = @var OUTPUT`
    ///   - DEFAULT keyword
    ///
    /// Returns `None` if there are no arguments. The list ends at `;`, the
    /// end of input, or a token that starts a statement (`GO` included): no
    /// argument begins with one.
    pub(crate) fn parse_mssql_exec_args(
        &mut self,
    ) -> ParseResult<(Option<Span>, Vec<crate::ast::AstCallArg>)> {
        let next = match self.peek_non_trivia() {
            Some(t) => t,
            None => return Ok((None, Vec::new())),
        };

        let args_start = next.span.start;
        let mut args_end = next.span.start;
        let mut typed_args: Vec<crate::ast::AstCallArg> = Vec::new();

        // Parse each argument as a typed expression with optional
        // `@name =` / `name =>` prefix. Continue past commas.
        while let Some(tok) = self.peek_non_trivia() {
            if matches!(
                tok.kind,
                TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof
            ) || self.should_stop_scan_at_statement_start(tok)
            {
                break;
            }

            let arg_start = tok.span.start;

            // Peek-ahead for named-arg form: `@var =` (with `=` NOT
            // immediately followed by `>` for the named-arg / fat-arrow
            // operator).
            let saved_idx = self.idx;
            let mut name_id: Option<crate::ast::AstIdentifier> = None;
            let mut name_op_span: Option<Span> = None;
            if matches!(
                tok.kind,
                TokenKind::Identifier {
                    kind: crate::lexer::IdentifierKind::AtVariable,
                    ..
                }
            ) {
                let name_span = tok.span;
                let _ = self.advance();
                if let Some(eq) = self.peek() {
                    if matches!(eq.kind, TokenKind::Operator(crate::lexer::Operator::Eq)) {
                        let eq_span = eq.span;
                        let _ = self.advance();
                        let next_after_eq_is_gt = self
                            .peek()
                            .map(|n| {
                                n.span.start == eq_span.end
                                    && matches!(
                                        n.kind,
                                        TokenKind::Operator(crate::lexer::Operator::Gt)
                                    )
                            })
                            .unwrap_or(false);
                        if !next_after_eq_is_gt {
                            name_id = Some(crate::ast::AstIdentifier {
                                node_id: self.id_gen.next(),
                                span: name_span,
                                kind: crate::ast::AstIdentifierKind::Variable,
                                templated: None,
                            });
                            name_op_span = Some(eq_span);
                        } else {
                            self.idx = saved_idx;
                        }
                    } else {
                        self.idx = saved_idx;
                    }
                } else {
                    self.idx = saved_idx;
                }
            }

            let expr = match self.parse_expr() {
                Ok(e) => e,
                Err(_) => {
                    // Expression parser bailed — restore and give up
                    // on typed args; raw span still covers the tail.
                    self.idx = saved_idx;
                    break;
                }
            };
            let mut expr_end = expr.span().end;
            // T-SQL trailing modifier keywords (OUTPUT, OUT, READONLY)
            // ride after the expression; absorb into the arg span.
            while let Some(post) = self.peek_non_trivia() {
                let absorb = matches!(
                    post.kind,
                    TokenKind::Keyword(crate::lexer::Keyword::Output | crate::lexer::Keyword::Out)
                ) || matches!(post.kind, TokenKind::Identifier { .. }) && {
                    let lex = post.lexeme(self.source);
                    lex.eq_ignore_ascii_case("OUT") || lex.eq_ignore_ascii_case("READONLY")
                };
                if !absorb {
                    break;
                }
                let consumed = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["modifier".to_string()])?;
                expr_end = consumed.span.end;
            }
            args_end = expr_end;
            typed_args.push(crate::ast::AstCallArg {
                node_id: self.id_gen.next(),
                span: Span {
                    start: arg_start,
                    end: expr_end,
                },
                name: name_id,
                name_op_span,
                value: expr,
            });

            // Continue past comma; otherwise terminate.
            if let Some(comma) = self.peek_non_trivia() {
                if matches!(comma.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                    let _ = self.advance();
                    continue;
                }
            }
            break;
        }

        if args_end > args_start {
            Ok((
                Some(Span {
                    start: args_start,
                    end: args_end,
                }),
                typed_args,
            ))
        } else {
            Ok((None, typed_args))
        }
    }

    /// Consumes EXEC's `WITH <execute_option> [, …]` where it follows;
    /// returns the end of the last option.
    fn read_exec_options(&mut self) -> Option<u32> {
        self.peek_non_trivia()?;
        let end = self.with_list_end(self.idx, |k| self.exec_option_end(k))?;
        self.idx = end;
        self.tokens.get(end - 1).map(|last| last.span.end)
    }

    /// The index past one `<execute_option>` at `k`: `RECOMPILE`, or
    /// `RESULT SETS { UNDEFINED | NONE | ( <result_sets_definition>, … ) }`.
    fn exec_option_end(&self, k: usize) -> Option<usize> {
        if self.word_at(k, "RECOMPILE") {
            return Some(k + 1);
        }
        let sets = self.words_end(k, &["RESULT", "SETS"])?;
        if self.word_at(sets, "UNDEFINED") || self.word_at(sets, "NONE") {
            return Some(sets + 1);
        }
        self.parens_end(sets)
    }
}

impl<'a> Parser<'a> {
    /// `EXEC[UTE] AS { LOGIN | USER } = <principal> [WITH NO REVERT |
    /// WITH COOKIE INTO @var]`. Cursor sits on `AS` (EXEC consumed).
    fn parse_mssql_execute_as(&mut self, stmt_start: u32) -> ParseResult<AstStmt> {
        let _as_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["AS".to_string()])?;

        // LOGIN | USER
        let kind_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["LOGIN or USER".to_string()])?;
        let kind_lex = kind_tok.lexeme(self.source);
        let principal_kind = if kind_lex.eq_ignore_ascii_case("LOGIN") {
            AstImpersonationPrincipalKind::Login
        } else if kind_lex.eq_ignore_ascii_case("USER") {
            AstImpersonationPrincipalKind::User
        } else {
            return Err(ParseError::new(
                kind_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!("expected LOGIN or USER after EXECUTE AS, found {kind_lex}"),
                },
            ));
        };
        let keyword_span = Span {
            start: stmt_start,
            end: kind_tok.span.end,
        };

        // =
        let eq_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["=".to_string()])?;
        if !matches!(eq_tok.kind, TokenKind::Operator(crate::lexer::Operator::Eq)) {
            return Err(ParseError::new(
                eq_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "expected = after EXECUTE AS {}, found {}",
                        kind_lex.to_uppercase(),
                        eq_tok.lexeme(self.source)
                    ),
                },
            ));
        }

        // Principal value: string literal or @variable.
        let principal_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["principal".to_string()])?;
        let principal_span = principal_tok.span;
        let mut end = principal_span.end;

        // Optional WITH clause: NO REVERT | COOKIE INTO @var.
        let mut no_revert = false;
        let mut trailing_span = None;
        if let Some(with_tok) = self.peek_non_trivia() {
            if matches!(with_tok.kind, TokenKind::Keyword(Keyword::With)) {
                let bound = self.clauses_bound(
                    self.words_end(self.idx, &["WITH", "NO", "REVERT"])
                        .or_else(|| {
                            self.words_end(self.idx, &["WITH", "COOKIE", "INTO"])
                                .filter(|&k| {
                                    self.tokens.get(k).is_some_and(|t| {
                                        matches!(
                                            t.kind,
                                            TokenKind::Identifier {
                                                kind: crate::lexer::IdentifierKind::AtVariable,
                                                ..
                                            }
                                        )
                                    })
                                })
                                .map(|k| k + 1)
                        })
                        .unwrap_or(self.idx + 1),
                );
                let with_start = with_tok.span.start;
                self.advance(); // WITH
                let mut with_end = with_tok.span.end;
                // Consume the WITH body up to its end; flag NO REVERT.
                let mut prev_was_no = false;
                while let Some(t) = self.peek_non_trivia().filter(|_| self.idx < bound) {
                    if matches!(
                        t.kind,
                        TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof
                    ) {
                        break;
                    }
                    let lex = t.lexeme(self.source);
                    if prev_was_no && lex.eq_ignore_ascii_case("REVERT") {
                        no_revert = true;
                    }
                    prev_was_no = lex.eq_ignore_ascii_case("NO");
                    with_end = t.span.end;
                    self.advance();
                }
                trailing_span = Some(Span {
                    start: with_start,
                    end: with_end,
                });
                end = with_end;
            }
        }

        let ast = AstMssqlExecuteAs {
            node_id: self.id_gen.next(),
            span: Span {
                start: stmt_start,
                end,
            },
            keyword_span,
            principal_kind,
            principal_span,
            no_revert,
            trailing_span,
        };
        Ok(AstStmt::MssqlExecuteAs(Box::new(ast)))
    }

    /// `REVERT [WITH COOKIE = @var]` — ends the most recent EXECUTE AS
    /// context switch. Cursor sits on `REVERT`.
    pub(crate) fn try_parse_mssql_revert_stmt(&mut self) -> ParseResult<AstStmt> {
        let revert_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["REVERT".to_string()])?;
        let start = revert_tok.span.start;
        let mut end = revert_tok.span.end;

        let mut with_cookie_span = None;
        if let Some(with_tok) = self.peek_non_trivia() {
            if matches!(with_tok.kind, TokenKind::Keyword(Keyword::With)) {
                // `WITH COOKIE = @cookie`.
                let bound = self.clauses_bound(
                    self.words_end(self.idx, &["WITH", "COOKIE"])
                        .and_then(|k| self.eq_value_end(k))
                        .unwrap_or(self.idx + 1),
                );
                let with_start = with_tok.span.start;
                self.advance(); // WITH
                let with_end = self
                    .consume_statement_rest_before(bound)
                    .map_or(with_tok.span.end, |rest| rest.end);
                with_cookie_span = Some(Span {
                    start: with_start,
                    end: with_end,
                });
                end = with_end;
            }
        }

        Ok(AstStmt::MssqlRevert {
            node_id: self.id_gen.next(),
            span: Span { start, end },
            with_cookie_span,
        })
    }
}
