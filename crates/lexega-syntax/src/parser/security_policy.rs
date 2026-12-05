// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for the T-SQL Row-Level Security control statements:
//! `CREATE`/`ALTER SECURITY POLICY name { ADD { FILTER | BLOCK } PREDICATE …
//! ON table … }[, …] [WITH (STATE = { ON | OFF } …)]`.
//!
//! A security policy is SQL Server's row-level-security surface: it binds
//! filter predicates (which rows a query can see) and block predicates (which
//! rows a write may touch) to tables. The governance-bearing primitives are the
//! verb, the policy `STATE` (a policy with `STATE = OFF` — or, on `CREATE`, no
//! `STATE` at all, which defaults to OFF — enforces nothing), and whether
//! filter / block predicates are present. Which combination is dangerous is
//! the consumer's verdict. The policy name and each predicate's function and
//! table are kept as object references.
//!
//! Disambiguation from the Snowflake `CREATE/ALTER SECURITY INTEGRATION` form is
//! structural (the token after `SECURITY` is `POLICY` vs `INTEGRATION`), handled
//! at the dispatch seam — no dialect branch.

use crate::ast::types::{
    AstMssqlSecurityPolicy, AstSecurityPredicate, AstSecurityPredicateKind, AstStmt, PolicyState,
    SecurityPolicyAction,
};
use crate::error::{ParseResult, ParseResultExt};
use crate::lexer::token::Token;
use crate::lexer::{Operator, Punctuation, Span, TokenKind};
use crate::parser::core::Parser;

/// Index of the next significant (non-comment) token at or after `from`.
fn next_sig_idx(tokens: &[Token], mut from: usize) -> Option<usize> {
    while from < tokens.len() {
        if matches!(
            tokens[from].kind,
            TokenKind::LineComment | TokenKind::BlockComment
        ) {
            from += 1;
            continue;
        }
        return Some(from);
    }
    None
}

/// True when `tokens[from..]` begins with a token whose lexeme equals `kw`.
fn next_lexeme_is(tokens: &[Token], from: usize, source: &str, kw: &str) -> bool {
    next_sig_idx(tokens, from)
        .map(|i| tokens[i].lexeme(source).eq_ignore_ascii_case(kw))
        .unwrap_or(false)
}

impl<'a> Parser<'a> {
    /// `CREATE SECURITY POLICY …` — dispatched on `create_type_lexeme ==
    /// SECURITY` + next == `POLICY`.
    pub(crate) fn try_parse_create_mssql_security_policy(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("create_security_policy")?;
        let start_span = self.current_span();
        let create_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["CREATE".to_string()])?;
        let start = create_tok.span.start;
        // Permissive: tolerate a `CREATE OR { REPLACE | ALTER | REFRESH }`
        // modifier even though RLS policies don't standardly take one.
        if next_lexeme_is(self.tokens, self.idx, self.source, "OR") {
            self.advance();
            self.advance();
        }
        self.parse_security_policy_tail(SecurityPolicyAction::Create, start)
    }

    /// `ALTER SECURITY POLICY …` — dispatched on `SECURITY` + next == `POLICY`.
    pub(crate) fn try_parse_alter_mssql_security_policy(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("alter_security_policy")?;
        let start_span = self.current_span();
        let alter_tok = self
            .advance()
            .ok_or_eof(start_span, vec!["ALTER".to_string()])?;
        let start = alter_tok.span.start;
        self.parse_security_policy_tail(SecurityPolicyAction::Alter, start)
    }

    /// Shared tail: consume `SECURITY POLICY`, the name and what follows it
    /// ([`Self::security_policy_end`]), capturing the governance-bearing
    /// primitives — the `STATE`, and whether filter / block predicates
    /// appear.
    fn parse_security_policy_tail(
        &mut self,
        action: SecurityPolicyAction,
        start: u32,
    ) -> ParseResult<AstStmt> {
        // SECURITY (identifier) POLICY (keyword) — guaranteed by the dispatcher.
        self.advance()
            .ok_or_eof(self.current_span(), vec!["SECURITY".to_string()])?;
        let policy_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["POLICY".to_string()])?;
        let mut end = policy_tok.span.end;

        self.skip_trivia();
        let (after_name, name) = match self.object_ref_at(self.idx, self.id_gen.next()) {
            Some((after, name)) => (after, Some(name)),
            None => (self.idx, None),
        };
        let past = self.security_policy_end(after_name);
        let mut predicates = Vec::new();
        let mut state = PolicyState::Unset;
        let mut has_filter_predicate = false;
        let mut has_block_predicate = false;
        let mut depth: u32 = 0;
        while self.idx < past {
            let tok = &self.tokens[self.idx];
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
            } else if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                depth = depth.saturating_sub(1);
            }
            let lx = tok.lexeme(self.source);
            if lx.eq_ignore_ascii_case("STATE") {
                // STATE = { ON | OFF }
                if let Some(eq) = next_sig_idx(self.tokens, self.idx + 1) {
                    if matches!(self.tokens[eq].kind, TokenKind::Operator(Operator::Eq)) {
                        if let Some(v) = next_sig_idx(self.tokens, eq + 1) {
                            let vl = self.tokens[v].lexeme(self.source);
                            if vl.eq_ignore_ascii_case("ON") {
                                state = PolicyState::On;
                            } else if vl.eq_ignore_ascii_case("OFF") {
                                state = PolicyState::Off;
                            }
                        }
                    }
                }
            } else if lx.eq_ignore_ascii_case("FILTER")
                && next_lexeme_is(self.tokens, self.idx + 1, self.source, "PREDICATE")
            {
                has_filter_predicate = true;
                if depth == 0 {
                    predicates.push(
                        self.security_predicate_after(
                            self.idx + 1,
                            AstSecurityPredicateKind::Filter,
                        ),
                    );
                }
            } else if lx.eq_ignore_ascii_case("BLOCK")
                && next_lexeme_is(self.tokens, self.idx + 1, self.source, "PREDICATE")
            {
                has_block_predicate = true;
                if depth == 0 {
                    predicates.push(
                        self.security_predicate_after(
                            self.idx + 1,
                            AstSecurityPredicateKind::Block,
                        ),
                    );
                }
            }
            end = tok.span.end;
            self.idx += 1;
        }

        let stmt_span = Span { start, end };
        let ast = AstMssqlSecurityPolicy {
            node_id: self.id_gen.next(),
            span: stmt_span,
            action,
            state,
            has_filter_predicate,
            has_block_predicate,
            name,
            predicates,
        };
        Ok(AstStmt::MssqlSecurityPolicy(Box::new(ast)))
    }

    /// The index past what follows a security policy's name at `i`: `change
    /// [, change]*`, `WITH (…)` and `NOT FOR REPLICATION`, each optional. A
    /// change is `{ADD | ALTER | DROP} [FILTER | BLOCK] PREDICATE [function
    /// (…)] ON table [{AFTER | BEFORE} operation]`, or `{ADD | DROP} NOT FOR
    /// REPLICATION`.
    fn security_policy_end(&self, i: usize) -> usize {
        const OPERATIONS: &[&[&str]] = &[
            &["AFTER", "INSERT"],
            &["AFTER", "UPDATE"],
            &["BEFORE", "UPDATE"],
            &["BEFORE", "DELETE"],
        ];
        let replication = |at: usize| self.words_end(at, &["NOT", "FOR", "REPLICATION"]);
        let change = |at: usize| {
            let verb = self.any_words_end(at, &[&["ADD"], &["ALTER"], &["DROP"]])?;
            if let Some(end) = replication(verb) {
                return Some(end);
            }
            let kind = self
                .any_words_end(verb, &[&["FILTER"], &["BLOCK"]])
                .unwrap_or(verb);
            let predicate = self.words_end(kind, &["PREDICATE"])?;
            // Of a predicate with no whole `[function (…)] ON table`, only
            // the words before it are the change's.
            let table = || {
                let on = match self.word_at(predicate, "ON") {
                    true => predicate,
                    false => self.parens_end(self.object_name_end(predicate)?)?,
                };
                self.object_name_end(self.words_end(on, &["ON"])?)
            };
            let end = table().unwrap_or(predicate);
            Some(self.any_words_end(end, OPERATIONS).unwrap_or(end))
        };
        let end = self.comma_list_end(i, change).unwrap_or(i);
        let end = self
            .words_end(end, &["WITH"])
            .and_then(|open| self.parens_end(open))
            .unwrap_or(end);
        replication(end).unwrap_or(end)
    }

    /// The predicate whose `PREDICATE` word is the first significant token
    /// at or after `from`: `[fn(args)] ON table`, read without consuming. A
    /// part that is not there is left empty.
    fn security_predicate_after(
        &self,
        from: usize,
        kind: AstSecurityPredicateKind,
    ) -> AstSecurityPredicate {
        let mut predicate = AstSecurityPredicate {
            kind,
            function: None,
            args_span: None,
            table: None,
        };
        let is_on = |i: usize| {
            self.tokens[i]
                .lexeme(self.source)
                .eq_ignore_ascii_case("ON")
        };
        let Some(mut at) =
            next_sig_idx(self.tokens, from).and_then(|w| next_sig_idx(self.tokens, w + 1))
        else {
            return predicate;
        };
        if !is_on(at) {
            if let Some((next, function)) = self.object_ref_at(at, self.id_gen.next()) {
                predicate.function = Some(function);
                at = next_sig_idx(self.tokens, next).unwrap_or(self.tokens.len());
            }
            let opens = self
                .tokens
                .get(at)
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
            if let (true, Some(close)) = (opens, self.closing_paren_index(at)) {
                predicate.args_span = Some(Span {
                    start: self.tokens[at].span.start,
                    end: self.tokens[close].span.end,
                });
                at = next_sig_idx(self.tokens, close + 1).unwrap_or(self.tokens.len());
            }
        }
        if at < self.tokens.len() && is_on(at) {
            predicate.table = next_sig_idx(self.tokens, at + 1)
                .and_then(|t| self.object_ref_at(t, self.id_gen.next()))
                .map(|r| r.1);
        }
        predicate
    }
}
