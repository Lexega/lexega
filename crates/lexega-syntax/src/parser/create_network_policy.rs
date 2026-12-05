// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parser for CREATE NETWORK POLICY statements.
//!
//! Syntax:
//!   CREATE [OR REPLACE] NETWORK POLICY [IF NOT EXISTS] name
//!     [ALLOWED_NETWORK_RULE_LIST = (...)]
//!     [BLOCKED_NETWORK_RULE_LIST = (...)]
//!     [ALLOWED_IP_LIST = (...)]
//!     [BLOCKED_IP_LIST = (...)]
//!     [COMMENT = '...']

use crate::ast::AstOrWord;
use crate::ast::AstStmt;
use crate::ast::{
    AstCreateNetworkPolicy, AstNetworkPolicyProperty, AstNetworkPolicyPropertyKind,
    AstUnknownClause, UnknownKind,
};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Operator, Punctuation, Span, TokenKind};
use crate::parser::core::{ends_statement, Parser, StatementContext};
use crate::syntax::SyntaxCreateNetworkPolicy;

impl<'a> Parser<'a> {
    pub(crate) fn try_parse_create_network_policy(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("create_network_policy")?;

        // CREATE
        let create_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["CREATE".to_string()])?;
        let create_span = create_tok.span;
        let create_token_id = self.last_token_id();

        // Optional OR REPLACE or OR ALTER
        let or_clause = self.parse_or_clause(&[AstOrWord::Replace, AstOrWord::Alter])?;
        let (or_token_id, replace_token_id) = or_clause.replace_tokens();

        // NETWORK (Identifier, NOT Keyword!)
        let network_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["NETWORK".to_string()])?;

        if !matches!(network_tok.kind, TokenKind::Identifier { .. })
            || !network_tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("NETWORK")
        {
            return Err(ParseError::new(
                network_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: "Expected NETWORK keyword".to_string(),
                },
            ));
        }
        let network_span = network_tok.span;

        // POLICY (Keyword)
        let policy_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["POLICY".to_string()])?;
        if !matches!(policy_tok.kind, TokenKind::Keyword(Keyword::Policy)) {
            return Err(ParseError::new(
                policy_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: "Expected POLICY keyword".to_string(),
                },
            ));
        }
        let policy_span = policy_tok.span;
        let policy_token_id = self.last_token_id();

        // Optional IF NOT EXISTS
        let (if_not_exists_span, if_token_id, not_token_id, exists_token_id) =
            if let Some(tok) = self.peek_non_trivia() {
                if matches!(tok.kind, TokenKind::Keyword(Keyword::If)) {
                    let if_tok = self.advance().expect_invariant("IF keyword after peek");
                    let if_span = if_tok.span;
                    let if_token_id = self.last_token_id();

                    let not_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec!["NOT".to_string()])?;
                    if !matches!(not_tok.kind, TokenKind::Keyword(Keyword::Not)) {
                        return Err(ParseError::new(
                            not_tok.span,
                            ParseErrorKind::InvalidStatement {
                                message: "Expected NOT after IF".to_string(),
                            },
                        ));
                    }
                    let _not_span = not_tok.span;
                    let not_token_id = self.last_token_id();

                    let exists_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec!["EXISTS".to_string()])?;
                    if !matches!(exists_tok.kind, TokenKind::Keyword(Keyword::Exists)) {
                        return Err(ParseError::new(
                            exists_tok.span,
                            ParseErrorKind::InvalidStatement {
                                message: "Expected EXISTS after IF NOT".to_string(),
                            },
                        ));
                    }
                    let exists_span = exists_tok.span;
                    let exists_token_id = self.last_token_id();

                    let if_not_exists_span = Span {
                        start: if_span.start,
                        end: exists_span.end,
                    };
                    (
                        Some(if_not_exists_span),
                        Some(if_token_id),
                        Some(not_token_id),
                        Some(exists_token_id),
                    )
                } else {
                    (None, None, None, None)
                }
            } else {
                (None, None, None, None)
            };

        // Policy name
        let policy_name_span = self.parse_qualified_name_span()?;

        // Parse properties (all optional)
        let (properties, extras) = self.network_policy_properties();
        let stmt_end = self
            .last_consumed_span()
            .map_or(policy_name_span.end, |last| last.end);

        let stmt_span = Span {
            start: create_span.start,
            end: stmt_end,
        };

        // Build syntax node
        let syntax_node = SyntaxCreateNetworkPolicy {
            create_keyword: create_token_id,
            or_keyword: or_token_id,
            replace_keyword: replace_token_id,
            if_keyword: if_token_id,
            not_keyword: not_token_id,
            exists_keyword: exists_token_id,
            network_span,
            policy_keyword: policy_token_id,
            policy_name_span,
            span: stmt_span,
        };
        let syntax_id = self.syntax_arena.alloc_create_network_policy(syntax_node);

        // Build AST node
        let ast = AstCreateNetworkPolicy {
            node_id: self.id_gen.next(),
            span: stmt_span,
            syntax_id: Some(syntax_id),
            create_span,
            or_clause: or_clause.clause(),
            network_span,
            policy_span,
            if_not_exists_span,
            policy_name_span,
            properties,
            extras,
        };
        Ok(AstStmt::CreateNetworkPolicy(Box::new(ast)))
    }

    /// The network policy properties from the current token up to the end of
    /// the statement, or to another statement. Text there that is no
    /// property is kept, up to the next word that names one.
    pub(crate) fn network_policy_properties(
        &mut self,
    ) -> (Vec<AstNetworkPolicyProperty>, Vec<AstUnknownClause>) {
        const NAMES: &[&[&str]] = &[
            &["ALLOWED_IP_LIST"],
            &["BLOCKED_IP_LIST"],
            &["ALLOWED_NETWORK_RULE_LIST"],
            &["BLOCKED_NETWORK_RULE_LIST"],
            &["COMMENT"],
        ];
        let ends = |p: &Self, i: usize| {
            p.tokens.get(i).is_none_or(ends_statement)
                || p.starts_statement(i, StatementContext::Recovery)
        };
        let mut properties = Vec::new();
        let mut extras = Vec::new();
        loop {
            let property = self.try_read(|p| p.try_parse_network_policy_property().ok());
            if let Some(property) = property {
                properties.push(property);
                continue;
            }
            let first = self.idx;
            if ends(self, first) {
                return (properties, extras);
            }
            let mut past = first + 1;
            while !ends(self, past) && self.any_words_end(past, NAMES).is_none() {
                past += 1;
            }
            self.idx = past;
            extras.extend(self.tokens_span(first, past).map(|span| AstUnknownClause {
                introducer: Some(self.tokens[first].span),
                text: crate::ast::UnreadText { span },
                kind: UnknownKind::Property,
                node_id: self.id_gen.next(),
            }));
        }
    }

    /// Parse a network policy property: ALLOWED_IP_LIST = (...), etc.
    pub(crate) fn try_parse_network_policy_property(
        &mut self,
    ) -> ParseResult<AstNetworkPolicyProperty> {
        let prop_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["property".to_string()])?;

        let property_name_span = prop_tok.span;
        let property_name = prop_tok.lexeme(self.source).to_uppercase();

        // Expect '='
        let eq_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["=".to_string()])?;
        if !matches!(eq_tok.kind, TokenKind::Operator(Operator::Eq)) {
            return Err(ParseError::new(
                eq_tok.span,
                ParseErrorKind::UnexpectedToken {
                    expected: vec!["=".to_string()],
                    found: eq_tok.lexeme(self.source).to_string(),
                },
            ));
        }
        let eq_span = eq_tok.span;

        match property_name.as_str() {
            "ALLOWED_IP_LIST" | "BLOCKED_IP_LIST" => {
                // Parse string list: ('value1', 'value2', ...)
                let (list_span, lparen_token, rparen_token, values) = self.parse_string_list()?;

                let kind = if property_name == "ALLOWED_IP_LIST" {
                    AstNetworkPolicyPropertyKind::AllowedIpList {
                        property_name_span,
                        eq_span,
                        list_span,
                        lparen_token: Some(lparen_token),
                        rparen_token: Some(rparen_token),
                        values,
                    }
                } else {
                    AstNetworkPolicyPropertyKind::BlockedIpList {
                        property_name_span,
                        eq_span,
                        list_span,
                        lparen_token: Some(lparen_token),
                        rparen_token: Some(rparen_token),
                        values,
                    }
                };

                Ok(AstNetworkPolicyProperty {
                    node_id: self.id_gen.next(),
                    span: Span {
                        start: property_name_span.start,
                        end: list_span.end,
                    },
                    kind,
                })
            }

            "ALLOWED_NETWORK_RULE_LIST" | "BLOCKED_NETWORK_RULE_LIST" => {
                // Parse string list: ('rule1', 'rule2', ...), or one rule
                // written alone (`ADD ALLOWED_NETWORK_RULE_LIST = 'rule'`).
                let alone = self
                    .peek_non_trivia()
                    .filter(|t| t.kind.is_string_literal());
                let (list_span, lparen_token, rparen_token, rules) = match alone {
                    Some(rule) => {
                        self.advance();
                        (rule.span, None, None, vec![rule.span])
                    }
                    None => {
                        let (span, lparen, rparen, rules) = self.parse_string_list()?;
                        (span, Some(lparen), Some(rparen), rules)
                    }
                };

                let kind = if property_name == "ALLOWED_NETWORK_RULE_LIST" {
                    AstNetworkPolicyPropertyKind::AllowedNetworkRuleList {
                        property_name_span,
                        eq_span,
                        list_span,
                        lparen_token,
                        rparen_token,
                        rules,
                    }
                } else {
                    AstNetworkPolicyPropertyKind::BlockedNetworkRuleList {
                        property_name_span,
                        eq_span,
                        list_span,
                        lparen_token,
                        rparen_token,
                        rules,
                    }
                };

                Ok(AstNetworkPolicyProperty {
                    node_id: self.id_gen.next(),
                    span: Span {
                        start: property_name_span.start,
                        end: list_span.end,
                    },
                    kind,
                })
            }

            "COMMENT" => {
                // Parse string literal
                let comment_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["string".to_string()])?;
                if !comment_tok.kind.is_string_literal() {
                    return Err(ParseError::new(
                        comment_tok.span,
                        ParseErrorKind::UnexpectedToken {
                            expected: vec!["string literal".to_string()],
                            found: comment_tok.lexeme(self.source).to_string(),
                        },
                    ));
                }
                let comment_span = comment_tok.span;

                Ok(AstNetworkPolicyProperty {
                    node_id: self.id_gen.next(),
                    span: Span {
                        start: property_name_span.start,
                        end: comment_span.end,
                    },
                    kind: AstNetworkPolicyPropertyKind::Comment {
                        property_name_span,
                        eq_span,
                        comment_span,
                    },
                })
            }

            _ => Err(ParseError::new(
                property_name_span,
                ParseErrorKind::InvalidStatement {
                    message: format!("Unknown network policy property: {}", property_name),
                },
            )),
        }
    }

    /// Parse a string list: ('value1', 'value2', ...)
    fn parse_string_list(
        &mut self,
    ) -> ParseResult<(Span, crate::cst::TokenId, crate::cst::TokenId, Vec<Span>)> {
        // Opening paren
        let lparen_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["(".to_string()])?;
        if !matches!(lparen_tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
            return Err(ParseError::new(
                lparen_tok.span,
                ParseErrorKind::UnexpectedToken {
                    expected: vec!["(".to_string()],
                    found: lparen_tok.lexeme(self.source).to_string(),
                },
            ));
        }
        let lparen_token = self.last_token_id();
        let list_start = lparen_tok.span.start;

        let mut values = Vec::new();

        // Parse values (could be empty list)
        loop {
            // Check for closing paren
            if let Some(tok) = self.peek_non_trivia() {
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                    break;
                }
            }

            // Parse string value
            let val_tok = self
                .advance()
                .ok_or_eof(self.current_span(), vec!["string".to_string()])?;
            if !val_tok.kind.is_string_literal() {
                return Err(ParseError::new(
                    val_tok.span,
                    ParseErrorKind::UnexpectedToken {
                        expected: vec!["string literal".to_string()],
                        found: val_tok.lexeme(self.source).to_string(),
                    },
                ));
            }
            values.push(val_tok.span);

            // Check for comma or closing paren
            if let Some(tok) = self.peek_non_trivia() {
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                    self.advance(); // consume comma
                } else if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                    break;
                } else {
                    return Err(ParseError::new(
                        tok.span,
                        ParseErrorKind::UnexpectedToken {
                            expected: vec![",".to_string(), ")".to_string()],
                            found: tok.lexeme(self.source).to_string(),
                        },
                    ));
                }
            }
        }

        // Closing paren
        let rparen_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec![")".to_string()])?;
        if !matches!(rparen_tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
            return Err(ParseError::new(
                rparen_tok.span,
                ParseErrorKind::UnexpectedToken {
                    expected: vec![")".to_string()],
                    found: rparen_tok.lexeme(self.source).to_string(),
                },
            ));
        }
        let rparen_token = self.last_token_id();
        let list_end = rparen_tok.span.end;

        let list_span = Span {
            start: list_start,
            end: list_end,
        };

        Ok((list_span, lparen_token, rparen_token, values))
    }
}
