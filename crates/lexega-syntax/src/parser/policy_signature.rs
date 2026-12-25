// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The signature of a Snowflake policy: `( <name> <type> [ , … ] )`.

use crate::ast::{AstDataType, AstPolicyParameter};
use crate::cst::TokenId;
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Punctuation, Span, TokenKind};
use crate::parser::core::Parser;

/// A policy's signature, its parentheses included.
pub(crate) struct PolicySignature {
    pub(crate) span: Span,
    pub(crate) parameters: Vec<AstPolicyParameter>,
    pub(crate) lparen: TokenId,
    pub(crate) rparen: TokenId,
}

impl<'a> Parser<'a> {
    /// The signature at the current token.
    pub(crate) fn parse_policy_signature(&mut self) -> ParseResult<PolicySignature> {
        let start = self.expect_signature_punctuation(Punctuation::LParen, "(")?;
        let lparen = self.last_token_id();
        let mut parameters = Vec::new();
        while !self.at_punctuation(Punctuation::RParen) {
            if !parameters.is_empty() {
                self.expect_signature_punctuation(Punctuation::Comma, ",")?;
            }
            parameters.push(self.parse_policy_parameter()?);
        }
        let end = self.expect_signature_punctuation(Punctuation::RParen, ")")?;
        Ok(PolicySignature {
            span: Span {
                start: start.start,
                end: end.end,
            },
            parameters,
            lparen,
            rparen: self.last_token_id(),
        })
    }

    fn parse_policy_parameter(&mut self) -> ParseResult<AstPolicyParameter> {
        let name = self
            .peek_non_trivia()
            .ok_or_eof(self.current_span(), vec!["parameter name".to_string()])?;
        if !self.can_be_identifier_token(name) {
            return Err(signature_error(name.span, "Expected a parameter name"));
        }
        let name_span = self
            .advance()
            .expect_invariant("a parameter name peeked above")
            .span;
        let type_span = self.parse_policy_type()?.span();
        Ok(AstPolicyParameter {
            node_id: self.id_gen.next(),
            span: Span {
                start: name_span.start,
                end: type_span.end,
            },
            name_span,
            type_span,
        })
    }

    /// The type at the current token, of a parameter or of what a policy
    /// returns.
    pub(crate) fn parse_policy_type(&mut self) -> ParseResult<AstDataType> {
        self.parse_data_type()
            .unwrap_or_else(|| Err(signature_error(self.current_span(), "Expected a type")))
    }

    fn at_punctuation(&mut self, wanted: Punctuation) -> bool {
        self.peek_non_trivia()
            .is_some_and(|tok| tok.kind == TokenKind::Punctuation(wanted))
    }

    /// Take the `wanted` token, written `written`, and give its span.
    fn expect_signature_punctuation(
        &mut self,
        wanted: Punctuation,
        written: &str,
    ) -> ParseResult<Span> {
        let tok = self
            .peek_non_trivia()
            .ok_or_eof(self.current_span(), vec![written.to_string()])?;
        if tok.kind != TokenKind::Punctuation(wanted) {
            return Err(signature_error(
                tok.span,
                &format!("Expected '{written}' in the policy's signature"),
            ));
        }
        let taken = self
            .advance()
            .expect_invariant("the punctuation peeked above");
        Ok(taken.span)
    }
}

fn signature_error(span: Span, message: &str) -> ParseError {
    ParseError::new(
        span,
        ParseErrorKind::InvalidStatement {
            message: message.to_string(),
        },
    )
}
