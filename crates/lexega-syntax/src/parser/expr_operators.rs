// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Binary and unary operator parsing with precedence handling.
//!
//! Implements a Pratt parser for expression precedence:
//! - Arithmetic: `+`, `-`, `*`, `/`, `%`
//! - Comparison: `=`, `<>`, `<`, `>`, `<=`, `>=`
//! - Logical: `AND`, `OR`, `NOT`
//! - String: `||` (concatenation), `LIKE`, `ILIKE`
//! - Set membership: `IN`, `NOT IN`, `BETWEEN`
//! - NULL checks: `IS NULL`, `IS NOT NULL`
//!
//! Reference: <https://docs.snowflake.com/en/sql-reference/operators>

use crate::ast::{AstChainOperator, AstExpr, AstLiteral, AstQuantifier, BinaryOperator};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Punctuation, Span, Token, TokenKind};
use crate::parser::core::{track_depth, Parser};

/// A compound assignment's operator ([`Parser::compound_assignment_at`]):
/// `a |= 4` assigns `a | 4`.
pub(crate) struct CompoundAssignment {
    pub(crate) operator: BinaryOperator,
    /// The operator's token, and its span.
    pub(crate) op_token: crate::cst::TokenId,
    pub(crate) op_span: Span,
    /// How many tokens it is written as: 2 for `+` `=`, 1 for `|=`.
    pub(crate) tokens: usize,
    /// The operator through its `=`.
    pub(crate) span: Span,
}
use crate::parser::expr::{
    compound_predicate_binding_power, infix_binding_power, is_expr_terminator, ChainLevel,
};

impl<'a> Parser<'a> {
    /// A method's arguments, its `(` the current token: the `(`, each
    /// argument read as an expression, and the `)`.
    fn method_arguments(&mut self) -> ParseResult<(Span, Vec<AstExpr>, Span)> {
        let lparen_span = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["(".to_string()])?
            .span;
        let mut args = Vec::new();
        loop {
            if let Some(t) = self.peek() {
                if matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                ) {
                    break;
                }
            } else {
                return Err(ParseError::unexpected_eof(
                    self.current_span(),
                    vec![")".to_string()],
                ));
            }
            args.push(self.parse_expr()?);
            if let Some(t) = self.peek() {
                if matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                ) {
                    self.advance(); // consume comma
                }
            }
        }
        let rparen_span = self
            .advance()
            .ok_or_eof(self.current_span(), vec![")".to_string()])?
            .span;
        Ok((lparen_span, args, rparen_span))
    }

    /// The rest of the slice `base[lower:upper]` whose `[` is the token
    /// `l_bracket`, the cursor at its `:`: the colon, the upper bound where
    /// written, and the `]`.
    fn finish_array_slice(
        &mut self,
        base: AstExpr,
        l_bracket: crate::cst::TokenId,
        lower: Option<AstExpr>,
    ) -> ParseResult<AstExpr> {
        let colon = self.current_token_id();
        self.advance().expect_invariant("slice `:` peeked above");
        let closes = self.peek().is_some_and(|t| {
            matches!(
                t.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RBracket)
            )
        });
        let upper = if closes {
            None
        } else {
            Some(Box::new(self.parse_expr()?))
        };
        let r_bracket = self.current_token_id();
        let rbracket_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["]".to_string()])?;
        if !matches!(
            rbracket_tok.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::RBracket)
        ) {
            return Err(ParseError::unexpected_token(
                rbracket_tok.span,
                vec!["]".to_string()],
                Parser::token_description(rbracket_tok, self.source),
            ));
        }
        let span = Span {
            start: base.span().start,
            end: rbracket_tok.span.end,
        };
        let syntax_id = self
            .syntax_arena
            .alloc_array_slice(crate::syntax::SyntaxArraySlice {
                l_bracket,
                colon,
                r_bracket,
                span,
            });
        Ok(AstExpr::ArraySlice {
            node_id: self.id_gen.next(),
            syntax_id,
            base: Box::new(base),
            lower: lower.map(Box::new),
            upper,
            span,
        })
    }

    /// The value a compound assignment gives its target: `target
    /// <operator> value`, the target read again where it is written
    /// (`SET @v += e`, `UPDATE … SET col += e` and `SELECT @v += e` assign
    /// `@v + e`).
    pub(crate) fn compound_assigned_value(
        &mut self,
        compound: &CompoundAssignment,
        qualifier: Option<&crate::ast::AstObjectRef>,
        name: &crate::ast::AstIdentifier,
        value: crate::ast::AstExpr,
    ) -> crate::ast::AstExpr {
        let read = crate::ast::AstExpr::Ident {
            node_id: self.id_gen.next(),
            column_ref: crate::ast::AstColumnRef {
                node_id: self.id_gen.next(),
                qualifier: qualifier.cloned(),
                name: crate::ast::AstIdentifier {
                    node_id: self.id_gen.next(),
                    ..name.clone()
                },
                outer_join_marker: None,
            },
        };
        let syntax_id = self
            .syntax_arena
            .alloc_binary_op(crate::syntax::SyntaxBinaryOp {
                op_token: compound.op_token,
                span: compound.op_span,
            });
        crate::ast::AstExpr::BinaryOp {
            node_id: self.id_gen.next(),
            span: Span {
                start: read.span().start,
                end: value.span().end,
            },
            left: Box::new(read),
            operator: compound.operator,
            syntax_id,
            right: Box::new(value),
        }
    }

    /// Map a token to a BinaryOperator enum variant.
    ///
    /// Handles normalization (e.g., both `!=` and `<>` map to `NotEqual`).
    /// Returns None for tokens that are not binary operators.
    /// T-SQL's compound assignment operator at the current token: `+=`,
    /// `-=`, `*=`, `/=`, `%=`, `^=` (the operator, then `=` written against
    /// it), or `|=` / `&=` (one token each).
    pub(crate) fn compound_assignment_at(&self) -> Option<CompoundAssignment> {
        use crate::lexer::Operator;
        let op = self.peek()?;
        let (operator, tokens, end) = if matches!(op.kind, TokenKind::Operator(Operator::PipeEq)) {
            (BinaryOperator::BitwiseOr, 1, op.span.end)
        } else if matches!(op.kind, TokenKind::Operator(Operator::AmpEq)) {
            (BinaryOperator::BitwiseAnd, 1, op.span.end)
        } else if matches!(op.kind, TokenKind::Operator(o) if o != Operator::Eq) {
            let eq = self.peek_ahead(1).filter(|eq| {
                matches!(eq.kind, TokenKind::Operator(Operator::Eq)) && eq.span.start == op.span.end
            })?;
            (self.token_to_binary_operator(op)?, 2, eq.span.end)
        } else {
            return None;
        };
        Some(CompoundAssignment {
            operator,
            op_token: self.current_token_id(),
            op_span: op.span,
            tokens,
            span: Span {
                start: op.span.start,
                end,
            },
        })
    }

    /// The operator `tok` writes, by its name.
    fn named_operator(&self, tok: &Token) -> Option<crate::ast::BinaryOperator> {
        crate::ast::OperatorName::of(tok.lexeme(self.source)).map(crate::ast::BinaryOperator::Other)
    }

    pub(crate) fn token_to_binary_operator(
        &self,
        tok: &Token,
    ) -> Option<crate::ast::BinaryOperator> {
        use crate::ast::BinaryOperator;
        use crate::lexer::{Keyword, Operator};

        match &tok.kind {
            // Arithmetic operators
            TokenKind::Operator(Operator::Plus) => Some(BinaryOperator::Plus),
            TokenKind::Operator(Operator::Minus) => Some(BinaryOperator::Minus),
            TokenKind::Operator(Operator::Star) => Some(BinaryOperator::Multiply),
            TokenKind::Operator(Operator::Slash) => Some(BinaryOperator::Divide),
            TokenKind::Operator(Operator::Percent) => Some(BinaryOperator::Modulo),
            // An operator written as a word
            TokenKind::Identifier {
                word_operator: Some(word),
                ..
            } => word.between_operands(),

            // Comparison operators (normalize aliases)
            TokenKind::Operator(Operator::Eq | Operator::EqEq) => Some(BinaryOperator::Equal),
            TokenKind::Operator(Operator::NotEq) | TokenKind::Operator(Operator::AngleNotEq) => {
                Some(BinaryOperator::NotEqual)
            }
            TokenKind::Operator(Operator::Lt) => Some(BinaryOperator::LessThan),
            // `!>` is not greater than, `!<` not less than (T-SQL)
            TokenKind::Operator(Operator::Le | Operator::BangGt) => {
                Some(BinaryOperator::LessThanOrEqual)
            }
            TokenKind::Operator(Operator::LtEqGt) => Some(BinaryOperator::NullSafeEqual),
            TokenKind::Operator(Operator::Gt) => Some(BinaryOperator::GreaterThan),
            TokenKind::Operator(Operator::Ge | Operator::BangLt) => {
                Some(BinaryOperator::GreaterThanOrEqual)
            }

            // Logical operators
            TokenKind::Keyword(Keyword::And) => Some(BinaryOperator::And),
            TokenKind::Keyword(Keyword::Or) => Some(BinaryOperator::Or),
            TokenKind::Keyword(Keyword::Not) => Some(BinaryOperator::Not),
            TokenKind::Operator(Operator::AmpAmpAnd) => Some(BinaryOperator::LogicalAnd),

            // || operator: dialect-dependent semantics
            TokenKind::Operator(Operator::PipePipe) => {
                if self.dialect.pipe_pipe_is_concat() {
                    Some(BinaryOperator::Concat)
                } else {
                    Some(BinaryOperator::LogicalOr)
                }
            }

            // Pattern matching operators
            TokenKind::Keyword(Keyword::Like) => Some(BinaryOperator::Like),
            TokenKind::Keyword(Keyword::Ilike) => Some(BinaryOperator::ILike),
            TokenKind::Keyword(Keyword::Rlike) => Some(BinaryOperator::RLike),
            TokenKind::Keyword(Keyword::Regexp) => Some(BinaryOperator::RLike), // REGEXP is alias for RLIKE

            // PostgreSQL geometric operators
            TokenKind::Operator(Operator::LtMinusGt) => Some(BinaryOperator::Distance),

            // PostgreSQL array operators
            TokenKind::Operator(Operator::AtGt) => Some(BinaryOperator::ArrayContains),
            TokenKind::Operator(Operator::LtAt) => Some(BinaryOperator::ArrayContainedBy),
            TokenKind::Operator(Operator::AmpAmp) => Some(BinaryOperator::ArrayOverlap),

            // PostgreSQL / MySQL JSON operators (lexer uses RightArrow for ->).
            // `->>` lexes to `MinusGtGt` only in JSON dialects (the lexer makes
            // that dialect decision); elsewhere it stays `Pipe`, the pipe-chain
            // operator, and is not a binary operator here.
            TokenKind::Operator(Operator::RightArrow) => Some(BinaryOperator::JsonField),
            TokenKind::Operator(Operator::MinusGtGt) => Some(BinaryOperator::JsonFieldText),
            TokenKind::Operator(Operator::HashGt) => Some(BinaryOperator::JsonPath),
            TokenKind::Operator(Operator::HashGtGt) => Some(BinaryOperator::JsonPathText),
            TokenKind::Operator(Operator::AtQuestion) => Some(BinaryOperator::JsonContains),
            // A `?` after an operand is the key-exists operator; where an
            // operand starts it is a placeholder.
            TokenKind::Operator(Operator::QuestionQuestion) | TokenKind::Placeholder => {
                Some(BinaryOperator::JsonExists)
            }
            TokenKind::Operator(Operator::QuestionBar) => Some(BinaryOperator::JsonExistsAny),
            TokenKind::Operator(Operator::QuestionAmp) => Some(BinaryOperator::JsonExistsAll),

            // PostgreSQL text-search and string operators
            TokenKind::Operator(Operator::AtAt) => Some(BinaryOperator::QueryMatch),
            TokenKind::Operator(Operator::CaretAt) => Some(BinaryOperator::StartsWith),

            // PostgreSQL regex operators
            TokenKind::Operator(Operator::Tilde) | TokenKind::Operator(Operator::RegexMatch) => {
                Some(BinaryOperator::RegexMatch)
            }
            TokenKind::Operator(Operator::RegexMatchI) => Some(BinaryOperator::RegexMatchI),
            TokenKind::Operator(Operator::RegexNotMatch) => Some(BinaryOperator::RegexNotMatch),
            TokenKind::Operator(Operator::RegexNotMatchI) => Some(BinaryOperator::RegexNotMatchI),

            // Bitwise operators
            TokenKind::Operator(Operator::LtLt) => Some(BinaryOperator::LeftShift),
            TokenKind::Operator(Operator::GtGt) => Some(BinaryOperator::RightShift),
            TokenKind::Operator(Operator::Caret) => Some(BinaryOperator::BitwiseXor),
            TokenKind::Operator(Operator::Hash) => Some(BinaryOperator::BitwiseXorPg),
            TokenKind::Operator(Operator::Amp) => Some(BinaryOperator::BitwiseAnd),
            TokenKind::Operator(Operator::Bar) => Some(BinaryOperator::BitwiseOr),
            TokenKind::Operator(Operator::Power) => Some(BinaryOperator::Exponent),
            TokenKind::Operator(Operator::HashMinus) => Some(BinaryOperator::JsonDeletePath),
            TokenKind::Operator(Operator::Other) => self.named_operator(tok),
            TokenKind::Operator(Operator::At)
                if self.dialect.supports_postgres_operator_symbols() =>
            {
                self.named_operator(tok)
            }

            _ => None,
        }
    }

    pub(crate) fn parse_mul_expr_in_mode(&mut self) -> ParseResult<AstExpr> {
        let _guard = track_depth("parse_mul_expr_in_mode", self.current_span())?;

        // Allow a leading spread operator at multiplicative precedence so
        // forms like "col IN (** [1,2,3])" parse correctly. If the first
        // token is "**", build a Spread node around the following primary
        // expression, otherwise parse a normal primary expression.
        let mut expr = if let Some(tok) = self.peek() {
            match &tok.kind {
                TokenKind::Operator(crate::lexer::Operator::StarStar) => {
                    let stars_tok = self.advance().ok_or_else(|| {
                        ParseError::unexpected_eof(
                            self.current_span(),
                            vec!["** operator".to_string()],
                        )
                    })?;
                    let inner = self.parse_primary_expr_in_mode()?;
                    let span = Span {
                        start: stars_tok.span.start,
                        end: stars_tok.span.end,
                    };
                    AstExpr::Spread {
                        stars_span: stars_tok.span,
                        expr: Box::new(inner),
                        span,
                        node_id: self.id_gen.next(),
                    }
                }
                _ => self.parse_primary_expr_in_mode()?,
            }
        } else {
            return Err(ParseError::unexpected_eof(
                self.current_span(),
                vec!["expression".to_string()],
            ));
        };

        // Handle postfix operators: ::, [], :field, ['field']
        // These can chain: data:items[0]:price
        // The `:` of a path written `col:['key']`, held for its bracket.
        let mut path_colon: Option<crate::cst::TokenId> = None;
        while let Some(tok) = self.peek() {
            match &tok.kind {
                // `instance!method(…)`: a method of a class instance (a
                // Snowflake budget or model), a call named by the
                // instance's name, the `!` and the method's name.
                TokenKind::Operator(crate::lexer::Operator::Bang)
                    if matches!(expr, AstExpr::Ident { .. })
                        && self
                            .peek_ahead(1)
                            .is_some_and(|method| self.can_be_identifier_token(method))
                        && self.peek_ahead(2).is_some_and(|lp| {
                            matches!(
                                lp.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                            )
                        }) =>
                {
                    // Both tokens are in the call's name span.
                    self.advance().expect_invariant("`!` confirmed by peek");
                    let method = self
                        .advance()
                        .expect_invariant("method name confirmed by peek");
                    let name_span = Span {
                        start: expr.span().start,
                        end: method.span.end,
                    };
                    expr = self.parse_function_call_from_lparen(
                        name_span,
                        None,
                        crate::parser::expr_functions::CallSite::Expression,
                    )?;
                }
                // T-SQL `type::Method(args)`: a static method of the type
                // the name before `::` writes.
                TokenKind::Operator(crate::lexer::Operator::ColonColon)
                    if self.dialect.static_method_calls()
                        && matches!(expr, AstExpr::Ident { .. })
                        && self
                            .peek_ahead(1)
                            .is_some_and(|method| self.can_be_identifier_token(method))
                        && self.peek_ahead(2).is_some_and(|lp| {
                            matches!(
                                lp.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                            )
                        }) =>
                {
                    let colons_span = self.advance().expect_invariant("`::` peeked above").span;
                    let method_name_span = self
                        .advance()
                        .expect_invariant("method name peeked above")
                        .span;
                    let type_span = expr.span();
                    let (lparen_span, args, rparen_span) = self.method_arguments()?;
                    expr = AstExpr::StaticMethodCall {
                        node_id: self.id_gen.next(),
                        type_span,
                        colons_span,
                        method_name_span,
                        args,
                        lparen_span,
                        rparen_span,
                        span: Span {
                            start: type_span.start,
                            end: rparen_span.end,
                        },
                    };
                }
                // :: type cast operator (PostgreSQL-style) - non-repeating, terminates postfix chain
                TokenKind::Operator(crate::lexer::Operator::ColonColon) => {
                    let colons_token_id = self.current_token_id();
                    let colons_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec!["::".to_string()])?;
                    let target_type = self.parse_cast_operator_type().ok_or_else(|| {
                        ParseError::invalid_expression(
                            self.current_span(),
                            "Expected type after :: cast operator".to_string(),
                        )
                    })??;
                    let span = Span {
                        start: expr.span().start,
                        end: self.data_type_span_end(&target_type),
                    };

                    // Build and allocate syntax node for type cast
                    let syntax_type_cast = crate::syntax::SyntaxTypeCast {
                        double_colon: colons_token_id,
                        span: colons_tok.span,
                    };
                    let syntax_id = self.syntax_arena.alloc_type_cast(syntax_type_cast);

                    expr = AstExpr::TypeCast {
                        node_id: self.id_gen.next(),
                        syntax_id,
                        expr: Box::new(expr),
                        target_type,
                        span,
                    };
                    // Continue loop to allow chained casts like ::NUMBER::TIMESTAMP
                }

                // Array subscript: expr[index] or Object field bracket notation: expr['field']
                // Special case: ARRAY[...] is a PostgreSQL array constructor, not a subscript
                TokenKind::Punctuation(crate::lexer::Punctuation::LBracket) => {
                    // Check if this is ARRAY[...] constructor (PostgreSQL syntax)
                    // We need to check if the preceding expression is a simple identifier "ARRAY"
                    let is_array_constructor = if let AstExpr::Ident { column_ref, .. } = &expr {
                        if column_ref.qualifier.is_none() {
                            // Find the token at the identifier's span position
                            let ident_span = column_ref.name.span;
                            let at = self
                                .tokens
                                .partition_point(|t| t.span.start < ident_span.start);
                            self.tokens.get(at).is_some_and(|t| {
                                t.span == ident_span
                                    && t.lexeme(self.source).eq_ignore_ascii_case("ARRAY")
                            })
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    let lbracket_token_id = self.current_token_id();
                    let lbracket_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec!["[".to_string()])?;

                    if is_array_constructor {
                        // Parse PostgreSQL ARRAY[elem1, elem2, ...] constructor
                        let array_start = expr.span().start;
                        let mut elements: Vec<AstExpr> = Vec::new();

                        loop {
                            let next = self.peek().ok_or_else(|| {
                                ParseError::unexpected_eof(
                                    self.current_span(),
                                    vec!["]".to_string()],
                                )
                            })?;

                            match &next.kind {
                                TokenKind::Punctuation(crate::lexer::Punctuation::RBracket) => {
                                    let rbracket_token_id = self.current_token_id();
                                    let rb = self.advance().expect_invariant(
                                        "RBracket confirmed by peek in ARRAY constructor",
                                    );
                                    let span = Span {
                                        start: array_start,
                                        end: rb.span.end,
                                    };

                                    // Build syntax node for array literal
                                    let syntax_array = crate::syntax::SyntaxArrayLiteral {
                                        l_bracket: lbracket_token_id,
                                        r_bracket: rbracket_token_id,
                                        span,
                                    };
                                    let syntax_id =
                                        self.syntax_arena.alloc_array_literal(syntax_array);

                                    // Replace the ARRAY identifier with an Array expression
                                    // array_keyword_span covers just the ARRAY keyword (no type params)
                                    let kw_span = if let AstExpr::Ident { column_ref, .. } = &expr {
                                        Some(column_ref.name.span)
                                    } else {
                                        None
                                    };
                                    expr = AstExpr::Array {
                                        syntax_id,
                                        elements,
                                        span,
                                        node_id: self.id_gen.next(),
                                        has_array_keyword: true,
                                        array_keyword_span: kw_span,
                                    };
                                    break;
                                }
                                _ => {
                                    let elem = self.parse_expr()?;
                                    elements.push(elem);

                                    if let Some(sep) = self.peek() {
                                        match sep.kind {
                                            TokenKind::Punctuation(
                                                crate::lexer::Punctuation::Comma,
                                            ) => {
                                                let _ = self.advance();
                                            }
                                            TokenKind::Punctuation(
                                                crate::lexer::Punctuation::RBracket,
                                            ) => {
                                                continue;
                                            }
                                            _ => {
                                                return Err(ParseError::unexpected_token(
                                                    sep.span,
                                                    vec![",".to_string(), "]".to_string()],
                                                    Parser::token_description(sep, self.source),
                                                ));
                                            }
                                        }
                                    } else {
                                        return Err(ParseError::new(
                                            lbracket_tok.span,
                                            ParseErrorKind::UnexpectedEof {
                                                expected: vec![",".to_string(), "]".to_string()],
                                            },
                                        ));
                                    }
                                }
                            }
                        }
                    } else {
                        // A slice, where the dialect writes them: `[lower:upper]`,
                        // either bound optional.
                        let slices = self.dialect.subscripts_take_slices();
                        let colon_next = |p: &Self| {
                            p.peek().is_some_and(|t| {
                                matches!(
                                    t.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::Colon)
                                )
                            })
                        };
                        let lower = if slices && colon_next(self) {
                            None
                        } else {
                            Some(self.parse_expr()?)
                        };
                        let index_or_field = match lower {
                            Some(index) if !(slices && colon_next(self)) => index,
                            lower => {
                                expr = self.finish_array_slice(expr, lbracket_token_id, lower)?;
                                continue;
                            }
                        };
                        // Normal array subscript or object field bracket notation
                        let rbracket_token_id = self.current_token_id();
                        let rbracket_tok = self
                            .advance()
                            .ok_or_eof(self.current_span(), vec!["]".to_string()])?;
                        if !matches!(
                            rbracket_tok.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::RBracket)
                        ) {
                            return Err(ParseError::unexpected_token(
                                rbracket_tok.span,
                                vec!["]".to_string()],
                                Parser::token_description(rbracket_tok, self.source),
                            ));
                        }
                        let span = Span {
                            start: expr.span().start,
                            end: rbracket_tok.span.end,
                        };

                        // Distinguish between array subscript and object field bracket notation
                        // based on whether the index expression is a string literal
                        match &index_or_field {
                            AstExpr::Literal {
                                node_id: _,
                                literal: AstLiteral::String { .. },
                            } => {
                                // Build and allocate syntax node for object field bracket
                                let syntax_bracket = crate::syntax::SyntaxBracketField {
                                    colon: path_colon.take(),
                                    l_bracket: lbracket_token_id,
                                    r_bracket: rbracket_token_id,
                                    span,
                                };
                                let syntax_id =
                                    self.syntax_arena.alloc_bracket_field(syntax_bracket);

                                expr = AstExpr::ObjectFieldBracket {
                                    node_id: self.id_gen.next(),
                                    syntax_id,
                                    base: Box::new(expr),
                                    field: Box::new(index_or_field),
                                    span,
                                };
                            }
                            _ => {
                                // Build and allocate syntax node for array subscript
                                let syntax_subscript = crate::syntax::SyntaxArraySubscript {
                                    colon: path_colon.take(),
                                    l_bracket: lbracket_token_id,
                                    r_bracket: rbracket_token_id,
                                    span,
                                };
                                let syntax_id =
                                    self.syntax_arena.alloc_array_subscript(syntax_subscript);

                                expr = AstExpr::ArraySubscript {
                                    node_id: self.id_gen.next(),
                                    syntax_id,
                                    base: Box::new(expr),
                                    index: Box::new(index_or_field),
                                    span,
                                };
                            }
                        }
                    }
                }

                // Object field colon notation: expr:field
                // In postfix position (after an expression), : is always field access,
                // even in Scripting mode. Variable references (:var) only occur at
                // the START of an expression, not as postfix operators. A `:`
                // that starts a sqlcmd command line is the client's.
                TokenKind::Punctuation(crate::lexer::Punctuation::Colon)
                    if !self.is_sqlcmd_command(tok) && !self.dialect.subscripts_take_slices() =>
                {
                    let colon_token_id = self.current_token_id();
                    let colon_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec![":".to_string()])?;
                    let field_tok = self.peek().ok_or_else(|| {
                        ParseError::unexpected_eof(
                            self.current_span(),
                            vec!["field name after :".to_string()],
                        )
                    })?;

                    // Field must be an identifier, keyword (keywords can be field names in semi-structured data),
                    // or quoted identifier from string literal
                    match &field_tok.kind {
                        TokenKind::Identifier { .. }
                        | TokenKind::Keyword(_)
                        | TokenKind::Literal(crate::lexer::LiteralKind::String) => {
                            let field = self
                                .advance()
                                .ok_or_eof(self.current_span(), vec!["field name".to_string()])?;
                            let span = Span {
                                start: expr.span().start,
                                end: field.span.end,
                            };

                            // Build and allocate syntax node for colon field access
                            let syntax_colon = crate::syntax::SyntaxColonField {
                                colon: colon_token_id,
                                span: colon_tok.span,
                            };
                            let syntax_id = self.syntax_arena.alloc_colon_field(syntax_colon);

                            expr = AstExpr::ObjectFieldColon {
                                node_id: self.id_gen.next(),
                                syntax_id,
                                base: Box::new(expr),
                                field_span: field.span,
                                span,
                            };
                        }
                        // `col:['key']`, `col:[0]`: the bracket reader takes
                        // the path from here.
                        TokenKind::Punctuation(crate::lexer::Punctuation::LBracket) => {
                            path_colon = Some(colon_token_id);
                        }
                        _ => {
                            // Not a valid field access, rewind and stop postfix chain
                            self.idx -= 1;
                            break;
                        }
                    }
                }

                // Object field dot notation: expr.field
                // This handles Snowflake semi-structured data access like data['key'].subfield
                // Note: In primary expression parsing, we handle qualified identifiers (table.column)
                // directly. This branch handles dot access on arbitrary expressions, especially
                // after bracket access like data['foo'].bar or after function calls.
                TokenKind::Punctuation(crate::lexer::Punctuation::Dot) => {
                    let dot_token_id = self.current_token_id();
                    let dot_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec![".".to_string()])?;
                    let field_tok = self.peek().ok_or_else(|| {
                        ParseError::unexpected_eof(
                            self.current_span(),
                            vec!["field name after .".to_string()],
                        )
                    })?;

                    // Field must be an identifier or keyword (keywords can be field names in semi-structured data)
                    match &field_tok.kind {
                        TokenKind::Identifier { .. } | TokenKind::Keyword(_) => {
                            let field = self
                                .advance()
                                .ok_or_eof(self.current_span(), vec!["field name".to_string()])?;

                            // Build and allocate syntax node for dot field access
                            let syntax_dot = crate::syntax::SyntaxDotField {
                                dot: dot_token_id,
                                span: dot_tok.span,
                            };
                            let syntax_id = self.syntax_arena.alloc_dot_field(syntax_dot);

                            // Check if this is a method call: expr.method(args)
                            // e.g., (SELECT ... FOR XML PATH(''), TYPE).value('.', 'NVARCHAR(MAX)')
                            if let Some(next) = self.peek() {
                                if matches!(
                                    next.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                                ) {
                                    // Method call — consume ( args )
                                    let (lparen_span, args, rparen_span) =
                                        self.method_arguments()?;
                                    let span = Span {
                                        start: expr.span().start,
                                        end: rparen_span.end,
                                    };
                                    expr = AstExpr::MethodCall {
                                        node_id: self.id_gen.next(),
                                        syntax_id,
                                        base: Box::new(expr),
                                        method_name_span: field.span,
                                        args,
                                        lparen_span,
                                        rparen_span,
                                        span,
                                    };
                                    continue;
                                }
                            }

                            // Plain field access: expr.field
                            let span = Span {
                                start: expr.span().start,
                                end: field.span.end,
                            };

                            expr = AstExpr::ObjectFieldDot {
                                node_id: self.id_gen.next(),
                                syntax_id,
                                base: Box::new(expr),
                                field_span: field.span,
                                span,
                            };
                        }
                        // Handle expr.* (qualified star from expression)
                        TokenKind::Operator(crate::lexer::Operator::Star) => {
                            let star = self
                                .advance()
                                .ok_or_eof(self.current_span(), vec!["*".to_string()])?;
                            let span = Span {
                                start: expr.span().start,
                                end: star.span.end,
                            };
                            // Wrap as QualifiedStar with expr as qualifier
                            // For now, treat expr as base for a qualified star reference
                            expr = AstExpr::QualifiedStarFromExpr {
                                node_id: self.id_gen.next(),
                                base: Box::new(expr),
                                star_span: star.span,
                                span,
                            };
                        }
                        _ => {
                            // Not a valid field access, rewind and stop postfix chain
                            self.idx -= 1;
                            break;
                        }
                    }
                }

                // COLLATE 'spec' - postfix collation operator
                TokenKind::Identifier { .. }
                    if tok.lexeme(self.source).eq_ignore_ascii_case("COLLATE") =>
                {
                    let collate_token_id = self.current_token_id();
                    let collate_tok = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec!["COLLATE".to_string()])?;

                    // The collation: a string (Snowflake `'en-ci'`) or a name
                    // (T-SQL `Latin1_General_CI_AS`, MySQL `utf8mb4_bin`,
                    // PostgreSQL `"C"`, Databricks `UTF8_LCASE`).
                    let spec_tok = self.peek().ok_or_else(|| {
                        ParseError::unexpected_eof(
                            self.current_span(),
                            vec!["collation specification".to_string()],
                        )
                    })?;

                    if !matches!(
                        spec_tok.kind,
                        TokenKind::Literal(crate::lexer::LiteralKind::String)
                            | TokenKind::Identifier {
                                kind: crate::lexer::IdentifierKind::Unquoted
                                    | crate::lexer::IdentifierKind::Quoted,
                                ..
                            }
                            | TokenKind::Keyword(_)
                    ) {
                        return Err(ParseError::unexpected_token(
                            spec_tok.span,
                            vec![
                                "collation specification (e.g., 'en-ci' or Latin1_General_CI_AS)"
                                    .to_string(),
                            ],
                            Parser::token_description(spec_tok, self.source),
                        ));
                    }

                    let spec_token_id = self.current_token_id();
                    let spec_tok = self.advance().ok_or_eof(
                        self.current_span(),
                        vec!["collation specification".to_string()],
                    )?;

                    let span = Span {
                        start: expr.span().start,
                        end: spec_tok.span.end,
                    };

                    // Build and allocate syntax node for COLLATE
                    let syntax_collate = crate::syntax::SyntaxCollate {
                        collate_keyword: collate_token_id,
                        spec_literal: spec_token_id,
                        span: Span {
                            start: collate_tok.span.start,
                            end: spec_tok.span.end,
                        },
                    };
                    let syntax_id = self.syntax_arena.alloc_collate(syntax_collate);

                    expr = AstExpr::Collate {
                        node_id: self.id_gen.next(),
                        syntax_id,
                        expr: Box::new(expr),
                        collation: spec_tok.span,
                        span,
                    };
                    // COLLATE does NOT terminate the chain - you can do col COLLATE 'en'::VARCHAR
                }

                // AGAINST (...) — MySQL full-text predicate, valid only as a
                // postfix on a call named MATCH. Unambiguous (nothing else is
                // legal there), so recognition is ungated like ON CONFLICT.
                TokenKind::Identifier {
                    kind: crate::lexer::IdentifierKind::Unquoted,
                    ..
                } if tok.lexeme(self.source).eq_ignore_ascii_case("AGAINST")
                    && matches!(
                        &expr,
                        AstExpr::FunctionCall { func_name, .. }
                            if self
                                .source
                                .get(func_name.span.start as usize..func_name.span.end as usize)
                                .is_some_and(|n| n.eq_ignore_ascii_case("MATCH"))
                    )
                    && self.peek_ahead(1).is_some_and(|t| {
                        matches!(
                            t.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                        )
                    }) =>
                {
                    expr = self.parse_against_postfix(expr)?;
                    break; // AGAINST terminates the postfix chain
                }

                // WITH ( schema ) — MSSQL TVF schema clause (OPENJSON, OPENXML, etc.)
                // Only valid after a FunctionCall, and only when WITH is followed by '('.
                // Builds TvfWithSchema AST node that wraps the function call.
                TokenKind::Keyword(crate::lexer::Keyword::With)
                    if matches!(expr, AstExpr::FunctionCall { .. })
                        && self.peek_ahead(1).is_some_and(|t| {
                            matches!(
                                t.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                            )
                        }) =>
                {
                    let base_span = expr.span();
                    let with_tok = self.advance().expect_invariant("WITH confirmed by peek");
                    let with_start = with_tok.span.start;

                    // The schema's columns, read once; the table reference
                    // holding the call takes them by the clause's span.
                    let (Some(columns), Some(end)) = (self.read_column_list(), self.consumed_end())
                    else {
                        return Err(ParseError::unexpected_eof(
                            self.current_span(),
                            vec![")".to_string()],
                        ));
                    };

                    let with_schema_span = Span {
                        start: with_start,
                        end,
                    };
                    let full_span = Span {
                        start: base_span.start,
                        end,
                    };
                    if let Some(columns) = columns.declared() {
                        self.declared_columns.insert(with_schema_span, columns);
                    }

                    expr = AstExpr::TvfWithSchema {
                        node_id: self.id_gen.next(),
                        func_call: Box::new(expr),
                        with_schema_span,
                        span: full_span,
                    };
                }

                // OVER keyword: window function spec after expression.
                // Handles two cases:
                //   1. func(...) OVER (...) — bare function call followed by OVER:
                //      Destructures FunctionCall into WindowFn (preserves all existing behavior).
                //   2. <any_other_expr> OVER (...) — e.g., BigQuery's
                //      APPROX_QUANTILES(val, 100)[OFFSET(50)] OVER (PARTITION BY grp):
                //      Wraps the expression in WindowExpr, preserving source order exactly.
                TokenKind::Keyword(crate::lexer::Keyword::Over) => {
                    match expr {
                        // ODBC-marked calls (`{fn F(x)}`) fall to Case 2: the braced
                        // span is surface-frozen, so the WindowFn conversion (which
                        // re-derives spans from inner CST tokens) must not apply.
                        // A call with an in-call ORDER BY, LIMIT or null
                        // handling, which a window call does not hold, falls
                        // to Case 2, which keeps the call whole.
                        AstExpr::FunctionCall {
                            node_id: fc_node_id,
                            syntax_id: fc_syntax_id,
                            odbc_fn: None,
                            func_name,
                            quantifier,
                            args,
                            order_by_span: None,
                            inline_order_by: None,
                            separator_span: fc_separator_span,
                            having_extreme: fc_having_extreme,
                            null_handling: None,
                            limit: None,
                            within_group,
                            filter,
                            approximate: fc_approximate,
                            span: fc_span,
                        } => {
                            // Case 1: bare function call → build WindowFn (existing behavior)
                            let syntax_fc = self.syntax_arena.get_function_call(fc_syntax_id);
                            let lparen_span = self.tokens[syntax_fc.l_paren.0 as usize].span;
                            let rparen_span = self.tokens[syntax_fc.r_paren.0 as usize].span;
                            // Preserve the Redshift APPROXIMATE modifier across the
                            // FunctionCall → WindowFn conversion. WindowFn carries it as
                            // a span; recover it from the CST token captured on the call.
                            let approximate_window_span = if fc_approximate {
                                syntax_fc
                                    .approximate_keyword
                                    .map(|t| self.tokens[t.0 as usize].span)
                            } else {
                                None
                            };

                            let quantifier_with_span = quantifier.as_ref().map(|q| {
                                let q_span = if let Some(tok_id) = syntax_fc.distinct_keyword {
                                    self.tokens[tok_id.0 as usize].span
                                } else {
                                    fc_span // fallback
                                };
                                (q.clone(), q_span)
                            });

                            match self.parse_window_spec_opt(None) {
                                Some(Ok((over_span, window_spec))) => {
                                    let window_span = Span {
                                        start: fc_span.start,
                                        end: over_span.end,
                                    };
                                    expr = AstExpr::WindowFn {
                                        node_id: self.id_gen.next(),
                                        func_name,
                                        approximate: approximate_window_span,
                                        lparen_span,
                                        quantifier: quantifier_with_span,
                                        args,
                                        rparen_span,
                                        within_group,
                                        filter,
                                        null_handling: None,
                                        over_span,
                                        window: Box::new(window_spec),
                                        span: window_span,
                                    };
                                }
                                Some(Err(e)) => return Err(e),
                                None => {
                                    // No OVER clause after all — reconstruct FunctionCall
                                    expr = AstExpr::FunctionCall {
                                        node_id: fc_node_id,
                                        syntax_id: fc_syntax_id,
                                        approximate: fc_approximate,
                                        odbc_fn: None,
                                        func_name,
                                        quantifier,
                                        args,
                                        order_by_span: None,
                                        inline_order_by: None,
                                        separator_span: fc_separator_span,
                                        having_extreme: fc_having_extreme,
                                        null_handling: None,
                                        limit: None,
                                        within_group,
                                        filter,
                                        span: fc_span,
                                    };
                                    break;
                                }
                            }
                        }
                        other_expr => {
                            // Case 2: non-FunctionCall expression (e.g., ArraySubscript)
                            // → wrap in WindowExpr, preserving source order exactly.
                            let base_span = other_expr.span();
                            match self.parse_window_spec_opt(None) {
                                Some(Ok((over_span, window_spec))) => {
                                    let full_span = Span {
                                        start: base_span.start,
                                        end: over_span.end,
                                    };
                                    expr = AstExpr::WindowExpr {
                                        node_id: self.id_gen.next(),
                                        base: Box::new(other_expr),
                                        over_span,
                                        window: Box::new(window_spec),
                                        span: full_span,
                                    };
                                }
                                Some(Err(e)) => return Err(e),
                                None => {
                                    // No OVER clause — put expression back and break
                                    expr = other_expr;
                                    break;
                                }
                            }
                        }
                    }
                }

                _ => break, // No more postfix operators
            }
        }

        // Multiplicative operators (*, /, %) are now handled by the Pratt parser in parse_expr_bp
        // This function only handles postfix operators (::, [], :field) and returns to let
        // the Pratt parser handle all infix operators with proper precedence.
        Ok(expr)
    }

    /// Parse `AGAINST ('search' [modifier])` after a MATCH(...) call.
    /// Caller has verified: current token is AGAINST and the next is `(`.
    /// Modifiers: IN BOOLEAN MODE / IN NATURAL LANGUAGE MODE
    /// [WITH QUERY EXPANSION] / WITH QUERY EXPANSION.
    fn parse_against_postfix(&mut self, match_call: AstExpr) -> ParseResult<AstExpr> {
        let against_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["AGAINST".to_string()])?;
        let against_span = against_tok.span;
        let lparen_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["(".to_string()])?;
        let lparen_span = lparen_tok.span;

        // Parse below comparison level: the modifier starts with IN
        // (`IN BOOLEAN MODE`), which parse_expr would swallow as an
        // IN-list predicate.
        let search = self.parse_add_expr_in_mode()?;

        // Optional search modifier.
        let modifier = self.parse_against_modifier()?;

        let rparen_tok = self.peek().ok_or_else(|| {
            ParseError::unexpected_eof(self.current_span(), vec![")".to_string()])
        })?;
        if !matches!(
            rparen_tok.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
        ) {
            return Err(ParseError::unexpected_token(
                rparen_tok.span,
                vec![")".to_string()],
                Parser::token_description(rparen_tok, self.source),
            ));
        }
        let rparen_span = rparen_tok.span;
        self.advance();

        let span = Span {
            start: match_call.span().start,
            end: rparen_span.end,
        };
        Ok(AstExpr::MatchAgainst {
            node_id: self.id_gen.next(),
            match_call: Box::new(match_call),
            against_span,
            lparen_span,
            search: Box::new(search),
            modifier,
            rparen_span,
            span,
        })
    }

    /// Parse the optional modifier inside AGAINST(...). Returns None when
    /// the next token is `)` (no modifier). Errors on a malformed modifier
    /// so the statement degrades to an honest opaque instead of shearing.
    fn parse_against_modifier(&mut self) -> ParseResult<Option<crate::ast::AstTextSearchModifier>> {
        use crate::ast::{AstTextSearchModifier, AstTextSearchModifierKind};

        let first = match self.peek() {
            Some(t) => t.clone(),
            None => return Ok(None),
        };
        // Helper: consume one token whose lexeme matches, else error.
        let expect_lexeme = |p: &mut Self, word: &str| -> ParseResult<Span> {
            let tok = p
                .peek()
                .ok_or_else(|| {
                    ParseError::unexpected_eof(p.current_span(), vec![word.to_string()])
                })?
                .clone();
            if !tok.lexeme(p.source).eq_ignore_ascii_case(word) {
                return Err(ParseError::unexpected_token(
                    tok.span,
                    vec![word.to_string()],
                    Parser::token_description(&tok, p.source),
                ));
            }
            p.advance();
            Ok(tok.span)
        };

        if matches!(first.kind, TokenKind::Keyword(Keyword::In)) {
            let start = first.span.start;
            self.advance(); // IN
            let next = self.peek().ok_or_else(|| {
                ParseError::unexpected_eof(
                    self.current_span(),
                    vec!["BOOLEAN".to_string(), "NATURAL".to_string()],
                )
            })?;
            if next.lexeme(self.source).eq_ignore_ascii_case("BOOLEAN") {
                self.advance();
                let mode_span = expect_lexeme(self, "MODE")?;
                return Ok(Some(AstTextSearchModifier {
                    kind: AstTextSearchModifierKind::Boolean,
                    span: Span {
                        start,
                        end: mode_span.end,
                    },
                }));
            }
            if matches!(next.kind, TokenKind::Keyword(Keyword::Natural)) {
                self.advance();
                expect_lexeme(self, "LANGUAGE")?;
                let mode_span = expect_lexeme(self, "MODE")?;
                // Optional WITH QUERY EXPANSION tail.
                if self
                    .peek()
                    .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::With)))
                {
                    self.advance();
                    expect_lexeme(self, "QUERY")?;
                    let exp_span = expect_lexeme(self, "EXPANSION")?;
                    return Ok(Some(AstTextSearchModifier {
                        kind: AstTextSearchModifierKind::NaturalLanguageQueryExpansion,
                        span: Span {
                            start,
                            end: exp_span.end,
                        },
                    }));
                }
                return Ok(Some(AstTextSearchModifier {
                    kind: AstTextSearchModifierKind::NaturalLanguage,
                    span: Span {
                        start,
                        end: mode_span.end,
                    },
                }));
            }
            return Err(ParseError::unexpected_token(
                next.span,
                vec!["BOOLEAN".to_string(), "NATURAL".to_string()],
                Parser::token_description(next, self.source),
            ));
        }
        if matches!(first.kind, TokenKind::Keyword(Keyword::With)) {
            let start = first.span.start;
            self.advance(); // WITH
            expect_lexeme(self, "QUERY")?;
            let exp_span = expect_lexeme(self, "EXPANSION")?;
            return Ok(Some(AstTextSearchModifier {
                kind: AstTextSearchModifierKind::QueryExpansion,
                span: Span {
                    start,
                    end: exp_span.end,
                },
            }));
        }
        Ok(None)
    }

    pub(crate) fn parse_cmp_expr_in_mode(&mut self) -> ParseResult<AstExpr> {
        let mut expr = self.parse_add_expr_in_mode()?;
        while let Some(tok) = self.peek() {
            // Stop comparison parsing if we hit CASE control keywords that belong to the
            // surrounding CASE expression rather than this comparison.
            if matches!(
                tok.kind,
                TokenKind::Keyword(Keyword::Then)
                    | TokenKind::Keyword(Keyword::Else)
                    | TokenKind::Keyword(Keyword::End)
            ) {
                break;
            }
            // [NOT] IN predicate: <expr> [NOT] IN (expr, expr, ...) or (SELECT ...)
            // Check for IN or (NOT IN) - but NOT if NOT is followed by LIKE/BETWEEN
            let is_not_followed_by_in = if matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
                // Look ahead to see what follows NOT
                let save_idx = self.idx;
                let _ = self.advance(); // consume NOT
                let next_is_in = if let Some(next) = self.peek() {
                    matches!(next.kind, TokenKind::Keyword(Keyword::In))
                } else {
                    false
                };
                self.idx = save_idx; // restore position
                next_is_in
            } else {
                false
            };

            if matches!(tok.kind, TokenKind::Keyword(Keyword::In)) || is_not_followed_by_in {
                let mut not_span: Option<Span> = None;
                let mut not_token_id: Option<crate::cst::TokenId> = None;
                // Handle optional NOT before IN. Capture token ID before advancing.
                let first_token_id = self.current_token_id();
                let first_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["IN".to_string()])?;
                let in_tok = match &first_tok.kind {
                    TokenKind::Keyword(Keyword::Not) => {
                        not_span = Some(first_tok.span);
                        not_token_id = Some(first_token_id); // Assign captured NOT token ID
                        let next = self.peek().ok_or_else(|| {
                            ParseError::unexpected_eof(
                                self.current_span(),
                                vec!["IN after NOT".to_string()],
                            )
                        })?;
                        match &next.kind {
                            TokenKind::Keyword(Keyword::In) => {
                                let _in_token_id = self.current_token_id(); // Captured in variable above
                                self.advance()
                                    .ok_or_eof(self.current_span(), vec!["IN".to_string()])?
                            }
                            _ => {
                                // This should not happen due to our lookahead check above
                                self.idx -= 1;
                                break;
                            }
                        }
                    }
                    TokenKind::Keyword(Keyword::In) => {
                        // first_tok is IN, so we already captured its ID
                        first_tok
                    }
                    _ => {
                        // Not an IN predicate; rewind and stop comparisons.
                        self.idx -= 1;
                        break;
                    }
                };
                // The IN token ID is either first_token_id (if no NOT) or captured above
                let in_token_id = if not_token_id.is_some() {
                    // IN came after NOT, so we need to get last_token_id
                    self.last_token_id()
                } else {
                    // IN is first_tok, so use first_token_id
                    first_token_id
                };
                if self.at_unnest() {
                    expr = self.parse_in_unnest(expr, not_span, in_tok.span)?;
                    continue;
                }
                // Expect opening parenthesis for the list or subquery.
                let lp = self.advance().ok_or_else(|| {
                    ParseError::unexpected_eof(self.current_span(), vec!["( after IN".to_string()])
                })?;
                if !matches!(
                    lp.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                ) {
                    return Err(ParseError::unexpected_token(
                        lp.span,
                        vec!["(".to_string()],
                        Parser::token_description(lp, self.source),
                    ));
                }
                let lparen_token_id = self.last_token_id(); // Capture after advance
                if self.peek().is_none() {
                    return Err(ParseError::unexpected_eof(
                        self.current_span(),
                        vec!["expression or SELECT after (".to_string()],
                    ));
                }
                // A subquery, or the list of an IN list.
                if let Some(subquery) = crate::parser::set_operations::in_subquery(self)? {
                    // Expect closing paren
                    let rparen = if let Some(tok) = self.advance() {
                        if !matches!(
                            tok.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                        ) {
                            return Err(ParseError::unexpected_token(
                                tok.span,
                                vec![")".to_string()],
                                Parser::token_description(tok, self.source),
                            ));
                        }
                        tok
                    } else {
                        return Err(ParseError::unexpected_eof(
                            self.current_span(),
                            vec![") after subquery".to_string()],
                        ));
                    };
                    let rparen_token_id = self.last_token_id();

                    let left_start = expr.span().start;
                    let span = Span {
                        start: match not_span {
                            Some(s) => s.start.min(left_start),
                            None => left_start,
                        },
                        end: rparen.span.end,
                    };

                    // Build and allocate syntax node for IN subquery
                    let syntax_in_subquery = crate::syntax::SyntaxInSubquery {
                        not_keyword: not_token_id,
                        in_keyword: in_token_id,
                        l_paren: lparen_token_id,
                        r_paren: rparen_token_id,
                        span: Span {
                            start: not_span.unwrap_or(in_tok.span).start,
                            end: in_tok.span.end,
                        },
                    };
                    let syntax_id = self.syntax_arena.alloc_in_subquery(syntax_in_subquery);

                    expr = AstExpr::InSubquery {
                        syntax_id,
                        expr: Box::new(expr),
                        subquery: Box::new(subquery),
                        negated: not_token_id.is_some(),
                        span,
                        node_id: self.id_gen.next(),
                    };
                } else {
                    let list = self
                        .parse_expr_list(|parser| parser.parse_add_expr_in_mode().ok())
                        .ok_or_else(|| {
                            ParseError::invalid_expression(
                                self.current_span(),
                                "Failed to parse expression list for IN".to_string(),
                            )
                        })?;

                    let rp = self
                        .advance()
                        .ok_or_eof(self.current_span(), vec![")".to_string()])?;
                    if !matches!(
                        rp.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                    ) {
                        return Err(ParseError::unexpected_token(
                            rp.span,
                            vec![")".to_string()],
                            Parser::token_description(rp, self.source),
                        ));
                    }

                    let rparen_token_id = self.last_token_id(); // Capture after advance

                    let left_start = expr.span().start;
                    let span = Span {
                        start: match not_span {
                            Some(s) => s.start.min(left_start),
                            None => left_start,
                        },
                        end: rp.span.end,
                    };

                    // Allocate syntax node
                    let syntax_in_list = crate::syntax::SyntaxInList {
                        not_keyword: not_token_id,
                        in_keyword: in_token_id,
                        l_paren: lparen_token_id,
                        r_paren: rparen_token_id,
                        span,
                    };
                    let syntax_id = self.syntax_arena.alloc_in_list(syntax_in_list);

                    expr = AstExpr::InList {
                        node_id: self.id_gen.next(),
                        syntax_id,
                        expr: Box::new(expr),
                        list,
                        negated: not_span.is_some(),
                        span,
                    };
                }
                continue;
            }

            // IS [NOT] NULL predicate: <expr> IS [NOT] NULL
            // IS [NOT] DISTINCT FROM predicate: <expr1> IS [NOT] DISTINCT FROM <expr2>
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Is)) {
                let is_tok = self
                    .advance()
                    .expect_invariant("IS keyword confirmed by matches! check");
                let mut not_span: Option<Span> = None;

                // Check for optional NOT
                if let Some(next) = self.peek() {
                    if matches!(next.kind, TokenKind::Keyword(Keyword::Not)) {
                        let not_tok = self.advance().expect_invariant(
                            "NOT keyword confirmed by matches! check in IS predicate",
                        );
                        not_span = Some(not_tok.span);
                    }
                }

                // Check what follows: NULL, DISTINCT, TRUE, FALSE, etc.
                match self.peek() {
                    Some(t)
                        if matches!(
                            t.kind,
                            TokenKind::Keyword(Keyword::Null)
                                | TokenKind::Literal(crate::lexer::LiteralKind::Null)
                        ) =>
                    {
                        // IS [NOT] NULL
                        let null_tok = self.advance().expect_invariant(
                            "NULL keyword confirmed by matches! check in IS NULL predicate",
                        );

                        let span = Span {
                            start: expr.span().start,
                            end: null_tok.span.end,
                        };

                        expr = AstExpr::IsNull {
                            node_id: self.id_gen.next(),
                            expr: Box::new(expr),
                            is_span: is_tok.span,
                            not_span,
                            null_span: null_tok.span,
                            span,
                        };
                        continue;
                    }
                    Some(t) if matches!(t.kind, TokenKind::Keyword(Keyword::Distinct)) => {
                        // IS [NOT] DISTINCT FROM <expr>
                        let distinct_tok = self
                            .advance()
                            .expect_invariant("DISTINCT keyword confirmed by matches! check");

                        // Expect FROM keyword
                        let from_tok = match self.peek() {
                            Some(t) if matches!(t.kind, TokenKind::Keyword(Keyword::From)) => {
                                self.advance().expect_invariant(
                                    "FROM keyword confirmed by matches! check in IS DISTINCT FROM",
                                )
                            }
                            _ => {
                                return Err(ParseError::new(
                                    self.current_span(),
                                    crate::error::ParseErrorKind::InvalidSyntax {
                                        message: "Expected FROM after IS [NOT] DISTINCT"
                                            .to_string(),
                                    },
                                ));
                            }
                        };

                        // Parse the right-hand expression
                        let right_expr = self.parse_cmp_expr_in_mode()?;

                        let span = Span {
                            start: expr.span().start,
                            end: right_expr.span().end,
                        };

                        expr = AstExpr::IsDistinctFrom {
                            node_id: self.id_gen.next(),
                            left: Box::new(expr),
                            right: Box::new(right_expr),
                            is_span: is_tok.span,
                            not_span,
                            distinct_span: distinct_tok.span,
                            from_span: from_tok.span,
                            span,
                        };
                        continue;
                    }
                    _ => {
                        // Not IS NULL or IS DISTINCT FROM - could be IS TRUE, IS FALSE, etc.
                        // For now, just break and let it fail naturally
                        break;
                    }
                }
            }

            // [NOT] BETWEEN predicate: <expr> [NOT] BETWEEN lower AND upper
            // Check for BETWEEN or (NOT BETWEEN) - but NOT if NOT is followed by LIKE/IN
            let is_not_followed_by_between = if matches!(tok.kind, TokenKind::Keyword(Keyword::Not))
            {
                // Look ahead to see what follows NOT
                let save_idx = self.idx;
                let _ = self.advance(); // consume NOT
                let next_is_between = if let Some(next) = self.peek() {
                    matches!(next.kind, TokenKind::Keyword(Keyword::Between))
                } else {
                    false
                };
                self.idx = save_idx; // restore position
                next_is_between
            } else {
                false
            };

            if matches!(tok.kind, TokenKind::Keyword(Keyword::Between))
                || is_not_followed_by_between
            {
                let mut _not_span: Option<Span> = None;
                let mut not_token_id: Option<crate::cst::TokenId> = None;

                // Handle optional NOT before BETWEEN - capture token ID before advancing
                let first_token_id = self.current_token_id();
                let first_tok = self
                    .advance()
                    .expect_invariant("BETWEEN or NOT keyword confirmed by matches! check");
                let (_, between_token_id) = match &first_tok.kind {
                    TokenKind::Keyword(Keyword::Not) => {
                        _not_span = Some(first_tok.span);
                        not_token_id = Some(first_token_id);
                        let next = self.peek().ok_or_else(|| {
                            ParseError::unexpected_eof(
                                self.current_span(),
                                vec!["BETWEEN after NOT".to_string()],
                            )
                        })?;
                        match &next.kind {
                            TokenKind::Keyword(Keyword::Between) => {
                                let between_token_id = self.current_token_id();
                                let tok = self.advance().expect_invariant(
                                    "BETWEEN keyword confirmed by matches! check after NOT",
                                );
                                (tok, between_token_id)
                            }
                            _ => {
                                // This should not happen due to our lookahead check above
                                self.idx -= 1;
                                break;
                            }
                        }
                    }
                    TokenKind::Keyword(Keyword::Between) => (first_tok, first_token_id),
                    _ => {
                        // Not a BETWEEN predicate; rewind and stop comparisons.
                        self.idx -= 1;
                        break;
                    }
                };

                // Check for optional SYMMETRIC keyword (PG-specific)
                let symmetric_token_id = if let Some(next) = self.peek() {
                    if matches!(next.kind, TokenKind::Identifier { .. })
                        && next.lexeme(self.source).eq_ignore_ascii_case("SYMMETRIC")
                    {
                        let sym_token_id = self.current_token_id();
                        let _ = self.advance(); // consume SYMMETRIC
                        Some(sym_token_id)
                    } else {
                        None
                    }
                } else {
                    None
                };

                // Parse lower bound (use add_expr to avoid re-entering comparison level)
                let lower = self.parse_add_expr_in_mode()?;

                // Expect AND keyword
                let and_token_id = self.current_token_id();
                let and_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["AND".to_string()])?;
                if !matches!(and_tok.kind, TokenKind::Keyword(Keyword::And)) {
                    return Err(ParseError::unexpected_token(
                        and_tok.span,
                        vec!["AND".to_string()],
                        Parser::token_description(and_tok, self.source),
                    ));
                }

                // Parse upper bound (use add_expr to avoid re-entering comparison level)
                let upper = self.parse_add_expr_in_mode()?;

                let span = Span {
                    start: expr.span().start,
                    end: upper.span().end,
                };

                // Build and allocate syntax node
                let syntax_between = crate::syntax::SyntaxBetweenExpr {
                    not_keyword: not_token_id,
                    between_keyword: between_token_id,
                    symmetric_keyword: symmetric_token_id,
                    and_keyword: and_token_id,
                    span,
                };
                let syntax_id = self.syntax_arena.alloc_between_expr(syntax_between);

                expr = AstExpr::Between {
                    node_id: self.id_gen.next(),
                    syntax_id,
                    expr: Box::new(expr),
                    lower: Box::new(lower),
                    upper: Box::new(upper),
                    negated: not_token_id.is_some(),
                    span,
                };
                continue;
            }

            // [NOT] LIKE/ILIKE/RLIKE/REGEXP predicate: <expr> [NOT] LIKE/ILIKE/RLIKE/REGEXP pattern [ESCAPE char]
            let is_like_op = matches!(
                tok.kind,
                TokenKind::Keyword(
                    Keyword::Like | Keyword::Ilike | Keyword::Rlike | Keyword::Regexp
                ) | TokenKind::Operator(
                    crate::lexer::Operator::TildeTilde
                        | crate::lexer::Operator::TildeTildeStar
                        | crate::lexer::Operator::BangTildeTilde
                        | crate::lexer::Operator::BangTildeTildeStar
                )
            );
            let mut not_span_for_like: Option<Span> = None;

            // Check for NOT before LIKE/ILIKE/RLIKE
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
                // Look ahead to see if this is NOT LIKE/ILIKE/RLIKE
                let save_idx = self.idx;
                let _ = self.advance(); // consume NOT
                if let Some(next) = self.peek() {
                    if matches!(
                        next.kind,
                        TokenKind::Keyword(
                            Keyword::Like | Keyword::Ilike | Keyword::Rlike | Keyword::Regexp
                        )
                    ) {
                        // This is NOT LIKE/ILIKE/RLIKE/REGEXP
                        not_span_for_like = Some(tok.span);
                        // Don't restore idx, we've consumed the NOT
                    } else {
                        // Not a LIKE operator, restore position
                        self.idx = save_idx;
                    }
                } else {
                    self.idx = save_idx;
                }
            }

            let is_like = is_like_op || not_span_for_like.is_some();

            if is_like {
                let like_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["LIKE/ILIKE/RLIKE".to_string()])?;
                let quantifier = self.like_quantifier();
                // Use parse_add_expr_in_mode instead of parse_expr to avoid recursion guard.
                // LIKE patterns are typically string literals or simple expressions,
                // never containing OR/AND which belong to the outer expression.
                let pattern = self.parse_add_expr_in_mode()?;

                // Check for optional ESCAPE clause (native or ODBC {escape 'c'})
                let escape = self.parse_optional_escape_clause()?;
                let (escape_clause, odbc_escape_span) = match escape {
                    Some(esc) => (Some(esc.expr), esc.odbc_span),
                    None => (None, None),
                };

                let end_pos = if let Some(sp) = odbc_escape_span {
                    sp.end
                } else if let Some(esc) = &escape_clause {
                    esc.span().end
                } else {
                    pattern.span().end
                };

                let span = Span {
                    start: expr.span().start,
                    end: end_pos,
                };

                expr = AstExpr::Like {
                    node_id: self.id_gen.next(),
                    expr: Box::new(expr),
                    not_span: not_span_for_like,
                    like_kind_span: like_tok.span,
                    quantifier,
                    pattern: Box::new(pattern),
                    escape_clause,
                    odbc_escape_span,
                    span,
                };
                continue;
            }

            // [NOT] SIMILAR TO predicate: <expr> [NOT] SIMILAR TO pattern [ESCAPE char]
            let is_similar_to_op = if let TokenKind::Identifier { .. } = &tok.kind {
                tok.lexeme(self.source).eq_ignore_ascii_case("SIMILAR") && {
                    let save_idx = self.idx;
                    let _ = self.advance(); // consume SIMILAR
                    let has_to = matches!(
                        self.peek().map(|t| &t.kind),
                        Some(TokenKind::Keyword(Keyword::To))
                    );
                    self.idx = save_idx;
                    has_to
                }
            } else {
                false
            };

            let mut not_span_for_similar: Option<Span> = None;

            if !is_similar_to_op && matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
                let save_idx = self.idx;
                let _ = self.advance(); // consume NOT
                if let Some(next) = self.peek() {
                    if let TokenKind::Identifier { .. } = &next.kind {
                        if next.lexeme(self.source).eq_ignore_ascii_case("SIMILAR") {
                            let _ = self.advance(); // consume SIMILAR
                            if matches!(
                                self.peek().map(|t| &t.kind),
                                Some(TokenKind::Keyword(Keyword::To))
                            ) {
                                // This is NOT SIMILAR TO
                                not_span_for_similar = Some(tok.span);
                                // Restore to just after NOT (we'll re-consume SIMILAR below)
                                self.idx = save_idx + 1;
                            } else {
                                self.idx = save_idx;
                            }
                        } else {
                            self.idx = save_idx;
                        }
                    } else {
                        self.idx = save_idx;
                    }
                } else {
                    self.idx = save_idx;
                }
            }

            let is_similar = is_similar_to_op || not_span_for_similar.is_some();

            if is_similar {
                let similar_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["SIMILAR".to_string()])?;
                let to_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["TO".to_string()])?;
                let similar_to_span = Span {
                    start: similar_tok.span.start,
                    end: to_tok.span.end,
                };

                let pattern = self.parse_add_expr_in_mode()?;

                let escape = self.parse_optional_escape_clause()?;
                let (escape_clause, odbc_escape_span) = match escape {
                    Some(esc) => (Some(esc.expr), esc.odbc_span),
                    None => (None, None),
                };

                let end_pos = if let Some(sp) = odbc_escape_span {
                    sp.end
                } else if let Some(esc) = &escape_clause {
                    esc.span().end
                } else {
                    pattern.span().end
                };

                let span = Span {
                    start: expr.span().start,
                    end: end_pos,
                };

                expr = AstExpr::SimilarTo {
                    node_id: self.id_gen.next(),
                    expr: Box::new(expr),
                    not_span: not_span_for_similar,
                    similar_to_span,
                    pattern: Box::new(pattern),
                    escape_clause,
                    odbc_escape_span,
                    span,
                };
                continue;
            }

            let is_op = matches!(
                tok.kind,
                TokenKind::Operator(
                    crate::lexer::Operator::Eq
                        | crate::lexer::Operator::EqEq
                        | crate::lexer::Operator::NotEq
                        | crate::lexer::Operator::AngleNotEq
                        | crate::lexer::Operator::Lt
                        | crate::lexer::Operator::Le
                        | crate::lexer::Operator::Gt
                        | crate::lexer::Operator::Ge
                        | crate::lexer::Operator::LtEqGt
                ),
            );
            if !is_op {
                break;
            }
            let op_token_id = self.current_token_id();
            let op_tok = self
                .advance()
                .expect_invariant("Comparison operator confirmed by is_op check");
            if let Some(quantifier) = self.quantifier_here() {
                expr = self.parse_quantified_comparison(expr, op_tok, op_token_id, quantifier)?;
                continue;
            }
            let operator = self.token_to_binary_operator(op_tok).ok_or_else(|| {
                ParseError::invalid_expression(
                    op_tok.span,
                    format!(
                        "Invalid comparison operator: {}",
                        op_tok.lexeme(self.source)
                    ),
                )
            })?;
            let rhs = self.parse_add_expr_in_mode()?;
            let left_start = expr.span().start;
            let right_end = rhs.span().end;
            let syntax_id = self
                .syntax_arena
                .alloc_binary_op(crate::syntax::SyntaxBinaryOp {
                    op_token: op_token_id,
                    span: op_tok.span,
                });
            expr = AstExpr::BinaryOp {
                node_id: self.id_gen.next(),
                left: Box::new(expr),
                operator,
                syntax_id,
                right: Box::new(rhs),
                span: Span {
                    start: left_start,
                    end: right_end,
                },
            };
        }
        Ok(expr)
    }

    /// The quantifier at the current token, a comparison's right side:
    /// `ANY`, `ALL`, or `SOME` before a `(` that holds a query or, where the
    /// dialect compares with them, an array. Any other `SOME(x)` is a call.
    fn quantifier_here(&self) -> Option<AstQuantifier> {
        let word = self.peek()?;
        if matches!(word.kind, TokenKind::Keyword(Keyword::Any)) {
            return Some(AstQuantifier::Any);
        }
        if matches!(word.kind, TokenKind::Keyword(Keyword::All)) {
            return Some(AstQuantifier::All);
        }
        let some = matches!(word.kind, TokenKind::Keyword(Keyword::Some))
            && self.opens_paren_at(self.idx + 1)
            && (self.dialect.compares_array_elements()
                || crate::parser::set_operations::query_starts_at(self, self.idx + 2));
        some.then_some(AstQuantifier::Any)
    }

    /// `left <op> {ANY | ALL} ( … )`, from the quantifier
    /// ([`Self::quantifier_here`]) on: the parentheses hold a query or, where
    /// the dialect compares with them, one expression, an array.
    fn parse_quantified_comparison(
        &mut self,
        left: AstExpr,
        op_tok: &Token,
        op_token_id: crate::cst::TokenId,
        quantifier: AstQuantifier,
    ) -> ParseResult<AstExpr> {
        let operator = self
            .token_to_binary_operator(op_tok)
            .filter(|operator| {
                matches!(
                    operator,
                    BinaryOperator::Equal
                        | BinaryOperator::NotEqual
                        | BinaryOperator::LessThan
                        | BinaryOperator::LessThanOrEqual
                        | BinaryOperator::GreaterThan
                        | BinaryOperator::GreaterThanOrEqual
                )
            })
            .ok_or_else(|| {
                ParseError::invalid_expression(
                    op_tok.span,
                    format!(
                        "Invalid comparison operator before ANY/ALL: {}",
                        op_tok.lexeme(self.source)
                    ),
                )
            })?;
        let start = left.span().start;
        let quantifier_keyword = self.current_token_id();
        self.advance()
            .expect_invariant("quantifier found by quantifier_here");
        let open = self.idx;
        if !self.opens_paren_at(open) {
            return Err(ParseError::invalid_expression(
                self.current_span(),
                "ANY/ALL must be followed by (".to_string(),
            ));
        }
        self.advance().expect_invariant("( checked above");
        let Some(subquery) = crate::parser::set_operations::in_subquery(self)? else {
            // The array is read with its parentheses.
            self.idx = open;
            let array = self.parse_compared_array()?;
            let end = array.span().end;
            return Ok(AstExpr::QuantifiedArray {
                node_id: self.id_gen.next(),
                left: Box::new(left),
                operator,
                syntax_id: self.alloc_quantifier(op_tok, op_token_id, quantifier_keyword, end),
                quantifier,
                array: Box::new(array),
                span: Span { start, end },
            });
        };
        let close = self
            .advance()
            .ok_or_eof(self.current_span(), vec![")".to_string()])?;
        if !matches!(close.kind, TokenKind::Punctuation(Punctuation::RParen)) {
            return Err(ParseError::unexpected_token(
                close.span,
                vec![")".to_string()],
                Parser::token_description(close, self.source),
            ));
        }
        let end = close.span.end;
        Ok(AstExpr::QuantifiedSubquery {
            node_id: self.id_gen.next(),
            left: Box::new(left),
            operator,
            syntax_id: self.alloc_quantifier(op_tok, op_token_id, quantifier_keyword, end),
            quantifier,
            subquery: Box::new(subquery),
            span: Span { start, end },
        })
    }

    /// The array of a quantified comparison: one expression in the
    /// parentheses at the current token. What is no array is left to read.
    fn parse_compared_array(&mut self) -> ParseResult<AstExpr> {
        let open = self.idx;
        let refused = ParseError::invalid_expression(
            self.current_span(),
            "ANY/ALL must be followed by a subquery or an array".to_string(),
        );
        if !self.dialect.compares_array_elements() {
            return Err(refused);
        }
        let array = self.parse_primary_expr_in_mode()?;
        if matches!(array, AstExpr::Parenthesized { .. }) {
            return Ok(array);
        }
        self.idx = open;
        Err(refused)
    }

    fn alloc_quantifier(
        &mut self,
        op_tok: &Token,
        op_token: crate::cst::TokenId,
        quantifier_keyword: crate::cst::TokenId,
        end: u32,
    ) -> crate::syntax::SyntaxQuantifiedSubqueryId {
        let span = Span {
            start: op_tok.span.start,
            end,
        };
        self.syntax_arena
            .alloc_quantified_subquery(crate::syntax::SyntaxQuantifiedSubquery {
                op_token,
                quantifier_keyword,
                span,
            })
    }

    pub(crate) fn parse_add_expr_in_mode(&mut self) -> ParseResult<AstExpr> {
        let mut expr = self.parse_mul_expr_in_mode()?;
        let start = expr.span().start;
        let mut run: Option<ChainLevel> = None;
        while let Some(tok) = self.peek() {
            let is_op = matches!(
                tok.kind,
                TokenKind::Operator(
                    crate::lexer::Operator::Plus
                        | crate::lexer::Operator::Minus
                        | crate::lexer::Operator::LtMinusGt
                ),
            ) || (matches!(
                tok.kind,
                TokenKind::Operator(crate::lexer::Operator::PipePipe)
            ) && self.dialect.pipe_pipe_is_concat());
            if !is_op {
                break;
            }
            let op_token_id = self.current_token_id();
            let op_tok = self
                .advance()
                .ok_or_eof(self.current_span(), vec!["arithmetic operator".to_string()])?;
            let operator = self.token_to_binary_operator(op_tok).ok_or_else(|| {
                ParseError::invalid_expression(
                    op_tok.span,
                    format!("Invalid binary operator: {}", op_tok.lexeme(self.source)),
                )
            })?;
            let rhs = self.parse_mul_expr_in_mode()?;
            let operator = self.chain_operator(operator, op_token_id, op_tok.span);
            (expr, run) = self.binary_operation(expr, run, operator, rhs, start);
        }
        Ok(expr)
    }

    /// Parse an expression, returning a Result with error information.
    /// This is the primary expression parsing entry point.
    pub(crate) fn parse_expr_in_mode(&mut self) -> ParseResult<AstExpr> {
        // MySQL's `@v := expr` where a value stands: the value, which the
        // variable is assigned; it binds loosest, to the right.
        let assigns = self.peek().is_some_and(|t| {
            matches!(
                t.kind,
                TokenKind::Identifier {
                    kind: crate::lexer::IdentifierKind::AtVariable,
                    ..
                }
            )
        }) && self.peek_ahead(1).is_some_and(|t| {
            matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::ColonEq))
        });
        if assigns {
            let target = self.parse_primary_expr_in_mode()?;
            let op_token = self.current_token_id();
            let op_span = self.advance().expect_invariant(":= after peek").span;
            let value = self.parse_expr_in_mode()?;
            let syntax_id = self
                .syntax_arena
                .alloc_binary_op(crate::syntax::SyntaxBinaryOp {
                    op_token,
                    span: op_span,
                });
            return Ok(AstExpr::BinaryOp {
                node_id: self.id_gen.next(),
                span: Span {
                    start: target.span().start,
                    end: value.span().end,
                },
                left: Box::new(target),
                operator: BinaryOperator::Assign,
                syntax_id,
                right: Box::new(value),
            });
        }
        // Use Pratt parser for reduced stack depth
        self.parse_expr_bp(0)
    }

    /// Parse an expression, returning a Result with error information.
    /// This is the main public entry point for expression parsing.
    pub(crate) fn parse_expr(&mut self) -> ParseResult<AstExpr> {
        self.parse_expr_in_mode()
    }

    // ========================================================================
    // Pratt Parser Implementation
    // ========================================================================
    //
    // This is the main expression parser using Pratt parsing (binding power).
    // It replaces the deeply nested recursive descent chain:
    //   parse_or -> parse_and -> parse_not -> parse_cmp -> parse_add -> parse_mul -> parse_primary
    // with a single iterative function that uses binding power for precedence.
    //
    // Benefits:
    // - Reduces stack depth from O(nesting * 7) to O(nesting)
    // - Prevents stack overflow on deeply nested expressions
    // - Same AST output as before
    // ========================================================================

    /// Parse an expression using Pratt parsing with the given minimum binding power.
    /// This is the core of the expression parser.
    ///
    /// min_bp = 0 parses a full expression (lowest precedence)
    /// Higher min_bp values parse only higher-precedence subexpressions
    pub(crate) fn parse_expr_bp(&mut self, min_bp: u8) -> ParseResult<AstExpr> {
        // Guard against excessive recursion
        let _depth = self.track_depth("expression")?;

        self.parse_expr_bp_impl(min_bp)
    }

    fn parse_expr_bp_impl(&mut self, min_bp: u8) -> ParseResult<AstExpr> {
        let _guard = track_depth("parse_expr_bp", self.current_span())?;

        // Step 1: Parse the left-hand side atom (includes prefix operators and postfix)
        // Use parse_mul_expr_in_mode which handles:
        // - Spread operator (**)
        // - Primary expressions (literals, identifiers, function calls, subqueries)
        // - Postfix operators (::, [], :field)
        let mut lhs = self.parse_mul_expr_in_mode()?;
        // Every expression this loop builds starts where the atom does.
        let start = lhs.span().start;
        // The level of the run of operators `lhs` is, where this loop built it.
        let mut run: Option<ChainLevel> = None;

        // Step 2: Loop over infix operators using binding power
        while let Some(tok) = self.peek() {
            let tok = tok.clone();

            // Check for expression terminators (FROM, WHERE, etc.)
            // In normal expression parsing, we're at depth 0 (not in error recovery)
            if is_expr_terminator(&tok, 0) {
                break;
            }

            // Check for NOT prefix - special case for NOT IN, NOT BETWEEN, NOT LIKE
            // These are compound predicates at comparison level (bp 30)
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Not)) {
                // Look ahead to see what follows
                let save_idx = self.idx;
                let _ = self.advance();
                if let Some(next) = self.peek() {
                    let is_compound = matches!(
                        next.kind,
                        TokenKind::Keyword(Keyword::In)
                            | TokenKind::Keyword(Keyword::Between)
                            | TokenKind::Keyword(Keyword::Like)
                            | TokenKind::Keyword(Keyword::Ilike)
                            | TokenKind::Keyword(Keyword::Rlike)
                            | TokenKind::Keyword(Keyword::Regexp)
                    );
                    self.idx = save_idx;

                    if is_compound {
                        // This is a compound predicate (NOT IN, NOT BETWEEN, NOT LIKE)
                        if 30 < min_bp {
                            break;
                        }
                        // Call the helper to parse the compound predicate
                        let saved_idx = self.idx;
                        lhs = self.parse_cmp_predicate_with_lhs(lhs)?;
                        run = None;
                        // Defensive guard: if the predicate parser didn't advance
                        // despite is_compound being true, break to prevent infinite loop.
                        if self.idx == saved_idx {
                            break;
                        }
                        continue;
                    }
                    // NOT as prefix boolean negation - fall through to infix handling
                } else {
                    self.idx = save_idx;
                }
            }

            // [NOT] SIMILAR TO — `SIMILAR` lexes as an identifier, so it is
            // invisible to `compound_predicate_binding_power` (which only sees
            // the token kind). `NOT SIMILAR TO` already routes via the
            // `Keyword::Not` arm above; the non-negated form needs an explicit
            // dispatch here into the shared compound-predicate parser, which
            // builds `AstExpr::SimilarTo`. Comparison precedence (bp 30).
            let is_similar_pred = matches!(tok.kind, TokenKind::Identifier { .. })
                && tok.lexeme(self.source).eq_ignore_ascii_case("SIMILAR")
                && {
                    let save_idx = self.idx;
                    let _ = self.advance(); // SIMILAR
                    let has_to = matches!(
                        self.peek().map(|t| &t.kind),
                        Some(TokenKind::Keyword(Keyword::To))
                    );
                    self.idx = save_idx;
                    has_to
                };
            if is_similar_pred {
                if 30 < min_bp {
                    break;
                }
                let saved_idx = self.idx;
                lhs = self.parse_cmp_predicate_with_lhs(lhs)?;
                run = None;
                if self.idx == saved_idx {
                    break;
                }
                continue;
            }

            // Check for compound predicates: IS, IN, BETWEEN, LIKE at comparison level
            if let Some((l_bp, _r_bp)) = compound_predicate_binding_power(&tok) {
                if l_bp < min_bp {
                    break;
                }
                // Call the helper to parse the compound predicate
                let saved_idx = self.idx;
                lhs = self.parse_cmp_predicate_with_lhs(lhs)?;
                run = None;
                // Guard: if the predicate parser didn't advance (e.g. NOT followed
                // by something other than IN/BETWEEN/LIKE), break to avoid an
                // infinite loop.
                if self.idx == saved_idx {
                    break;
                }
                continue;
            }

            // Check for AT TIME ZONE / AT LOCAL (identifier-based postfix operator)
            // AT is an Identifier, not a Keyword, so it won't match infix_binding_power.
            // We check for AT followed by TIME ZONE or LOCAL.
            if matches!(tok.kind, TokenKind::Identifier { .. })
                && tok.lexeme(self.source).eq_ignore_ascii_case("AT")
            {
                // Peek ahead to distinguish AT TIME ZONE / AT LOCAL from AT as alias
                let save_idx = self.idx;
                let _ = self.advance(); // consume AT

                let is_at_time_zone_or_local = if let Some(next) = self.peek() {
                    if matches!(next.kind, TokenKind::Keyword(Keyword::Local)) {
                        true // AT LOCAL
                    } else if matches!(next.kind, TokenKind::Identifier { .. })
                        && next.lexeme(self.source).eq_ignore_ascii_case("TIME")
                    {
                        // Check for TIME followed by ZONE
                        let save_idx2 = self.idx;
                        let _ = self.advance(); // consume TIME
                        let has_zone = if let Some(zone_tok) = self.peek() {
                            matches!(zone_tok.kind, TokenKind::Identifier { .. })
                                && zone_tok.lexeme(self.source).eq_ignore_ascii_case("ZONE")
                        } else {
                            false
                        };
                        self.idx = save_idx2; // restore to after AT
                        has_zone
                    } else {
                        false
                    }
                } else {
                    false
                };

                self.idx = save_idx; // restore to before AT

                if is_at_time_zone_or_local {
                    // Same precedence as comparison (30)
                    if 30 < min_bp {
                        break;
                    }
                    lhs = self.parse_at_time_zone(lhs)?;
                    run = None;
                    continue;
                }
                // AT is not followed by TIME ZONE or LOCAL - it's probably an alias.
                // Fall through to the break at the bottom (no infix match).
            }

            // An operator written as words after an operand.
            if let Some(infix) = self.infix_words_at(self.idx) {
                let (l_bp, r_bp) = infix.binding;
                if l_bp < min_bp {
                    break;
                }
                let op_token = self.current_token_id();
                self.idx = infix.end;
                let _depth = self.track_depth("binary_operator")?;
                let rhs = self.parse_expr_bp(r_bp)?;
                let operator = self.chain_operator(infix.operator, op_token, infix.span);
                (lhs, run) = self.binary_operation(lhs, run, operator, rhs, start);
                continue;
            }

            // A word the dialect also writes a binary operator with is that
            // operator only before an operand. Where the expression ends
            // after it, it is a name: an alias.
            let word = match tok.kind {
                TokenKind::Identifier { word_operator, .. } => word_operator,
                _ => None,
            };
            if word.is_some_and(|word| word.between_operands().is_some())
                && !self
                    .peek_ahead(1)
                    .is_some_and(|next| !is_expr_terminator(next, 0))
            {
                break;
            }

            // A `|` that is the pipe arrow ends the operand.
            if self.pipe_arrow_ends_operand(self.idx) {
                break;
            }

            // Check for simple infix operators (+, -, *, /, =, <, >, AND, OR, etc.)
            if let Some((l_bp, r_bp)) = infix_binding_power(&tok, self.dialect) {
                if l_bp < min_bp {
                    break;
                }

                // Consume the operator token
                let op_token_id = self.current_token_id();
                let op_tok = self.advance().ok_or_else(|| {
                    ParseError::unexpected_eof(self.current_span(), vec!["operator".to_string()])
                })?;

                // Check for a quantified comparison: <expr> <cmp_op> ANY/ALL (...)
                // This only applies to comparison operators: =, !=, <>, <, <=, >, >=,
                // !<, !>
                let is_comparison_op = matches!(
                    op_tok.kind,
                    TokenKind::Operator(
                        crate::lexer::Operator::Eq
                            | crate::lexer::Operator::EqEq
                            | crate::lexer::Operator::NotEq
                            | crate::lexer::Operator::AngleNotEq
                            | crate::lexer::Operator::Lt
                            | crate::lexer::Operator::Le
                            | crate::lexer::Operator::Gt
                            | crate::lexer::Operator::Ge
                            | crate::lexer::Operator::BangLt
                            | crate::lexer::Operator::BangGt
                    )
                );

                if is_comparison_op {
                    if let Some(quantifier) = self.quantifier_here() {
                        lhs =
                            self.parse_quantified_comparison(lhs, op_tok, op_token_id, quantifier)?;
                        run = None;
                        continue;
                    }
                }

                let operator = self.token_to_binary_operator(op_tok).ok_or_else(|| {
                    ParseError::invalid_expression(
                        op_tok.span,
                        format!("Invalid binary operator: {}", op_tok.lexeme(self.source)),
                    )
                })?;

                // Count each binary operator against recursion limit to prevent
                // stack overflow on expressions with thousands of operators.
                // Each operator increments on entry and decrements after building the node,
                // so the counter tracks the current depth of the binary operator chain
                // (not accumulated across all expressions in the file).
                let _depth = self.track_depth("binary_operator")?;

                // Recursively parse the right-hand side with the right binding power
                let rhs = self.parse_expr_bp(r_bp)?;

                // Build the BinaryOp node, or extend the run `lhs` is
                let operator = self.chain_operator(operator, op_token_id, op_tok.span);
                (lhs, run) = self.binary_operation(lhs, run, operator, rhs, start);

                // Exit recursion after building the node.
                // This tracks the depth of nested binary operators in the current expression,
                // but the counter resets naturally as we unwind. The CTE loop's baseline
                // reset ensures we don't accumulate across independent CTEs.
                continue;
            }

            // No infix operator matched - we're done
            break;
        }

        Ok(lhs)
    }

    /// Parse AT TIME ZONE zone_expr or AT LOCAL.
    /// Called after the left-hand side expression has been parsed and AT has been
    /// confirmed to be followed by TIME ZONE or LOCAL.
    fn parse_at_time_zone(&mut self, lhs: AstExpr) -> ParseResult<AstExpr> {
        let left_start = lhs.span().start;

        // Consume AT (identifier) and capture token ID
        let at_tok = self
            .advance()
            .expect_invariant("AT confirmed by peek in parse_expr_bp");
        let at_token_id = self.last_token_id();

        // Check for LOCAL vs TIME ZONE
        if let Some(next) = self.peek() {
            if matches!(next.kind, TokenKind::Keyword(Keyword::Local)) {
                // AT LOCAL
                let local_tok = self.advance().expect_invariant("LOCAL confirmed by peek");
                let local_token_id = self.last_token_id();
                let span = Span {
                    start: left_start,
                    end: local_tok.span.end,
                };

                // Build CST node for AT LOCAL
                let syntax_node = crate::syntax::SyntaxAtTimeZone {
                    at_token: at_token_id,
                    time_token: None,
                    zone_token: None,
                    local_token: Some(local_token_id),
                    span: Span {
                        start: at_tok.span.start,
                        end: local_tok.span.end,
                    },
                };
                let syntax_id = self.syntax_arena.alloc_at_time_zone(syntax_node);

                return Ok(AstExpr::AtTimeZone {
                    node_id: self.id_gen.next(),
                    syntax_id,
                    expr: Box::new(lhs),
                    zone: None, // AT LOCAL = session timezone
                    span,
                });
            }
        }

        // Consume TIME (identifier) and capture token ID
        let _time_tok = self
            .advance()
            .expect_invariant("TIME confirmed by lookahead in parse_expr_bp");
        let time_token_id = self.last_token_id();

        // Consume ZONE (identifier) and capture token ID
        let _zone_tok = self
            .advance()
            .expect_invariant("ZONE confirmed by lookahead in parse_expr_bp");
        let zone_token_id = self.last_token_id();

        // Parse the timezone expression (string literal, interval, column ref, etc.)
        // Use a higher binding power (31) so we don't consume operators like > or AND
        // that belong to the outer expression.
        let zone_expr = self.parse_expr_bp(31)?;

        let zone_end = zone_expr.span().end;
        let span = Span {
            start: left_start,
            end: zone_end,
        };

        // Build CST node for AT TIME ZONE
        let syntax_node = crate::syntax::SyntaxAtTimeZone {
            at_token: at_token_id,
            time_token: Some(time_token_id),
            zone_token: Some(zone_token_id),
            local_token: None,
            span: Span {
                start: at_tok.span.start,
                end: zone_end,
            },
        };
        let syntax_id = self.syntax_arena.alloc_at_time_zone(syntax_node);

        Ok(AstExpr::AtTimeZone {
            node_id: self.id_gen.next(),
            syntax_id,
            expr: Box::new(lhs),
            zone: Some(Box::new(zone_expr)),
            span,
        })
    }

    /// `left operator right`, where `left` starts at `start`. `run` is the
    /// level of the run of operators `left` is, where the caller's loop
    /// built it: an operator of that level extends the run, which is one
    /// chain from its third operand ([`ChainLevel`]). Returns the expression
    /// and the level of the run it is.
    fn binary_operation(
        &mut self,
        left: AstExpr,
        run: Option<ChainLevel>,
        operator: AstChainOperator,
        right: AstExpr,
        start: u32,
    ) -> (AstExpr, Option<ChainLevel>) {
        let end = right.span().end;
        let level = ChainLevel::of(operator.operator);
        let extends = level.is_some() && run == level;
        let expr = match left {
            AstExpr::LogicalChain {
                node_id,
                operator: joins,
                mut operands,
                mut operator_syntax_ids,
                span,
            } if extends => {
                operands.push(Box::new(right));
                operator_syntax_ids.push(operator.syntax_id);
                AstExpr::LogicalChain {
                    node_id,
                    operator: joins,
                    operands,
                    operator_syntax_ids,
                    span: Span {
                        start: span.start,
                        end,
                    },
                }
            }
            AstExpr::OperatorChain {
                node_id,
                mut operands,
                mut operators,
                span,
            } if extends => {
                operands.push(Box::new(right));
                operators.push(operator);
                AstExpr::OperatorChain {
                    node_id,
                    operands,
                    operators,
                    span: Span {
                        start: span.start,
                        end,
                    },
                }
            }
            AstExpr::BinaryOp {
                node_id,
                left: first,
                operator: first_operator,
                syntax_id,
                right: second,
                span,
            } if extends => {
                let operands = vec![first, second, Box::new(right)];
                let span = Span {
                    start: span.start,
                    end,
                };
                match level.and_then(ChainLevel::logical) {
                    Some(joins) => AstExpr::LogicalChain {
                        node_id,
                        operator: joins,
                        operands,
                        operator_syntax_ids: vec![syntax_id, operator.syntax_id],
                        span,
                    },
                    None => AstExpr::OperatorChain {
                        node_id,
                        operands,
                        operators: vec![
                            AstChainOperator {
                                operator: first_operator,
                                syntax_id,
                            },
                            operator,
                        ],
                        span,
                    },
                }
            }
            left => AstExpr::BinaryOp {
                node_id: self.id_gen.next(),
                left: Box::new(left),
                operator: operator.operator,
                syntax_id: operator.syntax_id,
                right: Box::new(right),
                span: Span { start, end },
            },
        };
        (expr, level)
    }

    /// The operator token `op_token` at `op_span`, as `operator`.
    fn chain_operator(
        &mut self,
        operator: BinaryOperator,
        op_token: crate::cst::TokenId,
        op_span: Span,
    ) -> AstChainOperator {
        let syntax_id = self
            .syntax_arena
            .alloc_binary_op(crate::syntax::SyntaxBinaryOp {
                op_token,
                span: op_span,
            });
        AstChainOperator {
            operator,
            syntax_id,
        }
    }

    /// The operator written as words that starts at token `at`, after an
    /// operand: `OVERLAPS (…)`, `SOUNDS LIKE`, `MEMBER OF (…)` and
    /// PostgreSQL's `OPERATOR([schema.]op)`.
    fn infix_words_at(&self, at: usize) -> Option<InfixWords> {
        let (operator, end, binding) = if let Some(end) = self
            .words_end(at, &["OVERLAPS"])
            .filter(|&end| self.opens_paren_at(end))
        {
            (BinaryOperator::Overlaps, end, (35, 36))
        } else if let Some(end) = self.words_end(at, &["SOUNDS", "LIKE"]) {
            (BinaryOperator::SoundsLike, end, (30, 31))
        } else if let Some(end) = self
            .words_end(at, &["MEMBER", "OF"])
            .filter(|&end| self.opens_paren_at(end))
        {
            (BinaryOperator::MemberOf, end, (30, 31))
        } else {
            let (operator, end) = self.operator_call_at(at)?;
            (operator, end, (35, 36))
        };
        let span = Span {
            start: self.tokens.get(at)?.span.start,
            end: self.tokens.get(end.checked_sub(1)?)?.span.end,
        };
        Some(InfixWords {
            operator,
            span,
            end,
            binding,
        })
    }

    /// PostgreSQL's `OPERATOR([schema.]op)` at token `at`: the binary
    /// operator `op` is written alone, and the index past the `)`.
    fn operator_call_at(&self, at: usize) -> Option<(BinaryOperator, usize)> {
        let open = self
            .words_end(at, &["OPERATOR"])
            .filter(|&i| self.opens_paren_at(i))?;
        let i = self.operator_schema_end(open + 1);
        let operator = self
            .tokens
            .get(i)
            .filter(|t| matches!(t.kind, TokenKind::Operator(_) | TokenKind::Placeholder))
            .and_then(|t| match t.lexeme(self.source) {
                "~~" => Some(BinaryOperator::Like),
                "~~*" => Some(BinaryOperator::ILike),
                "!~~" | "!~~*" => self.named_operator(t),
                _ => self.token_to_binary_operator(t),
            })?;
        self.tokens
            .get(i + 1)
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)))
            .then_some((operator, i + 2))
    }

    /// The index past the `schema.` written at `i` before an operator; `i`
    /// where none is.
    pub(crate) fn operator_schema_end(&self, mut i: usize) -> usize {
        while self.is_word_at(i)
            && self
                .tokens
                .get(i + 1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Dot)))
        {
            i += 2;
        }
        i
    }

    /// Whether the token at `i` is `(`.
    /// `ANY | SOME | ALL` before a `(` after a `LIKE`-family operator,
    /// consumed: `x LIKE ANY ('a%', 'b%')`.
    pub(crate) fn like_quantifier(&mut self) -> Option<(AstQuantifier, Span)> {
        if !self.opens_paren_at(self.idx + 1) {
            return None;
        }
        let quantifier = if self.word_at(self.idx, "ANY") || self.word_at(self.idx, "SOME") {
            AstQuantifier::Any
        } else if self.word_at(self.idx, "ALL") {
            AstQuantifier::All
        } else {
            return None;
        };
        let word = self
            .advance()
            .expect_invariant("quantifier word checked above");
        Some((quantifier, word.span))
    }

    pub(crate) fn opens_paren_at(&self, i: usize) -> bool {
        self.tokens
            .get(i)
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
    }
}

/// An infix operator written as words ([`Parser::infix_words_at`]).
struct InfixWords {
    operator: BinaryOperator,
    /// The words, from the first to the last.
    span: Span,
    /// The token after the words.
    end: usize,
    /// Left and right binding power.
    binding: (u8, u8),
}
