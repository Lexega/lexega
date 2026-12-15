// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Table reference and JOIN parsing
//!
//! This module handles parsing of table references and JOIN operations:
//! - Table factors (table names, subqueries, table functions)
//! - JOIN operations (INNER, LEFT, RIGHT, FULL, CROSS)
//! - JOIN conditions (ON, USING)
//! - LATERAL joins
//! - Table aliases
//! - MATCH_CONDITION

use crate::ast::*;
use crate::cst::TokenId;
use crate::dialect::LabelPosition;
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Span, Token, TokenKind};
use crate::parser::core::{NamePosition, Parser};
use crate::parser::select::InlineFragmentCollection;

/// A Databricks / Spark `LATERAL VIEW [OUTER] generator(...) [table_alias]
/// [[AS] column [, column]...]` clause, read after its `LATERAL`.
struct LateralViewClause {
    outer: bool,
    call: AstExpr,
    alias: Option<AstIdentifier>,
    columns: Option<Vec<AstIdentifier>>,
    end: u32,
}

/// The function a table-function reference reads, as read before what
/// follows it ([`Parser::finish_table_function_parse`]).
enum FunctionRead {
    /// A call written as `form`; `None` where what `TABLE( … )` holds is
    /// not read as an expression.
    Call {
        form: AstTableFunctionForm,
        call: Option<AstExpr>,
    },
    /// The functions of a `ROWS FROM ( … )`.
    RowsFrom(Vec<crate::ast::AstRowsFromFunction>),
}

/// What the parentheses of a parenthesised table factor hold, as read
/// before its `)`.
enum ParenBody {
    /// A statement: a query, a set operation, a pipe query.
    Query(AstStmt),
    /// `VALUES` rows.
    Values(AstValues),
    /// Nothing read as either.
    Unread,
}

/// What a join chain is read onto: its joins, the inline fragments written
/// after them, and where the chain ends.
struct JoinChain<'t> {
    #[allow(clippy::vec_box)] // the AST holds its joins boxed
    joins: &'t mut Vec<Box<AstJoin>>,
    fragments: &'t mut Vec<JinjaInlineFragment>,
    end: &'t mut u32,
}

/// A declared-column list read through its `)` ([`Parser::read_column_list`]).
pub(crate) enum ColumnList {
    /// Every column, a nested list's in its place.
    Declared(Vec<AstTableFunctionColumn>),
    /// A list holding a column written in a grammar not read.
    Unread,
}

impl ColumnList {
    /// The columns, where every one was read.
    pub(crate) fn declared(self) -> Option<Vec<AstTableFunctionColumn>> {
        match self {
            ColumnList::Declared(columns) => Some(columns),
            ColumnList::Unread => None,
        }
    }
}

/// Result of parsing an alias with optional column list for VALUES clause
struct ValuesAliasWithColumns {
    alias: Option<AstIdentifier>,
    as_token: Option<TokenId>,
    columns: Option<Vec<AstIdentifier>>,
    lparen_id: Option<TokenId>,
    rparen_id: Option<TokenId>,
}

/// Check if a lexeme matches a clause/join keyword that terminates table alias parsing.
/// This avoids allocating a String for case-insensitive comparison.
#[inline]
fn is_table_clause_keyword(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("WHERE")
        || lexeme.eq_ignore_ascii_case("GROUP")
        || lexeme.eq_ignore_ascii_case("ORDER")
        || lexeme.eq_ignore_ascii_case("HAVING")
        || lexeme.eq_ignore_ascii_case("QUALIFY")
        || lexeme.eq_ignore_ascii_case("LIMIT")
        || lexeme.eq_ignore_ascii_case("OFFSET")
        || lexeme.eq_ignore_ascii_case("FOR")  // FOR UPDATE clause
        || lexeme.eq_ignore_ascii_case("UNION")
        || lexeme.eq_ignore_ascii_case("INTERSECT")
        || lexeme.eq_ignore_ascii_case("EXCEPT")
        || lexeme.eq_ignore_ascii_case("JOIN")
        || lexeme.eq_ignore_ascii_case("INNER")
        || lexeme.eq_ignore_ascii_case("LEFT")
        || lexeme.eq_ignore_ascii_case("RIGHT")
        || lexeme.eq_ignore_ascii_case("FULL")
        || lexeme.eq_ignore_ascii_case("CROSS")
        || lexeme.eq_ignore_ascii_case("NATURAL")
        || lexeme.eq_ignore_ascii_case("USING") // a join's constraint
        || lexeme.eq_ignore_ascii_case("MATCH_RECOGNIZE")
        || lexeme.eq_ignore_ascii_case("PIVOT")
        || lexeme.eq_ignore_ascii_case("UNPIVOT")
}

/// Map a T-SQL simple-keyword table-hint lexeme to its typed
/// [`crate::ast::AstTableHintKind`] variant. Parser-layer text →
/// typed-AST conversion: every documented simple keyword has its
/// own variant; permissively-admitted unrecognized identifiers
/// land in [`crate::ast::AstTableHintKind::OtherSimple`] so the
/// AST surface stays closed-enum and downstream consumers do not
/// re-parse the hint name from source text.
#[inline]
fn classify_simple_table_hint_keyword(lexeme: &str) -> crate::ast::AstTableHintKind {
    use crate::ast::AstTableHintKind;
    if lexeme.eq_ignore_ascii_case("NOLOCK") {
        AstTableHintKind::NoLock
    } else if lexeme.eq_ignore_ascii_case("READUNCOMMITTED") {
        AstTableHintKind::ReadUncommitted
    } else if lexeme.eq_ignore_ascii_case("READCOMMITTED") {
        AstTableHintKind::ReadCommitted
    } else if lexeme.eq_ignore_ascii_case("READCOMMITTEDLOCK") {
        AstTableHintKind::ReadCommittedLock
    } else if lexeme.eq_ignore_ascii_case("REPEATABLEREAD") {
        AstTableHintKind::RepeatableRead
    } else if lexeme.eq_ignore_ascii_case("SERIALIZABLE") {
        AstTableHintKind::Serializable
    } else if lexeme.eq_ignore_ascii_case("SNAPSHOT") {
        AstTableHintKind::Snapshot
    } else if lexeme.eq_ignore_ascii_case("UPDLOCK") {
        AstTableHintKind::UpdLock
    } else if lexeme.eq_ignore_ascii_case("HOLDLOCK") {
        AstTableHintKind::HoldLock
    } else if lexeme.eq_ignore_ascii_case("ROWLOCK") {
        AstTableHintKind::RowLock
    } else if lexeme.eq_ignore_ascii_case("PAGLOCK") {
        AstTableHintKind::PagLock
    } else if lexeme.eq_ignore_ascii_case("TABLOCK") {
        AstTableHintKind::TabLock
    } else if lexeme.eq_ignore_ascii_case("TABLOCKX") {
        AstTableHintKind::TabLockX
    } else if lexeme.eq_ignore_ascii_case("XLOCK") {
        AstTableHintKind::XLock
    } else if lexeme.eq_ignore_ascii_case("READPAST") {
        AstTableHintKind::ReadPast
    } else if lexeme.eq_ignore_ascii_case("NOWAIT") {
        AstTableHintKind::NoWait
    } else if lexeme.eq_ignore_ascii_case("NOEXPAND") {
        AstTableHintKind::NoExpand
    } else if lexeme.eq_ignore_ascii_case("FORCESCAN") {
        AstTableHintKind::ForceScan
    } else if lexeme.eq_ignore_ascii_case("KEEPIDENTITY") {
        AstTableHintKind::KeepIdentity
    } else if lexeme.eq_ignore_ascii_case("KEEPDEFAULTS") {
        AstTableHintKind::KeepDefaults
    } else if lexeme.eq_ignore_ascii_case("IGNORE_CONSTRAINTS") {
        AstTableHintKind::IgnoreConstraints
    } else if lexeme.eq_ignore_ascii_case("IGNORE_TRIGGERS") {
        AstTableHintKind::IgnoreTriggers
    } else {
        AstTableHintKind::OtherSimple
    }
}

/// Whether T-SQL takes the hint `kind` in a list written without `WITH`,
/// alone in parentheses after a table in `FROM` ("Table Hints
/// (Transact-SQL)": `FROM t (NOLOCK)`).
fn hint_written_without_with(kind: &crate::ast::AstTableHintKind) -> bool {
    use crate::ast::AstTableHintKind as K;
    match kind {
        K::NoLock
        | K::ReadUncommitted
        | K::UpdLock
        | K::RepeatableRead
        | K::Serializable
        | K::ReadCommitted
        | K::TabLock
        | K::TabLockX
        | K::PagLock
        | K::RowLock
        | K::NoWait
        | K::ReadPast
        | K::XLock
        | K::Snapshot
        | K::NoExpand => true,
        K::ReadCommittedLock
        | K::HoldLock
        | K::ForceScan
        | K::KeepIdentity
        | K::KeepDefaults
        | K::IgnoreConstraints
        | K::IgnoreTriggers
        | K::OtherSimple
        | K::Index { .. }
        | K::ForceSeek { .. }
        | K::SpatialWindowMaxCells { .. } => false,
    }
}

/// An alias's column list as [`Parser::alias_column_list`] read it.
pub(crate) struct AliasColumnList {
    /// The names, in order; empty for `()`.
    pub(crate) columns: Vec<AstIdentifier>,
    pub(crate) lparen: TokenId,
    pub(crate) rparen: TokenId,
    /// Where the closing parenthesis ends.
    pub(crate) end: u32,
}

/// How a T-SQL table hint list may be introduced where it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HintIntroducer {
    /// `WITH (…)` only: a DML target.
    With,
    /// `WITH (…)`, or the hints T-SQL takes without it alone in
    /// parentheses: a table in `FROM`.
    WithOrParentheses,
}

/// Check if a lexeme is a table-specific clause keyword (SAMPLE, AT, CHANGES, etc.)
#[inline]
fn is_table_specific_clause(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("MATCH_RECOGNIZE")
        || lexeme.eq_ignore_ascii_case("SAMPLE")
        || lexeme.eq_ignore_ascii_case("TABLESAMPLE")
        || lexeme.eq_ignore_ascii_case("CHANGES")
        || lexeme.eq_ignore_ascii_case("PIVOT")
        || lexeme.eq_ignore_ascii_case("UNPIVOT")
        || lexeme.eq_ignore_ascii_case("AT")
        || lexeme.eq_ignore_ascii_case("BEFORE")
}

// Implementation methods will be added here via:
/// An alias with its column list (a derived table's, or a second alias
/// after PIVOT / UNPIVOT / MATCH_RECOGNIZE): the alias, its `AS` token, the
/// column list, and the list's parentheses.
pub(crate) type SecondAliasWithColumns = (
    Option<AstIdentifier>,
    Option<TokenId>,
    Option<Vec<AstIdentifier>>,
    Option<TokenId>,
    Option<TokenId>,
);

/// What precedes a JOIN keyword: the join kind, whether it is an APPLY, the
/// `DIRECTED`, `LATERAL` and `ASOF` keyword spans, and where the modifiers
/// start.
type JoinModifiers = (
    crate::ast::AstJoinKind,
    bool,
    Option<Span>,
    Option<Span>,
    Option<Span>,
    u32,
);

impl<'a> Parser<'a> {
    /// Parse Databricks/Spark-style lateral view generator syntax written as
    /// a FROM item after a comma:
    /// LATERAL VIEW [OUTER] generator_fn(...) [table_alias] [AS col_alias]
    fn parse_lateral_view_factor(
        &mut self,
        lateral_start: u32,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        let (_, table_func) = self.parse_lateral_view_generator()?;
        let mut name_end = table_func.span().end;

        // Optional table alias (e.g., exploded)
        let (alias, as_token) = self
            .parse_simple_alias_with_as()
            .map(|(ident, as_tok)| (Some(ident), as_tok))
            .unwrap_or((None, None));
        if let Some(ref a) = alias {
            name_end = name_end.max(a.span.end);
        }

        // Optional result alias section (e.g., AS item)
        let (
            result_alias,
            second_as_token,
            result_alias_columns,
            result_alias_columns_lparen,
            result_alias_columns_rparen,
        ) = self.parse_optional_second_alias_with_columns();

        let time_travel = None;
        let sample = None;
        let changes = None;
        let pivot = None;
        let unpivot = None;
        let match_recognize = None;

        let source_span = Span {
            start: lateral_start,
            end: table_func.span().end,
        };

        let complete_span = crate::parser::sql_stmt::calculate_table_ref_span(
            source_span,
            &alias,
            &None,
            &time_travel,
            &sample,
            &changes,
            &pivot,
            &unpivot,
            &match_recognize,
            &None, // table_hints (not applicable for stage paths)
        );

        let syntax_id = if alias.is_some() || result_alias.is_some() {
            let syntax_ref = crate::syntax::SyntaxTableRef {
                as_keyword: as_token,
                result_alias_as_keyword: second_as_token,
                subquery_lparen: None,
                subquery_rparen: None,
                alias_columns_lparen: None,
                alias_columns_rparen: None,
                result_alias_columns_lparen,
                result_alias_columns_rparen,
                span: complete_span,
            };
            Some(self.syntax_arena.alloc_table_ref(syntax_ref))
        } else {
            None
        };

        let source = AstTableSource::TableFunction(Box::new(AstTableFunctionSource {
            form: AstTableFunctionForm::LateralView,
            call: Some(table_func),
            span: source_span,
            tail: AstTableFunctionTail::default(),
        }));
        Ok(Some(Box::new(crate::parser::sql_stmt::build_table_ref(
            self.id_gen.next(),
            Span {
                start: complete_span.start,
                end: complete_span.end.max(name_end),
            },
            source,
            alias,
            None, // alias_columns
            result_alias,
            result_alias_columns,
            None, // lateral keyword span (part of the source's span)
            time_travel,
            sample,
            changes,
            pivot,
            unpivot,
            match_recognize,
            None, // table_hints
            syntax_id,
        ))))
    }

    /// The generator of a `LATERAL VIEW` clause after a FROM item, as a
    /// table-function source: its alias names the table and its columns
    /// the call's columns.
    fn lateral_view_table_ref(&mut self, clause: LateralViewClause) -> Box<AstTableRef> {
        let call_span = clause.call.span();
        let source = AstTableSource::TableFunction(Box::new(AstTableFunctionSource {
            form: AstTableFunctionForm::Call,
            call: Some(clause.call),
            span: call_span,
            tail: AstTableFunctionTail::default(),
        }));
        Box::new(crate::parser::sql_stmt::build_table_ref(
            self.id_gen.next(),
            Span {
                start: call_span.start,
                end: clause.end,
            },
            source,
            clause.alias,
            clause.columns,
            None, // result_alias
            None, // result_alias_columns
            None, // lateral keyword span
            None, // time_travel
            None, // sample
            None, // changes
            None, // pivot
            None, // unpivot
            None, // match_recognize
            None, // table_hints
            None, // syntax_id
        ))
    }

    /// The rest of a `LATERAL VIEW` clause after its `LATERAL`: `VIEW
    /// [OUTER] generator(...) [table_alias] [[AS] column [, column]...]`.
    /// A name before `AS` or before the columns is the table alias.
    fn parse_lateral_view_clause(&mut self) -> ParseResult<LateralViewClause> {
        let (outer, call) = self.parse_lateral_view_generator()?;
        let mut end = call.span().end;

        // The table alias: a bare name, never one after `AS`.
        let as_next = self
            .peek()
            .is_some_and(|tok| matches!(tok.kind, TokenKind::Keyword(Keyword::As)));
        let alias = match as_next {
            true => None,
            false => self.parse_simple_alias_with_as().map(|(alias, _)| alias),
        };
        if let Some(alias) = &alias {
            end = alias.span.end;
        }

        // The column aliases, with or without `AS`.
        let columns = match self.parse_simple_alias_with_as() {
            Some((first, _)) => {
                end = first.span.end;
                let mut columns = vec![first];
                while let Some(comma) = self.peek() {
                    if !matches!(
                        comma.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                    ) || !self
                        .can_be_label(self.idx + 1, LabelPosition::ColumnLabel { after_as: true })
                    {
                        break;
                    }
                    self.advance(); // consume ','
                    let column = self.advance().expect_invariant("column alias after peek");
                    end = column.span.end;
                    columns.push(AstIdentifier {
                        node_id: self.id_gen.next(),
                        span: column.span,
                        kind: crate::ast::AstIdentifierKind::Name,
                        templated: None,
                    });
                }
                Some(columns)
            }
            None => None,
        };

        Ok(LateralViewClause {
            outer,
            call,
            alias,
            columns,
            end,
        })
    }

    /// `VIEW [OUTER] generator(...)` after a `LATERAL`: whether `OUTER` is
    /// written, and the call.
    fn parse_lateral_view_generator(&mut self) -> ParseResult<(bool, AstExpr)> {
        let view_tok = self.peek().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidSyntax {
                    message: "Expected VIEW after LATERAL".to_string(),
                },
            )
        })?;

        if !matches!(view_tok.kind, TokenKind::Keyword(Keyword::View)) {
            return Err(ParseError::new(
                view_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected VIEW after LATERAL".to_string(),
                },
            ));
        }
        self.advance(); // consume VIEW

        let outer = self
            .peek()
            .is_some_and(|tok| matches!(tok.kind, TokenKind::Keyword(Keyword::Outer)));
        if outer {
            self.advance(); // consume OUTER
        }

        // Generator function call (e.g., explode(...), posexplode(...), inline(...))
        let call = self.parse_expr_with_recovery()?;
        Ok((outer, call))
    }

    /// Parse optional second alias with optional column list: [AS] alias [(col1, col2, ...)]
    /// Used after PIVOT/UNPIVOT clauses which can have column renames
    fn parse_optional_second_alias_with_columns(&mut self) -> SecondAliasWithColumns {
        let mut second_alias = None;
        let mut second_as_token = None;
        let mut alias_columns = None;
        let mut columns_lparen = None;
        let mut columns_rparen = None;

        if let Some(next_tok) = self.peek() {
            // Check for AS keyword
            if matches!(next_tok.kind, TokenKind::Keyword(Keyword::As)) {
                second_as_token = Some(self.current_token_id());
                self.advance(); // consume AS
            }

            // The alias (after AS or standalone)
            let position = LabelPosition::TableAlias {
                after_as: second_as_token.is_some(),
            };
            if self.can_be_label(self.idx, position) {
                let alias_tok = self.advance().expect_invariant("alias token");
                second_alias = Some(AstIdentifier {
                    node_id: self.id_gen.next(),
                    span: alias_tok.span,
                    kind: crate::ast::AstIdentifierKind::Name,
                    templated: None,
                });

                // Optional column list after the alias: PIVOT ... AS p (col1, col2, ...)
                if let Some(list) = self.alias_column_list() {
                    columns_lparen = Some(list.lparen);
                    columns_rparen = Some(list.rparen);
                    alias_columns = (!list.columns.is_empty()).then_some(list.columns);
                }
            }
        }

        (
            second_alias,
            second_as_token,
            alias_columns,
            columns_lparen,
            columns_rparen,
        )
    }

    /// Parse optional alias with column list for VALUES clause: AS t (col1, col2)
    fn parse_values_alias_with_columns(&mut self) -> ValuesAliasWithColumns {
        let mut alias = None;
        let mut as_token = None;
        let mut columns = None;
        let mut lparen_id = None;
        let mut rparen_id = None;

        // Check for AS keyword
        if let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::As)) {
                as_token = Some(self.current_token_id());
                self.advance(); // consume AS
            }
        }

        // Check for alias identifier
        let position = LabelPosition::TableAlias {
            after_as: as_token.is_some(),
        };
        if self.can_be_label(self.idx, position) {
            let alias_tok = self.advance().expect_invariant("alias token");
            alias = Some(AstIdentifier {
                node_id: self.id_gen.next(),
                span: alias_tok.span,
                kind: crate::ast::AstIdentifierKind::Name,
                templated: None,
            });

            // Optional column list: (col1, col2, ...)
            if let Some(list) = self.alias_column_list() {
                lparen_id = Some(list.lparen);
                rparen_id = Some(list.rparen);
                columns = (!list.columns.is_empty()).then_some(list.columns);
            }
        }

        ValuesAliasWithColumns {
            alias,
            as_token,
            columns,
            lparen_id,
            rparen_id,
        }
    }

    /// Check if a keyword at current position starts a join construct or clause.
    /// Uses lookahead to distinguish "LEFT JOIN" from "AS left".
    /// Safely peek ahead N tokens from current position
    /// Returns None if position is out of bounds
    #[inline]
    pub(crate) fn peek_ahead(&self, n: usize) -> Option<&Token> {
        let pos = self.idx.checked_add(n)?;
        self.tokens.get(pos)
    }

    /// Whether a clause of the table reference, or the clause after it,
    /// starts at token `at`, where a table's alias written without `AS`
    /// would be: a query or table clause keyword, the dialect's clause
    /// boundary, a table clause with its parenthesised part (`AT (…)`,
    /// `SAMPLE BERNOULLI (…)`, `UNPIVOT INCLUDE NULLS (…)`),
    /// `MATCH_CONDITION (…)`, Databricks time travel, or a join.
    pub(crate) fn starts_table_clause_at(&self, at: usize) -> bool {
        let Some(tok) = self.tokens.get(at) else {
            return false;
        };
        let lexeme = tok.lexeme(self.source);
        let paren_at = |i: usize| {
            self.tokens.get(i).is_some_and(|t| {
                matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                )
            })
        };
        let word_at = |i: usize| {
            self.tokens.get(i).is_some_and(|t| {
                matches!(t.kind, TokenKind::Identifier { .. } | TokenKind::Keyword(_))
            })
        };
        let table_clause = is_table_specific_clause(lexeme)
            && (paren_at(at + 1)
                || (word_at(at + 1) && paren_at(at + 2))
                || (word_at(at + 1) && word_at(at + 2) && paren_at(at + 3)));
        is_table_clause_keyword(lexeme)
            || table_clause
            || self.dialect.is_clause_boundary_keyword(lexeme)
            || (lexeme.eq_ignore_ascii_case("MATCH_CONDITION") && paren_at(at + 1))
            || self.is_databricks_time_travel_at(at)
            || self.is_join_or_clause_keyword_at(at)
    }

    /// Whether token `at` starts a Databricks time travel pattern:
    ///   TIMESTAMP AS OF ... | VERSION AS OF ...
    fn is_databricks_time_travel_at(&self, at: usize) -> bool {
        let tok = match self.tokens.get(at) {
            Some(t) => t,
            None => return false,
        };
        // First token must be Identifier with lexeme TIMESTAMP or VERSION
        let lexeme = tok.lexeme(self.source);
        if !lexeme.eq_ignore_ascii_case("TIMESTAMP") && !lexeme.eq_ignore_ascii_case("VERSION") {
            return false;
        }
        // Second token must be AS
        if let Some(as_tok) = self.tokens.get(at + 1) {
            if !matches!(as_tok.kind, TokenKind::Keyword(Keyword::As)) {
                return false;
            }
        } else {
            return false;
        }
        // Third token must be OF
        if let Some(of_tok) = self.tokens.get(at + 2) {
            matches!(of_tok.kind, TokenKind::Keyword(Keyword::Of))
        } else {
            false
        }
    }

    /// Check if the keyword at token `at` starts a join or clause pattern
    /// Returns true if the keyword cannot be used as an identifier in this context
    fn is_join_or_clause_keyword_at(&self, at: usize) -> bool {
        let tok = match self.tokens.get(at) {
            Some(t) => t,
            None => return false,
        };

        let kw = match &tok.kind {
            TokenKind::Keyword(k) => k,
            _ => return false,
        };

        // Definite clause keywords - always introduce clauses
        match kw {
            Keyword::Where
            | Keyword::Group
            | Keyword::Order
            | Keyword::Having
            | Keyword::Qualify
            | Keyword::Limit
            | Keyword::Offset
            | Keyword::For  // FOR UPDATE clause
            | Keyword::Union
            | Keyword::Intersect
            | Keyword::Except
            | Keyword::Minus
            | Keyword::Fetch
            | Keyword::Set
            | Keyword::MatchRecognize => return true,
            _ => {}
        }

        // Join constraint keywords - always part of join syntax
        match kw {
            Keyword::Join | Keyword::On | Keyword::Using => return true,
            _ => {}
        }

        // Keywords that require lookahead to determine context
        match kw {
            Keyword::Directed => {
                // DIRECTED JOIN vs AS directed
                self.tokens
                    .get(at + 1)
                    .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Join)))
                    .unwrap_or(false)
            }

            Keyword::Connect => {
                // CONNECT BY vs AS connect
                self.tokens
                    .get(at + 1)
                    .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::By)))
                    .unwrap_or(false)
            }

            Keyword::Start => {
                // START WITH vs AS start
                self.tokens
                    .get(at + 1)
                    .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::With)))
                    .unwrap_or(false)
            }

            // Join type keywords that may be followed by OUTER/DIRECTED/JOIN
            Keyword::Inner
            | Keyword::Left
            | Keyword::Right
            | Keyword::Full
            | Keyword::Cross
            | Keyword::Outer => self.lookahead_join_pattern_at(at),

            // ASOF is a standalone join type, cannot be combined with LEFT/RIGHT/FULL
            Keyword::Asof => self
                .tokens
                .get(at + 1)
                .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Join)))
                .unwrap_or(false),

            Keyword::Natural => self.lookahead_natural_join_pattern_at(at),

            _ => false,
        }
    }

    /// Check if token `at` starts a join pattern like "LEFT JOIN", "LEFT OUTER JOIN", or "LEFT DIRECTED JOIN"
    /// Assumes the token is a join type keyword (INNER, LEFT, RIGHT, FULL, CROSS)
    fn lookahead_join_pattern_at(&self, at: usize) -> bool {
        let first = match self.tokens.get(at) {
            Some(t) => t,
            None => return false,
        };

        let next = match self.tokens.get(at + 1) {
            Some(t) => t,
            None => return false,
        };

        // T-SQL APPLY: {CROSS|OUTER} APPLY
        if matches!(next.kind, TokenKind::Identifier { .. })
            && next.lexeme(self.source).eq_ignore_ascii_case("APPLY")
        {
            return matches!(
                first.kind,
                TokenKind::Keyword(Keyword::Cross | Keyword::Outer)
            );
        }

        // T-SQL `INNER HASH JOIN`, `LEFT OUTER LOOP JOIN`.
        let hinted = matches!(
            first.kind,
            TokenKind::Keyword(Keyword::Inner | Keyword::Left | Keyword::Right | Keyword::Full)
        );
        let hint_at = match matches!(next.kind, TokenKind::Keyword(Keyword::Outer)) {
            true => at + 2,
            false => at + 1,
        };
        if hinted && self.join_hint_at(hint_at).is_some() {
            return true;
        }

        match &next.kind {
            // Direct patterns: LEFT JOIN, INNER JOIN, etc.
            TokenKind::Keyword(Keyword::Join) => true,

            // LEFT DIRECTED JOIN
            TokenKind::Keyword(Keyword::Directed) => self
                .tokens
                .get(at + 2)
                .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Join)))
                .unwrap_or(false),

            // LEFT OUTER JOIN
            TokenKind::Keyword(Keyword::Outer) => self
                .tokens
                .get(at + 2)
                .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Join)))
                .unwrap_or(false),

            _ => false,
        }
    }

    /// Check if the NATURAL keyword at token `at` starts a join pattern
    /// Handles: NATURAL JOIN, NATURAL INNER/CROSS JOIN, NATURAL LEFT/RIGHT/FULL [OUTER/ASOF] JOIN
    fn lookahead_natural_join_pattern_at(&self, at: usize) -> bool {
        let next = match self.tokens.get(at + 1) {
            Some(t) => t,
            None => return false,
        };

        match &next.kind {
            // NATURAL JOIN
            TokenKind::Keyword(Keyword::Join) => true,

            // NATURAL INNER JOIN, NATURAL CROSS JOIN
            TokenKind::Keyword(Keyword::Inner | Keyword::Cross) => self
                .tokens
                .get(at + 2)
                .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Join)))
                .unwrap_or(false),

            // NATURAL LEFT/RIGHT/FULL [OUTER/ASOF] JOIN
            TokenKind::Keyword(Keyword::Left | Keyword::Right | Keyword::Full) => {
                let tok_2 = match self.tokens.get(at + 2) {
                    Some(t) => t,
                    None => return false,
                };

                match &tok_2.kind {
                    // NATURAL LEFT JOIN
                    TokenKind::Keyword(Keyword::Join) => true,

                    // NATURAL LEFT OUTER JOIN
                    TokenKind::Keyword(Keyword::Outer) => self
                        .tokens
                        .get(at + 3)
                        .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Join)))
                        .unwrap_or(false),

                    _ => false,
                }
            }

            _ => false,
        }
    }

    /// Parse LATERAL table function: LATERAL function_name(...)
    /// This is used for table functions like FLATTEN that don't use TABLE(...) wrapper
    fn parse_lateral_table_function(
        &mut self,
        start_pos: u32,
        lateral_keyword_span: Option<Span>,
    ) -> Option<Box<AstTableRef>> {
        // Parse the function call expression with error recovery
        let func_expr = self.parse_expr_with_recovery().ok()?;
        let func_end = func_expr.span().end;

        self.finish_table_function_parse(
            start_pos,
            FunctionRead::Call {
                form: AstTableFunctionForm::Call,
                call: Some(func_expr),
            },
            Span {
                start: start_pos,
                end: func_end,
            },
            lateral_keyword_span,
        )
        .ok()
        .flatten()
    }

    /// Finish parsing a table-valued function reference once the
    /// function and its span as written, `source_span`, have been
    /// read. Handles every trailing construct shared by the
    /// TVF entry points — `LATERAL fn(...)`, `TABLE(fn(...))`, a call
    /// after its name and `ROWS FROM (…)` — namely:
    ///
    /// - optional T-SQL TVF schema clause (`OPENJSON(...) WITH (...)`)
    /// - optional alias and alias-with-columns (BigQuery
    ///   `UNNEST(arr) AS u(val)`)
    /// - optional `WITH OFFSET [AS alias]` (BigQuery)
    /// - optional `SAMPLE` clause
    /// - optional `PIVOT` / `UNPIVOT` (mutually exclusive)
    /// - optional `MATCH_RECOGNIZE`
    /// - composite span calculation
    /// - `SyntaxTableRef` allocation when an alias is present
    /// - final `AstTableRef` construction with the function's tail
    ///
    /// Every entry point must funnel through here so the wrapper
    /// grammar stays in lockstep (`FROM TABLE(f()) PIVOT(...)`).
    fn finish_table_function_parse(
        &mut self,
        start_pos: u32,
        function: FunctionRead,
        source_span: Span,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        let source_end = source_span.end;
        let call = match &function {
            FunctionRead::Call { call, .. } => call.as_ref(),
            FunctionRead::RowsFrom(_) => None,
        };

        // Parse optional TVF schema clause: OPENJSON(...) WITH (colName type [path], ...)
        let tvf_schema = self.try_parse_tvf_with_clause();
        let tvf_schema_span = tvf_schema.as_ref().map(|(span, _)| *span);
        let mut table_function_columns = match tvf_schema {
            Some((_, columns)) => columns.declared(),
            None => self.columns_read_with_call(call),
        };
        // PostgreSQL `WITH ORDINALITY`.
        let with_ordinality_span = self.parse_with_ordinality();
        let mut column_definitions_span = None;

        // Parse optional alias with AS token tracking
        let (alias, as_token) = self
            .parse_simple_alias_with_as()
            .map(|(alias, as_tok)| (Some(alias), as_tok))
            .unwrap_or((None, None));

        // Optional column list after the alias: `AS u(col1, col2, …)`
        // (BigQuery `UNNEST(arr) AS u(val)`), or PostgreSQL's column
        // definition list (`AS t(a int, b text)`).
        let mut alias_columns: Option<Vec<AstIdentifier>> = None;
        let mut alias_columns_lparen: Option<TokenId> = None;
        let mut alias_columns_rparen: Option<TokenId> = None;
        let mut alias_columns_end: Option<u32> = None;
        if alias.is_some() {
            if let Some(list) = self.alias_column_list() {
                alias_columns_lparen = Some(list.lparen);
                alias_columns_rparen = Some(list.rparen);
                alias_columns_end = Some(list.end);
                alias_columns = (!list.columns.is_empty()).then_some(list.columns);
            } else if let Some((defined, span)) = self.parse_column_definition_list() {
                table_function_columns = Some(defined);
                column_definitions_span = Some(span);
            }
        }
        // PostgreSQL `f(…) AS (a int, b text)`: a column-definition list
        // after no alias.
        let mut definitions_as_span = None;
        if alias.is_none() {
            if let Some(as_tok) = self
                .peek()
                .filter(|t| matches!(t.kind, TokenKind::Keyword(Keyword::As)))
            {
                let as_at = self.idx;
                self.advance().expect_invariant("AS peeked above");
                match self.parse_column_definition_list() {
                    Some((defined, span)) => {
                        table_function_columns = Some(defined);
                        column_definitions_span = Some(span);
                        definitions_as_span = Some(as_tok.span);
                    }
                    None => self.idx = as_at,
                }
            }
        }

        // Parse optional WITH OFFSET [AS alias] (BigQuery UNNEST modifier)
        let with_offset = self.parse_with_offset_clause();

        // Parse optional CHANGES clause (Snowflake: CHANGES(INFORMATION => ...) AT(...))
        let changes = self.parse_changes_clause()?.map(Box::new);

        // Parse optional time-travel clause (Snowflake AT/BEFORE, BigQuery FOR SYSTEM_TIME AS OF).
        // Mutually exclusive with CHANGES (CHANGES carries its own AT sub-clause).
        let time_travel = if changes.is_none() {
            self.parse_time_travel_clause()?
        } else {
            None
        };

        // Parse optional SAMPLE clause
        let sample = self.parse_sample_clause()?;

        // Parse optional PIVOT or UNPIVOT clause (mutually exclusive)
        // and MATCH_RECOGNIZE — same wrapper grammar as the standard
        // table-ref path. Without these the outer parse-script
        // dispatcher sees `PIVOT` / `UNPIVOT` / `MATCH_RECOGNIZE` as
        // the start of a new statement and falls back to OpaqueContent.
        // A join's right side may leave its wrapper to the join.
        let takes_wrapper = !self.factor_leaves_wrapper;
        let pivot = match takes_wrapper {
            true => self.parse_pivot_clause()?,
            false => None,
        };
        let unpivot = match (takes_wrapper, pivot.is_none()) {
            (true, true) => self.parse_unpivot_clause()?,
            (true, false) | (false, _) => None,
        };
        let match_recognize = match takes_wrapper {
            true => self.parse_match_recognize().ok().flatten(),
            false => None,
        };

        // Calculate complete span including function, alias, columns,
        // WITH OFFSET, TVF schema, changes, time_travel, sample, pivot/unpivot, MATCH_RECOGNIZE.
        let complete_end = match_recognize
            .as_ref()
            .map(|m| m.span.end)
            .or_else(|| unpivot.as_ref().map(|u| u.span.end))
            .or_else(|| pivot.as_ref().map(|p| p.span.end))
            .or_else(|| sample.as_ref().map(|s| s.span.end))
            .or_else(|| {
                time_travel.as_deref().map(|tt| match tt {
                    crate::ast::AstTimeTravelClause::SnowflakeAtBefore(at) => at.span.end,
                    crate::ast::AstTimeTravelClause::ForSystemTime(fst) => fst.span.end,
                    crate::ast::AstTimeTravelClause::DatabricksAsOf(dbx) => dbx.span.end,
                    crate::ast::AstTimeTravelClause::AsOfTimestamp(as_of) => as_of.span.end,
                })
            })
            .or_else(|| changes.as_deref().map(|c| c.span.end))
            .or_else(|| with_offset.as_ref().map(|wo| wo.span.end))
            .or(alias_columns_end)
            .or_else(|| column_definitions_span.map(|s| s.end))
            .or_else(|| alias.as_ref().map(|a| a.span.end))
            .or_else(|| with_ordinality_span.map(|s| s.end))
            .or_else(|| tvf_schema_span.map(|s| s.end))
            .unwrap_or(source_end);
        let complete_span = Span {
            start: start_pos,
            end: complete_end,
        };

        // Create SyntaxTableRef if we have an alias
        let syntax_id = if let Some(ref alias_ident) = alias {
            let syntax_ref = crate::syntax::SyntaxTableRef {
                as_keyword: as_token,
                result_alias_as_keyword: None,
                subquery_lparen: None,
                subquery_rparen: None,
                alias_columns_lparen,
                alias_columns_rparen,
                result_alias_columns_lparen: None,
                result_alias_columns_rparen: None,
                span: alias_ident.span, // Use alias span for now
            };
            Some(self.syntax_arena.alloc_table_ref(syntax_ref))
        } else {
            None
        };

        let node_id = self.id_gen.next();
        let tail = AstTableFunctionTail {
            schema_span: tvf_schema_span,
            columns: table_function_columns,
            column_definitions_span,
            definitions_as_span,
            with_ordinality_span,
            with_offset,
        };
        let source = match function {
            FunctionRead::Call { form, call } => {
                AstTableSource::TableFunction(Box::new(AstTableFunctionSource {
                    form,
                    call,
                    span: source_span,
                    tail,
                }))
            }
            FunctionRead::RowsFrom(functions) => {
                AstTableSource::RowsFrom(Box::new(AstRowsFromSource {
                    rows_from: crate::ast::AstRowsFrom {
                        node_id: self.id_gen.next(),
                        span: source_span,
                        functions,
                    },
                    tail,
                }))
            }
        };
        let table_ref = crate::parser::sql_stmt::build_table_ref(
            node_id,
            complete_span,
            source,
            alias,
            alias_columns,
            None, // result_alias
            None, // result_alias_columns
            lateral_keyword_span,
            time_travel,
            sample.map(Box::new),
            changes,
            pivot.map(Box::new),
            unpivot.map(Box::new),
            match_recognize.map(Box::new),
            None, // table_hints
            syntax_id,
        );
        Ok(Some(Box::new(table_ref)))
    }

    /// `WITH ORDINALITY` at the current token, consumed; `None`, consuming
    /// nothing, elsewhere.
    fn parse_with_ordinality(&mut self) -> Option<Span> {
        let with = self
            .peek()
            .filter(|t| matches!(t.kind, TokenKind::Keyword(Keyword::With)))?;
        if !self.is_word(self.peek_ahead(1), "ORDINALITY") {
            return None;
        }
        self.advance();
        let ordinality = self.advance()?;
        Some(Span {
            start: with.span.start,
            end: ordinality.span.end,
        })
    }

    /// `ROWS FROM ( f(…) [AS ( name type [, …] )] [, …] )` at the current
    /// token, then what follows any table function: `WITH ORDINALITY`, an
    /// alias and its column list.
    fn parse_rows_from(
        &mut self,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        use crate::lexer::Punctuation;
        let rows = self.advance().expect_invariant("ROWS confirmed by peek");
        self.advance(); // FROM
        self.advance(); // (
        let mut functions = Vec::new();
        loop {
            let call = self.parse_expr()?;
            let declares = self
                .peek()
                .is_some_and(|t| t.kind == TokenKind::Keyword(Keyword::As))
                && self
                    .peek_ahead(1)
                    .is_some_and(|t| t.kind == TokenKind::Punctuation(Punctuation::LParen));
            let columns = match declares {
                true => {
                    self.advance(); // AS
                    self.parse_column_definition_list()
                        .map(|(columns, _)| columns)
                }
                false => None,
            };
            functions.push(crate::ast::AstRowsFromFunction {
                call: Box::new(call),
                columns,
            });
            if !self.take_comma() {
                break;
            }
        }
        let close = self
            .peek()
            .ok_or_eof(self.current_span(), vec![")".to_string()])?;
        if close.kind != TokenKind::Punctuation(Punctuation::RParen) {
            return Err(ParseError::unexpected_token(
                close.span,
                vec![")".to_string()],
                close.lexeme(self.source).to_string(),
            ));
        }
        self.advance();
        let span = Span {
            start: lateral_keyword_span.map_or(rows.span.start, |lateral| lateral.start),
            end: close.span.end,
        };
        self.finish_table_function_parse(
            span.start,
            FunctionRead::RowsFrom(functions),
            Span {
                start: rows.span.start,
                end: close.span.end,
            },
            lateral_keyword_span,
        )
    }

    /// A column-definition list `( name type [, …] )` from the `(` at the
    /// current token through its `)`: the columns a table function yields,
    /// each with its type, and the list's span. `None`, consuming nothing,
    /// where that is not written.
    fn parse_column_definition_list(
        &mut self,
    ) -> Option<(Vec<crate::ast::AstTableFunctionColumn>, Span)> {
        let (from, errors) = (self.idx, self.recovery_errors.len());
        let read = self.read_column_definition_list();
        if read.is_none() {
            self.idx = from;
            self.recovery_errors.truncate(errors);
        }
        read
    }

    fn read_column_definition_list(
        &mut self,
    ) -> Option<(Vec<crate::ast::AstTableFunctionColumn>, Span)> {
        let open = self.peek().filter(|t| {
            matches!(
                t.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            )
        })?;
        self.advance();
        let mut columns = Vec::new();
        loop {
            let name = self.peek().filter(|t| self.can_be_identifier_token(t))?;
            self.advance();
            let data_type = self.parse_data_type()?.ok()?;
            let end = self.tokens.get(self.idx.checked_sub(1)?)?.span.end;
            columns.push(crate::ast::AstTableFunctionColumn {
                name: AstIdentifier {
                    node_id: self.id_gen.next(),
                    span: name.span,
                    kind: crate::ast::AstIdentifierKind::of(&name.kind),
                    templated: None,
                },
                kind: crate::ast::AstTableFunctionColumnKind::Value {
                    data_type,
                    path: None,
                },
                span: Span {
                    start: name.span.start,
                    end,
                },
            });
            let next = self.advance()?;
            match next.kind {
                TokenKind::Punctuation(crate::lexer::Punctuation::Comma) => {}
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                    let span = Span {
                        start: open.span.start,
                        end: next.span.end,
                    };
                    return Some((columns, span));
                }
                _ => return None,
            }
        }
    }

    /// Parse simple alias with AS token tracking: [AS] identifier
    /// Returns (alias, as_token) where as_token is Some(TokenId) if AS keyword was present
    /// Used by table functions and TABLE(...) syntax
    fn parse_simple_alias_with_as(&mut self) -> Option<(AstIdentifier, Option<TokenId>)> {
        if let Some(next_tok) = self.peek() {
            match &next_tok.kind {
                TokenKind::Keyword(Keyword::As) => {
                    if self.can_be_label(self.idx + 1, LabelPosition::TableAlias { after_as: true })
                    {
                        let as_token_id = self.current_token_id();
                        self.advance()?; // consume AS
                        let alias_tok = self.advance()?;
                        return Some((
                            AstIdentifier {
                                node_id: self.id_gen.next(),
                                span: alias_tok.span,
                                kind: crate::ast::AstIdentifierKind::Name,
                                templated: None,
                            },
                            Some(as_token_id),
                        ));
                    }
                }
                // A word written as a keyword aliases the call where it
                // aliases a table (`UNNEST(x) stage`): `can_be_label` keeps
                // out the words that start a clause.
                TokenKind::Identifier { .. } | TokenKind::Keyword(_) => {
                    if !self.can_be_label(self.idx, LabelPosition::TableAlias { after_as: false }) {
                        return None;
                    }
                    let alias_tok = self.advance()?;
                    return Some((
                        AstIdentifier {
                            node_id: self.id_gen.next(),
                            span: alias_tok.span,
                            kind: crate::ast::AstIdentifierKind::Name,
                            templated: None,
                        },
                        None, // No AS keyword
                    ));
                }
                _ => {}
            }
        }
        None
    }

    /// Parse optional TVF schema clause: `WITH (colName type [path] [AS JSON], ...)`.
    /// Used by OPENJSON, OPENXML, OPENROWSET and similar T-SQL table-valued functions.
    /// Returns the span covering `WITH (...)` and its columns if found, None otherwise.
    fn try_parse_tvf_with_clause(&mut self) -> Option<(Span, ColumnList)> {
        // Must see WITH followed by ( (not WITH OFFSET, not WITH identifier)
        let tok = self.peek()?;
        if !matches!(tok.kind, TokenKind::Keyword(Keyword::With)) {
            return None;
        }
        let next = self.peek_ahead(1)?;
        if !matches!(
            next.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
        ) {
            return None;
        }
        let start = self.advance()?.span.start;
        let columns = self.read_column_list()?;
        let end = self.consumed_end()?;
        Some((Span { start, end }, columns))
    }

    /// The columns the call `call` declares in a clause read with it: a
    /// `WITH (…)` schema an expression read after it
    /// (`AstExpr::TvfWithSchema`), else a `COLUMNS (…)` argument.
    fn columns_read_with_call(
        &mut self,
        call: Option<&AstExpr>,
    ) -> Option<Vec<crate::ast::AstTableFunctionColumn>> {
        let call = call?;
        if let AstExpr::TvfWithSchema {
            with_schema_span, ..
        } = call
        {
            return self.declared_columns.remove(with_schema_span);
        }
        let AstExpr::FunctionCall { args, .. } = call else {
            return None;
        };
        args.iter().find_map(|arg| match arg.as_ref() {
            crate::ast::AstFunctionArg::Unparsed { span } => self.declared_columns.remove(span),
            crate::ast::AstFunctionArg::Positional(_)
            | crate::ast::AstFunctionArg::Named { .. }
            | crate::ast::AstFunctionArg::Lambda { .. }
            | crate::ast::AstFunctionArg::AliasedArg { .. }
            | crate::ast::AstFunctionArg::BulkArg { .. }
            | crate::ast::AstFunctionArg::Table { .. }
            | crate::ast::AstFunctionArg::DataType { .. }
            | crate::ast::AstFunctionArg::NonValue { .. }
            | crate::ast::AstFunctionArg::Introduced { .. } => None,
        })
    }

    /// Where the last token read ends.
    pub(crate) fn consumed_end(&self) -> Option<u32> {
        self.idx
            .checked_sub(1)
            .and_then(|last| self.tokens.get(last))
            .map(|last| last.span.end)
    }

    /// Whether the token `tok` is the word `word`, keyword or name.
    pub(crate) fn is_word(&self, tok: Option<&Token>, word: &str) -> bool {
        tok.is_some_and(|t| {
            matches!(t.kind, TokenKind::Keyword(_) | TokenKind::Identifier { .. })
                && t.lexeme(self.source).eq_ignore_ascii_case(word)
        })
    }

    /// A declared-column list `( column [, …] )`, read once from its `(`,
    /// the current token, through its `)`: each column `name FOR
    /// ORDINALITY`, `name type [FORMAT JSON | EXISTS] [PATH] [path] [AS
    /// JSON] [on empty / error]`, or `NESTED [PATH] path [AS name] COLUMNS (
    /// … )`, whose columns are listed in its place. From a column written
    /// otherwise on, the list is passed over to its `)` and is
    /// [`ColumnList::Unread`]. `None` where the input ends first.
    pub(crate) fn read_column_list(&mut self) -> Option<ColumnList> {
        use crate::lexer::Punctuation;
        if !matches!(
            self.advance()?.kind,
            TokenKind::Punctuation(Punctuation::LParen)
        ) {
            return None;
        }
        let mut columns = Vec::new();
        loop {
            if !self.read_declared_column(&mut columns)? {
                return self.pass_column_list_rest();
            }
            let separator = self.peek()?;
            if matches!(separator.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                self.advance();
                return Some(ColumnList::Declared(columns));
            }
            if !matches!(separator.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                return self.pass_column_list_rest();
            }
            self.advance();
        }
    }

    /// The rest of a column list read up to the current token, inside it,
    /// passed over through its `)`.
    fn pass_column_list_rest(&mut self) -> Option<ColumnList> {
        use crate::lexer::Punctuation;
        let mut depth = 1usize;
        loop {
            let tok = self.advance()?;
            if matches!(tok.kind, TokenKind::Eof) {
                return None;
            }
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
            } else if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                depth -= 1;
                if depth == 0 {
                    return Some(ColumnList::Unread);
                }
            }
        }
    }

    /// One column definition of a declared-column list at the current
    /// token, read into `into` (a nested list's columns, each): `false`,
    /// stopped at a token of the definition, where it is written in a
    /// grammar not read; `None` where the input ends first.
    fn read_declared_column(
        &mut self,
        into: &mut Vec<crate::ast::AstTableFunctionColumn>,
    ) -> Option<bool> {
        use crate::ast::AstTableFunctionColumnKind as Kind;
        use crate::lexer::Punctuation;
        let first = self.peek()?;
        if self.is_word(Some(first), "NESTED") {
            self.advance();
            if self.is_word(self.peek(), "PATH") {
                self.advance();
            }
            if !self.peek()?.kind.is_string_literal() {
                return Some(false);
            }
            self.advance();
            if matches!(self.peek()?.kind, TokenKind::Keyword(Keyword::As)) {
                if !self
                    .peek_ahead(1)
                    .is_some_and(|name| self.can_be_identifier_token(name))
                {
                    return Some(false);
                }
                self.advance();
                self.advance();
            }
            if !self.is_word(self.peek(), "COLUMNS")
                || !self
                    .peek_ahead(1)
                    .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
            {
                return Some(false);
            }
            self.advance();
            return match self.read_column_list()? {
                ColumnList::Declared(nested) => {
                    into.extend(nested);
                    Some(true)
                }
                ColumnList::Unread => Some(false),
            };
        }
        if !self.can_be_identifier_token(first) {
            return Some(false);
        }
        let name_span = self.advance()?.span;
        let name = crate::ast::AstIdentifier {
            node_id: self.id_gen.next(),
            span: name_span,
            kind: crate::ast::AstIdentifierKind::Name,
            templated: None,
        };
        let mut end;
        let kind = if matches!(self.peek()?.kind, TokenKind::Keyword(Keyword::For))
            && self.is_word(self.peek_ahead(1), "ORDINALITY")
        {
            self.advance();
            end = self.advance()?.span.end;
            Kind::Ordinality
        } else {
            let type_from = self.idx;
            let Some(Ok(data_type)) = self.parse_data_type() else {
                self.idx = type_from;
                return Some(false);
            };
            end = self.consumed_end()?;
            let mut json = false;
            let mut exists = false;
            if self.is_word(self.peek(), "FORMAT") && self.is_word(self.peek_ahead(1), "JSON") {
                self.advance();
                end = self.advance()?.span.end;
                json = true;
            } else if matches!(self.peek()?.kind, TokenKind::Keyword(Keyword::Exists)) {
                end = self.advance()?.span.end;
                exists = true;
            }
            if self.is_word(self.peek(), "PATH") {
                end = self.advance()?.span.end;
            }
            let mut path = None;
            if self.peek()?.kind.is_string_literal() {
                let written = self.advance()?.span;
                end = written.end;
                path = Some(written);
            }
            if !json
                && !exists
                && matches!(self.peek()?.kind, TokenKind::Keyword(Keyword::As))
                && self.is_word(self.peek_ahead(1), "JSON")
            {
                self.advance();
                end = self.advance()?.span.end;
                json = true;
            }
            if exists {
                Kind::Exists { data_type, path }
            } else if json {
                Kind::Json { data_type, path }
            } else {
                Kind::Value { data_type, path }
            }
        };
        // What follows (`NULL ON EMPTY`, `ERROR ON ERROR`, `WITH WRAPPER`):
        // part of the definition, up to its `,` or the list's `)`.
        let mut depth = 0usize;
        while let Some(tok) = self.peek() {
            let closes = matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen));
            if depth == 0
                && (closes || matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)))
            {
                break;
            }
            if matches!(tok.kind, TokenKind::Eof) {
                return None;
            }
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
            } else if closes {
                depth -= 1;
            }
            end = tok.span.end;
            self.advance();
        }
        into.push(crate::ast::AstTableFunctionColumn {
            name,
            kind,
            span: Span {
                start: name_span.start,
                end,
            },
        });
        Some(true)
    }
    /// Parse optional WITH OFFSET [AS alias] clause (BigQuery UNNEST modifier).
    /// Returns Some(AstWithOffset) if WITH OFFSET is found, None otherwise.
    fn parse_with_offset_clause(&mut self) -> Option<crate::ast::AstWithOffset> {
        // Check for WITH followed by OFFSET
        let tok = self.peek()?;
        if !matches!(tok.kind, TokenKind::Keyword(Keyword::With)) {
            return None;
        }
        // Peek ahead to confirm the next token is OFFSET
        let next = self.peek_ahead(1)?;
        if !matches!(next.kind, TokenKind::Keyword(Keyword::Offset)) {
            return None;
        }

        // Consume WITH
        let with_tok = self.advance()?;
        let start = with_tok.span.start;
        let with_span = with_tok.span;

        // Consume OFFSET
        let offset_tok = self.advance()?;
        let offset_span = offset_tok.span;
        let mut end = offset_tok.span.end;

        // Parse optional alias: [AS] identifier
        let (alias, as_span) =
            if let Some((alias_ident, as_token_id)) = self.parse_simple_alias_with_as() {
                end = alias_ident.span.end;
                let as_sp = as_token_id.map(|tid| self.tokens[tid.0 as usize].span);
                (Some(alias_ident), as_sp)
            } else {
                (None, None)
            };

        Some(crate::ast::AstWithOffset {
            span: Span { start, end },
            with_span,
            offset_span,
            as_span,
            alias,
        })
    }

    pub(crate) fn parse_table_factor(
        &mut self,
        select_span: Span,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        self.parse_table_factor_for(select_span, crate::dialect::WrapperTarget::Table)
    }

    /// A join's right side: a wrapper written after it applies to what the
    /// dialect says ([`crate::dialect::Dialect::wrapper_after_right_table`]).
    fn parse_join_right_factor(
        &mut self,
        select_span: Span,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        let wrapper = self.dialect.wrapper_after_right_table();
        self.parse_table_factor_for(select_span, wrapper)
    }

    /// A table factor whose written-after wrapper applies to `wrapper`; a
    /// table read inside it reads its own.
    fn parse_table_factor_for(
        &mut self,
        select_span: Span,
        wrapper: crate::dialect::WrapperTarget,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        // Guard against excessive recursion (prevents stack overflow)
        let _depth = self.track_depth("table reference")?;

        let leaves = match wrapper {
            crate::dialect::WrapperTarget::Table => false,
            crate::dialect::WrapperTarget::Join => true,
        };
        let around = std::mem::replace(&mut self.factor_leaves_wrapper, leaves);

        // Check for optional ONLY keyword (PostgreSQL: exclude child tables in inheritance)
        // We check it here so we can set it on whatever table ref is returned.
        let only_span: Option<Span> = self
            .peek()
            .filter(|tok| matches!(tok.kind, TokenKind::Keyword(Keyword::Only)))
            .map(|_| {
                let tok = self.advance().expect_invariant("ONLY confirmed by peek"); // consume ONLY
                tok.span
            });

        let result = self.parse_table_factor_impl(select_span);
        self.factor_leaves_wrapper = around;

        let mut result = result?;

        // Apply ONLY span to the returned table ref
        if let Some(ospan) = only_span {
            if let Some(ref mut tref) = result {
                tref.only_span = Some(ospan);
            }
        }

        Ok(result)
    }

    /// True when the parser is at an ODBC outer-join escape opener: `{`
    /// followed by the unquoted `oj` introducer.
    fn is_odbc_oj_at(&self) -> bool {
        let Some(next) = self.peek_ahead(1) else {
            return false;
        };
        matches!(
            next.kind,
            TokenKind::Identifier {
                kind: crate::lexer::IdentifierKind::Unquoted,
                ..
            }
        ) && next.lexeme(self.source).eq_ignore_ascii_case("oj")
    }

    /// Parse the body of an ODBC `{oj …}` escape after `{` and `oj` are
    /// consumed: a table factor plus its join chain, closed by `}`. Mirrors
    /// the parenthesised joined-table path with braces as the delimiters.
    fn parse_odbc_oj_body(
        &mut self,
        lcurly_span: Span,
        oj_span: Span,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        let inner_factor = self.parse_table_factor(lcurly_span)?;
        let Some(inner) = inner_factor else {
            return Err(ParseError::new(
                lcurly_span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected a table reference inside ODBC {oj ...} escape".to_string(),
                },
            ));
        };
        let inner = self.parse_wrapped_join_chain(inner)?;
        let rcurly_span = self.expect_odbc_rcurly()?;
        let delimiters = crate::ast::AstJoinedDelimiters::OdbcEscape {
            braces: AstParens {
                lparen: lcurly_span,
                rparen: rcurly_span,
            },
            oj: oj_span,
        };
        self.joined_table_ref(inner, delimiters, None).map(Some)
    }

    /// `base`, a table factor, with the joins written after it: where a
    /// `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` follows its joins, the
    /// reference that reads it with its joins as one source, which the
    /// wrapper applies to, with the joins written after the wrapper; again
    /// while another follows.
    pub(crate) fn parse_wrapped_join_chain(
        &mut self,
        mut base: Box<AstTableRef>,
    ) -> ParseResult<Box<AstTableRef>> {
        self.parse_join_chain(&mut base)?;
        while !base.joins.is_empty() && self.at_table_wrapper() {
            base = self.joined_table_ref(base, crate::ast::AstJoinedDelimiters::Unwritten, None)?;
            self.parse_join_chain(&mut base)?;
        }
        Ok(base)
    }

    /// Whether a `PIVOT`, `UNPIVOT` or `MATCH_RECOGNIZE` clause starts at
    /// the current token.
    fn at_table_wrapper(&self) -> bool {
        let Some(tok) = self.peek() else {
            return false;
        };
        let opens = |at: usize| {
            self.peek_ahead(at).is_some_and(|t| {
                matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                )
            })
        };
        if matches!(tok.kind, TokenKind::Keyword(Keyword::MatchRecognize)) {
            return true;
        }
        let word = tok.lexeme(self.source);
        if word.eq_ignore_ascii_case("PIVOT") {
            return opens(1);
        }
        word.eq_ignore_ascii_case("UNPIVOT")
            && (opens(1)
                || self.peek_ahead(1).is_some_and(|t| {
                    let next = t.lexeme(self.source);
                    next.eq_ignore_ascii_case("INCLUDE") || next.eq_ignore_ascii_case("EXCLUDE")
                }))
    }

    /// The reference whose source is `table` read with its joins as one
    /// source, delimited by `delimiters`, with what is written after it: for
    /// a group in delimiters, a sample clause and an alias with its column
    /// list where the group takes them; then a `PIVOT` or `UNPIVOT` and a
    /// `MATCH_RECOGNIZE`, unless the group is a join's right side that
    /// leaves them to the join, with the wrapper's result alias.
    /// `lateral_keyword_span` is a `LATERAL` written before the group.
    fn joined_table_ref(
        &mut self,
        table: Box<AstTableRef>,
        delimiters: crate::ast::AstJoinedDelimiters,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Box<AstTableRef>> {
        let delimited = match delimiters {
            crate::ast::AstJoinedDelimiters::Parens(_)
            | crate::ast::AstJoinedDelimiters::OdbcEscape { .. } => true,
            crate::ast::AstJoinedDelimiters::Unwritten => false,
        };
        // A group that is one table is that table: a sample or an alias
        // written after it is the table's, where it has none of its own. A
        // group of several tables takes an alias, which names the group.
        let one_table = table.joins.is_empty();
        let takes_sample = delimited && one_table && table.sample.is_none();
        let takes_alias =
            delimited && !(one_table && (table.alias.is_some() || table.alias_columns.is_some()));
        let joined = crate::ast::AstJoinedSource { table, delimiters };
        let group_span = joined.span();
        let sample = match takes_sample {
            true => self.parse_sample_clause()?.map(Box::new),
            false => None,
        };
        let (alias, as_token, alias_columns, alias_columns_lparen, alias_columns_rparen) =
            match takes_alias {
                true => self.parse_derived_table_alias(),
                false => (None, None, None, None, None),
            };
        // A chain's wrapper is what this reference is read for.
        let takes_wrapper = !delimited || !self.factor_leaves_wrapper;
        let pivot = match takes_wrapper {
            true => self.parse_pivot_clause()?.map(Box::new),
            false => None,
        };
        let unpivot = match (takes_wrapper, pivot.is_none()) {
            (true, true) => self.parse_unpivot_clause()?.map(Box::new),
            (true, false) | (false, _) => None,
        };
        let match_recognize = match takes_wrapper {
            true => self.parse_match_recognize()?.map(Box::new),
            false => None,
        };
        let wrapped = pivot.is_some() || unpivot.is_some() || match_recognize.is_some();
        let (
            result_alias,
            result_as_token,
            result_alias_columns,
            result_alias_columns_lparen,
            result_alias_columns_rparen,
        ) = match wrapped {
            true => self.parse_optional_second_alias_with_columns(),
            false => (None, None, None, None, None),
        };
        let start = lateral_keyword_span.map_or(group_span.start, |lateral| lateral.start);
        let span = crate::parser::sql_stmt::calculate_table_ref_span(
            Span {
                start,
                end: group_span.end,
            },
            &alias,
            &alias_columns,
            &None,
            &sample,
            &None,
            &pivot,
            &unpivot,
            &match_recognize,
            &None,
        );
        let syntax_id = Some(
            self.syntax_arena
                .alloc_table_ref(crate::syntax::SyntaxTableRef {
                    as_keyword: as_token,
                    result_alias_as_keyword: result_as_token,
                    subquery_lparen: None,
                    subquery_rparen: None,
                    alias_columns_lparen,
                    alias_columns_rparen,
                    result_alias_columns_lparen,
                    result_alias_columns_rparen,
                    span,
                }),
        );
        Ok(Box::new(crate::parser::sql_stmt::build_table_ref(
            self.id_gen.next(),
            span,
            AstTableSource::Joined(Box::new(joined)),
            alias,
            alias_columns,
            result_alias,
            result_alias_columns,
            lateral_keyword_span,
            None, // time_travel
            sample,
            None, // changes
            pivot,
            unpivot,
            match_recognize,
            None, // table_hints
            syntax_id,
        )))
    }

    /// The table whose name the keyword `TABLE`, written without a call,
    /// begins (`FROM table`), read at the current token, with its alias,
    /// time travel and sample.
    fn parse_table_word_factor(
        &mut self,
        lateral_keyword_span: Option<Span>,
    ) -> Option<Box<AstTableRef>> {
        let name = self.parse_object_ref_with_argument(NamePosition::TableWord)?;

        // Parse optional alias
        let (alias, _as_token) = if let Some((ident, tok)) = self.parse_simple_alias_with_as() {
            (Some(ident), tok)
        } else {
            (None, None)
        };

        // Parse optional time travel (dialect-gated: Snowflake AT/BEFORE or BigQuery FOR SYSTEM_TIME AS OF)
        let time_travel = self.parse_time_travel_clause().ok().flatten();

        // Parse optional sample
        let sample = self.parse_sample_clause().ok().flatten();

        // Build the table ref
        Some(Box::new(crate::parser::sql_stmt::build_table_ref(
            self.id_gen.next(),
            name.span,
            AstTableSource::Named(Box::new(name)),
            alias,
            None, // alias_columns
            None, // result_alias
            None, // result_alias_columns
            lateral_keyword_span,
            time_travel,
            sample.map(Box::new),
            None, // changes
            None, // pivot
            None, // unpivot
            None, // match_recognize
            None, // table_hints
            None, // syntax_id
        )))
    }

    fn parse_table_factor_impl(
        &mut self,
        select_span: Span,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        // Check for optional LATERAL keyword
        let mut lateral_start = None;
        let lateral_keyword_span = self
            .peek()
            .filter(|tok| matches!(tok.kind, TokenKind::Keyword(Keyword::Lateral)))
            .map(|tok| {
                lateral_start = Some(tok.span.start);
                self.advance()
                    .expect_invariant("LATERAL keyword should be available after peek")
                    .span
            });
        let lateral = lateral_keyword_span.is_some();

        // Databricks/Spark: LATERAL VIEW [OUTER] explode(...)
        if lateral {
            if let Some(tok) = self.peek() {
                if matches!(tok.kind, TokenKind::Keyword(Keyword::View)) {
                    return self.parse_lateral_view_factor(lateral_start.unwrap_or(tok.span.start));
                }
            }
        }

        // Note: ONLY keyword is parsed in parse_table_factor() wrapper and applied after return

        // T-SQL `::fn_name(…)`: the older spelling of a system table function.
        if self.dialect.static_method_calls() {
            if let Some(colons) = self.peek().filter(|t| {
                matches!(
                    t.kind,
                    TokenKind::Operator(crate::lexer::Operator::ColonColon)
                )
            }) {
                let colons = colons.span;
                self.advance().expect_invariant("`::` peeked above");
                return self.finish_double_colon_table_function(colons, lateral_keyword_span);
            }
        }

        // Special case: LATERAL function_name(...) where function is not wrapped in TABLE()
        // Example: LATERAL FLATTEN(...) vs LATERAL TABLE(FLATTEN(...))
        if lateral {
            // Peek at next two tokens to detect function call pattern
            let first = self.peek();
            let second = first.and_then(|_| self.peek_ahead(1));

            // Pattern: (identifier | keyword but not TABLE) followed by '('
            if let (Some(tok), Some(next)) = (first, second) {
                // Check if it's TABLE keyword - if so, fall through to TABLE(...) handling below
                let is_table_keyword = matches!(tok.kind, TokenKind::Keyword(Keyword::Table));

                if !is_table_keyword {
                    let is_callable = self.can_be_identifier_token(tok);
                    let has_lparen = matches!(
                        next.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    );

                    if is_callable && has_lparen {
                        let start_pos = tok.span.start;
                        return Ok(
                            self.parse_lateral_table_function(start_pos, lateral_keyword_span)
                        );
                    }
                }
            }
        }

        // Check for Jinja control block at start of table reference
        // Example: FROM {% if prod %}production{% else %}development{% endif %}.orders
        let peek_kind = self.peek_jinja_block_kind();
        if let Some(kind) = peek_kind {
            if matches!(
                kind,
                crate::ast::JinjaBlockKind::If | crate::ast::JinjaBlockKind::For
            ) {
                // Parse table name as Jinja conditional expression wrapped in an AstObjectRef
                let result = self.parse_jinja_wrapped_table_reference(select_span, lateral)?;
                return Ok(result.map(Box::new));
            }
        }

        // A name a template writes some part of: `t_{{ s }}`, `{{ ref('m') }}`.
        if let Some(name) = self.parse_templated_object_ref() {
            return self.finish_named_table_factor(name, lateral_keyword_span);
        }

        let tok = match self.peek() {
            Some(t) => t,
            None => return Ok(None),
        };
        // PostgreSQL `ROWS FROM (…)`.
        if tok.kind == TokenKind::Keyword(Keyword::Rows)
            && self
                .peek_ahead(1)
                .is_some_and(|t| t.kind == TokenKind::Keyword(Keyword::From))
            && self.peek_ahead(2).is_some_and(|t| {
                t.kind == TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            })
        {
            return self.parse_rows_from(lateral_keyword_span);
        }
        match &tok.kind {
            // ODBC outer-join escape: `{oj t1 LEFT OUTER JOIN t2 ON …}` — the
            // standard parenthesised joined-table with braces + introducer.
            // Parsed permissively (any join chain), read as a joined source
            // its braces delimit.
            TokenKind::Punctuation(crate::lexer::Punctuation::LCurly) if self.is_odbc_oj_at() => {
                let lcurly_tok = self.advance().expect_invariant("LCurly confirmed by peek");
                let lcurly_span = lcurly_tok.span;
                let oj_tok = self
                    .advance()
                    .expect_invariant("oj introducer confirmed by guard");
                let oj_span = oj_tok.span;
                self.odbc_depth += 1;
                let result = self.parse_odbc_oj_body(lcurly_span, oj_span);
                self.odbc_depth -= 1;
                result
            }
            // TABLE(function_call) for UDTFs
            TokenKind::Keyword(Keyword::Table) => {
                // Check if TABLE is followed by '(' - if so, it's a table function
                // If not, treat it as a regular table name (fall through to identifier case)
                let next = self.peek_ahead(1);
                let has_lparen = next.is_some_and(|t| {
                    matches!(
                        t.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    )
                });

                if !has_lparen {
                    // `TABLE` without `(` begins the table's name.
                    return Ok(self.parse_table_word_factor(lateral_keyword_span));
                }

                // TABLE(...) - parse as table function
                let table_tok = self.advance().expect_invariant("just peeked TABLE");
                let start_span = table_tok.span.start;

                // Expect '('
                let lp = self
                    .peek()
                    .ok_or_eof(self.current_span(), vec!["(".to_string()])?;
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
                // The call closes before its statement or batch ends.
                let open = self.idx;
                self.closing_paren_or_err(open)?;
                self.idx = open + 1;

                // Save the position to try parsing as expression
                let saved_idx = self.idx;

                // Try to parse as a function call expression
                let func_expr = self.parse_expr().ok();

                // Check if we successfully parsed and reached the closing paren
                let parsed_ok = if let Some(ref _expr) = func_expr {
                    if let Some(rp) = self.peek() {
                        matches!(
                            rp.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                        )
                    } else {
                        false
                    }
                } else {
                    false
                };

                // If parsing failed, restore position and fall back to span collection
                let (end_span, func_expr_opt) = if parsed_ok {
                    let rp_tok = self.advance().expect_invariant("just checked RParen");
                    (rp_tok.span.end, func_expr)
                } else {
                    // Restore position and collect as span
                    self.idx = saved_idx;
                    let mut depth: usize = 1;
                    let mut end = start_span;
                    while let Some(t) = self.advance() {
                        match t.kind {
                            TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => depth += 1,
                            TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                                depth -= 1;
                                end = t.span.end;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    (end, None)
                };

                // `TABLE(…)` over a string, a variable or a parameter marker
                // names a table, as `IDENTIFIER(…)` does (Snowflake: "a
                // synonym for IDENTIFIER(...)" in a FROM clause).
                if let Some(argument) = func_expr_opt.as_ref().filter(|call| {
                    matches!(
                        call,
                        AstExpr::Literal {
                            literal: crate::ast::AstLiteral::String { .. },
                            ..
                        } | AstExpr::SessionVarRef { .. }
                            | AstExpr::ScriptingVarRef { .. }
                            | AstExpr::Placeholder { .. }
                    )
                }) {
                    let span = Span {
                        start: start_span,
                        end: end_span,
                    };
                    let name = AstObjectRef {
                        node_id: self.id_gen.next(),
                        span,
                        parts: None,
                        identifier: Some(Box::new(crate::ast::AstIdentifierName {
                            parts: vec![crate::ast::AstWrittenPart::Identifier {
                                span,
                                argument: Some(argument.clone()),
                            }],
                        })),
                        name_kind: crate::ast::AstTableNameKind::Catalog,
                    };
                    return self.finish_table_ref(
                        AstTableSource::Named(Box::new(name)),
                        lateral_keyword_span,
                    );
                }
                // Delegate trailing-construct parsing (alias, alias
                // columns, TVF schema, WITH OFFSET, SAMPLE, PIVOT,
                // UNPIVOT, MATCH_RECOGNIZE, span calculation, AST
                // build) to the shared helper used by the LATERAL
                // form, so the entry points read the same grammar.
                self.finish_table_function_parse(
                    start_span,
                    FunctionRead::Call {
                        form: AstTableFunctionForm::Table,
                        call: func_expr_opt,
                    },
                    Span {
                        start: start_span,
                        end: end_span,
                    },
                    lateral_keyword_span,
                )
            }
            // VALUES clause directly in FROM (Snowflake allows: FROM VALUES (...) AS t (cols))
            TokenKind::Keyword(Keyword::Values) => {
                let start_span = tok.span.start;

                // Parse the VALUES clause
                let values = self
                    .parse_values()
                    .ok_or_eof(self.current_span(), vec!["VALUES clause".to_string()])?;
                let end_span = values.span.end;

                // Parse optional alias with column list: AS t (col1, col2)
                let values_alias = self.parse_values_alias_with_columns();
                let alias = values_alias.alias;
                let as_token = values_alias.as_token;
                let alias_columns = values_alias.columns;
                let alias_columns_lparen_id = values_alias.lparen_id;
                let alias_columns_rparen_id = values_alias.rparen_id;

                // The span ends with the alias, its column list's `)` included
                let name_span = Span {
                    start: start_span,
                    end: match alias.is_some() {
                        true => self.last_consumed_span().map_or(end_span, |last| last.end),
                        false => end_span,
                    },
                };

                // Create SyntaxTableRef for VALUES with alias tracking
                let syntax_id = if alias.is_some() || alias_columns.is_some() {
                    let syntax_ref = crate::syntax::SyntaxTableRef {
                        as_keyword: as_token,
                        result_alias_as_keyword: None,
                        subquery_lparen: None,
                        subquery_rparen: None,
                        alias_columns_lparen: alias_columns_lparen_id,
                        alias_columns_rparen: alias_columns_rparen_id,
                        result_alias_columns_lparen: None,
                        result_alias_columns_rparen: None,
                        span: name_span,
                    };
                    Some(self.syntax_arena.alloc_table_ref(syntax_ref))
                } else {
                    None
                };

                let source = AstTableSource::Values(Box::new(AstValuesSource {
                    values,
                    parens: None,
                }));
                Ok(Some(Box::new(crate::parser::sql_stmt::build_table_ref(
                    self.id_gen.next(),
                    name_span,
                    source,
                    alias,
                    alias_columns,
                    None,                 // result_alias
                    None,                 // result_alias_columns
                    lateral_keyword_span, // lateral keyword span
                    None,                 // time_travel
                    None,                 // sample
                    None,                 // changes
                    None,                 // pivot
                    None,                 // unpivot
                    None,                 // match_recognize
                    None,                 // table_hints
                    syntax_id,            // syntax_id
                ))))
            }
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                self.parse_table_factor_lparen(lateral_keyword_span)
            }
            // Accept both identifiers and keywords as table names (context-sensitive parsing)
            _ if self.can_be_identifier_token(tok) => {
                self.parse_table_factor_identifier(lateral_keyword_span)
            }
            // Snowflake stage references: @[namespace.]stage_name[/path]
            // Followed by optional ( FILE_FORMAT => ..., PATTERN => ... )
            TokenKind::Unknown => {
                let tok = self
                    .peek()
                    .ok_or_eof(self.current_span(), vec!["@".to_string()])?;
                if tok.lexeme(self.source) != "@" {
                    return Ok(None);
                }

                let at_idx = self.idx;
                let at_tok = self.advance().expect_invariant("just peeked @"); // consume '@'
                let start_span = at_tok.span.start;

                // The stage's name, before its path.
                let stage_name = self.stage_name_at(at_idx).map(|(next, name)| {
                    self.idx = next;
                    name
                });
                let (stage_name, name_end) = match stage_name {
                    Some(name) => {
                        let end = name.span.end;
                        (name, end)
                    }
                    None => {
                        let first_part = self
                            .peek()
                            .ok_or_eof(self.current_span(), vec!["identifier".to_string()])?;
                        return Err(ParseError::unexpected_token(
                            first_part.span,
                            vec!["identifier".to_string()],
                            Parser::token_description(first_part, self.source),
                        ));
                    }
                };
                let mut end_span = name_end;

                // Parse optional path segments: /path/to/files/
                // Note: In Snowflake, slashes can appear after stage name
                // We'll just consume tokens until we hit something that's not a valid path character.
                // A path is written without a gap: the first token set apart
                // from it ends it, so an alias after the path is not part of it.
                while let Some(next_tok) = self.peek() {
                    if next_tok.span.start != end_span {
                        break;
                    }
                    match &next_tok.kind {
                        TokenKind::Operator(crate::lexer::Operator::Slash) => {
                            let slash = self.advance().expect_invariant("just peeked slash");
                            end_span = slash.span.end;
                        }
                        TokenKind::Punctuation(crate::lexer::Punctuation::Dot) => {
                            // Allow dots inside stage paths (e.g. file.csv)
                            let dot = self.advance().expect_invariant("just peeked dot");
                            end_span = dot.span.end;

                            // Common case: extension token after dot
                            if let Some(after_dot) = self.peek() {
                                if after_dot.span.start == end_span
                                    && self.can_be_identifier_after_dot_token(after_dot)
                                {
                                    let part =
                                        self.advance().expect_invariant("just peeked extension");
                                    end_span = part.span.end;
                                }
                            }
                        }
                        _ if self.can_be_identifier_token(next_tok) => {
                            let path_part =
                                self.advance().expect_invariant("just peeked path part");
                            end_span = path_part.span.end;
                        }
                        _ => break,
                    }
                }

                let name = AstObjectRef {
                    name_kind: crate::ast::AstTableNameKind::Stage,
                    node_id: self.id_gen.next(),
                    span: Span {
                        start: start_span,
                        end: end_span,
                    },
                    // Stage path (e.g. `@my_stage/path/file.csv`): not a
                    // dotted identifier, so no parts; consumers read the
                    // stage reference from the span.
                    parts: None,
                    identifier: None,
                };
                let stage = crate::ast::AstStageRef {
                    path: (end_span > name_end).then_some(Span {
                        start: name_end,
                        end: end_span,
                    }),
                    name: stage_name,
                };

                // Parse optional stage options: ( FILE_FORMAT => 'format', PATTERN => 'regex' )
                let stage_options = if let Some(lparen) = self.peek() {
                    if matches!(
                        lparen.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    ) {
                        let lparen_start = lparen.span.start;
                        // The options close before their statement or batch
                        // ends.
                        let close = self.closing_paren_or_err(self.idx)?;
                        let end_pos = self.tokens[close].span.end;
                        self.advance(); // (
                        let mut entries = Vec::new();
                        while self.idx < close {
                            let Some(key) = self
                                .peek()
                                .filter(|key| self.can_be_identifier_token(key))
                                .filter(|_| {
                                    self.peek_ahead(1).is_some_and(|arrow| {
                                        matches!(
                                            arrow.kind,
                                            TokenKind::Operator(crate::lexer::Operator::EqGt)
                                        )
                                    })
                                })
                                .map(|key| key.span)
                            else {
                                break;
                            };
                            self.idx += 2; // key =>
                            let value = self.parse_add_expr_in_mode()?;
                            entries.push(crate::ast::AstStageOption { key, value });
                            if self.peek().is_some_and(|t| {
                                matches!(
                                    t.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                                )
                            }) {
                                self.advance();
                            }
                        }
                        if self.idx != close {
                            return Err(ParseError::unexpected_token(
                                self.current_span(),
                                vec!["<option> => <value>".to_string(), ")".to_string()],
                                self.peek().map_or_else(String::new, |tok| {
                                    Parser::token_description(tok, self.source)
                                }),
                            ));
                        }
                        self.idx = close + 1;

                        Some(crate::ast::AstStageOptions {
                            node_id: self.id_gen.next(),
                            span: Span {
                                start: lparen_start,
                                end: end_pos,
                            },
                            entries,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };

                // The alias and the clauses a table reference may carry
                // follow a stage as they follow a table.
                let source = AstTableSource::Stage(Box::new(AstStageSource {
                    name,
                    stage,
                    options: stage_options,
                }));
                self.finish_table_ref(source, lateral_keyword_span)
            }
            // Allow positional pipe input references like FROM $1 to be
            // modeled as a regular table reference whose object name span
            // covers the $n token. This keeps the AST simple while still
            // round-tripping Snowflake's pipe-number FROM syntax. In FROM a
            // `$<n>` names a relation, however the dialect reads one in an
            // expression.
            TokenKind::Literal(
                crate::lexer::LiteralKind::Position
                | crate::lexer::LiteralKind::Parameter
                | crate::lexer::LiteralKind::Money,
            ) => {
                let pos_tok = self
                    .advance()
                    .expect_invariant("just peeked position literal");
                // `$<digits>`: an earlier statement's result in a flow.
                let written = pos_tok.lexeme(self.source);
                let statement_result = written
                    .strip_prefix('$')
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
                let name = AstObjectRef {
                    name_kind: if statement_result {
                        crate::ast::AstTableNameKind::StatementResult
                    } else {
                        crate::ast::AstTableNameKind::Catalog
                    },
                    node_id: self.id_gen.next(),
                    span: pos_tok.span,
                    // One `$n` token, not a dotted name.
                    parts: None,
                    identifier: None,
                };
                self.finish_table_ref(AstTableSource::Named(Box::new(name)), lateral_keyword_span)
            }
            // A template expression whose `}}` is never written: a name a
            // template writes is read above.
            // A storage location written as a string; the `WITH ( … )` a
            // Databricks load writes after it is part of the table reference.
            TokenKind::Literal(_) if tok.kind.is_string_literal() => {
                let literal = self
                    .advance()
                    .expect_invariant("just peeked string literal");
                let mut with_end = None;
                let with_parens = self
                    .peek()
                    .is_some_and(|t| t.kind == TokenKind::Keyword(Keyword::With))
                    && self.peek_ahead(1).is_some_and(|t| {
                        t.kind == TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    });
                if with_parens {
                    let close = self.closing_paren_or_err(self.idx + 1)?;
                    with_end = Some(self.tokens[close].span.end);
                    self.idx = close + 1;
                }
                let name = AstObjectRef {
                    name_kind: crate::ast::AstTableNameKind::Location,
                    node_id: self.id_gen.next(),
                    span: literal.span,
                    // A location, not a dotted name: no parts.
                    parts: None,
                    identifier: None,
                };
                let mut table = self.finish_table_ref(
                    AstTableSource::Named(Box::new(name)),
                    lateral_keyword_span,
                )?;
                if let (Some(table), Some(end)) = (table.as_mut(), with_end) {
                    table.span.end = table.span.end.max(end);
                }
                Ok(table)
            }
            TokenKind::JinjaExprOpen => Err(ParseError::new(
                tok.span,
                ParseErrorKind::UnexpectedEof {
                    expected: vec!["}}".to_string()],
                },
            )),
            _ => Ok(None),
        }
    }

    /// Parses a parenthesized table factor: `(SELECT ...)`, `(VALUES ...)`, or `LATERAL (SELECT ...)`.
    /// Extracted from `parse_table_factor_impl` to reduce stack frame size of the main dispatch.
    fn parse_table_factor_lparen(
        &mut self,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        // (SELECT ...) [alias] or LATERAL (SELECT ...) or (VALUES ...) or
        // (tbl1 a JOIN tbl2 b ON …) — standard "joined_table" production.
        let lparen_tok = self.advance().expect_invariant("just peeked LParen"); // consume '('
        let lparen_tok_id = self.last_token_id();
        let lparen_span = lparen_tok.span;

        // Save idx so we can rewind for the paren-group fall-through if the inner
        // turns out to be a joined-table chain rather than a SELECT/VALUES body.
        let saved_inner_idx = self.idx;

        // Check if this is a VALUES clause
        let is_values = if let Some(first_tok) = self.peek() {
            matches!(first_tok.kind, TokenKind::Keyword(Keyword::Values))
        } else {
            false
        };

        // T-SQL's composable DML: a `DELETE`, `UPDATE`, `INSERT` or `MERGE`
        // whose `OUTPUT` rows the derived table reads.
        let is_dml = self.peek().is_some_and(|first| {
            matches!(
                first.kind,
                TokenKind::Keyword(
                    Keyword::Delete | Keyword::Update | Keyword::Insert | Keyword::Merge
                )
            )
        });

        // Parse the subquery/VALUES body using natural descent
        // No token slicing - just parse from current position
        let mut subquery_error = None;
        let body = if is_dml {
            match self.parse_statement() {
                Ok(stmt)
                    if self.peek().is_some_and(|t| {
                        matches!(
                            t.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                        )
                    }) =>
                {
                    ParenBody::Query(stmt)
                }
                Ok(_) => ParenBody::Unread,
                Err(e) if e.kind.is_resource_exhaustion() => return Err(e),
                Err(e) => {
                    subquery_error = Some(e);
                    ParenBody::Unread
                }
            }
        } else if is_values {
            // Parse VALUES clause
            let errors = self.recovery_errors.len();
            let values_result = self.parse_values();
            // `(VALUES (1) UNION SELECT …)`: the rows are a query's first
            // operand; read again as that query.
            if self
                .peek()
                .is_some_and(|t| crate::parser::sql_stmt::is_set_op_keyword(&t.kind).is_some())
            {
                self.idx = saved_inner_idx;
                self.recovery_errors.truncate(errors);
                ParenBody::Query(self.try_parse_set_or_select_stmt()?)
            } else {
                match values_result {
                    Some(values) => ParenBody::Values(values),
                    None => ParenBody::Unread,
                }
            }
        } else {
            // Parse SELECT/WITH subquery directly - skip full statement dispatch
            // This reduces call depth and avoids stack overflow in debug builds
            match self.try_parse_set_or_select_stmt() {
                // A query the `)` does not close is the first table of a
                // joined group: `( (SELECT …) d JOIN a USING (k) )`.
                Ok(_)
                    if !self.peek().is_some_and(|t| {
                        matches!(
                            t.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                        )
                    }) =>
                {
                    ParenBody::Unread
                }
                // The statement the parentheses hold: a query, a set
                // operation or a pipe query, else what the reader read.
                Ok(stmt) => ParenBody::Query(stmt),
                Err(e) => {
                    // Check if this is a fatal error (like recursion limit)
                    if e.kind.is_resource_exhaustion() {
                        return Err(e); // Propagate fatal error
                    }
                    // Parse failed - continue with fallback logic
                    subquery_error = Some(e);
                    ParenBody::Unread
                }
            }
        };

        // Paren-group fall-through: if the inner wasn't a query or VALUES
        // and we're not staring at `)`, re-interpret as a parenthesised joined-table
        // (standard SQL `joined_table` production: `(t1 a JOIN t2 b ON …)`).
        if matches!(body, ParenBody::Unread) {
            let next_is_rparen = self.peek().is_some_and(|t| {
                matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                )
            });
            if !next_is_rparen {
                self.idx = saved_inner_idx;
                if let Some(group) =
                    self.parse_paren_group_rest(lparen_span, lateral_keyword_span)?
                {
                    return Ok(Some(group));
                }
                // parse_table_factor returned None — nothing parseable inside `(`.
                // Fall through to the existing path which will surface the
                // "Expected ')'" error for a clearer diagnostic.
            } else if let Some(err) = subquery_error {
                // A subquery read to its `)` that does not parse is no table,
                // unless the parentheses hold one: `FROM (users)`.
                let at_rparen = self.idx;
                self.idx = saved_inner_idx;
                match self.parse_paren_group_rest(lparen_span, lateral_keyword_span) {
                    Ok(Some(group)) => return Ok(Some(group)),
                    Err(e) if e.kind.is_resource_exhaustion() => return Err(e),
                    Ok(None) | Err(_) => {
                        self.idx = at_rparen;
                        return Err(err);
                    }
                }
            }
        }

        // Expect closing paren
        let (rparen_tok_id, rparen_span) = if let Some(tok) = self.peek() {
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            ) {
                let tok = self.advance().expect_invariant("just peeked RParen");
                let tok_id = self.last_token_id();
                let tok_span = tok.span;
                (tok_id, tok_span)
            } else {
                return Err(ParseError::new(
                    tok.span,
                    ParseErrorKind::InvalidSyntax {
                        message: "Expected ')' to close subquery or VALUES clause".to_string(),
                    },
                ));
            }
        } else {
            return Err(ParseError::new(
                lparen_span,
                ParseErrorKind::InvalidSyntax {
                    message: "Missing closing ')' for subquery or VALUES clause".to_string(),
                },
            ));
        };

        let parens = AstParens {
            lparen: lparen_span,
            rparen: rparen_span,
        };
        let source = match body {
            ParenBody::Query(query) => AstTableSource::Subquery(Box::new(AstSubquerySource {
                query,
                parens: Some(parens),
            })),
            ParenBody::Values(values) => AstTableSource::Values(Box::new(AstValuesSource {
                values,
                parens: Some(parens),
            })),
            // Parentheses that hold nothing a table is read from:
            // `(VALUES)`.
            ParenBody::Unread => {
                return Err(ParseError::new(
                    parens.span(),
                    ParseErrorKind::InvalidSyntax {
                        message: "Expected a query or VALUES inside the parentheses".to_string(),
                    },
                ));
            }
        };

        // Parse optional CHANGES clause or time travel clause (mutually exclusive)
        // CHANGES has its own AT/BEFORE inside it
        let changes = self.parse_changes_clause()?;
        let time_travel = if changes.is_none() {
            self.parse_time_travel_clause()?
        } else {
            None
        };
        // Parse optional SAMPLE clause (can come after either)
        let sample = self.parse_sample_clause()?;

        // Parse first optional alias (can appear before PIVOT/UNPIVOT/MATCH_RECOGNIZE)
        // This handles: FROM (SELECT ...) alias PIVOT (...)
        let (alias, as_token, alias_columns, alias_columns_lparen_id, alias_columns_rparen_id) =
            self.parse_derived_table_alias();

        // Parse optional PIVOT or UNPIVOT clause (mutually exclusive)
        // A join's right side may leave its wrapper to the join.
        let takes_wrapper = !self.factor_leaves_wrapper;
        let pivot = match takes_wrapper {
            true => self.parse_pivot_clause()?,
            false => None,
        };
        let unpivot = match (takes_wrapper, pivot.is_none()) {
            (true, true) => self.parse_unpivot_clause()?,
            (true, false) | (false, _) => None,
        };

        // Parse optional MATCH_RECOGNIZE clause
        let match_recognize = match takes_wrapper {
            true => self.parse_match_recognize()?,
            false => None,
        };

        // Parse second optional alias (after PIVOT/UNPIVOT/MATCH_RECOGNIZE) - with optional column list
        let (
            second_alias,
            second_as_token,
            second_alias_columns,
            result_alias_columns_lparen,
            result_alias_columns_rparen,
        ) = match takes_wrapper {
            true => self.parse_optional_second_alias_with_columns(),
            false => (None, None, None, None, None),
        };

        // If PIVOT/UNPIVOT is present, use second alias (after PIVOT/UNPIVOT) as the result alias
        // For MATCH_RECOGNIZE: keep both aliases if both present (table alias + result alias)
        let (result_alias, result_alias_columns) = if pivot.is_some() || unpivot.is_some() {
            // For subquery/VALUES: keep the first alias — it defines column names for the
            // source expression (e.g., (VALUES ...) AS unpvt(cols) PIVOT (...) AS pvt).
            // Unlike parse_table_factor_identifier, here alias belongs to the derived
            // table / VALUES constructor and must be preserved.
            (second_alias, second_alias_columns) // Return second alias as result_alias
        } else if second_alias.is_some() {
            // MATCH_RECOGNIZE with second alias: keep first as table alias, second as result alias
            (second_alias, second_alias_columns)
        } else {
            (None, None)
        };

        let sample = sample.map(Box::new);
        let changes = changes.map(Box::new);
        let match_recognize = match_recognize.map(Box::new);
        let pivot = pivot.map(Box::new);
        let unpivot = unpivot.map(Box::new);

        let complete_span = crate::parser::sql_stmt::calculate_table_ref_span(
            parens.span(),
            &alias,
            &alias_columns,
            &time_travel,
            &sample,
            &changes,
            &pivot,
            &unpivot,
            &match_recognize,
            &None, // table_hints (not applicable for subquery table ref)
        );

        // The wrapper parens' tokens for the CST.
        let syntax_ref = crate::syntax::SyntaxTableRef {
            as_keyword: as_token,
            result_alias_as_keyword: second_as_token,
            subquery_lparen: Some(lparen_tok_id),
            subquery_rparen: Some(rparen_tok_id),
            alias_columns_lparen: alias_columns_lparen_id,
            alias_columns_rparen: alias_columns_rparen_id,
            result_alias_columns_lparen,
            result_alias_columns_rparen,
            span: complete_span,
        };
        let syntax_id = Some(self.syntax_arena.alloc_table_ref(syntax_ref));

        let table_ref = Box::new(crate::parser::sql_stmt::build_table_ref(
            self.id_gen.next(),
            complete_span,
            source,
            alias,
            alias_columns,
            result_alias,
            result_alias_columns,
            lateral_keyword_span,
            time_travel,
            sample,
            changes,
            pivot,
            unpivot,
            match_recognize,
            None,      // table_hints
            syntax_id, // syntax_id with AS and subquery paren tracking
        ));
        Ok(Some(table_ref))
    }

    /// The rest of a parenthesised table after its `(`: a table factor, its
    /// join chain and the closing `)` (`(users)`, `(t1 a JOIN t2 b ON …)`).
    /// `None` where no table factor starts after the `(`.
    fn parse_paren_group_rest(
        &mut self,
        lparen_span: Span,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        let Some(inner) = self.parse_table_factor(lparen_span)? else {
            return Ok(None);
        };
        let inner = self.parse_wrapped_join_chain(inner)?;
        // Expect closing `)` for the paren group
        let rparen_tok = match self.peek() {
            Some(t)
                if matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                ) =>
            {
                self.advance().expect_invariant("RParen confirmed by peek")
            }
            Some(t) => {
                return Err(ParseError::new(
                    t.span,
                    ParseErrorKind::InvalidSyntax {
                        message: "Expected ')' to close parenthesised join group".to_string(),
                    },
                ));
            }
            None => {
                return Err(ParseError::new(
                    lparen_span,
                    ParseErrorKind::InvalidSyntax {
                        message: "Missing closing ')' for parenthesised join group".to_string(),
                    },
                ));
            }
        };
        let delimiters = crate::ast::AstJoinedDelimiters::Parens(AstParens {
            lparen: lparen_span,
            rparen: rparen_tok.span,
        });
        self.joined_table_ref(inner, delimiters, lateral_keyword_span)
            .map(Some)
    }

    /// The alias written after a derived table's `)`, or a parenthesised
    /// table's: `[AS] alias [(column, …)]` or a templated alias; none where
    /// the word is a clause keyword. Returned as the alias, its `AS`
    /// token, the column list and the list's parentheses.
    pub(crate) fn parse_derived_table_alias(&mut self) -> SecondAliasWithColumns {
        let mut alias = None;
        let mut as_token = None;
        let mut alias_columns = None;
        let mut alias_columns_lparen_id = None;
        let mut alias_columns_rparen_id = None;
        if let Some(next_tok) = self.peek() {
            if matches!(next_tok.kind, TokenKind::JinjaExprOpen) {
                alias = self.parse_template_led_alias();
            } else {
                let after_as = matches!(next_tok.kind, TokenKind::Keyword(Keyword::As));
                if after_as
                    && (self.can_be_label(self.idx + 1, LabelPosition::TableAlias { after_as })
                        || self.templated_part_at(self.idx + 1).is_some())
                {
                    as_token = Some(self.current_token_id());
                    self.advance(); // consume AS
                }
                if (!after_as || as_token.is_some())
                    && (self.can_be_label(self.idx, LabelPosition::TableAlias { after_as })
                        || self.templated_part_at(self.idx).is_some())
                {
                    alias = self.take_alias();

                    // Optional column list after the alias: (col1, col2, ...)
                    if let Some(list) = self.alias_column_list() {
                        alias_columns_lparen_id = Some(list.lparen);
                        alias_columns_rparen_id = Some(list.rparen);
                        alias_columns = (!list.columns.is_empty()).then_some(list.columns);
                    }
                }
            }
        }
        (
            alias,
            as_token,
            alias_columns,
            alias_columns_lparen_id,
            alias_columns_rparen_id,
        )
    }

    /// Parses a table factor starting with an identifier or keyword-as-identifier.
    /// Handles qualified names (db.schema.table), IDENTIFIER(...),
    /// table-valued functions, aliases, time travel, PIVOT/UNPIVOT, MATCH_RECOGNIZE, etc.
    /// Extracted from `parse_table_factor_impl` to reduce stack frame size of the main dispatch.
    fn parse_table_factor_identifier(
        &mut self,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        // `STREAM name` / `STREAM ( name )`: `STREAM` and `(` consumed here,
        // the name read below as any table's.
        let stream = match self.stream_prefix_at() {
            Some(parenthesized) => {
                let stream_tok = self.advance().expect_invariant("STREAM confirmed by peek");
                if parenthesized {
                    self.advance(); // consume '('
                }
                Some((stream_tok.span, parenthesized))
            }
            None => None,
        };
        // tok is still the peeked token (not yet consumed)
        let tok = self.peek().expect_invariant("caller verified token exists");

        // Check if this is a table-valued function (e.g., UNNEST in BigQuery,
        // GENERATE_SERIES in PostgreSQL) by checking dialect + lookahead for '('
        {
            let name = tok.lexeme(self.source);
            if self.dialect.is_table_valued_function(name) {
                if let Some(next) = self.peek_ahead(1) {
                    if matches!(
                        next.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    ) {
                        let start_pos = tok.span.start;
                        return Ok(
                            self.parse_lateral_table_function(start_pos, lateral_keyword_span)
                        );
                    }
                }
            }
        }

        // The table's name, with the argument of an `IDENTIFIER(…)` name.
        let Some(name) = self.parse_object_ref_with_argument(NamePosition::Object) else {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidSyntax {
                    message: "Expected a table name".to_string(),
                },
            ));
        };

        match stream {
            Some((keyword, parenthesized)) => {
                self.finish_stream_table_factor(keyword, parenthesized, name, lateral_keyword_span)
            }
            None => self.finish_named_table_factor(name, lateral_keyword_span),
        }
    }

    /// Whether the tokens at the current one are a streaming read of a
    /// table where the dialect has one: `STREAM name`, `STREAM ( name )` or
    /// the read of a table function, `STREAM read_files(…)`; `Some(true)`
    /// for the parenthesized form. A name followed by `(` is a table
    /// function, also where the list could be an alias's columns (`FROM
    /// stream s(a, b)`): the streaming forms come first in the grammar, so a
    /// table named `stream` is written quoted.
    fn stream_prefix_at(&self) -> Option<bool> {
        use crate::lexer::Punctuation;
        if !self.dialect.stream_reads_a_table() {
            return None;
        }
        let stream = self.peek()?;
        if !stream.lexeme(self.source).eq_ignore_ascii_case("STREAM") {
            return None;
        }
        let is = |n: usize, p: Punctuation| {
            self.peek_ahead(n)
                .is_some_and(|t| t.kind == TokenKind::Punctuation(p))
        };
        let parenthesized = is(1, Punctuation::LParen);
        let k = if parenthesized { 2 } else { 1 };
        let first = self.peek_ahead(k)?;
        let starts_name = if parenthesized {
            self.can_be_identifier_token(first)
        } else {
            // A word that ends the table reference is no name (`FROM stream
            // WHERE …`, `FROM stream AS s`).
            matches!(first.kind, TokenKind::Identifier { .. })
                && !self.starts_table_clause_at(self.idx + k)
        };
        if !starts_name {
            return None;
        }
        let after = self.object_name_end(self.idx + k)? - self.idx;
        if parenthesized {
            return is(after, Punctuation::RParen).then_some(true);
        }
        (!is(after, Punctuation::Dot)).then_some(false)
    }

    /// The streaming read of the table `name` whose `STREAM` keyword is at
    /// `keyword` ([`Self::stream_prefix_at`]): the `)` of the parenthesized
    /// form, then what follows a table ([`Self::finish_table_ref`]); a table
    /// function's call where `(` follows the name.
    fn finish_stream_table_factor(
        &mut self,
        keyword: Span,
        parenthesized: bool,
        name: AstObjectRef,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        let start = keyword.start;
        let mut end = name.span.end;
        if parenthesized {
            let rparen = self.advance().ok_or_else(|| {
                ParseError::new(
                    name.span,
                    ParseErrorKind::UnexpectedEof {
                        expected: vec![")".to_string()],
                    },
                )
            })?;
            end = rparen.span.end;
        }
        let mut table = if parenthesized {
            self.finish_table_ref(AstTableSource::Named(Box::new(name)), lateral_keyword_span)?
        } else {
            self.finish_named_table_factor(name, lateral_keyword_span)?
        };
        if let Some(table) = table.as_mut() {
            // A table function's call is its source; the read is the keyword.
            table.stream_span = Some(match table.source {
                AstTableSource::TableFunction(_) => keyword,
                AstTableSource::Named(_)
                | AstTableSource::Subquery(_)
                | AstTableSource::Values(_)
                | AstTableSource::Stage(_)
                | AstTableSource::RowsFrom(_)
                | AstTableSource::Joined(_)
                | AstTableSource::SemanticView(_) => Span { start, end },
            });
            table.span.start = table.span.start.min(start);
            table.span.end = table.span.end.max(end);
        }
        Ok(table)
    }

    /// The table factor whose name was just read: a table-valued function
    /// call where `(` follows the name (`ML.PREDICT(…)`, `schema.my_tvf(…)`,
    /// `{{ schema }}.fn(…)`), read by the function-call reader, its span the
    /// call's ([`Self::finish_table_function_parse`]); else the table and
    /// what follows it ([`Self::finish_table_ref`]), T-SQL hints in
    /// parentheses included (`t (NOLOCK)`).
    fn finish_named_table_factor(
        &mut self,
        name: AstObjectRef,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        if !self.peek().is_some_and(|lp| {
            matches!(
                lp.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            ) && !self.should_stop_scan_at_statement_start(lp)
        }) || self.at_hint_list_without_with()
        {
            return self
                .finish_table_ref(AstTableSource::Named(Box::new(name)), lateral_keyword_span);
        }
        let semantic_view = self.dialect.supports_semantic_view()
            && name.parts.as_deref().is_some_and(|parts| parts.len() == 1)
            && self
                .source
                .get(name.span.start as usize..name.span.end as usize)
                .is_some_and(|written| written.eq_ignore_ascii_case("SEMANTIC_VIEW"));
        if semantic_view {
            let source = self.parse_semantic_view_source(name.span)?;
            return self.finish_table_ref(
                AstTableSource::SemanticView(Box::new(source)),
                lateral_keyword_span,
            );
        }
        let start = name.span.start;
        let call = self.parse_function_call_from_lparen(
            name.span,
            None,
            crate::parser::expr_functions::CallSite::TableFunction,
        )?;
        let span = Span {
            start,
            end: call.span().end,
        };
        self.finish_table_function_parse(
            start,
            FunctionRead::Call {
                form: AstTableFunctionForm::Named(Box::new(name)),
                call: Some(call),
            },
            span,
            lateral_keyword_span,
        )
    }

    /// T-SQL `::fn_name(…)` in a FROM list, its `::` (`colons`) consumed:
    /// the function's name, its call and what follows it.
    fn finish_double_colon_table_function(
        &mut self,
        colons: Span,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        let name = self.parse_object_ref()?;
        let opens = self.peek().is_some_and(|lp| {
            matches!(
                lp.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            )
        });
        if !opens {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidSyntax {
                    message: "Expected `(` after the function `::` names".to_string(),
                },
            ));
        }
        let call = self.parse_function_call_from_lparen(
            name.span,
            None,
            crate::parser::expr_functions::CallSite::TableFunction,
        )?;
        let span = Span {
            start: colons.start,
            end: call.span().end,
        };
        self.finish_table_function_parse(
            colons.start,
            FunctionRead::Call {
                form: AstTableFunctionForm::DoubleColon {
                    colons,
                    name: Box::new(name),
                },
                call: Some(call),
            },
            span,
            lateral_keyword_span,
        )
    }

    /// `( view [ METRICS … | FACTS … ] [ DIMENSIONS … ] [ WHERE … ] [ VARIABLES
    /// … ] )` after `SEMANTIC_VIEW` (`keyword`), consumed through the `)`.
    fn parse_semantic_view_source(
        &mut self,
        keyword: Span,
    ) -> ParseResult<crate::ast::AstSemanticViewSource> {
        let close = self.closing_paren_or_err(self.idx)?;
        self.advance(); // (
        let node_id = self.id_gen.next();
        let Some((next, view)) = self.object_ref_at(self.idx, self.id_gen.next()) else {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidSyntax {
                    message: "Expected a semantic view's name".to_string(),
                },
            ));
        };
        self.idx = next;
        let mut source = crate::ast::AstSemanticViewSource {
            node_id,
            view,
            metrics: Vec::new(),
            facts: Vec::new(),
            dimensions: Vec::new(),
            filter: None,
            variables: Vec::new(),
            span: Span {
                start: keyword.start,
                end: self.tokens[close].span.end,
            },
        };
        while self.idx < close {
            let word = self
                .peek()
                .map(|tok| tok.lexeme(self.source).to_ascii_uppercase())
                .unwrap_or_default();
            let at = self.current_span();
            self.advance();
            match word.as_str() {
                "METRICS" => source.metrics = self.semantic_items(close)?,
                "FACTS" => source.facts = self.semantic_items(close)?,
                "DIMENSIONS" => source.dimensions = self.semantic_items(close)?,
                "WHERE" => source.filter = Some(Box::new(self.parse_expr()?)),
                "VARIABLES" => loop {
                    let name = self.take_alias().ok_or_eof(at, vec!["a variable".to_string()])?;
                    let assigns = self.peek().is_some_and(|tok| {
                        matches!(
                            tok.kind,
                            TokenKind::Operator(
                                crate::lexer::Operator::Eq | crate::lexer::Operator::EqGt
                            )
                        )
                    });
                    if !assigns {
                        return Err(ParseError::new(
                            self.current_span(),
                            ParseErrorKind::InvalidSyntax {
                                message: "Expected = or => after a variable".to_string(),
                            },
                        ));
                    }
                    self.advance();
                    let value = self.parse_expr()?;
                    source.variables.push(crate::ast::AstSemanticVariable { name, value });
                    if !self.consume_comma_before(close) {
                        break;
                    }
                },
                other => {
                    return Err(ParseError::new(
                        at,
                        ParseErrorKind::InvalidSyntax {
                            message: format!(
                                "Expected METRICS, FACTS, DIMENSIONS, WHERE or VARIABLES, found {other}"
                            ),
                        },
                    ))
                }
            }
        }
        self.idx = close + 1;
        Ok(source)
    }

    /// The `item [ [ AS ] alias ], …` of a semantic view query's clause, up
    /// to the next clause or the `)` at `close`.
    fn semantic_items(&mut self, close: usize) -> ParseResult<Vec<crate::ast::AstSemanticItem>> {
        const CLAUSES: [&str; 5] = ["METRICS", "FACTS", "DIMENSIONS", "WHERE", "VARIABLES"];
        let mut items = Vec::new();
        loop {
            let expr = self.parse_expr()?;
            let mut alias = None;
            if self.idx < close {
                let as_keyword = self
                    .peek()
                    .is_some_and(|tok| tok.kind == TokenKind::Keyword(Keyword::As));
                if as_keyword {
                    self.advance();
                    alias = self.take_alias();
                } else if self.peek().is_some_and(|tok| {
                    self.can_be_identifier_token(tok)
                        && !CLAUSES
                            .iter()
                            .any(|clause| tok.lexeme(self.source).eq_ignore_ascii_case(clause))
                }) {
                    alias = self.take_alias();
                }
            }
            items.push(crate::ast::AstSemanticItem { expr, alias });
            if !self.consume_comma_before(close) {
                return Ok(items);
            }
        }
    }

    /// A `,` at the cursor before `close`, consumed.
    fn consume_comma_before(&mut self, close: usize) -> bool {
        let comma = self.idx < close
            && self.peek().is_some_and(|tok| {
                tok.kind == TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
            });
        if comma {
            self.advance();
        }
        comma
    }

    /// The table alias at the current token, consumed: a name a template
    /// writes some of ([`Self::parse_templated_identifier`]), or the token.
    /// An alias's column list at the current token, `( name [, name]… )`
    /// or `()`, consumed: the names, the parentheses' tokens and where the
    /// list ends. `None`, with nothing consumed, where the parentheses hold
    /// anything but names separated by commas.
    pub(crate) fn alias_column_list(&mut self) -> Option<AliasColumnList> {
        use crate::lexer::Punctuation;
        let open = self.idx;
        self.tokens
            .get(open)
            .filter(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))?;
        let close = self.closing_paren_index(open)?;
        let inside = &self.tokens[open + 1..close];
        let names_only = inside.len() % 2 == 1 || inside.is_empty();
        let names_only = names_only
            && inside.iter().enumerate().all(|(at, t)| {
                if at % 2 == 0 {
                    self.can_be_identifier_token(t)
                } else {
                    matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma))
                }
            });
        if !names_only {
            return None;
        }
        self.advance(); // (
        let lparen = self.last_token_id();
        let mut columns = Vec::new();
        while self.idx < close {
            let tok = self.advance().expect_invariant("a token inside the list");
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                continue;
            }
            columns.push(AstIdentifier {
                node_id: self.id_gen.next(),
                span: tok.span,
                kind: crate::ast::AstIdentifierKind::Name,
                templated: None,
            });
        }
        let rparen_tok = self
            .advance()
            .expect_invariant("the list's closing parenthesis");
        Some(AliasColumnList {
            columns,
            lparen,
            rparen: self.last_token_id(),
            end: rparen_tok.span.end,
        })
    }

    pub(crate) fn take_alias(&mut self) -> Option<AstIdentifier> {
        if let Some(alias) = self.parse_templated_identifier() {
            return Some(alias);
        }
        let tok = self.advance()?;
        Some(AstIdentifier {
            node_id: self.id_gen.next(),
            span: tok.span,
            kind: crate::ast::AstIdentifierKind::Name,
            templated: None,
        })
    }

    /// What follows the name of a table reference, parsed the same way
    /// for a table and for a stage, `source`: partition selection, alias,
    /// hints, `CHANGES` or time travel, `SAMPLE`, `PIVOT` or `UNPIVOT`,
    /// `MATCH_RECOGNIZE` and the alias after them. The reference's span
    /// runs from the source, a stage's options included, to the last of
    /// them.
    fn finish_table_ref(
        &mut self,
        source: AstTableSource,
        lateral_keyword_span: Option<Span>,
    ) -> ParseResult<Option<Box<AstTableRef>>> {
        // PostgreSQL's `*` after a table's name, before its alias.
        let descendants_span = self
            .peek()
            .filter(|_| matches!(source, AstTableSource::Named(_)))
            .filter(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Star)))
            .map(|t| t.span);
        if descendants_span.is_some() {
            self.idx += 1;
        }
        // MySQL partition selection: `tbl PARTITION (p0, p1)` — between the
        // table name and the alias (dialect-gated inside).
        let mut partition_selection = self.try_parse_partition_selection()?;
        // SQL Server's `FOR PATH`, before the alias: a node or edge table
        // read along a path of any length.
        let for_path = self
            .dialect
            .supports_graph_match()
            .then(|| self.words_end(self.idx, &["FOR", "PATH"]))
            .flatten()
            .and_then(|end| {
                let span = self.tokens_span(self.idx, end);
                self.idx = end;
                span
            });
        // Databricks options, straight after the name: `WITH (CREDENTIAL c)`,
        // `WITH (fetchSize = 0)`. Read before the alias, which `WITH` could
        // otherwise be taken for.
        let options = self.try_parse_table_options();
        // Redshift `AS OF TIMESTAMP …`, before the alias, which its `AS`
        // would otherwise introduce.
        let as_of_timestamp = self.try_parse_as_of_timestamp()?;

        // Optional alias (AS identifier or just identifier) - try to parse EARLY to handle "FROM table alias AT (...)"
        // but we'll try again after clauses to handle "FROM table AT (...) alias"
        let mut alias = None;
        let mut as_token = None;
        if let Some(next_tok) = self.peek() {
            match &next_tok.kind {
                TokenKind::Keyword(Keyword::As) => {
                    if self.can_be_label(self.idx + 1, LabelPosition::TableAlias { after_as: true })
                        || self.templated_part_at(self.idx + 1).is_some()
                    {
                        let as_tok_id = self.current_token_id();
                        self.advance(); // consume AS
                        alias = self.take_alias();
                        as_token = Some(as_tok_id);
                    }
                }
                TokenKind::JinjaExprOpen => alias = self.parse_template_led_alias(),
                // A table clause can come before or after the alias, so one
                // is not consumed here.
                TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                    if self
                        .can_be_label(self.idx, LabelPosition::TableAlias { after_as: false })
                        && !self.watermark_at(self.idx) =>
                {
                    alias = self.take_alias();
                }
                _ => {}
            }
        }
        // The alias's column list: `FROM t AS s(a, b)`.
        let mut alias_list = alias
            .as_ref()
            .filter(|_| self.dialect.table_alias_lists_columns())
            .and_then(|_| self.alias_column_list());

        // MySQL's single-table DELETE writes its target's partitions after
        // the alias: `tbl [AS] alias PARTITION (…)`.
        if partition_selection.is_none() && alias.is_some() {
            partition_selection = self.try_parse_partition_selection()?;
        }

        // T-SQL table hints: WITH (NOLOCK), WITH (UPDLOCK, HOLDLOCK), (NOLOCK).
        // Must come after alias resolution (FROM t alias WITH (NOLOCK))
        // and before CHANGES/time_travel (T-SQL doesn't have those anyway).
        let mut table_hints =
            self.try_parse_table_hint_clause(HintIntroducer::WithOrParentheses)?;

        // MySQL index hints: USE|FORCE|IGNORE INDEX|KEY [...] (...) — after
        // the alias, before joins (dialect-gated inside).
        let index_hints = self.try_parse_index_hints()?;

        // Parse optional CHANGES clause or time travel clause (mutually exclusive)
        let changes = self.parse_changes_clause()?;
        let time_travel = match (&changes, as_of_timestamp) {
            (_, Some(as_of)) => Some(as_of),
            (None, None) => self.parse_time_travel_clause()?,
            (Some(_), None) => None,
        };
        // Parse optional SAMPLE clause
        let mut sample = self.parse_sample_clause()?;
        let watermark = self.parse_watermark_clause()?;
        let mut resample = self.parse_resample_clause()?;

        // Parse optional PIVOT or UNPIVOT clause (mutually exclusive)
        // A join's right side may leave its wrapper to the join.
        let takes_wrapper = !self.factor_leaves_wrapper;
        let pivot = match takes_wrapper {
            true => self.parse_pivot_clause()?,
            false => None,
        };
        let unpivot = match (takes_wrapper, pivot.is_none()) {
            (true, true) => self.parse_unpivot_clause()?,
            (true, false) | (false, _) => None,
        };

        // Parse optional MATCH_RECOGNIZE clause
        let match_recognize = match takes_wrapper {
            true => self.parse_match_recognize()?,
            false => None,
        };

        // Parse second optional alias (after PIVOT/UNPIVOT/MATCH_RECOGNIZE) - with column list for PIVOT
        let (
            second_alias,
            second_as_token,
            second_alias_columns,
            result_alias_columns_lparen,
            result_alias_columns_rparen,
        ) = if pivot.is_some() || unpivot.is_some() || match_recognize.is_some() {
            self.parse_optional_second_alias_with_columns()
        } else {
            (None, None, None, None, None)
        };

        // Determine which aliases to use based on transform presence
        // An alias before a PIVOT, UNPIVOT or MATCH_RECOGNIZE is the table's;
        // the one after it names the wrapper's rows.
        let (result_alias, result_alias_columns) = if second_alias.is_some() {
            (second_alias, second_alias_columns)
        } else {
            (None, None)
        };

        // Try to parse alias again if we haven't got one yet (handles "FROM table AT (...) alias")
        if alias.is_none() && result_alias.is_none() {
            if let Some(next_tok) = self.peek() {
                match &next_tok.kind {
                    TokenKind::Keyword(Keyword::As) => {
                        if self.can_be_label(
                            self.idx + 1,
                            LabelPosition::TableAlias { after_as: true },
                        ) {
                            let as_tok_id = self.current_token_id();
                            self.advance(); // consume AS
                            alias = self.take_alias();
                            as_token = Some(as_tok_id);
                        }
                    }
                    TokenKind::Identifier { .. } | TokenKind::Keyword(_)
                        if self.can_be_label(
                            self.idx,
                            LabelPosition::TableAlias { after_as: false },
                        ) =>
                    {
                        alias = self.take_alias();
                    }
                    _ => {}
                }
            }
            if alias.is_some() && self.dialect.table_alias_lists_columns() {
                alias_list = self.alias_column_list();
            }
        }
        // What follows an alias written after the history or match clauses
        // (Snowflake `t AT (…) AS o SAMPLE (10)`, T-SQL `t FOR SYSTEM_TIME …
        // AS o TABLESAMPLE (10 PERCENT) WITH (NOLOCK)`), in that order.
        if sample.is_none() {
            sample = self.parse_sample_clause()?;
        }
        if resample.is_none() {
            resample = self.parse_resample_clause()?;
        }
        if table_hints.is_none() {
            table_hints = self.try_parse_table_hint_clause(HintIntroducer::WithOrParentheses)?;
        }
        // A wrapper's result alias replaces the table's: its list goes too.
        if alias.is_none() {
            alias_list = None;
        }

        let sample = sample.map(Box::new);
        let changes = changes.map(Box::new);
        let match_recognize = match_recognize.map(Box::new);
        let pivot = pivot.map(Box::new);
        let unpivot = unpivot.map(Box::new);

        let mut complete_span = crate::parser::sql_stmt::calculate_table_ref_span(
            source.span(),
            &alias,
            &None,
            &time_travel,
            &sample,
            &changes,
            &pivot,
            &unpivot,
            &match_recognize,
            &table_hints,
        );
        if let Some(star) = descendants_span {
            complete_span.end = complete_span.end.max(star.end);
        }
        // Index hints follow the alias; extend the ref span over them.
        if let Some(last_hint) = index_hints.as_ref().and_then(|h| h.last()) {
            complete_span.end = complete_span.end.max(last_hint.span.end);
        }
        // Partition selection precedes the alias; extend when no alias followed.
        if let Some(ps) = partition_selection.as_ref() {
            complete_span.end = complete_span.end.max(ps.span.end);
        }
        // So do a stage's options.
        let stage_options = match &source {
            AstTableSource::Stage(stage) => stage.options.as_ref(),
            AstTableSource::Named(_)
            | AstTableSource::Subquery(_)
            | AstTableSource::Values(_)
            | AstTableSource::TableFunction(_)
            | AstTableSource::RowsFrom(_)
            | AstTableSource::Joined(_)
            | AstTableSource::SemanticView(_) => None,
        };
        if let Some(options) = stage_options {
            complete_span.end = complete_span.end.max(options.span.end);
        }
        // And a watermark, and a resampling.
        if let Some(watermark) = watermark.as_ref() {
            complete_span.end = complete_span.end.max(watermark.span.end);
        }
        if let Some(resample) = resample.as_ref() {
            complete_span.end = complete_span.end.max(resample.span.end);
        }
        // And the table's options.
        if let Some(options) = options.as_ref() {
            complete_span.end = complete_span.end.max(options.span.end);
        }
        // And the alias's column list.
        if let Some(list) = alias_list.as_ref() {
            complete_span.end = complete_span.end.max(list.end);
        }

        // Create SyntaxTableRef if we have an alias or result_alias (simple table case)
        let syntax_id = if alias.is_some() || result_alias.is_some() {
            let syntax_ref = crate::syntax::SyntaxTableRef {
                as_keyword: as_token,
                result_alias_as_keyword: second_as_token,
                subquery_lparen: None,
                subquery_rparen: None,
                alias_columns_lparen: alias_list.as_ref().map(|list| list.lparen),
                alias_columns_rparen: alias_list.as_ref().map(|list| list.rparen),
                result_alias_columns_lparen,
                result_alias_columns_rparen,
                span: complete_span,
            };
            Some(self.syntax_arena.alloc_table_ref(syntax_ref))
        } else {
            None
        };

        let mut table_ref = crate::parser::sql_stmt::build_table_ref(
            self.id_gen.next(),
            complete_span,
            source,
            alias,
            alias_list
                .map(|list| list.columns)
                .filter(|columns| !columns.is_empty()),
            result_alias,         // result_alias
            result_alias_columns, // result_alias_columns
            lateral_keyword_span,
            time_travel,
            sample,
            changes,
            pivot,
            unpivot,
            match_recognize,
            table_hints,
            syntax_id, // syntax_id with AS tracking
        );
        table_ref.index_hints = index_hints;
        table_ref.partition_selection = partition_selection;
        table_ref.for_path = for_path;
        table_ref.watermark = watermark.map(Box::new);
        table_ref.resample = resample.map(Box::new);
        table_ref.options = options.map(Box::new);
        table_ref.descendants_span = descendants_span;
        Ok(Some(Box::new(table_ref)))
    }

    /// A Databricks table reference's `WITH ( <key> [=] <value> [, …] )` at
    /// the cursor, where the dialect takes one, its entries read as a
    /// property list's ([`Parser::property_list_entries`]). `None`,
    /// consuming nothing, where none is written.
    fn try_parse_table_options(&mut self) -> Option<crate::ast::AstTableOptions> {
        use crate::lexer::{Keyword, Punctuation, TokenKind};
        if !self.dialect.supports_table_options() {
            return None;
        }
        let with = self
            .tokens
            .get(self.idx)
            .filter(|tok| tok.kind == TokenKind::Keyword(Keyword::With))?
            .span;
        let open = self.idx + 1;
        if self.tokens.get(open).map(|tok| &tok.kind)
            != Some(&TokenKind::Punctuation(Punctuation::LParen))
        {
            return None;
        }
        let past = self.parens_end(open)?;
        let entries = self.property_list_entries(open);
        let close = self.tokens[past - 1].span;
        self.idx = past;
        Some(crate::ast::AstTableOptions {
            span: Span {
                start: with.start,
                end: close.end,
            },
            entries,
        })
    }

    /// Whether a Databricks `WATERMARK … DELAY OF …` clause starts at `i`:
    /// the word, then `DELAY OF` before the statement or the parentheses
    /// around it end.
    fn watermark_at(&self, i: usize) -> bool {
        if !self.word_at(i, "WATERMARK") {
            return false;
        }
        let mut depth = 0usize;
        let mut at = i + 1;
        while let Some(tok) = self.tokens.get(at) {
            use crate::lexer::Punctuation;
            let kind = &tok.kind;
            if matches!(
                kind,
                TokenKind::Punctuation(Punctuation::Semi) | TokenKind::Eof
            ) {
                return false;
            }
            if matches!(kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
            } else if matches!(kind, TokenKind::Punctuation(Punctuation::RParen)) {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            } else if depth == 0 && self.words_end(at, &["DELAY", "OF"]).is_some() {
                return true;
            }
            at += 1;
        }
        false
    }

    /// A Databricks `WATERMARK <expr> [AS name] DELAY OF <interval>` clause,
    /// where one starts here.
    /// Snowflake `RESAMPLE ( USING <column> INCREMENT BY <constant> [PARTITION BY
    /// <columns>] [METADATA_COLUMNS …] )` at the cursor.
    fn parse_resample_clause(&mut self) -> ParseResult<Option<crate::ast::AstResample>> {
        let opens = self.word_at(self.idx, "RESAMPLE")
            && self.tokens.get(self.idx + 1).is_some_and(|tok| {
                tok.kind == TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            });
        if !opens || !self.word_at(self.idx + 2, "USING") {
            return Ok(None);
        }
        let start = self.tokens[self.idx].span.start;
        self.idx += 3; // RESAMPLE ( USING
        let using = match self.peek() {
            Some(tok) if self.can_be_identifier_token(tok) => self
                .take_alias()
                .expect_invariant("identifier confirmed by peek"),
            Some(_) | None => {
                return Err(ParseError::new(
                    self.current_span(),
                    ParseErrorKind::InvalidStatement {
                        message: "expected the time-series column after RESAMPLE ( USING"
                            .to_string(),
                    },
                ))
            }
        };
        let Some(after_by) = self.words_end(self.idx, &["INCREMENT", "BY"]) else {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "expected INCREMENT BY in RESAMPLE".to_string(),
                },
            ));
        };
        self.idx = after_by;
        let increment = self.parse_expr()?;
        let mut partition_by = Vec::new();
        if let Some(after) = self.words_end(self.idx, &["PARTITION", "BY"]) {
            self.idx = after;
            partition_by = self.parse_partition_by_list()?;
        }
        // `METADATA_COLUMNS` names columns the resampling adds; read as written.
        if self.word_at(self.idx, "METADATA_COLUMNS") {
            self.advance();
            loop {
                self.parse_expr()?;
                if self.word_at(self.idx, "AS") {
                    self.advance();
                }
                if self
                    .peek()
                    .is_some_and(|tok| self.can_be_identifier_token(tok))
                    && !self.peek().is_some_and(|tok| {
                        tok.kind == TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                    })
                {
                    self.advance();
                }
                if self.peek().is_some_and(|tok| {
                    tok.kind == TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                }) {
                    self.advance();
                    continue;
                }
                break;
            }
        }
        let close = self
            .advance()
            .filter(|tok| tok.kind == TokenKind::Punctuation(crate::lexer::Punctuation::RParen));
        let Some(close) = close else {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "expected ) closing RESAMPLE".to_string(),
                },
            ));
        };
        Ok(Some(crate::ast::AstResample {
            using,
            increment: Box::new(increment),
            partition_by,
            span: Span {
                start,
                end: close.span.end,
            },
        }))
    }

    pub(crate) fn parse_watermark_clause(
        &mut self,
    ) -> ParseResult<Option<crate::ast::AstWatermark>> {
        if !self.watermark_at(self.idx) {
            return Ok(None);
        }
        let start = self.tokens[self.idx].span.start;
        self.idx += 1; // WATERMARK
        let expr = self.parse_expr()?;
        let alias = match self.peek() {
            Some(tok) if matches!(tok.kind, TokenKind::Keyword(Keyword::As)) => {
                self.advance(); // AS
                self.take_alias()
            }
            Some(_) if self.words_end(self.idx, &["DELAY", "OF"]).is_none() => self.take_alias(),
            Some(_) | None => None,
        };
        let Some(after_delay) = self.words_end(self.idx, &["DELAY", "OF"]) else {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "expected DELAY OF after the watermark".to_string(),
                },
            ));
        };
        self.idx = after_delay;
        let delay = self.parse_expr()?;
        Ok(Some(crate::ast::AstWatermark {
            span: Span {
                start,
                end: delay.span().end,
            },
            expr,
            alias,
            delay,
        }))
    }

    fn parse_join_modifiers(&mut self) -> crate::error::ParseResult<Option<JoinModifiers>> {
        let first = match self.peek() {
            Some(t) => t,
            None => return Ok(None),
        };
        // Only proceed if the first token is a known join modifier.
        let is_modifier = matches!(
            first.kind,
            TokenKind::Keyword(
                Keyword::Inner
                    | Keyword::Left
                    | Keyword::Right
                    | Keyword::Full
                    | Keyword::Cross
                    | Keyword::Outer
                    | Keyword::Asof
                    | Keyword::Natural
                    | Keyword::Directed
                    | Keyword::Lateral
            )
        );
        if !is_modifier && self.semi_or_anti_at(first).is_none() {
            return Ok(None);
        }

        let mut kind = crate::ast::AstJoinKind::Inner;
        let mut natural = false;
        let mut directed_keyword_span = None;
        let mut lateral_keyword_span = None;
        let mut asof_keyword_span = None;
        let mut apply = false;
        let mut modifier_span_start = first.span.start;
        let mut saw_any = false;
        let mut saw_explicit_type = matches!(
            first.kind,
            TokenKind::Keyword(Keyword::Inner)
                | TokenKind::Keyword(Keyword::Left)
                | TokenKind::Keyword(Keyword::Right)
                | TokenKind::Keyword(Keyword::Full),
        );

        // Consume one or more modifier tokens (NATURAL, INNER/LEFT/RIGHT/FULL, CROSS, DIRECTED, optional OUTER).
        while let Some(tok) = self.peek() {
            // Databricks `[LEFT] SEMI` / `[LEFT] ANTI`.
            if let Some(semi_or_anti) = self.semi_or_anti_at(tok) {
                let side_tok = self.advance().expect_invariant("SEMI / ANTI after peek");
                if !saw_any {
                    modifier_span_start = side_tok.span.start;
                }
                kind = semi_or_anti;
                saw_any = true;
                saw_explicit_type = true;
                continue;
            }
            match &tok.kind {
                TokenKind::Keyword(Keyword::Natural) => {
                    let nat_tok = self
                        .advance()
                        .expect_invariant("NATURAL keyword should be available after peek");
                    if !saw_any {
                        modifier_span_start = nat_tok.span.start;
                    }
                    natural = true;
                    saw_any = true;
                }
                TokenKind::Keyword(Keyword::Inner) => {
                    let inner_tok = self
                        .advance()
                        .expect_invariant("INNER keyword should be available after peek");
                    if !saw_any {
                        modifier_span_start = inner_tok.span.start;
                    }
                    kind = if natural {
                        crate::ast::AstJoinKind::NaturalInner
                    } else {
                        crate::ast::AstJoinKind::Inner
                    };
                    saw_any = true;
                    saw_explicit_type = true;
                }
                TokenKind::Keyword(Keyword::Left) => {
                    let left_tok = self
                        .advance()
                        .expect_invariant("LEFT keyword should be available after peek");
                    if !saw_any {
                        modifier_span_start = left_tok.span.start;
                    }
                    // Optional OUTER
                    if let Some(next) = self.peek() {
                        if matches!(next.kind, TokenKind::Keyword(Keyword::Outer)) {
                            let _ = self.advance();
                        }
                    }
                    kind = if natural {
                        crate::ast::AstJoinKind::NaturalLeftOuter
                    } else {
                        crate::ast::AstJoinKind::LeftOuter
                    };
                    saw_any = true;
                    saw_explicit_type = true;
                }
                TokenKind::Keyword(Keyword::Right) => {
                    let right_tok = self
                        .advance()
                        .expect_invariant("RIGHT keyword should be available after peek");
                    if !saw_any {
                        modifier_span_start = right_tok.span.start;
                    }
                    if let Some(next) = self.peek() {
                        if matches!(next.kind, TokenKind::Keyword(Keyword::Outer)) {
                            let _ = self.advance();
                        }
                    }
                    kind = if natural {
                        crate::ast::AstJoinKind::NaturalRightOuter
                    } else {
                        crate::ast::AstJoinKind::RightOuter
                    };
                    saw_any = true;
                    saw_explicit_type = true;
                }
                TokenKind::Keyword(Keyword::Full) => {
                    let full_tok = self
                        .advance()
                        .expect_invariant("FULL keyword should be available after peek");
                    if !saw_any {
                        modifier_span_start = full_tok.span.start;
                    }
                    if let Some(next) = self.peek() {
                        if matches!(next.kind, TokenKind::Keyword(Keyword::Outer)) {
                            let _ = self.advance();
                        }
                    }
                    kind = if natural {
                        crate::ast::AstJoinKind::NaturalFullOuter
                    } else {
                        crate::ast::AstJoinKind::FullOuter
                    };
                    saw_any = true;
                    saw_explicit_type = true;
                }
                TokenKind::Keyword(Keyword::Directed) => {
                    let directed_tok = self
                        .advance()
                        .expect_invariant("DIRECTED keyword should be available after peek");
                    directed_keyword_span = Some(directed_tok.span);
                    saw_any = true;
                }
                TokenKind::Keyword(Keyword::Lateral) => {
                    let lateral_tok = self
                        .advance()
                        .expect_invariant("LATERAL keyword should be available after peek");
                    lateral_keyword_span = Some(lateral_tok.span);
                    saw_any = true;
                }
                TokenKind::Keyword(Keyword::Cross) => {
                    let cross_tok = self
                        .advance()
                        .expect_invariant("CROSS keyword should be available after peek");
                    if !saw_any {
                        modifier_span_start = cross_tok.span.start;
                    }
                    kind = crate::ast::AstJoinKind::Cross;
                    saw_any = true;
                }
                TokenKind::Keyword(Keyword::Outer) => {
                    let outer_tok = self
                        .advance()
                        .expect_invariant("OUTER keyword should be available after peek");
                    if !saw_any {
                        modifier_span_start = outer_tok.span.start;
                    }
                    // T-SQL OUTER APPLY has left-preserving semantics.
                    kind = crate::ast::AstJoinKind::LeftOuter;
                    saw_any = true;
                    saw_explicit_type = true;
                }
                TokenKind::Keyword(Keyword::Asof) => {
                    let asof_tok = self
                        .advance()
                        .expect_invariant("ASOF keyword should be available after peek");
                    if !saw_any {
                        modifier_span_start = asof_tok.span.start;
                    }
                    // ASOF JOIN is a special join type in Snowflake
                    // It cannot be combined with LEFT/RIGHT/FULL modifiers
                    // It requires MATCH_CONDITION syntax (not yet fully implemented)
                    kind = crate::ast::AstJoinKind::Asof;
                    asof_keyword_span = Some(asof_tok.span);
                    saw_any = true;
                    saw_explicit_type = true;
                }
                _ => break,
            }
        }

        // T-SQL APPLY: {CROSS|OUTER} APPLY
        if let Some(next_tok) = self.peek() {
            if matches!(next_tok.kind, TokenKind::Identifier { .. })
                && next_tok.lexeme(self.source).eq_ignore_ascii_case("APPLY")
            {
                if !matches!(
                    kind,
                    crate::ast::AstJoinKind::Cross | crate::ast::AstJoinKind::LeftOuter
                ) || natural
                    || directed_keyword_span.is_some()
                {
                    return Err(ParseError::new(
                        next_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "APPLY must be preceded by CROSS or OUTER".to_string(),
                        },
                    ));
                }

                apply = true;
            }
        }

        if !saw_any {
            Ok(None)
        } else {
            // Enforce Snowflake's DIRECTED rule: except for CROSS, DIRECTED
            // must appear with an explicit join type keyword.
            if directed_keyword_span.is_some()
                && !saw_explicit_type
                && !matches!(kind, crate::ast::AstJoinKind::Cross)
            {
                return Err(ParseError::new(
                    Span {
                        start: modifier_span_start,
                        end: modifier_span_start,
                    },
                    ParseErrorKind::InvalidSyntax {
                        message: "DIRECTED must be used with LEFT, RIGHT, FULL, or CROSS JOIN"
                            .to_string(),
                    },
                ));
            }
            // Handle bare NATURAL JOIN without an explicit side keyword by
            // defaulting it to NATURAL INNER JOIN.
            let final_kind = if natural && matches!(kind, crate::ast::AstJoinKind::Inner) {
                crate::ast::AstJoinKind::NaturalInner
            } else {
                kind
            };
            Ok(Some((
                final_kind,
                apply,
                directed_keyword_span,
                lateral_keyword_span,
                asof_keyword_span,
                modifier_span_start,
            )))
        }
    }

    /// The join kind `SEMI` or `ANTI` at `tok` names, where the dialect
    /// reads the word as a join keyword, never a table alias (Databricks).
    fn semi_or_anti_at(&self, tok: &Token) -> Option<crate::ast::AstJoinKind> {
        let kind = if self.is_word(Some(tok), "SEMI") {
            crate::ast::AstJoinKind::LeftSemi
        } else if self.is_word(Some(tok), "ANTI") {
            crate::ast::AstJoinKind::LeftAnti
        } else {
            return None;
        };
        (!self
            .dialect
            .keyword_can_be_unquoted_alias(tok.lexeme(self.source)))
        .then_some(kind)
    }

    /// Whether `tok` is MySQL's `STRAIGHT_JOIN`, written in place of `JOIN`,
    /// where the dialect reads it as a keyword, never a table alias.
    fn is_straight_join(&self, tok: &Token) -> bool {
        self.is_word(Some(tok), "STRAIGHT_JOIN")
            && !self
                .dialect
                .keyword_can_be_unquoted_alias(tok.lexeme(self.source))
    }

    /// The T-SQL join hint the word `tok` names (`LOOP`, `HASH`, `MERGE`,
    /// `REMOTE`), if it names one.
    pub(crate) fn join_hint_kind(&self, tok: &Token) -> Option<AstJoinHintKind> {
        let is = |word: &str| self.is_word(Some(tok), word);
        if is("LOOP") {
            Some(AstJoinHintKind::Loop)
        } else if is("HASH") {
            Some(AstJoinHintKind::Hash)
        } else if is("MERGE") {
            Some(AstJoinHintKind::Merge)
        } else if is("REMOTE") {
            Some(AstJoinHintKind::Remote)
        } else {
            None
        }
    }

    /// The join hint at token `at`, where `JOIN` follows it: T-SQL writes
    /// one between a join's type and `JOIN` (`INNER HASH JOIN`).
    fn join_hint_at(&self, at: usize) -> Option<AstJoinHint> {
        let tok = self.tokens.get(at)?;
        let kind = self.join_hint_kind(tok)?;
        let joins = self
            .tokens
            .get(at + 1)
            .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Join)));
        joins.then_some(AstJoinHint {
            kind,
            span: tok.span,
        })
    }

    /// Parse MATCH_CONDITION clause for ASOF JOIN
    /// Syntax: MATCH_CONDITION ( comparison_expr )
    fn parse_match_condition(&mut self) -> Option<crate::ast::AstMatchCondition> {
        // Look for MATCH_CONDITION keyword (case-insensitive identifier)
        let tok = self.peek()?;

        // MATCH_CONDITION is not a reserved keyword in lexer, check as identifier
        let is_match_condition = match &tok.kind {
            TokenKind::Identifier { .. } => tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("MATCH_CONDITION"),
            _ => false,
        };

        if !is_match_condition {
            return None;
        }

        let match_kw_start = tok.span.start;
        self.advance(); // consume MATCH_CONDITION

        // Expect opening parenthesis
        let lparen = self.peek()?;
        if !matches!(
            lparen.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
        ) {
            return None;
        }
        self.advance(); // consume '('

        // Parse the comparison expression with error recovery
        let condition = self.parse_expr_with_recovery().ok()?;

        // Expect closing parenthesis
        let rparen = self.peek()?;
        if !matches!(
            rparen.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
        ) {
            return None;
        }
        let match_kw_end = rparen.span.end;
        self.advance(); // consume ')'

        Some(crate::ast::AstMatchCondition {
            node_id: self.id_gen.next(),
            condition,
            span: Span {
                start: match_kw_start,
                end: match_kw_end,
            },
        })
    }

    pub(crate) fn parse_join_chain(&mut self, base: &mut AstTableRef) -> ParseResult<()> {
        self.parse_joins_onto(JoinChain {
            joins: &mut base.joins,
            fragments: &mut base.suffix_inline_fragments,
            end: &mut base.span.end,
        })
    }

    /// The joins written at the current token, with no table before them
    /// to read them onto: a pipe's `|> JOIN`, the joins a template block
    /// writes. The inline fragments after them are not kept.
    #[allow(clippy::vec_box)] // the AST holds its joins boxed
    pub(crate) fn parse_joins(&mut self) -> ParseResult<Vec<Box<AstJoin>>> {
        let mut joins = Vec::new();
        let mut fragments = Vec::new();
        let mut end = self.current_span().start;
        self.parse_joins_onto(JoinChain {
            joins: &mut joins,
            fragments: &mut fragments,
            end: &mut end,
        })?;
        Ok(joins)
    }

    /// The joins written at the current token, read onto `chain`.
    fn parse_joins_onto(&mut self, chain: JoinChain<'_>) -> ParseResult<()> {
        loop {
            let InlineFragmentCollection {
                fragments: mut prefix_inline_fragments,
            } = self.collect_leading_inline_fragments();

            let first_tok = match self.peek() {
                Some(t) => t,
                None => {
                    // No more tokens; attach any collected inline fragments to the base table
                    chain.fragments.extend(prefix_inline_fragments);
                    if let Some(last) = chain.fragments.last() {
                        *chain.end = (*chain.end).max(last.span.end);
                    }
                    break;
                }
            };
            // Databricks / Spark `LATERAL VIEW [OUTER] generator(...)`: the
            // generator's rows joined to each row before it, as a lateral
            // cross join (`OUTER`: a left one, keeping rows it yields none
            // for).
            if matches!(first_tok.kind, TokenKind::Keyword(Keyword::Lateral))
                && self
                    .peek_ahead(1)
                    .is_some_and(|tok| matches!(tok.kind, TokenKind::Keyword(Keyword::View)))
            {
                let lateral_span = self
                    .advance()
                    .expect_invariant("LATERAL confirmed by peek")
                    .span;
                let view_start = self.peek().map_or(lateral_span.end, |t| t.span.start);
                let clause = self.parse_lateral_view_clause()?;
                // `VIEW [OUTER]`: from the word after LATERAL to the call.
                let view_end = self.tokens[..self.idx]
                    .iter()
                    .rev()
                    .find(|t| t.span.end <= clause.call.span().start)
                    .map_or(view_start, |t| t.span.end);
                let kind = match clause.outer {
                    true => crate::ast::AstJoinKind::LeftOuter,
                    false => crate::ast::AstJoinKind::Cross,
                };
                let mut span_end = clause.end;
                let right = self.lateral_view_table_ref(clause);
                let InlineFragmentCollection {
                    fragments: suffix_inline_fragments,
                } = self.collect_trailing_inline_fragments();
                if let Some(last) = suffix_inline_fragments.last() {
                    span_end = span_end.max(last.span.end);
                }
                chain.joins.push(Box::new(crate::ast::AstJoin {
                    node_id: self.id_gen.next(),
                    kind,
                    apply_keyword_span: None,
                    directed_keyword_span: None,
                    lateral_keyword_span: Some(lateral_span),
                    lateral_view_span: Some(Span {
                        start: view_start,
                        end: view_end,
                    }),
                    asof_keyword_span: None,
                    straight_join_span: None,
                    join_hint: None,
                    match_condition: None,
                    prefix_inline_fragments,
                    right,
                    constraint: crate::ast::AstJoinConstraint::None,
                    nearest: None,
                    read_order: None,
                    suffix_inline_fragments,
                    span: Span {
                        start: lateral_span.start,
                        end: span_end,
                    },
                }));
                *chain.end = (*chain.end).max(span_end);
                continue;
            }

            // If we see a bare DIRECTED followed by JOIN, treat it as a
            // hard syntax error scenario at the SELECT level. The join-chain
            // helper itself just stops; the caller (SELECT parser) will see
            // that a dangling JOIN keyword remains and fail the whole parse.
            if matches!(first_tok.kind, TokenKind::Keyword(Keyword::Directed)) {
                // Look ahead for JOIN after DIRECTED.
                let save_idx = self.idx;
                let _ = self.advance();
                let after = self.peek();
                self.idx = save_idx;
                if let Some(tok) = after {
                    if matches!(tok.kind, TokenKind::Keyword(Keyword::Join)) {
                        // Break on DIRECTED JOIN pattern
                        break;
                    }
                }
            }

            // A set operation's mode (`FULL UNION ALL BY NAME`) ends the
            // FROM clause.
            if self.set_mode_at(self.idx).is_some() {
                chain.fragments.extend(prefix_inline_fragments);
                break;
            }

            // Check for bare JOIN keyword (without modifiers)
            let is_bare_join = matches!(first_tok.kind, TokenKind::Keyword(Keyword::Join))
                || self.is_straight_join(first_tok);

            let (
                kind,
                apply,
                directed_keyword_span,
                lateral_keyword_span,
                asof_keyword_span,
                modifier_span_start,
            ) = if is_bare_join {
                // Bare JOIN defaults to INNER JOIN
                (
                    crate::ast::AstJoinKind::Inner,
                    false,
                    None,
                    None,
                    None,
                    first_tok.span.start,
                )
            } else {
                match self.parse_join_modifiers() {
                    Ok(Some(v)) => v,
                    Ok(None) => {
                        // Not a JOIN; stash any inline fragments onto the base and stop
                        chain.fragments.extend(prefix_inline_fragments);
                        if let Some(last) = chain.fragments.last() {
                            *chain.end = (*chain.end).max(last.span.end);
                        }
                        break;
                    }
                    Err(e) => return Err(e),
                }
            };

            let typed = matches!(
                kind,
                crate::ast::AstJoinKind::Inner
                    | crate::ast::AstJoinKind::LeftOuter
                    | crate::ast::AstJoinKind::RightOuter
                    | crate::ast::AstJoinKind::FullOuter
            );
            let join_hint = (typed && !is_bare_join && !apply)
                .then(|| self.join_hint_at(self.idx))
                .flatten();
            if join_hint.is_some() {
                self.advance();
            }

            let join_kw = match self.peek() {
                Some(t) => t,
                None => {
                    chain.fragments.extend(prefix_inline_fragments);
                    if let Some(last) = chain.fragments.last() {
                        *chain.end = (*chain.end).max(last.span.end);
                    }
                    break;
                }
            };
            let expect_apply = apply;
            let straight_join = self.is_straight_join(join_kw);
            let is_join_keyword =
                matches!(join_kw.kind, TokenKind::Keyword(Keyword::Join)) || straight_join;
            let is_apply_ident = matches!(join_kw.kind, TokenKind::Identifier { .. })
                && join_kw.lexeme(self.source).eq_ignore_ascii_case("APPLY");

            if (!expect_apply && !is_join_keyword) || (expect_apply && !is_apply_ident) {
                // Not actually a JOIN, rewind not supported so just stop.
                chain.fragments.extend(prefix_inline_fragments);
                if let Some(last) = chain.fragments.last() {
                    *chain.end = (*chain.end).max(last.span.end);
                }
                break;
            }
            let join_op_tok = self
                .advance()
                .expect_invariant("JOIN/APPLY token should be available after peek"); // consume JOIN or APPLY
                                                                                      // Collect inline fragments between JOIN keyword and table factor
            let InlineFragmentCollection {
                fragments: join_mid_inline_fragments,
            } = self.collect_leading_inline_fragments();
            if !join_mid_inline_fragments.is_empty() {
                prefix_inline_fragments.extend(join_mid_inline_fragments);
            }
            // Right-hand table: reuse table-factor parser so joins can target
            // subqueries or aliased tables in future extensions.
            let mut right = match self.parse_join_right_factor(Span {
                start: modifier_span_start,
                end: join_kw.span.end,
            }) {
                Ok(Some(t)) => t,
                Ok(None) => {
                    // No table reference found
                    return Err(ParseError::new(
                        join_kw.span,
                        ParseErrorKind::InvalidSyntax {
                            message: if expect_apply {
                                "Expected table reference after APPLY keyword".to_string()
                            } else {
                                "Expected table reference after JOIN keyword".to_string()
                            },
                        },
                    ));
                }
                Err(e) => {
                    return Err(e);
                }
            };

            // For ASOF JOIN, try to parse optional MATCH_CONDITION before ON/USING
            let is_asof = matches!(kind, crate::ast::AstJoinKind::Asof);
            let match_condition = if is_asof {
                self.parse_match_condition().map(Box::new)
            } else {
                None
            };

            // The right table as written: its clauses and wrapper, which its
            // span covers, and the wrapper's result alias.
            let mut span_end = [
                Some(right.source.span().end),
                Some(right.span.end),
                right.alias.as_ref().map(|alias| alias.span.end),
                right.result_alias.as_ref().map(|alias| alias.span.end),
                right
                    .result_alias_columns
                    .as_ref()
                    .and_then(|columns| columns.last())
                    .map(|column| column.span.end),
            ]
            .into_iter()
            .flatten()
            .fold(0, u32::max);

            // Consume inline fragments between table factor and join condition keywords
            let InlineFragmentCollection {
                fragments: between_table_and_constraint,
            } = self.collect_leading_inline_fragments();
            let fragments_between = !between_table_and_constraint.is_empty();
            if fragments_between {
                prefix_inline_fragments.extend(between_table_and_constraint);
            }

            // `a JOIN b JOIN c ON … ON …`: joins written after a right side
            // with no condition of its own are its joins where a condition
            // for this join follows them; otherwise they are this chain's.
            let mut joins_after = Vec::new();
            let mut fragments_after = Vec::new();
            if !expect_apply
                && !fragments_between
                && matches!(
                    kind,
                    crate::ast::AstJoinKind::Inner
                        | crate::ast::AstJoinKind::LeftOuter
                        | crate::ast::AstJoinKind::RightOuter
                        | crate::ast::AstJoinKind::FullOuter
                )
                && self.peek().is_some_and(|tok| {
                    matches!(
                        tok.kind,
                        TokenKind::Keyword(
                            Keyword::Join
                                | Keyword::Inner
                                | Keyword::Left
                                | Keyword::Right
                                | Keyword::Full
                                | Keyword::Cross
                                | Keyword::Natural
                                | Keyword::Outer
                                | Keyword::Asof
                                | Keyword::Directed
                        )
                    )
                })
            {
                let _depth = self.track_depth("join chain")?;
                let joins_before = right.joins.len();
                let fragments_before = right.suffix_inline_fragments.len();
                let end_before = right.span.end;
                self.parse_join_chain(&mut right)?;
                let closed = self.peek().is_some_and(|tok| {
                    matches!(tok.kind, TokenKind::Keyword(Keyword::On | Keyword::Using))
                });
                if !closed {
                    joins_after = right.joins.split_off(joins_before);
                    fragments_after = right.suffix_inline_fragments.split_off(fragments_before);
                    right.span.end = end_before;
                }
            }

            // Databricks `{ APPROX | EXACT } NEAREST [ <count> ] BY { DISTANCE |
            // SIMILARITY } <expr>`.
            let nearest = if (self.word_at(self.idx, "APPROX") || self.word_at(self.idx, "EXACT"))
                && self.word_at(self.idx + 1, "NEAREST")
            {
                let exact = self.word_at(self.idx, "EXACT");
                let start = self.tokens[self.idx].span.start;
                self.idx += 2; // APPROX | EXACT, NEAREST
                let count = if self.word_at(self.idx, "BY") {
                    None
                } else {
                    Some(Box::new(self.parse_add_expr_in_mode()?))
                };
                if !self.word_at(self.idx, "BY") {
                    return Err(ParseError::new(
                        self.current_span(),
                        ParseErrorKind::InvalidSyntax {
                            message: "expected BY after NEAREST".to_string(),
                        },
                    ));
                }
                self.advance(); // BY
                let similarity = self.word_at(self.idx, "SIMILARITY");
                if !similarity && !self.word_at(self.idx, "DISTANCE") {
                    return Err(ParseError::new(
                        self.current_span(),
                        ParseErrorKind::InvalidSyntax {
                            message: "expected DISTANCE or SIMILARITY after NEAREST … BY"
                                .to_string(),
                        },
                    ));
                }
                self.advance(); // DISTANCE | SIMILARITY
                let expr = self.parse_expr_in_mode()?;
                span_end = expr.span().end;
                Some(Box::new(crate::ast::AstJoinNearest {
                    exact,
                    count,
                    similarity,
                    span: Span {
                        start,
                        end: expr.span().end,
                    },
                    expr: Box::new(expr),
                }))
            } else {
                None
            };

            // Optional join condition: ON <expr> or USING(...).
            let mut constraint = crate::ast::AstJoinConstraint::None;
            if !expect_apply {
                if let Some(next) = self.peek() {
                    match &next.kind {
                        TokenKind::Keyword(Keyword::On) => {
                            let _on_tok = self
                                .advance()
                                .expect_invariant("ON token available after peek");
                            match self.parse_expr_in_mode() {
                                Ok(expr) => {
                                    span_end = expr.span().end;
                                    constraint = crate::ast::AstJoinConstraint::On(Box::new(expr));
                                }
                                Err(e) => {
                                    return Err(e);
                                }
                            }
                        }
                        TokenKind::Keyword(Keyword::Using) => {
                            // Minimal USING parser: USING (col1, col2, ...)
                            let using_tok = self
                                .advance()
                                .expect_invariant("USING token available after peek");

                            // Expect opening parenthesis
                            let lp = match self.advance() {
                                Some(t) => t,
                                None => {
                                    return Err(ParseError::unexpected_eof(
                                        using_tok.span,
                                        vec!["(".to_string()],
                                    ));
                                }
                            };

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

                            let mut cols = Vec::new();

                            let rparen_span = loop {
                                let tok = match self.peek() {
                                    Some(t) => t,
                                    None => {
                                        return Err(ParseError::unexpected_eof(
                                            lp.span,
                                            vec!["identifier or )".to_string()],
                                        ));
                                    }
                                };

                                match &tok.kind {
                                    _ if self.can_be_identifier_token(tok) => {
                                        let ident_tok = self.advance().expect_invariant(
                                            "Identifier should be available after peek",
                                        );
                                        cols.push(AstIdentifier {
                                            node_id: self.id_gen.next(),
                                            span: ident_tok.span,
                                            kind: crate::ast::AstIdentifierKind::Name,
                                            templated: None,
                                        });
                                    }
                                    TokenKind::Punctuation(crate::lexer::Punctuation::Comma) => {
                                        let _ = self.advance();
                                        continue;
                                    }
                                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                                        let rparen_tok = self
                                            .advance()
                                            .expect_invariant("')' should be available after peek");
                                        break rparen_tok.span;
                                    }
                                    _ => {
                                        return Err(ParseError::unexpected_token(
                                            tok.span,
                                            vec![
                                                "identifier".to_string(),
                                                ",".to_string(),
                                                ")".to_string(),
                                            ],
                                            Parser::token_description(tok, self.source),
                                        ));
                                    }
                                }
                            };
                            span_end = rparen_span.end;

                            if cols.is_empty() {
                                return Err(ParseError::new(
                                    Span {
                                        start: using_tok.span.start,
                                        end: span_end,
                                    },
                                    ParseErrorKind::InvalidSyntax {
                                        message: "USING clause requires at least one column"
                                            .to_string(),
                                    },
                                ));
                            }

                            // PostgreSQL `USING (…) AS <alias>`.
                            let alias = match (self.peek(), self.tokens.get(self.idx + 1)) {
                                (Some(as_tok), Some(name))
                                    if as_tok.kind == TokenKind::Keyword(Keyword::As)
                                        && self.can_be_identifier_token(name) =>
                                {
                                    let as_span = as_tok.span;
                                    self.advance().expect_invariant("AS confirmed by peek");
                                    let name = self
                                        .take_alias()
                                        .expect_invariant("name confirmed by peek");
                                    span_end = name.span.end;
                                    Some(crate::ast::AstJoinUsingAlias { as_span, name })
                                }
                                (Some(_) | None, Some(_) | None) => None,
                            };
                            constraint =
                                crate::ast::AstJoinConstraint::Using(crate::ast::AstJoinUsing {
                                    using_span: using_tok.span,
                                    lparen_span: lp.span,
                                    columns: cols,
                                    rparen_span,
                                    alias,
                                });
                        }
                        _ => {}
                    }
                }
            }

            // Snowflake `{ FIRST | LAST } ( <alias> )` after a directed join.
            let read_order = match (
                self.word_at(self.idx, "FIRST") || self.word_at(self.idx, "LAST"),
                self.tokens.get(self.idx + 1),
                self.tokens.get(self.idx + 2),
                self.tokens.get(self.idx + 3),
            ) {
                (true, Some(open), Some(alias), Some(close))
                    if open.kind == TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                        && self.can_be_identifier_token(alias)
                        && close.kind
                            == TokenKind::Punctuation(crate::lexer::Punctuation::RParen) =>
                {
                    let first = self.word_at(self.idx, "FIRST");
                    let start = self
                        .advance()
                        .expect_invariant("FIRST / LAST confirmed")
                        .span
                        .start;
                    self.advance(); // (
                    let alias = self.take_alias().expect_invariant("alias confirmed");
                    let end = self.advance().expect_invariant(") confirmed").span.end;
                    span_end = end;
                    Some(crate::ast::AstJoinReadOrder {
                        first,
                        alias,
                        span: Span { start, end },
                    })
                }
                (true | false, Some(_) | None, Some(_) | None, Some(_) | None) => None,
            };

            let InlineFragmentCollection {
                fragments: suffix_inline_fragments,
            } = self.collect_trailing_inline_fragments();
            if let Some(last) = suffix_inline_fragments.last() {
                span_end = span_end.max(last.span.end);
            }

            let span = Span {
                start: modifier_span_start,
                end: span_end,
            };

            let join = crate::ast::AstJoin {
                node_id: self.id_gen.next(),
                kind,
                apply_keyword_span: if expect_apply {
                    Some(join_op_tok.span)
                } else {
                    None
                },
                directed_keyword_span,
                lateral_keyword_span,
                lateral_view_span: None,
                asof_keyword_span,
                straight_join_span: straight_join.then_some(join_op_tok.span),
                join_hint,
                match_condition, // Use the parsed MATCH_CONDITION
                prefix_inline_fragments,
                right,
                constraint,
                nearest,
                read_order,
                suffix_inline_fragments,
                span,
            };
            *chain.end = (*chain.end).max(span_end);
            chain.joins.push(Box::new(join));
            if let Some(last) = joins_after.last() {
                *chain.end = (*chain.end).max(last.span.end);
            }
            chain.joins.extend(joins_after);
            if let Some(last) = fragments_after.last() {
                *chain.end = (*chain.end).max(last.span.end);
            }
            chain.fragments.extend(fragments_after);
        }
        Ok(())
    }

    // ── T-SQL Table Hints ──────────────────────────────────────────────────

    /// Try to parse a T-SQL table hint clause: `WITH (<hint> [, <hint>] ...)`
    ///
    /// Returns `Ok(None)` if the next tokens are not `WITH (` in MSSQL dialect.
    /// This uses dialect branching because `WITH` conflicts with CTE syntax.
    /// Parse MySQL index hints after a table reference (dialect-gated):
    /// `{USE|FORCE|IGNORE} {INDEX|KEY} [FOR {JOIN|ORDER BY|GROUP BY}]
    /// (idx, ...)`, space-separated list. `USE` is a keyword; FORCE/IGNORE
    /// lex as identifiers (alias capture stops at them via
    /// `is_clause_boundary_keyword`). `USE INDEX ()` (empty list) and
    /// `PRIMARY` as an index name are legal.
    /// MySQL partition selection on a table reference:
    /// `tbl PARTITION (p0, p1) [[AS] alias]`. Recognized only when PARTITION
    /// is immediately followed by `(` — window/DDL `PARTITION BY` is followed
    /// by BY, never `(` (dialect-gated inside).
    pub(crate) fn try_parse_partition_selection(
        &mut self,
    ) -> crate::error::ParseResult<Option<Box<crate::ast::AstPartitionSelection>>> {
        use crate::error::ExpectInvariant;
        use crate::lexer::{Punctuation, TokenKind};

        if !self.dialect.supports_table_partition_selection() {
            return Ok(None);
        }
        let Some(head) = self.peek() else {
            return Ok(None);
        };
        if !matches!(head.kind, TokenKind::Keyword(Keyword::Partition)) {
            return Ok(None);
        }
        let lparen_ahead = self
            .peek_ahead(1)
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
        if !lparen_ahead {
            return Ok(None);
        }

        let partition_kw_span = self
            .advance()
            .expect_invariant("PARTITION confirmed by peek")
            .span;
        let lparen_span = self
            .advance()
            .expect_invariant("LParen confirmed by peek_ahead")
            .span;

        let mut partition_name_spans: Vec<Span> = Vec::new();
        loop {
            let tok = self.peek().ok_or_else(|| {
                ParseError::new(
                    lparen_span,
                    ParseErrorKind::UnexpectedEof {
                        expected: vec!["partition name or ')'".to_string()],
                    },
                )
            })?;
            match &tok.kind {
                TokenKind::Punctuation(Punctuation::RParen) => break,
                TokenKind::Punctuation(Punctuation::Comma) => {
                    self.advance();
                }
                _ if self.can_be_identifier_token(tok) => {
                    let name_tok = self.advance().expect_invariant("just peeked identifier");
                    partition_name_spans.push(name_tok.span);
                }
                _ => {
                    return Err(ParseError::unexpected_token(
                        tok.span,
                        vec!["partition name".to_string(), ")".to_string()],
                        Parser::token_description(tok, self.source),
                    ));
                }
            }
        }
        let rparen_span = self
            .advance()
            .expect_invariant("RParen confirmed by peek")
            .span;

        Ok(Some(Box::new(crate::ast::AstPartitionSelection {
            node_id: self.id_gen.next(),
            partition_kw_span,
            lparen_span,
            partition_name_spans,
            rparen_span,
            span: Span {
                start: partition_kw_span.start,
                end: rparen_span.end,
            },
        })))
    }

    #[allow(clippy::box_collection)] // the type of `AstTableRef::index_hints`: one pointer when absent
    pub(crate) fn try_parse_index_hints(
        &mut self,
    ) -> crate::error::ParseResult<Option<Box<Vec<crate::ast::AstIndexHint>>>> {
        use crate::ast::{AstIndexHint, AstIndexHintKind, AstIndexHintScope};
        use crate::error::ExpectInvariant;
        use crate::lexer::{Punctuation, TokenKind};

        if !self.dialect.supports_index_hints() {
            return Ok(None);
        }

        let mut hints: Vec<AstIndexHint> = Vec::new();
        while let Some(head) = self.peek() {
            // Hint head: USE (keyword) or FORCE/IGNORE (unquoted identifier),
            // followed by INDEX (identifier) or KEY (keyword).
            let kind = match &head.kind {
                TokenKind::Keyword(Keyword::Use) => Some(AstIndexHintKind::Use),
                TokenKind::Identifier {
                    kind: crate::lexer::IdentifierKind::Unquoted,
                    ..
                } => {
                    let lex = head.lexeme(self.source);
                    if lex.eq_ignore_ascii_case("FORCE") {
                        Some(AstIndexHintKind::Force)
                    } else if lex.eq_ignore_ascii_case("IGNORE") {
                        Some(AstIndexHintKind::Ignore)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let Some(kind) = kind else { break };
            let next_is_index_word = self.peek_ahead(1).is_some_and(|t| match &t.kind {
                TokenKind::Keyword(Keyword::Key) => true,
                TokenKind::Identifier {
                    kind: crate::lexer::IdentifierKind::Unquoted,
                    ..
                } => t.lexeme(self.source).eq_ignore_ascii_case("INDEX"),
                _ => false,
            });
            if !next_is_index_word {
                break;
            }

            let kind_tok = self
                .advance()
                .expect_invariant("hint head confirmed by peek");
            let kind_span = kind_tok.span;
            let index_kw_span = self
                .advance()
                .expect_invariant("INDEX/KEY confirmed by peek_ahead")
                .span;

            // Optional scope: FOR JOIN | FOR ORDER BY | FOR GROUP BY.
            let mut scope: Option<(AstIndexHintScope, Span)> = None;
            if let Some(for_tok) = self.peek() {
                if matches!(for_tok.kind, TokenKind::Keyword(Keyword::For)) {
                    let for_span = for_tok.span;
                    self.advance(); // FOR
                    let scope_tok = self.peek().ok_or_else(|| {
                        crate::error::ParseError::unexpected_eof(
                            self.current_span(),
                            vec!["JOIN".into(), "ORDER BY".into(), "GROUP BY".into()],
                        )
                    })?;
                    let (scope_kind, needs_by) = match &scope_tok.kind {
                        TokenKind::Keyword(Keyword::Join) => (AstIndexHintScope::Join, false),
                        TokenKind::Keyword(Keyword::Order) => (AstIndexHintScope::OrderBy, true),
                        TokenKind::Keyword(Keyword::Group) => (AstIndexHintScope::GroupBy, true),
                        _ => {
                            return Err(crate::error::ParseError::unexpected_token(
                                scope_tok.span,
                                vec!["JOIN".into(), "ORDER BY".into(), "GROUP BY".into()],
                                Parser::token_description(scope_tok, self.source),
                            ));
                        }
                    };
                    let mut scope_end = self
                        .advance()
                        .expect_invariant("scope keyword confirmed by peek")
                        .span
                        .end;
                    if needs_by {
                        let by_tok = self.peek().ok_or_else(|| {
                            crate::error::ParseError::unexpected_eof(
                                self.current_span(),
                                vec!["BY".into()],
                            )
                        })?;
                        if !matches!(by_tok.kind, TokenKind::Keyword(Keyword::By)) {
                            return Err(crate::error::ParseError::unexpected_token(
                                by_tok.span,
                                vec!["BY".into()],
                                Parser::token_description(by_tok, self.source),
                            ));
                        }
                        scope_end = self
                            .advance()
                            .expect_invariant("BY confirmed by peek")
                            .span
                            .end;
                    }
                    scope = Some((
                        scope_kind,
                        Span {
                            start: for_span.start,
                            end: scope_end,
                        },
                    ));
                }
            }

            // Parenthesized index list (empty is legal for USE).
            let lparen_tok = self.peek().ok_or_else(|| {
                crate::error::ParseError::unexpected_eof(self.current_span(), vec!["(".into()])
            })?;
            if !matches!(lparen_tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                return Err(crate::error::ParseError::unexpected_token(
                    lparen_tok.span,
                    vec!["(".into()],
                    Parser::token_description(lparen_tok, self.source),
                ));
            }
            let lparen_span = self
                .advance()
                .expect_invariant("LParen confirmed by peek")
                .span;

            let mut index_name_spans: Vec<Span> = Vec::new();
            loop {
                let tok = self.peek().ok_or_else(|| {
                    crate::error::ParseError::unexpected_eof(
                        self.current_span(),
                        vec![")".into(), "index name".into()],
                    )
                })?;
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                    break;
                }
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                    self.advance();
                    continue;
                }
                // Index names are identifiers; PRIMARY (keyword) is legal.
                if self.can_be_identifier_token(tok)
                    || matches!(tok.kind, TokenKind::Keyword(Keyword::Primary))
                {
                    let name_tok = self
                        .advance()
                        .expect_invariant("index name confirmed by peek");
                    index_name_spans.push(name_tok.span);
                    continue;
                }
                return Err(crate::error::ParseError::unexpected_token(
                    tok.span,
                    vec![")".into(), "index name".into()],
                    Parser::token_description(tok, self.source),
                ));
            }
            let rparen_span = self
                .advance()
                .expect_invariant("RParen confirmed by peek")
                .span;

            hints.push(AstIndexHint {
                node_id: self.id_gen.next(),
                kind,
                kind_span,
                index_kw_span,
                scope,
                lparen_span,
                index_name_spans,
                rparen_span,
                span: Span {
                    start: kind_span.start,
                    end: rparen_span.end,
                },
            });
        }

        if hints.is_empty() {
            Ok(None)
        } else {
            Ok(Some(Box::new(hints)))
        }
    }

    /// Whether the current token opens a hint list T-SQL takes without
    /// `WITH`: `(`, one or more such hints ([`hint_written_without_with`])
    /// separated by commas, `)`. Where the dialect has no table hints it
    /// never does, and `name(…)` is a call.
    pub(crate) fn at_hint_list_without_with(&self) -> bool {
        use crate::lexer::{Punctuation, TokenKind};
        if !self.dialect.supports_table_hints()
            || !self
                .peek()
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
        {
            return false;
        }
        let mut k = 1;
        loop {
            let Some(hint) = self.peek_ahead(k) else {
                return false;
            };
            if !hint_written_without_with(&classify_simple_table_hint_keyword(
                hint.lexeme(self.source),
            )) {
                return false;
            }
            match self.peek_ahead(k + 1).map(|t| &t.kind) {
                Some(TokenKind::Punctuation(Punctuation::RParen)) => return true,
                Some(TokenKind::Punctuation(Punctuation::Comma)) => k += 2,
                Some(
                    TokenKind::Punctuation(
                        Punctuation::LParen
                        | Punctuation::LBracket
                        | Punctuation::RBracket
                        | Punctuation::LCurly
                        | Punctuation::RCurly
                        | Punctuation::Semi
                        | Punctuation::Dot
                        | Punctuation::Colon,
                    )
                    | TokenKind::Keyword(_)
                    | TokenKind::Identifier { .. }
                    | TokenKind::Literal(_)
                    | TokenKind::Operator(_)
                    | TokenKind::LineComment
                    | TokenKind::BlockComment
                    | TokenKind::JinjaComment
                    | TokenKind::JinjaExprOpen
                    | TokenKind::JinjaExprClose
                    | TokenKind::JinjaStmtOpen
                    | TokenKind::JinjaStmtClose
                    | TokenKind::JinjaPipe
                    | TokenKind::JinjaTilde
                    | TokenKind::JinjaDoubleStar
                    | TokenKind::JinjaDoubleSlash
                    | TokenKind::JinjaDoubleEq
                    | TokenKind::JinjaAnd
                    | TokenKind::JinjaOr
                    | TokenKind::JinjaNot
                    | TokenKind::JinjaIn
                    | TokenKind::JinjaIs
                    | TokenKind::JinjaTrue
                    | TokenKind::JinjaFalse
                    | TokenKind::JinjaNull
                    | TokenKind::JinjaIf
                    | TokenKind::JinjaElif
                    | TokenKind::JinjaElse
                    | TokenKind::JinjaEndIf
                    | TokenKind::JinjaFor
                    | TokenKind::JinjaEndFor
                    | TokenKind::JinjaSet
                    | TokenKind::JinjaEndSet
                    | TokenKind::JinjaDocs
                    | TokenKind::JinjaEndDocs
                    | TokenKind::JinjaFilter
                    | TokenKind::JinjaEndFilter
                    | TokenKind::JinjaCall
                    | TokenKind::JinjaEndCall
                    | TokenKind::Placeholder
                    | TokenKind::Eof
                    | TokenKind::Unknown,
                )
                | None => return false,
            }
        }
    }

    /// The table hint list at the current token: `WITH (…)`, or where
    /// `introducer` allows it a list T-SQL takes without `WITH`, whose
    /// `with_keyword_span` is `None`.
    pub(crate) fn try_parse_table_hint_clause(
        &mut self,
        introducer: HintIntroducer,
    ) -> crate::error::ParseResult<Option<Box<crate::ast::AstTableHintClause>>> {
        use crate::lexer::{Keyword, Punctuation, TokenKind};

        // Only parse table hints in dialects that support them (MSSQL/T-SQL)
        if !self.dialect.supports_table_hints() {
            return Ok(None);
        }

        // Disambiguate: WITH ( = table hints, WITH identifier = CTE
        let after_with = match (self.peek(), self.peek_ahead(1)) {
            (Some(with_tok), Some(next_tok)) => {
                matches!(with_tok.kind, TokenKind::Keyword(Keyword::With))
                    && matches!(next_tok.kind, TokenKind::Punctuation(Punctuation::LParen))
            }
            _ => false,
        };

        let with_keyword_span = if after_with {
            Some(
                self.advance()
                    .expect_invariant("WITH keyword confirmed by peek")
                    .span,
            )
        } else if introducer == HintIntroducer::WithOrParentheses
            && self.at_hint_list_without_with()
        {
            None
        } else {
            return Ok(None);
        };

        // Consume (
        let lparen_tok = self.advance().expect_invariant("LParen confirmed by peek");
        let start = with_keyword_span.unwrap_or(lparen_tok.span).start;

        // Parse comma-separated hints
        let mut hints = Vec::new();
        while let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                break;
            }

            let hint = self.parse_single_table_hint()?;
            hints.push(hint);

            // A comma separates hints, or a space, the deprecated spelling
            // SQL Server still reads (`WITH (HOLDLOCK TABLOCKX)`): the next
            // hint is a word.
            let Some(tok) = self.peek() else {
                break;
            };
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                self.advance(); // consume comma
                continue;
            }
            if !matches!(
                tok.kind,
                TokenKind::Identifier { .. } | TokenKind::Keyword(_)
            ) {
                break;
            }
        }

        // Consume )
        let rparen_tok = self.peek().ok_or_else(|| {
            crate::error::ParseError::new(
                self.current_span(),
                crate::error::ParseErrorKind::InvalidSyntax {
                    message: "Expected ')' to close table hint clause".to_string(),
                },
            )
        })?;
        if !matches!(rparen_tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
            return Err(crate::error::ParseError::unexpected_token(
                rparen_tok.span,
                vec![")".to_string()],
                crate::parser::core::Parser::token_description(rparen_tok, self.source),
            ));
        }
        let rparen_tok = self.advance().expect_invariant("RParen confirmed");

        let span = Span {
            start,
            end: rparen_tok.span.end,
        };

        Ok(Some(Box::new(crate::ast::AstTableHintClause {
            node_id: self.id_gen.next(),
            with_keyword_span,
            hints,
            span,
        })))
    }

    /// Parse a single table hint inside `WITH (...)`.
    ///
    /// Handles:
    /// - Simple hints: NOLOCK, UPDLOCK, HOLDLOCK, ROWLOCK, TABLOCK, TABLOCKX,
    ///   PAGLOCK, XLOCK, READPAST, READCOMMITTED, READCOMMITTEDLOCK,
    ///   READUNCOMMITTED, REPEATABLEREAD, SERIALIZABLE, SNAPSHOT, NOWAIT,
    ///   NOEXPAND, FORCESCAN, KEEPIDENTITY, KEEPDEFAULTS, IGNORE_CONSTRAINTS,
    ///   IGNORE_TRIGGERS
    /// - INDEX(val, ...) or INDEX = (val)
    /// - FORCESEEK or FORCESEEK(index(col, ...))
    /// - SPATIAL_WINDOW_MAX_CELLS = N
    fn parse_single_table_hint(&mut self) -> crate::error::ParseResult<crate::ast::AstTableHint> {
        let tok = self.peek().ok_or_else(|| {
            crate::error::ParseError::new(
                self.current_span(),
                crate::error::ParseErrorKind::InvalidSyntax {
                    message: "Expected table hint name".to_string(),
                },
            )
        })?;

        let hint_name = tok.lexeme(self.source);
        let _hint_start = tok.span.start;

        // Route to specific hint parser based on name
        if hint_name.eq_ignore_ascii_case("INDEX") {
            return self.parse_index_hint();
        }
        if hint_name.eq_ignore_ascii_case("FORCESEEK") {
            return self.parse_forceseek_hint();
        }
        if hint_name.eq_ignore_ascii_case("SPATIAL_WINDOW_MAX_CELLS") {
            return self.parse_spatial_window_max_cells_hint();
        }

        // Classify simple-keyword hints into typed AST variants.
        //
        // Parser-layer text dispatch is the canonical site for
        // text → typed-AST conversion: post-parse code consumes the
        // typed variants without further source-text inspection.
        // Unrecognized keywords fall through to `OtherSimple` so the
        // permissive parser still admits database-validated forms
        // without breaking the closed-enum surface.
        let kind = classify_simple_table_hint_keyword(hint_name);

        let hint_tok = self
            .advance()
            .expect_invariant("hint token confirmed by peek");
        let span = hint_tok.span;

        Ok(crate::ast::AstTableHint {
            node_id: self.id_gen.next(),
            kind,
            span,
        })
    }

    /// Parse INDEX hint: `INDEX(val [, ...])`, `INDEX = val` (what SQL
    /// Server accepts) or `INDEX = (val)` (what its docs write).
    fn parse_index_hint(&mut self) -> crate::error::ParseResult<crate::ast::AstTableHint> {
        use crate::lexer::{Operator, Punctuation, TokenKind};

        let index_tok = self.advance().expect_invariant("INDEX token");
        let start = index_tok.span.start;

        if self
            .peek()
            .is_some_and(|tok| matches!(tok.kind, TokenKind::Operator(Operator::Eq)))
            && self.peek_ahead(1).is_some_and(|tok| {
                self.can_be_identifier_token(tok)
                    || tok.kind == TokenKind::Literal(crate::lexer::LiteralKind::Number)
            })
        {
            self.advance(); // =
            let value = self
                .advance()
                .expect_invariant("value after INDEX = peeked");
            return Ok(crate::ast::AstTableHint {
                node_id: self.id_gen.next(),
                kind: crate::ast::AstTableHintKind::Index {
                    values: vec![value.span],
                },
                span: Span {
                    start,
                    end: value.span.end,
                },
            });
        }
        if self
            .peek()
            .is_some_and(|tok| matches!(tok.kind, TokenKind::Operator(Operator::Eq)))
        {
            self.advance(); // =
        }

        // Expect (
        let lparen = self.peek().ok_or_else(|| {
            crate::error::ParseError::new(
                self.current_span(),
                crate::error::ParseErrorKind::InvalidSyntax {
                    message: "Expected '(' after INDEX in table hint".to_string(),
                },
            )
        })?;
        if !matches!(lparen.kind, TokenKind::Punctuation(Punctuation::LParen)) {
            return Err(crate::error::ParseError::unexpected_token(
                lparen.span,
                vec!["(".to_string()],
                crate::parser::core::Parser::token_description(lparen, self.source),
            ));
        }
        self.advance(); // consume (

        // Parse comma-separated index values (names or integer IDs)
        let mut values = Vec::new();
        while let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                break;
            }

            let val_tok = self.advance().ok_or_else(|| {
                crate::error::ParseError::new(
                    self.current_span(),
                    crate::error::ParseErrorKind::InvalidSyntax {
                        message: "Expected index value in INDEX hint".to_string(),
                    },
                )
            })?;
            values.push(val_tok.span);

            if let Some(tok) = self.peek() {
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                    self.advance(); // consume comma
                    continue;
                }
            }
            break;
        }

        // Consume )
        let rparen = self.advance().ok_or_else(|| {
            crate::error::ParseError::new(
                self.current_span(),
                crate::error::ParseErrorKind::InvalidSyntax {
                    message: "Expected ')' to close INDEX hint".to_string(),
                },
            )
        })?;

        let span = Span {
            start,
            end: rparen.span.end,
        };

        Ok(crate::ast::AstTableHint {
            node_id: self.id_gen.next(),
            kind: crate::ast::AstTableHintKind::Index { values },
            span,
        })
    }

    /// Parse FORCESEEK hint: `FORCESEEK` or `FORCESEEK(index_name(col [, ...]))`
    fn parse_forceseek_hint(&mut self) -> crate::error::ParseResult<crate::ast::AstTableHint> {
        use crate::lexer::{Punctuation, TokenKind};

        let forceseek_tok = self.advance().expect_invariant("FORCESEEK token");
        let start = forceseek_tok.span.start;
        let mut end = forceseek_tok.span.end;

        let mut index_name = None;
        let mut columns = Vec::new();

        // Check for optional (index_name(col, ...))
        if let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                self.advance(); // consume (

                // Parse index name
                let idx_tok = self.advance().ok_or_else(|| {
                    crate::error::ParseError::new(
                        self.current_span(),
                        crate::error::ParseErrorKind::InvalidSyntax {
                            message: "Expected index name in FORCESEEK hint".to_string(),
                        },
                    )
                })?;
                index_name = Some(idx_tok.span);

                // Parse column list: (col1, col2, ...)
                if let Some(tok) = self.peek() {
                    if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                        self.advance(); // consume (

                        while let Some(tok) = self.peek() {
                            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                                break;
                            }

                            let col_tok = self.advance().ok_or_else(|| {
                                crate::error::ParseError::new(
                                    self.current_span(),
                                    crate::error::ParseErrorKind::InvalidSyntax {
                                        message: "Expected column name in FORCESEEK hint"
                                            .to_string(),
                                    },
                                )
                            })?;
                            columns.push(col_tok.span);

                            if let Some(tok) = self.peek() {
                                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                                    self.advance(); // consume comma
                                    continue;
                                }
                            }
                            break;
                        }

                        // Consume inner )
                        let _inner_rparen = self.advance().ok_or_else(|| {
                            crate::error::ParseError::new(
                                self.current_span(),
                                crate::error::ParseErrorKind::InvalidSyntax {
                                    message: "Expected ')' to close FORCESEEK column list"
                                        .to_string(),
                                },
                            )
                        })?;
                    }
                }

                // Consume outer )
                let outer_rparen = self.advance().ok_or_else(|| {
                    crate::error::ParseError::new(
                        self.current_span(),
                        crate::error::ParseErrorKind::InvalidSyntax {
                            message: "Expected ')' to close FORCESEEK hint".to_string(),
                        },
                    )
                })?;
                end = outer_rparen.span.end;
            }
        }

        let span = Span { start, end };

        Ok(crate::ast::AstTableHint {
            node_id: self.id_gen.next(),
            kind: crate::ast::AstTableHintKind::ForceSeek {
                index_name,
                columns,
            },
            span,
        })
    }

    /// Parse SPATIAL_WINDOW_MAX_CELLS hint: `SPATIAL_WINDOW_MAX_CELLS = N`
    fn parse_spatial_window_max_cells_hint(
        &mut self,
    ) -> crate::error::ParseResult<crate::ast::AstTableHint> {
        use crate::lexer::{Operator, TokenKind};

        let keyword_tok = self
            .advance()
            .expect_invariant("SPATIAL_WINDOW_MAX_CELLS token");
        let start = keyword_tok.span.start;

        // Expect =
        let eq_tok = self.peek().ok_or_else(|| {
            crate::error::ParseError::new(
                self.current_span(),
                crate::error::ParseErrorKind::InvalidSyntax {
                    message: "Expected '=' after SPATIAL_WINDOW_MAX_CELLS".to_string(),
                },
            )
        })?;
        if !matches!(eq_tok.kind, TokenKind::Operator(Operator::Eq)) {
            return Err(crate::error::ParseError::unexpected_token(
                eq_tok.span,
                vec!["=".to_string()],
                crate::parser::core::Parser::token_description(eq_tok, self.source),
            ));
        }
        self.advance(); // consume =

        // Expect integer value
        let val_tok = self.advance().ok_or_else(|| {
            crate::error::ParseError::new(
                self.current_span(),
                crate::error::ParseErrorKind::InvalidSyntax {
                    message: "Expected integer value for SPATIAL_WINDOW_MAX_CELLS".to_string(),
                },
            )
        })?;
        let value = val_tok.span;

        let span = Span {
            start,
            end: val_tok.span.end,
        };

        Ok(crate::ast::AstTableHint {
            node_id: self.id_gen.next(),
            kind: crate::ast::AstTableHintKind::SpatialWindowMaxCells { value },
            span,
        })
    }
}
