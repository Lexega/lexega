// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Parsers for the statistics statements: `UPDATE STATISTICS`,
//! `CREATE STATISTICS`, `ALTER STATISTICS` and `DROP STATISTICS`, with
//! their `WITH` options, sample units and partition ranges.

use crate::ast::types::{
    AstAlterStatistics, AstAlterStatisticsAction, AstCascadeMode, AstCreateStatistics,
    AstDropStatistics, AstDroppedStatistics, AstPartitionRange, AstSampleUnit, AstStatisticsOption,
    AstStatisticsOptionKind, AstStatisticsSetting, AstStmt, AstUpdateStatistics,
    AstUpdatedStatistics,
};
use crate::ast::{AstIdentifier, AstIdentifierKind};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult};
use crate::lexer::{Keyword, Punctuation, Span, TokenKind};
use crate::parser::core::{split_last_part, Parser, StatementContext};
use crate::parser::principal::next_non_trivia_idx;

impl<'a> Parser<'a> {
    // -----------------------------------------------------------------------
    // UPDATE, CREATE, ALTER and DROP STATISTICS
    // -----------------------------------------------------------------------

    /// `UPDATE STATISTICS table [ name | ( name [, …] ) ] [ WITH option [,
    /// …] ]`, its `UPDATE` the current token
    /// ([`Self::updates_statistics_at`]).
    pub(crate) fn try_parse_update_statistics(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("update_statistics")?;
        self.skip_trivia();
        let update = self.expect_keyword(Keyword::Update)?;
        let statistics_word = self.take_statistics_word()?;
        let table = self.parse_required_object_ref()?;
        let mut end = table.span.end;
        // One name, or a list in parentheses. Where no `;` ends the
        // statement, a word that starts the next one names none.
        let opens = self
            .peek_non_trivia()
            .is_some_and(|t| t.kind == TokenKind::Punctuation(Punctuation::LParen));
        let statistics = if opens {
            let (names, close) = self.parse_statistics_names()?;
            end = close.end;
            names
        } else if self.statistics_name_at(self.idx) {
            let name = self.take_statistics_name()?;
            end = name.span.end;
            vec![name]
        } else {
            Vec::new()
        };
        let options = self.parse_statistics_options()?;
        if let Some(last) = options.last() {
            end = last.span.end;
        }
        Ok(AstStmt::UpdateStatistics(Box::new(AstUpdateStatistics {
            node_id: self.id_gen.next(),
            span: Span {
                start: update.start,
                end,
            },
            keyword_span: Span {
                start: update.start,
                end: statistics_word.end,
            },
            table,
            statistics,
            options,
        })))
    }

    /// `CREATE STATISTICS`, its `CREATE` the current token. Where the
    /// dialect names statistics by their table
    /// ([`crate::dialect::Dialect::statistics_named_by_table`]): `name ON
    /// table ( column [, …] ) [ WHERE filter ] [ WITH option [, …] ]`;
    /// elsewhere `[ [ IF NOT EXISTS ] name ] [ ( kind [, …] ) ] ON { column |
    /// expression } [, …] FROM table`.
    pub(crate) fn try_parse_create_statistics(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("create_statistics")?;
        self.skip_trivia();
        let create = self.expect_keyword(Keyword::Create)?;
        let statistics_word = self.take_statistics_word()?;
        let if_not_exists = self.parse_optional_if_not_exists()?.is_some();
        let named = self.peek_non_trivia().is_some_and(|t| {
            !matches!(
                t.kind,
                TokenKind::Keyword(Keyword::On) | TokenKind::Punctuation(Punctuation::LParen)
            )
        });
        let name = match named {
            true => Some(self.parse_required_object_ref()?),
            false => None,
        };
        let opens = self
            .peek_non_trivia()
            .is_some_and(|t| t.kind == TokenKind::Punctuation(Punctuation::LParen));
        let kinds = match opens {
            true => self.parse_statistics_names()?.0,
            false => Vec::new(),
        };
        self.skip_trivia();
        self.expect_keyword(Keyword::On)?;
        let by_table = self.dialect.statistics_named_by_table();
        let mut table = None;
        if by_table {
            table = Some(self.parse_required_object_ref()?);
            self.skip_trivia();
            self.expect_punct(Punctuation::LParen, "(")?;
        }
        let mut items = vec![self.parse_expr()?];
        loop {
            self.skip_trivia();
            if !self.take_comma() {
                break;
            }
            items.push(self.parse_expr()?);
        }
        self.skip_trivia();
        let (table, mut end) = match table {
            Some(table) => (table, self.expect_punct(Punctuation::RParen, ")")?.end),
            None => {
                self.expect_keyword(Keyword::From)?;
                let table = self.parse_required_object_ref()?;
                let end = table.span.end;
                (table, end)
            }
        };
        let filter = if by_table
            && self
                .peek_non_trivia()
                .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Where)))
        {
            self.advance().expect_invariant("WHERE peeked above");
            let filter = self.parse_expr()?;
            end = filter.span().end;
            Some(filter)
        } else {
            None
        };
        let options = match by_table {
            true => self.parse_statistics_options()?,
            false => Vec::new(),
        };
        if let Some(last) = options.last() {
            end = last.span.end;
        }
        Ok(AstStmt::CreateStatistics(Box::new(AstCreateStatistics {
            node_id: self.id_gen.next(),
            span: Span {
                start: create.start,
                end,
            },
            keyword_span: Span {
                start: create.start,
                end: statistics_word.end,
            },
            if_not_exists,
            name,
            kinds,
            items,
            table,
            filter,
            options,
        })))
    }

    /// `DROP STATISTICS [ IF EXISTS ] statistics [, …] [ CASCADE | RESTRICT
    /// ]` after its `DROP` at `drop`, each statistics object written
    /// `table.name` where the dialect names statistics by their table
    /// ([`crate::dialect::Dialect::statistics_named_by_table`]).
    pub(crate) fn try_parse_drop_statistics(&mut self, drop: Span) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("drop_statistics")?;
        let statistics_word = self.take_statistics_word()?;
        let if_exists = self.parse_optional_if_exists()?.is_some();
        let by_table = self.dialect.statistics_named_by_table();
        let mut statistics = Vec::new();
        loop {
            let named = self.parse_required_object_ref()?;
            let span = named.span;
            let dropped = match by_table {
                true => {
                    let (table, name) = split_last_part(named).ok_or_else(|| {
                        ParseError::invalid_statement(
                            span,
                            "Expected table.statistics_name".to_string(),
                        )
                    })?;
                    AstDroppedStatistics {
                        table: Some(table),
                        name,
                    }
                }
                false => AstDroppedStatistics {
                    table: None,
                    name: span,
                },
            };
            statistics.push(dropped);
            self.skip_trivia();
            if !self.take_comma() {
                break;
            }
        }
        let cascade = if self.word_at(self.idx, "CASCADE") {
            Some(AstCascadeMode::Cascade)
        } else if self.word_at(self.idx, "RESTRICT") {
            Some(AstCascadeMode::Restrict)
        } else {
            None
        };
        if cascade.is_some() {
            self.advance()
                .expect_invariant("CASCADE or RESTRICT checked above");
        }
        let end = self
            .last_consumed_span()
            .expect_invariant("a name consumed above")
            .end;
        Ok(AstStmt::DropStatistics(Box::new(AstDropStatistics {
            node_id: self.id_gen.next(),
            span: Span {
                start: drop.start,
                end,
            },
            keyword_span: Span {
                start: drop.start,
                end: statistics_word.end,
            },
            if_exists,
            statistics,
            cascade,
        })))
    }

    /// `ALTER STATISTICS name { OWNER TO new_owner | RENAME TO new_name |
    /// SET SCHEMA new_schema | SET STATISTICS new_target }`, its `ALTER` the
    /// current token.
    pub(crate) fn try_parse_alter_statistics(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("alter_statistics")?;
        self.skip_trivia();
        let alter = self.expect_keyword(Keyword::Alter)?;
        self.take_statistics_word()?;
        let name = self.parse_required_object_ref()?;
        self.skip_trivia();
        let at = self.idx;
        let action = if let Some((past, owner)) = self.owner_to_at(at) {
            self.idx = past;
            AstAlterStatisticsAction::OwnerTo { owner }
        } else if let Some(past) = self.words_end(at, &["RENAME", "TO"]) {
            self.idx = past;
            AstAlterStatisticsAction::RenameTo {
                name: self.parse_object_name_span()?,
            }
        } else if let Some(past) = self.words_end(at, &["SET", "SCHEMA"]) {
            self.idx = past;
            AstAlterStatisticsAction::SetSchema {
                schema: self.parse_object_name_span()?,
            }
        } else if let Some(past) = self.words_end(at, &["SET", "STATISTICS"]) {
            let value = next_non_trivia_idx(self.tokens, past).and_then(|value| {
                self.number_end(value)
                    .or_else(|| self.words_end(value, &["DEFAULT"]))
                    .map(|end| (value, end))
            });
            let Some((value, end)) = value else {
                return Err(ParseError::new(
                    self.current_span(),
                    ParseErrorKind::InvalidStatement {
                        message: "Expected a statistics target after SET STATISTICS".to_string(),
                    },
                ));
            };
            self.idx = end;
            AstAlterStatisticsAction::SetStatistics {
                target: self
                    .tokens_span(value, end)
                    .expect_invariant("a target of at least one token"),
            }
        } else {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected OWNER TO, RENAME TO, SET SCHEMA or SET STATISTICS"
                        .to_string(),
                },
            ));
        };
        let end = self
            .last_consumed_span()
            .expect_invariant("the action consumed above")
            .end;
        Ok(AstStmt::AlterStatistics(Box::new(AstAlterStatistics {
            node_id: self.id_gen.next(),
            span: Span {
                start: alter.start,
                end,
            },
            name,
            action,
        })))
    }

    /// Whether the `UPDATE` at token `at` leads `UPDATE STATISTICS`: the
    /// word `STATISTICS`, written bare, after it where the dialect's
    /// keyword list reserves the word, so that it names no table there.
    pub(crate) fn updates_statistics_at(&self, at: usize) -> bool {
        next_non_trivia_idx(self.tokens, at + 1).is_some_and(|word| {
            self.word_at(word, "STATISTICS") && self.dialect.is_reserved_keyword("STATISTICS")
        })
    }

    /// The word `STATISTICS` at the current token, consumed; its span.
    pub(crate) fn take_statistics_word(&mut self) -> ParseResult<Span> {
        self.skip_trivia();
        if !self.word_at(self.idx, "STATISTICS") {
            return Err(ParseError::invalid_statement(
                self.current_span(),
                "Expected STATISTICS".to_string(),
            ));
        }
        Ok(self
            .advance()
            .expect_invariant("STATISTICS checked above")
            .span)
    }

    /// Whether a statistic's, an index's or a column's name starts at token
    /// `at`: a word the dialect lets name one, and, where no `;` ends the
    /// statement before it, no word that starts the next statement.
    pub(crate) fn statistics_name_at(&self, at: usize) -> bool {
        self.tokens.get(at).is_some_and(|tok| {
            self.can_be_identifier_token(tok)
                && !self.starts_statement(at, StatementContext::Unterminated)
        })
    }

    /// The name at the current token ([`Self::statistics_name_at`]),
    /// consumed.
    pub(crate) fn take_statistics_name(&mut self) -> ParseResult<AstIdentifier> {
        self.skip_trivia();
        if !self.statistics_name_at(self.idx) {
            return Err(ParseError::invalid_statement(
                self.current_span(),
                "Expected the name of statistics, an index or a column".to_string(),
            ));
        }
        let tok = self.advance().expect_invariant("name checked above");
        Ok(AstIdentifier {
            node_id: self.id_gen.next(),
            span: tok.span,
            kind: AstIdentifierKind::of(&tok.kind),
            templated: None,
        })
    }

    /// `( name [, …] )` at the current token, consumed: the names and the
    /// span of the `)`.
    pub(crate) fn parse_statistics_names(&mut self) -> ParseResult<(Vec<AstIdentifier>, Span)> {
        self.skip_trivia();
        self.expect_punct(Punctuation::LParen, "(")?;
        let mut names = vec![self.take_statistics_name()?];
        loop {
            self.skip_trivia();
            if !self.take_comma() {
                break;
            }
            names.push(self.take_statistics_name()?);
        }
        self.skip_trivia();
        let close = self.expect_punct(Punctuation::RParen, ")")?;
        Ok((names, close))
    }

    /// `WITH option [, option …]` at the current token, consumed; none
    /// where no `WITH` is written. SQL Server 2022 refuses two options
    /// with no `,` between them.
    pub(crate) fn parse_statistics_options(&mut self) -> ParseResult<Vec<AstStatisticsOption>> {
        if !self
            .peek_non_trivia()
            .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::With)))
        {
            return Ok(Vec::new());
        }
        self.advance().expect_invariant("WITH peeked above");
        let mut options = vec![self.parse_statistics_option()?];
        loop {
            self.skip_trivia();
            if !self.take_comma() {
                break;
            }
            options.push(self.parse_statistics_option()?);
        }
        Ok(options)
    }

    /// One option of a statistics statement's `WITH` at the current token,
    /// consumed.
    fn parse_statistics_option(&mut self) -> ParseResult<AstStatisticsOption> {
        use AstStatisticsOptionKind as K;
        self.skip_trivia();
        let at = self.idx;
        let start = self.current_span();
        let word = |name: &str| self.word_at(at, name);
        let setting = [
            (
                "PERSIST_SAMPLE_PERCENT",
                AstStatisticsSetting::PersistSamplePercent,
            ),
            ("INCREMENTAL", AstStatisticsSetting::Incremental),
            ("MAXDOP", AstStatisticsSetting::Maxdop),
            ("AUTO_DROP", AstStatisticsSetting::AutoDrop),
            ("STATS_STREAM", AstStatisticsSetting::StatsStream),
            ("ROWCOUNT", AstStatisticsSetting::Rowcount),
            ("PAGECOUNT", AstStatisticsSetting::Pagecount),
        ]
        .into_iter()
        .find(|(name, _)| word(name))
        .map(|(_, setting)| setting);
        let which = [
            ("ALL", AstUpdatedStatistics::All),
            ("COLUMNS", AstUpdatedStatistics::Columns),
            ("INDEX", AstUpdatedStatistics::Index),
        ]
        .into_iter()
        .find(|(name, _)| word(name))
        .map(|(_, which)| which);
        let kind = if word("FULLSCAN") {
            self.advance().expect_invariant("FULLSCAN checked above");
            K::FullScan
        } else if word("NORECOMPUTE") {
            self.advance().expect_invariant("NORECOMPUTE checked above");
            K::NoRecompute
        } else if let Some(which) = which {
            self.advance()
                .expect_invariant("ALL, COLUMNS or INDEX checked above");
            K::Which(which)
        } else if word("SAMPLE") {
            self.advance().expect_invariant("SAMPLE checked above");
            let number = self.take_statistics_number()?;
            self.skip_trivia();
            let unit = if self.word_at(self.idx, "PERCENT") {
                AstSampleUnit::Percent
            } else if self.word_at(self.idx, "ROWS") {
                AstSampleUnit::Rows
            } else {
                return Err(ParseError::invalid_statement(
                    self.current_span(),
                    "Expected PERCENT or ROWS after SAMPLE".to_string(),
                ));
            };
            self.advance()
                .expect_invariant("PERCENT or ROWS checked above");
            K::Sample { number, unit }
        } else if word("RESAMPLE") {
            self.advance().expect_invariant("RESAMPLE checked above");
            K::Resample {
                partitions: self.parse_statistics_partitions()?,
            }
        } else if let Some(setting) = setting {
            self.advance().expect_invariant("setting checked above");
            self.skip_trivia();
            self.expect_operator(crate::lexer::Operator::Eq, "=")?;
            self.skip_trivia();
            let value_end = self
                .option_value_end(self.idx)
                .filter(|&past| past > self.idx)
                .ok_or_else(|| {
                    ParseError::invalid_statement(
                        self.current_span(),
                        "Expected a value after =".to_string(),
                    )
                })?;
            let value = self
                .tokens_span(self.idx, value_end)
                .expect_invariant("a value of at least one token");
            self.idx = value_end;
            K::Setting { setting, value }
        } else {
            return Err(ParseError::invalid_statement(
                start,
                "Expected a statistics option".to_string(),
            ));
        };
        let end = self
            .last_consumed_span()
            .expect_invariant("an option consumed above")
            .end;
        Ok(AstStatisticsOption {
            span: Span {
                start: start.start,
                end,
            },
            kind,
        })
    }

    /// A number at the current token ([`Self::number_end`]), consumed; its
    /// span.
    fn take_statistics_number(&mut self) -> ParseResult<Span> {
        self.skip_trivia();
        let past = self.number_end(self.idx).ok_or_else(|| {
            ParseError::invalid_statement(self.current_span(), "Expected a number".to_string())
        })?;
        let span = self
            .tokens_span(self.idx, past)
            .expect_invariant("a number of at least one token");
        self.idx = past;
        Ok(span)
    }

    /// `ON PARTITIONS ( number [TO number] [, …] )` after `RESAMPLE`, at
    /// the current token, consumed; none where no `ON` is written.
    fn parse_statistics_partitions(&mut self) -> ParseResult<Vec<AstPartitionRange>> {
        let on = self
            .peek_non_trivia()
            .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::On)));
        if !on {
            return Ok(Vec::new());
        }
        self.advance().expect_invariant("ON peeked above");
        self.skip_trivia();
        if !self.word_at(self.idx, "PARTITIONS") {
            return Err(ParseError::invalid_statement(
                self.current_span(),
                "Expected PARTITIONS after ON".to_string(),
            ));
        }
        self.advance().expect_invariant("PARTITIONS checked above");
        self.skip_trivia();
        self.expect_punct(Punctuation::LParen, "(")?;
        let mut partitions = Vec::new();
        loop {
            let first = self.take_statistics_number()?;
            let last = if self
                .peek_non_trivia()
                .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::To)))
            {
                self.advance().expect_invariant("TO peeked above");
                Some(self.take_statistics_number()?)
            } else {
                None
            };
            partitions.push(AstPartitionRange { first, last });
            self.skip_trivia();
            if !self.take_comma() {
                break;
            }
        }
        self.skip_trivia();
        self.expect_punct(Punctuation::RParen, ")")?;
        Ok(partitions)
    }
}
