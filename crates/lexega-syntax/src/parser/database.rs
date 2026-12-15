// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! DATABASE statement parsing (CREATE, ALTER, DROP, UNDROP)
//!
//! DATABASE is Identifier, NOT Keyword.
//! Must use lexeme matching with eq_ignore_ascii_case().

use crate::ast::AstOrWord;
use crate::ast::{
    AstAlterDatabase, AstAlterDatabaseAction, AstAlterDatabaseActionKind, AstCascadeMode,
    AstCreateDatabase, AstCreateDatabaseVariant, AstDatabaseFiles, AstDatabaseFilesOf,
    AstDropDatabase, AstStmt, AstTagRef, AstUndropDatabase, AstUnknownClause, UnknownKind,
};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Operator, Punctuation, Span, TokenKind};
use crate::parser::core::{
    ends_statement, NamePosition, Parser, PropertyListItem, StatementContext,
};
use crate::parser::tag::TagListShape;

impl<'a> Parser<'a> {
    /// Parse CREATE DATABASE statement.
    ///
    /// Dispatcher resets idx before calling - we MUST consume CREATE.
    pub(crate) fn try_parse_create_database(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("create_database")?;

        // CREATE
        let create_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["CREATE".to_string()])?;
        let create_span = create_tok.span;

        // Optional OR REPLACE
        let or_clause = self.parse_or_clause(&[AstOrWord::Replace, AstOrWord::Alter])?;

        // Optional TRANSIENT
        let transient_span = if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Transient)) {
                let t = self
                    .advance()
                    .expect_invariant("TRANSIENT keyword consumed after match");
                Some(t.span)
            } else {
                None
            }
        } else {
            None
        };

        // DATABASE (Identifier, NOT Keyword!)
        let database_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["DATABASE".to_string()])?;

        if !matches!(database_tok.kind, TokenKind::Identifier { .. })
            || !database_tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("DATABASE")
        {
            return Err(ParseError::new(
                database_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected DATABASE, found '{}'",
                        database_tok.lexeme(self.source)
                    ),
                },
            ));
        }
        let database_span = database_tok.span;

        // Optional IF NOT EXISTS
        let if_not_exists_span = self.parse_optional_if_not_exists()?;

        // Database name (required) - handles qualified names
        let name_span = self.parse_qualified_name_span()?;

        // Parse variant and remaining clauses
        let mut extras: Vec<AstUnknownClause> = Vec::new();
        let mut comment_span: Option<Span> = None;
        let mut tag_span: Option<Span> = None;
        let mut tags: Vec<AstTagRef> = Vec::new();

        let mut variant = self.parse_create_database_variant(&mut extras)?;

        // Properties follow the variant (CLONE and AS REPLICA take them;
        // FROM SHARE / LISTING / BACKUP / DATASHARE do not), in any order
        // with COMMENT and TAG. T-SQL's files come among them.
        let takes_properties = match &variant {
            AstCreateDatabaseVariant::Standard
            | AstCreateDatabaseVariant::Attach { .. }
            | AstCreateDatabaseVariant::Snapshot { .. }
            | AstCreateDatabaseVariant::Copy { .. }
            | AstCreateDatabaseVariant::Clone { .. }
            | AstCreateDatabaseVariant::AsReplica { .. } => true,
            AstCreateDatabaseVariant::FromShare { .. }
            | AstCreateDatabaseVariant::FromDatashare { .. }
            | AstCreateDatabaseVariant::FromListing { .. }
            | AstCreateDatabaseVariant::FromBackup { .. } => false,
        };
        let mut files: Vec<AstDatabaseFiles> = Vec::new();
        let mut properties: Vec<Span> = Vec::new();
        loop {
            let before = self.idx;
            if takes_properties {
                self.parse_database_files(&mut files);
                if matches!(variant, AstCreateDatabaseVariant::Standard) {
                    if let Some(origin) = self.parse_database_files_origin(&files, &mut properties)
                    {
                        variant = origin;
                    }
                }
                self.parse_database_properties(&mut properties, &mut extras)?;
            }
            self.parse_database_trailing_clauses(
                &mut comment_span,
                &mut tag_span,
                &mut tags,
                &mut extras,
            )?;
            if self.idx == before {
                break;
            }
        }

        // Calculate final span
        let mut span_end = name_span.end;
        if let Some(s) = properties.last() {
            span_end = span_end.max(s.end);
        }
        if let Some(s) = &comment_span {
            span_end = span_end.max(s.end);
        }
        if let Some(s) = &tag_span {
            span_end = span_end.max(s.end);
        }
        for extra in &extras {
            span_end = span_end.max(extra.text.span.end);
        }
        if let Some(list) = files.last() {
            span_end = span_end.max(list.span.end);
        }
        // Check variant spans
        match &variant {
            AstCreateDatabaseVariant::Standard => {}
            AstCreateDatabaseVariant::Attach {
                for_attach_span, ..
            } => {
                span_end = span_end.max(for_attach_span.end);
            }
            AstCreateDatabaseVariant::Snapshot { source_span, .. }
            | AstCreateDatabaseVariant::Copy { source_span, .. } => {
                span_end = span_end.max(source_span.end);
            }
            AstCreateDatabaseVariant::FromDatashare { producer_span, .. } => {
                span_end = span_end.max(producer_span.end);
            }
            AstCreateDatabaseVariant::Clone {
                source_span,
                time_travel,
                ignore_tables_span,
                ..
            } => {
                span_end = span_end.max(source_span.end);
                if let Some(tt) = time_travel {
                    let tt_end = match tt.as_ref() {
                        crate::ast::AstTimeTravelClause::SnowflakeAtBefore(at) => at.span.end,
                        crate::ast::AstTimeTravelClause::ForSystemTime(fst) => fst.span.end,
                        crate::ast::AstTimeTravelClause::DatabricksAsOf(dbx) => dbx.span.end,
                        crate::ast::AstTimeTravelClause::AsOfTimestamp(as_of) => as_of.span.end,
                    };
                    span_end = span_end.max(tt_end);
                }
                if let Some(s) = ignore_tables_span {
                    span_end = span_end.max(s.end);
                }
            }
            AstCreateDatabaseVariant::FromShare {
                share_name_span, ..
            } => {
                span_end = span_end.max(share_name_span.end);
            }
            AstCreateDatabaseVariant::FromListing {
                listing_name_span, ..
            } => {
                span_end = span_end.max(listing_name_span.end);
            }
            AstCreateDatabaseVariant::AsReplica { source_db_span, .. } => {
                span_end = span_end.max(source_db_span.end);
            }
            AstCreateDatabaseVariant::FromBackup {
                backup_spec_span, ..
            } => {
                span_end = span_end.max(backup_spec_span.end);
            }
        }

        let span = Span {
            start: create_span.start,
            end: span_end,
        };

        Ok(AstStmt::CreateDatabase(Box::new(AstCreateDatabase {
            node_id: self.id_gen.next(),
            span,
            create_span,
            or_clause: or_clause.clause(),
            transient_span,
            database_span,
            if_not_exists_span,
            name_span,
            variant,
            files,
            properties,
            comment_span,
            tag_span,
            tags,
            extras,
        })))
    }

    /// Redshift's `[WITH PERMISSIONS] FROM DATASHARE share OF [ACCOUNT id]
    /// NAMESPACE id` at the cursor, consumed. `None`, consuming nothing,
    /// where it is not written whole.
    fn parse_database_from_datashare(&mut self) -> Option<AstCreateDatabaseVariant> {
        self.skip_trivia();
        let first = self.idx;
        let from = self
            .words_end(first, &["WITH", "PERMISSIONS"])
            .unwrap_or(first);
        let share = self.words_end(from, &["FROM", "DATASHARE"])?;
        let (named, share_name_span) = self.name_span_at(share, NamePosition::Object)?;
        let producer = self.words_end(named, &["OF"])?;
        let account = self
            .words_end(producer, &["ACCOUNT"])
            .and_then(|id| self.option_value_end(id))
            .unwrap_or(producer);
        let namespace = self.words_end(account, &["NAMESPACE"])?;
        let past = self.option_value_end(namespace)?;
        let variant = AstCreateDatabaseVariant::FromDatashare {
            permissions_span: self.tokens_span(first, from),
            from_datashare_span: self.tokens_span(from, share)?,
            share_name_span,
            producer_span: self.tokens_span(producer, past)?,
        };
        self.idx = past;
        Some(variant)
    }

    /// `AS <word> OF source` at the cursor, consumed: the span of the words
    /// and the source's. `None`, consuming nothing, where it is not written.
    fn parse_database_as_of(&mut self, word: &str) -> Option<(Span, Span)> {
        self.skip_trivia();
        let first = self.idx;
        let source = self.words_end(first, &["AS", word, "OF"])?;
        let (past, source_span) = self.name_span_at(source, NamePosition::Object)?;
        let words = self.tokens_span(first, source)?;
        self.idx = past;
        Some((words, source_span))
    }

    /// T-SQL's `ON [PRIMARY] (…), … [, FILEGROUP name … (…), …] [LOG ON (…),
    /// …]` at the cursor, consumed, each list into `files`.
    fn parse_database_files(&mut self, files: &mut Vec<AstDatabaseFiles>) {
        self.skip_trivia();
        let Some(list) = self.any_words_end(self.idx, &[&["ON", "PRIMARY"], &["ON"]]) else {
            return;
        };
        if !self.take_database_files(self.idx, list, AstDatabaseFilesOf::Primary, files) {
            return;
        }
        while let Some((name_at, name_end, name_span)) = self
            .tokens
            .get(self.idx)
            .filter(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)))
            .and_then(|_| self.words_end(self.idx + 1, &["FILEGROUP"]))
            .and_then(|name| {
                let (end, span) = self.name_span_at(name, NamePosition::Object)?;
                Some((name, end, span))
            })
        {
            let contains = self.any_words_end(
                name_end,
                &[
                    &["CONTAINS", "FILESTREAM"],
                    &["CONTAINS", "MEMORY_OPTIMIZED_DATA"],
                ],
            );
            let described = contains.unwrap_or(name_end);
            let default = self.words_end(described, &["DEFAULT"]);
            let of = AstDatabaseFilesOf::Filegroup {
                name_span,
                contains_span: self.tokens_span(name_end, described),
                is_default: default.is_some(),
            };
            let list = default.unwrap_or(described);
            if !self.take_database_files(name_at - 1, list, of, files) {
                break;
            }
        }
        if let Some(list) = self.words_end(self.idx, &["LOG", "ON"]) {
            self.take_database_files(self.idx, list, AstDatabaseFilesOf::Log, files);
        }
    }

    /// The files `(…) [, (…)]*` at token `list`, consumed into `files`, their
    /// text starting at token `first`; false, consuming nothing, where none
    /// is written.
    fn take_database_files(
        &mut self,
        first: usize,
        list: usize,
        of: AstDatabaseFilesOf,
        files: &mut Vec<AstDatabaseFiles>,
    ) -> bool {
        let file = |at: usize| self.assigned_list(at).map(|(_, end)| end);
        let written = self
            .comma_list_end(list, file)
            .and_then(|past| Some((past, self.tokens_span(first, past)?)));
        let Some((past, span)) = written else {
            return false;
        };
        let mut specs = Vec::new();
        let mut at = list;
        while let Some(end) = file(at).filter(|&end| end <= past) {
            specs.extend(self.tokens_span(at, end));
            // Past the comma before the next one.
            at = end + 1;
        }
        files.push(AstDatabaseFiles {
            span,
            of,
            files: specs,
        });
        self.idx = past;
        true
    }

    /// What T-SQL makes of the database's files, at the cursor after them,
    /// consumed: `FOR ATTACH [WITH option, …]`, its options into
    /// `properties`, `FOR ATTACH_REBUILD_LOG` or `AS SNAPSHOT OF source`.
    /// `None`, consuming nothing, where none is written.
    fn parse_database_files_origin(
        &mut self,
        files: &[AstDatabaseFiles],
        properties: &mut Vec<Span>,
    ) -> Option<AstCreateDatabaseVariant> {
        if files.is_empty() {
            return None;
        }
        if let Some((as_snapshot_span, source_span)) = self.parse_database_as_of("SNAPSHOT") {
            return Some(AstCreateDatabaseVariant::Snapshot {
                as_snapshot_span,
                source_span,
            });
        }
        self.skip_trivia();
        let rebuild = self.words_end(self.idx, &["FOR", "ATTACH_REBUILD_LOG"]);
        let past = rebuild.or_else(|| self.words_end(self.idx, &["FOR", "ATTACH"]))?;
        let for_attach_span = self.tokens_span(self.idx, past)?;
        self.idx = past;
        // The options of a rebuilt log are those of any `CREATE DATABASE`.
        let with = self
            .words_end(past, &["WITH"])
            .filter(|_| rebuild.is_none());
        let options = with.and_then(|at| self.comma_list_end(at, |o| self.attach_option_end(o)));
        if let (Some(mut at), Some(end)) = (with, options) {
            while let Some(next) = self.attach_option_end(at).filter(|&next| next <= end) {
                properties.extend(self.tokens_span(at, next));
                // Past the comma before the next one.
                at = next + 1;
            }
            self.idx = end;
        }
        Some(AstCreateDatabaseVariant::Attach {
            for_attach_span,
            rebuild_log: rebuild.is_some(),
        })
    }

    /// The index past one option of `FOR ATTACH WITH` at `i`: one only it
    /// takes, or any of a `CREATE DATABASE`'s.
    fn attach_option_end(&self, i: usize) -> Option<usize> {
        const OWN: &[&[&str]] = &[
            &["ENABLE_BROKER"],
            &["NEW_BROKER"],
            &["ERROR_BROKER_CONVERSATIONS"],
            &["RESTRICTED_USER"],
        ];
        self.any_words_end(i, OWN)
            .or_else(|| self.create_database_option_end(i))
    }

    /// The index past one option of a `CREATE DATABASE` at `i`: T-SQL's
    /// switches and `FILESTREAM (…)`, PostgreSQL's and Redshift's options,
    /// whose `=` is optional, and any other as `name = value [(name = value,
    /// …)]`.
    fn create_database_option_end(&self, i: usize) -> Option<usize> {
        self.create_database_option_with(i, Self::database_value_end)
    }

    /// The index past an option's value at `i`. A word that starts a
    /// statement is a value only where the dialect takes it as a name and
    /// the statement ends or an option follows (`OWNER update`): a missing
    /// value does not take the next statement's first word, nor a `WITH`.
    fn database_value_end(&self, i: usize) -> Option<usize> {
        if self.word_at(i, "WITH") {
            return None;
        }
        let end = self
            .option_value_end(i)
            .or_else(|| self.template_word_end(i))?;
        if !self.next_statement_at(i) {
            return Some(end);
        }
        let name = !self.starts_statement(i, StatementContext::Unterminated)
            && !self
                .dialect
                .is_reserved_keyword(self.tokens.get(i)?.lexeme(self.source));
        let follows = self.tokens.get(end).is_none_or(ends_statement)
            || self
                .create_database_option_with(end, Self::option_value_end)
                .is_some();
        (name && follows).then_some(end)
    }

    /// Whether the next statement starts at `at`, where the `;` before it is
    /// missing: at a word that leads one, at `COMMENT [IF EXISTS] ON`, or at
    /// the `WITH` of a common table expression.
    fn next_statement_at(&self, at: usize) -> bool {
        if let Some(named) = self.any_words_end(at, &[&["WITH", "RECURSIVE"], &["WITH"]]) {
            return self
                .option_item_end(named)
                .is_some_and(|end| self.word_at(end, "AS"));
        }
        self.comment_on_end(at).is_some()
            || self.starts_statement(at, StatementContext::Unterminated)
            || self.starts_statement(at, StatementContext::OptionTail)
    }

    /// Whether the word at `at` is `COMMENT`, `TAG` or `WITH`: a clause's,
    /// never an option's name.
    fn database_clause_at(&self, at: usize) -> bool {
        self.tokens.get(at).is_some_and(|t| {
            matches!(
                t.kind,
                TokenKind::Keyword(Keyword::Comment | Keyword::Tag | Keyword::With)
            )
        })
    }

    /// The entries of the `(name = value, …)` at `i`, one at least, and the
    /// index past its `)`.
    fn assigned_list(&self, i: usize) -> Option<(Vec<PropertyListItem>, usize)> {
        let assigned = |item: &PropertyListItem| item.value_at > item.key_end && item.has_value();
        self.property_list_items(i)
            .filter(|(items, _)| !items.is_empty() && items.iter().all(assigned))
    }

    /// As [`Self::create_database_option_end`], its value read by `value`.
    fn create_database_option_with(
        &self,
        i: usize,
        value: fn(&Self, usize) -> Option<usize>,
    ) -> Option<usize> {
        const SWITCHES: &[&[&str]] = &[&["TRUSTWORTHY"], &["DB_CHAINING"]];
        const WHOLE: &[&[&str]] = &[
            &["ISOLATION", "LEVEL", "SNAPSHOT"],
            &["ISOLATION", "LEVEL", "SERIALIZABLE"],
        ];
        const VALUED: &[&[&str]] = &[
            &["OWNER"],
            &["TEMPLATE"],
            &["ENCODING"],
            &["STRATEGY"],
            &["LOCALE"],
            &["LC_COLLATE"],
            &["LC_CTYPE"],
            &["BUILTIN_LOCALE"],
            &["ICU_LOCALE"],
            &["ICU_RULES"],
            &["LOCALE_PROVIDER"],
            &["TABLESPACE"],
            &["ALLOW_CONNECTIONS"],
            &["CONNECTION", "LIMIT"],
            &["IS_TEMPLATE"],
            &["OID"],
        ];
        let assigned = |at: usize| {
            let past = self.words_end(at, &["="])?;
            value(self, past)
        };
        if let Some(state) = self.any_words_end(i, SWITCHES) {
            return self.any_words_end(state, &[&["ON"], &["OFF"]]);
        }
        if let Some(end) = self.any_words_end(i, WHOLE) {
            return Some(end);
        }
        if let Some(list) = self.words_end(i, &["FILESTREAM"]) {
            return self.assigned_list(list).map(|(_, end)| end);
        }
        if let Some(named) = self.any_words_end(i, VALUED) {
            return assigned(named).or_else(|| value(self, named));
        }
        if !self.is_word_at(i) || self.database_clause_at(i) {
            return None;
        }
        let end = assigned(i + 1)?;
        Some(self.assigned_list(end).map_or(end, |(_, past)| past))
    }

    /// The options at the cursor, consumed, each one's span into
    /// `properties`: `option [[,] option]*` or `(name = value, …)`, after
    /// `WITH` or not, or Snowflake's `WITH CONTACT (…)`. False, consuming
    /// nothing, where none is written.
    fn parse_create_database_options(&mut self, properties: &mut Vec<Span>) -> bool {
        self.skip_trivia();
        let first = self.idx;
        let contact = self
            .words_end(first, &["WITH", "CONTACT"])
            .and_then(|list| self.assigned_list(list));
        if let Some((_, past)) = contact {
            properties.extend(self.tokens_span(first, past));
            self.idx = past;
            return true;
        }
        let start = self.words_end(first, &["WITH"]).unwrap_or(first);
        if let Some((items, past)) = self.assigned_list(start) {
            let spans = items
                .iter()
                .filter_map(|item| self.tokens_span(item.first, item.end));
            properties.extend(spans);
            self.idx = past;
            return true;
        }
        let mut at = start;
        while let Some(end) = self.create_database_option_end(at) {
            properties.extend(self.tokens_span(at, end));
            self.idx = end;
            let comma = self
                .tokens
                .get(end)
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)));
            at = end + usize::from(comma);
        }
        self.idx > first
    }

    /// Parse the CREATE DATABASE variant (CLONE, FROM SHARE, etc.)
    fn parse_create_database_variant(
        &mut self,
        extras: &mut Vec<AstUnknownClause>,
    ) -> ParseResult<AstCreateDatabaseVariant> {
        if let Some(share) = self.parse_database_from_datashare() {
            return Ok(share);
        }
        if let Some((as_copy_span, source_span)) = self.parse_database_as_of("COPY") {
            return Ok(AstCreateDatabaseVariant::Copy {
                as_copy_span,
                source_span,
            });
        }
        let tok = match self.peek_non_trivia() {
            Some(t) => t,
            None => {
                return Ok(AstCreateDatabaseVariant::Standard);
            }
        };

        // CLONE variant
        if tok.lexeme(self.source).eq_ignore_ascii_case("CLONE") {
            let clone_tok = self
                .advance()
                .expect_invariant("CLONE identifier consumed after lexeme match");
            let clone_span = clone_tok.span;

            let source_span = self.parse_qualified_name_span()?;

            // Optional AT/BEFORE time travel
            let time_travel = self
                .parse_time_travel()?
                .map(|tt| Box::new(crate::ast::AstTimeTravelClause::SnowflakeAtBefore(tt)));

            // Optional IGNORE TABLES WITH INSUFFICIENT DATA RETENTION
            let ignore_tables_span = self.parse_ignore_tables_clause()?;

            return Ok(AstCreateDatabaseVariant::Clone {
                clone_span,
                source_span,
                time_travel,
                ignore_tables_span,
            });
        }

        // FROM SHARE / FROM LISTING / FROM BACKUP
        if matches!(tok.kind, TokenKind::Keyword(Keyword::From)) {
            let from_tok = self
                .advance()
                .expect_invariant("FROM keyword consumed after match");
            let from_start = from_tok.span.start;

            let next = self.peek_non_trivia().ok_or_eof(
                self.current_span(),
                vec!["SHARE, LISTING, or BACKUP".to_string()],
            )?;

            if next.lexeme(self.source).eq_ignore_ascii_case("SHARE") {
                let share_tok = self
                    .advance()
                    .expect_invariant("SHARE identifier consumed after lexeme match");
                let from_share_span = Span {
                    start: from_start,
                    end: share_tok.span.end,
                };
                let share_name_span = self.parse_qualified_name_span()?;

                return Ok(AstCreateDatabaseVariant::FromShare {
                    from_share_span,
                    share_name_span,
                });
            }

            if next.lexeme(self.source).eq_ignore_ascii_case("LISTING") {
                let listing_tok = self
                    .advance()
                    .expect_invariant("LISTING identifier consumed after lexeme match");
                let from_listing_span = Span {
                    start: from_start,
                    end: listing_tok.span.end,
                };
                // Listing name (string literal)
                let listing_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["listing_name".to_string()])?;
                let listing_name_span = listing_tok.span;

                return Ok(AstCreateDatabaseVariant::FromListing {
                    from_listing_span,
                    listing_name_span,
                });
            }

            if next.lexeme(self.source).eq_ignore_ascii_case("BACKUP") {
                let backup_tok = self
                    .advance()
                    .expect_invariant("BACKUP identifier consumed after lexeme match");
                let from_backup_span = Span {
                    start: from_start,
                    end: backup_tok.span.end,
                };
                // Consume remaining backup specification until statement end
                let backup_end = self
                    .record_unparsed_secrets_of(|p| p.consume_statement_text())
                    .end;
                let backup_spec_span = Span {
                    start: backup_tok.span.end,
                    end: backup_end,
                };

                return Ok(AstCreateDatabaseVariant::FromBackup {
                    from_backup_span,
                    backup_spec_span,
                });
            }

            // Unknown FROM variant - add as extra
            extras.push(AstUnknownClause {
                introducer: Some(from_tok.span),
                text: crate::ast::UnreadText {
                    span: Span {
                        start: from_start,
                        end: next.span.end,
                    },
                },
                kind: UnknownKind::Clause,
                node_id: self.id_gen.next(),
            });
        }

        let replica = self
            .words_end(self.idx, &["AS", "REPLICA", "OF"])
            .and_then(|source| Some((source, self.tokens_span(self.idx, source)?)));
        if let Some((source, as_replica_span)) = replica {
            self.idx = source;
            let source_db_span = self.parse_qualified_name_span()?;
            return Ok(AstCreateDatabaseVariant::AsReplica {
                as_replica_span,
                source_db_span,
            });
        }

        // Standard variant - no special clause
        Ok(AstCreateDatabaseVariant::Standard)
    }

    /// Parse DROP DATABASE statement.
    pub(crate) fn try_parse_drop_database(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("drop_database")?;

        // DROP already peeked but not consumed - consume it
        let drop_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["DROP".to_string()])?;
        let drop_span = drop_tok.span;

        // DATABASE
        let database_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["DATABASE".to_string()])?;

        if !matches!(database_tok.kind, TokenKind::Identifier { .. })
            || !database_tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("DATABASE")
        {
            return Err(ParseError::new(
                database_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected DATABASE, found '{}'",
                        database_tok.lexeme(self.source)
                    ),
                },
            ));
        }
        let database_span = database_tok.span;

        // Optional IF EXISTS
        let if_exists_span = self.parse_optional_if_exists()?;

        // Database name
        let name_span = self.parse_qualified_name_span()?;

        // Optional CASCADE or RESTRICT
        let mode = self.peek_non_trivia().and_then(|tok| {
            let word = tok.lexeme(self.source);
            if word.eq_ignore_ascii_case("CASCADE") {
                Some(AstCascadeMode::Cascade)
            } else if word.eq_ignore_ascii_case("RESTRICT") {
                Some(AstCascadeMode::Restrict)
            } else {
                None
            }
        });
        let cascade_restrict_span = match mode {
            Some(_) => {
                let t = self
                    .advance()
                    .expect_invariant("CASCADE/RESTRICT consumed after lexeme match");
                Some(t.span)
            }
            None => None,
        };

        let mut span_end = name_span.end;
        if let Some(s) = &cascade_restrict_span {
            span_end = s.end;
        }

        let span = Span {
            start: drop_span.start,
            end: span_end,
        };

        Ok(AstStmt::DropDatabase(Box::new(AstDropDatabase {
            node_id: self.id_gen.next(),
            span,
            drop_span,
            database_span,
            if_exists_span,
            name_span,
            cascade_restrict_span,
            cascade: mode,
        })))
    }

    /// Parse UNDROP DATABASE statement.
    pub(crate) fn try_parse_undrop_database(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("undrop_database")?;

        // UNDROP (Identifier, not Keyword)
        let undrop_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["UNDROP".to_string()])?;

        if !matches!(undrop_tok.kind, TokenKind::Identifier { .. })
            || !undrop_tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("UNDROP")
        {
            return Err(ParseError::new(
                undrop_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected UNDROP, found '{}'",
                        undrop_tok.lexeme(self.source)
                    ),
                },
            ));
        }
        let undrop_span = undrop_tok.span;

        // DATABASE
        let database_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["DATABASE".to_string()])?;

        if !matches!(database_tok.kind, TokenKind::Identifier { .. })
            || !database_tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("DATABASE")
        {
            return Err(ParseError::new(
                database_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected DATABASE, found '{}'",
                        database_tok.lexeme(self.source)
                    ),
                },
            ));
        }
        let database_span = database_tok.span;

        // Database name
        let name_span = self.parse_qualified_name_span()?;

        let span = Span {
            start: undrop_span.start,
            end: name_span.end,
        };

        Ok(AstStmt::UndropDatabase(Box::new(AstUndropDatabase {
            node_id: self.id_gen.next(),
            span,
            undrop_span,
            database_span,
            name_span,
        })))
    }

    // ========== Helper functions for DATABASE/SCHEMA parsing ==========

    /// Parse IF NOT EXISTS
    pub(crate) fn parse_optional_if_not_exists(&mut self) -> ParseResult<Option<Span>> {
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::If)) {
                let if_tok = self
                    .advance()
                    .expect_invariant("IF keyword consumed after match");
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
                return Ok(Some(Span {
                    start: if_tok.span.start,
                    end: exists_tok.span.end,
                }));
            }
        }
        Ok(None)
    }

    /// Parse IF EXISTS
    pub(crate) fn parse_optional_if_exists(&mut self) -> ParseResult<Option<Span>> {
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::If)) {
                let if_tok = self
                    .advance()
                    .expect_invariant("IF keyword consumed after match");
                let exists_tok = self
                    .advance()
                    .ok_or_eof(self.current_span(), vec!["EXISTS".to_string()])?;
                if !matches!(exists_tok.kind, TokenKind::Keyword(Keyword::Exists)) {
                    return Err(ParseError::new(
                        exists_tok.span,
                        ParseErrorKind::InvalidStatement {
                            message: "Expected EXISTS after IF".to_string(),
                        },
                    ));
                }
                return Ok(Some(Span {
                    start: if_tok.span.start,
                    end: exists_tok.span.end,
                }));
            }
        }
        Ok(None)
    }

    /// Parse IGNORE TABLES WITH INSUFFICIENT DATA RETENTION clause
    pub(crate) fn parse_ignore_tables_clause(&mut self) -> ParseResult<Option<Span>> {
        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("IGNORE") {
                let start = tok.span.start;
                self.advance(); // IGNORE

                // Consume: TABLES WITH INSUFFICIENT DATA RETENTION
                let mut end = tok.span.end;
                for expected in &["TABLES", "WITH", "INSUFFICIENT", "DATA", "RETENTION"] {
                    if let Some(t) = self.peek_non_trivia() {
                        if t.lexeme(self.source).eq_ignore_ascii_case(expected) {
                            end = t.span.end;
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                return Ok(Some(Span { start, end }));
            }
        }
        Ok(None)
    }

    /// MySQL CREATE DATABASE / CREATE SCHEMA tail:
    /// `[DEFAULT] {CHARACTER SET | CHARSET | COLLATE | ENCRYPTION} [=] value`.
    /// Consumes one such clause and returns its (start, end) byte bounds, or
    /// `None` (consuming nothing) when the cursor isn't at a whole one.
    pub(crate) fn try_consume_mysql_charset_property(&mut self) -> ParseResult<Option<(u32, u32)>> {
        const NAMES: &[&[&str]] = &[
            &["CHARACTER", "SET"],
            &["CHARSET"],
            &["COLLATE"],
            &["ENCRYPTION"],
        ];
        self.skip_trivia();
        let first = self.idx;
        let name = self.words_end(first, &["DEFAULT"]).unwrap_or(first);
        let clause = self.any_words_end(name, NAMES).and_then(|named| {
            let value = self.words_end(named, &["="]).unwrap_or(named);
            // A name or a literal, or a template's text.
            let written = matches!(
                self.tokens.get(value)?.kind,
                TokenKind::Identifier { .. } | TokenKind::Literal(_)
            );
            if !written && self.template_word_end(value).is_none() {
                return None;
            }
            let past = self.database_value_end(value)?;
            Some((past, self.tokens_span(first, past)?))
        });
        Ok(clause.map(|(past, span)| {
            self.idx = past;
            (span.start, span.end)
        }))
    }

    /// Keeps the text at the cursor as not read
    /// ([`Self::keep_unread_database_text`]) where it starts as a clause of
    /// [`Self::try_consume_mysql_charset_property`] does, for a caller that
    /// found no whole one. False, consuming nothing, where it does not.
    pub(crate) fn keep_unread_mysql_charset(&mut self, extras: &mut Vec<AstUnknownClause>) -> bool {
        const FIRST: &[&[&str]] = &[&["CHARACTER"], &["CHARSET"], &["COLLATE"], &["ENCRYPTION"]];
        self.skip_trivia();
        let name = self.words_end(self.idx, &["DEFAULT"]).unwrap_or(self.idx);
        self.any_words_end(name, FIRST).is_some() && self.keep_unread_database_text(extras)
    }

    /// The index of the `(` of the `[WITH] TAG (…)` at `i`.
    fn database_tag_list(&self, i: usize) -> Option<usize> {
        let list = self.any_words_end(i, &[&["WITH", "TAG"], &["TAG"]])?;
        self.parens_end(list).map(|_| list)
    }

    /// Parse database properties (DATA_RETENTION_TIME_IN_DAYS = value, etc.)
    fn parse_database_properties(
        &mut self,
        properties: &mut Vec<Span>,
        extras: &mut Vec<AstUnknownClause>,
    ) -> ParseResult<()> {
        while let Some(tok) = self.peek_non_trivia() {
            // Stop conditions
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Semi))
                || matches!(
                    tok.kind,
                    TokenKind::Keyword(Keyword::Comment | Keyword::Tag)
                )
                || self.database_tag_list(self.idx).is_some()
                || self.next_statement_at(self.idx)
            {
                break;
            }

            if let Some((start, end)) = self.try_consume_mysql_charset_property()? {
                properties.push(Span { start, end });
                continue;
            }
            if self.parse_create_database_options(properties)
                || self.keep_unread_mysql_charset(extras)
            {
                continue;
            }

            // A word that is no property, or `OWNER` with no value.
            let unknown = matches!(
                tok.kind,
                TokenKind::Identifier { .. } | TokenKind::Keyword(Keyword::Owner)
            );
            if !unknown || !self.keep_unread_database_text(extras) {
                break;
            }
        }
        Ok(())
    }

    /// Keeps the text at the cursor, consumed, as not read: up to the next
    /// option, `COMMENT`, `TAG` or `WITH`, `;`, or statement
    /// ([`Self::next_statement_at`]). False, consuming nothing, where there
    /// is none.
    fn keep_unread_database_text(&mut self, extras: &mut Vec<AstUnknownClause>) -> bool {
        let first = self.idx;
        let mut past = first + 1;
        while let Some(next) = self.tokens.get(past) {
            let option = matches!(next.kind, TokenKind::Identifier { .. })
                && self.create_database_option_end(past).is_some();
            if option
                || ends_statement(next)
                || self.database_clause_at(past)
                || self.next_statement_at(past)
            {
                break;
            }
            past += 1;
        }
        let Some(span) = self.tokens_span(first, past) else {
            return false;
        };
        extras.push(AstUnknownClause {
            introducer: self.tokens.get(first).map(|t| t.span),
            text: crate::ast::UnreadText { span },
            kind: UnknownKind::Property,
            node_id: self.id_gen.next(),
        });
        self.idx = past;
        true
    }

    /// Parse trailing COMMENT and TAG clauses. A `COMMENT`, `TAG` or `WITH`
    /// that starts neither, nor the next statement, is kept as not read.
    fn parse_database_trailing_clauses(
        &mut self,
        comment_span: &mut Option<Span>,
        tag_span: &mut Option<Span>,
        tags: &mut Vec<AstTagRef>,
        extras: &mut Vec<AstUnknownClause>,
    ) -> ParseResult<()> {
        while let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Semi)) {
                break;
            }

            // COMMENT = '...'
            let comment = self
                .words_end(self.idx, &["COMMENT", "="])
                .and_then(|value| self.database_value_end(value));
            if let Some(past) = comment {
                *comment_span = self.tokens_span(self.idx, past);
                self.idx = past;
                continue;
            }

            // [WITH] TAG (...)
            if let Some(list) = self.database_tag_list(self.idx) {
                let start = tok.span.start;
                self.idx = list;
                let end;
                (end, *tags) = self.parse_tag_assignments_in_parens()?;
                *tag_span = Some(Span { start, end });
                continue;
            }

            let unknown = self.database_clause_at(self.idx) && !self.next_statement_at(self.idx);
            if !unknown || !self.keep_unread_database_text(extras) {
                break;
            }
        }
        Ok(())
    }

    /// True when the current `SET` clause is a multi-property list (a
    /// top-level comma before `;`/EOF), paren-aware so a `TAG (a=1, b=2)`
    /// value list is not counted. Trivia never enters the token stream, so
    /// `peek_ahead` index scanning is safe. Routes a multi-property SET —
    /// which may lead with COMMENT/TAG yet still set DATA_RETENTION — to
    /// SetProperties, whose span the retention resolver scans.
    fn alter_db_set_is_multi_property(&self) -> bool {
        let mut depth: i32 = 0;
        let mut n = 0usize;
        while let Some(tok) = self.peek_ahead(n) {
            if matches!(tok.kind, TokenKind::Eof)
                || matches!(tok.kind, TokenKind::Punctuation(Punctuation::Semi))
            {
                break;
            }
            if let TokenKind::Punctuation(p) = &tok.kind {
                match p {
                    Punctuation::LParen => depth += 1,
                    Punctuation::RParen => depth -= 1,
                    Punctuation::Comma if depth <= 0 => return true,
                    _ => {}
                }
            }
            n += 1;
        }
        false
    }

    //==========================================================================
    // ALTER DATABASE
    //==========================================================================

    /// Parse ALTER DATABASE statement.
    ///
    /// ALTER DATABASE [ IF EXISTS ] <name> <action>
    pub(crate) fn try_parse_alter_database(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("alter_database")?;

        let stmt_start = self.current_span().start;

        // ALTER
        let alter_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["ALTER".to_string()])?;
        let alter_span = alter_tok.span;

        // DATABASE (Identifier, NOT Keyword)
        let database_tok = self
            .advance()
            .ok_or_eof(alter_span, vec!["DATABASE".to_string()])?;
        if !matches!(database_tok.kind, TokenKind::Identifier { .. })
            || !database_tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("DATABASE")
        {
            return Err(ParseError::new(
                database_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected DATABASE, found '{}'",
                        database_tok.lexeme(self.source)
                    ),
                },
            ));
        }
        let database_span = database_tok.span;

        // Optional IF EXISTS
        let if_exists_span = self.parse_optional_if_exists()?;

        // Database name (can be qualified: db_name or account.db_name);
        // T-SQL `CURRENT` names the database in use.
        let current = self
            .peek_non_trivia()
            .filter(|tok| matches!(tok.kind, TokenKind::Keyword(Keyword::Current)))
            .map(|tok| tok.span);
        let name_span = if let Some(current) = current {
            self.advance();
            current
        } else {
            self.parse_qualified_name_span()?
        };

        // Parse action
        let mut extras = Vec::new();
        self.record_setting_secrets(self.idx);
        let (action, stmt_end) = self.parse_alter_database_action(&mut extras)?;

        let stmt = AstAlterDatabase {
            node_id: self.id_gen.next(),
            span: Span {
                start: stmt_start,
                end: stmt_end,
            },
            alter_span,
            database_span,
            if_exists_span,
            name_span,
            action,
            extras,
        };
        Ok(AstStmt::AlterDatabase(Box::new(stmt)))
    }

    /// Parse ALTER DATABASE action.
    ///
    /// Returns (action, end_position)
    fn parse_alter_database_action(
        &mut self,
        extras: &mut Vec<AstUnknownClause>,
    ) -> ParseResult<(AstAlterDatabaseAction, u32)> {
        let action_start = self.current_span().start;

        let tok = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected ALTER DATABASE action".to_string(),
                },
            )
        })?;
        let tok_upper = tok.lexeme(self.source).to_uppercase();

        if let Some(renamed) = self.parse_alter_database_modify_name()? {
            return Ok(renamed);
        }

        let kind: AstAlterDatabaseActionKind;
        let mut action_end: u32;

        match tok_upper.as_str() {
            "RENAME" => {
                let rename_tok = self
                    .advance()
                    .expect_invariant("RENAME consumed after lexeme match");
                let rename_span = rename_tok.span;

                // TO
                let to_tok = self
                    .advance()
                    .ok_or_eof(rename_span, vec!["TO".to_string()])?;
                if !matches!(to_tok.kind, TokenKind::Keyword(Keyword::To))
                    && !to_tok.lexeme(self.source).eq_ignore_ascii_case("TO")
                {
                    return Err(ParseError::new(
                        to_tok.span,
                        ParseErrorKind::InvalidStatement {
                            message: format!("Expected TO, found '{}'", to_tok.lexeme(self.source)),
                        },
                    ));
                }
                let to_span = to_tok.span;

                // New name
                let new_name_span = self.parse_qualified_name_span()?;
                action_end = new_name_span.end;

                kind = AstAlterDatabaseActionKind::RenameTo {
                    rename_span,
                    to_span,
                    new_name_span,
                };
            }

            "SWAP" => {
                let swap_tok = self
                    .advance()
                    .expect_invariant("SWAP consumed after lexeme match");
                let swap_span = swap_tok.span;

                // WITH
                let with_tok = self
                    .advance()
                    .ok_or_eof(swap_span, vec!["WITH".to_string()])?;
                if !matches!(with_tok.kind, TokenKind::Keyword(Keyword::With))
                    && !with_tok.lexeme(self.source).eq_ignore_ascii_case("WITH")
                {
                    return Err(ParseError::new(
                        with_tok.span,
                        ParseErrorKind::InvalidStatement {
                            message: format!(
                                "Expected WITH, found '{}'",
                                with_tok.lexeme(self.source)
                            ),
                        },
                    ));
                }
                let with_span = with_tok.span;

                // Other database name
                let other_db_span = self.parse_qualified_name_span()?;
                action_end = other_db_span.end;

                kind = AstAlterDatabaseActionKind::SwapWith {
                    swap_span,
                    with_span,
                    other_db_span,
                };
            }

            "SET" => {
                let set_tok = self
                    .advance()
                    .expect_invariant("SET consumed after lexeme match");
                let set_span = set_tok.span;

                // Check what follows SET: TAG or properties?
                if let Some(next_tok) = self.peek_non_trivia() {
                    // SET TAG always takes the tag action — its assignments are
                    // comma-separated. A multi-property list led by COMMENT, though,
                    // still carries DATA_RETENTION etc.; route that to SetProperties
                    // so the retention resolver sees the whole clause, reserving
                    // SetComment for the sole-COMMENT form.
                    let multi = self.alter_db_set_is_multi_property();
                    if matches!(next_tok.kind, TokenKind::Keyword(Keyword::Tag)) {
                        // SET TAG
                        let tag_tok = self
                            .advance()
                            .expect_invariant("TAG keyword consumed after match");
                        let tag_span = tag_tok.span;

                        let (assignments_span, tags) =
                            self.parse_tag_list(TagListShape::Assignments)?;
                        action_end = assignments_span.end;

                        kind = AstAlterDatabaseActionKind::SetTag {
                            set_span,
                            tag_span,
                            assignments_span,
                            tags,
                        };
                    } else if !multi && next_tok.lexeme(self.source).eq_ignore_ascii_case("COMMENT")
                    {
                        // SET COMMENT = '...'
                        let comment_tok = self
                            .advance()
                            .expect_invariant("COMMENT consumed after lexeme match");
                        let comment_start = comment_tok.span.start;

                        // = 'value'
                        action_end = self
                            .record_unparsed_secrets_of(|p| p.consume_statement_text())
                            .end;

                        kind = AstAlterDatabaseActionKind::SetComment {
                            set_span,
                            comment_span: Span {
                                start: comment_start,
                                end: action_end,
                            },
                        };
                    } else {
                        // SET properties
                        if next_tok
                            .lexeme(self.source)
                            .eq_ignore_ascii_case("DBPROPERTIES")
                        {
                            self.record_option_list_secrets(self.idx + 1);
                        }
                        let props_start = self.current_span().start;
                        let bound = self.clauses_bound(self.database_set_options_end(self.idx));
                        action_end = self
                            .record_unparsed_secrets_of(|p| p.consume_statement_text_before(bound))
                            .end;

                        kind = AstAlterDatabaseActionKind::SetProperties {
                            set_span,
                            properties_span: Span {
                                start: props_start,
                                end: action_end,
                            },
                        };
                    }
                } else {
                    action_end = set_span.end;
                    kind = AstAlterDatabaseActionKind::SetProperties {
                        set_span,
                        properties_span: set_span,
                    };
                }
            }

            "UNSET" => {
                let unset_tok = self
                    .advance()
                    .expect_invariant("UNSET consumed after lexeme match");
                let unset_span = unset_tok.span;

                // Check what follows UNSET: TAG, COMMENT, or properties?
                if let Some(next_tok) = self.peek_non_trivia() {
                    if matches!(next_tok.kind, TokenKind::Keyword(Keyword::Tag)) {
                        // UNSET TAG
                        let tag_tok = self
                            .advance()
                            .expect_invariant("TAG keyword consumed after match");
                        let tag_span = tag_tok.span;

                        let (tags_span, tags) = self.parse_tag_list(TagListShape::Names)?;
                        action_end = tags_span.end;

                        kind = AstAlterDatabaseActionKind::UnsetTag {
                            unset_span,
                            tag_span,
                            tags_span,
                            tags,
                        };
                    } else if next_tok.lexeme(self.source).eq_ignore_ascii_case("COMMENT") {
                        // UNSET COMMENT
                        let comment_tok = self
                            .advance()
                            .expect_invariant("COMMENT consumed after lexeme match");
                        action_end = comment_tok.span.end;

                        kind = AstAlterDatabaseActionKind::UnsetComment {
                            unset_span,
                            comment_span: comment_tok.span,
                        };
                    } else {
                        // UNSET properties
                        let props_start = self.current_span().start;
                        action_end = self
                            .record_unparsed_secrets_of(|p| p.consume_statement_text())
                            .end;

                        kind = AstAlterDatabaseActionKind::UnsetProperties {
                            unset_span,
                            properties_span: Span {
                                start: props_start,
                                end: action_end,
                            },
                        };
                    }
                } else {
                    action_end = unset_span.end;
                    kind = AstAlterDatabaseActionKind::UnsetProperties {
                        unset_span,
                        properties_span: unset_span,
                    };
                }
            }

            "ENABLE" => {
                let enable_tok = self
                    .advance()
                    .expect_invariant("ENABLE consumed after lexeme match");
                let enable_span = enable_tok.span;

                // REPLICATION or FAILOVER?
                let next_tok = self
                    .advance()
                    .ok_or_eof(enable_span, vec!["REPLICATION or FAILOVER".to_string()])?;
                let next_upper = next_tok.lexeme(self.source).to_uppercase();

                if next_upper == "REPLICATION" {
                    // ENABLE REPLICATION TO ACCOUNTS ...
                    let replication_span = next_tok.span;

                    // TO
                    let _to_tok = self
                        .advance()
                        .ok_or_eof(replication_span, vec!["TO".to_string()])?;

                    // ACCOUNTS
                    let _accounts_tok = self
                        .advance()
                        .ok_or_eof(replication_span, vec!["ACCOUNTS".to_string()])?;

                    // Parse account list and optional IGNORE EDITION CHECK
                    let to_accounts_start = self.current_span().start;
                    let mut ignore_edition_span: Option<Span> = None;
                    action_end = to_accounts_start;

                    while let Some(t) = self.peek_non_trivia() {
                        if matches!(t.kind, TokenKind::Punctuation(Punctuation::Semi)) {
                            break;
                        }
                        if t.lexeme(self.source).eq_ignore_ascii_case("IGNORE") {
                            // IGNORE EDITION CHECK
                            let ignore_start = t.span.start;
                            self.advance(); // IGNORE
                            if let Some(edition) = self.peek_non_trivia() {
                                if edition.lexeme(self.source).eq_ignore_ascii_case("EDITION") {
                                    self.advance();
                                    if let Some(check) = self.peek_non_trivia() {
                                        if check.lexeme(self.source).eq_ignore_ascii_case("CHECK") {
                                            action_end = check.span.end;
                                            self.advance();
                                            ignore_edition_span = Some(Span {
                                                start: ignore_start,
                                                end: action_end,
                                            });
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                        action_end = t.span.end;
                        self.advance();
                    }

                    kind = AstAlterDatabaseActionKind::EnableReplication {
                        enable_span,
                        replication_span,
                        to_accounts_span: Span {
                            start: to_accounts_start,
                            end: action_end,
                        },
                        ignore_edition_span,
                    };
                } else if next_upper == "FAILOVER" {
                    // ENABLE FAILOVER TO ACCOUNTS ...
                    let failover_span = next_tok.span;

                    // TO
                    let _to_tok = self
                        .advance()
                        .ok_or_eof(failover_span, vec!["TO".to_string()])?;

                    // ACCOUNTS
                    let _accounts_tok = self
                        .advance()
                        .ok_or_eof(failover_span, vec!["ACCOUNTS".to_string()])?;

                    let to_accounts_start = self.current_span().start;
                    action_end = self
                        .record_unparsed_secrets_of(|p| p.consume_statement_text())
                        .end;

                    kind = AstAlterDatabaseActionKind::EnableFailover {
                        enable_span,
                        failover_span,
                        to_accounts_span: Span {
                            start: to_accounts_start,
                            end: action_end,
                        },
                    };
                } else {
                    // Unknown ENABLE action
                    action_end = self
                        .record_unparsed_secrets_of(|p| p.consume_statement_text())
                        .end;
                    let unknown_span = Span {
                        start: enable_span.start,
                        end: action_end,
                    };
                    extras.push(AstUnknownClause {
                        node_id: self.id_gen.next(),
                        introducer: Some(enable_span),
                        text: crate::ast::UnreadText { span: unknown_span },
                        kind: UnknownKind::Clause,
                    });
                    kind = AstAlterDatabaseActionKind::Unknown(AstUnknownClause {
                        node_id: self.id_gen.next(),
                        introducer: Some(enable_span),
                        text: crate::ast::UnreadText { span: unknown_span },
                        kind: UnknownKind::Clause,
                    });
                }
            }

            "DISABLE" => {
                let disable_tok = self
                    .advance()
                    .expect_invariant("DISABLE consumed after lexeme match");
                let disable_span = disable_tok.span;

                // REPLICATION or FAILOVER?
                let next_tok = self
                    .advance()
                    .ok_or_eof(disable_span, vec!["REPLICATION or FAILOVER".to_string()])?;
                let next_upper = next_tok.lexeme(self.source).to_uppercase();

                if next_upper == "REPLICATION" {
                    // DISABLE REPLICATION [TO ACCOUNTS ...]
                    let replication_span = next_tok.span;

                    // Optional TO ACCOUNTS
                    let to_accounts_span: Option<Span>;
                    if let Some(to) = self.peek_non_trivia() {
                        if matches!(to.kind, TokenKind::Keyword(Keyword::To))
                            || to.lexeme(self.source).eq_ignore_ascii_case("TO")
                        {
                            let to_start = to.span.start;
                            self.advance(); // TO

                            if let Some(accts) = self.peek_non_trivia() {
                                if accts.lexeme(self.source).eq_ignore_ascii_case("ACCOUNTS") {
                                    self.advance(); // ACCOUNTS
                                    action_end = self
                                        .record_unparsed_secrets_of(|p| p.consume_statement_text())
                                        .end;
                                    to_accounts_span = Some(Span {
                                        start: to_start,
                                        end: action_end,
                                    });
                                } else {
                                    action_end = replication_span.end;
                                    to_accounts_span = None;
                                }
                            } else {
                                action_end = replication_span.end;
                                to_accounts_span = None;
                            }
                        } else {
                            action_end = replication_span.end;
                            to_accounts_span = None;
                        }
                    } else {
                        action_end = replication_span.end;
                        to_accounts_span = None;
                    }

                    kind = AstAlterDatabaseActionKind::DisableReplication {
                        disable_span,
                        replication_span,
                        to_accounts_span,
                    };
                } else if next_upper == "FAILOVER" {
                    // DISABLE FAILOVER [TO ACCOUNTS ...]
                    let failover_span = next_tok.span;

                    // Optional TO ACCOUNTS
                    let to_accounts_span: Option<Span>;
                    if let Some(to) = self.peek_non_trivia() {
                        if matches!(to.kind, TokenKind::Keyword(Keyword::To))
                            || to.lexeme(self.source).eq_ignore_ascii_case("TO")
                        {
                            let to_start = to.span.start;
                            self.advance(); // TO

                            if let Some(accts) = self.peek_non_trivia() {
                                if accts.lexeme(self.source).eq_ignore_ascii_case("ACCOUNTS") {
                                    self.advance(); // ACCOUNTS
                                    action_end = self
                                        .record_unparsed_secrets_of(|p| p.consume_statement_text())
                                        .end;
                                    to_accounts_span = Some(Span {
                                        start: to_start,
                                        end: action_end,
                                    });
                                } else {
                                    action_end = failover_span.end;
                                    to_accounts_span = None;
                                }
                            } else {
                                action_end = failover_span.end;
                                to_accounts_span = None;
                            }
                        } else {
                            action_end = failover_span.end;
                            to_accounts_span = None;
                        }
                    } else {
                        action_end = failover_span.end;
                        to_accounts_span = None;
                    }

                    kind = AstAlterDatabaseActionKind::DisableFailover {
                        disable_span,
                        failover_span,
                        to_accounts_span,
                    };
                } else {
                    // Unknown DISABLE action
                    action_end = self
                        .record_unparsed_secrets_of(|p| p.consume_statement_text())
                        .end;
                    kind = AstAlterDatabaseActionKind::Unknown(AstUnknownClause {
                        node_id: self.id_gen.next(),
                        introducer: Some(disable_span),
                        text: crate::ast::UnreadText {
                            span: Span {
                                start: disable_span.start,
                                end: action_end,
                            },
                        },
                        kind: UnknownKind::Clause,
                    });
                }
            }

            "REFRESH" => {
                let refresh_tok = self
                    .advance()
                    .expect_invariant("REFRESH consumed after lexeme match");
                let refresh_span = refresh_tok.span;
                action_end = refresh_span.end;

                kind = AstAlterDatabaseActionKind::Refresh { refresh_span };
            }

            "PRIMARY" => {
                let primary_tok = self
                    .advance()
                    .expect_invariant("PRIMARY consumed after lexeme match");
                let primary_span = primary_tok.span;
                action_end = primary_span.end;

                kind = AstAlterDatabaseActionKind::Primary { primary_span };
            }

            _ => {
                // Unknown action - capture as unknown clause; a T-SQL action
                // ends where its grammar does if the dialect needs no
                // terminator.
                let introducer_span = tok.span;
                let bound = self
                    .database_action_end(self.idx)
                    .map_or(usize::MAX, |end| self.clauses_bound(end));
                action_end = self
                    .record_unparsed_secrets_of(|p| p.consume_statement_text_before(bound))
                    .end;

                kind = AstAlterDatabaseActionKind::Unknown(AstUnknownClause {
                    node_id: self.id_gen.next(),
                    introducer: Some(introducer_span),
                    text: crate::ast::UnreadText {
                        span: Span {
                            start: introducer_span.start,
                            end: action_end,
                        },
                    },
                    kind: UnknownKind::Clause,
                });
            }
        }

        let action = AstAlterDatabaseAction {
            node_id: self.id_gen.next(),
            span: Span {
                start: action_start,
                end: action_end,
            },
            kind,
        };

        Ok((action, action_end))
    }

    /// SQL Server's `MODIFY NAME = <new_name>` at the current token,
    /// consumed: the action and where it ends; `None` where the current
    /// token starts no such clause (`MODIFY FILE`, `MODIFY FILEGROUP`).
    fn parse_alter_database_modify_name(
        &mut self,
    ) -> ParseResult<Option<(AstAlterDatabaseAction, u32)>> {
        let assigns = self
            .words_end(self.idx, &["MODIFY", "NAME"])
            .and_then(|eq| self.tokens.get(eq))
            .is_some_and(|t| matches!(t.kind, TokenKind::Operator(Operator::Eq)));
        if !assigns {
            return Ok(None);
        }
        let modify_span = self
            .advance()
            .expect_invariant("MODIFY: matched above")
            .span;
        let keyword_span = self.advance().expect_invariant("NAME: matched above").span;
        self.advance().expect_invariant("=: matched above");
        let new_name_span = self.parse_qualified_name_span()?;
        let action = AstAlterDatabaseAction {
            node_id: self.id_gen.next(),
            span: Span {
                start: modify_span.start,
                end: new_name_span.end,
            },
            kind: AstAlterDatabaseActionKind::ModifyName {
                modify_span,
                name_keyword_span: keyword_span,
                new_name_span,
            },
        };
        Ok(Some((action, new_name_span.end)))
    }

    /// The index past T-SQL `ALTER DATABASE … SET` options at `i`:
    /// `option [, option]* [WITH { ROLLBACK AFTER n [SECONDS] | ROLLBACK
    /// IMMEDIATE | NO_WAIT }]`; `i` where none is written.
    fn database_set_options_end(&self, i: usize) -> usize {
        let Some(end) = self.comma_list_end(i, |j| self.database_option_end(j)) else {
            return i;
        };
        self.with_list_end(end, |j| {
            self.words_end(j, &["ROLLBACK", "AFTER"])
                .and_then(|k| self.option_value_end(k))
                .map(|k| self.words_end(k, &["SECONDS"]).unwrap_or(k))
                .or_else(|| self.any_words_end(j, &[&["ROLLBACK", "IMMEDIATE"], &["NO_WAIT"]]))
        })
        .unwrap_or(end)
    }

    /// The index past one T-SQL database option at `i`: `name [=] value
    /// [unit] [(…)]`, `name (…)`, a bare option (`SINGLE_USER`), or
    /// `PARTNER SAFETY FULL`, `PARTNER TIMEOUT n`, `HADR AVAILABILITY
    /// GROUP = name`, `QUERY_STORE CLEAR [ALL]`.
    fn database_option_end(&self, i: usize) -> Option<usize> {
        const BARE: [&str; 12] = [
            "SINGLE_USER",
            "RESTRICTED_USER",
            "MULTI_USER",
            "ONLINE",
            "OFFLINE",
            "EMERGENCY",
            "READ_ONLY",
            "READ_WRITE",
            "ENABLE_BROKER",
            "DISABLE_BROKER",
            "NEW_BROKER",
            "ERROR_BROKER_CONVERSATIONS",
        ];
        if !self.is_word_at(i) {
            return None;
        }
        let next = i + 1;
        if let Some(group) = self.words_end(i, &["HADR", "AVAILABILITY", "GROUP"]) {
            return self.eq_value_end(group);
        }
        if let Some(k) = self
            .words_end(i, &["PARTNER"])
            .and_then(|k| self.any_words_end(k, &[&["SAFETY"], &["TIMEOUT"]]))
        {
            return self.option_value_end(k);
        }
        if let Some(clear) = self.words_end(i, &["QUERY_STORE", "CLEAR"]) {
            return Some(self.words_end(clear, &["ALL"]).unwrap_or(clear));
        }
        let bare = BARE.iter().any(|word| self.word_at(i, word))
            || self.parens_end(next).is_some()
            || self
                .tokens
                .get(next)
                .is_some_and(|t| self.should_stop_scan_at_statement_start(t));
        let value_end = match self.eq_value_end(next) {
            Some(end) => end,
            None if bare => next,
            None => self.option_value_end(next)?,
        };
        let value_end = self
            .any_words_end(
                value_end,
                &[&["SECONDS"], &["MINUTES"], &["HOURS"], &["DAYS"]],
            )
            .unwrap_or(value_end);
        Some(self.parens_end(value_end).unwrap_or(value_end))
    }

    /// The index past a T-SQL `ALTER DATABASE` action at `i` other than
    /// `SET`: `MODIFY { NAME = name | FILE (…) | FILEGROUP name option |
    /// (…) | option }`, `COLLATE name`, `ADD [LOG] FILE (…) [, (…)]* [TO
    /// FILEGROUP name]`, `ADD FILEGROUP name [CONTAINS …]`, `REMOVE {FILE |
    /// FILEGROUP} name`, `{ADD | REMOVE} SECONDARY ON SERVER name [WITH
    /// (…)]`, `FAILOVER`, `FORCE_FAILOVER_ALLOW_DATA_LOSS`; `None` for any
    /// other.
    fn database_action_end(&self, i: usize) -> Option<usize> {
        let file_specs = |k: usize| self.comma_list_end(k, |j| self.parens_end(j));
        if let Some(k) = self.words_end(i, &["MODIFY", "NAME"]) {
            return self.eq_value_end(k);
        }
        if let Some(k) = self.words_end(i, &["MODIFY", "FILE"]) {
            return self.parens_end(k);
        }
        if let Some(k) = self.words_end(i, &["MODIFY", "FILEGROUP"]) {
            let name = self.option_value_end(k)?;
            return Some(
                self.words_end(name, &["NAME"])
                    .and_then(|n| self.eq_value_end(n))
                    .or_else(|| {
                        self.any_words_end(
                            name,
                            &[
                                &["READ_ONLY"],
                                &["READ_WRITE"],
                                &["READONLY"],
                                &["READWRITE"],
                                &["DEFAULT"],
                                &["AUTOGROW_SINGLE_FILE"],
                                &["AUTOGROW_ALL_FILES"],
                            ],
                        )
                    })
                    .unwrap_or(name),
            );
        }
        if let Some(k) = self.words_end(i, &["MODIFY"]) {
            return self.parens_end(k).or_else(|| self.option_item_end(k));
        }
        if let Some(k) = self.words_end(i, &["COLLATE"]) {
            return self.option_value_end(k);
        }
        if let Some(k) = self.words_end(i, &["ADD", "LOG", "FILE"]) {
            return file_specs(k);
        }
        if let Some(k) = self.words_end(i, &["ADD", "FILE"]) {
            let end = file_specs(k)?;
            return Some(
                self.words_end(end, &["TO", "FILEGROUP"])
                    .and_then(|g| self.option_value_end(g))
                    .unwrap_or(end),
            );
        }
        if let Some(k) = self.words_end(i, &["ADD", "FILEGROUP"]) {
            let end = self.option_value_end(k)?;
            return Some(
                self.any_words_end(
                    end,
                    &[
                        &["CONTAINS", "FILESTREAM"],
                        &["CONTAINS", "MEMORY_OPTIMIZED_DATA"],
                    ],
                )
                .unwrap_or(end),
            );
        }
        if let Some(k) = self.any_words_end(i, &[&["REMOVE", "FILE"], &["REMOVE", "FILEGROUP"]]) {
            return self.option_value_end(k);
        }
        if let Some(k) = self.any_words_end(
            i,
            &[
                &["ADD", "SECONDARY", "ON", "SERVER"],
                &["REMOVE", "SECONDARY", "ON", "SERVER"],
            ],
        ) {
            let end = self.option_value_end(k)?;
            return Some(
                self.words_end(end, &["WITH"])
                    .and_then(|w| self.parens_end(w))
                    .unwrap_or(end),
            );
        }
        self.any_words_end(i, &[&["FAILOVER"], &["FORCE_FAILOVER_ALLOW_DATA_LOSS"]])
    }
}
