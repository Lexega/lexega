// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

// ALTER TABLE statement parsing
//
// Follows the standard parser infrastructure patterns:
// - Uses Parser methods (peek_non_trivia, advance, etc.) instead of manual token scanning
// - Integrates parse_expr() for expressions (CLUSTER BY, DEFAULT values)
// - Parses column definitions properly for ADD COLUMN
// - Has recursion protection
// - Consistent error handling with ParseResult<T>

use crate::ast::{
    AstAlterTable, AstAlterTableAction, AstAlterTableActionKind, AstAlteredNullability,
    AstAlteredType, AstRowLevelSecurityMode, AstStmt,
};
use crate::ast::{
    AstAlterTableColumnDef, AstColumnPlacement, AstDataType, AstListedColumnAlteration,
};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, LiteralKind, Punctuation, Span, TokenKind};
use crate::parser::core::{ends_statement, NamePosition, Parser};
use crate::parser::create_table::{is_column_tail_clause_lexeme, is_generated_storage_lexeme};
use crate::parser::tag::TagListShape;

/// A column's default as an alteration names it: `WRITE DEFAULT` is
/// Snowflake's for an Iceberg table's column.
const DEFAULT_WORDS: &[&[&str]] = &[&["DEFAULT"], &["WRITE", "DEFAULT"]];

/// The words that give a column a default, before its value.
const SET_DEFAULT: &[&[&str]] = &[&["SET", "DEFAULT"], &["SET", "WRITE", "DEFAULT"]];

/// Text [`Parser::consume_until_comma_or_end`] went over. From any of its
/// tokens outside parentheses, the text ends where it did.
#[derive(Debug, Default)]
pub(crate) struct ActionText {
    /// Its tokens outside parentheses, in order.
    outside: Vec<usize>,
    /// The index past it.
    stop: usize,
    /// The end of its last token.
    end: u32,
    /// How many tokens the parser had.
    tokens: usize,
}

impl ActionText {
    /// Where the text from the token at `i` ends, as an index and as the end
    /// of its last token, where that token is one outside parentheses.
    fn end_from(&self, i: usize, tokens: &[crate::lexer::Token]) -> Option<(usize, u32)> {
        (self.tokens == tokens.len() && self.outside.binary_search(&i).is_ok())
            .then_some((self.stop, self.end))
    }
}

/// A word of a constraint's state ([`Parser::read_constraint_state`]).
#[derive(Clone, Copy)]
enum StateWord {
    Deferrable(bool),
    InitiallyDeferred(bool),
    Enforced(bool),
    Validated(bool),
    NoInherit,
    Enabled(bool),
    Rely(bool),
}

/// A key constraint as [`Parser::read_key_constraint`] reads it.
#[derive(Default)]
pub(crate) struct KeyRead {
    /// The index past it.
    pub(crate) end: usize,
    /// The index's name (MySQL `UNIQUE KEY name (…)`).
    pub(crate) name: Option<Span>,
    pub(crate) columns: Vec<Span>,
    pub(crate) index: crate::ast::AstKeyIndex,
    /// The `(` of its `WITH (…)` index options.
    pub(crate) options: Option<usize>,
    pub(crate) state: crate::ast::AstConstraintState,
}

/// A foreign key's `REFERENCES …` and what follows it, as
/// [`Parser::read_foreign_key_tail`] reads it.
#[derive(Default)]
pub(crate) struct ForeignKeyTail {
    /// The index past it.
    pub(crate) end: usize,
    /// Where the referenced table's name starts.
    pub(crate) table_at: usize,
    pub(crate) columns: Vec<Span>,
    pub(crate) match_kind: Option<crate::ast::AstForeignKeyMatch>,
    pub(crate) on_delete: Option<crate::ast::AstReferentialAction>,
    pub(crate) on_update: Option<crate::ast::AstReferentialAction>,
    pub(crate) state: crate::ast::AstConstraintState,
}

/// A table constraint's body, past its name, as
/// [`Parser::read_constraint_body`] reads it.
struct ConstraintBody {
    end: usize,
    /// A name the body gives itself (MySQL's `UNIQUE KEY name`).
    name: Option<Span>,
    kind: crate::ast::AstConstraintKind,
    state: crate::ast::AstConstraintState,
}

/// What the next item of a list of `ALTER TABLE` actions is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListItem {
    /// An action of its own.
    Action,
    /// `[COLUMN] <name> <operation>`, after an `ALTER` or `MODIFY`.
    ColumnAlteration,
    /// A table constraint, after an `ADD`.
    AddedConstraint,
}

/// `ALTER TABLE ... ADD <X>` starters that introduce something other than a
/// column definition: anonymous constraints, indexes, partitions, system
/// periods, search optimization, old-style MSSQL `ADD DEFAULT ... FOR`,
/// row policies, and an `IF` that does not open `IF NOT EXISTS`. These keep
/// the Unknown path.
fn is_non_column_add_starter(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("PRIMARY")
        || lexeme.eq_ignore_ascii_case("UNIQUE")
        || lexeme.eq_ignore_ascii_case("FOREIGN")
        || lexeme.eq_ignore_ascii_case("CHECK")
        || lexeme.eq_ignore_ascii_case("INDEX")
        || lexeme.eq_ignore_ascii_case("KEY")
        || lexeme.eq_ignore_ascii_case("FULLTEXT")
        || lexeme.eq_ignore_ascii_case("SPATIAL")
        || lexeme.eq_ignore_ascii_case("PARTITION")
        || lexeme.eq_ignore_ascii_case("SEARCH")
        || lexeme.eq_ignore_ascii_case("PERIOD")
        || lexeme.eq_ignore_ascii_case("ROW")
        || lexeme.eq_ignore_ascii_case("IF")
        || lexeme.eq_ignore_ascii_case("DEFAULT")
}

impl<'a> Parser<'a> {
    pub(crate) fn try_parse_alter_table_stmt_with_parser(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("alter_table")?;

        // ALTER
        let alter_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["ALTER".to_string()])?;
        let alter_span = alter_tok.span;
        let alter_keyword = self.last_token_id();

        // TABLE, with Databricks' STREAMING or Snowflake's EXTERNAL, ICEBERG
        // or INTERACTIVE before it: each is a table.
        let qualified = [
            ("STREAMING", crate::ast::AstAlteredTable::Streaming),
            ("EXTERNAL", crate::ast::AstAlteredTable::External),
            ("ICEBERG", crate::ast::AstAlteredTable::Iceberg),
            ("INTERACTIVE", crate::ast::AstAlteredTable::Interactive),
        ]
        .into_iter()
        .find(|(word, _)| self.words_end(self.idx, &[word, "TABLE"]).is_some())
        .map(|(_, kind)| (self.tokens[self.idx].span, kind));
        let table_kind = qualified.map_or(crate::ast::AstAlteredTable::Table, |(_, kind)| kind);
        if qualified.is_some() {
            self.idx += 1;
        }
        let table_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["TABLE".to_string()])?;
        if !matches!(table_tok.kind, TokenKind::Keyword(Keyword::Table))
            && !table_tok.lexeme(self.source).eq_ignore_ascii_case("TABLE")
        {
            return Err(ParseError::new(
                table_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: "ALTER currently only supports ALTER TABLE".to_string(),
                },
            ));
        }
        let table_span = Span {
            start: qualified.map_or(table_tok.span.start, |(word, _)| word.start),
            end: table_tok.span.end,
        };
        let table_keyword = self.last_token_id();

        // Optional IF EXISTS
        let (if_exists_span, if_keyword, exists_keyword) = self.parse_if_exists_clause()?;

        // Table name
        let (name_span, (name_first, name_past)) = self.parse_table_name()?;
        let name_id = self.id_gen.next();
        let name = self.object_ref_of_range(name_first, name_past, name_id);

        // Parse actions; each parameter's value a `SET` gives is recorded as
        // every statement setting one records it.
        let actions_start = self.current_span().start;
        let actions_first = self.idx;
        let own_action = self.own_table_action_at(table_kind, self.idx);
        let (actions, action_ids, commas) = match own_action {
            Some((past, named)) => {
                let span = Span {
                    start: self.tokens[self.idx].span.start,
                    end: self.tokens[past - 1].span.end,
                };
                self.idx = past;
                let syntax_id = self.syntax_arena.alloc_alter_table_action(
                    crate::syntax::SyntaxAlterTableAction {
                        leading_keyword: None,
                        span,
                    },
                );
                let action = AstAlterTableAction {
                    node_id: self.id_gen.next(),
                    span,
                    syntax_id: Some(syntax_id),
                    kind: AstAlterTableActionKind::NamedAction {
                        kind: named,
                        span,
                        name_span: None,
                        location_spans: Vec::new(),
                        unread: None,
                    },
                };
                (vec![action], vec![syntax_id], Vec::new())
            }
            None => self.parse_alter_table_actions()?,
        };
        self.record_setting_clause_secrets(actions_first, self.idx);
        let actions_end = if let Some(last) = actions.last() {
            last.span.end
        } else {
            name_span.end
        };

        let actions_span = Span {
            start: actions_start,
            end: actions_end,
        };
        let stmt_span = Span {
            start: alter_span.start,
            end: actions_end,
        };

        // Build CST
        let syntax_action_list = crate::syntax::SyntaxAlterTableActionList {
            actions: action_ids,
            commas,
            span: actions_span,
        };
        let syntax_action_list_id = self
            .syntax_arena
            .alloc_alter_table_action_list(syntax_action_list);

        let syntax_stmt = crate::syntax::SyntaxAlterTableStmt {
            alter_keyword,
            table_keyword,
            if_keyword,
            exists_keyword,
            name_span,
            actions: syntax_action_list_id,
            span: stmt_span,
        };
        let syntax_stmt_id = self.syntax_arena.alloc_alter_table_stmt(syntax_stmt);

        Ok(AstStmt::AlterTable(Box::new(AstAlterTable {
            node_id: self.id_gen.next(),
            span: stmt_span,
            syntax_id: Some(syntax_stmt_id),
            alter_span,
            table_span,
            table_kind,
            if_exists_span,
            name,
            written_name_span: name_span,
            actions_span,
            actions,
        })))
    }

    fn parse_if_exists_clause(
        &mut self,
    ) -> ParseResult<(
        Option<Span>,
        Option<crate::cst::TokenId>,
        Option<crate::cst::TokenId>,
    )> {
        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("IF") {
                let if_tok = self
                    .advance()
                    .expect_invariant("IF keyword consumed after match");
                let if_keyword = Some(self.last_token_id());

                if let Some(exists_tok) = self.peek_non_trivia() {
                    if exists_tok
                        .lexeme(self.source)
                        .eq_ignore_ascii_case("EXISTS")
                    {
                        let e = self
                            .advance()
                            .expect_invariant("EXISTS keyword consumed after match");
                        let exists_keyword = Some(self.last_token_id());
                        let if_exists_span = Some(Span {
                            start: if_tok.span.start,
                            end: e.span.end,
                        });
                        return Ok((if_exists_span, if_keyword, exists_keyword));
                    }
                }

                return Err(ParseError::new(
                    if_tok.span,
                    ParseErrorKind::InvalidStatement {
                        message: "ALTER TABLE IF requires EXISTS".to_string(),
                    },
                ));
            }
        }
        Ok((None, None, None))
    }

    /// The table name: `[ONLY] name [*]` (PostgreSQL's `ONLY` and `*` stay in
    /// its span), read as an object name; where no name is read there, every
    /// token up to an action's keyword. With it, the range of the tokens of
    /// the name itself, `ONLY` and `*` left out.
    fn parse_table_name(&mut self) -> ParseResult<(Span, (usize, usize))> {
        let start = self.idx;
        let name_at = if self.word_at(start, "ONLY") && self.object_name_end(start + 1).is_some() {
            start + 1
        } else {
            start
        };
        if let Some(mut end) = self.object_name_end(name_at) {
            let star = self.tokens.get(end).is_some_and(|t| {
                matches!(t.kind, TokenKind::Operator(_)) && t.lexeme(self.source) == "*"
            });
            let name_past = end;
            if star {
                end += 1;
            }
            self.idx = end;
            return Ok((
                Span {
                    start: self.tokens[start].span.start,
                    end: self.tokens[end - 1].span.end,
                },
                (name_at, name_past),
            ));
        }

        let start_pos = self.current_span().start;
        let mut end_pos = start_pos;
        let mut has_name = false;

        while let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("ADD")
                || tok.lexeme(self.source).eq_ignore_ascii_case("DROP")
                || tok.lexeme(self.source).eq_ignore_ascii_case("RENAME")
                || tok.lexeme(self.source).eq_ignore_ascii_case("SWAP")
                || tok.lexeme(self.source).eq_ignore_ascii_case("ALTER")
                || tok.lexeme(self.source).eq_ignore_ascii_case("MODIFY")  // MODIFY COLUMN is an alias for ALTER COLUMN
                || tok.lexeme(self.source).eq_ignore_ascii_case("CLUSTER")
                || tok.lexeme(self.source).eq_ignore_ascii_case("SET")
                || tok.lexeme(self.source).eq_ignore_ascii_case("UNSET")
                || tok.lexeme(self.source).eq_ignore_ascii_case("SUSPEND")
                || tok.lexeme(self.source).eq_ignore_ascii_case("RESUME")
                // ROW LEVEL SECURITY toggle starters.
                || tok.lexeme(self.source).eq_ignore_ascii_case("ENABLE")
                || tok.lexeme(self.source).eq_ignore_ascii_case("DISABLE")
                || tok.lexeme(self.source).eq_ignore_ascii_case("FORCE")
                || tok.lexeme(self.source).eq_ignore_ascii_case("NO")
                || matches!(tok.kind, TokenKind::Eof | TokenKind::Punctuation(Punctuation::Semi))
            {
                break;
            }
            let t = self
                .advance()
                .expect_invariant("table name token consumed after peek in parse_table_name");
            end_pos = t.span.end;
            has_name = true;
        }

        if !has_name {
            return Err(ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "ALTER TABLE requires a table name".to_string(),
                },
            ));
        }

        Ok((
            Span {
                start: start_pos,
                end: end_pos,
            },
            (start, self.idx),
        ))
    }

    fn parse_alter_table_actions(
        &mut self,
    ) -> ParseResult<(
        Vec<AstAlterTableAction>,
        Vec<crate::syntax::SyntaxAlterTableActionId>,
        Vec<crate::cst::TokenId>,
    )> {
        let mut actions = Vec::new();
        let mut action_ids = Vec::new();
        let mut commas = Vec::new();

        if self.peek_non_trivia().is_none()
            || matches!(
                self.peek().map(|t| &t.kind),
                Some(TokenKind::Eof) | Some(TokenKind::Punctuation(Punctuation::Semi))
            )
        {
            return Ok((actions, action_ids, commas));
        }

        // Whether the actions so far end a list of column alterations after
        // `ALTER` or `MODIFY`, which a later item continues.
        let mut alters_columns = false;
        // Whether they end a list of what an `ADD` adds, as T-SQL's is.
        let mut adds = false;
        loop {
            let lead = self.idx;
            let item = if alters_columns && self.column_alteration_item_at(lead) {
                ListItem::ColumnAlteration
            } else if adds && self.table_constraint_end(lead).is_some() {
                ListItem::AddedConstraint
            } else {
                ListItem::Action
            };
            let action = self.parse_single_alter_action(item)?;
            alters_columns =
                item == ListItem::ColumnAlteration || self.column_alteration_led_at(lead);
            adds = item == ListItem::AddedConstraint
                || self
                    .any_words_end(
                        lead,
                        &[
                            &["ADD"],
                            &["WITH", "CHECK", "ADD"],
                            &["WITH", "NOCHECK", "ADD"],
                        ],
                    )
                    .is_some();
            let syntax_action = crate::syntax::SyntaxAlterTableAction {
                leading_keyword: None,
                span: action.span,
            };
            let syntax_id = self.syntax_arena.alloc_alter_table_action(syntax_action);
            action_ids.push(syntax_id);
            actions.push(action);

            if let Some(tok) = self.peek_non_trivia() {
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                    let _ = self.advance();
                    commas.push(self.last_token_id());
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        Ok((actions, action_ids, commas))
    }

    /// Whether the action at `i` alters a column after `ALTER` or `MODIFY`,
    /// `COLUMN` written or not.
    fn column_alteration_led_at(&self, i: usize) -> bool {
        (self.word_at(i, "ALTER") || self.word_at(i, "MODIFY"))
            && ((self.word_at(i + 1, "COLUMN")
                && self
                    .peek_at(i + 2)
                    .is_some_and(|name| self.can_be_identifier_token(name)))
                || self.bare_column_alteration_at(i + 1, self.named_table_action_at(i).is_none()))
    }

    /// One action, or a later item of the list an earlier one starts.
    fn parse_single_alter_action(&mut self, item: ListItem) -> ParseResult<AstAlterTableAction> {
        let expected = |p: &Self| {
            ParseError::new(
                p.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "Expected ALTER TABLE action".to_string(),
                },
            )
        };
        let mut start_tok = self.peek_non_trivia().ok_or_else(|| expected(self))?;

        let action_start = start_tok.span.start;
        // T-SQL's `WITH {CHECK | NOCHECK}` before `ADD` or a constraint
        // check belongs to the action it precedes.
        let checked = self
            .any_words_end(self.idx, &[&["WITH", "CHECK"], &["WITH", "NOCHECK"]])
            .filter(|&k| {
                self.word_at(k, "ADD")
                    || self
                        .any_words_end(k, &[&["CHECK", "CONSTRAINT"], &["NOCHECK", "CONSTRAINT"]])
                        .is_some()
            });
        if let Some(k) = checked {
            self.idx = k;
            start_tok = self.peek_non_trivia().ok_or_else(|| expected(self))?;
        }
        let first_idx = self.idx;
        let kind: AstAlterTableActionKind;

        if item == ListItem::ColumnAlteration {
            kind = self.parse_column_alteration(None, true, action_start)?;
        } else if item == ListItem::AddedConstraint {
            kind = self.parse_added_constraint(None)?;
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("ADD")
            && self.is_row_access_policy_pattern(1)
        {
            kind = self.parse_governance_action()?;
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("DROP") {
            // Check for DROP ALL ROW ACCESS POLICIES or DROP ROW ACCESS POLICY
            if self.is_drop_all_row_access_policies_pattern()
                || self.is_row_access_policy_pattern(1)
            {
                kind = self.parse_governance_action()?;
            } else {
                kind = self.parse_drop_action()?;
            }
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("ADD") {
            kind = self.parse_add_action()?;
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("RENAME") {
            kind = self.parse_rename_action()?;
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("CHANGE") {
            kind = self.parse_change_column_action()?;
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("ALTER")
            || start_tok.lexeme(self.source).eq_ignore_ascii_case("MODIFY")
        {
            // MODIFY COLUMN is an alias for ALTER COLUMN in Snowflake
            kind = self.parse_alter_column_action()?;
        } else if self.words_end(self.idx, &["CLUSTER", "ON"]).is_some() {
            // PostgreSQL `CLUSTER ON index`: the index a later `CLUSTER` orders by.
            let start = start_tok.span.start;
            let end = self.consume_until_comma_or_end()?;
            kind = AstAlterTableActionKind::Unknown {
                text: crate::ast::UnreadText {
                    span: Span { start, end },
                },
            };
        } else if start_tok
            .lexeme(self.source)
            .eq_ignore_ascii_case("CLUSTER")
        {
            kind = self.parse_cluster_by_action()?;
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("SET") {
            // Check for table-level policies: SET AGGREGATION POLICY or SET JOIN POLICY
            if self.is_table_level_policy_pattern() {
                kind = self.parse_governance_action()?;
            } else if let Some(owner) = self.take_owner_to()? {
                // Databricks `SET OWNER TO principal`.
                kind = owner;
            } else if self
                .any_words_end(
                    self.idx,
                    &[&["SET", "LOCATION"], &["SET", "IDENTIFIER", "FIELDS"]],
                )
                .is_some()
            {
                // Databricks / Hive `SET LOCATION '…'`, Iceberg `SET IDENTIFIER
                // FIELDS …`.
                let start = start_tok.span.start;
                let end = self.consume_until_comma_or_end()?;
                kind = AstAlterTableActionKind::Unknown {
                    text: crate::ast::UnreadText {
                        span: Span { start, end },
                    },
                };
            } else {
                kind = self.parse_set_action()?;
            }
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("UNSET") {
            // Check for table-level policies: UNSET AGGREGATION POLICY or UNSET JOIN POLICY
            if self.is_table_level_policy_pattern() {
                kind = self.parse_governance_action()?;
            } else {
                kind = self.parse_unset_action()?;
            }
        } else if start_tok.lexeme(self.source).eq_ignore_ascii_case("SWAP") {
            kind = self.parse_swap_action()?;
        } else if start_tok
            .lexeme(self.source)
            .eq_ignore_ascii_case("SUSPEND")
            || start_tok.lexeme(self.source).eq_ignore_ascii_case("RESUME")
        {
            kind = self.parse_suspend_resume_action()?;
        } else if self.is_row_level_security_at() {
            kind = self.parse_row_level_security_action()?;
        } else if let Some(typed) = self.try_parse_owner_or_partition_action()? {
            kind = typed;
        } else if let Some(grammar_end) = self.tsql_table_action_end(self.idx) {
            let target = self
                .tsql_switch_target_at(self.idx)
                .and_then(|at| self.object_ref_at(at, self.id_gen.next()))
                .map(|(_, target)| target);
            let bound = self.clauses_bound(grammar_end);
            let end = if bound == usize::MAX {
                let _ = self.advance();
                self.consume_until_comma_or_end()?
            } else {
                self.record_unparsed_secrets_of(|p| p.consume_statement_text_before(bound))
                    .end
            };
            kind = match target {
                Some(target) => AstAlterTableActionKind::SwitchTo { target },
                None => AstAlterTableActionKind::GovernanceSpan {
                    text: crate::ast::UnreadText {
                        span: Span {
                            start: action_start,
                            end,
                        },
                    },
                },
            };
        } else {
            kind = self.parse_governance_action()?;
        }

        // An action kept as written whose leading words say what it is.
        let kind = if let Some(span) = kind.as_written() {
            // T-SQL's `[ADD] [CONSTRAINT name] DEFAULT <value> FOR <column>`.
            let from = self.words_end(first_idx, &["ADD"]).unwrap_or(first_idx);
            self.record_constraint_default_secrets(from, self.idx);
            let lead = self.named_table_action_lead(first_idx);
            let read_to =
                lead.and_then(|(named, past)| self.named_action_end(first_idx, past, named));
            // The action as its syntax gives it, where it was read so.
            let lead = match read_to {
                Some((_, named)) => Some((named, ())),
                None => lead.map(|(named, _)| (named, ())),
            };
            let read_to = read_to.map(|(end, _)| end);
            let (span, unread) = match read_to {
                Some(end) => {
                    self.leave_at_action_end(end)?;
                    let end = self.last_consumed_span().map_or(span.end, |last| last.end);
                    (
                        Span {
                            start: span.start,
                            end,
                        },
                        None,
                    )
                }
                None => (span, Some(crate::ast::UnreadText { span })),
            };
            let trigger_state = lead
                .filter(|(named, _)| {
                    matches!(
                        named,
                        crate::ast::AstNamedTableAction::EnableTrigger
                            | crate::ast::AstNamedTableAction::DisableTrigger
                    )
                })
                .and(read_to)
                .and_then(|end| self.trigger_state_in(first_idx, end));
            match (trigger_state, lead) {
                (Some((action, target)), _) => AstAlterTableActionKind::TriggerState {
                    action,
                    target,
                    span,
                },
                (None, Some((named, _))) => AstAlterTableActionKind::NamedAction {
                    kind: named,
                    span,
                    location_spans: match named {
                        crate::ast::AstNamedTableAction::SetLocation
                        | crate::ast::AstNamedTableAction::AddPartition
                        | crate::ast::AstNamedTableAction::PartitionMaintenance => {
                            self.location_literals_in(first_idx, self.idx)
                        }
                        crate::ast::AstNamedTableAction::DropConstraint
                        | crate::ast::AstNamedTableAction::DropIndex
                        | crate::ast::AstNamedTableAction::DropForeignKey
                        | crate::ast::AstNamedTableAction::DropCheck
                        | crate::ast::AstNamedTableAction::DropPartition
                        | crate::ast::AstNamedTableAction::DropPeriod
                        | crate::ast::AstNamedTableAction::DropSystemVersioning
                        | crate::ast::AstNamedTableAction::AddPrivacyPolicy
                        | crate::ast::AstNamedTableAction::DropPrivacyPolicy
                        | crate::ast::AstNamedTableAction::IdentifierFields
                        | crate::ast::AstNamedTableAction::DropSnapshotName
                        | crate::ast::AstNamedTableAction::AddPrimaryKey
                        | crate::ast::AstNamedTableAction::AddUnique
                        | crate::ast::AstNamedTableAction::AddCheck
                        | crate::ast::AstNamedTableAction::AddIndex
                        | crate::ast::AstNamedTableAction::AddPeriod
                        | crate::ast::AstNamedTableAction::AddDefault
                        | crate::ast::AstNamedTableAction::CheckConstraint
                        | crate::ast::AstNamedTableAction::NocheckConstraint
                        | crate::ast::AstNamedTableAction::EnableTrigger
                        | crate::ast::AstNamedTableAction::DisableTrigger
                        | crate::ast::AstNamedTableAction::ChangeTracking
                        | crate::ast::AstNamedTableAction::FiletableNamespace
                        | crate::ast::AstNamedTableAction::Rebuild
                        | crate::ast::AstNamedTableAction::RenameIndex
                        | crate::ast::AstNamedTableAction::RenameConstraint
                        | crate::ast::AstNamedTableAction::AlterIndex
                        | crate::ast::AstNamedTableAction::AlterConstraint
                        | crate::ast::AstNamedTableAction::ValidateConstraint
                        | crate::ast::AstNamedTableAction::TableOption
                        | crate::ast::AstNamedTableAction::Inherit
                        | crate::ast::AstNamedTableAction::NoInherit
                        | crate::ast::AstNamedTableAction::ReplicaIdentity
                        | crate::ast::AstNamedTableAction::Distribution
                        | crate::ast::AstNamedTableAction::RuleState
                        | crate::ast::AstNamedTableAction::SearchOptimization
                        | crate::ast::AstNamedTableAction::DropUnique
                        | crate::ast::AstNamedTableAction::ResetOptions
                        | crate::ast::AstNamedTableAction::RowLevelSecurity
                        | crate::ast::AstNamedTableAction::KeysState
                        | crate::ast::AstNamedTableAction::DropFeature { .. }
                        | crate::ast::AstNamedTableAction::PredictiveOptimization
                        | crate::ast::AstNamedTableAction::RefreshSchedule
                        | crate::ast::AstNamedTableAction::ReplaceColumns
                        | crate::ast::AstNamedTableAction::AppendFrom
                        | crate::ast::AstNamedTableAction::RefreshFiles
                        | crate::ast::AstNamedTableAction::Refresh
                        | crate::ast::AstNamedTableAction::SuspendRefresh
                        | crate::ast::AstNamedTableAction::ResumeRefresh
                        | crate::ast::AstNamedTableAction::AddFiles
                        | crate::ast::AstNamedTableAction::RemoveFiles => Vec::new(),
                    },
                    unread,
                    name_span: match named {
                        crate::ast::AstNamedTableAction::Inherit
                        | crate::ast::AstNamedTableAction::NoInherit
                        | crate::ast::AstNamedTableAction::AppendFrom => {
                            self.inherited_table_at(first_idx)
                        }
                        crate::ast::AstNamedTableAction::AddPrivacyPolicy
                        | crate::ast::AstNamedTableAction::DropPrivacyPolicy => {
                            self.privacy_policy_at(first_idx)
                        }
                        crate::ast::AstNamedTableAction::DropConstraint
                        | crate::ast::AstNamedTableAction::DropIndex
                        | crate::ast::AstNamedTableAction::DropForeignKey
                        | crate::ast::AstNamedTableAction::DropCheck
                        | crate::ast::AstNamedTableAction::DropPartition
                        | crate::ast::AstNamedTableAction::DropPeriod
                        | crate::ast::AstNamedTableAction::DropSystemVersioning
                        | crate::ast::AstNamedTableAction::IdentifierFields
                        | crate::ast::AstNamedTableAction::DropSnapshotName
                        | crate::ast::AstNamedTableAction::AddPrimaryKey
                        | crate::ast::AstNamedTableAction::AddUnique
                        | crate::ast::AstNamedTableAction::AddCheck
                        | crate::ast::AstNamedTableAction::AddIndex
                        | crate::ast::AstNamedTableAction::AddPartition
                        | crate::ast::AstNamedTableAction::AddPeriod
                        | crate::ast::AstNamedTableAction::AddDefault
                        | crate::ast::AstNamedTableAction::CheckConstraint
                        | crate::ast::AstNamedTableAction::NocheckConstraint
                        | crate::ast::AstNamedTableAction::EnableTrigger
                        | crate::ast::AstNamedTableAction::DisableTrigger
                        | crate::ast::AstNamedTableAction::ChangeTracking
                        | crate::ast::AstNamedTableAction::FiletableNamespace
                        | crate::ast::AstNamedTableAction::Rebuild
                        | crate::ast::AstNamedTableAction::RenameIndex
                        | crate::ast::AstNamedTableAction::RenameConstraint
                        | crate::ast::AstNamedTableAction::AlterIndex
                        | crate::ast::AstNamedTableAction::AlterConstraint
                        | crate::ast::AstNamedTableAction::ValidateConstraint
                        | crate::ast::AstNamedTableAction::TableOption
                        | crate::ast::AstNamedTableAction::ReplicaIdentity
                        | crate::ast::AstNamedTableAction::Distribution
                        | crate::ast::AstNamedTableAction::PartitionMaintenance
                        | crate::ast::AstNamedTableAction::RuleState
                        | crate::ast::AstNamedTableAction::SearchOptimization
                        | crate::ast::AstNamedTableAction::DropUnique
                        | crate::ast::AstNamedTableAction::ResetOptions
                        | crate::ast::AstNamedTableAction::RowLevelSecurity
                        | crate::ast::AstNamedTableAction::KeysState
                        | crate::ast::AstNamedTableAction::DropFeature { .. }
                        | crate::ast::AstNamedTableAction::ReplaceColumns
                        | crate::ast::AstNamedTableAction::SetLocation
                        | crate::ast::AstNamedTableAction::RefreshSchedule
                        | crate::ast::AstNamedTableAction::RefreshFiles
                        | crate::ast::AstNamedTableAction::Refresh
                        | crate::ast::AstNamedTableAction::SuspendRefresh
                        | crate::ast::AstNamedTableAction::ResumeRefresh
                        | crate::ast::AstNamedTableAction::AddFiles
                        | crate::ast::AstNamedTableAction::RemoveFiles
                        | crate::ast::AstNamedTableAction::PredictiveOptimization => {
                            self.dropped_object_name_at(first_idx)
                        }
                    },
                },
                (None, None) => kind,
            }
        } else {
            kind
        };

        // The action ends at the last token it took, at the end of the input
        // too, where no token follows it.
        let action_end = self
            .last_consumed_span()
            .map_or(action_start, |last| last.end.max(action_start));
        let span = Span {
            start: action_start,
            end: action_end,
        };

        Ok(AstAlterTableAction {
            node_id: self.id_gen.next(),
            span,
            syntax_id: None,
            kind,
        })
    }

    fn parse_add_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let add_tok = self
            .advance()
            .expect_invariant("ADD keyword consumed after caller match");
        let add_span = Some(add_tok.span);

        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("COLUMN")
                || tok.lexeme(self.source).eq_ignore_ascii_case("COLUMNS")
            {
                let col_tok = self
                    .advance()
                    .expect_invariant("COLUMN keyword consumed after match in parse_add_action");
                return self.parse_added_columns(add_span, Some(col_tok.span));
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("CONSTRAINT")
                || (tok.lexeme(self.source).eq_ignore_ascii_case("FOREIGN")
                    && self.lexeme_at_is(self.idx + 1, "KEY"))
                || (tok.lexeme(self.source).eq_ignore_ascii_case("PRIMARY")
                    && self.lexeme_at_is(self.idx + 1, "KEY"))
                || tok.lexeme(self.source).eq_ignore_ascii_case("UNIQUE")
            {
                return self.parse_added_constraint(add_span);
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("DATA")
                && self
                    .peek_at(self.idx + 1)
                    .is_some_and(|t2| t2.lexeme(self.source).eq_ignore_ascii_case("METRIC"))
            {
                // ADD DATA METRIC FUNCTION <name> ON (<cols>)
                return self.parse_add_data_metric_function(add_span);
            } else if let Some(action) = self.added_column_tag(add_tok.span) {
                return Ok(action);
            } else if let Some(past) = self.words_end(self.idx, &["STORAGE", "LIFECYCLE", "POLICY"])
            {
                if let Some(policy) = self.added_lifecycle_policy(add_span, past) {
                    return Ok(policy);
                }
            } else if self.bare_added_column_at(self.idx) {
                return self.parse_added_columns(add_span, None);
            }
        }

        let end = self.consume_until_comma_or_end()?;
        Ok(AstAlterTableActionKind::Unknown {
            text: crate::ast::UnreadText {
                span: Span {
                    start: add_tok.span.start,
                    end,
                },
            },
        })
    }

    /// Snowflake's "ADD STORAGE LIFECYCLE POLICY <policy_name> ON (
    /// <col_name> [ , <col_name> ... ] )" from the current token on, its
    /// words ending at `past`, consumed. `None`, consuming nothing, where it is
    /// not written so.
    fn added_lifecycle_policy(
        &mut self,
        add_span: Option<Span>,
        past: usize,
    ) -> Option<AstAlterTableActionKind> {
        let (on, policy_name_span) = self.name_span_at(past, NamePosition::Object)?;
        let open = self.words_end(on, &["ON"])?;
        let close = self.parens_end(open)?;
        let word = |at: usize| Some(self.tokens[at].span);
        let policy = AstAlterTableActionKind::AddStorageLifecyclePolicy {
            add_span,
            storage_span: word(past - 3),
            lifecycle_span: word(past - 2),
            policy_span: word(past - 1),
            policy_name_span,
            on_span: word(on),
            columns_span: self.tokens_span(open, close)?,
        };
        self.idx = close;
        Some(policy)
    }

    /// `TAG <tag>('<value>') ON COLUMN <col>` at the current token, after the
    /// `ADD` at `add`, consumed: Snowflake's samples tag a column so. `None`,
    /// consuming nothing, for anything else (`ADD tag VARCHAR(20)` adds a
    /// column named `tag`).
    fn added_column_tag(&mut self, add: Span) -> Option<AstAlterTableActionKind> {
        let tag_span = self.peek_at(self.idx)?.span;
        if !self.word_at(self.idx, "TAG") {
            return None;
        }
        let (open, name) = self.object_ref_at(self.idx + 1, self.id_gen.next())?;
        let close = self.parens_end(open)?;
        let value = self.peek_at(open + 1)?;
        if close != open + 3 || !value.kind.is_string_literal() {
            return None;
        }
        let column_at = self.words_end(close, &["ON", "COLUMN"])?;
        let column = self
            .peek_at(column_at)
            .filter(|t| self.can_be_identifier_token(t))?
            .span;
        self.idx = column_at + 1;
        Some(AstAlterTableActionKind::SetColumnTag {
            alter_span: None,
            column_span: Some(self.tokens[column_at - 1].span),
            column_name_span: column,
            set_span: None,
            tag_span: Some(tag_span),
            assignments_span: Span {
                start: add.start,
                end: column.end,
            },
            added: true,
            tags: vec![crate::ast::AstTagRef {
                name,
                value: Some(value.span),
            }],
        })
    }

    /// Whether a column definition, `[IF NOT EXISTS]` past, starts at `i`
    /// after a bare `ADD` (T-SQL's idiom, accepted by most dialects): a name
    /// that starts no other `ADD` form, then a type or `AS` (a computed
    /// column).
    fn bare_added_column_at(&self, i: usize) -> bool {
        let at = self.words_end(i, &["IF", "NOT", "EXISTS"]).unwrap_or(i);
        // `ADD TRIGGER ON UPDATE`, `ADD PRIVACY POLICY p`: a named action, no
        // column.
        let named = i
            .checked_sub(1)
            .is_some_and(|add| self.named_table_action_at(add).is_some());
        !named
            && self.peek_at(at).is_some_and(|name| {
                self.can_be_identifier_token(name)
                    && !is_non_column_add_starter(name.lexeme(self.source))
            })
            && self.peek_at(at + 1).is_some_and(|next| {
                self.can_be_identifier_token(next)
                    || matches!(next.kind, TokenKind::Keyword(Keyword::As))
                    || self.set_type_at(at + 1)
            })
    }

    /// The constraint at the current token, after its `ADD` or, with no
    /// `add_span`, as a later item of the list an `ADD` adds.
    fn parse_added_constraint(
        &mut self,
        add_span: Option<Span>,
    ) -> ParseResult<AstAlterTableActionKind> {
        let first = self.idx;
        let constraint_span = if self.word_at(first, "CONSTRAINT") {
            let tok = self
                .advance()
                .expect_invariant("CONSTRAINT keyword consumed after match");
            Some(tok.span)
        } else {
            None
        };
        let start = self.current_span().start;
        let text_end = self.consume_until_comma_or_end()?;
        if constraint_span.is_some() || add_span.is_none() {
            self.record_constraint_default_secrets(first, self.idx);
        }
        let read = self.read_table_constraint(first);
        let read_to = read.as_ref().map(|(past, _)| *past);
        let (end, unread) = match read_to {
            Some(past) => {
                self.leave_at_action_end(past)?;
                (
                    self.last_consumed_span().map_or(text_end, |last| last.end),
                    None,
                )
            }
            None => (
                text_end,
                Some(crate::ast::UnreadText {
                    span: Span {
                        start,
                        end: text_end,
                    },
                }),
            ),
        };
        let details = read.map(|(_, details)| details);
        let expressions = self.constraint_expressions(first, self.idx);
        let default_span = self.constraint_default(first, self.idx);
        Ok(AstAlterTableActionKind::AddConstraint {
            add_span,
            constraint_span,
            details_span: Span { start, end },
            details,
            expressions,
            default_span,
            unread,
        })
    }

    /// The columns `ADD [COLUMN | COLUMNS]` adds: `[IF NOT EXISTS]`, then
    /// definitions listed with commas or in parentheses.
    fn parse_added_columns(
        &mut self,
        add_span: Option<Span>,
        column_span: Option<Span>,
    ) -> ParseResult<AstAlterTableActionKind> {
        let if_not_exists_span = if self.words_end(self.idx, &["IF", "NOT", "EXISTS"]).is_some() {
            self.parse_optional_if_not_exists()?
        } else {
            None
        };
        let open = self
            .peek()
            .filter(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
            .map(|t| t.span);
        if let Some(open) = open {
            let _ = self.advance();
            let columns = self.parse_column_definitions(true)?;
            let close = self
                .peek()
                .filter(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)))
                .map(|t| t.span)
                .ok_or_else(|| {
                    ParseError::new(
                        self.current_span(),
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected ')' after the column definitions".to_string(),
                        },
                    )
                })?;
            let _ = self.advance();
            return Ok(AstAlterTableActionKind::AddColumn {
                add_span,
                column_span,
                if_not_exists_span,
                columns_span: Span {
                    start: open.start,
                    end: close.end,
                },
                parenthesized: true,
                columns,
            });
        }
        let start = self.current_span().start;
        let columns = self.parse_column_definitions(false)?;
        let end = columns.last().map_or(start, |last| last.full_span.end);
        Ok(AstAlterTableActionKind::AddColumn {
            add_span,
            column_span,
            if_not_exists_span,
            columns_span: Span { start, end },
            parenthesized: false,
            columns,
        })
    }

    /// The columns a `DROP [COLUMN]` names, `COLUMN` (`column_span`, where
    /// written) consumed: `[IF EXISTS]` and the columns, then `CASCADE` or
    /// `RESTRICT` after one name or a list in parentheses.
    fn parse_dropped_columns(
        &mut self,
        drop_span: Option<Span>,
        column_span: Option<Span>,
    ) -> ParseResult<AstAlterTableActionKind> {
        let start = self.current_span().start;
        let if_exists = self.consume_if_exists();
        let (columns, list_end) = self.dropped_columns_at(self.idx);
        let end = match list_end {
            Some(list_end) => {
                self.record_unparsed_secrets_of(|p| p.consume_statement_text_before(list_end))
                    .end
            }
            None => {
                let names = self
                    .parens_end(self.idx)
                    .or_else(|| self.object_name_end(self.idx))
                    .unwrap_or(self.idx);
                let end = self
                    .any_words_end(names, &[&["CASCADE"], &["RESTRICT"]])
                    .unwrap_or(names);
                self.consume_action_text(end)?.end
            }
        };
        Ok(AstAlterTableActionKind::DropColumn {
            drop_span,
            column_span,
            if_exists,
            columns_span: Span { start, end },
            columns,
        })
    }

    /// Whether the columns of a `DROP` with `COLUMN` left out start at the
    /// current token, the `DROP` at `drop_at`, where the dialect reads a
    /// word there as a column's name
    /// ([`crate::dialect::Dialect::table_drop_name`]): after `[IF EXISTS]`,
    /// a list in parentheses, or a name the dialect does not reserve. A word
    /// that leads another drop ([`Self::named_table_action_lead`]) is that
    /// drop where more of it is written after the word; alone, it names a
    /// column.
    fn dropped_columns_lead_here(&self, drop_at: usize) -> bool {
        match self.dialect.table_drop_name() {
            crate::dialect::TableDropName::Column => {}
            crate::dialect::TableDropName::NoColumn => return false,
        }
        let at = self
            .words_end(self.idx, &["IF", "EXISTS"])
            .unwrap_or(self.idx);
        if self.parens_end(at).is_some() {
            return true;
        }
        // A word the dialect reserves names no column unquoted.
        let reserved = self.tokens.get(at).is_some_and(|word| {
            matches!(
                word.kind,
                TokenKind::Keyword(_)
                    | TokenKind::Identifier {
                        kind: crate::lexer::IdentifierKind::Unquoted,
                        ..
                    }
            ) && self.dialect.is_reserved_keyword(word.lexeme(self.source))
        });
        !reserved
            && self.name_span_at(at, NamePosition::Object).is_some()
            && (self.named_table_action_lead(drop_at).is_none()
                || self.drop_word_alone_before(at + 1))
    }

    /// Whether a word after `DROP` stands alone before token `k`: the
    /// action ends there (a comma, the statement's end, a statement after
    /// it), or a column drop's `RESTRICT` or `CASCADE` follows.
    fn drop_word_alone_before(&self, k: usize) -> bool {
        let Some(next) = crate::parser::principal::next_non_trivia_idx(self.tokens, k) else {
            return true;
        };
        matches!(
            self.tokens[next].kind,
            TokenKind::Eof
                | TokenKind::Punctuation(Punctuation::Semi)
                | TokenKind::Punctuation(Punctuation::Comma)
        ) || self
            .any_words_end(next, &[&["CASCADE"], &["RESTRICT"]])
            .is_some()
            || self.starts_statement(next, crate::parser::core::StatementContext::Recovery)
    }

    fn parse_drop_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let drop_at = self.idx;
        let drop_tok = self
            .advance()
            .expect_invariant("DROP keyword consumed after caller match");
        let drop_span = Some(drop_tok.span);

        if let Some(tok) = self.peek_non_trivia() {
            if self.is_row_filter_pattern(0) {
                let row_tok = self
                    .advance()
                    .expect_invariant("ROW consumed after DROP for row filter");
                let filter_tok = self.advance().ok_or_else(|| {
                    ParseError::new(
                        row_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected FILTER after ROW".to_string(),
                        },
                    )
                })?;

                return Ok(AstAlterTableActionKind::DropRowFilter {
                    drop_span,
                    row_span: Some(row_tok.span),
                    filter_span: Some(filter_tok.span),
                });
            }

            if tok.lexeme(self.source).eq_ignore_ascii_case("DATA")
                && self
                    .peek_at(self.idx + 1)
                    .is_some_and(|t2| t2.lexeme(self.source).eq_ignore_ascii_case("METRIC"))
            {
                // DROP DATA METRIC FUNCTION <name> ON (<cols>)
                return self.parse_drop_data_metric_function(drop_span);
            }

            if tok.lexeme(self.source).eq_ignore_ascii_case("COLUMN")
                || tok.lexeme(self.source).eq_ignore_ascii_case("COLUMNS")
            {
                let col_tok = self
                    .advance()
                    .expect_invariant("COLUMN keyword consumed after match in parse_drop_action");
                return self.parse_dropped_columns(drop_span, Some(col_tok.span));
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("CONSTRAINT") {
                let constraint_tok = self.advance().expect_invariant(
                    "CONSTRAINT keyword consumed after match in parse_drop_action",
                );
                // `[IF EXISTS] name [WITH (…)] [CASCADE | RESTRICT]`; past
                // a bare name the action is kept as written.
                let name_at = self.words_end(self.idx, &["IF", "EXISTS"]);
                let item_end = self
                    .object_name_end(name_at.unwrap_or(self.idx))
                    .map(|k| {
                        self.words_end(k, &["WITH"])
                            .and_then(|w| self.parens_end(w))
                            .unwrap_or(k)
                    })
                    .map(|k| {
                        self.any_words_end(k, &[&["CASCADE"], &["RESTRICT"]])
                            .unwrap_or(k)
                    });
                if let Some(item_end) = item_end.filter(|&e| e > self.idx + 1) {
                    let end = self
                        .record_unparsed_secrets_of(|p| p.consume_statement_text_before(item_end))
                        .end;
                    return Ok(AstAlterTableActionKind::Unknown {
                        text: crate::ast::UnreadText {
                            span: Span {
                                start: drop_tok.span.start,
                                end,
                            },
                        },
                    });
                }
                let name_tok = self.peek_non_trivia().ok_or_else(|| {
                    ParseError::new(
                        constraint_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected constraint name after CONSTRAINT".to_string(),
                        },
                    )
                })?;
                let name_span = name_tok.span;
                let _ = self.advance();

                return Ok(AstAlterTableActionKind::DropConstraint {
                    drop_span,
                    constraint_span: Some(constraint_tok.span),
                    name_span,
                });
            } else if self
                .words_end(self.idx, &["STORAGE", "LIFECYCLE", "POLICY"])
                .is_some()
            {
                // Snowflake's "ALTER TABLE [ IF EXISTS ] <name> DROP STORAGE
                // LIFECYCLE POLICY".
                let mut word = || {
                    Some(
                        self.advance()
                            .expect_invariant("STORAGE LIFECYCLE POLICY matched above")
                            .span,
                    )
                };
                let (storage_span, lifecycle_span, policy_span) = (word(), word(), word());
                return Ok(AstAlterTableActionKind::DropStorageLifecyclePolicy {
                    drop_span,
                    storage_span,
                    lifecycle_span,
                    policy_span,
                });
            } else if self.words_end(self.idx, &["CLUSTERING", "KEY"]).is_some() {
                let clustering_tok = self
                    .advance()
                    .expect_invariant("CLUSTERING keyword consumed after match");
                let key_span = Some(
                    self.advance()
                        .expect_invariant("KEY keyword consumed after match")
                        .span,
                );

                return Ok(AstAlterTableActionKind::DropClusteringKey {
                    drop_span,
                    clustering_span: Some(clustering_tok.span),
                    key_span,
                });
            } else if matches!(tok.kind, TokenKind::Keyword(Keyword::Primary)) {
                // BigQuery: DROP PRIMARY KEY [IF EXISTS]
                let primary_tok = self
                    .advance()
                    .expect_invariant("PRIMARY keyword consumed after match");
                let primary_span = Some(primary_tok.span);
                let key_span = if let Some(k) = self.peek_non_trivia() {
                    if matches!(k.kind, TokenKind::Keyword(Keyword::Key)) {
                        let kt = self
                            .advance()
                            .expect_invariant("KEY keyword consumed after match");
                        Some(kt.span)
                    } else {
                        None
                    }
                } else {
                    None
                };
                // Optional IF EXISTS
                let if_exists_span = if let Some(next) = self.peek_non_trivia() {
                    if matches!(next.kind, TokenKind::Keyword(Keyword::If)) {
                        let if_tok = self.advance().expect_invariant("IF consumed");
                        if let Some(exists_tok) = self.peek_non_trivia() {
                            if matches!(exists_tok.kind, TokenKind::Keyword(Keyword::Exists)) {
                                let et = self.advance().expect_invariant("EXISTS consumed");
                                Some(Span {
                                    start: if_tok.span.start,
                                    end: et.span.end,
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let behavior_span = self
                    .any_words_end(self.idx, &[&["RESTRICT"], &["CASCADE"]])
                    .map(|end| {
                        let span = self.tokens[self.idx].span;
                        self.idx = end;
                        span
                    });
                return Ok(AstAlterTableActionKind::DropPrimaryKey {
                    drop_span,
                    primary_span,
                    key_span,
                    if_exists_span,
                    behavior_span,
                });
            }
        }

        // `DROP [IF EXISTS] column`, `COLUMN` left out.
        if self.dropped_columns_lead_here(drop_at) {
            return self.parse_dropped_columns(drop_span, None);
        }

        // T-SQL's `DROP [IF EXISTS] constraint_name`.
        self.consume_if_exists();
        let end = self.consume_until_comma_or_end()?;
        Ok(AstAlterTableActionKind::Unknown {
            text: crate::ast::UnreadText {
                span: Span {
                    start: drop_tok.span.start,
                    end,
                },
            },
        })
    }

    fn parse_rename_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let rename_tok = self
            .advance()
            .expect_invariant("RENAME keyword consumed after caller match");
        let rename_span = Some(rename_tok.span);

        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("COLUMN") {
                let col_tok = self
                    .advance()
                    .expect_invariant("COLUMN keyword consumed after match in parse_rename_action");
                let old_name_tok = self.advance().ok_or_else(|| {
                    ParseError::new(
                        col_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected old column name after RENAME COLUMN".to_string(),
                        },
                    )
                })?;
                let old_name_span = old_name_tok.span;

                let to_tok = self.peek_non_trivia().ok_or_else(|| {
                    ParseError::new(
                        old_name_span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected TO after old column name".to_string(),
                        },
                    )
                })?;

                let to_span = if to_tok.lexeme(self.source).eq_ignore_ascii_case("TO") {
                    let t = self
                        .advance()
                        .expect_invariant("TO keyword consumed after match");
                    Some(t.span)
                } else {
                    None
                };

                let new_name_tok = self.advance().ok_or_else(|| {
                    ParseError::new(
                        self.current_span(),
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected new column name after TO".to_string(),
                        },
                    )
                })?;
                let new_name_span = new_name_tok.span;

                return Ok(AstAlterTableActionKind::RenameColumn {
                    rename_span,
                    column_span: Some(col_tok.span),
                    old_name_span,
                    to_span,
                    new_name_span,
                });
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("TO") {
                let to_tok = self
                    .advance()
                    .expect_invariant("TO keyword consumed after match in parse_rename_action");
                // Qualified targets (schema.y) are valid; dot-aware like SWAP WITH below.
                let new_name_span = self.parse_qualified_name_span()?;

                return Ok(AstAlterTableActionKind::RenameTo {
                    rename_span,
                    to_span: Some(to_tok.span),
                    new_name_span,
                });
            } else if let (true, Some(to), Some(new)) = (
                self.can_be_identifier_token(tok),
                self.peek_at(self.idx + 1)
                    .filter(|to| to.lexeme(self.source).eq_ignore_ascii_case("TO")),
                self.peek_at(self.idx + 2)
                    .filter(|new| self.can_be_identifier_token(new)),
            ) {
                // `RENAME <old> TO <new>`: a column, `COLUMN` left out.
                let (old_name_span, to_span, new_name_span) = (tok.span, Some(to.span), new.span);
                for _ in 0..3 {
                    let _ = self.advance();
                }
                return Ok(AstAlterTableActionKind::RenameColumn {
                    rename_span,
                    column_span: None,
                    old_name_span,
                    to_span,
                    new_name_span,
                });
            }
        }

        let end = self.consume_until_comma_or_end()?;
        Ok(AstAlterTableActionKind::Unknown {
            text: crate::ast::UnreadText {
                span: Span {
                    start: rename_tok.span.start,
                    end,
                },
            },
        })
    }

    /// `CHANGE [COLUMN] <name> <alter-column clause>` (an altered column) or
    /// `CHANGE [COLUMN] <old> <new> <definition>`; anything else after
    /// `CHANGE` is kept as written.
    fn parse_change_column_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let change_tok = self
            .advance()
            .expect_invariant("CHANGE keyword consumed after caller match");
        let column_span = if self.word_at(self.idx, "COLUMN") {
            self.advance().map(|t| t.span)
        } else {
            None
        };
        let altered = self
            .peek_at(self.idx)
            .filter(|name| self.can_be_identifier_token(name))
            .filter(|_| self.alter_column_clause_at(self.idx + 1));
        if let Some(name) = altered {
            let _ = self.advance();
            return self.finish_column_alteration(Some(change_tok.span), column_span, name.span);
        }
        let names = (
            self.peek_at(self.idx)
                .filter(|old| self.can_be_identifier_token(old)),
            self.peek_at(self.idx + 1)
                .filter(|new| self.can_be_identifier_token(new)),
        );
        if let (Some(old), Some(new)) = names {
            let (old_name_span, new_name_span) = (old.span, new.span);
            for _ in 0..2 {
                let _ = self.advance();
            }
            let definition_start = self.current_span().start;
            let definition_first = self.idx;
            let mut end = self.consume_until_comma_or_end()?;
            if let Some(read) = self.redefined_column_end(definition_first) {
                self.leave_at_action_end(read)?;
                end = self.last_consumed_span().map_or(end, |last| last.end);
            }
            return Ok(AstAlterTableActionKind::ChangeColumn {
                change_span: change_tok.span,
                column_span,
                old_name_span,
                new_name_span,
                definition_span: Span {
                    start: definition_start,
                    end: end.max(definition_start),
                },
                null_written: self.null_written(definition_first, self.idx),
                placement: self.column_placement_in(definition_first, self.idx),
            });
        }
        let end = self.consume_until_comma_or_end()?;
        Ok(AstAlterTableActionKind::Unknown {
            text: crate::ast::UnreadText {
                span: Span {
                    start: change_tok.span.start,
                    end,
                },
            },
        })
    }

    fn parse_alter_column_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        // A type may follow a column's name where the leading words name no
        // other `ALTER` form (`ALTER INDEX`, `ALTER DISTKEY`, …).
        let definition = self.named_table_action_at(self.idx).is_none();
        let alter_tok = self
            .advance()
            .expect_invariant("ALTER keyword consumed after caller match");
        if let Some((columns, close)) = self.column_alteration_list_at(self.idx) {
            let list_start = self.current_span().start;
            let end = self
                .record_unparsed_secrets_of(|p| p.consume_statement_text_before(close + 1))
                .end;
            return Ok(AstAlterTableActionKind::AlterColumnList {
                alter_span: alter_tok.span,
                list_span: Span {
                    start: list_start,
                    end,
                },
                columns,
            });
        }
        self.parse_column_alteration(Some(alter_tok.span), definition, alter_tok.span.start)
    }

    /// `[COLUMN] <name> <operation>` after `ALTER` / `MODIFY` (`alter_span`),
    /// or as a later item of a list of them; kept as written from `start`
    /// where it is neither. `definition` says a type may stand for the
    /// operation where `COLUMN` is left out.
    fn parse_column_alteration(
        &mut self,
        alter_span: Option<Span>,
        definition: bool,
        start: u32,
    ) -> ParseResult<AstAlterTableActionKind> {
        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("COLUMN") {
                let col_tok = self.advance().expect_invariant(
                    "COLUMN keyword consumed after match in parse_alter_column_action",
                );
                let name_tok = self.advance().ok_or_else(|| {
                    ParseError::new(
                        col_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected column name after ALTER/MODIFY COLUMN".to_string(),
                        },
                    )
                })?;
                return self.parse_column_operation(alter_span, Some(col_tok.span), name_tok.span);
            }
        }

        // `{ALTER | MODIFY} <column> <operation>`: a column, `COLUMN` left out.
        if self.bare_column_alteration_at(self.idx, definition) {
            let name = self
                .advance()
                .expect_invariant("column name checked before a bare column alteration");
            return self.parse_column_operation(alter_span, None, name.span);
        }

        let end = self.consume_until_comma_or_end()?;
        Ok(AstAlterTableActionKind::Unknown {
            text: crate::ast::UnreadText {
                span: Span { start, end },
            },
        })
    }

    /// The operation on the column `column_name_span` names, `COLUMN`
    /// (`column_span`) written or not: a tag, mask, masking or projection
    /// policy change, a `SET` / `DROP` the column's form reads, or any
    /// other operation kept as written.
    fn parse_column_operation(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        if let Some(next_tok) = self.peek_non_trivia() {
            if self.set_type_at(self.idx) {
                return self.finish_column_alteration(alter_span, column_span, column_name_span);
            }
            if next_tok.lexeme(self.source).eq_ignore_ascii_case("SET") {
                if self.is_tag_pattern() {
                    return self.parse_column_tag_action(alter_span, column_span, column_name_span);
                }
                if self.is_set_mask_pattern() {
                    return self.parse_set_column_mask(alter_span, column_span, column_name_span);
                }
                if self.is_masking_policy_pattern() {
                    return self.parse_set_column_masking_policy(
                        alter_span,
                        column_span,
                        column_name_span,
                    );
                }
                if self.is_projection_policy_pattern() {
                    return self.parse_set_column_projection_policy(
                        alter_span,
                        column_span,
                        column_name_span,
                    );
                }
                return self.parse_bq_alter_column_set(alter_span, column_span, column_name_span);
            }
            if next_tok.lexeme(self.source).eq_ignore_ascii_case("UNSET") {
                if self.is_tag_pattern() {
                    return self.parse_column_tag_action(alter_span, column_span, column_name_span);
                }
                if self.is_masking_policy_pattern() {
                    return self.parse_unset_column_masking_policy(
                        alter_span,
                        column_span,
                        column_name_span,
                    );
                }
                if self.is_projection_policy_pattern() {
                    return self.parse_unset_column_projection_policy(
                        alter_span,
                        column_span,
                        column_name_span,
                    );
                }
            } else if matches!(next_tok.kind, TokenKind::Keyword(Keyword::Drop)) {
                if self.is_drop_mask_pattern() {
                    return self.parse_drop_column_mask(alter_span, column_span, column_name_span);
                }
                return self.parse_bq_alter_column_drop(alter_span, column_span, column_name_span);
            } else if self.word_at(self.idx, "ADD") {
                // SQL Server: `ADD MASKED WITH (FUNCTION = '…')`.
                if let Some((mask, next)) = self.dynamic_mask_at(self.idx + 1) {
                    let add_span = self.tokens[self.idx].span;
                    self.idx = next;
                    return Ok(AstAlterTableActionKind::AddColumnMasked {
                        alter_span,
                        column_span,
                        column_name_span,
                        add_span,
                        mask,
                    });
                }
            }
        }
        self.finish_column_alteration(alter_span, column_span, column_name_span)
    }

    /// Whether `<column> <operation>` starts at `i`, `COLUMN` left out: a
    /// name and an operation's first word, or, where `definition`, a type.
    fn bare_column_alteration_at(&self, i: usize, definition: bool) -> bool {
        let named = self.peek_at(i).is_some_and(|name| {
            self.can_be_identifier_token(name)
                && !["INDEX", "KEY", "CONSTRAINT", "CHECK"]
                    .iter()
                    .any(|word| name.lexeme(self.source).eq_ignore_ascii_case(word))
        });
        let operation_follows = self.column_operation_word_at(i + 1)
            || (definition && self.set_type_at(i + 1))
            || (definition
                && self
                    .peek_at(i + 1)
                    .is_some_and(|op| self.can_be_identifier_token(op)));
        named && operation_follows
    }

    /// Whether the token at `i` is the first word of an operation on part
    /// of a column, which a column's definition (a type first) is not.
    fn column_operation_word_at(&self, i: usize) -> bool {
        const OPERATIONS: &[&str] = &[
            "TYPE", "SET", "DROP", "RESET", "ADD", "OPTIONS", "COMMENT", "UNSET", "FIRST", "AFTER",
            "SYNC",
        ];
        OPERATIONS.iter().any(|word| self.word_at(i, word)) && !self.set_type_at(i)
    }

    /// Whether MySQL's type `SET('a', …)` is at `i`: its parentheses hold
    /// strings, those of PostgreSQL's operation `SET (n_distinct = 5)` names.
    fn set_type_at(&self, i: usize) -> bool {
        self.word_at(i, "SET")
            && self.parens_end(i + 1).is_some()
            && self.one_literal_at(i + 2).is_some()
    }

    /// Whether an item of a list of column alterations, `[COLUMN] <name>
    /// <operation>`, starts at `i`. A word that leads another action is no
    /// column name.
    pub(crate) fn column_alteration_item_at(&self, i: usize) -> bool {
        if self.word_at(i, "COLUMN") {
            return self
                .peek_at(i + 1)
                .is_some_and(|name| self.can_be_identifier_token(name));
        }
        !self.action_word_at(i)
            && self.named_table_action_at(i).is_none()
            && self.bare_column_alteration_at(i, true)
    }

    /// Whether the token at `i` is a word that leads an action.
    fn action_word_at(&self, i: usize) -> bool {
        const ACTION_LEADS: &[&str] = &[
            "ADD", "DROP", "ALTER", "MODIFY", "CHANGE", "RENAME", "CLUSTER", "SET", "UNSET",
            "SWAP", "SUSPEND", "RESUME",
        ];
        ACTION_LEADS.iter().any(|word| self.word_at(i, word))
    }

    /// Each item, and the index of the closing parenthesis, of `( [COLUMN]
    /// <name> <operation>, … )` opening at `open`; `None` where an item is
    /// not a column alteration.
    fn column_alteration_list_at(
        &self,
        open: usize,
    ) -> Option<(Vec<AstListedColumnAlteration>, usize)> {
        let opens = self
            .peek_at(open)
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
        if !opens {
            return None;
        }
        let close = self.closing_paren_index(open)?;
        let mut columns = Vec::new();
        let mut item = open + 1;
        let mut depth = 0usize;
        for k in open + 1..=close {
            let kind = &self.peek_at(k)?.kind;
            let ends_item = k == close
                || (depth == 0 && matches!(kind, TokenKind::Punctuation(Punctuation::Comma)));
            if ends_item {
                if !self.column_alteration_item_at(item) {
                    return None;
                }
                let name_at = if self.word_at(item, "COLUMN") {
                    item + 1
                } else {
                    item
                };
                columns.push(AstListedColumnAlteration {
                    name_span: self.peek_at(name_at)?.span,
                    placement: self.column_placement_in(name_at + 1, k),
                });
                item = k + 1;
            } else if matches!(kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
            } else if matches!(kind, TokenKind::Punctuation(Punctuation::RParen)) {
                depth = depth.saturating_sub(1);
            }
        }
        Some((columns, close))
    }

    /// Whether an alter-column clause starts at `i`: `COMMENT '…'`, `FIRST`,
    /// `AFTER <column>`, `TYPE <type>`, `{SET | DROP} {NOT NULL | DEFAULT |
    /// MASK}`, `{SET | UNSET} TAGS`, `SYNC IDENTITY`.
    fn alter_column_clause_at(&self, i: usize) -> bool {
        let ends_action = |k: usize| {
            self.peek_at(k).is_none_or(|t| {
                matches!(
                    t.kind,
                    TokenKind::Eof
                        | TokenKind::Punctuation(Punctuation::Semi)
                        | TokenKind::Punctuation(Punctuation::Comma)
                )
            })
        };
        let is_name = |k: usize| {
            self.peek_at(k)
                .is_some_and(|t| self.can_be_identifier_token(t))
        };
        let commented = self.word_at(i, "COMMENT")
            && self
                .peek_at(i + 1)
                .is_some_and(|t| t.kind.is_string_literal());
        commented
            || (self.word_at(i, "FIRST") && ends_action(i + 1))
            || (self.word_at(i, "AFTER") && is_name(i + 1) && ends_action(i + 2))
            || (self.word_at(i, "TYPE") && is_name(i + 1))
            || self
                .any_words_end(
                    i,
                    &[
                        &["SET", "NOT", "NULL"],
                        &["DROP", "NOT", "NULL"],
                        &["SET", "DEFAULT"],
                        &["SET", "WRITE", "DEFAULT"],
                        &["DROP", "DEFAULT"],
                        &["DROP", "WRITE", "DEFAULT"],
                        &["SET", "MASK"],
                        &["DROP", "MASK"],
                        &["SET", "TAGS"],
                        &["UNSET", "TAGS"],
                        &["SYNC", "IDENTITY"],
                    ],
                )
                .is_some()
    }

    /// An altered column whose name is read: its operation's first word,
    /// then the rest of the action.
    fn finish_column_alteration(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        let op_start = self.current_span().start;
        let op_first = self.idx;
        let mut end = op_start;
        let leads = self.peek().filter(|t| {
            !matches!(
                t.kind,
                TokenKind::Eof
                    | TokenKind::Punctuation(Punctuation::Semi)
                    | TokenKind::Punctuation(Punctuation::Comma)
            )
        });
        let altered_type = match leads {
            Some(_) => self.altered_type_at(op_first),
            None => AstAlteredType::Kept,
        };
        if let Some(first) = leads {
            end = first.span.end;
            let _ = self.advance();
            let after_first = self.idx;
            let rest_end = self.consume_until_comma_or_end()?;
            if self.idx > after_first {
                end = rest_end;
            }
            let past = self
                .column_operation_end(op_first)
                .or_else(|| self.redefined_column_end(op_first));
            if let Some(past) = past {
                self.leave_at_action_end(past)?;
                end = self.last_consumed_span().map_or(end, |last| last.end);
            }
        }
        let default_span = self
            .any_words_end(op_first, SET_DEFAULT)
            .and_then(|at| self.peek_at(at))
            .map(|first| first.span.start)
            .filter(|start| *start < end)
            .map(|start| Span { start, end });
        let nullability = if self.words_end(op_first, &["DROP", "NOT", "NULL"]).is_some() {
            AstAlteredNullability::NotNullDropped
        } else if self.words_end(op_first, &["SET", "NOT", "NULL"]).is_some() {
            AstAlteredNullability::NotNullSet
        } else if self.column_operation_word_at(op_first) {
            AstAlteredNullability::Kept
        } else {
            AstAlteredNullability::Redefined {
                null_written: self.null_written(op_first, self.idx),
            }
        };
        Ok(AstAlterTableActionKind::AlterColumn {
            alter_span,
            column_span,
            column_name_span,
            operation_span: Span {
                start: op_start,
                end,
            },
            nullability,
            altered_type,
            default_span,
            placement: self.column_placement_in(op_first, self.idx),
        })
    }

    /// What the column operation whose first token is at `op_first` does to
    /// the column's type: a definition (a type first: T-SQL `ALTER COLUMN v
    /// NVARCHAR(200)`, MySQL `MODIFY v TEXT`), `TYPE t` or `SET DATA TYPE t`
    /// gives it the type written there; any other operation keeps it.
    fn altered_type_at(&self, op_first: usize) -> AstAlteredType {
        let type_at = if !self.column_operation_word_at(op_first) {
            Some(op_first)
        } else if self.word_at(op_first, "TYPE") {
            Some(op_first + 1)
        } else {
            self.words_end(op_first, &["SET", "DATA", "TYPE"])
        };
        match type_at {
            Some(at) => AstAlteredType::Changed {
                type_span: self.data_type_span_at(at),
            },
            None => AstAlteredType::Kept,
        }
    }

    /// The span of the data type whose name starts at token `at`: its name,
    /// and the parenthesized list after it where one is written.
    pub(crate) fn data_type_span_at(&self, at: usize) -> Option<Span> {
        let (next, name) = self.name_span_at(at, crate::parser::core::NamePosition::DataType)?;
        let opens = self
            .peek_at(next)
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)));
        if !opens {
            return Some(name);
        }
        // The type's parameters close before its statement or batch ends.
        let past = self.parens_end(next)?;
        Some(Span {
            start: name.start,
            end: self.tokens[past - 1].span.end,
        })
    }

    /// The name of the constraint, index or key a `DROP` action whose first
    /// token is at `i` drops, `IF EXISTS` skipped.
    fn dropped_object_name_at(&self, i: usize) -> Option<Span> {
        let past = self.any_words_end(
            i,
            &[
                &["DROP", "CONSTRAINT"],
                &["CONSTRAINT"],
                &["DROP", "INDEX"],
                &["DROP", "KEY"],
                &["DROP", "FOREIGN", "KEY"],
                &["DROP", "CHECK"],
            ],
        )?;
        let at = self.words_end(past, &["IF", "EXISTS"]).unwrap_or(past);
        self.peek_at(at)
            .filter(|tok| self.can_be_identifier_token(tok))
            .map(|tok| tok.span)
    }

    /// The table a `[NO] INHERIT` or `APPEND FROM` action whose first
    /// token is at `i` names.
    /// The string, quotes included, after each `LOCATION` in the tokens
    /// `from..to`.
    fn location_literals_in(&self, from: usize, to: usize) -> Vec<Span> {
        (from..to)
            .filter(|&i| self.word_at(i, "LOCATION"))
            .filter_map(|i| {
                let literal = self
                    .one_literal_at(i + 1)
                    .filter(|literal| self.literal_ends(literal))?;
                let first = self.tokens.get(literal.first)?.span;
                let last = self.tokens.get(literal.past.checked_sub(1)?)?.span;
                Some(Span {
                    start: first.start,
                    end: last.end,
                })
            })
            .collect()
    }

    fn inherited_table_at(&self, i: usize) -> Option<Span> {
        let past =
            self.any_words_end(i, &[&["INHERIT"], &["NO", "INHERIT"], &["APPEND", "FROM"]])?;
        self.name_span_at(past, NamePosition::Object)
            .map(|(_, span)| span)
    }

    /// The policy an `{ADD | DROP} PRIVACY POLICY` whose first token is at `i`
    /// names.
    fn privacy_policy_at(&self, i: usize) -> Option<Span> {
        let past = self.any_words_end(
            i,
            &[
                &["ADD", "PRIVACY", "POLICY"],
                &["DROP", "PRIVACY", "POLICY"],
            ],
        )?;
        self.name_span_at(past, NamePosition::Object)
            .map(|(_, span)| span)
    }

    /// Where the tokens from `from` to `to` place a column: the last
    /// `FIRST`, or `AFTER` and a name, outside parentheses.
    fn column_placement_in(&self, from: usize, to: usize) -> Option<AstColumnPlacement> {
        let to = to.min(self.tokens.len());
        let mut depth = 0usize;
        let mut placement = None;
        for at in from..to {
            let tok = &self.tokens[at];
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
            } else if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && self.word_at(at, "FIRST") {
                placement = Some(AstColumnPlacement::First { span: tok.span });
            } else if depth == 0 && self.word_at(at, "AFTER") {
                let column = self
                    .tokens
                    .get(at + 1)
                    .filter(|column| at + 1 < to && self.can_be_identifier_token(column));
                if let Some(column) = column {
                    placement = Some(AstColumnPlacement::After {
                        span: tok.span,
                        column_span: column.span,
                    });
                }
            }
        }
        placement
    }

    /// What a column definition or operation, its tokens from `from` to
    /// `to`, writes of NULL outside parentheses: `Some(false)` for `NOT
    /// NULL`, `Some(true)` for `NULL`, `None` for neither.
    fn null_written(&self, from: usize, to: usize) -> Option<bool> {
        let mut depth = 0usize;
        let mut written = None;
        for at in from..to.min(self.tokens.len()) {
            let tok = &self.tokens[at];
            match tok.kind {
                TokenKind::Punctuation(Punctuation::LParen) => depth += 1,
                TokenKind::Punctuation(Punctuation::RParen) => depth = depth.saturating_sub(1),
                TokenKind::Literal(LiteralKind::Null) => {
                    if depth > 0 {
                        continue;
                    }
                    let negated = at > from
                        && matches!(self.tokens[at - 1].kind, TokenKind::Keyword(Keyword::Not));
                    if negated {
                        return Some(false);
                    }
                    written = Some(true);
                }
                TokenKind::Punctuation(
                    Punctuation::LBracket
                    | Punctuation::RBracket
                    | Punctuation::LCurly
                    | Punctuation::RCurly
                    | Punctuation::Comma
                    | Punctuation::Semi
                    | Punctuation::Dot
                    | Punctuation::Colon,
                )
                | TokenKind::Literal(
                    LiteralKind::String
                    | LiteralKind::StringFragment
                    | LiteralKind::Number
                    | LiteralKind::Position
                    | LiteralKind::Parameter
                    | LiteralKind::Money
                    | LiteralKind::Boolean,
                )
                | TokenKind::Keyword(_)
                | TokenKind::Identifier { .. }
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
                | TokenKind::Unknown => {}
            }
        }
        written
    }

    /// The action at `i` only a table of `kind` has, and the index past it: a
    /// streaming table's `DROP SCHEDULE` drops no column, and an interactive
    /// table's `REFRESH` runs its query.
    fn own_table_action_at(
        &self,
        kind: crate::ast::AstAlteredTable,
        i: usize,
    ) -> Option<(usize, crate::ast::AstNamedTableAction)> {
        use crate::ast::AstAlteredTable as T;
        use crate::ast::AstNamedTableAction as N;
        let own: &[(&[&str], N)] = match kind {
            T::Streaming => &[(&["DROP", "SCHEDULE"], N::RefreshSchedule)],
            T::Interactive => &[
                (&["REFRESH"], N::Refresh),
                (&["SUSPEND"], N::SuspendRefresh),
                (&["RESUME"], N::ResumeRefresh),
            ],
            T::Table | T::External | T::Iceberg => &[],
        };
        own.iter()
            .find_map(|(words, named)| Some((self.words_end(i, words)?, *named)))
            .filter(|(past, _)| !self.word_at(*past, "RECLUSTER"))
    }

    /// What the action whose first token is at `i` is, by its leading
    /// words, for an action the parser keeps as written.
    fn named_table_action_at(&self, i: usize) -> Option<crate::ast::AstNamedTableAction> {
        self.named_table_action_lead(i).map(|(named, _)| named)
    }

    /// The index past the named action at `i`, its leading words ending at
    /// `past`, where its syntax ends, with the action as its syntax gives it.
    /// `None` where it is not written so.
    pub(crate) fn named_action_end(
        &mut self,
        i: usize,
        past: usize,
        named: crate::ast::AstNamedTableAction,
    ) -> Option<(usize, crate::ast::AstNamedTableAction)> {
        use crate::ast::AstNamedTableAction as N;
        let names_or_all = |p: &Self, k: usize| {
            p.words_end(k, &["ALL"])
                .or_else(|| p.comma_list_end(k, |j| p.object_name_end(j)))
        };
        let literal = |p: &Self, k: usize| p.literal_end(k);
        let end = match named {
            N::DropConstraint | N::DropIndex | N::DropForeignKey | N::DropCheck | N::DropUnique => {
                let k = self.words_end(past, &["IF", "EXISTS"]).unwrap_or(past);
                let k = self.parens_end(k).or_else(|| self.object_name_end(k))?;
                let k = self.with_parens_end(k).unwrap_or(k);
                Some(
                    self.any_words_end(k, &[&["CASCADE"], &["RESTRICT"]])
                        .unwrap_or(k),
                )
            }
            N::AddPrimaryKey | N::AddUnique => self.key_constraint_end(past),
            N::AddCheck | N::AddDefault => self.table_constraint_end(self.words_end(i, &["ADD"])?),
            N::AddIndex => self.added_index_end(past),
            N::AddPeriod => self
                .words_end(past, &["FOR", "SYSTEM_TIME"])
                .and_then(|k| self.parens_end(k)),
            N::DropPeriod => self.words_end(past, &["FOR", "SYSTEM_TIME"]),
            // "ALTER TABLE t DROP SYSTEM VERSIONING;".
            N::DropSystemVersioning => Some(past),
            // "ADD PRIVACY POLICY <policy_name> [ ENTITY KEY ( <col_name>
            // [ , ... ] ) ]".
            N::AddPrivacyPolicy => {
                let k = self.object_name_end(past)?;
                match self.words_end(k, &["ENTITY", "KEY"]) {
                    Some(columns) => self.parens_end(columns),
                    None => Some(k),
                }
            }
            // "DROP PRIVACY POLICY <policy_name>".
            N::DropPrivacyPolicy => self.object_name_end(past),
            // "ALTER TABLE prod.db.sample DROP IDENTIFIER FIELDS id, data".
            N::IdentifierFields => self.comma_list_end(past, |k| self.object_name_end(k)),
            // "ALTER TABLE prod.db.sample DROP BRANCH `audit-branch`".
            N::DropSnapshotName => {
                self.object_name_end(self.words_end(past, &["IF", "EXISTS"]).unwrap_or(past))
            }
            N::AddPartition => {
                if let Some(k) = self.words_end(past, &["PARTITIONS"]) {
                    return self.number_end(k).map(|end| (end, named));
                }
                let mut k = past;
                loop {
                    k = self.parens_end(k)?;
                    if let Some(at) = self.words_end(k, &["LOCATION"]) {
                        k = literal(self, at)?;
                    }
                    match self.words_end(k, &["PARTITION"]) {
                        Some(next) => k = next,
                        None => return Some((k, named)),
                    }
                }
            }
            N::DropPartition => {
                if let Some(k) = self.words_end(past, &["LOCATION"]) {
                    return literal(self, k).map(|end| (end, named));
                }
                let Some(mut k) = self.parens_end(past) else {
                    return names_or_all(self, past).map(|end| (end, named));
                };
                while let Some(next) = self
                    .comma_at(k)
                    .then(|| self.words_end(k + 1, &["PARTITION"]))
                    .flatten()
                {
                    k = self.parens_end(next)?;
                }
                Some(self.words_end(k, &["PURGE"]).unwrap_or(k))
            }
            N::CheckConstraint
            | N::NocheckConstraint
            | N::ChangeTracking
            | N::FiletableNamespace => self.tsql_table_action_end(i),
            // T-SQL's lists triggers; after another dialect's one name, a
            // comma starts the next action.
            N::EnableTrigger | N::DisableTrigger => {
                if self.dialect.uses_optional_statement_terminators() {
                    names_or_all(self, past)
                } else {
                    self.any_words_end(past, &[&["ALL"], &["USER"]])
                        .or_else(|| self.object_name_end(past))
                }
            }
            N::Rebuild => match self.words_end(past, &["PARTITION"]) {
                Some(k) if !self.eq_at(k) => names_or_all(self, k),
                Some(_) | None => self.tsql_table_action_end(i),
            },
            N::RenameIndex | N::RenameConstraint => {
                let k = self.object_name_end(past)?;
                self.object_name_end(self.words_end(k, &["TO"])?)
            }
            N::AlterIndex => {
                let k = self.object_name_end(past)?;
                if let Some(k) = self.any_words_end(k, &[&["VISIBLE"], &["INVISIBLE"]]) {
                    return Some((k, named));
                }
                let k = self.words_end(k, &["REBUILD"])?;
                let k = self.words_end(k, &["NONCLUSTERED"]).unwrap_or(k);
                Some(self.with_parens_end(k).unwrap_or(k))
            }
            N::AlterConstraint => {
                let k = self.object_name_end(past)?;
                let k = self.parens_end(k).unwrap_or(k);
                Some(self.constraint_options_end(k))
            }
            N::ValidateConstraint | N::RuleState | N::Inherit | N::NoInherit => {
                self.object_name_end(past)
            }
            N::TableOption => self.table_options_end(i),
            N::ReplicaIdentity => self
                .any_words_end(past, &[&["DEFAULT"], &["FULL"], &["NOTHING"]])
                .or_else(|| {
                    self.words_end(past, &["USING", "INDEX"])
                        .and_then(|k| self.object_name_end(k))
                }),
            N::Distribution => {
                if self.words_end(i, &["ALTER", "DISTKEY"]).is_some() {
                    return self.object_name_end(past).map(|end| (end, named));
                }
                if self.words_end(i, &["ALTER", "ENCODE"]).is_some() {
                    return self.words_end(past, &["AUTO"]).map(|end| (end, named));
                }
                if self.words_end(i, &["ALTER", "DISTSTYLE"]).is_some() {
                    return self
                        .any_words_end(past, &[&["ALL"], &["EVEN"], &["AUTO"]])
                        .or_else(|| {
                            self.words_end(past, &["KEY", "DISTKEY"])
                                .and_then(|k| self.object_name_end(k))
                        })
                        .map(|end| (end, named));
                }
                self.parens_end(past)
                    .or_else(|| self.any_words_end(past, &[&["AUTO"], &["NONE"]]))
            }
            N::PartitionMaintenance => self.partition_maintenance_end(i, past),
            N::SearchOptimization => match self.words_end(past, &["ON"]) {
                Some(k) => self.comma_list_end(k, |j| {
                    let k = self.option_value_end(j)?;
                    Some(self.parens_end(k).unwrap_or(k))
                }),
                None => Some(past),
            },
            N::ResetOptions | N::ReplaceColumns | N::AddFiles | N::RemoveFiles => {
                self.parens_end(past)
            }
            N::RowLevelSecurity => {
                let k = self.any_words_end(past, &[&["ON"], &["OFF"]])?;
                let k = self
                    .any_words_end(
                        k,
                        &[
                            &["CONJUNCTION", "TYPE", "AND"],
                            &["CONJUNCTION", "TYPE", "OR"],
                        ],
                    )
                    .unwrap_or(k);
                Some(self.words_end(k, &["FOR", "DATASHARES"]).unwrap_or(k))
            }
            N::KeysState => Some(past),
            // Its state is written before the words or after them.
            N::PredictiveOptimization => match self.words_end(i, &["PREDICTIVE"]) {
                Some(_) => self.any_words_end(past, &[&["ENABLE"], &["DISABLE"], &["INHERIT"]]),
                None => Some(past),
            },
            N::DropFeature { .. } => {
                let k = literal(self, past).or_else(|| self.object_name_end(past))?;
                return Some(match self.words_end(k, &["TRUNCATE", "HISTORY"]) {
                    Some(end) => (
                        end,
                        N::DropFeature {
                            truncates_history: true,
                        },
                    ),
                    None => (
                        k,
                        N::DropFeature {
                            truncates_history: false,
                        },
                    ),
                });
            }
            N::SetLocation => literal(self, past),
            N::RefreshSchedule => self.refresh_schedule_end(i),
            N::Refresh | N::SuspendRefresh | N::ResumeRefresh => Some(past),
            N::RefreshFiles => Some(
                literal(self, past)
                    .or_else(|| self.words_end(past, &["COPY", "SESSION"]))
                    .unwrap_or(past),
            ),
            N::AppendFrom => {
                let k = self.object_name_end(past)?;
                Some(
                    self.any_words_end(k, &[&["IGNOREEXTRA"], &["FILLTARGET"]])
                        .unwrap_or(k),
                )
            }
        };
        end.map(|end| (end, named))
    }

    /// Leaves the parser at `end`, where the syntax of the action just
    /// consumed ends: on past the commas in that syntax, or back to it.
    fn leave_at_action_end(&mut self, end: usize) -> ParseResult<()> {
        while self.idx < end {
            self.advance()
                .expect_invariant("a token before the action's end");
            self.consume_until_comma_or_end()?;
        }
        self.idx = end;
        Ok(())
    }

    /// Consumes an action's text up to `end`, where its syntax ends, and
    /// returns its span: empty at the current token where that is `end`.
    fn consume_action_text(&mut self, end: usize) -> ParseResult<Span> {
        let (first, start) = (self.idx, self.current_span().start);
        self.consume_until_comma_or_end()?;
        self.leave_at_action_end(end)?;
        let end = self
            .last_consumed_span()
            .filter(|_| self.idx > first)
            .map_or(start, |last| last.end);
        Ok(Span { start, end })
    }

    /// The index past the expression at `i`. The current token is left
    /// where it is.
    pub(crate) fn expr_end(&mut self, i: usize) -> Option<usize> {
        let at = self.idx;
        self.idx = i;
        let end = self.try_read(|p| p.parse_expr_without_recovery().map(|_| p.idx));
        self.idx = at;
        end
    }

    /// The parenthesized condition at `i`, and the index past it; `None`
    /// where the parentheses do not hold one expression.
    pub(crate) fn condition_at(&mut self, i: usize) -> Option<(usize, crate::ast::AstExpr)> {
        let past = self.parens_end(i)?;
        let condition = self.expr_of_tokens(i + 1, past - 1)?;
        Some((past, condition))
    }

    /// The index past an `EXCLUDE` element at `i`: `expression [COLLATE
    /// collation] [opclass [(parameters)]] [ASC | DESC] [NULLS {FIRST |
    /// LAST}] WITH operator`.
    fn exclusion_element_at(
        &mut self,
        i: usize,
    ) -> Option<(usize, crate::ast::AstExclusionElement)> {
        let k = self.expr_end(i)?;
        let expr = self.expr_of_tokens(i, k)?;
        let k = self
            .words_end(k, &["COLLATE"])
            .and_then(|at| self.object_name_end(at))
            .unwrap_or(k);
        let ordering = |p: &Self, at: usize| {
            ["WITH", "ASC", "DESC", "NULLS"]
                .iter()
                .any(|word| p.word_at(at, word))
        };
        let k = if self.is_word_at(k) && !ordering(self, k) {
            let class = self.object_name_end(k)?;
            self.parens_end(class).unwrap_or(class)
        } else {
            k
        };
        let k = self.any_words_end(k, &[&["ASC"], &["DESC"]]).unwrap_or(k);
        let k = self
            .any_words_end(k, &[&["NULLS", "FIRST"], &["NULLS", "LAST"]])
            .unwrap_or(k);
        let k = self.words_end(k, &["WITH"])?;
        let past = match self.words_end(k, &["OPERATOR"]) {
            Some(at) => self.parens_end(at)?,
            None => {
                let operators = self.tokens[k.min(self.tokens.len())..]
                    .iter()
                    .take_while(|t| matches!(t.kind, TokenKind::Operator(_)))
                    .count();
                (operators > 0).then_some(k + operators)?
            }
        };
        let operator = self.tokens_span(k, past)?;
        Some((past, crate::ast::AstExclusionElement { expr, operator }))
    }

    /// The index past the operation on part of a column at `i`; past its
    /// first word where it is not written as one. `None` for one that
    /// writes a type or a default's value.
    pub(crate) fn column_operation_end(&self, i: usize) -> Option<usize> {
        const WORDS: &[&[&str]] = &[
            &["SET", "NOT", "NULL"],
            &["DROP", "NOT", "NULL"],
            &["DROP", "DEFAULT"],
            &["DROP", "WRITE", "DEFAULT"],
            &["SET", "VISIBLE"],
            &["SET", "INVISIBLE"],
            &["DROP", "IDENTITY", "IF", "EXISTS"],
            &["DROP", "IDENTITY"],
            &["DROP", "EXPRESSION", "IF", "EXISTS"],
            &["DROP", "EXPRESSION"],
            &["DROP", "MASK"],
            &["UNSET", "COMMENT"],
            &["SYNC", "IDENTITY"],
            &["FIRST"],
            &["SET", "STATISTICS", "DEFAULT"],
            &["SET", "STORAGE", "DEFAULT"],
            &["SET", "COMPRESSION", "DEFAULT"],
        ];
        // T-SQL's.
        const PROPERTIES: &[&str] = &["ROWGUIDCOL", "PERSISTED", "SPARSE", "HIDDEN", "MASKED"];
        let writes_more = self
            .any_words_end(i, &[&["TYPE"], &["SET", "DATA", "TYPE"]])
            .or_else(|| self.any_words_end(i, SET_DEFAULT))
            .is_some();
        if writes_more || !self.column_operation_word_at(i) {
            return None;
        }
        let property = || {
            let k = self.any_words_end(i, &[&["ADD"], &["DROP"]])?;
            let k = self
                .words_end(k, &["NOT", "FOR", "REPLICATION"])
                .or_else(|| {
                    PROPERTIES
                        .iter()
                        .find_map(|word| self.words_end(k, &[word]))
                })?;
            Some(self.with_parens_end(k).unwrap_or(k))
        };
        let identity = || {
            let k = self.any_words_end(
                i,
                &[
                    &["ADD", "GENERATED", "ALWAYS", "AS", "IDENTITY"],
                    &["ADD", "GENERATED", "BY", "DEFAULT", "AS", "IDENTITY"],
                ],
            )?;
            Some(self.parens_end(k).unwrap_or(k))
        };
        // PostgreSQL's changes of an identity column, one after another.
        let identity_options = || {
            let option = |k: usize| {
                self.any_words_end(
                    k,
                    &[
                        &["SET", "GENERATED", "ALWAYS"],
                        &["SET", "GENERATED", "BY", "DEFAULT"],
                    ],
                )
                .or_else(|| {
                    self.words_end(k, &["SET"])
                        .and_then(|at| self.sequence_option_end(at))
                })
                .or_else(|| {
                    self.words_end(k, &["RESTART"])
                        .and_then(|_| self.sequence_option_end(k))
                })
            };
            let mut k = option(i)?;
            while let Some(next) = option(k) {
                k = next;
            }
            Some(k)
        };
        let named = self.any_words_end(
            i,
            &[&["AFTER"], &["SET", "STORAGE"], &["SET", "COMPRESSION"]],
        );
        let listed = self.any_words_end(
            i,
            &[
                &["SET", "EXPRESSION", "AS"],
                &["SET", "TAGS"],
                &["UNSET", "TAGS"],
                &["SET"],
                &["RESET"],
                &["OPTIONS"],
            ],
        );
        let mask = || {
            let k = self.object_name_end(self.words_end(i, &["SET", "MASK"])?)?;
            Some(
                self.words_end(k, &["USING", "COLUMNS"])
                    .and_then(|at| self.parens_end(at))
                    .unwrap_or(k),
            )
        };
        let end = self
            .any_words_end(i, WORDS)
            .or_else(property)
            .or_else(identity)
            .or_else(mask)
            .or_else(|| {
                let text = self.words_end(i, &["COMMENT"])?;
                self.literal_end(text)
            })
            .or_else(|| {
                let number = self.words_end(i, &["SET", "STATISTICS"])?;
                self.number_end(number)
            })
            .or_else(|| named.and_then(|k| self.object_name_end(k)))
            .or_else(|| listed.and_then(|k| self.parens_end(k)))
            .or_else(identity_options);
        Some(end.unwrap_or(i + 1))
    }

    /// The index past the new definition, or the new type (`[SET DATA] TYPE
    /// type [COLLATE name]`), of a column at `i`; past `i` where it is not
    /// written as one. `None` for `SET DEFAULT`, and for `TYPE … USING …`,
    /// whose expression is not parsed.
    fn redefined_column_end(&mut self, i: usize) -> Option<usize> {
        use crate::parser::create_table::ColumnValue;
        if self.any_words_end(i, SET_DEFAULT).is_some() {
            return None;
        }
        let type_at = self
            .any_words_end(i, &[&["SET", "DATA", "TYPE"], &["TYPE"]])
            .unwrap_or(i);
        let mut end = self.altered_definition_end(type_at, ColumnValue::Literal);
        // T-SQL's `ALTER COLUMN c type WITH (ONLINE = ON)`.
        end = self.with_parens_end(end).unwrap_or(end);
        let end = end.max(i + 1);
        (!self.word_at(end, "USING")).then_some(end)
    }

    pub(crate) fn eq_at(&self, i: usize) -> bool {
        self.tokens
            .get(i)
            .is_some_and(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Eq)))
    }

    /// The index past `WITH (…)` at `i`.
    pub(crate) fn with_parens_end(&self, i: usize) -> Option<usize> {
        self.words_end(i, &["WITH"])
            .and_then(|k| self.parens_end(k))
    }

    /// The index past the options of a constraint from `i` on
    /// ([`Self::read_constraint_state`]).
    pub(crate) fn constraint_options_end(&self, i: usize) -> usize {
        self.read_constraint_state(i, &mut crate::ast::AstConstraintState::default())
    }

    /// Reads the options of a constraint from `i` on into `state`: the index
    /// past them. T-SQL's `ENABLE TRIGGER` and `DISABLE TRIGGER` there are
    /// statements.
    pub(crate) fn read_constraint_state(
        &self,
        i: usize,
        state: &mut crate::ast::AstConstraintState,
    ) -> usize {
        use StateWord as W;
        const OPTIONS: &[(&[&str], StateWord)] = &[
            (&["NOT", "DEFERRABLE"], W::Deferrable(false)),
            (&["DEFERRABLE"], W::Deferrable(true)),
            (&["INITIALLY", "DEFERRED"], W::InitiallyDeferred(true)),
            (&["INITIALLY", "IMMEDIATE"], W::InitiallyDeferred(false)),
            (&["NOT", "ENFORCED"], W::Enforced(false)),
            (&["ENFORCED"], W::Enforced(true)),
            (&["NOT", "VALID"], W::Validated(false)),
            (&["NO", "INHERIT"], W::NoInherit),
            (&["ENABLE"], W::Enabled(true)),
            (&["DISABLE"], W::Enabled(false)),
            (&["VALIDATE"], W::Validated(true)),
            (&["NOVALIDATE"], W::Validated(false)),
            (&["RELY"], W::Rely(true)),
            (&["NORELY"], W::Rely(false)),
        ];
        let mut k = i;
        loop {
            let comment = self
                .words_end(k, &["COMMENT"])
                .and_then(|at| Some((self.literal_end(at)?, at)));
            if let Some((next, at)) = comment {
                state.comment = self.tokens_span(at, next);
                k = next;
                continue;
            }
            let option = OPTIONS.iter().find_map(|(words, word)| {
                self.words_end(k, words)
                    .filter(|&next| !self.word_at(next, "TRIGGER"))
                    .map(|next| (next, *word))
            });
            let Some((next, word)) = option else {
                return k;
            };
            match word {
                W::Deferrable(on) => state.deferrable = Some(on),
                W::InitiallyDeferred(on) => state.initially_deferred = Some(on),
                W::Enforced(on) => state.enforced = Some(on),
                W::Validated(on) => state.validated = Some(on),
                W::NoInherit => state.no_inherit = true,
                W::Enabled(on) => state.enabled = Some(on),
                W::Rely(on) => state.rely = Some(on),
            }
            k = next;
        }
    }

    /// The index past MySQL's options of an index from `i` on.
    fn index_options_end(&self, i: usize) -> usize {
        self.read_index_options(
            i,
            &mut crate::ast::AstKeyIndex::default(),
            &mut crate::ast::AstConstraintState::default(),
        )
    }

    /// Reads MySQL's options of an index from `i` on: its `USING` method into
    /// `index`, its `COMMENT` into `state`; the index past them.
    fn read_index_options(
        &self,
        i: usize,
        index: &mut crate::ast::AstKeyIndex,
        state: &mut crate::ast::AstConstraintState,
    ) -> usize {
        let mut k = i;
        loop {
            if let Some(at) = self.words_end(k, &["USING"]) {
                if let Some(next) = self.any_words_end(at, &[&["BTREE"], &["HASH"]]) {
                    index.method = self.tokens_span(at, next);
                    k = next;
                    continue;
                }
            }
            if let Some(at) = self.words_end(k, &["COMMENT"]) {
                if let Some(next) = self.literal_end(at) {
                    state.comment = self.tokens_span(at, next);
                    k = next;
                    continue;
                }
            }
            let flag = self.any_words_end(k, &[&["VISIBLE"], &["INVISIBLE"]]);
            let size = self
                .words_end(k, &["KEY_BLOCK_SIZE"])
                .and_then(|at| self.eq_value_end(at).or_else(|| self.number_end(at)));
            let parser = self
                .words_end(k, &["WITH", "PARSER"])
                .and_then(|at| self.object_name_end(at));
            match flag.or(size).or(parser) {
                Some(next) => k = next,
                None => return k,
            }
        }
    }

    /// The index past what follows `ADD {PRIMARY KEY | UNIQUE}` at `i`.
    fn key_constraint_end(&self, i: usize) -> Option<usize> {
        self.read_key_constraint(i).map(|key| key.end)
    }

    /// What follows `{PRIMARY KEY | UNIQUE}` at `i` in a table constraint:
    /// its index, its columns, the `(` of its index options (`WITH (…)`)
    /// where they are written, its state, and the index past it all.
    pub(crate) fn read_key_constraint(&self, i: usize) -> Option<KeyRead> {
        let mut key = KeyRead::default();
        // PostgreSQL `USING INDEX name`.
        if let Some(k) = self.words_end(i, &["USING", "INDEX"]) {
            let k = self.object_name_end(k)?;
            key.end = self.read_constraint_state(k, &mut key.state);
            return Some(key);
        }
        let k = self.read_key_index_word(i, &mut key.index).unwrap_or(i);
        let k = match self.key_using_at(k, &mut key.index) {
            Some(k) => k,
            None => {
                let named = self.object_name_end(k);
                if let Some(past) = named {
                    key.name = self.tokens_span(k, past);
                }
                let k = named.unwrap_or(k);
                self.key_using_at(k, &mut key.index).unwrap_or(k)
            }
        };
        let past = self.parens_end(k)?;
        let list = self.constraint_columns_at(k, past);
        key.columns = list.columns;
        key.index.timeseries = list.timeseries;
        let (k, options) = self.index_parameters_at(past);
        key.options = options;
        let k = self.filegroup_end(k).unwrap_or(k);
        let k = self.read_index_options(k, &mut key.index, &mut key.state);
        key.end = self.read_constraint_state(k, &mut key.state);
        Some(key)
    }

    /// Reads the word that says which index holds a key, at `i`: `NULLS
    /// [NOT] DISTINCT`, `[NON]CLUSTERED [HASH]`, `INDEX`, `KEY`; the index
    /// past it.
    pub(crate) fn read_key_index_word(
        &self,
        i: usize,
        index: &mut crate::ast::AstKeyIndex,
    ) -> Option<usize> {
        if let Some(k) = self.words_end(i, &["NULLS", "NOT", "DISTINCT"]) {
            index.nulls_distinct = Some(false);
            return Some(k);
        }
        if let Some(k) = self.words_end(i, &["NULLS", "DISTINCT"]) {
            index.nulls_distinct = Some(true);
            return Some(k);
        }
        if let Some(k) = self.words_end(i, &["CLUSTERED"]) {
            index.clustered = Some(true);
            return Some(k);
        }
        if let Some(k) = self.words_end(i, &["NONCLUSTERED"]) {
            index.clustered = Some(false);
            return Some(match self.words_end(k, &["HASH"]) {
                Some(past) => {
                    index.method = self.tokens_span(k, past);
                    past
                }
                None => k,
            });
        }
        self.any_words_end(i, &[&["INDEX"], &["KEY"]])
    }

    /// Reads a key's `USING {BTREE | HASH}` at `i` into `index`: the index
    /// past it.
    fn key_using_at(&self, i: usize, index: &mut crate::ast::AstKeyIndex) -> Option<usize> {
        let at = self.words_end(i, &["USING"])?;
        let past = self.any_words_end(at, &[&["BTREE"], &["HASH"]])?;
        index.method = self.tokens_span(at, past);
        Some(past)
    }

    /// The entries of the index options (`WITH (…)`) of the table key
    /// constraint at `i`, `[CONSTRAINT name] {PRIMARY KEY | UNIQUE} …`;
    /// empty where none are written.
    pub(crate) fn table_key_options(&mut self, i: usize) -> Vec<crate::ast::AstTableProperty> {
        let open = self
            .constraint_body_starts(i)
            .into_iter()
            .flatten()
            .find_map(|at| {
                let k = self.any_words_end(at, &[&["PRIMARY", "KEY"], &["UNIQUE"]])?;
                self.read_key_constraint(k).map(|key| key.options)
            })
            .flatten();
        match open {
            Some(open) => self.property_list_entries(open),
            None => Vec::new(),
        }
    }

    /// The index past `[INCLUDE (…)] [WITH {FILLFACTOR = n | (…)}] [USING
    /// INDEX TABLESPACE name]` at `i`.
    pub(crate) fn index_parameters_end(&self, i: usize) -> usize {
        self.index_parameters_at(i).0
    }

    /// [`Self::index_parameters_end`], and the `(` of its `WITH (…)` where
    /// one is written.
    pub(crate) fn index_parameters_at(&self, i: usize) -> (usize, Option<usize>) {
        let k = self
            .words_end(i, &["INCLUDE"])
            .and_then(|at| self.parens_end(at))
            .unwrap_or(i);
        let k = self
            .words_end(k, &["WITH", "FILLFACTOR"])
            .and_then(|at| self.eq_value_end(at))
            .unwrap_or(k);
        let (k, options) = match self.with_parens_end(k) {
            Some(past) => (past, Some(k + 1)),
            None => (k, None),
        };
        let k = self
            .words_end(k, &["USING", "INDEX", "TABLESPACE"])
            .and_then(|at| self.object_name_end(at))
            .unwrap_or(k);
        (k, options)
    }

    /// The index past the table constraint at `i`, `[CONSTRAINT [IF NOT
    /// EXISTS] [name]]` and what it constrains, where its syntax ends.
    /// `None` where it is not written so.
    pub(crate) fn table_constraint_end(&mut self, i: usize) -> Option<usize> {
        self.read_table_constraint(i).map(|(end, _)| end)
    }

    /// [`Self::table_constraint_end`], and the constraint.
    pub(crate) fn read_table_constraint(
        &mut self,
        i: usize,
    ) -> Option<(usize, crate::ast::AstConstraintDetails)> {
        let [named, unnamed] = self.constraint_body_starts(i);
        let (at, body) = named
            .and_then(|at| Some((at, self.read_constraint_body(at)?)))
            .or_else(|| unnamed.and_then(|at| Some((at, self.read_constraint_body(at)?))))?;
        // The name between `CONSTRAINT [IF NOT EXISTS]` and the body.
        let written = self
            .words_end(i, &["CONSTRAINT"])
            .map(|k| self.words_end(k, &["IF", "NOT", "EXISTS"]).unwrap_or(k))
            .and_then(|from| self.tokens_span(from, at));
        let details = crate::ast::AstConstraintDetails {
            node_id: self.id_gen.next(),
            name: body.name.or(written),
            kind: body.kind,
            state: body.state,
            span: self.tokens_span(i, body.end)?,
        };
        Some((body.end, details))
    }

    /// Where the body of the table constraint at `i` starts: past its
    /// `CONSTRAINT [IF NOT EXISTS] name`, else past `CONSTRAINT [IF NOT
    /// EXISTS]` alone; at `i` where no `CONSTRAINT` is written.
    fn constraint_body_starts(&self, i: usize) -> [Option<usize>; 2] {
        let Some(k) = self.words_end(i, &["CONSTRAINT"]) else {
            return [Some(i), None];
        };
        let k = self.words_end(k, &["IF", "NOT", "EXISTS"]).unwrap_or(k);
        [self.object_name_end(k), Some(k)]
    }

    /// The body of a table constraint at `i`, past its name.
    fn read_constraint_body(&mut self, i: usize) -> Option<ConstraintBody> {
        use crate::ast::AstConstraintKind as K;
        let body = |end, kind, state| ConstraintBody {
            end,
            name: None,
            kind,
            state,
        };
        if let Some(k) = self.words_end(i, &["PRIMARY", "KEY"]) {
            let key = self.read_key_constraint(k)?;
            let kind = K::PrimaryKey {
                columns: key.columns,
                index: key.index,
            };
            return Some(body(key.end, kind, key.state));
        }
        if let Some(k) = self.words_end(i, &["UNIQUE"]) {
            let key = self.read_key_constraint(k)?;
            let kind = K::Unique {
                columns: key.columns,
                index: key.index,
            };
            return Some(ConstraintBody {
                name: key.name,
                ..body(key.end, kind, key.state)
            });
        }
        if let Some(k) = self.words_end(i, &["FOREIGN", "KEY"]) {
            // MySQL's may name its index.
            let open = match self.parens_end(k) {
                Some(_) => k,
                None => self.object_name_end(k)?,
            };
            let past = self.parens_end(open)?;
            let columns = self.constraint_columns_at(open, past).columns;
            let tail = self.read_foreign_key_tail(past)?;
            let (_, references_table) = self.object_ref_at(tail.table_at, self.id_gen.next())?;
            let kind = K::ForeignKey {
                columns,
                references_table,
                references_columns: tail.columns,
                match_kind: tail.match_kind,
                on_delete: tail.on_delete,
                on_update: tail.on_update,
            };
            return Some(body(tail.end, kind, tail.state));
        }
        if let Some(k) = self.words_end(i, &["CHECK"]) {
            let mut state = crate::ast::AstConstraintState::default();
            let k = match self.words_end(k, &["NOT", "FOR", "REPLICATION"]) {
                Some(past) => {
                    state.not_for_replication = true;
                    past
                }
                None => k,
            };
            let (past, condition) = self.condition_at(k)?;
            let end = self.read_constraint_state(past, &mut state);
            let kind = K::Check {
                condition: Some(Box::new(condition)),
            };
            return Some(body(end, kind, state));
        }
        if let Some(k) = self.words_end(i, &["DEFAULT"]) {
            let column = (k..self.tokens.len())
                .take_while(|&at| !ends_statement(&self.tokens[at]))
                .find(|&at| self.word_at(at, "FOR"))?;
            let value = self.expr_of_tokens(k, column)?;
            let named = self.object_name_end(column + 1)?;
            let end = self.words_end(named, &["WITH", "VALUES"]).unwrap_or(named);
            let kind = K::Default {
                value: Some(Box::new(value)),
                column: self.tokens_span(column + 1, named),
            };
            return Some(body(end, kind, crate::ast::AstConstraintState::default()));
        }
        if let Some(k) = self.words_end(i, &["NOT", "NULL"]) {
            let named = self.object_name_end(k)?;
            let mut state = crate::ast::AstConstraintState::default();
            let end = self.read_constraint_state(named, &mut state);
            let kind = K::NotNull {
                column: self.tokens_span(k, named),
            };
            return Some(body(end, kind, state));
        }
        if let Some(k) = self.words_end(i, &["EXCLUDE"]) {
            let (k, method) = match self.words_end(k, &["USING"]) {
                Some(at) => {
                    let past = self.object_name_end(at)?;
                    (past, self.tokens_span(at, past))
                }
                None => (k, None),
            };
            let close = self.parens_end(k)? - 1;
            let mut elements = Vec::new();
            let mut from = k + 1;
            loop {
                let (past, element) = self.exclusion_element_at(from)?;
                elements.push(element);
                if past == close {
                    break;
                }
                if !matches!(
                    self.tokens.get(past)?.kind,
                    TokenKind::Punctuation(Punctuation::Comma)
                ) {
                    return None;
                }
                from = past + 1;
            }
            let k = self.index_parameters_end(close + 1);
            let (k, predicate) = match self.words_end(k, &["WHERE"]) {
                Some(at) => match self.condition_at(at) {
                    Some((past, predicate)) => (past, Some(Box::new(predicate))),
                    None => (k, None),
                },
                None => (k, None),
            };
            let mut state = crate::ast::AstConstraintState::default();
            let end = self.read_constraint_state(k, &mut state);
            let kind = K::Exclude {
                method,
                elements,
                predicate,
            };
            return Some(body(end, kind, state));
        }
        if let Some(k) = self.words_end(i, &["CONNECTION"]) {
            let past = self.parens_end(k)?;
            let edges = self.connection_edges(k + 1, past - 1)?;
            let (end, on_delete) = match self
                .words_end(past, &["ON", "DELETE"])
                .and_then(|at| self.referential_action_at(at))
            {
                Some((end, action)) => (end, Some(action)),
                None => (past, None),
            };
            let kind = K::Connection { edges, on_delete };
            return Some(body(end, kind, crate::ast::AstConstraintState::default()));
        }
        let (past, condition) = self.condition_at(self.words_end(i, &["EXPECT"])?)?;
        let (end, on_violation) = match self.words_end(past, &["ON", "VIOLATION", "FAIL", "UPDATE"])
        {
            Some(end) => (end, crate::ast::AstExpectationAction::FailUpdate),
            None => match self.words_end(past, &["ON", "VIOLATION", "DROP", "ROW"]) {
                Some(end) => (end, crate::ast::AstExpectationAction::DropRow),
                None => (past, crate::ast::AstExpectationAction::Warn),
            },
        };
        let kind = K::Expect {
            condition: Some(Box::new(condition)),
            on_violation,
        };
        Some(body(end, kind, crate::ast::AstConstraintState::default()))
    }

    /// The pairs of an edge constraint's `CONNECTION (…)`, the tokens
    /// `first..close`: `node TO node`, separated by commas.
    fn connection_edges(
        &self,
        first: usize,
        close: usize,
    ) -> Option<Vec<crate::ast::AstConnectionEdge>> {
        let mut edges = Vec::new();
        let mut at = first;
        loop {
            let (to_at, from) = self.object_ref_at(at, self.id_gen.next())?;
            let to_at = self.words_end(to_at, &["TO"])?;
            let (past, to) = self.object_ref_at(to_at, self.id_gen.next())?;
            edges.push(crate::ast::AstConnectionEdge { from, to });
            if past == close {
                return Some(edges);
            }
            if !matches!(
                self.tokens.get(past)?.kind,
                TokenKind::Punctuation(Punctuation::Comma)
            ) {
                return None;
            }
            at = past + 1;
        }
    }

    /// A foreign key's `REFERENCES …` at `i`, its options in any order,
    /// and what it says.
    pub(crate) fn read_foreign_key_tail(&self, i: usize) -> Option<ForeignKeyTail> {
        use crate::ast::AstForeignKeyMatch as M;
        let mut tail = self.read_references_clause(i)?;
        let mut k = tail.end;
        loop {
            k = self.read_constraint_state(k, &mut tail.state);
            let matching = [
                ("FULL", M::Full),
                ("PARTIAL", M::Partial),
                ("SIMPLE", M::Simple),
            ]
            .into_iter()
            .find_map(|(word, kind)| Some((self.words_end(k, &["MATCH", word])?, kind)));
            if let Some((next, kind)) = matching {
                tail.match_kind = Some(kind);
                k = next;
                continue;
            }
            if let Some(at) = self.words_end(k, &["ON", "DELETE"]) {
                if let Some((next, action)) = self.referential_action_at(at) {
                    tail.on_delete = Some(action);
                    k = next;
                    continue;
                }
            }
            if let Some(at) = self.words_end(k, &["ON", "UPDATE"]) {
                if let Some((next, action)) = self.referential_action_at(at) {
                    tail.on_update = Some(action);
                    k = next;
                    continue;
                }
            }
            tail.end = k;
            return Some(tail);
        }
    }

    /// The action of a foreign key's `ON {DELETE | UPDATE}` at `i`, and the
    /// index past it.
    fn referential_action_at(&self, i: usize) -> Option<(usize, crate::ast::AstReferentialAction)> {
        use crate::ast::AstReferentialActionKind as A;
        let (end, kind) = [
            (&["NO", "ACTION"][..], A::NoAction),
            (&["CASCADE"][..], A::Cascade),
            (&["SET", "NULL"][..], A::SetNull),
            (&["SET", "DEFAULT"][..], A::SetDefault),
            (&["RESTRICT"][..], A::Restrict),
        ]
        .into_iter()
        .find_map(|(words, kind)| Some((self.words_end(i, words)?, kind)))?;
        let (end, columns) = match self.parens_end(end) {
            Some(past) => (past, self.constraint_columns_at(end, past).columns),
            None => (end, Vec::new()),
        };
        Some((end, crate::ast::AstReferentialAction { kind, columns }))
    }

    /// The index past T-SQL's `ON {filegroup | scheme (column)}` at `i`.
    pub(crate) fn filegroup_end(&self, i: usize) -> Option<usize> {
        let k = self.object_name_end(self.words_end(i, &["ON"])?)?;
        Some(self.parens_end(k).unwrap_or(k))
    }

    /// The index past what follows `ADD {INDEX | KEY | FULLTEXT | SPATIAL}`
    /// at `i`: MySQL's `[INDEX | KEY] [name] [USING type] (…) options`, or
    /// T-SQL's `name [UNIQUE] [CLUSTERED | NONCLUSTERED] [HASH |
    /// COLUMNSTORE] [(…)] [WITH (…)] [ON …]`.
    pub(crate) fn added_index_end(&self, i: usize) -> Option<usize> {
        let using = |k: usize| self.any_words_end(k, &[&["USING", "BTREE"], &["USING", "HASH"]]);
        let k = self.any_words_end(i, &[&["INDEX"], &["KEY"]]).unwrap_or(i);
        let k = match using(k) {
            Some(k) => k,
            None => {
                let k = self.object_name_end(k).unwrap_or(k);
                using(k).unwrap_or(k)
            }
        };
        let unique = self.words_end(k, &["UNIQUE"]).unwrap_or(k);
        let clustered = self
            .any_words_end(unique, &[&["CLUSTERED"], &["NONCLUSTERED"]])
            .unwrap_or(unique);
        let columnstore = self.words_end(clustered, &["COLUMNSTORE"]);
        let k = columnstore
            .or_else(|| self.words_end(clustered, &["HASH"]))
            .unwrap_or(clustered);
        let k = match (self.parens_end(k), columnstore) {
            (Some(k), _) | (None, Some(k)) => k,
            (None, None) => return None,
        };
        let k = self.with_parens_end(k).unwrap_or(k);
        let k = self.filegroup_end(k).unwrap_or(k);
        Some(self.index_options_end(k))
    }

    /// The index past the table options at `i`, one or more with nothing
    /// between them, and the change of partitions MySQL takes after them.
    fn table_options_end(&self, i: usize) -> Option<usize> {
        let mut k = self.table_option_end(i)?;
        while let Some(next) = self.table_option_end(k) {
            k = next;
        }
        Some(match self.named_table_action_lead(k) {
            Some((crate::ast::AstNamedTableAction::PartitionMaintenance, past)) => {
                self.partition_maintenance_end(k, past).unwrap_or(k)
            }
            Some(_) | None => k,
        })
    }

    /// The index past the table option at `i` of an `ALTER TABLE`.
    fn table_option_end(&self, i: usize) -> Option<usize> {
        if let Some(k) = self.any_words_end(i, &[&["FORCE"], &["NOT", "OF"]]) {
            return Some(k);
        }
        if let Some(k) = self.any_words_end(i, &[&["OF"], &["CLUSTER", "ON"]]) {
            return self.object_name_end(k);
        }
        if let Some(k) = self.words_end(i, &["ORDER", "BY"]) {
            return self.comma_list_end(k, |j| {
                let k = self.object_name_end(j)?;
                Some(self.any_words_end(k, &[&["ASC"], &["DESC"]]).unwrap_or(k))
            });
        }
        if let Some(k) = self.words_end(i, &["LOCK"]) {
            return self.eq_value_end(k).or_else(|| {
                self.any_words_end(k, &[&["DEFAULT"], &["NONE"], &["SHARED"], &["EXCLUSIVE"]])
            });
        }
        if let Some(k) = self.any_words_end(
            i,
            &[
                &["ALGORITHM"],
                &["CONVERT", "TO", "CHARACTER", "SET"],
                &["CONVERT", "TO", "CHARSET"],
            ],
        ) {
            return self.eq_value_end(k).or_else(|| self.option_value_end(k));
        }
        self.stored_table_option_end(i)
    }

    /// The index past the option at `i` that `CREATE TABLE` takes as
    /// `ALTER TABLE` does: one of MySQL's, its `=` optional, or
    /// `TABLESPACE name`. The value of an option whose word also starts a
    /// statement (`COMMENT ON`, `CHECKSUM TABLE`) is never a word.
    pub(crate) fn stored_table_option_end(&self, i: usize) -> Option<usize> {
        if let Some(k) = self.words_end(i, &["TABLESPACE"]) {
            let k = self.eq_value_end(k).or_else(|| self.object_name_end(k))?;
            return Some(
                self.any_words_end(k, &[&["STORAGE", "DISK"], &["STORAGE", "MEMORY"]])
                    .unwrap_or(k),
            );
        }
        let value = |k: usize| self.eq_value_end(k).or_else(|| self.template_word_end(k));
        if let Some(k) = self.any_words_end(i, &[&["COMMENT"], &["CHECKSUM"], &["UNION"]]) {
            return value(k).or_else(|| self.literal_end(k)).or_else(|| {
                if self.is_word_at(k) {
                    None
                } else {
                    self.option_value_end(k)
                }
            });
        }
        self.valued_table_option_at(i).map(|(_, past)| past)
    }

    /// The option at `i` one of MySQL's table option keys writes, its `=`
    /// optional (`ENGINE [=] InnoDB`, `DEFAULT CHARSET = utf8mb4`): the
    /// index past its key and the index past its value.
    pub(crate) fn valued_table_option_at(&self, i: usize) -> Option<(usize, usize)> {
        const VALUED: &[&[&str]] = &[
            &["AUTOEXTEND_SIZE"],
            &["AUTO_INCREMENT"],
            &["AVG_ROW_LENGTH"],
            &["COMPRESSION"],
            &["CONNECTION"],
            &["DATA", "DIRECTORY"],
            &["INDEX", "DIRECTORY"],
            &["DELAY_KEY_WRITE"],
            &["ENCRYPTION"],
            &["ENGINE"],
            &["ENGINE_ATTRIBUTE"],
            &["INSERT_METHOD"],
            &["KEY_BLOCK_SIZE"],
            &["MAX_ROWS"],
            &["MIN_ROWS"],
            &["PACK_KEYS"],
            &["PASSWORD"],
            &["ROW_FORMAT"],
            &["SECONDARY_ENGINE"],
            &["SECONDARY_ENGINE_ATTRIBUTE"],
            &["STATS_AUTO_RECALC"],
            &["STATS_PERSISTENT"],
            &["STATS_SAMPLE_PAGES"],
            &["UNION"],
            &["DEFAULT", "CHARACTER", "SET"],
            &["DEFAULT", "CHARSET"],
            &["DEFAULT", "COLLATE"],
            &["CHARACTER", "SET"],
            &["CHARSET"],
            &["COLLATE"],
        ];
        let k = self.any_words_end(i, VALUED)?;
        let past = self
            .eq_value_end(k)
            .or_else(|| self.template_word_end(k))
            .or_else(|| self.option_value_end(k))?;
        Some((k, past))
    }

    /// The index past the change of partitions at `i`, its leading words
    /// ending at `past`.
    fn partition_maintenance_end(&self, i: usize, past: usize) -> Option<usize> {
        let names_or_all = |k: usize| {
            self.words_end(k, &["ALL"])
                .or_else(|| self.comma_list_end(k, |j| self.object_name_end(j)))
        };
        let location = |k: usize| self.literal_end(k);
        if self
            .any_words_end(
                i,
                &[
                    &["DISCARD", "TABLESPACE"],
                    &["IMPORT", "TABLESPACE"],
                    &["REMOVE", "PARTITIONING"],
                    &["RECOVER", "PARTITIONS"],
                ],
            )
            .is_some()
        {
            return Some(past);
        }
        if self
            .any_words_end(i, &[&["DISCARD", "PARTITION"], &["IMPORT", "PARTITION"]])
            .is_some()
        {
            return self.words_end(names_or_all(past)?, &["TABLESPACE"]);
        }
        if self.words_end(i, &["COALESCE", "PARTITION"]).is_some() {
            return self.number_end(past);
        }
        if self.words_end(i, &["REORGANIZE", "PARTITION"]).is_some() {
            return match names_or_all(past) {
                Some(k) => self.parens_end(self.words_end(k, &["INTO"])?),
                None => Some(past),
            };
        }
        if self.words_end(i, &["EXCHANGE", "PARTITION"]).is_some() {
            let k = self.object_name_end(past)?;
            let k = self.object_name_end(self.words_end(k, &["WITH", "TABLE"])?)?;
            return Some(
                self.any_words_end(k, &[&["WITH", "VALIDATION"], &["WITHOUT", "VALIDATION"]])
                    .unwrap_or(k),
            );
        }
        if self.words_end(i, &["PARTITION", "BY"]).is_some() {
            return self.partition_by_end(past);
        }
        if self.words_end(i, &["PARTITION"]) == Some(i + 1) && self.parens_end(i + 1).is_some() {
            let k = self.parens_end(i + 1)?;
            if let Some(k) = self.words_end(k, &["SET", "LOCATION"]) {
                return location(k);
            }
            if let Some(k) = self.words_end(k, &["RENAME", "TO", "PARTITION"]) {
                return self.parens_end(k);
            }
            if let Some(k) = self.words_end(k, &["SET", "SERDEPROPERTIES"]) {
                return self.parens_end(k);
            }
            let k = location(self.words_end(k, &["SET", "SERDE"])?)?;
            return Some(
                self.words_end(k, &["WITH", "SERDEPROPERTIES"])
                    .and_then(|at| self.parens_end(at))
                    .unwrap_or(k),
            );
        }
        if self.words_end(i, &["TOUCH"]).is_some() {
            return Some(
                self.words_end(past, &["PARTITION"])
                    .and_then(|k| self.parens_end(k))
                    .unwrap_or(past),
            );
        }
        // Hive's `{ARCHIVE | UNARCHIVE} PARTITION (…)`, or MySQL's names.
        self.parens_end(past).or_else(|| names_or_all(past))
    }

    /// The index past what follows MySQL's `PARTITION BY` at `i`.
    pub(crate) fn partition_by_end(&self, i: usize) -> Option<usize> {
        let method = |k: usize| {
            let k = self.words_end(k, &["LINEAR"]).unwrap_or(k);
            let key = self.words_end(k, &["KEY"]).map(|k| {
                self.words_end(k, &["ALGORITHM"])
                    .and_then(|at| self.eq_value_end(at))
                    .unwrap_or(k)
            });
            let k = key.or_else(|| {
                self.any_words_end(
                    k,
                    &[
                        &["HASH"],
                        &["RANGE", "COLUMNS"],
                        &["RANGE"],
                        &["LIST", "COLUMNS"],
                        &["LIST"],
                    ],
                )
            })?;
            self.parens_end(k)
        };
        let counted = |k: usize, word: &str| {
            self.words_end(k, &[word])
                .and_then(|at| self.number_end(at))
                .unwrap_or(k)
        };
        let k = counted(method(i)?, "PARTITIONS");
        let k = match self.words_end(k, &["SUBPARTITION", "BY"]) {
            Some(sub) => counted(method(sub)?, "SUBPARTITIONS"),
            None => k,
        };
        Some(self.parens_end(k).unwrap_or(k))
    }

    /// The index past Databricks' `{ADD | ALTER}` and the schedule after it
    /// ([`Self::table_schedule_end`]) at `i`.
    pub(crate) fn refresh_schedule_end(&self, i: usize) -> Option<usize> {
        self.table_schedule_end(self.any_words_end(i, &[&["ADD"], &["ALTER"]])?)
    }

    /// The index past Databricks' `SCHEDULE [REFRESH] {EVERY number unit |
    /// CRON string [AT TIME ZONE zone]}` or `TRIGGER ON UPDATE [AT MOST
    /// EVERY interval]` at `i`.
    pub(crate) fn table_schedule_end(&self, k: usize) -> Option<usize> {
        if let Some(k) = self.words_end(k, &["TRIGGER", "ON", "UPDATE"]) {
            return match self.words_end(k, &["AT", "MOST", "EVERY"]) {
                Some(at) => {
                    let value = self.option_value_end(self.words_end(at, &["INTERVAL"])?)?;
                    self.is_word_at(value).then_some(value + 1)
                }
                None => Some(k),
            };
        }
        let k = self.words_end(k, &["SCHEDULE"])?;
        let k = self.words_end(k, &["REFRESH"]).unwrap_or(k);
        if let Some(k) = self.words_end(k, &["EVERY"]) {
            let unit = self.number_end(k)?;
            return self.any_words_end(
                unit,
                &[
                    &["HOUR"],
                    &["HOURS"],
                    &["DAY"],
                    &["DAYS"],
                    &["WEEK"],
                    &["WEEKS"],
                ],
            );
        }
        let k = self.literal_end(self.words_end(k, &["CRON"])?)?;
        match self.words_end(k, &["AT", "TIME", "ZONE"]) {
            Some(zone) => self.option_value_end(zone),
            None => Some(k),
        }
    }

    /// [`Self::named_table_action_at`], with the index past the action's
    /// leading words.
    pub(crate) fn named_table_action_lead(
        &self,
        i: usize,
    ) -> Option<(crate::ast::AstNamedTableAction, usize)> {
        use crate::ast::AstNamedTableAction as N;
        const LEADS: &[(&[&str], N)] = &[
            (&["CLUSTER", "ON"], N::TableOption),
            (&["DROP", "CONSTRAINT"], N::DropConstraint),
            (&["REPLACE", "COLUMNS"], N::ReplaceColumns),
            (&["SET", "LOCATION"], N::SetLocation),
            (&["CONSTRAINT"], N::DropConstraint),
            (&["DROP", "INDEX"], N::DropIndex),
            (&["DROP", "KEY"], N::DropIndex),
            (&["DROP", "FOREIGN", "KEY"], N::DropForeignKey),
            (&["DROP", "CHECK"], N::DropCheck),
            (&["DROP", "PARTITION"], N::DropPartition),
            (&["DROP", "IF", "EXISTS", "PARTITION"], N::DropPartition),
            (&["DROP", "PERIOD"], N::DropPeriod),
            (&["DROP", "SYSTEM", "VERSIONING"], N::DropSystemVersioning),
            (&["ADD", "PRIVACY", "POLICY"], N::AddPrivacyPolicy),
            (&["DROP", "PRIVACY", "POLICY"], N::DropPrivacyPolicy),
            (&["DROP", "IDENTIFIER", "FIELDS"], N::IdentifierFields),
            (&["SET", "IDENTIFIER", "FIELDS"], N::IdentifierFields),
            (&["DROP", "BRANCH"], N::DropSnapshotName),
            (&["DROP", "TAG"], N::DropSnapshotName),
            (&["ADD", "PRIMARY", "KEY"], N::AddPrimaryKey),
            (&["ADD", "UNIQUE"], N::AddUnique),
            (&["ADD", "CHECK"], N::AddCheck),
            (&["ADD", "INDEX"], N::AddIndex),
            (&["ADD", "KEY"], N::AddIndex),
            (&["ADD", "FULLTEXT"], N::AddIndex),
            (&["ADD", "SPATIAL"], N::AddIndex),
            (&["ADD", "PARTITION"], N::AddPartition),
            (
                &["ADD", "IF", "NOT", "EXISTS", "PARTITION"],
                N::AddPartition,
            ),
            (&["ADD", "PERIOD"], N::AddPeriod),
            (&["ADD", "DEFAULT"], N::AddDefault),
            (&["CHECK", "CONSTRAINT"], N::CheckConstraint),
            (&["NOCHECK", "CONSTRAINT"], N::NocheckConstraint),
            (&["ENABLE", "TRIGGER"], N::EnableTrigger),
            (&["ENABLE", "ALWAYS", "TRIGGER"], N::EnableTrigger),
            (&["ENABLE", "REPLICA", "TRIGGER"], N::EnableTrigger),
            (&["DISABLE", "TRIGGER"], N::DisableTrigger),
            (&["ENABLE", "RULE"], N::RuleState),
            (&["ENABLE", "ALWAYS", "RULE"], N::RuleState),
            (&["ENABLE", "REPLICA", "RULE"], N::RuleState),
            (&["DISABLE", "RULE"], N::RuleState),
            (&["ENABLE", "CHANGE_TRACKING"], N::ChangeTracking),
            (&["DISABLE", "CHANGE_TRACKING"], N::ChangeTracking),
            (&["ENABLE", "FILETABLE_NAMESPACE"], N::FiletableNamespace),
            (&["DISABLE", "FILETABLE_NAMESPACE"], N::FiletableNamespace),
            (&["REBUILD"], N::Rebuild),
            (&["RENAME", "INDEX"], N::RenameIndex),
            (&["RENAME", "KEY"], N::RenameIndex),
            (&["RENAME", "CONSTRAINT"], N::RenameConstraint),
            (&["ALTER", "INDEX"], N::AlterIndex),
            (&["ALTER", "CONSTRAINT"], N::AlterConstraint),
            (&["ALTER", "CHECK"], N::AlterConstraint),
            (&["VALIDATE", "CONSTRAINT"], N::ValidateConstraint),
            (&["ENGINE"], N::TableOption),
            (&["AUTO_INCREMENT"], N::TableOption),
            (&["ROW_FORMAT"], N::TableOption),
            (&["ALGORITHM"], N::TableOption),
            (&["LOCK"], N::TableOption),
            (&["CHARSET"], N::TableOption),
            (&["CHARACTER", "SET"], N::TableOption),
            (&["DEFAULT", "CHARSET"], N::TableOption),
            (&["DEFAULT", "CHARACTER", "SET"], N::TableOption),
            (&["DEFAULT", "COLLATE"], N::TableOption),
            (&["COLLATE"], N::TableOption),
            (&["COMMENT"], N::TableOption),
            (&["CONVERT", "TO"], N::TableOption),
            (&["FORCE"], N::TableOption),
            (&["ORDER", "BY"], N::TableOption),
            (&["KEY_BLOCK_SIZE"], N::TableOption),
            (&["CHECKSUM"], N::TableOption),
            (&["COMPRESSION"], N::TableOption),
            (&["ENCRYPTION"], N::TableOption),
            (&["STATS_PERSISTENT"], N::TableOption),
            (&["PACK_KEYS"], N::TableOption),
            (&["MAX_ROWS"], N::TableOption),
            (&["MIN_ROWS"], N::TableOption),
            (&["AVG_ROW_LENGTH"], N::TableOption),
            (&["DELAY_KEY_WRITE"], N::TableOption),
            (&["INSERT_METHOD"], N::TableOption),
            (&["TABLESPACE"], N::TableOption),
            (&["ALTER", "DISTKEY"], N::Distribution),
            (&["ALTER", "DISTSTYLE"], N::Distribution),
            (&["ALTER", "SORTKEY"], N::Distribution),
            (&["ALTER", "COMPOUND", "SORTKEY"], N::Distribution),
            (&["ALTER", "INTERLEAVED", "SORTKEY"], N::Distribution),
            (&["ALTER", "ENCODE"], N::Distribution),
            (&["TRUNCATE", "PARTITION"], N::PartitionMaintenance),
            (&["COALESCE", "PARTITION"], N::PartitionMaintenance),
            (&["REORGANIZE", "PARTITION"], N::PartitionMaintenance),
            (&["ANALYZE", "PARTITION"], N::PartitionMaintenance),
            (&["CHECK", "PARTITION"], N::PartitionMaintenance),
            (&["OPTIMIZE", "PARTITION"], N::PartitionMaintenance),
            (&["REPAIR", "PARTITION"], N::PartitionMaintenance),
            (&["EXCHANGE", "PARTITION"], N::PartitionMaintenance),
            (&["DISCARD", "PARTITION"], N::PartitionMaintenance),
            (&["IMPORT", "PARTITION"], N::PartitionMaintenance),
            (&["ARCHIVE", "PARTITION"], N::PartitionMaintenance),
            (&["UNARCHIVE", "PARTITION"], N::PartitionMaintenance),
            (&["DISCARD", "TABLESPACE"], N::PartitionMaintenance),
            (&["IMPORT", "TABLESPACE"], N::PartitionMaintenance),
            (&["REMOVE", "PARTITIONING"], N::PartitionMaintenance),
            (&["PARTITION", "BY"], N::PartitionMaintenance),
            // Databricks / Hive `PARTITION (…) { SET LOCATION … | RENAME TO
            // PARTITION (…) | SET SERDE … }`.
            (&["PARTITION", "("], N::PartitionMaintenance),
            (&["RECOVER", "PARTITIONS"], N::PartitionMaintenance),
            (&["TOUCH"], N::PartitionMaintenance),
            (&["ADD", "SEARCH", "OPTIMIZATION"], N::SearchOptimization),
            (&["DROP", "SEARCH", "OPTIMIZATION"], N::SearchOptimization),
            (&["DROP", "UNIQUE"], N::DropUnique),
            (&["RESET"], N::ResetOptions),
            (&["ROW", "LEVEL", "SECURITY"], N::RowLevelSecurity),
            (&["ENABLE", "KEYS"], N::KeysState),
            (&["DISABLE", "KEYS"], N::KeysState),
            (
                &["DROP", "FEATURE"],
                N::DropFeature {
                    truncates_history: false,
                },
            ),
            (
                &["ENABLE", "PREDICTIVE", "OPTIMIZATION"],
                N::PredictiveOptimization,
            ),
            (
                &["DISABLE", "PREDICTIVE", "OPTIMIZATION"],
                N::PredictiveOptimization,
            ),
            (
                &["INHERIT", "PREDICTIVE", "OPTIMIZATION"],
                N::PredictiveOptimization,
            ),
            (&["PREDICTIVE", "OPTIMIZATION"], N::PredictiveOptimization),
            (&["ADD", "SCHEDULE", "EVERY"], N::RefreshSchedule),
            (&["ADD", "SCHEDULE", "CRON"], N::RefreshSchedule),
            (&["ADD", "SCHEDULE", "REFRESH"], N::RefreshSchedule),
            (&["ALTER", "SCHEDULE", "EVERY"], N::RefreshSchedule),
            (&["ALTER", "SCHEDULE", "CRON"], N::RefreshSchedule),
            (&["ALTER", "SCHEDULE", "REFRESH"], N::RefreshSchedule),
            (&["ADD", "TRIGGER", "ON", "UPDATE"], N::RefreshSchedule),
            (&["ALTER", "TRIGGER", "ON", "UPDATE"], N::RefreshSchedule),
            (&["REFRESH"], N::RefreshFiles),
            (&["ADD", "FILES"], N::AddFiles),
            (&["REMOVE", "FILES"], N::RemoveFiles),
            (&["INHERIT"], N::Inherit),
            (&["OF"], N::TableOption),
            (&["NOT", "OF"], N::TableOption),
            (&["APPEND", "FROM"], N::AppendFrom),
            (&["NO", "INHERIT"], N::NoInherit),
            (&["REPLICA", "IDENTITY"], N::ReplicaIdentity),
        ];
        LEADS
            .iter()
            .find_map(|(words, named)| Some((*named, self.words_end(i, words)?)))
    }

    fn parse_cluster_by_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let cluster_tok = self
            .advance()
            .expect_invariant("CLUSTER keyword consumed after caller match");
        let cluster_span = Some(cluster_tok.span);

        let by_span = if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("BY") {
                let by_tok = self
                    .advance()
                    .expect_invariant("BY keyword consumed after match");
                Some(by_tok.span)
            } else {
                None
            }
        } else {
            None
        };

        let start = self.current_span().start;

        // CLUSTER BY NONE (Databricks) or CLUSTER BY AUTO, whose key is the
        // word.
        if let Some(tok) = self.peek_non_trivia() {
            let lex = tok.lexeme(self.source);
            if lex.eq_ignore_ascii_case("NONE") || lex.eq_ignore_ascii_case("AUTO") {
                let is_none = lex.eq_ignore_ascii_case("NONE");
                let span = tok.span;
                let key = self.parse_expr()?;
                return Ok(AstAlterTableActionKind::ClusterBy {
                    cluster_span,
                    by_span,
                    exprs_span: span,
                    exprs: (!is_none).then(|| vec![key]),
                    is_none,
                });
            }
        }

        let exprs = if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                let _ = self.advance(); // consume '('
                let mut expr_list = Vec::new();

                loop {
                    if let Some(t) = self.peek_non_trivia() {
                        if matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                            let _ = self.advance();
                            break;
                        }
                    }

                    match self.parse_expr() {
                        Ok(expr) => expr_list.push(expr),
                        Err(_) => break,
                    }

                    if let Some(t) = self.peek_non_trivia() {
                        if matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                            let _ = self.advance();
                        } else if matches!(t.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                            let _ = self.advance();
                            break;
                        } else {
                            break;
                        }
                    }
                }

                Some(expr_list)
            } else {
                None
            }
        } else {
            None
        };

        let end = self
            .peek()
            .map(|t| t.span.start)
            .unwrap_or(cluster_tok.span.end);

        Ok(AstAlterTableActionKind::ClusterBy {
            cluster_span,
            by_span,
            exprs_span: Span { start, end },
            exprs,
            is_none: false,
        })
    }

    fn parse_set_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let set_tok = self
            .advance()
            .expect_invariant("SET keyword consumed after caller match");
        let set_span = Some(set_tok.span);
        let start = self.current_span().start;

        if let Some(tok) = self.peek_non_trivia() {
            if self.is_row_filter_pattern(0) {
                let row_tok = self
                    .advance()
                    .expect_invariant("ROW consumed after SET for row filter");
                let filter_tok = self.advance().ok_or_else(|| {
                    ParseError::new(
                        row_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected FILTER after ROW".to_string(),
                        },
                    )
                })?;

                let function_name_span = self.parse_object_name_span()?;

                let on_tok = self.peek_non_trivia().ok_or_else(|| {
                    ParseError::new(
                        function_name_span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected ON after row filter function name".to_string(),
                        },
                    )
                })?;

                let on_span = if on_tok.lexeme(self.source).eq_ignore_ascii_case("ON") {
                    let t = self
                        .advance()
                        .expect_invariant("ON consumed after row filter function name");
                    Some(t.span)
                } else {
                    return Err(ParseError::new(
                        function_name_span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected ON after row filter function name".to_string(),
                        },
                    ));
                };

                let lparen_tok = self.peek_non_trivia().ok_or_else(|| {
                    ParseError::new(
                        on_span.expect_invariant("on span exists"),
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected '(' after ON".to_string(),
                        },
                    )
                })?;

                if !matches!(lparen_tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                    return Err(ParseError::new(
                        on_span.expect_invariant("on span exists"),
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected '(' after ON".to_string(),
                        },
                    ));
                }

                let columns_start = lparen_tok.span.start;
                // The list closes before its statement or batch ends.
                self.skip_trivia();
                let Some(close) = self.closing_paren_index(self.idx) else {
                    return Err(ParseError::new(
                        lparen_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Unterminated column list in SET ROW FILTER".to_string(),
                        },
                    ));
                };
                let last_end = self.tokens[close].span.end;
                self.idx = close + 1;

                return Ok(AstAlterTableActionKind::SetRowFilter {
                    set_span,
                    row_span: Some(row_tok.span),
                    filter_span: Some(filter_tok.span),
                    function_name_span,
                    on_span,
                    columns_span: Span {
                        start: columns_start,
                        end: last_end,
                    },
                });
            }

            // PG: SET SCHEMA schema
            if tok.lexeme(self.source).eq_ignore_ascii_case("SCHEMA") {
                let saved_idx = self.idx;
                self.advance();
                if let Some(schema) = self.take_name_span(NamePosition::Object) {
                    self.consume_action_text(self.idx)?;
                    return Ok(AstAlterTableActionKind::SetSchema { schema });
                }
                self.idx = saved_idx;
            }

            // Databricks: SET TAGS ('key' = 'value', ...)
            if let Some((tag_span, list_span, tags)) = self.databricks_tags_at(self.idx) {
                return Ok(AstAlterTableActionKind::SetTag {
                    set_span,
                    tag_span: Some(tag_span),
                    assignments_span: list_span,
                    tags,
                });
            }
            // SET TAG tag = 'value' (Snowflake)
            if tok.lexeme(self.source).eq_ignore_ascii_case("TAG") {
                let tag_tok = self
                    .advance()
                    .expect_invariant("TAG keyword consumed after match in parse_set_action");
                let tag_span = Some(tag_tok.span);
                let (assignments_span, tags) = self.parse_tag_list(TagListShape::Assignments)?;
                return Ok(AstAlterTableActionKind::SetTag {
                    set_span,
                    tag_span,
                    assignments_span,
                    tags,
                });
            }
            // Databricks: SET TBLPROPERTIES ('key' = 'value', ...)
            if tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("TBLPROPERTIES")
            {
                let list = self.tblproperties_list(false);
                return Ok(AstAlterTableActionKind::SetTblProperties {
                    set_span,
                    tblproperties_span: Some(list.keyword),
                    properties_span: self.consume_action_text(list.list_end)?,
                    properties: list.entries,
                });
            }
            // BigQuery: SET OPTIONS (key=value, ...)
            if tok.lexeme(self.source).eq_ignore_ascii_case("OPTIONS") {
                let options_tok = self.advance().expect_invariant("OPTIONS consumed");
                let options_span = Some(options_tok.span);
                self.record_option_list_secrets(self.idx);
                let list_end = self.parens_end(self.idx).unwrap_or(self.idx);
                return Ok(AstAlterTableActionKind::SetOptions {
                    set_span,
                    options_span,
                    options_list_span: self.consume_action_text(list_end)?,
                });
            }
            // BigQuery: SET DEFAULT COLLATE 'collation'
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Default)) {
                // Peek further to see if COLLATE follows
                let saved_idx = self.idx;
                let default_tok = self.advance().expect_invariant("DEFAULT consumed");
                if let Some(collate_tok) = self.peek_non_trivia() {
                    if collate_tok
                        .lexeme(self.source)
                        .eq_ignore_ascii_case("COLLATE")
                    {
                        let ct = self.advance().expect_invariant("COLLATE consumed");
                        let collate_span = Some(ct.span);
                        let collation_end = self
                            .literal_end(self.idx)
                            .or_else(|| self.object_name_end(self.idx))
                            .unwrap_or(self.idx);
                        return Ok(AstAlterTableActionKind::SetDefaultCollate {
                            set_span,
                            default_span: Some(default_tok.span),
                            collate_span,
                            collation_span: self.consume_action_text(collation_end)?,
                        });
                    }
                }
                // Not COLLATE — backtrack and fall through to generic SET
                self.idx = saved_idx;
            }
        }

        let end = self
            .consume_action_text(self.set_parameters_end(self.idx))?
            .end;
        Ok(AstAlterTableActionKind::Set {
            set_span,
            parameters_span: Span { start, end },
        })
    }

    /// The index past what a table's `SET`, the word past, sets at `i`; `i`
    /// where it is not written as one.
    pub(crate) fn set_parameters_end(&self, i: usize) -> usize {
        const WORDS: &[&[&str]] = &[
            &["LOGGED"],
            &["UNLOGGED"],
            &["WITHOUT", "CLUSTER"],
            &["WITHOUT", "OIDS"],
            &["ACCESS", "METHOD", "DEFAULT"],
            &["EXTERNAL", "DRY", "RUN"],
            &["EXTERNAL"],
            &["MANAGED", "TRUNCATE", "UNIFORM", "HISTORY"],
            &["MANAGED", "MOVE"],
            &["MANAGED", "COPY"],
            &["MANAGED"],
        ];
        let property = |k: usize| {
            let name_end = self.object_name_end(k)?;
            self.eq_value_end(name_end).or_else(|| {
                self.eq_at(name_end)
                    .then(|| self.number_end(name_end + 1))
                    .flatten()
            })
        };
        // Each property is after a space or a comma.
        let mut end = i;
        while let Some(next) = property(if end > i && self.comma_at(end) {
            end + 1
        } else {
            end
        }) {
            end = next;
        }
        if end > i {
            return end;
        }
        let named = self.any_words_end(
            i,
            &[&["TABLESPACE"], &["ACCESS", "METHOD"], &["FILE", "FORMAT"]],
        );
        let listed = self.any_words_end(
            i,
            &[
                &["TABLE", "PROPERTIES"],
                &["SERDEPROPERTIES"],
                &["IMMUTABLE", "WHERE"],
            ],
        );
        let serde = || {
            let k = self.literal_end(self.words_end(i, &["SERDE"])?)?;
            Some(
                self.words_end(k, &["WITH", "SERDEPROPERTIES"])
                    .and_then(|at| self.parens_end(at))
                    .unwrap_or(k),
            )
        };
        let contacts = || {
            self.comma_list_end(self.words_end(i, &["CONTACT"])?, |k| {
                self.eq_value_end(self.object_name_end(k)?)
            })
        };
        self.parens_end(i)
            .or_else(|| self.any_words_end(i, WORDS))
            .or_else(|| named.and_then(|k| self.object_name_end(k)))
            .or_else(|| listed.and_then(|k| self.parens_end(k)))
            .or_else(serde)
            .or_else(contacts)
            .unwrap_or(i)
    }

    /// The index past what a table's `UNSET`, the word past, lists at `i`;
    /// `i` where nothing is listed.
    pub(crate) fn unset_parameters_end(&self, i: usize) -> usize {
        if let Some(k) = self.words_end(i, &["MANAGED"]) {
            return self
                .words_end(k, &["TRUNCATE", "UNIFORM", "HISTORY"])
                .unwrap_or(k);
        }
        self.comma_list_end(i, |k| {
            if self.action_word_at(k) {
                return None;
            }
            self.words_end(k, &["CONTACT"])
                .and_then(|purpose| self.object_name_end(purpose))
                .or_else(|| self.object_name_end(k))
        })
        .unwrap_or(i)
    }

    fn parse_unset_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let unset_tok = self
            .advance()
            .expect_invariant("UNSET keyword consumed after caller match");
        let unset_span = Some(unset_tok.span);
        let start = self.current_span().start;

        // Check for UNSET TAG or UNSET TBLPROPERTIES
        if let Some(tok) = self.peek_non_trivia() {
            // Databricks: UNSET TAGS ('key', ...)
            if let Some((tag_span, tags_span, tags)) = self.databricks_tags_at(self.idx) {
                return Ok(AstAlterTableActionKind::UnsetTag {
                    unset_span,
                    tag_span: Some(tag_span),
                    tags_span,
                    tags,
                });
            }
            if tok.lexeme(self.source).eq_ignore_ascii_case("TAG") {
                let tag_tok = self
                    .advance()
                    .expect_invariant("TAG keyword consumed after match in parse_unset_action");
                let tag_span = Some(tag_tok.span);
                let (tags_span, tags) = self.parse_tag_list(TagListShape::Names)?;
                return Ok(AstAlterTableActionKind::UnsetTag {
                    unset_span,
                    tag_span,
                    tags_span,
                    tags,
                });
            }
            // Databricks: UNSET TBLPROPERTIES [IF EXISTS] ('key', ...)
            if tok
                .lexeme(self.source)
                .eq_ignore_ascii_case("TBLPROPERTIES")
            {
                let list = self.tblproperties_list(true);
                return Ok(AstAlterTableActionKind::UnsetTblProperties {
                    unset_span,
                    tblproperties_span: Some(list.keyword),
                    if_exists_span: list.if_exists,
                    keys_span: self.consume_action_text(list.list_end)?,
                    keys: list
                        .entries
                        .into_iter()
                        .map(|entry| entry.key_span)
                        .collect(),
                });
            }
        }

        let end = self
            .consume_action_text(self.unset_parameters_end(self.idx))?
            .end;
        Ok(AstAlterTableActionKind::Unset {
            unset_span,
            parameters_span: Span { start, end },
        })
    }

    fn parse_swap_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let swap_tok = self
            .advance()
            .expect_invariant("SWAP keyword consumed after caller match");
        let swap_span = Some(swap_tok.span);

        let with_span = if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("WITH") {
                let with_tok = self
                    .advance()
                    .expect_invariant("WITH keyword consumed after match");
                Some(with_tok.span)
            } else {
                None
            }
        } else {
            None
        };

        // The swap target is a (possibly qualified) table name —
        // `SWAP WITH db.schema.table` — so parse the full dotted name
        // rather than a single token, which would leave `.schema.table`
        // dangling as an unparsed fragment.
        let other_table_span = self.parse_qualified_name_span()?;

        Ok(AstAlterTableActionKind::SwapWith {
            swap_span,
            with_span,
            other_table_span,
        })
    }

    fn parse_suspend_resume_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let first_tok = self
            .advance()
            .expect_invariant("SUSPEND or RESUME keyword consumed after caller match");
        let is_suspend = first_tok
            .lexeme(self.source)
            .eq_ignore_ascii_case("SUSPEND");

        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("RECLUSTER") {
                let recluster_tok = self
                    .advance()
                    .expect_invariant("RECLUSTER keyword consumed after match");
                return if is_suspend {
                    Ok(AstAlterTableActionKind::SuspendRecluster {
                        suspend_span: Some(first_tok.span),
                        recluster_span: Some(recluster_tok.span),
                    })
                } else {
                    Ok(AstAlterTableActionKind::ResumeRecluster {
                        resume_span: Some(first_tok.span),
                        recluster_span: Some(recluster_tok.span),
                    })
                };
            }
        }

        let end = self.consume_until_comma_or_end()?;
        Ok(AstAlterTableActionKind::GovernanceSpan {
            text: crate::ast::UnreadText {
                span: Span {
                    start: first_tok.span.start,
                    end,
                },
            },
        })
    }

    fn parse_governance_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        // Check for row access policy patterns: ADD ROW ACCESS POLICY, DROP ROW ACCESS POLICY, DROP ALL ROW ACCESS POLICIES
        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("ADD") {
                // Look ahead for ROW ACCESS POLICY
                if self.is_row_access_policy_pattern(1) {
                    return self.parse_add_row_access_policy();
                }
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("DROP") {
                // Look ahead for ROW ACCESS POLICY or ALL ROW ACCESS POLICIES
                if self.is_drop_all_row_access_policies_pattern() {
                    return self.parse_drop_all_row_access_policies();
                } else if self.is_row_access_policy_pattern(1) {
                    return self.parse_drop_row_access_policy();
                }
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("SET") {
                // Look ahead for AGGREGATION POLICY or JOIN POLICY
                if let Some(tok2) = self.peek_at(self.idx + 1) {
                    if tok2.lexeme(self.source).eq_ignore_ascii_case("AGGREGATION") {
                        if let Some(tok3) = self.peek_at(self.idx + 2) {
                            if tok3.lexeme(self.source).eq_ignore_ascii_case("POLICY") {
                                return self.parse_set_aggregation_policy();
                            }
                        }
                    } else if tok2.lexeme(self.source).eq_ignore_ascii_case("JOIN") {
                        if let Some(tok3) = self.peek_at(self.idx + 2) {
                            if tok3.lexeme(self.source).eq_ignore_ascii_case("POLICY") {
                                return self.parse_set_join_policy();
                            }
                        }
                    }
                }
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("UNSET") {
                // Look ahead for AGGREGATION POLICY or JOIN POLICY
                if let Some(tok2) = self.peek_at(self.idx + 1) {
                    if tok2.lexeme(self.source).eq_ignore_ascii_case("AGGREGATION") {
                        if let Some(tok3) = self.peek_at(self.idx + 2) {
                            if tok3.lexeme(self.source).eq_ignore_ascii_case("POLICY") {
                                return self.parse_unset_aggregation_policy();
                            }
                        }
                    } else if tok2.lexeme(self.source).eq_ignore_ascii_case("JOIN") {
                        if let Some(tok3) = self.peek_at(self.idx + 2) {
                            if tok3.lexeme(self.source).eq_ignore_ascii_case("POLICY") {
                                return self.parse_unset_join_policy();
                            }
                        }
                    }
                }
            }
        }

        // Fallback for unrecognized governance syntax
        let start_tok = self
            .advance()
            .expect_invariant("governance token consumed in fallback path");
        let start = start_tok.span.start;
        // A later item of T-SQL's `DROP` list: `{COLUMN | CONSTRAINT} [IF EXISTS] …`.
        if start_tok.lexeme(self.source).eq_ignore_ascii_case("COLUMN") {
            return self.parse_dropped_columns(None, Some(start_tok.span));
        }
        if start_tok
            .lexeme(self.source)
            .eq_ignore_ascii_case("CONSTRAINT")
        {
            self.consume_if_exists();
        }
        let end = self.consume_until_comma_or_end()?;

        Ok(AstAlterTableActionKind::GovernanceSpan {
            text: crate::ast::UnreadText {
                span: Span { start, end },
            },
        })
    }

    fn is_row_access_policy_pattern(&self, offset: usize) -> bool {
        // Check for: ROW ACCESS POLICY
        if let Some(tok1) = self.peek_at(self.idx + offset) {
            if tok1.lexeme(self.source).eq_ignore_ascii_case("ROW") {
                if let Some(tok2) = self.peek_at(self.idx + offset + 1) {
                    if tok2.lexeme(self.source).eq_ignore_ascii_case("ACCESS") {
                        if let Some(tok3) = self.peek_at(self.idx + offset + 2) {
                            return tok3.lexeme(self.source).eq_ignore_ascii_case("POLICY");
                        }
                    }
                }
            }
        }
        false
    }

    fn is_row_filter_pattern(&self, offset: usize) -> bool {
        // Check for: ROW FILTER
        if let Some(tok1) = self.peek_at(self.idx + offset) {
            if tok1.lexeme(self.source).eq_ignore_ascii_case("ROW") {
                if let Some(tok2) = self.peek_at(self.idx + offset + 1) {
                    return tok2.lexeme(self.source).eq_ignore_ascii_case("FILTER");
                }
            }
        }
        false
    }

    fn is_drop_all_row_access_policies_pattern(&self) -> bool {
        // Check for: DROP ALL ROW ACCESS POLICIES
        if let Some(tok1) = self.peek_at(self.idx + 1) {
            if tok1.lexeme(self.source).eq_ignore_ascii_case("ALL") {
                if let Some(tok2) = self.peek_at(self.idx + 2) {
                    if tok2.lexeme(self.source).eq_ignore_ascii_case("ROW") {
                        if let Some(tok3) = self.peek_at(self.idx + 3) {
                            if tok3.lexeme(self.source).eq_ignore_ascii_case("ACCESS") {
                                if let Some(tok4) = self.peek_at(self.idx + 4) {
                                    return tok4
                                        .lexeme(self.source)
                                        .eq_ignore_ascii_case("POLICIES");
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    fn is_table_level_policy_pattern(&self) -> bool {
        // Check for: SET/UNSET AGGREGATION POLICY or SET/UNSET JOIN POLICY
        if let Some(tok2) = self.peek_at(self.idx + 1) {
            if tok2.lexeme(self.source).eq_ignore_ascii_case("AGGREGATION")
                || tok2.lexeme(self.source).eq_ignore_ascii_case("JOIN")
            {
                if let Some(tok3) = self.peek_at(self.idx + 2) {
                    return tok3.lexeme(self.source).eq_ignore_ascii_case("POLICY");
                }
            }
        }
        false
    }

    fn parse_add_row_access_policy(&mut self) -> ParseResult<AstAlterTableActionKind> {
        use crate::ast::AddRowAccessPolicyAction;

        let _action_start = self.current_span().start;

        // ADD
        let add_tok = self.advance().expect_invariant(
            "ADD keyword consumed after caller match in parse_add_row_access_policy",
        );
        let add_span = Some(add_tok.span);

        // ROW
        let row_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                add_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ROW after ADD".to_string(),
                },
            )
        })?;
        let row_span = Some(row_tok.span);

        // ACCESS
        let access_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                row_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ACCESS after ROW".to_string(),
                },
            )
        })?;
        let access_span = Some(access_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                access_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after ACCESS".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        // Policy name (identifier)
        let policy_name = self.parse_object_name_span()?;

        // ON (column1, column2, ...)
        let on_tok = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                policy_name,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ON after policy name".to_string(),
                },
            )
        })?;

        let on_span = if on_tok.lexeme(self.source).eq_ignore_ascii_case("ON") {
            let t = self
                .advance()
                .expect_invariant("ON keyword consumed after match");
            Some(t.span)
        } else {
            return Err(ParseError::new(
                policy_name,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ON after policy name".to_string(),
                },
            ));
        };

        // Parse column list: (col1, col2, ...)
        let lparen_tok = self.peek_non_trivia().ok_or_else(|| {
            ParseError::new(
                on_span.expect_invariant("ON matched above"),
                ParseErrorKind::InvalidSyntax {
                    message: "Expected '(' after ON".to_string(),
                },
            )
        })?;

        if !matches!(lparen_tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
            return Err(ParseError::new(
                on_span.expect_invariant("ON matched above"),
                ParseErrorKind::InvalidSyntax {
                    message: "Expected '(' after ON".to_string(),
                },
            ));
        }

        let columns_start = lparen_tok.span.start;
        let _ = self.advance(); // consume '('

        let mut columns = Vec::new();
        loop {
            if let Some(tok) = self.peek_non_trivia() {
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                    break;
                }

                let col_tok = self.advance().expect_invariant(
                    "column name token consumed after peek in parse_add_row_access_policy",
                );
                columns.push(col_tok.span);

                // Check for comma
                if let Some(next) = self.peek_non_trivia() {
                    if matches!(next.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                        let _ = self.advance();
                    } else if !matches!(next.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                        return Err(ParseError::new(
                            col_tok.span,
                            ParseErrorKind::InvalidSyntax {
                                message: "Expected ',' or ')' after column name".to_string(),
                            },
                        ));
                    }
                }
            } else {
                return Err(ParseError::new(
                    Span {
                        start: columns_start,
                        end: columns_start,
                    },
                    ParseErrorKind::InvalidSyntax {
                        message: "Unexpected end of input in column list".to_string(),
                    },
                ));
            }
        }

        let rparen_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                Span {
                    start: columns_start,
                    end: columns_start,
                },
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ')' after column list".to_string(),
                },
            )
        })?;
        let columns_end = rparen_tok.span.end;
        let columns_span = Span {
            start: columns_start,
            end: columns_end,
        };

        Ok(AstAlterTableActionKind::AddRowAccessPolicy(Box::new(
            AddRowAccessPolicyAction {
                add_span,
                row_span,
                access_span,
                policy_span,
                policy_name_span: policy_name,
                on_span,
                columns_span,
                columns,
            },
        )))
    }

    fn parse_drop_row_access_policy(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let _action_start = self.current_span().start;

        // DROP
        let drop_tok = self.advance().expect_invariant(
            "DROP keyword consumed after caller match in parse_drop_row_access_policy",
        );
        let drop_span = Some(drop_tok.span);

        // ROW
        let row_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                drop_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ROW after DROP".to_string(),
                },
            )
        })?;
        let row_span = Some(row_tok.span);

        // ACCESS
        let access_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                row_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ACCESS after ROW".to_string(),
                },
            )
        })?;
        let access_span = Some(access_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                access_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after ACCESS".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        // Optional IF EXISTS
        let (if_exists_span, _if_kw, _exists_kw) = self.parse_if_exists_clause()?;

        // Policy name (identifier)
        let policy_name_span = self.parse_object_name_span()?;

        Ok(AstAlterTableActionKind::DropRowAccessPolicy {
            drop_span,
            row_span,
            access_span,
            policy_span,
            policy_name_span,
            if_exists_span,
        })
    }

    fn parse_drop_all_row_access_policies(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let _action_start = self.current_span().start;

        // DROP
        let drop_tok = self.advance().expect_invariant(
            "DROP keyword consumed after caller match in parse_drop_all_row_access_policies",
        );
        let drop_span = Some(drop_tok.span);

        // ALL
        let all_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                drop_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ALL after DROP".to_string(),
                },
            )
        })?;
        let all_span = Some(all_tok.span);

        // ROW
        let row_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                all_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ROW after ALL".to_string(),
                },
            )
        })?;
        let row_span = Some(row_tok.span);

        // ACCESS
        let access_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                row_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected ACCESS after ROW".to_string(),
                },
            )
        })?;
        let access_span = Some(access_tok.span);

        // POLICIES
        let policies_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                access_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICIES after ACCESS".to_string(),
                },
            )
        })?;
        let policies_span = Some(policies_tok.span);

        Ok(AstAlterTableActionKind::DropAllRowAccessPolicies {
            drop_span,
            all_span,
            row_span,
            access_span,
            policies_span,
        })
    }

    fn is_masking_policy_pattern(&mut self) -> bool {
        // Check for: SET/UNSET MASKING POLICY
        if let Some(tok1) = self.peek_non_trivia() {
            let is_set_or_unset = tok1.lexeme(self.source).eq_ignore_ascii_case("SET")
                || tok1.lexeme(self.source).eq_ignore_ascii_case("UNSET");

            if is_set_or_unset {
                if let Some(tok2) = self.peek_at(self.idx + 1) {
                    if tok2.lexeme(self.source).eq_ignore_ascii_case("MASKING") {
                        if let Some(tok3) = self.peek_at(self.idx + 2) {
                            return tok3.lexeme(self.source).eq_ignore_ascii_case("POLICY");
                        }
                    }
                }
            }
        }
        false
    }

    /// Whether the next two tokens are `SET TAG` or `UNSET TAG`.
    fn is_tag_pattern(&self) -> bool {
        let verb = self.peek_at(self.idx).is_some_and(|tok| {
            let lexeme = tok.lexeme(self.source);
            lexeme.eq_ignore_ascii_case("SET") || lexeme.eq_ignore_ascii_case("UNSET")
        });
        verb && self.peek_at(self.idx + 1).is_some_and(|tok| {
            tok.lexeme(self.source).eq_ignore_ascii_case("TAG")
                || (tok.lexeme(self.source).eq_ignore_ascii_case("TAGS")
                    && self.parens_end(self.idx + 2).is_some())
        })
    }

    /// Databricks `TAGS ( 'key' [= 'value'] {, …} )` at token `i`,
    /// consumed: the span of `TAGS`, the span of the list with its
    /// parentheses, and each tag, its name the key as written.
    fn databricks_tags_at(&mut self, i: usize) -> Option<(Span, Span, Vec<crate::ast::AstTagRef>)> {
        let past = self
            .words_end(i, &["TAGS"])
            .and_then(|open| self.parens_end(open))?;
        let tags = self
            .property_list_entries(i + 1)
            .into_iter()
            .map(|entry| crate::ast::AstTagRef {
                name: crate::ast::AstObjectRef {
                    node_id: self.id_gen.next(),
                    span: entry.key_span,
                    parts: None,
                    identifier: None,
                    name_kind: crate::ast::AstTableNameKind::Catalog,
                },
                value: entry.value.as_ref().map(|value| value.span()),
            })
            .collect();
        let list = Span {
            start: self.tokens[i + 1].span.start,
            end: self.tokens[past - 1].span.end,
        };
        self.idx = past;
        Some((self.tokens[i].span, list, tags))
    }

    /// `SET TAG name = value {, …}` or `UNSET TAG name {, …}` after
    /// `ALTER | MODIFY [COLUMN] <col>`. The list ends before the next item
    /// of a list of column alterations (`, [COLUMN] <name> <operation>`),
    /// which is its own action.
    fn parse_column_tag_action(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        let verb_tok = self
            .advance()
            .expect_invariant("SET or UNSET consumed after the tag pattern");
        let verb_span = Some(verb_tok.span);
        let is_set = verb_tok.lexeme(self.source).eq_ignore_ascii_case("SET");
        // Databricks: SET | UNSET TAGS ( … )
        if let Some((tags_word, list_span, tags)) = self.databricks_tags_at(self.idx) {
            return Ok(if is_set {
                AstAlterTableActionKind::SetColumnTag {
                    alter_span,
                    column_span,
                    column_name_span,
                    set_span: verb_span,
                    tag_span: Some(tags_word),
                    assignments_span: list_span,
                    added: false,
                    tags,
                }
            } else {
                AstAlterTableActionKind::UnsetColumnTag {
                    alter_span,
                    column_span,
                    column_name_span,
                    unset_span: verb_span,
                    tag_span: Some(tags_word),
                    tags_span: list_span,
                    tags,
                }
            });
        }
        let tag_tok = self
            .advance()
            .expect_invariant("TAG consumed after the tag pattern");
        let tag_span = Some(tag_tok.span);
        if is_set {
            let (assignments_span, tags) = self
                .parse_tag_list_until(TagListShape::Assignments, Self::column_alteration_item_at)?;
            Ok(AstAlterTableActionKind::SetColumnTag {
                alter_span,
                column_span,
                column_name_span,
                set_span: verb_span,
                tag_span,
                assignments_span,
                added: false,
                tags,
            })
        } else {
            let (tags_span, tags) =
                self.parse_tag_list_until(TagListShape::Names, Self::column_alteration_item_at)?;
            Ok(AstAlterTableActionKind::UnsetColumnTag {
                alter_span,
                column_span,
                column_name_span,
                unset_span: verb_span,
                tag_span,
                tags_span,
                tags,
            })
        }
    }

    fn is_set_mask_pattern(&self) -> bool {
        // Check for: SET MASK
        if let Some(tok1) = self.peek_at(self.idx) {
            if tok1.lexeme(self.source).eq_ignore_ascii_case("SET") {
                if let Some(tok2) = self.peek_at(self.idx + 1) {
                    return tok2.lexeme(self.source).eq_ignore_ascii_case("MASK");
                }
            }
        }
        false
    }

    fn is_drop_mask_pattern(&self) -> bool {
        // Check for: DROP MASK, or SQL Server's DROP MASKED
        if let Some(tok1) = self.peek_at(self.idx) {
            if tok1.lexeme(self.source).eq_ignore_ascii_case("DROP") {
                if let Some(tok2) = self.peek_at(self.idx + 1) {
                    let word = tok2.lexeme(self.source);
                    return word.eq_ignore_ascii_case("MASK")
                        || word.eq_ignore_ascii_case("MASKED");
                }
            }
        }
        false
    }

    fn parse_set_column_mask(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        let set_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                column_name_span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected SET after column name".to_string(),
                },
            )
        })?;
        let set_span = Some(set_tok.span);

        let mask_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                set_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected MASK after SET".to_string(),
                },
            )
        })?;
        let mask_span = Some(mask_tok.span);

        let function_name_span = self.parse_object_name_span()?;

        // `USING COLUMNS (a, 'x', …)`.
        let mut using_columns_span = None;
        let mut using_columns = Vec::new();
        let using = self
            .peek()
            .filter(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Using)))
            .map(|t| t.span);
        if let Some(using) = using.filter(|_| {
            self.is_word(self.peek_ahead(1), "COLUMNS")
                && self.peek_ahead(2).is_some_and(|t| {
                    matches!(
                        t.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    )
                })
        }) {
            self.advance(); // USING
            self.advance(); // COLUMNS
            self.advance(); // (
            loop {
                using_columns.push(self.parse_expr()?);
                let next = self.advance().ok_or_else(|| {
                    ParseError::new(
                        using,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected ')' after USING COLUMNS".to_string(),
                        },
                    )
                })?;
                match next.kind {
                    TokenKind::Punctuation(crate::lexer::Punctuation::Comma) => {}
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                        using_columns_span = Some(Span {
                            start: using.start,
                            end: next.span.end,
                        });
                        break;
                    }
                    _ => {
                        return Err(ParseError::new(
                            next.span,
                            ParseErrorKind::InvalidSyntax {
                                message: "Expected ',' or ')' in USING COLUMNS".to_string(),
                            },
                        ))
                    }
                }
            }
        }

        Ok(AstAlterTableActionKind::SetColumnMask {
            alter_span,
            column_span,
            column_name_span,
            set_span,
            mask_span,
            function_name_span,
            using_columns_span,
            using_columns,
        })
    }

    fn parse_drop_column_mask(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        let drop_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                column_name_span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected DROP after column name".to_string(),
                },
            )
        })?;
        let drop_span = Some(drop_tok.span);

        let mask_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                drop_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected MASK after DROP".to_string(),
                },
            )
        })?;
        let mask_span = Some(mask_tok.span);

        Ok(AstAlterTableActionKind::DropColumnMask {
            alter_span,
            column_span,
            column_name_span,
            drop_span,
            mask_span,
        })
    }

    fn is_projection_policy_pattern(&mut self) -> bool {
        // Check for: SET/UNSET PROJECTION POLICY
        if let Some(tok1) = self.peek_non_trivia() {
            let is_set_or_unset = tok1.lexeme(self.source).eq_ignore_ascii_case("SET")
                || tok1.lexeme(self.source).eq_ignore_ascii_case("UNSET");

            if is_set_or_unset {
                if let Some(tok2) = self.peek_at(self.idx + 1) {
                    if tok2.lexeme(self.source).eq_ignore_ascii_case("PROJECTION") {
                        if let Some(tok3) = self.peek_at(self.idx + 2) {
                            return tok3.lexeme(self.source).eq_ignore_ascii_case("POLICY");
                        }
                    }
                }
            }
        }
        false
    }

    fn parse_set_column_masking_policy(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        use crate::ast::SetColumnMaskingPolicyAction;

        // SET
        let set_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                column_name_span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected SET after column name".to_string(),
                },
            )
        })?;
        let set_span = Some(set_tok.span);

        // MASKING
        let masking_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                set_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected MASKING after SET".to_string(),
                },
            )
        })?;
        let masking_span = Some(masking_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                masking_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after MASKING".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        // Policy name
        let policy_name_span = self.parse_object_name_span()?;

        // Optional USING (col1, col2, ...)
        let using_span = if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("USING") {
                let using_tok = self
                    .advance()
                    .expect_invariant("USING keyword consumed after match");
                let mut end = using_tok.span.end;

                // Consume USING clause (typically parenthesized column list)
                if let Some(lparen) = self.peek_non_trivia() {
                    if matches!(lparen.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                        let _ = self.advance();
                        let mut depth = 1;

                        while depth > 0 && self.peek().is_some() {
                            if let Some(tok) = self.advance() {
                                end = tok.span.end;
                                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                                    depth += 1;
                                } else if matches!(
                                    tok.kind,
                                    TokenKind::Punctuation(Punctuation::RParen)
                                ) {
                                    depth -= 1;
                                }
                            }
                        }
                    }
                }

                Some(Span {
                    start: using_tok.span.start,
                    end,
                })
            } else {
                None
            }
        } else {
            None
        };

        // Optional FORCE
        let force_span = if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("FORCE") {
                let t = self.advance().expect_invariant(
                    "FORCE keyword consumed after match in parse_set_column_masking_policy",
                );
                Some(t.span)
            } else {
                None
            }
        } else {
            None
        };

        Ok(AstAlterTableActionKind::SetColumnMaskingPolicy(Box::new(
            SetColumnMaskingPolicyAction {
                alter_span,
                column_span,
                column_name_span,
                set_span,
                masking_span,
                policy_span,
                policy_name_span,
                using_span,
                force_span,
            },
        )))
    }

    fn parse_unset_column_masking_policy(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        // UNSET
        let unset_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                column_name_span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected UNSET after column name".to_string(),
                },
            )
        })?;
        let unset_span = Some(unset_tok.span);

        // MASKING
        let masking_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                unset_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected MASKING after UNSET".to_string(),
                },
            )
        })?;
        let masking_span = Some(masking_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                masking_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after MASKING".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        Ok(AstAlterTableActionKind::UnsetColumnMaskingPolicy {
            alter_span,
            column_span,
            column_name_span,
            unset_span,
            masking_span,
            policy_span,
        })
    }

    fn parse_set_column_projection_policy(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        use crate::ast::SetColumnProjectionPolicyAction;

        // SET
        let set_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                column_name_span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected SET after column name".to_string(),
                },
            )
        })?;
        let set_span = Some(set_tok.span);

        // PROJECTION
        let projection_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                set_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected PROJECTION after SET".to_string(),
                },
            )
        })?;
        let projection_span = Some(projection_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                projection_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after PROJECTION".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        // Policy name
        let policy_name_span = self.parse_object_name_span()?;

        // Optional FORCE
        let force_span = if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("FORCE") {
                let t = self.advance().expect_invariant(
                    "FORCE keyword consumed after match in parse_set_column_projection_policy",
                );
                Some(t.span)
            } else {
                None
            }
        } else {
            None
        };

        Ok(AstAlterTableActionKind::SetColumnProjectionPolicy(
            Box::new(SetColumnProjectionPolicyAction {
                alter_span,
                column_span,
                column_name_span,
                set_span,
                projection_span,
                policy_span,
                policy_name_span,
                force_span,
            }),
        ))
    }

    fn parse_unset_column_projection_policy(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        // UNSET
        let unset_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                column_name_span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected UNSET after column name".to_string(),
                },
            )
        })?;
        let unset_span = Some(unset_tok.span);

        // PROJECTION
        let projection_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                unset_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected PROJECTION after UNSET".to_string(),
                },
            )
        })?;
        let projection_span = Some(projection_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                projection_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after PROJECTION".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        Ok(AstAlterTableActionKind::UnsetColumnProjectionPolicy {
            alter_span,
            column_span,
            column_name_span,
            unset_span,
            projection_span,
            policy_span,
        })
    }

    /// The columns listed at the current token, inside parentheses
    /// (`in_parens`) or not, where each ends where its definition does and
    /// the list before a constraint, or after one column where the dialect
    /// says so ([`crate::dialect::Dialect::adds_one_column`]).
    fn parse_column_definitions(
        &mut self,
        in_parens: bool,
    ) -> ParseResult<Vec<AstAlterTableColumnDef>> {
        let mut columns = Vec::new();

        loop {
            let col = self.parse_listed_column(in_parens)?;
            columns.push(col);

            if let Some(tok) = self.peek_non_trivia() {
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                    let ends = !in_parens
                        && (self.dialect.adds_one_column()
                            || self.table_constraint_end(self.idx + 1).is_some());
                    if ends {
                        break;
                    }
                    let next_is_action = if let Some(next) = self.peek_at(self.idx + 1) {
                        next.lexeme(self.source).eq_ignore_ascii_case("ADD")
                            || next.lexeme(self.source).eq_ignore_ascii_case("DROP")
                            || next.lexeme(self.source).eq_ignore_ascii_case("ALTER")
                            // MySQL's column redefinitions.
                            || next.lexeme(self.source).eq_ignore_ascii_case("MODIFY")
                            || next.lexeme(self.source).eq_ignore_ascii_case("CHANGE")
                            || next.lexeme(self.source).eq_ignore_ascii_case("RENAME")
                            || next.lexeme(self.source).eq_ignore_ascii_case("CLUSTER")
                            || next.lexeme(self.source).eq_ignore_ascii_case("SWAP")
                            || next.lexeme(self.source).eq_ignore_ascii_case("SET")
                            || next.lexeme(self.source).eq_ignore_ascii_case("UNSET")
                            || next.lexeme(self.source).eq_ignore_ascii_case("SUSPEND")
                            || next.lexeme(self.source).eq_ignore_ascii_case("RESUME")
                    } else {
                        false
                    };

                    if next_is_action {
                        break;
                    }

                    // Consume the comma
                    let _ = self.advance();

                    // Check if there's a valid column definition next (not EOF, semicolon, or action)
                    if let Some(next_tok) = self.peek_non_trivia() {
                        if matches!(
                            next_tok.kind,
                            TokenKind::Eof
                                | TokenKind::Punctuation(Punctuation::Semi | Punctuation::Comma)
                        ) {
                            // Trailing comma, EOF, or another comma - stop here
                            break;
                        }
                    } else {
                        // No more tokens - stop
                        break;
                    }
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        Ok(columns)
    }

    /// Case-insensitive lexeme check at a raw token index (trivia-safe:
    /// the token stream is significant-only).
    fn lexeme_at_is(&self, idx: usize, s: &str) -> bool {
        self.tokens
            .get(idx)
            .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case(s))
    }

    /// `[ENABLE | DISABLE | FORCE | NO FORCE] ROW LEVEL SECURITY` lookahead.
    fn is_row_level_security_at(&self) -> bool {
        let i = self.idx;
        let row_idx = if self.lexeme_at_is(i, "NO") {
            if !self.lexeme_at_is(i + 1, "FORCE") {
                return false;
            }
            i + 2
        } else if self.lexeme_at_is(i, "ENABLE")
            || self.lexeme_at_is(i, "DISABLE")
            || self.lexeme_at_is(i, "FORCE")
        {
            i + 1
        } else {
            return false;
        };
        self.lexeme_at_is(row_idx, "ROW")
            && self.lexeme_at_is(row_idx + 1, "LEVEL")
            && self.lexeme_at_is(row_idx + 2, "SECURITY")
    }

    /// Parse `[ENABLE | DISABLE | FORCE | NO FORCE] ROW LEVEL SECURITY`.
    /// Caller guards with [`Self::is_row_level_security_at`].
    fn parse_row_level_security_action(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let mode_tok = self.advance().ok_or_eof(
            self.current_span(),
            vec!["ENABLE|DISABLE|FORCE|NO".to_string()],
        )?;
        let start = mode_tok.span.start;
        let mode = if mode_tok.lexeme(self.source).eq_ignore_ascii_case("ENABLE") {
            AstRowLevelSecurityMode::Enable
        } else if mode_tok.lexeme(self.source).eq_ignore_ascii_case("DISABLE") {
            AstRowLevelSecurityMode::Disable
        } else if mode_tok.lexeme(self.source).eq_ignore_ascii_case("FORCE") {
            AstRowLevelSecurityMode::Force
        } else {
            // NO FORCE — consume FORCE.
            self.advance()
                .ok_or_eof(self.current_span(), vec!["FORCE".to_string()])?;
            AstRowLevelSecurityMode::NoForce
        };
        // ROW LEVEL SECURITY.
        self.advance()
            .ok_or_eof(self.current_span(), vec!["ROW".to_string()])?;
        self.advance()
            .ok_or_eof(self.current_span(), vec!["LEVEL".to_string()])?;
        let security_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["SECURITY".to_string()])?;
        let keyword_span = Span {
            start,
            end: security_tok.span.end,
        };
        Ok(AstAlterTableActionKind::RowLevelSecurity { mode, keyword_span })
    }

    /// The column at the current token, in a parenthesised list.
    pub(crate) fn parse_column_definition(&mut self) -> ParseResult<AstAlterTableColumnDef> {
        self.parse_listed_column(true)
    }

    /// The column at the current token. Inside parentheses, text after its
    /// definition is the column's unread text; elsewhere it is left to read,
    /// and is read as the column's first for the secrets it holds, once.
    fn parse_listed_column(&mut self, in_parens: bool) -> ParseResult<AstAlterTableColumnDef> {
        let first = self.idx;
        if in_parens {
            return self.parse_column_up_to(usize::MAX);
        }
        let end = self.added_item_end(first, self.tokens.len());
        if end <= first || end >= self.action_text_read_to {
            let errors = self.recovery_errors.len();
            let column = self.parse_column_up_to(usize::MAX)?;
            self.action_text_read_to = self.action_text_read_to.max(self.idx);
            if end <= first || self.idx <= end {
                return Ok(column);
            }
            self.recovery_errors.truncate(errors);
            self.idx = first;
        }
        self.parse_column_up_to(end)
    }

    /// The column at the current token, which ends by `limit`.
    fn parse_column_up_to(&mut self, limit: usize) -> ParseResult<AstAlterTableColumnDef> {
        let start_idx = self.idx;
        let name_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidSyntax {
                    message: "Expected column name".to_string(),
                },
            )
        })?;

        let name_span = Some(name_tok.span);

        // MSSQL typeless computed column: `name AS expr` — no data type. A
        // column that ends after its name is whole only where a template
        // writes some of that name, and so perhaps its type.
        let mut type_end = name_tok.span.end;
        let ends_after_name = self.idx >= limit
            || matches!(
                self.peek().map(|t| &t.kind),
                Some(TokenKind::Punctuation(
                    Punctuation::Semi | Punctuation::Comma | Punctuation::RParen
                ))
            );
        let computed = matches!(
            self.peek().map(|t| &t.kind),
            Some(TokenKind::Keyword(Keyword::As))
        );
        let type_span = if computed || ends_after_name {
            None
        } else {
            let type_start = self.current_span().start;
            let _data_type = self.parse_data_type_simple()?;

            // MySQL numeric-type modifiers belong to the type: UNSIGNED / ZEROFILL
            // / SIGNED (all lex as identifiers). Fold them into the type span,
            // mirroring CREATE TABLE which keeps them inside the type token run.
            while let Some(tok) = self.peek_non_trivia() {
                let is_num_modifier = matches!(tok.kind, TokenKind::Identifier { .. })
                    && (tok.lexeme(self.source).eq_ignore_ascii_case("UNSIGNED")
                        || tok.lexeme(self.source).eq_ignore_ascii_case("ZEROFILL")
                        || tok.lexeme(self.source).eq_ignore_ascii_case("SIGNED"));
                if is_num_modifier {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
            // The type ends at its last token, at the end of the input too.
            type_end = self
                .last_consumed_span()
                .map_or(type_start, |last| last.end.max(type_start));
            Some(Span {
                start: type_start,
                end: type_end,
            })
        };

        // Generated-column carve, mirroring CREATE TABLE's
        // build_create_table_item: GENERATED prefix, AS-expression,
        // storage keyword. Tokens stay inside full_span (the AddColumn
        // formatter re-emits full_span verbatim), so a conservative miss
        // here degrades to unset spans, never lost output.
        let mut generated_always_span: Option<Span> = None;
        let mut virtual_expr_span: Option<Span> = None;
        let mut storage_keyword_span: Option<Span> = None;

        // GENERATED ALWAYS | GENERATED BY DEFAULT prefix; fold the trailing
        // AS when followed by IDENTITY (identity column, not an expression).
        let gen_token_count = if self.lexeme_at_is(self.idx, "GENERATED") {
            if self.lexeme_at_is(self.idx + 1, "ALWAYS") {
                Some(2)
            } else if self.lexeme_at_is(self.idx + 1, "BY")
                && self.lexeme_at_is(self.idx + 2, "DEFAULT")
            {
                Some(3)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(n) = gen_token_count {
            let start = self.tokens[self.idx].span.start;
            let mut end = self.tokens[self.idx + n - 1].span.end;
            for _ in 0..n {
                let _ = self.advance();
            }
            let as_then_identity = matches!(
                self.peek().map(|t| &t.kind),
                Some(TokenKind::Keyword(Keyword::As))
            ) && self.lexeme_at_is(self.idx + 1, "IDENTITY");
            if as_then_identity {
                if let Some(as_tok) = self.advance() {
                    end = as_tok.span.end;
                }
            }
            generated_always_span = Some(Span { start, end });
        }

        // AS-expression: `AS ( expr )` or MSSQL unparenthesized `AS expr`.
        // Span includes the AS keyword.
        if matches!(
            self.peek().map(|t| &t.kind),
            Some(TokenKind::Keyword(Keyword::As))
        ) {
            if let Some(as_tok) = self.advance() {
                let start = as_tok.span.start;
                let mut end = as_tok.span.end;
                // T-SQL's period and ledger columns: `GENERATED ALWAYS AS
                // {ROW | TRANSACTION_ID | SEQUENCE_NUMBER} {START | END}`.
                let period = self.any_words_end(
                    self.idx,
                    &[
                        &["ROW", "START"],
                        &["ROW", "END"],
                        &["TRANSACTION_ID", "START"],
                        &["TRANSACTION_ID", "END"],
                        &["SEQUENCE_NUMBER", "START"],
                        &["SEQUENCE_NUMBER", "END"],
                    ],
                );
                if let Some(k) = period {
                    end = self.tokens[k - 1].span.end;
                    self.idx = k;
                } else if matches!(
                    self.peek().map(|t| &t.kind),
                    Some(TokenKind::Punctuation(Punctuation::LParen))
                ) {
                    if let Some(past) = self.parens_end(self.idx) {
                        end = self.tokens[past - 1].span.end;
                        self.idx = past;
                    }
                } else {
                    // Parentheses and `CASE … END` nest; outside them a
                    // statement's first word ends the expression.
                    let mut depth: i32 = 0;
                    while let Some(t2) = self.peek().filter(|_| self.idx < limit) {
                        if matches!(
                            t2.kind,
                            TokenKind::Eof | TokenKind::Punctuation(Punctuation::Semi)
                        ) {
                            break;
                        }
                        let is_lparen =
                            matches!(t2.kind, TokenKind::Punctuation(Punctuation::LParen))
                                || matches!(t2.kind, TokenKind::Keyword(Keyword::Case));
                        let is_rparen =
                            matches!(t2.kind, TokenKind::Punctuation(Punctuation::RParen))
                                || (depth > 0
                                    && matches!(t2.kind, TokenKind::Keyword(Keyword::End)));
                        let is_comma =
                            matches!(t2.kind, TokenKind::Punctuation(Punctuation::Comma));
                        if depth == 0 && (is_comma || is_rparen) {
                            break;
                        }
                        let lex = t2.lexeme(self.source);
                        if depth == 0
                            && (is_column_tail_clause_lexeme(lex)
                                || is_generated_storage_lexeme(lex))
                        {
                            break;
                        }
                        if depth == 0 && !is_lparen && self.starts_statement_after_action(t2) {
                            break;
                        }
                        if is_lparen {
                            depth += 1;
                        }
                        if is_rparen {
                            depth -= 1;
                        }
                        end = t2.span.end;
                        let _ = self.advance();
                    }
                }
                virtual_expr_span = Some(Span { start, end });
            }
        }

        // Storage keyword closing a generated expression.
        if virtual_expr_span.is_some() {
            if let Some(t2) = self.peek() {
                if is_generated_storage_lexeme(t2.lexeme(self.source)) {
                    storage_keyword_span = Some(t2.span);
                    let _ = self.advance();
                }
            }
        }

        // Consume the full column-attribute tail as raw tokens up to a
        // column-definition boundary. This covers NOT NULL / NULL / DEFAULT
        // expr / AUTO_INCREMENT / PRIMARY KEY / UNIQUE [KEY] / KEY / COMMENT
        // '...' / COLLATE ... / CHARACTER SET ... / CHECK (...) / REFERENCES
        // ... / Redshift ENCODE <codec> — every dialect's per-column tail,
        // uniformly. The AddColumn formatter re-emits `full_span` verbatim, so
        // growing the span byte-for-byte is correct and dialect-neutral.
        // Boundaries (not consumed): a depth-0 comma (next column / next ALTER
        // action), a depth-0 ')' (closing an `ADD (...)` list), a semicolon, or
        // EOF. Paren depth keeps DEFAULT (expr) / CHECK (...) / ENUM tails whole.
        // A comma inside the definition (`MAP<STRING, INT>`, `DEFAULT [1, 2]`)
        // is the column's own.
        let defined = self.named_column_end(start_idx);
        let mut depth: i32 = 0;
        let mut masking_policy = None;
        let mut masking_policy_using = Vec::new();
        let mut tags = Vec::new();
        while let Some(tok) = self.peek().filter(|_| self.idx < limit) {
            if depth == 0 && self.consume_references_clause().is_some() {
                continue;
            }
            // The names of the clauses read past below.
            if depth == 0 && masking_policy.is_none() {
                if let Some(clause) = self.masking_policy_at(self.idx) {
                    masking_policy = Some(clause.policy);
                    masking_policy_using = clause.columns;
                }
            }
            if depth == 0 && tags.is_empty() {
                if let Some((_, read)) = self
                    .any_words_end(self.idx, &[&["WITH", "TAG"], &["TAG"]])
                    .and_then(|open| {
                        self.parenthesised_tag_list_at(open, TagListShape::Assignments)
                    })
                {
                    self.record_tag_list_secrets(&read);
                    tags = read;
                }
            }
            match tok.kind {
                TokenKind::Eof | TokenKind::Punctuation(Punctuation::Semi) => break,
                TokenKind::Punctuation(Punctuation::Comma) if depth == 0 && self.idx >= defined => {
                    break
                }
                TokenKind::Punctuation(Punctuation::RParen) if depth == 0 => break,
                // `CASE … END` nests as parentheses do.
                TokenKind::Punctuation(Punctuation::LParen) | TokenKind::Keyword(Keyword::Case) => {
                    depth += 1;
                    let _ = self.advance();
                }
                TokenKind::Keyword(Keyword::End) if depth > 0 => {
                    depth -= 1;
                    let _ = self.advance();
                }
                _ if depth == 0 && self.starts_statement_after_action(tok) => break,
                TokenKind::Punctuation(Punctuation::RParen) => {
                    depth -= 1;
                    let _ = self.advance();
                }
                _ => {
                    let _ = self.advance();
                }
            }
        }

        self.idx = self.idx.min(limit);
        let mut definition = self.column_as_created(start_idx, self.idx);
        let read = self.added_item_end(start_idx, self.idx);
        if let Some(definition) = &mut definition {
            definition.unread = if ends_after_name && self.template_word_end(start_idx).is_none() {
                self.tokens_span(start_idx, self.idx)
                    .map(|span| crate::ast::UnreadText { span })
            } else {
                self.unread_item_rest(start_idx, read, self.idx)
            };
        }
        let definition = definition.map(Box::new);
        // The column ends at the last token it took, at the end of the input
        // too.
        let end = self
            .last_consumed_span()
            .map_or(type_end, |last| last.end.max(type_end));

        Ok(AstAlterTableColumnDef {
            node_id: self.id_gen.next(),
            full_span: Span {
                start: name_tok.span.start,
                end,
            },
            name_span,
            type_span,
            generated_always_span,
            virtual_expr_span,
            storage_keyword_span,
            masking_policy,
            masking_policy_using,
            tags,
            definition,
            placement: self.column_placement_in(start_idx + 1, self.idx),
        })
    }

    fn parse_data_type_simple(&mut self) -> ParseResult<AstDataType> {
        let type_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidSyntax {
                    message: "Expected data type".to_string(),
                },
            )
        })?;

        let name_span = type_tok.span;

        if let Some(past) = self.parens_end(self.idx) {
            self.idx = past;
        }

        // Return simple type (precision/scale parsing would go here if needed)
        Ok(AstDataType::Simple { name_span })
    }

    //
    // Table-Level Policy Parsers (Priority 3)
    //

    fn parse_set_aggregation_policy(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let _action_start = self.current_span().start;

        // SET
        let set_tok = self.advance().expect_invariant(
            "SET keyword consumed after caller match in parse_set_aggregation_policy",
        );
        let set_span = Some(set_tok.span);

        // AGGREGATION
        let aggregation_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                set_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected AGGREGATION after SET".to_string(),
                },
            )
        })?;
        let aggregation_span = Some(aggregation_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                aggregation_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after AGGREGATION".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        // <policy_name>
        let policy_name_span = self.parse_object_name_span()?;

        // Optional ENTITY KEY ( col1, col2, ... )
        let mut entity_key_span = None;
        let mut entity_key_columns = Vec::new();

        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("ENTITY") {
                let entity_tok = self
                    .advance()
                    .expect_invariant("ENTITY keyword consumed after match");

                // KEY
                let key_tok = self.advance().ok_or_else(|| {
                    ParseError::new(
                        entity_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected KEY after ENTITY".to_string(),
                        },
                    )
                })?;

                // (
                let lparen_tok = self.advance().ok_or_else(|| {
                    ParseError::new(
                        key_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected opening parenthesis after ENTITY KEY".to_string(),
                        },
                    )
                })?;

                if !matches!(lparen_tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                    return Err(ParseError::new(
                        lparen_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected opening parenthesis after ENTITY KEY".to_string(),
                        },
                    ));
                }

                // Parse column list
                loop {
                    let col_tok = self.advance().ok_or_else(|| {
                        ParseError::new(
                            key_tok.span,
                            ParseErrorKind::InvalidSyntax {
                                message: "Expected column name in ENTITY KEY clause".to_string(),
                            },
                        )
                    })?;
                    entity_key_columns.push(col_tok.span);

                    // Check for comma or closing paren
                    if let Some(next_tok) = self.peek_non_trivia() {
                        if matches!(next_tok.kind, TokenKind::Punctuation(Punctuation::Comma)) {
                            let _ = self.advance();
                            continue;
                        } else if matches!(
                            next_tok.kind,
                            TokenKind::Punctuation(Punctuation::RParen)
                        ) {
                            entity_key_span = Some(Span {
                                start: entity_tok.span.start,
                                end: next_tok.span.end,
                            });
                            let _ = self.advance();
                            break;
                        }
                    }

                    return Err(ParseError::new(
                        col_tok.span,
                        ParseErrorKind::InvalidSyntax {
                            message: "Expected comma or closing parenthesis in ENTITY KEY clause"
                                .to_string(),
                        },
                    ));
                }
            }
        }

        // Optional FORCE
        let mut force_span = None;
        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("FORCE") {
                let force_tok = self.advance().expect_invariant(
                    "FORCE keyword consumed after match in parse_set_aggregation_policy",
                );
                force_span = Some(force_tok.span);
            }
        }

        Ok(AstAlterTableActionKind::SetAggregationPolicy {
            set_span,
            aggregation_span,
            policy_span,
            policy_name_span,
            entity_key_span,
            entity_key_columns,
            force_span,
        })
    }

    fn parse_unset_aggregation_policy(&mut self) -> ParseResult<AstAlterTableActionKind> {
        // UNSET
        let unset_tok = self.advance().expect_invariant(
            "UNSET keyword consumed after caller match in parse_unset_aggregation_policy",
        );
        let unset_span = Some(unset_tok.span);

        // AGGREGATION
        let aggregation_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                unset_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected AGGREGATION after UNSET".to_string(),
                },
            )
        })?;
        let aggregation_span = Some(aggregation_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                aggregation_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after AGGREGATION".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        Ok(AstAlterTableActionKind::UnsetAggregationPolicy {
            unset_span,
            aggregation_span,
            policy_span,
        })
    }

    fn parse_set_join_policy(&mut self) -> ParseResult<AstAlterTableActionKind> {
        let _action_start = self.current_span().start;

        // SET
        let set_tok = self
            .advance()
            .expect_invariant("SET keyword consumed after caller match in parse_set_join_policy");
        let set_span = Some(set_tok.span);

        // JOIN
        let join_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                set_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected JOIN after SET".to_string(),
                },
            )
        })?;
        let join_span = Some(join_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                join_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after JOIN".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        // <policy_name>
        let policy_name_span = self.parse_object_name_span()?;

        // Optional FORCE
        let mut force_span = None;
        if let Some(tok) = self.peek_non_trivia() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("FORCE") {
                let force_tok = self.advance().expect_invariant(
                    "FORCE keyword consumed after match in parse_set_join_policy",
                );
                force_span = Some(force_tok.span);
            }
        }

        Ok(AstAlterTableActionKind::SetJoinPolicy {
            set_span,
            join_span,
            policy_span,
            policy_name_span,
            force_span,
        })
    }

    fn parse_unset_join_policy(&mut self) -> ParseResult<AstAlterTableActionKind> {
        // UNSET
        let unset_tok = self.advance().expect_invariant(
            "UNSET keyword consumed after caller match in parse_unset_join_policy",
        );
        let unset_span = Some(unset_tok.span);

        // JOIN
        let join_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                unset_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected JOIN after UNSET".to_string(),
                },
            )
        })?;
        let join_span = Some(join_tok.span);

        // POLICY
        let policy_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                join_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected POLICY after JOIN".to_string(),
                },
            )
        })?;
        let policy_span = Some(policy_tok.span);

        Ok(AstAlterTableActionKind::UnsetJoinPolicy {
            unset_span,
            join_span,
            policy_span,
        })
    }

    /// Parse `ADD DATA METRIC FUNCTION <name> [ON (<cols>)]` (cursor at DATA).
    fn parse_add_data_metric_function(
        &mut self,
        add_span: Option<Span>,
    ) -> ParseResult<AstAlterTableActionKind> {
        let (data_span, metric_span, function_span, function_name_span, on_span, columns_span) =
            self.parse_data_metric_function_attachment()?;
        Ok(AstAlterTableActionKind::AddDataMetricFunction {
            add_span,
            data_span,
            metric_span,
            function_span,
            function_name_span,
            on_span,
            columns_span,
        })
    }

    /// Parse `DROP DATA METRIC FUNCTION <name> [ON (<cols>)]` (cursor at DATA).
    fn parse_drop_data_metric_function(
        &mut self,
        drop_span: Option<Span>,
    ) -> ParseResult<AstAlterTableActionKind> {
        let (data_span, metric_span, function_span, function_name_span, on_span, columns_span) =
            self.parse_data_metric_function_attachment()?;
        Ok(AstAlterTableActionKind::DropDataMetricFunction {
            drop_span,
            data_span,
            metric_span,
            function_span,
            function_name_span,
            on_span,
            columns_span,
        })
    }

    /// Shared body for ADD / DROP DATA METRIC FUNCTION: consumes
    /// `DATA METRIC FUNCTION <name> [ON <cols>]` and returns the spans.
    #[allow(clippy::type_complexity)] // tuple mirrors the AST action fields 1:1
    fn parse_data_metric_function_attachment(
        &mut self,
    ) -> ParseResult<(
        Option<Span>,
        Option<Span>,
        Option<Span>,
        Span,
        Option<Span>,
        Span,
    )> {
        let data_tok = self.advance().expect_invariant("DATA consumed after peek");
        let metric_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                data_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected METRIC after DATA".to_string(),
                },
            )
        })?;
        let function_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                metric_tok.span,
                ParseErrorKind::InvalidSyntax {
                    message: "Expected FUNCTION after METRIC".to_string(),
                },
            )
        })?;
        let function_name_span = self.parse_qualified_name_span()?;

        let mut on_span = None;
        let mut columns_span = function_name_span;
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::On))
                || tok.lexeme(self.source).eq_ignore_ascii_case("ON")
            {
                let on_tok = self.advance().expect_invariant("ON consumed after peek");
                on_span = Some(on_tok.span);
                let cols_start = self.current_span().start;
                let cols_end = self.consume_until_comma_or_end()?;
                columns_span = Span {
                    start: cols_start,
                    end: cols_end,
                };
            }
        }

        Ok((
            Some(data_tok.span),
            Some(metric_tok.span),
            Some(function_tok.span),
            function_name_span,
            on_span,
            columns_span,
        ))
    }

    // ========================================================================
    // BigQuery ALTER COLUMN sub-action helpers
    // ========================================================================

    /// Parse ALTER COLUMN <col> SET { OPTIONS(...) | DATA TYPE <type> | DEFAULT <expr> }
    fn parse_bq_alter_column_set(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        let set_at = self.idx;
        let set_tok = self.advance().expect_invariant("SET keyword consumed");
        let set_span = Some(set_tok.span);

        if let Some(tok) = self.peek_non_trivia() {
            // ALTER COLUMN <col> SET OPTIONS (...)
            if tok.lexeme(self.source).eq_ignore_ascii_case("OPTIONS") {
                let options_tok = self.advance().expect_invariant("OPTIONS consumed");
                let options_span = Some(options_tok.span);
                self.record_option_list_secrets(self.idx);
                let list_end = self.parens_end(self.idx).unwrap_or(self.idx);
                return Ok(AstAlterTableActionKind::AlterColumnSetOptions {
                    alter_span,
                    column_span,
                    column_name_span,
                    set_span,
                    options_span,
                    options_list_span: self.consume_action_text(list_end)?,
                });
            }
            // ALTER COLUMN <col> SET DATA TYPE <type>
            if tok.lexeme(self.source).eq_ignore_ascii_case("DATA") {
                let data_tok = self.advance().expect_invariant("DATA consumed");
                let data_span_val = Some(data_tok.span);
                // Expect TYPE keyword
                let type_span_val = if let Some(t) = self.peek_non_trivia() {
                    if matches!(t.kind, TokenKind::Keyword(Keyword::Type)) {
                        let tt = self.advance().expect_invariant("TYPE consumed");
                        Some(tt.span)
                    } else {
                        None
                    }
                } else {
                    None
                };
                // Consume the data type expression (may be complex: STRUCT<...>, ARRAY<...>)
                let dt_start = self.current_span().start;
                let mut end = self.consume_until_comma_or_end()?;
                if let Some(read) = self.redefined_column_end(set_at) {
                    self.leave_at_action_end(read)?;
                    end = self.last_consumed_span().map_or(end, |last| last.end);
                }
                return Ok(AstAlterTableActionKind::AlterColumnSetDataType {
                    alter_span,
                    column_span,
                    column_name_span,
                    set_span,
                    data_span: data_span_val,
                    type_span: type_span_val,
                    data_type_span: Span {
                        start: dt_start,
                        end,
                    },
                });
            }
            // ALTER COLUMN <col> SET [WRITE] DEFAULT <expr>
            if let Some(default_span) = self.take_default_words() {
                let default_span = Some(default_span);
                let expr_end = self.expr_end(self.idx).unwrap_or(self.idx);
                let expr_span = self.consume_action_text(expr_end)?;
                let expr = self.expr_written_at(expr_span).map(Box::new);
                // A column's default is a value written into it.
                if let Some(value) = expr.as_deref() {
                    self.record_written_literal(column_name_span, value);
                }
                return Ok(AstAlterTableActionKind::AlterColumnSetDefault {
                    alter_span,
                    column_span,
                    column_name_span,
                    set_span,
                    default_span,
                    expr_span,
                    expr,
                });
            }
        }

        // Any other `SET` operation: the column's type, where it sets one,
        // and `SET NOT NULL`.
        let op_start = set_tok.span.start;
        let altered_type = self.altered_type_at(set_at);
        let nullability = match self.words_end(set_at, &["SET", "NOT", "NULL"]) {
            Some(_) => AstAlteredNullability::NotNullSet,
            None => AstAlteredNullability::Kept,
        };
        let end = match self.column_operation_end(set_at) {
            Some(past) => self.consume_action_text(past)?.end,
            None => self.consume_until_comma_or_end()?,
        };
        Ok(AstAlterTableActionKind::AlterColumn {
            alter_span,
            column_span,
            column_name_span,
            operation_span: Span {
                start: op_start,
                end,
            },
            nullability,
            altered_type,
            default_span: None,
            placement: self.column_placement_in(set_at, self.idx),
        })
    }

    /// Takes `[WRITE] DEFAULT` at the cursor and gives its span; `None`,
    /// taking nothing, where it is not written there.
    fn take_default_words(&mut self) -> Option<Span> {
        let first = self.idx;
        let past = self.any_words_end(first, DEFAULT_WORDS)?;
        self.idx = past;
        self.tokens_span(first, past)
    }

    /// Parse ALTER COLUMN <col> DROP { NOT NULL | [WRITE] DEFAULT }
    fn parse_bq_alter_column_drop(
        &mut self,
        alter_span: Option<Span>,
        column_span: Option<Span>,
        column_name_span: Span,
    ) -> ParseResult<AstAlterTableActionKind> {
        let drop_at = self.idx;
        let drop_tok = self.advance().expect_invariant("DROP keyword consumed");
        let drop_span = Some(drop_tok.span);

        if let Some(tok) = self.peek_non_trivia() {
            // ALTER COLUMN <col> DROP NOT NULL (T-SQL's `DROP NOT FOR
            // REPLICATION` is read by the fallback below)
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Not))
                && self.peek_at(self.idx + 1).is_some_and(|t| {
                    matches!(t.kind, TokenKind::Literal(crate::lexer::LiteralKind::Null))
                })
            {
                let not_tok = self.advance().expect_invariant("NOT consumed");
                let not_span = Some(not_tok.span);
                // NULL is Literal(Null), not a keyword
                let null_span = if let Some(n) = self.peek_non_trivia() {
                    if matches!(n.kind, TokenKind::Literal(crate::lexer::LiteralKind::Null)) {
                        let nt = self.advance().expect_invariant("NULL consumed");
                        Some(nt.span)
                    } else {
                        None
                    }
                } else {
                    None
                };
                return Ok(AstAlterTableActionKind::AlterColumnDropNotNull {
                    alter_span,
                    column_span,
                    column_name_span,
                    drop_span,
                    not_span,
                    null_span,
                });
            }
            // ALTER COLUMN <col> DROP [WRITE] DEFAULT
            if let Some(default_span) = self.take_default_words() {
                let default_span = Some(default_span);
                return Ok(AstAlterTableActionKind::AlterColumnDropDefault {
                    alter_span,
                    column_span,
                    column_name_span,
                    drop_span,
                    default_span,
                });
            }
        }

        // Fallback: generic AlterColumn for unrecognized DROP sub-actions
        let op_start = drop_tok.span.start;
        let end = match self.column_operation_end(drop_at) {
            Some(past) => self.consume_action_text(past)?.end,
            None => self.consume_until_comma_or_end()?,
        };
        Ok(AstAlterTableActionKind::AlterColumn {
            alter_span,
            column_span,
            column_name_span,
            operation_span: Span {
                start: op_start,
                end,
            },
            nullability: AstAlteredNullability::Kept,
            altered_type: AstAlteredType::Kept,
            default_span: None,
            placement: self.column_placement_in(drop_at, self.idx),
        })
    }

    /// Whether `tok`, outside parentheses after an action, starts the next
    /// statement: only where statements need no terminator.
    fn starts_statement_after_action(&self, tok: &crate::lexer::Token) -> bool {
        self.ends_unterminated_at(tok, crate::parser::core::StatementContext::ActionTail)
    }

    /// The columns a `DROP COLUMN` names, its `[IF EXISTS]` past, at `at`: a
    /// parenthesised list, or a name and the names after it in a comma list
    /// (the index past the last, where there is more than one). The list
    /// ends before another action. Empty where no name is written first.
    fn dropped_columns_at(&self, at: usize) -> (Vec<Span>, Option<usize>) {
        let is_comma = |i: usize| {
            self.tokens
                .get(i)
                .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::Comma)))
        };
        let ends_action = |i: usize| {
            self.tokens.get(i).is_none_or(|t| {
                matches!(
                    t.kind,
                    TokenKind::Eof
                        | TokenKind::Punctuation(Punctuation::Semi)
                        | TokenKind::Punctuation(Punctuation::Comma)
                ) || self.starts_statement_after_action(t)
            })
        };
        if self
            .tokens
            .get(at)
            .is_some_and(|t| matches!(t.kind, TokenKind::Punctuation(Punctuation::LParen)))
        {
            let names = self.object_ref_list_at(at);
            return (names.into_iter().map(|name| name.span).collect(), None);
        }
        let Some((mut end, first)) = self.name_span_at(at, NamePosition::Object) else {
            return (Vec::new(), None);
        };
        let mut columns = vec![first];
        while is_comma(end) {
            let Some((next, name)) = self.name_span_at(end + 1, NamePosition::Object) else {
                break;
            };
            // A word after the name is no part of the action, unless the
            // name leads another or the word is a one-column drop's.
            let one_column = self
                .any_words_end(next, &[&["CASCADE"], &["RESTRICT"]])
                .is_some();
            let alone = ends_action(next)
                || (self.is_word_at(next) && !one_column && !self.leads_another_action(end + 1));
            if !alone {
                break;
            }
            columns.push(name);
            end = next;
        }
        let list_end = (columns.len() > 1).then_some(end);
        (columns, list_end)
    }

    /// Whether the word at `i`, where another follows it, may lead an
    /// action after a comma, or an item of T-SQL's `DROP` list.
    fn leads_another_action(&self, i: usize) -> bool {
        const LEADS: &[&str] = &[
            "ATTACH",
            "CHECK",
            "COLUMN",
            "CONSTRAINT",
            "DEFAULT",
            "DETACH",
            "DISABLE",
            "ENABLE",
            "FORCE",
            "MASKING",
            "NO",
            "NOCHECK",
            "OWNER",
            "PERIOD",
            "REBUILD",
            "REPLACE",
            "SWITCH",
            "WITH",
        ];
        self.action_word_at(i)
            || self.named_table_action_at(i).is_some()
            || LEADS.iter().any(|word| self.word_at(i, word))
    }

    /// The index past T-SQL's `PARTITION value` at `k`.
    fn tsql_partition_end(&self, k: usize) -> Option<usize> {
        self.words_end(k, &["PARTITION"])
            .and_then(|p| self.option_value_end(p))
            .map(|v| self.parens_end(v).unwrap_or(v))
    }

    /// The index where the target of T-SQL's `SWITCH [PARTITION value] TO
    /// target` at `i` starts.
    fn tsql_switch_target_at(&self, i: usize) -> Option<usize> {
        let k = self.words_end(i, &["SWITCH"])?;
        let k = self.tsql_partition_end(k).unwrap_or(k);
        self.words_end(k, &["TO"])
    }

    /// `[SET] OWNER TO principal` at the cursor, consumed to the action's
    /// end. `None`, consuming nothing, where it is not written.
    fn take_owner_to(&mut self) -> ParseResult<Option<AstAlterTableActionKind>> {
        let Some((name_end, owner)) = self.owner_to_at(self.idx) else {
            return Ok(None);
        };
        self.idx = name_end;
        self.consume_action_text(name_end)?;
        Ok(Some(AstAlterTableActionKind::OwnerTo { owner }))
    }

    /// The index past the bound PostgreSQL's `ATTACH PARTITION name` takes
    /// at `i`.
    fn partition_bound_end(&self, i: usize) -> Option<usize> {
        if let Some(k) = self.words_end(i, &["DEFAULT"]) {
            return Some(k);
        }
        let k = self.words_end(i, &["FOR", "VALUES"])?;
        if let Some(values) = self.any_words_end(k, &[&["IN"], &["WITH"]]) {
            return self.parens_end(values);
        }
        let to = self.parens_end(self.words_end(k, &["FROM"])?)?;
        self.parens_end(self.words_end(to, &["TO"])?)
    }

    /// `[SET] OWNER TO principal`, PG's `ATTACH PARTITION name …` and
    /// `DETACH PARTITION name …` at the cursor, consumed. `None`, consuming
    /// nothing, where the action is none of them or no name is written where
    /// they take one.
    fn try_parse_owner_or_partition_action(
        &mut self,
    ) -> ParseResult<Option<AstAlterTableActionKind>> {
        if let Some(owner) = self.take_owner_to()? {
            return Ok(Some(owner));
        }
        let attach = self.words_end(self.idx, &["ATTACH", "PARTITION"]);
        let Some(after) = attach.or_else(|| self.words_end(self.idx, &["DETACH", "PARTITION"]))
        else {
            return Ok(None);
        };
        let Some((name_end, partition)) = self.object_ref_at(after, self.id_gen.next()) else {
            return Ok(None);
        };
        self.idx = name_end;
        let written = if attach.is_some() {
            self.partition_bound_end(name_end)
        } else {
            self.any_words_end(name_end, &[&["CONCURRENTLY"], &["FINALIZE"]])
        };
        let rest = self.consume_action_text(written.unwrap_or(name_end))?;
        Ok(Some(if attach.is_some() {
            AstAlterTableActionKind::AttachPartition {
                partition,
                bound: rest,
            }
        } else {
            AstAlterTableActionKind::DetachPartition {
                partition,
                mode: (rest.end > rest.start).then_some(rest),
            }
        }))
    }

    /// Under T-SQL's `ALTER TABLE` grammar, the index past the action at `i`
    /// that starts with a word no other action does:
    /// `{CHECK | NOCHECK} CONSTRAINT {ALL | name [, name]*}`,
    /// `{ENABLE | DISABLE} {TRIGGER {ALL | name [, name]*} | CHANGE_TRACKING
    /// [WITH (…)] | FILETABLE_NAMESPACE}`, `SWITCH [PARTITION value] TO name
    /// [PARTITION value] [WITH (…)]` and `REBUILD [PARTITION = {ALL | value}]
    /// [WITH (…)]`.
    fn tsql_table_action_end(&self, i: usize) -> Option<usize> {
        let names_or_all = |k: usize| {
            self.words_end(k, &["ALL"])
                .or_else(|| self.comma_list_end(k, |j| self.object_name_end(j)))
        };
        let with_parens = |k: usize| {
            self.words_end(k, &["WITH"])
                .and_then(|w| self.parens_end(w))
                .unwrap_or(k)
        };
        let partition = |k: usize| self.tsql_partition_end(k);
        if let Some(k) =
            self.any_words_end(i, &[&["CHECK", "CONSTRAINT"], &["NOCHECK", "CONSTRAINT"]])
        {
            return names_or_all(k);
        }
        if let Some(k) = self.any_words_end(i, &[&["ENABLE"], &["DISABLE"]]) {
            if let Some(t) = self.words_end(k, &["TRIGGER"]) {
                return names_or_all(t);
            }
            if let Some(c) = self.words_end(k, &["CHANGE_TRACKING"]) {
                return Some(with_parens(c));
            }
            return self.words_end(k, &["FILETABLE_NAMESPACE"]);
        }
        if let Some(k) = self.tsql_switch_target_at(i) {
            let k = self.object_name_end(k)?;
            let k = partition(k).unwrap_or(k);
            return Some(with_parens(k));
        }
        if let Some(k) = self.words_end(i, &["REBUILD"]) {
            let k = self
                .words_end(k, &["PARTITION"])
                .and_then(|p| self.eq_value_end(p))
                .unwrap_or(k);
            return Some(with_parens(k));
        }
        None
    }

    /// The index past a foreign key's `REFERENCES name [(…)]` at `i` and the
    /// referential actions after it: `ON {DELETE | UPDATE} {NO ACTION |
    /// CASCADE | SET NULL [(…)] | SET DEFAULT [(…)] | RESTRICT}`, each event
    /// at most once, then `NOT FOR REPLICATION`.
    fn references_clause_end(&self, i: usize) -> Option<usize> {
        self.read_references_clause(i).map(|tail| tail.end)
    }

    /// [`Self::references_clause_end`], and what the clause says.
    fn read_references_clause(&self, i: usize) -> Option<ForeignKeyTail> {
        let table_at = self.words_end(i, &["REFERENCES"])?;
        let named = self.object_name_end(table_at)?;
        let mut tail = ForeignKeyTail {
            table_at,
            ..ForeignKeyTail::default()
        };
        let mut k = match self.parens_end(named) {
            Some(past) => {
                tail.columns = self.constraint_columns_at(named, past).columns;
                past
            }
            None => named,
        };
        let (mut delete, mut update) = (true, true);
        loop {
            let event = if delete {
                self.words_end(k, &["ON", "DELETE"])
                    .and_then(|at| self.referential_action_at(at))
                    .map(|read| (true, read))
            } else {
                None
            };
            let event = event.or_else(|| {
                update
                    .then(|| self.words_end(k, &["ON", "UPDATE"]))
                    .flatten()
                    .and_then(|at| self.referential_action_at(at))
                    .map(|read| (false, read))
            });
            let Some((deletes, (end, action))) = event else {
                break;
            };
            if deletes {
                tail.on_delete = Some(action);
                delete = false;
            } else {
                tail.on_update = Some(action);
                update = false;
            }
            k = end;
        }
        tail.end = match self.words_end(k, &["NOT", "FOR", "REPLICATION"]) {
            Some(end) => {
                tail.state.not_for_replication = true;
                end
            }
            None => k,
        };
        Some(tail)
    }

    /// Consumes a foreign key's `REFERENCES …` clause at the cursor
    /// ([`Self::references_clause_end`]), returning the end of its last
    /// token; `None`, consuming nothing, where none is written there.
    fn consume_references_clause(&mut self) -> Option<u32> {
        let end = self.references_clause_end(self.idx)?;
        Some(
            self.record_unparsed_secrets_of(|p| p.consume_statement_text_before(end))
                .end,
        )
    }

    /// Consumes the text up to a comma outside parentheses or the
    /// statement's end, and returns the end of its last token. Text gone
    /// over before ([`ActionText`]) is not gone over again.
    fn consume_until_comma_or_end(&mut self) -> ParseResult<u32> {
        let from = self.idx;
        let mut end = self.current_span().start;
        let mut depth = 0;
        // Where statements need no terminator, the text ends at the next.
        let remembered = !self.dialect.uses_optional_statement_terminators();
        let mut outside = Vec::new();
        let mut joined = false;

        while let Some(tok) = self.peek() {
            if matches!(
                tok.kind,
                TokenKind::Eof | TokenKind::Punctuation(Punctuation::Semi)
            ) {
                break;
            }
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::Comma)) && depth == 0 {
                break;
            }
            if depth == 0 && remembered {
                if let Some((stop, text_end)) = self.action_text.end_from(self.idx, self.tokens) {
                    (self.idx, end, joined) = (stop, text_end, true);
                    break;
                }
                outside.push(self.idx);
            }
            if depth == 0 {
                if let Some(clause_end) = self.consume_references_clause() {
                    end = clause_end;
                    continue;
                }
            }
            // `CASE … END` nests as parentheses do.
            let opens = matches!(
                tok.kind,
                TokenKind::Punctuation(Punctuation::LParen) | TokenKind::Keyword(Keyword::Case)
            );
            if depth == 0 && !opens && self.starts_statement_after_action(tok) {
                break;
            }
            if opens {
                depth += 1;
            }
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen))
                || (depth > 0 && matches!(tok.kind, TokenKind::Keyword(Keyword::End)))
            {
                depth -= 1;
            }
            end = tok.span.end;
            let _ = self.advance();
        }

        if remembered && !joined {
            self.action_text = ActionText {
                outside,
                stop: self.idx,
                end,
                tokens: self.tokens.len(),
            };
        }
        // The text is not read: its secrets are recorded as unparsed text's are.
        self.record_unparsed_secrets(from, self.idx);
        Ok(end)
    }

    fn peek_at(&self, idx: usize) -> Option<&'a crate::lexer::Token> {
        if idx < self.tokens.len() {
            Some(&self.tokens[idx])
        } else {
            None
        }
    }
}
