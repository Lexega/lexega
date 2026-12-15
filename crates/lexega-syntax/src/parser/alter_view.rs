// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

// ============================================================================
// ALTER VIEW / ALTER MATERIALIZED VIEW parser
// ============================================================================
//
// Cross-dialect support (permissive parser — accepts all dialects):
//
// BigQuery:
//   ALTER VIEW [IF EXISTS] name SET OPTIONS (...)
//   ALTER VIEW [IF EXISTS] name ALTER COLUMN [IF EXISTS] col SET OPTIONS (...)
//   ALTER MATERIALIZED VIEW [IF EXISTS] name SET OPTIONS (...)
//
// Snowflake:
//   ALTER VIEW [IF EXISTS] name RENAME TO new_name
//   ALTER VIEW [IF EXISTS] name SET SECURE / UNSET SECURE
//   ALTER VIEW [IF EXISTS] name SET COMMENT = '...' / UNSET COMMENT
//   ALTER VIEW [IF EXISTS] name SET CHANGE_TRACKING = TRUE|FALSE
//   ALTER VIEW [IF EXISTS] name SET/UNSET TAG ...
//   ALTER VIEW [IF EXISTS] name ADD/DROP ROW ACCESS POLICY ...
//   ALTER VIEW [IF EXISTS] name SET/UNSET AGGREGATION POLICY ...
//   ALTER VIEW [IF EXISTS] name SET/UNSET JOIN POLICY ...
//   ALTER VIEW [IF EXISTS] name { ALTER | MODIFY } [COLUMN] col ...
//   ALTER VIEW [IF EXISTS] name ADD [COLUMN] col type ...
//   ALTER VIEW name { SET|UNSET } DATA_METRIC_SCHEDULE / { ADD|DROP } DATA METRIC FUNCTION
//
// PostgreSQL:
//   ALTER VIEW [IF EXISTS] name RENAME TO new_name
//   ALTER VIEW [IF EXISTS] name RENAME [COLUMN] col TO new_col
//   ALTER VIEW [IF EXISTS] name SET (option = value, ...)
//   ALTER VIEW [IF EXISTS] name OWNER TO new_owner
//   ALTER VIEW [IF EXISTS] name ALTER COLUMN col SET DEFAULT expr
//   ALTER VIEW [IF EXISTS] name SET SCHEMA new_schema
//
// Token gotchas (verified via --debug-tokens):
//   - MATERIALIZED is Identifier, NOT Keyword
//   - OPTIONS is Identifier, NOT Keyword
//   - CHANGE_TRACKING, DATA_METRIC_SCHEDULE are single Identifier tokens
//   - AGGREGATION, PROJECTION are Identifier tokens
//   - Two ALTER keywords in ALTER VIEW ... ALTER COLUMN ...
//   - Two IF EXISTS positions possible

use crate::ast::types::{
    AstAlterMaterializedView, AstAlterMaterializedViewAction, AstAlterMaterializedViewActionKind,
    AstAlterView, AstAlterViewAction, AstAlterViewActionKind, AstColumnPolicyUnset,
};
use crate::ast::{AstStmt, AstTagRef};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Punctuation, Span, TokenKind};
use crate::parser::core::Parser;
use crate::parser::create_table::PolicyClause;
use crate::parser::principal::{next_non_trivia_idx, LiteralSpelling};
use crate::parser::set_operations::try_take_query;
use crate::parser::tag::TagListShape;

/// An `AlterColumn` action whose column and policies are not read: the
/// action without a column, or one the parser keeps as a span.
fn alter_column_unread(action_span: Span) -> AstAlterViewActionKind {
    AstAlterViewActionKind::AlterColumn {
        action_span,
        column: None,
        masking_policy: None,
        masking_policy_using: Vec::new(),
        projection_policy: None,
        tags: Vec::new(),
        policy_unset: None,
    }
}

/// The `ALTER MATERIALIZED VIEW` action an `ALTER VIEW` action reads as: the
/// actions a materialized view has keep their shape, every other action is
/// kept as written.
fn materialized_action_of(action: AstAlterViewAction) -> AstAlterMaterializedViewAction {
    use AstAlterMaterializedViewActionKind as M;
    use AstAlterViewActionKind as V;
    let span = action.span;
    let kind = match action.kind {
        V::AddRowAccessPolicy {
            action_span,
            policy,
            columns,
        } => M::AddRowAccessPolicy {
            action_span,
            policy,
            columns,
        },
        V::DropRowAccessPolicy {
            action_span,
            policy,
        } => M::DropRowAccessPolicy {
            action_span,
            policy,
        },
        V::DropAllRowAccessPolicies { action_span } => M::DropAllRowAccessPolicies { action_span },
        V::RenameColumn {
            action_span,
            old_name_span,
            new_name_span,
        } => M::RenameColumn {
            action_span,
            old_name_span,
            new_name_span,
        },
        V::AlterColumn {
            action_span,
            column,
            masking_policy,
            masking_policy_using: _,
            projection_policy,
            tags: _,
            policy_unset,
        } => M::AlterColumn {
            action_span,
            column,
            masking_policy,
            projection_policy,
            policy_unset,
        },
        V::SetOptions {
            set_span,
            options_span,
            options_list_span,
            ..
        } => M::SetOptions {
            set_span,
            options_span,
            options_list_span,
        },
        V::RenameTo {
            action_span,
            new_name_span,
        } => M::RenameTo {
            action_span,
            new_name_span,
        },
        V::SetSecure { action_span } => M::SetSecure { action_span },
        V::UnsetSecure { action_span } => M::UnsetSecure { action_span },
        V::SetComment { action_span } => M::SetComment { action_span },
        V::UnsetComment { action_span } => M::UnsetComment { action_span },
        V::SetTag { action_span, tags } => M::SetTag { action_span, tags },
        V::UnsetTag { action_span, tags } => M::UnsetTag { action_span, tags },
        V::OwnerTo { principal } => M::OwnerTo { principal },
        V::SetTblProperties {
            set_span,
            tblproperties_span,
            properties_span,
            properties,
        } => M::SetTblProperties {
            set_span,
            tblproperties_span,
            properties_span,
            properties,
        },
        V::UnsetTblProperties {
            unset_span,
            tblproperties_span,
            if_exists_span,
            keys_span,
            keys,
        } => M::UnsetTblProperties {
            unset_span,
            tblproperties_span,
            if_exists_span,
            keys_span,
            keys,
        },
        V::AlterColumnSetOptions { .. }
        | V::SetChangeTracking { .. }
        | V::SetAggregationPolicy { .. }
        | V::UnsetAggregationPolicy { .. }
        | V::SetJoinPolicy { .. }
        | V::UnsetJoinPolicy { .. }
        | V::AddColumn { .. }
        | V::DataMetricFunction { .. }
        | V::Definition(_)
        | V::OpaqueRemainder { .. } => M::OpaqueRemainder {
            remainder_span: span,
        },
    };
    AstAlterMaterializedViewAction { span, kind }
}

impl<'a> Parser<'a> {
    // ========================================================================
    // ALTER VIEW [IF EXISTS] <name> <action>
    // ========================================================================

    pub(crate) fn try_parse_alter_view(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("alter_view")?;

        // ALTER
        let alter_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["ALTER".to_string()])?;
        let alter_span = alter_tok.span;

        // MySQL's options before VIEW.
        let crate::parser::create_view::ViewPrelude {
            algorithm_span,
            definer,
            sql_security,
        } = crate::parser::create_view::take_view_prelude(self)?;

        // VIEW
        let view_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["VIEW".to_string()])?;
        let view_span = view_tok.span;

        // IF EXISTS (optional)
        let if_exists_span = self.parse_alter_view_if_exists()?;

        // View name (dot-separated qualified name)
        let name_span = self.parse_object_name_span()?;

        // Parse action
        let (action, unread) = match self.parse_alter_view_definition() {
            Some(definition) => definition,
            None => self.read_view_action(Self::parse_alter_view_action)?,
        };

        // Calculate overall span
        let stmt_span = Span {
            start: alter_span.start,
            end: action.span.end,
        };

        let node = AstAlterView {
            node_id: self.id_gen.next(),
            span: stmt_span,
            alter_span,
            algorithm_span,
            definer,
            sql_security,
            view_span,
            if_exists_span,
            name_span,
            action,
            unread,
        };
        Ok(AstStmt::AlterView(Box::new(node)))
    }

    /// The action at the current token, as `read` reads it from the tokens
    /// before its end ([`Self::view_action_end`]): text after that is left
    /// to be parsed. It is read with that text first, once, for the secrets
    /// it holds. Returned with its text as unread where it has no such end.
    fn read_view_action<T>(
        &mut self,
        read: impl Fn(&mut Self) -> ParseResult<T>,
    ) -> ParseResult<(T, Option<crate::ast::UnreadText>)> {
        let first = self.idx;
        let Some(end) = self.view_action_end(first) else {
            let action = read(self)?;
            let unread = self.tokens_span(first, self.idx);
            return Ok((action, unread.map(|span| crate::ast::UnreadText { span })));
        };
        if end >= self.view_text_read_to {
            let errors = self.recovery_errors.len();
            let action = read(self)?;
            self.view_text_read_to = self.view_text_read_to.max(self.idx);
            if self.idx <= end {
                return Ok((action, None));
            }
            self.recovery_errors.truncate(errors);
            self.idx = first;
        }
        let action = self.with_hard_limit(end, |p| read(p));
        Ok((action?, None))
    }

    /// The index past the action of an `ALTER [MATERIALIZED] VIEW` at `i`,
    /// or past the last of a list of them; `None` where it is not written as
    /// one. In Snowflake's list of columns, only the first has its verb.
    fn view_action_end(&mut self, i: usize) -> Option<usize> {
        let mut end = self.one_view_action_end(i)?;
        while self.comma_at(end) {
            let next = end + 1;
            let past = if self.view_column_change_at(next) {
                self.view_column_end(next)
            } else {
                self.one_view_action_end(next)
            };
            match past {
                Some(past) => end = past,
                None => break,
            }
        }
        Some(end)
    }

    /// The index past the one action at `i`: one a dialect documents, or a
    /// word a template writes some of.
    fn one_view_action_end(&mut self, i: usize) -> Option<usize> {
        use crate::ast::AstNamedTableAction as N;
        // A whole action.
        const WORDS: &[&[&str]] = &[
            &["AUTO", "REFRESH", "NO"],
            &["DROP", "ALL", "ROW", "ACCESS", "POLICIES"],
            &["DROP", "CLUSTERING", "KEY"],
            &["DROP", "ROW", "FILTER"],
            &["DROP", "SCHEDULE"],
            &["RESUME", "RECLUSTER"],
            &["RESUME"],
            &["SET", "SECURE"],
            &["SET", "WITHOUT", "CLUSTER"],
            &["SUSPEND", "RECLUSTER"],
            &["SUSPEND"],
            &["UNSET", "AGGREGATION", "POLICY"],
            &["UNSET", "JOIN", "POLICY"],
            &["UNSET", "MASKING", "POLICY"],
            &["UNSET", "PROJECTION", "POLICY"],
            &["WITH", "SCHEMA", "BINDING"],
            &["WITH", "SCHEMA", "COMPENSATION"],
            &["WITH", "SCHEMA", "EVOLUTION"],
            &["WITH", "SCHEMA", "TYPE", "EVOLUTION"],
        ];
        // Followed by a name.
        const NAMED: &[&[&str]] = &[
            &["CLUSTER", "ON"],
            &["DEPENDS", "ON", "EXTENSION"],
            &["DROP", "COLUMN"],
            &["DROP", "CONSTRAINT", "IF", "EXISTS"],
            &["DROP", "CONSTRAINT"],
            &["DROP", "ROW", "ACCESS", "POLICY"],
            &["NO", "DEPENDS", "ON", "EXTENSION"],
            &["RENAME", "TO"],
            &["SET", "ACCESS", "METHOD"],
            &["SET", "SCHEMA"],
            &["SET", "TABLESPACE"],
        ];
        // Followed by a list in parentheses.
        const LISTED: &[&[&str]] = &[
            &["CLUSTER", "BY"],
            &["RESET"],
            &["SET", "OPTIONS"],
            &["SET", "TAGS"],
            &["SET", "TBLPROPERTIES"],
            &["UNSET", "TAGS"],
            &["UNSET", "TBLPROPERTIES", "IF", "EXISTS"],
            &["UNSET", "TBLPROPERTIES"],
        ];
        if let Some((past, _)) = self.owner_to_at(i) {
            return Some(past);
        }
        if let Some(past) = self.any_words_end(i, WORDS) {
            return Some(past);
        }
        if let Some(name) = self.any_words_end(i, NAMED) {
            return self.object_name_end(name);
        }
        if let Some(list) = self.any_words_end(i, LISTED) {
            return self.parens_end(list);
        }
        if let Some(k) = self.words_end(i, &["RENAME"]) {
            let old = self.words_end(k, &["COLUMN"]).unwrap_or(k);
            let to = self.object_name_end(old)?;
            return self.object_name_end(self.words_end(to, &["TO"])?);
        }
        if let Some(k) = self.words_end(i, &["AUTO", "REFRESH", "YES"]) {
            return match self.words_end(k, &["INTERVAL"]) {
                Some(seconds) => self.number_end(seconds),
                None => Some(k),
            };
        }
        if let Some((named @ (N::Distribution | N::RowLevelSecurity | N::RefreshSchedule), past)) =
            self.named_table_action_lead(i)
        {
            return self.named_action_end(i, past, named).map(|(end, _)| end);
        }
        if let Some(k) = self.any_words_end(i, &[&["ALTER"], &["MODIFY"]]) {
            return self
                .metric_functions_end(k)
                .or_else(|| self.refresh_schedule_end(i))
                .or_else(|| self.view_column_end(k));
        }
        if let Some(k) = self.words_end(i, &["ADD"]) {
            let known = self
                .row_access_policy_at(k)
                .map(|clause| clause.next)
                .or_else(|| self.metric_functions_end(k))
                .or_else(|| self.refresh_schedule_end(i))
                .or_else(|| self.view_relationship_end(k));
            if known.is_some()
                || self
                    .any_words_end(k, &[&["CONSTRAINT"], &["DATA", "METRIC"]])
                    .is_some()
            {
                return known;
            }
            let k = self.words_end(k, &["COLUMN"]).unwrap_or(k);
            let column = self.words_end(k, &["IF", "NOT", "EXISTS"]).unwrap_or(k);
            return self
                .is_word_at(column)
                .then(|| self.named_column_end(column));
        }
        if let Some(k) = self.words_end(i, &["DROP"]) {
            return self.metric_functions_end(k);
        }
        if let Some(k) = self.words_end(i, &["UNSET"]) {
            if let Some(tags) = self.words_end(k, &["TAG"]) {
                return self
                    .tag_list_at(tags, TagListShape::Names)
                    .map(|read| read.0);
            }
            return Some(self.unset_parameters_end(k)).filter(|&past| past > k);
        }
        if let Some(k) = self.words_end(i, &["SET"]) {
            if let Some(tags) = self.words_end(k, &["TAG"]) {
                return self
                    .tag_list_at(tags, TagListShape::Assignments)
                    .map(|read| read.0);
            }
            let policy = self
                .row_filter_at(k)
                .map(|clause| clause.next)
                .or_else(|| self.set_view_policy_end(k));
            if policy.is_some() {
                return policy;
            }
            return Some(self.set_parameters_end(k)).filter(|&past| past > k);
        }
        let templated = self.template_word_end(i)?;
        Some(self.parens_end(templated).unwrap_or(templated))
    }

    /// The index past the policy a `SET`, the word past, gives a view or a
    /// column at `i`, and its options in any order.
    fn set_view_policy_end(&self, i: usize) -> Option<usize> {
        let words = [
            &["AGGREGATION", "POLICY"][..],
            &["JOIN", "POLICY"],
            &["MASKING", "POLICY"],
            &["PROJECTION", "POLICY"],
        ];
        let option = |k: usize| {
            self.words_end(k, &["FORCE"]).or_else(|| {
                let columns = [
                    &["ENTITY", "KEY"][..],
                    &["ALLOWED", "JOIN", "KEYS"],
                    &["USING"],
                ];
                self.parens_end(self.any_words_end(k, &columns)?)
            })
        };
        let mut end = self.object_name_end(self.any_words_end(i, &words)?)?;
        while let Some(past) = option(end) {
            end = past;
        }
        Some(end)
    }

    /// Whether the next column of Snowflake's list of them is at `i`:
    /// `[COLUMN] name` and a change of its tags or of a policy on it.
    fn view_column_change_at(&self, i: usize) -> bool {
        const CHANGES: &[&[&str]] = &[
            &["SET", "TAG"],
            &["UNSET", "TAG"],
            &["SET", "MASKING", "POLICY"],
            &["UNSET", "MASKING", "POLICY"],
            &["SET", "PROJECTION", "POLICY"],
            &["UNSET", "PROJECTION", "POLICY"],
        ];
        let name = self.words_end(i, &["COLUMN"]).unwrap_or(i);
        self.object_name_end(name)
            .is_some_and(|change| self.any_words_end(change, CHANGES).is_some())
    }

    /// The index past `[COLUMN] [IF EXISTS] name operation` at `i`, the
    /// `ALTER` or `MODIFY` before it past.
    fn view_column_end(&mut self, i: usize) -> Option<usize> {
        let k = self.words_end(i, &["COLUMN"]).unwrap_or(i);
        let name = self.words_end(k, &["IF", "EXISTS"]).unwrap_or(k);
        let operation = self.object_name_end(name)?;
        if let Some(value) = self.words_end(operation, &["SET", "DEFAULT"]) {
            return self.read_end(value, |p| p.parse_expr());
        }
        // The tags of one column end where the next column starts.
        let tags_end = |tags: usize, shape: TagListShape| {
            self.tag_list_until(tags, shape, Self::view_column_change_at)
                .map(|read| read.0)
        };
        if let Some(tags) = self.words_end(operation, &["SET", "TAG"]) {
            return tags_end(tags, TagListShape::Assignments);
        }
        if let Some(tags) = self.words_end(operation, &["UNSET", "TAG"]) {
            return tags_end(tags, TagListShape::Names);
        }
        if let Some(options) = self.words_end(operation, &["SET", "OPTIONS"]) {
            return self.parens_end(options);
        }
        let unset = [
            &["UNSET", "MASKING", "POLICY"][..],
            &["UNSET", "PROJECTION", "POLICY"],
        ];
        self.any_words_end(operation, &unset)
            .or_else(|| self.set_view_policy_end(self.words_end(operation, &["SET"])?))
            .or_else(|| self.column_operation_end(operation))
    }

    /// The index past Snowflake's `DATA METRIC FUNCTION name clause … [,
    /// name clause …]` at `i`, the verb before it past. An expectation's
    /// list is one of names too.
    fn metric_functions_end(&self, i: usize) -> Option<usize> {
        const EXPECTATIONS: &[&[&str]] = &[
            &["EXPECTATION"],
            &["ADD", "EXPECTATION"],
            &["DROP", "EXPECTATION"],
            &["MODIFY", "EXPECTATION"],
        ];
        let clause = |k: usize| {
            if let Some(list) = self.any_words_end(k, &[&["ON"], &["WITHIN", "GROUP"], &["FILTER"]])
            {
                return self.parens_end(list);
            }
            if let Some(limit) = self.words_end(k, &["GROUP", "LIMIT"]) {
                return self.number_end(limit);
            }
            if let Some(name) = self.any_words_end(k, EXPECTATIONS) {
                let past = self.object_name_end(name)?;
                return Some(self.parens_end(past).unwrap_or(past));
            }
            if let Some(role) = self.words_end(k, &["EXECUTE", "AS", "ROLE"]) {
                return self.object_name_end(role);
            }
            if let Some(past) = self.any_words_end(k, &[&["SUSPEND"], &["RESUME"]]) {
                return Some(past);
            }
            let property = self.words_end(k, &["SET"]).unwrap_or(k);
            self.eq_value_end(self.object_name_end(property)?)
        };
        self.comma_list_end(self.words_end(i, &["DATA", "METRIC", "FUNCTION"])?, |k| {
            let past = self.object_name_end(k)?;
            let mut end = self.parens_end(past).unwrap_or(past);
            while let Some(past) = clause(end) {
                end = past;
            }
            Some(end)
        })
    }

    /// The index past Databricks' `[CONSTRAINT name] {MANY | ONE} TO {MANY |
    /// ONE} RELATIONSHIP TO view [[AS] alias] {ON condition | USING (…)}` at
    /// `i`, the `ADD` before it past.
    fn view_relationship_end(&mut self, i: usize) -> Option<usize> {
        let k = match self.words_end(i, &["CONSTRAINT"]) {
            Some(name) => self.object_name_end(name)?,
            None => i,
        };
        let sides = [&["MANY"][..], &["ONE"]];
        let to = self.words_end(self.any_words_end(k, &sides)?, &["TO"])?;
        let view = self.words_end(self.any_words_end(to, &sides)?, &["RELATIONSHIP", "TO"])?;
        let k = self.object_name_end(view)?;
        let on = [&["ON"][..], &["USING"]];
        let k = match self.words_end(k, &["AS"]) {
            Some(alias) => self.object_name_end(alias)?,
            None if self.any_words_end(k, &on).is_some() => k,
            None => self.object_name_end(k)?,
        };
        if let Some(columns) = self.words_end(k, &["USING"]) {
            return self.parens_end(columns);
        }
        let condition = self.words_end(k, &["ON"])?;
        self.read_end(condition, |p| p.parse_expr())
    }

    // ========================================================================
    // ALTER MATERIALIZED VIEW [IF EXISTS] <name> <action>
    // ========================================================================

    pub(crate) fn try_parse_alter_materialized_view(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("alter_materialized_view")?;

        // ALTER
        let alter_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["ALTER".to_string()])?;
        let alter_span = alter_tok.span;

        // MATERIALIZED (Identifier, not Keyword!)
        let materialized_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["MATERIALIZED".to_string()])?;
        let materialized_span = materialized_tok.span;

        // VIEW
        let view_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["VIEW".to_string()])?;
        let view_span = view_tok.span;

        // IF EXISTS (optional)
        let if_exists_span = self.parse_alter_view_if_exists()?;

        // MV name (dot-separated qualified name)
        let name_span = self.parse_object_name_span()?;

        // Parse action
        let (action, unread) = self.read_view_action(Self::parse_alter_materialized_view_action)?;

        // Calculate overall span
        let stmt_span = Span {
            start: alter_span.start,
            end: action.span.end,
        };

        let node = AstAlterMaterializedView {
            node_id: self.id_gen.next(),
            span: stmt_span,
            alter_span,
            materialized_span,
            view_span,
            if_exists_span,
            name_span,
            action,
            unread,
        };
        Ok(AstStmt::AlterMaterializedView(Box::new(node)))
    }

    // ========================================================================
    // Shared helpers
    // ========================================================================

    /// Parse optional IF EXISTS clause for ALTER VIEW / ALTER MATERIALIZED VIEW.
    fn parse_alter_view_if_exists(&mut self) -> ParseResult<Option<Span>> {
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::If)) {
                let if_tok = self.advance().expect_invariant("IF consumed after peek");
                if let Some(exists_tok) = self.peek_non_trivia() {
                    if matches!(exists_tok.kind, TokenKind::Keyword(Keyword::Exists)) {
                        let e = self
                            .advance()
                            .expect_invariant("EXISTS consumed after peek");
                        return Ok(Some(Span {
                            start: if_tok.span.start,
                            end: e.span.end,
                        }));
                    }
                }
                return Err(ParseError::new(
                    if_tok.span,
                    ParseErrorKind::InvalidStatement {
                        message: "ALTER VIEW IF requires EXISTS".to_string(),
                    },
                ));
            }
        }
        Ok(None)
    }

    // ========================================================================
    // ALTER VIEW action parsing
    // ========================================================================

    /// Parse the action part of ALTER VIEW (after the name).
    fn parse_alter_view_action(&mut self) -> ParseResult<AstAlterViewAction> {
        // [SET] OWNER TO <principal>
        if let Some((next, principal)) = self.owner_to_at(self.idx) {
            let start = self.current_span().start;
            self.idx = next;
            return Ok(AstAlterViewAction {
                span: Span {
                    start,
                    end: principal.end,
                },
                kind: AstAlterViewActionKind::OwnerTo { principal },
            });
        }
        if let Some(tok) = self.peek_non_trivia() {
            let lexeme = tok.lexeme(self.source);

            // RENAME TO <new_name>
            if lexeme.eq_ignore_ascii_case("RENAME") {
                return self.parse_alter_view_rename_to();
            }

            // SET ...
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Set)) {
                return self.parse_alter_view_set_action();
            }

            // UNSET ...
            if lexeme.eq_ignore_ascii_case("UNSET") {
                return self.parse_alter_view_unset_action();
            }

            // ALTER COLUMN / MODIFY COLUMN (Snowflake and BigQuery)
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Alter)) {
                return self.parse_alter_view_alter_column_action();
            }
            if lexeme.eq_ignore_ascii_case("MODIFY") {
                return self.parse_alter_view_alter_column_action();
            }

            // ADD ROW ACCESS POLICY / ADD [COLUMN] / ADD DATA METRIC FUNCTION
            if lexeme.eq_ignore_ascii_case("ADD") {
                return self.parse_alter_view_add_action();
            }

            // DROP ROW ACCESS POLICY / DROP ALL ROW ACCESS POLICIES / DROP DATA METRIC FUNCTION
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Drop)) {
                return self.parse_alter_view_drop_action();
            }
        }

        // Opaque remainder — for actions we don't explicitly handle
        self.parse_alter_view_as_opaque()
    }

    /// The index of the `AS` of the view's new definition at `start_idx`:
    /// `[(columns)] [WITH attribute [, …]] AS`.
    fn view_definition_at(&self, start_idx: usize) -> Option<usize> {
        let mut i = self.parens_end(start_idx).unwrap_or(start_idx);
        let attributes = self.words_end(i, &["WITH"]).and_then(|k| {
            self.comma_list_end(k, |j| {
                self.any_words_end(
                    j,
                    &[&["ENCRYPTION"], &["SCHEMABINDING"], &["VIEW_METADATA"]],
                )
            })
        });
        if let Some(end) = attributes {
            i = end;
        }
        self.word_at(i, "AS").then_some(i)
    }

    /// `[(columns)] [WITH attribute [, …]] AS query [WITH [CASCADED | LOCAL]
    /// CHECK OPTION]`: a new definition of the view. It ends where its query
    /// does, as `CREATE VIEW`'s does. A query that does not parse is the
    /// definition's `Err`, the statement's unread text. The query may be a
    /// template, or Databricks' `$$ yaml $$`, kept as written.
    fn parse_alter_view_definition(
        &mut self,
    ) -> Option<(AstAlterViewAction, Option<crate::ast::UnreadText>)> {
        let first = self.idx;
        let as_idx = self.view_definition_at(first)?;
        let query_idx = as_idx + 1;
        // The column list, read as `CREATE VIEW` reads it.
        let mut columns = Vec::new();
        let mut columns_span = None;
        let listed = next_non_trivia_idx(self.tokens, first).is_some_and(|at| {
            matches!(
                self.tokens[at].kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            )
        });
        let columns_read = !listed
            || match crate::parser::create_view::try_parse_view_column_list(self) {
                // A restated view's list holds columns alone.
                Ok((list, _, span, constraints)) if constraints.is_empty() => {
                    columns = list;
                    columns_span = span;
                    true
                }
                Ok(_) | Err(_) => false,
            };
        let attributes_span = self.tokens_span(self.idx, as_idx).filter(|_| columns_read);
        self.idx = query_idx;
        let query = if columns_read {
            try_take_query(self)
        } else {
            None
        };
        let read = query.is_some();
        let mut with_check_option_span = None;
        if read {
            let option = self.words_end(self.idx, &["WITH"]).and_then(|k| {
                let k = self
                    .any_words_end(k, &[&["CASCADED"], &["LOCAL"]])
                    .unwrap_or(k);
                self.words_end(k, &["CHECK", "OPTION"])
            });
            if let Some(past) = option {
                with_check_option_span = self.tokens_span(self.idx, past);
                self.idx = past;
            }
        } else {
            let text = self
                .yaml_definition_end(query_idx)
                .or_else(|| self.template_word_end(query_idx))
                .filter(|_| columns_read);
            self.idx = text.unwrap_or(query_idx);
            // A template or YAML definition is kept as written.
            if text.is_some() {
                let span = self.tokens_span(first, self.idx)?;
                let kind = AstAlterViewActionKind::OpaqueRemainder {
                    remainder_span: span,
                };
                return Some((AstAlterViewAction { span, kind }, None));
            }
        }
        let span = self.tokens_span(first, self.idx)?;
        // A query that does not parse is the definition's `Err`: the
        // statement's unread text is there, not beside the action.
        let definition = crate::ast::AstViewDefinition {
            columns_span,
            columns,
            attributes_span,
            query: query.map(Box::new).ok_or(crate::ast::UnreadText { span }),
            with_check_option_span,
        };
        let kind = AstAlterViewActionKind::Definition(Box::new(definition));
        Some((AstAlterViewAction { span, kind }, None))
    }

    /// The index past a view's `$$ yaml $$` at `i`, where the dialect takes
    /// one: each `$$` is a word of its own.
    fn yaml_definition_end(&self, i: usize) -> Option<usize> {
        let alone = |k: usize| {
            self.tokens
                .get(k)
                .is_some_and(|tok| tok.lexeme(self.source) == "$$")
        };
        let yaml = self
            .one_literal_at(i)
            .filter(|read| read.spelling == LiteralSpelling::DollarQuoted)?;
        let quoted = self.dialect.takes_yaml_view_definition()
            && yaml.past > i + 1
            && alone(i)
            && alone(yaml.past - 1);
        quoted.then_some(yaml.past)
    }

    /// Parse RENAME TO <new_name>, or RENAME [COLUMN] <col> TO <new_col>.
    fn parse_alter_view_rename_to(&mut self) -> ParseResult<AstAlterViewAction> {
        let rename_tok = self
            .advance()
            .expect_invariant("RENAME consumed after peek");
        let start = rename_tok.span.start;
        if !self.word_at(self.idx, "TO") {
            return self.parse_alter_view_rename_column(start);
        }

        // TO keyword
        let _to_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["TO".to_string()])?;

        // New name (dot-separated)
        let name_span = self.parse_object_name_span()?;

        let action_span = Span {
            start,
            end: name_span.end,
        };
        Ok(AstAlterViewAction {
            span: action_span,
            kind: AstAlterViewActionKind::RenameTo {
                action_span,
                new_name_span: name_span,
            },
        })
    }

    /// `[COLUMN] <col> TO <new_col>` after the `RENAME` at `start`.
    fn parse_alter_view_rename_column(&mut self, start: u32) -> ParseResult<AstAlterViewAction> {
        if self.word_at(self.idx, "COLUMN") {
            self.advance().expect_invariant("COLUMN after peek");
        }
        let old_name_span = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["column name".to_string()])?
            .span;
        let to_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["TO".to_string()])?;
        if !to_tok.lexeme(self.source).eq_ignore_ascii_case("TO") {
            return Err(ParseError::unexpected_token(
                to_tok.span,
                vec!["TO".to_string()],
                Parser::token_description(to_tok, self.source),
            ));
        }
        let new_name_span = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["new column name".to_string()])?
            .span;
        let action_span = Span {
            start,
            end: new_name_span.end,
        };
        Ok(AstAlterViewAction {
            span: action_span,
            kind: AstAlterViewActionKind::RenameColumn {
                action_span,
                old_name_span,
                new_name_span,
            },
        })
    }

    /// Parse SET ... action.
    /// Dispatches to specific SET sub-actions based on what follows SET.
    fn parse_alter_view_set_action(&mut self) -> ParseResult<AstAlterViewAction> {
        let set_tok = self.advance().expect_invariant("SET consumed after peek");
        let start = set_tok.span.start;
        let set_span = Some(set_tok.span);

        if let Some(tok) = self.peek_non_trivia() {
            let lexeme = tok.lexeme(self.source);

            // SET OPTIONS (...) — BigQuery
            if lexeme.eq_ignore_ascii_case("OPTIONS") {
                let options_tok = self.advance().expect_invariant("OPTIONS consumed");
                let options_span = Some(options_tok.span);
                self.skip_trivia();
                let options = self.view_option_list(self.idx);
                self.record_option_list_secrets(self.idx);
                let list_start = self.current_span().start;
                let end = self.consume_alter_view_balanced()?;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::SetOptions {
                        set_span,
                        options_span,
                        options_list_span: Span {
                            start: list_start,
                            end,
                        },
                        options,
                    },
                });
            }

            // SET ROW FILTER <function> ON (col, …) — Databricks: the row
            // access policy of a materialized view.
            if let Some(clause) = self.row_filter_at(self.idx) {
                self.idx = clause.next;
                let action_span = Span {
                    start,
                    end: self.tokens[clause.next - 1].span.end,
                };
                let (policy, columns) = PolicyClause::parts(Some(clause));
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::AddRowAccessPolicy {
                        action_span,
                        policy,
                        columns,
                    },
                });
            }

            // SET SECURE — Snowflake
            if lexeme.eq_ignore_ascii_case("SECURE") {
                let secure_tok = self.advance().expect_invariant("SECURE consumed");
                let action_span = Span {
                    start,
                    end: secure_tok.span.end,
                };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::SetSecure { action_span },
                });
            }

            // SET COMMENT = '...' — Snowflake. A `$$` string may hold a `;`.
            if lexeme.eq_ignore_ascii_case("COMMENT") {
                let end = self
                    .record_unparsed_secrets_of(|p| {
                        p.idx = p.eq_value_end(p.idx + 1).unwrap_or(p.idx);
                        let read = p.last_consumed_span().map_or(start, |last| last.end);
                        p.consume_to_statement_end(read)
                    })
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::SetComment { action_span },
                });
            }

            // SET CHANGE_TRACKING = TRUE|FALSE — Snowflake
            if lexeme.eq_ignore_ascii_case("CHANGE_TRACKING") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::SetChangeTracking { action_span },
                });
            }

            // SET TAG ... — Snowflake
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Tag)) {
                self.advance().expect_invariant("TAG keyword after peek");
                let (list_span, tags) = self.parse_tag_list(TagListShape::Assignments)?;
                let action_span = Span {
                    start,
                    end: list_span.end,
                };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::SetTag { action_span, tags },
                });
            }

            // SET AGGREGATION POLICY — Snowflake
            if lexeme.eq_ignore_ascii_case("AGGREGATION") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::SetAggregationPolicy { action_span },
                });
            }

            // SET JOIN POLICY — Snowflake
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Join)) {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::SetJoinPolicy { action_span },
                });
            }

            // SET DATA_METRIC_SCHEDULE = ... — Snowflake
            if lexeme.eq_ignore_ascii_case("DATA_METRIC_SCHEDULE") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::DataMetricFunction { action_span },
                });
            }

            // SET TBLPROPERTIES (…) — Databricks
            if lexeme.eq_ignore_ascii_case("TBLPROPERTIES") {
                let list = self.tblproperties_list(false);
                let list_start = self.current_span().start;
                let end = self.consume_alter_view_balanced()?;
                return Ok(AstAlterViewAction {
                    span: Span { start, end },
                    kind: AstAlterViewActionKind::SetTblProperties {
                        set_span,
                        tblproperties_span: Some(list.keyword),
                        properties_span: Span {
                            start: list_start,
                            end,
                        },
                        properties: list.entries,
                    },
                });
            }

            // SET ( option = value, ... ) — PostgreSQL
            if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                let list_start = tok.span.start;
                self.skip_trivia();
                let options = self.view_option_list(self.idx);
                self.record_option_list_secrets(self.idx);
                let end = self.consume_alter_view_balanced()?;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::SetOptions {
                        set_span,
                        options_span: None,
                        options_list_span: Span {
                            start: list_start,
                            end,
                        },
                        options,
                    },
                });
            }

            // SET SCHEMA new_schema — PostgreSQL
            if lexeme.eq_ignore_ascii_case("SCHEMA") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::OpaqueRemainder {
                        remainder_span: action_span,
                    },
                });
            }

            // SET MASKING POLICY on view itself (without column) — Snowflake
            if lexeme.eq_ignore_ascii_case("MASKING") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: alter_column_unread(action_span),
                });
            }

            // SET PROJECTION POLICY on view itself — Snowflake
            if lexeme.eq_ignore_ascii_case("PROJECTION") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: alter_column_unread(action_span),
                });
            }
        }

        // SET without recognized sub-keyword — consume as opaque
        let end = self
            .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
            .end;
        let action_span = Span { start, end };
        Ok(AstAlterViewAction {
            span: action_span,
            kind: AstAlterViewActionKind::OpaqueRemainder {
                remainder_span: action_span,
            },
        })
    }

    /// Parse UNSET ... action.
    fn parse_alter_view_unset_action(&mut self) -> ParseResult<AstAlterViewAction> {
        let unset_tok = self.advance().expect_invariant("UNSET consumed after peek");
        let start = unset_tok.span.start;
        let unset_span = Some(unset_tok.span);

        if let Some(tok) = self.peek_non_trivia() {
            let lexeme = tok.lexeme(self.source);

            // UNSET TBLPROPERTIES [IF EXISTS] (…) — Databricks
            if lexeme.eq_ignore_ascii_case("TBLPROPERTIES") {
                let list = self.tblproperties_list(true);
                let list_start = self.current_span().start;
                let end = self.consume_alter_view_balanced()?;
                return Ok(AstAlterViewAction {
                    span: Span { start, end },
                    kind: AstAlterViewActionKind::UnsetTblProperties {
                        unset_span,
                        tblproperties_span: Some(list.keyword),
                        if_exists_span: list.if_exists,
                        keys_span: Span {
                            start: list_start,
                            end,
                        },
                        keys: list
                            .entries
                            .into_iter()
                            .map(|entry| entry.key_span)
                            .collect(),
                    },
                });
            }

            // UNSET SECURE — Snowflake
            if lexeme.eq_ignore_ascii_case("SECURE") {
                let secure_tok = self.advance().expect_invariant("SECURE consumed");
                let action_span = Span {
                    start,
                    end: secure_tok.span.end,
                };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::UnsetSecure { action_span },
                });
            }

            // UNSET COMMENT — Snowflake
            if lexeme.eq_ignore_ascii_case("COMMENT") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::UnsetComment { action_span },
                });
            }

            // UNSET TAG — Snowflake
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Tag)) {
                self.advance().expect_invariant("TAG keyword after peek");
                let (list_span, tags) = self.parse_tag_list(TagListShape::Names)?;
                let action_span = Span {
                    start,
                    end: list_span.end,
                };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::UnsetTag { action_span, tags },
                });
            }

            // UNSET AGGREGATION POLICY — Snowflake
            if lexeme.eq_ignore_ascii_case("AGGREGATION") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::UnsetAggregationPolicy { action_span },
                });
            }

            // UNSET JOIN POLICY — Snowflake
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Join)) {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::UnsetJoinPolicy { action_span },
                });
            }

            // UNSET DATA_METRIC_SCHEDULE — Snowflake
            if lexeme.eq_ignore_ascii_case("DATA_METRIC_SCHEDULE") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::DataMetricFunction { action_span },
                });
            }

            // UNSET MASKING POLICY — Snowflake
            if lexeme.eq_ignore_ascii_case("MASKING") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: alter_column_unread(action_span),
                });
            }

            // UNSET PROJECTION POLICY — Snowflake
            if lexeme.eq_ignore_ascii_case("PROJECTION") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: alter_column_unread(action_span),
                });
            }
        }

        // UNSET without recognized sub-keyword
        let end = self
            .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
            .end;
        let action_span = Span { start, end };
        Ok(AstAlterViewAction {
            span: action_span,
            kind: AstAlterViewActionKind::OpaqueRemainder {
                remainder_span: action_span,
            },
        })
    }

    /// Parse ADD ... action (ADD ROW ACCESS POLICY, ADD COLUMN, ADD DATA METRIC FUNCTION)
    fn parse_alter_view_add_action(&mut self) -> ParseResult<AstAlterViewAction> {
        let add_tok = self.advance().expect_invariant("ADD consumed after peek");
        let start = add_tok.span.start;

        if let Some(tok) = self.peek_non_trivia() {
            // ADD ROW ACCESS POLICY
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Row)) {
                let (clause, name_end) = self.take_row_access_policy(start)?;
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(name_end))
                    .end;
                let action_span = Span { start, end };
                let (policy, columns) = PolicyClause::parts(clause);
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::AddRowAccessPolicy {
                        action_span,
                        policy,
                        columns,
                    },
                });
            }

            // ADD DATA METRIC FUNCTION
            if tok.lexeme(self.source).eq_ignore_ascii_case("DATA") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::DataMetricFunction { action_span },
                });
            }

            // ADD [COLUMN] <col> <type> ... — Snowflake
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Column))
                || self.can_be_identifier_token(tok)
            {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::AddColumn { action_span },
                });
            }
        }

        let end = self
            .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
            .end;
        let action_span = Span { start, end };
        Ok(AstAlterViewAction {
            span: action_span,
            kind: AstAlterViewActionKind::OpaqueRemainder {
                remainder_span: action_span,
            },
        })
    }

    /// Parse DROP ... action (DROP ROW ACCESS POLICY, DROP ALL ROW ACCESS POLICIES, DROP DATA METRIC FUNCTION)
    fn parse_alter_view_drop_action(&mut self) -> ParseResult<AstAlterViewAction> {
        let drop_tok = self.advance().expect_invariant("DROP consumed after peek");
        let start = drop_tok.span.start;

        if let Some(tok) = self.peek_non_trivia() {
            // DROP ROW ACCESS POLICY <name>
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Row)) {
                let (clause, name_end) = self.take_row_access_policy(start)?;
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(name_end))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::DropRowAccessPolicy {
                        action_span,
                        policy: PolicyClause::parts(clause).0,
                    },
                });
            }

            // DROP ALL ROW ACCESS POLICIES
            if matches!(tok.kind, TokenKind::Keyword(Keyword::All)) {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::DropAllRowAccessPolicies { action_span },
                });
            }

            // DROP DATA METRIC FUNCTION
            if tok.lexeme(self.source).eq_ignore_ascii_case("DATA") {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::DataMetricFunction { action_span },
                });
            }

            // DROP COLUMN — Snowflake
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Column)) {
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
                    .end;
                let action_span = Span { start, end };
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: alter_column_unread(action_span),
                });
            }
        }

        let end = self
            .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
            .end;
        let action_span = Span { start, end };
        Ok(AstAlterViewAction {
            span: action_span,
            kind: AstAlterViewActionKind::OpaqueRemainder {
                remainder_span: action_span,
            },
        })
    }

    /// Parse ALTER COLUMN / MODIFY COLUMN action.
    /// Handles both BigQuery (SET OPTIONS) and Snowflake (SET/UNSET MASKING POLICY, etc.)
    fn parse_alter_view_alter_column_action(&mut self) -> ParseResult<AstAlterViewAction> {
        let alter_tok = self
            .advance()
            .expect_invariant("ALTER/MODIFY consumed after peek");
        let action_start = alter_tok.span.start;

        // Peek ahead to see if we have COLUMN keyword
        let has_column_keyword = if let Some(col_tok) = self.peek_non_trivia() {
            matches!(col_tok.kind, TokenKind::Keyword(Keyword::Column))
        } else {
            false
        };

        if has_column_keyword {
            self.advance(); // consume COLUMN
        }

        // Optional IF EXISTS after COLUMN (BigQuery)
        let column_if_exists_span = self.parse_alter_view_if_exists()?;

        // Column name
        let column_name_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["column name".to_string()])?;

        // Now look at what follows: SET OPTIONS (BigQuery) vs SET MASKING POLICY (Snowflake) etc.
        if let Some(tok) = self.peek_non_trivia() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Set)) {
                // Peek past SET to see if next is OPTIONS
                let set_tok = self.advance().expect_invariant("SET consumed");

                if let Some(next_tok) = self.peek_non_trivia() {
                    let next_lexeme = next_tok.lexeme(self.source);
                    if next_lexeme.eq_ignore_ascii_case("OPTIONS") {
                        // BigQuery: ALTER COLUMN col SET OPTIONS (...)
                        let options_tok = self.advance().expect_invariant("OPTIONS consumed");
                        self.record_option_list_secrets(self.idx);
                        let list_start = self.current_span().start;
                        let end = self.consume_alter_view_balanced()?;
                        let action_span = Span {
                            start: action_start,
                            end,
                        };
                        return Ok(AstAlterViewAction {
                            span: action_span,
                            kind: AstAlterViewActionKind::AlterColumnSetOptions {
                                alter_span: Some(alter_tok.span),
                                column_span: None,
                                column_if_exists_span,
                                column_name_span: column_name_tok.span,
                                set_span: Some(set_tok.span),
                                options_span: Some(options_tok.span),
                                options_list_span: Span {
                                    start: list_start,
                                    end,
                                },
                            },
                        });
                    }
                }

                // Snowflake: ALTER/MODIFY COLUMN col SET MASKING POLICY / TAG / etc.;
                // Databricks: ALTER COLUMN col SET MASK <function>.
                self.skip_trivia();
                let masking = self
                    .masking_policy_at(self.idx)
                    .or_else(|| self.mask_function_at(self.idx));
                let projection = self.projection_policy_at(self.idx);
                let tag_at = self.words_end(self.idx, &["TAG"]);
                let tags = self.column_tags_at(tag_at, TagListShape::Assignments);
                self.record_tag_list_secrets(&tags);
                let name_end = match masking
                    .as_ref()
                    .or(projection.as_ref())
                    .map(|clause| clause.next)
                    .or(tag_at)
                {
                    Some(read_to) => {
                        self.idx = read_to;
                        self.tokens[read_to - 1].span.end
                    }
                    None => action_start,
                };
                let end = self
                    .record_unparsed_secrets_of(|p| p.consume_to_statement_end(name_end))
                    .end;
                let action_span = Span {
                    start: action_start,
                    end,
                };
                let (masking_policy, masking_policy_using) = PolicyClause::parts(masking);
                let (projection_policy, _) = PolicyClause::parts(projection);
                return Ok(AstAlterViewAction {
                    span: action_span,
                    kind: AstAlterViewActionKind::AlterColumn {
                        action_span,
                        column: Some(column_name_tok.span),
                        masking_policy,
                        masking_policy_using,
                        projection_policy,
                        tags,
                        policy_unset: None,
                    },
                });
            }
        }

        // Snowflake: ALTER/MODIFY COLUMN col UNSET/DROP DEFAULT/etc.
        self.skip_trivia();
        let tags = self.column_tags_at(
            self.words_end(self.idx, &["UNSET", "TAG"]),
            TagListShape::Names,
        );
        let policy_unset = self.column_policy_unset_at(self.idx);
        let end = self
            .record_unparsed_secrets_of(|p| p.consume_to_statement_end(action_start))
            .end;
        let action_span = Span {
            start: action_start,
            end,
        };
        Ok(AstAlterViewAction {
            span: action_span,
            kind: AstAlterViewActionKind::AlterColumn {
                action_span,
                column: Some(column_name_tok.span),
                masking_policy: None,
                masking_policy_using: Vec::new(),
                projection_policy: None,
                tags,
                policy_unset,
            },
        })
    }

    /// The `UNSET MASKING POLICY` / `UNSET PROJECTION POLICY`, or
    /// Databricks' `DROP MASK`, written at token `i`. Nothing is consumed.
    fn column_policy_unset_at(&self, i: usize) -> Option<AstColumnPolicyUnset> {
        let span_to = |end: usize| Span {
            start: self.tokens[i].span.start,
            end: self.tokens[end - 1].span.end,
        };
        if let Some(end) = self
            .words_end(i, &["UNSET", "MASKING", "POLICY"])
            .or_else(|| self.words_end(i, &["DROP", "MASK"]))
        {
            return Some(AstColumnPolicyUnset::Masking { span: span_to(end) });
        }
        self.words_end(i, &["UNSET", "PROJECTION", "POLICY"])
            .map(|end| AstColumnPolicyUnset::Projection { span: span_to(end) })
    }

    /// The tags of the list written at `list_at`, the index past the `TAG`
    /// word that opens it, up to the next column; none where it is not read
    /// as a tag list. Nothing is consumed.
    fn column_tags_at(&self, list_at: Option<usize>, shape: TagListShape) -> Vec<AstTagRef> {
        list_at
            .and_then(|at| self.tag_list_until(at, shape, Self::view_column_change_at))
            .map(|(_, tags)| tags)
            .unwrap_or_default()
    }

    /// Parse opaque remainder for actions we don't explicitly handle.
    fn parse_alter_view_as_opaque(&mut self) -> ParseResult<AstAlterViewAction> {
        let start = self.current_span().start;
        let end = self
            .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
            .end;

        // If nothing was consumed, use current position
        let end = if end <= start {
            self.current_span().start
        } else {
            end
        };

        let span = Span { start, end };
        Ok(AstAlterViewAction {
            span,
            kind: AstAlterViewActionKind::OpaqueRemainder {
                remainder_span: span,
            },
        })
    }

    // ========================================================================
    // ALTER MATERIALIZED VIEW action parsing
    // ========================================================================

    /// Parse the action part of ALTER MATERIALIZED VIEW (after the name).
    fn parse_alter_materialized_view_action(
        &mut self,
    ) -> ParseResult<AstAlterMaterializedViewAction> {
        if let Some(tok) = self.peek_non_trivia() {
            let lexeme = tok.lexeme(self.source);
            // The actions a materialized view shares with a view read as the
            // ALTER VIEW forms are.
            let shared = if self.owner_to_at(self.idx).is_some() {
                Some(self.parse_alter_view_action()?)
            } else if lexeme.eq_ignore_ascii_case("ADD") {
                Some(self.parse_alter_view_add_action()?)
            } else if matches!(tok.kind, TokenKind::Keyword(Keyword::Drop)) {
                Some(self.parse_alter_view_drop_action()?)
            } else if matches!(tok.kind, TokenKind::Keyword(Keyword::Alter))
                || lexeme.eq_ignore_ascii_case("MODIFY")
            {
                Some(self.parse_alter_view_alter_column_action()?)
            } else if matches!(tok.kind, TokenKind::Keyword(Keyword::Set)) {
                Some(self.parse_alter_view_set_action()?)
            } else if lexeme.eq_ignore_ascii_case("UNSET") {
                Some(self.parse_alter_view_unset_action()?)
            } else if lexeme.eq_ignore_ascii_case("RENAME") {
                Some(self.parse_alter_view_rename_to()?)
            } else {
                None
            };
            if let Some(action) = shared {
                return Ok(materialized_action_of(action));
            }
        }

        // Unknown action — opaque remainder
        let start = self.current_span().start;
        let end = self
            .record_unparsed_secrets_of(|p| p.consume_to_statement_end(start))
            .end;
        let end = if end <= start {
            self.current_span().start
        } else {
            end
        };
        let span = Span { start, end };
        Ok(AstAlterMaterializedViewAction {
            span,
            kind: AstAlterMaterializedViewActionKind::OpaqueRemainder {
                remainder_span: span,
            },
        })
    }

    // ========================================================================
    // Utility helpers
    // ========================================================================

    /// Consume a balanced parenthesized group including the opening and closing parens.
    /// Returns the end position (after closing paren).
    /// The entries of the option list whose `(` is at `open`
    /// ([`crate::parser::create_view::view_option_entries`]); none where no
    /// list opens there or it does not close.
    fn view_option_list(&self, open: usize) -> Vec<crate::ast::AstObjectProperty> {
        let opens = self
            .tokens
            .get(open)
            .is_some_and(|tok| tok.kind == TokenKind::Punctuation(Punctuation::LParen));
        opens
            .then(|| self.closing_paren_index(open))
            .flatten()
            .map(|close| crate::parser::create_view::view_option_entries(self, open + 1, close))
            .unwrap_or_default()
    }

    fn consume_alter_view_balanced(&mut self) -> ParseResult<u32> {
        let from = self.idx;
        let mut end = self.current_span().start;
        let mut depth: i32 = 0;
        let mut started = false;

        while let Some(tok) = self.peek_non_trivia() {
            if matches!(
                tok.kind,
                TokenKind::Eof | TokenKind::Punctuation(Punctuation::Semi)
            ) {
                break;
            }

            if matches!(
                tok.kind,
                TokenKind::Punctuation(Punctuation::LParen)
                    | TokenKind::Punctuation(Punctuation::LBracket)
            ) {
                depth += 1;
                started = true;
            }

            if matches!(
                tok.kind,
                TokenKind::Punctuation(Punctuation::RParen)
                    | TokenKind::Punctuation(Punctuation::RBracket)
            ) {
                depth -= 1;
            }

            let t = self.advance().expect_invariant("token consumed after peek");
            end = t.span.end;

            // If we started with a paren and closed all of them, we're done
            if started && depth == 0 {
                break;
            }
        }

        // The text is not read: its secrets are recorded as unparsed text's are.
        self.record_unparsed_secrets(from, self.idx);
        Ok(end)
    }

    /// Consumes the `ROW ACCESS POLICY name [ON (…)]` written at the current
    /// token ([`Self::row_access_policy_at`]), returning it and where it
    /// ends; `from` and no clause where the words are not written. Where
    /// no name follows them, the name reader's error.
    fn take_row_access_policy(&mut self, from: u32) -> ParseResult<(Option<PolicyClause>, u32)> {
        self.skip_trivia();
        let Some(words) = self.words_end(self.idx, &["ROW", "ACCESS", "POLICY"]) else {
            return Ok((None, from));
        };
        let Some(clause) = self.row_access_policy_at(self.idx) else {
            self.idx = words;
            return Ok((None, self.parse_object_name_span()?.end));
        };
        self.idx = clause.next;
        let end = self.tokens[clause.next - 1].span.end;
        Ok((Some(clause), end))
    }
}
