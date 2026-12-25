// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! CREATE VIEW / CREATE MATERIALIZED VIEW statement parser module
//!
//! Handles parsing of CREATE VIEW and CREATE MATERIALIZED VIEW statements
//! with full multi-dialect support:
//!
//! **Shared (all dialects):**
//! - OR REPLACE, IF NOT EXISTS, AS SELECT query
//!
//! **Snowflake CREATE VIEW:**
//! - SECURE, TEMPORARY/VOLATILE, RECURSIVE modifiers
//! - Column definitions with masking/projection policies and tags
//! - View-level policies (ROW ACCESS, AGGREGATION, JOIN)
//! - Tags, contacts, change tracking, copy grants
//!
//! **Snowflake CREATE MATERIALIZED VIEW:**
//! - SECURE, COPY GRANTS, column lists with policies
//! - CLUSTER BY, COMMENT, ROW ACCESS POLICY, AGGREGATION POLICY, TAG
//!
//! **BigQuery CREATE MATERIALIZED VIEW:**
//! - PARTITION BY, CLUSTER BY, OPTIONS(...)
//! - AS REPLICA OF (cross-region replication variant)
//!
//! **PostgreSQL CREATE VIEW:**
//! - WITH ( security_invoker / security_barrier / check_option [= value], ... )

use crate::ast::AstOrWord;
use crate::ast::{
    AstCreateView, AstCreateViewColumn, AstObjectProperty, AstObjectRef, AstStmt, AstTagRef,
    AstViewCheckOptionMode,
};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResultExt};
use crate::lexer::{Keyword, Span, TokenKind};
use crate::parser::core::Parser;
use crate::parser::create_table::{PolicyClause, StorageKey};
use crate::parser::principal::next_non_trivia_idx;
use crate::parser::tag::TagListShape;

/// Result of parsing view-level options (policies, tags, change tracking, etc.)
struct CreateViewOptions {
    row_access_policy_span: Option<Span>,
    row_access_policy: Option<PolicyClause>,
    aggregation_policy_span: Option<Span>,
    aggregation_policy: Option<PolicyClause>,
    join_policy_span: Option<Span>,
    join_policy: Option<PolicyClause>,
    tag_span: Option<Span>,
    tags: Vec<AstTagRef>,
    with_contact_span: Option<Span>,
    contacts: Vec<crate::ast::AstContact>,
    copies: Vec<crate::ast::AstCopiedMetadata>,
    data_metric_functions: Vec<crate::ast::AstMetricFunction>,
    default_collation: Option<Span>,
    change_tracking_span: Option<Span>,
    copy_grants_span: Option<Span>,
    comment_span: Option<Span>,
    /// The string of `COMMENT [=] '…'`.
    comment: Option<Span>,
    schema_mode: Option<crate::ast::AstViewSchemaMode>,
    nocopy_span: Option<Span>,
    /// The keys of `PARTITIONED BY (…)`.
    partition_keys: Vec<Span>,
    dist_style: Option<crate::ast::AstDistStyle>,
    dist_key_present: bool,
    sort_key: Option<crate::ast::AstSortKeySpec>,
    backup: Option<crate::ast::AstBackupMode>,
    /// PostgreSQL `WITH ( option [= value], ... )` clause.
    with_options_span: Option<Span>,
    with_options: Vec<AstObjectProperty>,
    /// The options written `KEY = value`, and the entries of `OPTIONS (…)`
    /// and of Redshift's `TABLE PROPERTIES (…)`.
    properties: Vec<crate::ast::AstTableProperty>,
    /// Redshift's `USING <format>`: the format the view's rows are stored in.
    storage_format: Option<Span>,
    /// Databricks' `WITH METRICS`: a metric view, whose body is a document.
    metrics: Option<Span>,
    /// The name of its `LANGUAGE <name>`.
    metrics_language: Option<Span>,
    /// The string of Redshift's `LOCATION '…'`.
    location: Option<Span>,
}

impl CreateViewOptions {
    /// `self`, each clause it does not hold taken from `other`; the
    /// properties of both, in order.
    fn or(self, other: Self) -> Self {
        fn first_listed<T>(held: Vec<T>, other: Vec<T>) -> Vec<T> {
            if held.is_empty() {
                other
            } else {
                held
            }
        }
        Self {
            row_access_policy_span: self.row_access_policy_span.or(other.row_access_policy_span),
            row_access_policy: self.row_access_policy.or(other.row_access_policy),
            aggregation_policy_span: self
                .aggregation_policy_span
                .or(other.aggregation_policy_span),
            aggregation_policy: self.aggregation_policy.or(other.aggregation_policy),
            join_policy_span: self.join_policy_span.or(other.join_policy_span),
            join_policy: self.join_policy.or(other.join_policy),
            tag_span: self.tag_span.or(other.tag_span),
            tags: first_listed(self.tags, other.tags),
            with_contact_span: self.with_contact_span.or(other.with_contact_span),
            contacts: if self.contacts.is_empty() {
                other.contacts
            } else {
                self.contacts
            },
            copies: if self.copies.is_empty() {
                other.copies
            } else {
                self.copies
            },
            data_metric_functions: if self.data_metric_functions.is_empty() {
                other.data_metric_functions
            } else {
                self.data_metric_functions
            },
            default_collation: self.default_collation.or(other.default_collation),
            change_tracking_span: self.change_tracking_span.or(other.change_tracking_span),
            copy_grants_span: self.copy_grants_span.or(other.copy_grants_span),
            comment_span: self.comment_span.or(other.comment_span),
            comment: self.comment.or(other.comment),
            schema_mode: self.schema_mode.or(other.schema_mode),
            nocopy_span: self.nocopy_span.or(other.nocopy_span),
            partition_keys: first_listed(self.partition_keys, other.partition_keys),
            dist_style: self.dist_style.or(other.dist_style),
            dist_key_present: self.dist_key_present || other.dist_key_present,
            sort_key: self.sort_key.or(other.sort_key),
            backup: self.backup.or(other.backup),
            with_options_span: self.with_options_span.or(other.with_options_span),
            with_options: first_listed(self.with_options, other.with_options),
            properties: self
                .properties
                .into_iter()
                .chain(other.properties)
                .collect(),
            storage_format: self.storage_format.or(other.storage_format),
            metrics: self.metrics.or(other.metrics),
            metrics_language: self.metrics_language.or(other.metrics_language),
            location: self.location.or(other.location),
        }
    }
}

/// The entries of a view's option list, `option [= value], …`, whose tokens
/// run from `first` to the `)` at `close`: PostgreSQL's `WITH ( … )` and
/// `ALTER VIEW … SET ( … )`. A value runs to the next comma outside
/// parentheses.
pub(crate) fn view_option_entries(
    parser: &Parser<'_>,
    first: usize,
    close: usize,
) -> Vec<AstObjectProperty> {
    use crate::lexer::{Operator, Punctuation};
    let mut entries = Vec::new();
    let mut i = first;
    while i < close {
        if parser.tokens[i].kind == TokenKind::Punctuation(Punctuation::Comma) {
            i += 1;
            continue;
        }
        let name_span = parser.tokens[i].span;
        i += 1;
        let mut value_span = None;
        if i < close && parser.tokens[i].kind == TokenKind::Operator(Operator::Eq) {
            i += 1;
            let value_start = i;
            let mut depth: usize = 0;
            while i < close {
                let kind = &parser.tokens[i].kind;
                if *kind == TokenKind::Punctuation(Punctuation::LParen) {
                    depth += 1;
                } else if *kind == TokenKind::Punctuation(Punctuation::RParen) {
                    depth = depth.saturating_sub(1);
                } else if depth == 0 && *kind == TokenKind::Punctuation(Punctuation::Comma) {
                    break;
                }
                i += 1;
            }
            value_span = parser.tokens_span(value_start, i);
        }
        entries.push(AstObjectProperty {
            name_span,
            value_span,
            properties: Vec::new(),
            items: Vec::new(),
        });
    }
    entries
}

/// Helper function to find the matching closing parenthesis starting from current index
/// Returns the index of the closing paren, or end_idx if not found
fn find_matching_paren(tokens: &[crate::lexer::Token], start_idx: usize, end_idx: usize) -> usize {
    let mut depth: usize = 0;
    let mut idx = start_idx;

    while idx < end_idx {
        match tokens[idx].kind {
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                depth = depth.saturating_add(1);
            }
            TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                if depth == 0 {
                    return idx;
                }
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return idx;
                }
            }
            _ => {}
        }
        idx += 1;
    }
    end_idx
}

/// Helper function to check if a lexeme starts a view option (case-insensitive)
#[inline]
fn is_view_option_starter_lexeme(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("ROW")
        || lexeme.eq_ignore_ascii_case("WITH")
        || lexeme.eq_ignore_ascii_case("AGGREGATION")
        || lexeme.eq_ignore_ascii_case("JOIN")
        || lexeme.eq_ignore_ascii_case("TAG")
        || lexeme.eq_ignore_ascii_case("CONTACT")
        || lexeme.eq_ignore_ascii_case("CHANGE_TRACKING")
        || lexeme.eq_ignore_ascii_case("COPY")
        || lexeme.eq_ignore_ascii_case("COMMENT")
}

/// Helper for view options boundary checking (ROW ACCESS POLICY stops at these)
#[inline]
fn is_view_options_boundary(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("AGGREGATION")
        || lexeme.eq_ignore_ascii_case("JOIN")
        || lexeme.eq_ignore_ascii_case("TAG")
        || lexeme.eq_ignore_ascii_case("CHANGE_TRACKING")
        || lexeme.eq_ignore_ascii_case("COPY")
        || lexeme.eq_ignore_ascii_case("COMMENT")
        || lexeme.eq_ignore_ascii_case("AS")
}

/// Helper for AGGREGATION boundary checking
#[inline]
fn is_view_options_boundary_agg(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("JOIN")
        || lexeme.eq_ignore_ascii_case("TAG")
        || lexeme.eq_ignore_ascii_case("CHANGE_TRACKING")
        || lexeme.eq_ignore_ascii_case("COPY")
        || lexeme.eq_ignore_ascii_case("COMMENT")
        || lexeme.eq_ignore_ascii_case("AS")
}

/// Helper for JOIN POLICY boundary checking
#[inline]
fn is_view_options_boundary_join(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("TAG")
        || lexeme.eq_ignore_ascii_case("CHANGE_TRACKING")
        || lexeme.eq_ignore_ascii_case("COPY")
        || lexeme.eq_ignore_ascii_case("COMMENT")
        || lexeme.eq_ignore_ascii_case("AS")
}

/// Databricks `USING data_source [OPTIONS ( option_key [=] option_value
/// [, …] )]` at the cursor: the data source a temporary view reads instead
/// of a query. `None`, consuming nothing, where no `USING` is written.
fn take_view_data_source(parser: &mut Parser<'_>) -> Option<crate::ast::AstViewSource> {
    let using = parser
        .peek()
        .filter(|tok| tok.kind == TokenKind::Keyword(Keyword::Using))?
        .span;
    let from = parser.idx;
    parser.advance(); // USING
    let Some(name) = parser.take_name_span(crate::parser::core::NamePosition::Object) else {
        parser.idx = from;
        return None;
    };
    let mut end = name.end;
    let mut options = Vec::new();
    let open = parser.idx + 1;
    if parser.words_end(parser.idx, &["OPTIONS"]).is_some()
        && parser.tokens.get(open).map(|tok| &tok.kind)
            == Some(&TokenKind::Punctuation(crate::lexer::Punctuation::LParen))
    {
        if let Some(past) = parser.parens_end(open) {
            parser.record_property_list_secrets(open);
            options = parser.property_list_entries(open);
            end = parser.tokens[past - 1].span.end;
            parser.idx = past;
        }
    }
    Some(crate::ast::AstViewSource {
        span: Span {
            start: using.start,
            end,
        },
        name,
        options,
    })
}

/// MySQL's options before a view's `VIEW`, in their fixed order:
/// `[ALGORITHM = {UNDEFINED | MERGE | TEMPTABLE}] [DEFINER = user] [SQL
/// SECURITY {DEFINER | INVOKER}]`.
#[derive(Default)]
pub(crate) struct ViewPrelude {
    pub(crate) algorithm_span: Option<Span>,
    pub(crate) definer: Option<crate::ast::AstDefiner>,
    pub(crate) sql_security: Option<crate::ast::AstViewSqlSecurity>,
}

/// The index of the `VIEW` that MySQL's options written from `i` lead to;
/// `None` where none is written or no `VIEW` follows them.
pub(crate) fn view_after_prelude(parser: &mut Parser, i: usize) -> Option<usize> {
    let resume = parser.idx;
    parser.idx = i;
    let prelude = take_view_prelude(parser).ok();
    let written = prelude.is_some_and(|p| {
        p.algorithm_span.is_some() || p.definer.is_some() || p.sql_security.is_some()
    });
    let view = next_non_trivia_idx(parser.tokens, parser.idx)
        .filter(|&at| written && parser.word_at(at, "VIEW"));
    parser.idx = resume;
    view
}

/// Consumes MySQL's options before a view's `VIEW` ([`ViewPrelude`]); each
/// is `None` where not written.
pub(crate) fn take_view_prelude(parser: &mut Parser) -> crate::error::ParseResult<ViewPrelude> {
    let mut prelude = ViewPrelude::default();
    // ALGORITHM = <kind> (recognition-only perf hint). ALGORITHM lexes as an
    // identifier; require the `=` to disambiguate from a view named ALGORITHM.
    if let Some(tok) = parser.peek_non_trivia() {
        if tok.lexeme(parser.source).eq_ignore_ascii_case("ALGORITHM")
            && matches!(
                parser.peek_ahead(1).map(|t| &t.kind),
                Some(TokenKind::Operator(crate::lexer::Operator::Eq))
            )
        {
            let algo_start = parser.current_span().start;
            parser
                .advance()
                .expect_invariant("ALGORITHM consumed after peek");
            parser.advance().expect_invariant("= consumed after peek");
            let kind_tok = parser
                .advance()
                .ok_or_eof(parser.current_span(), vec!["algorithm kind".to_string()])?;
            prelude.algorithm_span = Some(Span {
                start: algo_start,
                end: kind_tok.span.end,
            });
        }
    }
    // DEFINER = user — the shared typed parser (also handles CURRENT_USER and
    // the quoted / unquoted `user@host` forms). No-op unless DEFINER leads.
    prelude.definer = parser.parse_definer_clause();
    // SQL SECURITY { DEFINER | INVOKER }
    if let Some(tok) = parser.peek_non_trivia() {
        if tok.lexeme(parser.source).eq_ignore_ascii_case("SQL")
            && parser
                .peek_ahead(1)
                .map(|t| t.lexeme(parser.source).eq_ignore_ascii_case("SECURITY"))
                .unwrap_or(false)
        {
            let sec_start = parser.current_span().start;
            parser.advance().expect_invariant("SQL consumed after peek");
            parser
                .advance()
                .expect_invariant("SECURITY consumed after peek");
            let mode_tok = parser.advance().ok_or_eof(
                parser.current_span(),
                vec!["DEFINER or INVOKER".to_string()],
            )?;
            let lx = mode_tok.lexeme(parser.source);
            let mode = if lx.eq_ignore_ascii_case("INVOKER") {
                crate::ast::ViewSqlSecurityMode::Invoker
            } else {
                // DEFINER (the MySQL default) — also the fallback for any other
                // token, which a permissive parser tolerates rather than failing.
                crate::ast::ViewSqlSecurityMode::Definer
            };
            prelude.sql_security = Some(crate::ast::AstViewSqlSecurity {
                span: Span {
                    start: sec_start,
                    end: mode_tok.span.end,
                },
                mode,
            });
        }
    }
    Ok(prelude)
}

/// Try to parse a CREATE VIEW statement
pub(crate) fn try_parse_create_view_stmt_with_parser(
    parser: &mut Parser,
) -> crate::error::ParseResult<AstStmt> {
    let create_tok = parser
        .advance()
        .ok_or_eof(parser.current_span(), vec!["CREATE".to_string()])?;
    let keyword_span = create_tok.span;
    let mut span = keyword_span;
    let mut secure_span: Option<Span> = None;
    let mut temp_kind_span: Option<Span> = None;
    let mut global_temporary_span: Option<Span> = None;
    let mut volatile_span: Option<Span> = None;
    let mut recursive_span: Option<Span> = None;
    let mut materialized_span: Option<Span> = None;
    let mut if_not_exists_span: Option<Span> = None;
    let mut name: Option<crate::ast::AstObjectRef> = None;
    let mut columns_span: Option<Span> = None;
    let mut columns: Vec<AstCreateViewColumn> = Vec::new();
    let mut constraints: Vec<crate::ast::AstCreateTableConstraint> = Vec::new();

    // Optional OR REPLACE / OR ALTER / OR REFRESH (Databricks pipeline
    // materialized view)
    let or_clause =
        parser.parse_or_clause(&[AstOrWord::Replace, AstOrWord::Alter, AstOrWord::Refresh])?;
    if let Some(clause) = or_clause.span {
        span.end = clause.end;
    }

    // MySQL's options before VIEW. They don't collide with the Snowflake/PG
    // SECURE/temp/RECURSIVE modifiers below (which never co-occur).
    let ViewPrelude {
        algorithm_span,
        definer,
        sql_security,
    } = take_view_prelude(parser)?;
    if let Some(end) = [
        algorithm_span.map(|s| s.end),
        definer.as_ref().map(|d| d.span.end),
        sql_security.as_ref().map(|s| s.span.end),
    ]
    .into_iter()
    .flatten()
    .max()
    {
        span.end = end;
    }

    // Optional SECURE keyword
    if let Some(tok) = parser.peek() {
        if tok.lexeme(parser.source).eq_ignore_ascii_case("SECURE") {
            let sec_tok = parser
                .advance()
                .expect_invariant("SECURE keyword should be available after peek");
            secure_span = Some(sec_tok.span);
            span.end = sec_tok.span.end;
        }
    }

    // Snowflake's INTERACTIVE, before MATERIALIZED VIEW.
    let interactive_span = parser
        .words_end(parser.idx, &["INTERACTIVE"])
        .and_then(|_| parser.advance())
        .map(|tok| tok.span);
    if let Some(interactive) = interactive_span {
        span.end = interactive.end;
    }

    // Optional temp/volatile modifiers
    // Syntax: [ { [ { LOCAL | GLOBAL } ] TEMP | TEMPORARY | VOLATILE } ]
    if let Some(tok) = parser.peek() {
        let mut start_span: Option<Span> = None;
        let mut end_span: Option<Span> = None;

        // Check for optional LOCAL or GLOBAL prefix
        if tok.lexeme(parser.source).eq_ignore_ascii_case("LOCAL")
            || tok.lexeme(parser.source).eq_ignore_ascii_case("GLOBAL")
        {
            let t = parser
                .advance()
                .expect_invariant("LOCAL/GLOBAL keyword should be available after peek");
            start_span = Some(t.span);
            end_span = Some(t.span);
            let global = t
                .lexeme(parser.source)
                .eq_ignore_ascii_case("GLOBAL")
                .then_some(t.span);

            // After LOCAL/GLOBAL, check for view type keyword
            if let Some(tok2) = parser.peek() {
                if tok2.lexeme(parser.source).eq_ignore_ascii_case("TEMP")
                    || tok2.lexeme(parser.source).eq_ignore_ascii_case("TEMPORARY")
                    || tok2.lexeme(parser.source).eq_ignore_ascii_case("VOLATILE")
                {
                    let t2 = parser.advance().expect_invariant(
                        "TEMP/TEMPORARY/VOLATILE keyword should be available after peek",
                    );
                    if t2.lexeme(parser.source).eq_ignore_ascii_case("VOLATILE") {
                        volatile_span = Some(t2.span);
                    } else if parser.dialect.global_temporary_is_shared() {
                        global_temporary_span = global;
                    }
                    end_span = Some(t2.span);
                }
            }
        } else if tok.lexeme(parser.source).eq_ignore_ascii_case("TEMP")
            || tok.lexeme(parser.source).eq_ignore_ascii_case("TEMPORARY")
            || tok.lexeme(parser.source).eq_ignore_ascii_case("VOLATILE")
        {
            // No LOCAL/GLOBAL prefix, just view type keyword
            let t = parser.advance().expect_invariant(
                "View type keyword (TEMP/TEMPORARY/VOLATILE) should be available after peek",
            );
            if t.lexeme(parser.source).eq_ignore_ascii_case("VOLATILE") {
                volatile_span = Some(t.span);
            }
            start_span = Some(t.span);
            end_span = Some(t.span);
        }

        // Set temp_kind_span if we found any view type keywords
        if let (Some(start), Some(end)) = (start_span, end_span) {
            temp_kind_span = Some(Span {
                start: start.start,
                end: end.end,
            });
            span.end = end.end;
        }
    }

    // Optional RECURSIVE keyword
    if let Some(tok) = parser.peek() {
        if tok.lexeme(parser.source).eq_ignore_ascii_case("RECURSIVE") {
            let rec_tok = parser
                .advance()
                .expect_invariant("RECURSIVE keyword should be available after peek");
            recursive_span = Some(rec_tok.span);
            span.end = rec_tok.span.end;
        }
    }

    // Databricks `PRIVATE` before `MATERIALIZED VIEW`: a pipeline's private
    // materialized view.
    let mut private_span: Option<Span> = None;
    if parser.word_at(parser.idx, "PRIVATE") && parser.word_at(parser.idx + 1, "MATERIALIZED") {
        let private = parser
            .advance()
            .expect_invariant("PRIVATE keyword should be available after peek");
        span.end = private.span.end;
        private_span = Some(private.span);
    }

    // Optional MATERIALIZED keyword (CREATE MATERIALIZED VIEW)
    // MATERIALIZED tokenizes as Identifier, not Keyword — match via lexeme
    if let Some(tok) = parser.peek() {
        if tok
            .lexeme(parser.source)
            .eq_ignore_ascii_case("MATERIALIZED")
        {
            let mat_tok = parser
                .advance()
                .expect_invariant("MATERIALIZED identifier should be available after peek");
            materialized_span = Some(mat_tok.span);
            span.end = mat_tok.span.end;
        }
    }

    // Expect VIEW keyword
    let view_tok = parser.advance().ok_or_else(|| {
        ParseError::new(
            parser.current_span(),
            ParseErrorKind::InvalidStatement {
                message: "CREATE VIEW requires VIEW keyword".to_string(),
            },
        )
    })?;
    if !view_tok.lexeme(parser.source).eq_ignore_ascii_case("VIEW") {
        return Err(ParseError::new(
            view_tok.span,
            ParseErrorKind::InvalidStatement {
                message: format!(
                    "Expected VIEW keyword, found {}",
                    Parser::token_description(view_tok, parser.source)
                ),
            },
        ));
    }
    let view_keyword_span = view_tok.span;
    span.end = view_tok.span.end;

    // Optional IF NOT EXISTS
    if let Some(tok) = parser.peek() {
        if tok.lexeme(parser.source).eq_ignore_ascii_case("IF") {
            let if_tok = parser
                .advance()
                .expect_invariant("IF keyword should be available after peek");
            if let Some(not_tok) = parser.peek() {
                if not_tok.lexeme(parser.source).eq_ignore_ascii_case("NOT") {
                    let _not_t = parser
                        .advance()
                        .expect_invariant("NOT keyword should be available after peek");
                    if let Some(exists_tok) = parser.peek() {
                        if exists_tok
                            .lexeme(parser.source)
                            .eq_ignore_ascii_case("EXISTS")
                        {
                            let ex = parser
                                .advance()
                                .expect_invariant("EXISTS keyword should be available after peek");
                            if_not_exists_span = Some(Span {
                                start: if_tok.span.start,
                                end: ex.span.end,
                            });
                            span.end = ex.span.end;
                        }
                    }
                }
            }
        }
    }

    // Capture view name up to '(' or AS or clause keywords
    let name_start_idx = parser.idx;
    // `IDENTIFIER(<expression>)` names the view by its argument.
    let identifier_call = parser.identifier_arguments_at(name_start_idx);
    if let Some((end, _)) = &identifier_call {
        parser.idx = *end;
    }
    while let Some(tok) = parser.peek().filter(|_| identifier_call.is_none()) {
        if parser.should_stop_scan_at_statement_start(tok) {
            break;
        }
        let lexeme = tok.lexeme(parser.source);
        let ends_name = matches!(
            tok.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                | TokenKind::Keyword(Keyword::As)
                | TokenKind::Keyword(Keyword::Partition)
                | TokenKind::Keyword(Keyword::Cluster)
                | TokenKind::Eof
                | TokenKind::Punctuation(crate::lexer::Punctuation::Semi)
                | TokenKind::Operator(crate::lexer::Operator::Pipe)
        ) || is_view_option_starter_lexeme(lexeme)
            // BigQuery OPTIONS is an Identifier — break if materialized view
            || (materialized_span.is_some() && lexeme.eq_ignore_ascii_case("OPTIONS"))
            // `OPTIONS (…)` / `TBLPROPERTIES (…)` written straight after the
            // name; at a name part's place the word is the name.
            || (parser.idx > name_start_idx
                && !matches!(
                    parser.tokens[parser.idx - 1].kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::Dot)
                )
                && ["OPTIONS", "TBLPROPERTIES"]
                    .iter()
                    .any(|w| lexeme.eq_ignore_ascii_case(w)));
        if ends_name {
            break;
        }
        if matches!(
            tok.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::Dot)
        ) {
            let _ = parser.advance();
            continue;
        }
        match parser.name_region_step(name_start_idx, parser.idx) {
            Some(next) => parser.idx = next,
            None => break,
        }
    }
    let name_end_idx = parser.idx;
    if name_end_idx > name_start_idx {
        let node_id = parser.id_gen.next();
        let mut read = parser.object_ref_of_range(name_start_idx, name_end_idx, node_id);
        if let Some((_, arguments)) = identifier_call {
            read.set_identifier_args(arguments);
        }
        span.end = read.span.end;
        name = Some(read);
    }

    // Optional column list starting with '('
    let mut column_list_id: Option<crate::syntax::SyntaxViewColumnListId> = None;
    if let Some(tok) = parser.peek() {
        if matches!(
            tok.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
        ) {
            // Parse column list using forward parsing
            let result = try_parse_view_column_list(parser)?;
            columns = result.0;
            column_list_id = result.1;
            columns_span = result.2;
            constraints = result.3;
            if let Some(cols_span) = columns_span {
                span.end = cols_span.end;
            }
        }
    }

    // Parse view-level options (policies, tags, etc.)
    // For materialized views, also stop at PARTITION BY, CLUSTER BY, and OPTIONS
    let options_start_idx = parser.idx;
    // The entries of `TBLPROPERTIES (…)`, before or after the clauses of a
    // materialized view.
    let mut tblproperties = Vec::new();
    // T-SQL's view attributes, in order.
    let mut attributes: Vec<crate::ast::AstViewAttribute> = Vec::new();
    while let Some(tok) = parser.peek() {
        // T-SQL's `WITH {ENCRYPTION | SCHEMABINDING | VIEW_METADATA} [, …]`.
        let listed = parser.words_end(parser.idx, &["WITH"]).and_then(|k| {
            let end = parser.comma_list_end(k, |j| {
                parser.any_words_end(
                    j,
                    &[&["ENCRYPTION"], &["SCHEMABINDING"], &["VIEW_METADATA"]],
                )
            })?;
            Some((k, end))
        });
        if let Some((first, end)) = listed {
            use crate::ast::AstViewAttribute as A;
            attributes.extend((first..end).filter_map(|at| {
                [
                    ("ENCRYPTION", A::Encryption),
                    ("SCHEMABINDING", A::SchemaBinding),
                    ("VIEW_METADATA", A::ViewMetadata),
                ]
                .into_iter()
                .find_map(|(word, attribute)| parser.word_at(at, word).then_some(attribute))
            }));
            parser.idx = end;
            continue;
        }
        if parser.should_stop_scan_at_statement_start(tok) {
            break;
        }
        match tok.kind {
            TokenKind::Keyword(Keyword::As)
            | TokenKind::Keyword(Keyword::Partition)
            | TokenKind::Keyword(Keyword::Cluster)
            | TokenKind::Keyword(Keyword::Using)
            | TokenKind::Eof
            | TokenKind::Punctuation(crate::lexer::Punctuation::Semi)
            | TokenKind::Operator(crate::lexer::Operator::Pipe) => break,
            _ if materialized_span.is_some()
                && tok.lexeme(parser.source).eq_ignore_ascii_case("OPTIONS") =>
            {
                break
            }
            _ => {
                // `TBLPROPERTIES (…)`, BigQuery's `OPTIONS (…)`.
                if ["OPTIONS", "TBLPROPERTIES"]
                    .iter()
                    .any(|w| tok.lexeme(parser.source).eq_ignore_ascii_case(w))
                {
                    parser.record_option_list_secrets(parser.idx + 1);
                }
                if tok
                    .lexeme(parser.source)
                    .eq_ignore_ascii_case("TBLPROPERTIES")
                {
                    tblproperties.extend(parser.property_list_entries(parser.idx + 1));
                }
                let _ = parser.advance();
            }
        }
    }
    let options_end_idx = parser.idx;

    // Capture full options span to prevent data loss
    let mut options_span = if options_end_idx > options_start_idx {
        let first = &parser.tokens[options_start_idx];
        let last = &parser.tokens[options_end_idx - 1];
        Some(Span {
            start: first.span.start,
            end: last.span.end,
        })
    } else {
        None
    };

    // Parse the view options
    let mut options = parse_create_view_options(parser, options_start_idx, options_end_idx);
    parser.record_tag_list_secrets(&options.tags);

    // Update span to include options
    if options_end_idx > options_start_idx {
        let last = &parser.tokens[options_end_idx - 1];
        span.end = last.span.end;
    }

    // ---- Materialized view specific clauses: PARTITION BY, CLUSTER BY, OPTIONS ----
    let mut partition_by_span: Option<Span> = None;
    let mut cluster_by_span: Option<Span> = None;
    let mut partition_keys: Vec<Span> = Vec::new();
    let mut cluster_keys: Vec<Span> = Vec::new();
    let mut bq_options_span: Option<Span> = None;

    if materialized_span.is_some() {
        // PARTITION BY expr (BigQuery)
        if let Some(tok) = parser.peek() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Partition)) {
                let part_idx = parser.idx;
                let part_tok = parser.advance().expect_invariant("PARTITION after peek");
                let part_start = part_tok.span.start;
                // Consume BY
                if let Some(by_tok) = parser.peek() {
                    if matches!(by_tok.kind, TokenKind::Keyword(Keyword::By)) {
                        parser.advance(); // consume BY
                    }
                }
                // Consume the partition expression — everything until CLUSTER, OPTIONS, AS, or ;
                while let Some(t) = parser.peek() {
                    match t.kind {
                        TokenKind::Keyword(Keyword::As)
                        | TokenKind::Keyword(Keyword::Cluster)
                        | TokenKind::Eof
                        | TokenKind::Punctuation(crate::lexer::Punctuation::Semi) => break,
                        _ if t.lexeme(parser.source).eq_ignore_ascii_case("OPTIONS") => break,
                        _ => {
                            parser.advance();
                        }
                    }
                }
                let part_end = parser.tokens[parser.idx.saturating_sub(1)].span.end;
                partition_keys = parser.partition_keys_at(part_idx, parser.idx);
                partition_by_span = Some(Span {
                    start: part_start,
                    end: part_end,
                });
                span.end = part_end;
            }
        }

        // CLUSTER BY (exprs) (BigQuery / Snowflake)
        if let Some(tok) = parser.peek() {
            if matches!(tok.kind, TokenKind::Keyword(Keyword::Cluster)) {
                let cluster_idx = parser.idx;
                let cluster_tok = parser.advance().expect_invariant("CLUSTER after peek");
                let cluster_start = cluster_tok.span.start;
                // Consume BY
                if let Some(by_tok) = parser.peek() {
                    if matches!(by_tok.kind, TokenKind::Keyword(Keyword::By)) {
                        parser.advance(); // consume BY
                    }
                }
                // Consume the cluster expression — may be parenthesized or comma-separated list
                // Stop at OPTIONS, AS, or ;
                let mut paren_depth: u32 = 0;
                while let Some(t) = parser.peek() {
                    match t.kind {
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                            paren_depth += 1;
                            parser.advance();
                        }
                        TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                            paren_depth = paren_depth.saturating_sub(1);
                            parser.advance();
                            if paren_depth == 0 {
                                break;
                            }
                        }
                        TokenKind::Keyword(Keyword::As)
                        | TokenKind::Eof
                        | TokenKind::Punctuation(crate::lexer::Punctuation::Semi)
                            if paren_depth == 0 =>
                        {
                            break
                        }
                        _ if paren_depth == 0
                            && t.lexeme(parser.source).eq_ignore_ascii_case("OPTIONS") =>
                        {
                            break
                        }
                        // BQ can have unparenthesized CLUSTER BY col1, col2 — stop at AS or OPTIONS
                        TokenKind::Keyword(Keyword::Partition) if paren_depth == 0 => break,
                        _ => {
                            parser.advance();
                        }
                    }
                }
                let cluster_end = parser.tokens[parser.idx.saturating_sub(1)].span.end;
                cluster_keys = parser
                    .parse_cluster_by_expressions(cluster_idx, parser.idx)
                    .unwrap_or_default()
                    .iter()
                    .map(|key| key.span())
                    .collect();
                cluster_by_span = Some(Span {
                    start: cluster_start,
                    end: cluster_end,
                });
                span.end = cluster_end;
            }
        }

        // OPTIONS(...) (BigQuery)
        // OPTIONS tokenizes as Identifier — match via lexeme
        if let Some(tok) = parser.peek() {
            if tok.lexeme(parser.source).eq_ignore_ascii_case("OPTIONS") {
                let options_tok = parser.advance().expect_invariant("OPTIONS after peek");
                let options_start = options_tok.span.start;
                parser.record_option_list_secrets(parser.idx);
                let entries = parser.property_list_entries(parser.idx);
                options.properties.extend(entries);
                // Consume parenthesized options list
                let mut paren_depth: u32 = 0;
                while let Some(t) = parser.peek() {
                    match t.kind {
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                            paren_depth += 1;
                            parser.advance();
                        }
                        TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                            paren_depth = paren_depth.saturating_sub(1);
                            parser.advance();
                            if paren_depth == 0 {
                                break;
                            }
                        }
                        TokenKind::Eof
                        | TokenKind::Punctuation(crate::lexer::Punctuation::Semi) => break,
                        _ => {
                            parser.advance();
                        }
                    }
                }
                let options_end = parser.tokens[parser.idx.saturating_sub(1)].span.end;
                bq_options_span = Some(Span {
                    start: options_start,
                    end: options_end,
                });
                span.end = options_end;
            }
        }
    }

    // After materialized-view-specific clauses (PARTITION BY, CLUSTER BY, OPTIONS),
    // there may be remaining view options like COMMENT = '...' that appear after
    // CLUSTER BY in Snowflake syntax. Reuse the existing options parser.
    if materialized_span.is_some() {
        let trailing_start = parser.idx;
        while let Some(tok) = parser.peek() {
            if parser.should_stop_scan_at_statement_start(tok) {
                break;
            }
            match tok.kind {
                TokenKind::Keyword(Keyword::As)
                | TokenKind::Eof
                | TokenKind::Punctuation(crate::lexer::Punctuation::Semi) => break,
                _ => {
                    if tok
                        .lexeme(parser.source)
                        .eq_ignore_ascii_case("TBLPROPERTIES")
                    {
                        tblproperties.extend(parser.property_list_entries(parser.idx + 1));
                    }
                    parser.advance();
                }
            }
        }
        let trailing_end = parser.idx;
        if trailing_end > trailing_start {
            // The options span covers these options too.
            options_span = Some(Span {
                start: options_span.map_or(parser.tokens[trailing_start].span.start, |options| {
                    options.start
                }),
                end: parser.tokens[trailing_end - 1].span.end,
            });
            let trailing = parse_create_view_options(parser, trailing_start, trailing_end);
            parser.record_tag_list_secrets(&trailing.tags);
            options = options.or(trailing);
            span.end = parser.tokens[trailing_end - 1].span.end;
        }
    }
    let row_access_policy_span = options.row_access_policy_span;
    let aggregation_policy_span = options.aggregation_policy_span;
    let join_policy_span = options.join_policy_span;
    let (row_access_policy, row_access_policy_columns) =
        PolicyClause::parts(options.row_access_policy);
    let (aggregation_policy, aggregation_entity_key) =
        PolicyClause::parts(options.aggregation_policy);
    let (join_policy, join_allowed_keys) = PolicyClause::parts(options.join_policy);
    let tag_span = options.tag_span;
    let tags = options.tags;
    let with_contact_span = options.with_contact_span;
    let contacts = options.contacts;
    let copies = options.copies;
    let data_metric_functions = options.data_metric_functions;
    let default_collation = options.default_collation;
    let change_tracking_span = options.change_tracking_span;
    let copy_grants_span = options.copy_grants_span;
    let comment_span = options.comment_span;
    let with_options_span = options.with_options_span;
    let with_options = options.with_options;
    let properties = options.properties;
    let storage_format = options.storage_format;
    let location = options.location;
    let comment = options.comment;
    let schema_mode = options.schema_mode;
    let nocopy_span = options.nocopy_span;
    if partition_keys.is_empty() {
        partition_keys = options.partition_keys;
    }
    let dist_style = options.dist_style;
    let dist_key_present = options.dist_key_present;
    let sort_key = options.sort_key;
    let backup = options.backup;
    let metrics = options.metrics;
    let metrics_language = options.metrics_language;

    // A temporary view backed by a data source, with no query.
    let source = take_view_data_source(parser);
    if let Some(source) = &source {
        span.end = source.span.end;
    } else {
        // Expect AS keyword
        let as_tok = parser.peek().ok_or_else(|| {
            ParseError::new(
                parser.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "CREATE VIEW requires AS keyword before query definition".to_string(),
                },
            )
        })?;
        if !as_tok.lexeme(parser.source).eq_ignore_ascii_case("AS") {
            return Err(ParseError::new(
                as_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected AS keyword in CREATE VIEW, found {}",
                        Parser::token_description(as_tok, parser.source)
                    ),
                },
            ));
        }
        parser.advance(); // consume AS
    }

    // A metric view's body: the document one literal holds (`'…'`,
    // `$$…$$`), no query.
    let metrics_body = metrics
        .and_then(|_| parser.one_literal_at(parser.idx))
        .and_then(|read| Some((parser.tokens_span(read.first, read.past)?, read.past)));
    let metrics_body = metrics_body.map(|(body, past)| {
        parser.idx = past;
        span.end = body.end;
        body
    });

    // Check for BigQuery AS REPLICA OF source_view variant
    // REPLICA tokenizes as Identifier — match via lexeme
    let mut replica_of_span: Option<Span> = None;
    let mut replica_of: Option<Box<crate::ast::AstTableRef>> = None;
    if materialized_span.is_some() {
        if let Some(tok) = parser.peek() {
            if tok.lexeme(parser.source).eq_ignore_ascii_case("REPLICA") {
                let replica_tok = parser.advance().expect_invariant("REPLICA after peek");
                let replica_start = replica_tok.span.start;
                // Consume OF keyword
                if let Some(of_tok) = parser.peek() {
                    if matches!(of_tok.kind, TokenKind::Keyword(Keyword::Of)) {
                        parser.advance(); // consume OF
                    }
                }
                // The source view's name (project.dataset.view): the table
                // whose rows the replica's are.
                if let Ok(name) = parser.parse_object_ref() {
                    replica_of = Some(Box::new(crate::parser::sql_stmt::build_table_ref(
                        parser.id_gen.next(),
                        name.span,
                        crate::ast::AstTableSource::Named(Box::new(name)),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )));
                }
                let replica_end = parser.tokens[parser.idx.saturating_sub(1)].span.end;
                replica_of_span = Some(Span {
                    start: replica_start,
                    end: replica_end,
                });
                span.end = replica_end;
            }
        }
    }

    // Parse query or skip if REPLICA OF was found
    let query_result: Option<Result<Box<AstStmt>, crate::ast::UnreadText>> =
        if replica_of_span.is_some() || source.is_some() || metrics_body.is_some() {
            // No query for REPLICA OF or a data source.
            None
        } else {
            // The query, a parenthesised one with its parentheses
            // (`AS (SELECT …) UNION (SELECT …)`).
            let query_start_idx = parser.idx;
            let query = parser.parse_statement();
            match query {
                Ok(stmt) => {
                    span.end = stmt.span().end;
                    Some(Ok(Box::new(stmt)))
                }
                Err(_) => {
                    // Fallback: capture unparsed query span
                    let mut query_end_idx = parser.idx;
                    while query_end_idx < parser.tokens.len() {
                        let tok = &parser.tokens[query_end_idx];
                        if parser.should_stop_scan_at_statement_start(tok) {
                            break;
                        }
                        if matches!(
                            tok.kind,
                            TokenKind::Eof
                                | TokenKind::Punctuation(crate::lexer::Punctuation::Semi)
                                | TokenKind::Operator(crate::lexer::Operator::Pipe)
                        ) {
                            break;
                        }
                        query_end_idx += 1;
                    }
                    if query_end_idx > query_start_idx {
                        let first = &parser.tokens[query_start_idx];
                        let last = &parser.tokens[query_end_idx - 1];
                        let query_span = Span {
                            start: first.span.start,
                            end: last.span.end,
                        };
                        span.end = query_span.end;
                        parser.idx = query_end_idx;
                        Some(Err(crate::ast::UnreadText { span: query_span }))
                    } else {
                        return Err(ParseError::new(
                            parser.current_span(),
                            ParseErrorKind::InvalidStatement {
                                message: "CREATE VIEW AS clause requires a SELECT statement"
                                    .to_string(),
                            },
                        ));
                    }
                }
            }
        };

    // Redshift late-binding view: trailing `WITH NO SCHEMA BINDING` after the query.
    // NO/SCHEMA/BINDING lex as identifiers, so match by lexeme. Use save/restore so a
    // partial match (e.g. a trailing CTE-style WITH) does not consume tokens.
    let mut with_no_schema_binding_span: Option<Span> = None;
    {
        let save_idx = parser.idx;
        let is_with = parser
            .peek_non_trivia()
            .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::With)))
            .unwrap_or(false);
        if is_with {
            let with_start = parser
                .advance()
                .expect_invariant("WITH after peek")
                .span
                .start;
            if let Some(no_tok) = parser.peek_non_trivia() {
                if no_tok.lexeme(parser.source).eq_ignore_ascii_case("NO") {
                    parser.advance(); // NO
                    if let Some(schema_tok) = parser.peek_non_trivia() {
                        if schema_tok
                            .lexeme(parser.source)
                            .eq_ignore_ascii_case("SCHEMA")
                        {
                            parser.advance(); // SCHEMA
                            if let Some(binding_tok) = parser.peek_non_trivia() {
                                if binding_tok
                                    .lexeme(parser.source)
                                    .eq_ignore_ascii_case("BINDING")
                                {
                                    let binding_end = binding_tok.span.end;
                                    parser.advance(); // BINDING
                                    with_no_schema_binding_span = Some(Span {
                                        start: with_start,
                                        end: binding_end,
                                    });
                                    span.end = binding_end;
                                }
                            }
                        }
                    }
                }
            }
        }
        if with_no_schema_binding_span.is_none() {
            parser.idx = save_idx;
        }
    }

    // PostgreSQL materialized view: trailing `WITH [NO] DATA` after the query.
    let with_data = parser.take_with_data();
    let with_data_clause_span = with_data.map(|(clause, _)| clause);
    let with_no_data = with_data.is_some_and(|(_, no_data)| no_data);
    if let Some(clause) = with_data_clause_span {
        span.end = clause.end;
    }

    // MySQL / PostgreSQL updatable view: trailing `WITH [CASCADED|LOCAL] CHECK
    // OPTION` after the query. CASCADED/LOCAL/OPTION lex as identifiers; match
    // by lexeme with save/restore so a partial match does not consume tokens.
    let mut with_check_option_span: Option<Span> = None;
    let mut with_check_option_mode: Option<AstViewCheckOptionMode> = None;
    {
        let save_idx = parser.idx;
        let is_with = parser
            .peek_non_trivia()
            .map(|t| matches!(t.kind, TokenKind::Keyword(Keyword::With)))
            .unwrap_or(false);
        if is_with {
            let with_start = parser
                .advance()
                .expect_invariant("WITH after peek")
                .span
                .start;
            let mut mode = AstViewCheckOptionMode::Default;
            if let Some(m_tok) = parser.peek_non_trivia() {
                if m_tok.lexeme(parser.source).eq_ignore_ascii_case("CASCADED") {
                    parser.advance(); // CASCADED
                    mode = AstViewCheckOptionMode::Cascaded;
                } else if m_tok.lexeme(parser.source).eq_ignore_ascii_case("LOCAL") {
                    parser.advance(); // LOCAL
                    mode = AstViewCheckOptionMode::Local;
                }
            }
            if let Some(check_tok) = parser.peek_non_trivia() {
                if check_tok
                    .lexeme(parser.source)
                    .eq_ignore_ascii_case("CHECK")
                {
                    parser.advance(); // CHECK
                    if let Some(option_tok) = parser.peek_non_trivia() {
                        if option_tok
                            .lexeme(parser.source)
                            .eq_ignore_ascii_case("OPTION")
                        {
                            let option_end = option_tok.span.end;
                            parser.advance(); // OPTION
                            with_check_option_span = Some(Span {
                                start: with_start,
                                end: option_end,
                            });
                            with_check_option_mode = Some(mode);
                            span.end = option_end;
                        }
                    }
                }
            }
        }
        if with_check_option_span.is_none() {
            parser.idx = save_idx;
        }
    }

    // Parse optional WITH ROW ACCESS POLICY after the query (view-specific syntax)
    // Note: According to Snowflake docs, ROW ACCESS POLICY goes BEFORE AS, not after
    // So this section is unused - the policy is already parsed in parse_create_view_options
    // Keeping this placeholder in case we find edge cases where it appears after SELECT

    // Use row policy from view options (parsed before AS clause)
    let final_row_access_policy_span = row_access_policy_span;

    let name = name.ok_or_else(|| {
        ParseError::new(
            parser.current_span(),
            ParseErrorKind::InvalidStatement {
                message: "CREATE VIEW requires view name".to_string(),
            },
        )
    })?;

    let stmt = AstCreateView {
        node_id: parser.id_gen.next(),
        span,
        keyword_span,
        or_clause: or_clause.clause(),
        secure_span,
        interactive_span,
        algorithm_span,
        definer,
        sql_security,
        temp_kind_span,
        global_temporary_span,
        volatile_span,
        recursive_span,
        view_keyword_span,
        if_not_exists_span,
        name,
        columns_span,
        column_list_id,
        columns,
        constraints,
        row_access_policy_span: final_row_access_policy_span,
        row_access_policy,
        row_access_policy_columns,
        aggregation_policy_span,
        aggregation_policy,
        join_policy_span,
        join_policy,
        tag_span,
        tags,
        with_contact_span,
        aggregation_entity_key,
        join_allowed_keys,
        contacts,
        copies,
        data_metric_functions,
        attributes,
        default_collation,
        change_tracking_span,
        copy_grants_span,
        comment_span,
        with_options_span,
        with_options,
        options_span,
        query: query_result,
        semicolon_token: None,
        tblproperties,
        // Materialized view extensions
        private_span,
        materialized_span,
        partition_by_span,
        cluster_by_span,
        partition_keys,
        cluster_keys,
        comment,
        schema_mode,
        nocopy_span,
        dist_style,
        dist_key_present,
        sort_key,
        backup,
        bq_options_span,
        properties,
        metrics: metrics.map(|with_metrics| crate::ast::AstViewMetrics {
            with_metrics,
            language: metrics_language,
            body: metrics_body,
        }),
        storage_format,
        location,
        replica_of_span,
        replica_of,
        source: source.map(Box::new),
        with_no_schema_binding_span,
        with_data_clause_span,
        with_no_data,
        with_check_option_span,
        with_check_option_mode,
    };

    Ok(AstStmt::CreateView(Box::new(stmt)))
}

/// A view's column list as read: its columns, its syntax node, its span,
/// and the constraints written among the columns.
type ViewColumnList = (
    Vec<AstCreateViewColumn>,
    Option<crate::syntax::SyntaxViewColumnListId>,
    Option<Span>,
    Vec<crate::ast::AstCreateTableConstraint>,
);

/// Parse view column list with forward parsing: (col1 [attrs], col2 [attrs], ...)
///
/// Returns: (ast_columns, syntax_id, full_span)
pub(crate) fn try_parse_view_column_list(
    parser: &mut Parser,
) -> crate::error::ParseResult<ViewColumnList> {
    use crate::syntax::SyntaxViewColumnList;

    // Expect opening paren
    let lparen_token_id = parser.current_token_id();
    let lparen = parser
        .advance()
        .ok_or_eof(parser.current_span(), vec!["(".to_string()])?;
    if !matches!(
        lparen.kind,
        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
    ) {
        return Err(ParseError::unexpected_token(
            lparen.span,
            vec!["(".to_string()],
            Parser::token_description(lparen, parser.source),
        ));
    }

    let mut ast_columns = Vec::new();
    let mut constraints = Vec::new();
    let mut syntax_column_ids = Vec::new();
    let mut comma_token_ids = Vec::new();

    // Parse columns until closing paren
    loop {
        // Check for closing paren
        if let Some(tok) = parser.peek() {
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            ) {
                break;
            }
        } else {
            return Err(ParseError::unexpected_eof(
                parser.current_span(),
                vec![")".to_string()],
            ));
        }

        // A constraint, read as a table's is; else one column definition
        let item = parser.idx;
        let end = view_item_end(parser, item);
        let constraint_span = parser
            .tokens_span(item, end)
            .filter(|_| parser.table_constraint_at(item, end));
        if let Some(full_span) = constraint_span {
            let (read, mut read_item) = parser.table_item_at(item, end);
            let details = read_item.constraints.pop();
            let expressions = parser.constraint_expressions(item, end);
            let key_options = parser.table_key_options(item);
            constraints.push(crate::ast::AstCreateTableConstraint {
                node_id: parser.id_gen.next(),
                full_span,
                details,
                expressions,
                key_options,
                unread: parser.unread_item_rest(item, read, end),
            });
            parser.idx = end;
        } else {
            let (ast_col, syntax_col_id) = try_parse_single_view_column(parser)?;
            ast_columns.push(ast_col);
            syntax_column_ids.push(syntax_col_id);
        }

        // Check for comma or closing paren
        if let Some(tok) = parser.peek() {
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
            ) {
                let comma_token_id = parser.current_token_id();
                parser.advance(); // consume comma
                comma_token_ids.push(comma_token_id);
            } else if !matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            ) {
                return Err(ParseError::unexpected_token(
                    tok.span,
                    vec![",".to_string(), ")".to_string()],
                    Parser::token_description(tok, parser.source),
                ));
            }
        }
    }

    // Consume closing paren
    let rparen_token_id = parser.current_token_id();
    let rparen = parser
        .advance()
        .ok_or_eof(parser.current_span(), vec![")".to_string()])?;

    let full_span = Span {
        start: lparen.span.start,
        end: rparen.span.end,
    };

    // Build syntax node
    let syntax_list = SyntaxViewColumnList {
        l_paren: lparen_token_id,
        r_paren: rparen_token_id,
        columns: syntax_column_ids,
        commas: comma_token_ids,
        span: full_span,
    };

    let syntax_id = parser.syntax_arena.alloc_view_column_list(syntax_list);

    Ok((ast_columns, Some(syntax_id), Some(full_span), constraints))
}

/// Parse a single view column definition with forward parsing
///
/// Syntax: column_name [COMMENT 'text'] [[WITH] MASKING POLICY name [USING (...)]]
///         [[WITH] PROJECTION POLICY name] [[WITH] TAG (...)]
///
/// Returns: (AstCreateViewColumn, SyntaxViewColumnId)
fn try_parse_single_view_column(
    parser: &mut Parser,
) -> crate::error::ParseResult<(AstCreateViewColumn, crate::syntax::SyntaxViewColumnId)> {
    use crate::syntax::{
        SyntaxViewColumn, SyntaxViewColumnComment, SyntaxViewColumnMaskingPolicy,
        SyntaxViewColumnProjectionPolicy, SyntaxViewColumnTag,
    };

    // Parse column name
    let item_start = parser.idx;
    let name_token_id = parser.current_token_id();
    let name_tok = parser
        .advance()
        .ok_or_eof(parser.current_span(), vec!["column name".to_string()])?;
    let column_start = name_tok.span.start;
    let name_span = name_tok.span;
    let mut unread: Option<crate::ast::UnreadText> = None;
    let mut column_end = name_tok.span.end;

    // A data source view's column may declare its type: `a INT [NOT NULL]`.
    let mut data_type: Option<Span> = None;
    let mut data_type_read: Option<crate::ast::AstDataType> = None;
    let mut not_null: Option<Span> = None;
    let typed = parser.peek().is_some_and(|tok| {
        !matches!(
            tok.kind,
            TokenKind::Punctuation(
                crate::lexer::Punctuation::Comma | crate::lexer::Punctuation::RParen
            )
        ) && !["COMMENT", "WITH", "MASKING", "PROJECTION", "TAG"]
            .iter()
            .any(|word| tok.lexeme(parser.source).eq_ignore_ascii_case(word))
    });
    if typed {
        let type_from = parser.idx;
        let type_start = parser.current_span().start;
        match (parser.parse_data_type(), parser.consumed_end()) {
            (Some(Ok(read)), Some(end)) => {
                data_type = Some(Span {
                    start: type_start,
                    end,
                });
                data_type_read = Some(read);
                column_end = end;
                if matches!(
                    parser.peek().map(|t| &t.kind),
                    Some(TokenKind::Keyword(crate::lexer::Keyword::Not))
                ) && matches!(
                    parser.peek_ahead(1).map(|t| &t.kind),
                    Some(TokenKind::Literal(crate::lexer::LiteralKind::Null))
                ) {
                    let not = parser.advance().expect_invariant("NOT checked above");
                    let null = parser.advance().expect_invariant("NULL checked above");
                    not_null = Some(Span {
                        start: not.span.start,
                        end: null.span.end,
                    });
                    column_end = null.span.end;
                }
            }
            (Some(Ok(_)) | Some(Err(_)) | None, _) => parser.idx = type_from,
        }
    }

    // Parse optional attributes
    let mut comment_span: Option<Span> = None;
    let mut comment: Option<Span> = None;
    let mut comment_id: Option<crate::syntax::SyntaxViewColumnCommentId> = None;
    let mut masking_policy_span: Option<Span> = None;
    let mut masking_policy_id: Option<crate::syntax::SyntaxViewColumnMaskingPolicyId> = None;
    let mut masking_policy: Option<AstObjectRef> = None;
    let mut masking_policy_using: Vec<Span> = Vec::new();
    let mut projection_policy_span: Option<Span> = None;
    let mut projection_policy: Option<AstObjectRef> = None;
    let mut projection_policy_id: Option<crate::syntax::SyntaxViewColumnProjectionPolicyId> = None;
    let mut tag_span: Option<Span> = None;
    let mut tags: Vec<AstTagRef> = Vec::new();
    let mut tag_id: Option<crate::syntax::SyntaxViewColumnTagId> = None;
    let mut mask: Option<Span> = None;
    let mut options_span: Option<Span> = None;
    let mut options: Vec<crate::ast::AstTableProperty> = Vec::new();

    while let Some(tok) = parser.peek() {
        // Stop at comma or closing paren
        if matches!(
            tok.kind,
            TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                | TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
        ) {
            break;
        }

        // COMMENT '<string>'
        if comment_id.is_none() && tok.lexeme(parser.source).eq_ignore_ascii_case("COMMENT") {
            let comment_keyword_id = parser.current_token_id();
            let comment_keyword = parser
                .advance()
                .expect_invariant("COMMENT keyword: checked in if-let above");

            if let Some(str_tok) = parser.peek() {
                if str_tok.kind.is_string_literal() {
                    let string_literal_id = parser.current_token_id();
                    let string_literal = parser
                        .advance()
                        .expect_invariant("string literal: verified by matches! check above");
                    column_end = string_literal.span.end;

                    let span = Span {
                        start: comment_keyword.span.start,
                        end: string_literal.span.end,
                    };
                    comment_span = Some(span);
                    comment = Some(string_literal.span);
                    let comment_node = SyntaxViewColumnComment {
                        comment_keyword: comment_keyword_id,
                        string_literal: string_literal_id,
                        span,
                    };
                    comment_id = Some(parser.syntax_arena.alloc_view_column_comment(comment_node));
                    continue;
                }
            }
            continue;
        }

        // [WITH] MASKING POLICY | PROJECTION POLICY | TAG
        if tok.lexeme(parser.source).eq_ignore_ascii_case("WITH") {
            if let Some(next_tok) = parser.peek_ahead(1) {
                // WITH MASKING POLICY
                if masking_policy_id.is_none()
                    && next_tok
                        .lexeme(parser.source)
                        .eq_ignore_ascii_case("MASKING")
                {
                    let with_keyword_id = parser.current_token_id();
                    let with_tok = parser
                        .advance()
                        .expect_invariant("WITH keyword: checked in outer if-let");
                    let attr_start = with_tok.span.start;

                    let masking_keyword_id = parser.current_token_id();
                    parser.advance(); // MASKING

                    if let Some(policy_tok) = parser.peek() {
                        if policy_tok
                            .lexeme(parser.source)
                            .eq_ignore_ascii_case("POLICY")
                        {
                            let policy_keyword_id = parser.current_token_id();
                            parser.advance(); // POLICY

                            if let Some(name_tok) = parser.peek() {
                                if parser.can_be_identifier_token(name_tok)
                                    || parser.object_name_end(parser.idx).is_some()
                                {
                                    let policy = parser.parse_object_ref()?;
                                    let policy_name = policy.span;
                                    let mut attr_end = policy.span.end;
                                    masking_policy = Some(policy);

                                    // Optional USING clause
                                    let mut using_keyword = None;
                                    let mut using_l_paren = None;
                                    let mut using_r_paren = None;

                                    if let Some(using_tok) = parser.peek() {
                                        if using_tok
                                            .lexeme(parser.source)
                                            .eq_ignore_ascii_case("USING")
                                        {
                                            using_keyword = Some(parser.current_token_id());
                                            parser.advance();

                                            if let Some(lparen_tok) = parser.peek() {
                                                if matches!(
                                                    lparen_tok.kind,
                                                    TokenKind::Punctuation(
                                                        crate::lexer::Punctuation::LParen
                                                    )
                                                ) {
                                                    using_l_paren = Some(parser.current_token_id());
                                                    masking_policy_using =
                                                        parser.column_spans_in_parens(parser.idx);
                                                    parser.advance();

                                                    // Skip to matching rparen
                                                    let mut depth = 1;
                                                    while depth > 0 {
                                                        if let Some(t) = parser.peek() {
                                                            if matches!(t.kind, TokenKind::Punctuation(crate::lexer::Punctuation::LParen)) {
                                                                depth += 1;
                                                            } else if matches!(t.kind, TokenKind::Punctuation(crate::lexer::Punctuation::RParen)) {
                                                                depth -= 1;
                                                                if depth == 0 {
                                                                    using_r_paren = Some(parser.current_token_id());
                                                                    let rparen = parser.advance().expect_invariant("WITH MASKING USING closing paren: verified RParen match above");
                                                                    attr_end = rparen.span.end;
                                                                    break;
                                                                }
                                                            }
                                                            parser.advance();
                                                        } else {
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    column_end = attr_end;
                                    let span = Span {
                                        start: attr_start,
                                        end: attr_end,
                                    };
                                    masking_policy_span = Some(span);
                                    let masking_node = SyntaxViewColumnMaskingPolicy {
                                        with_keyword: Some(with_keyword_id),
                                        masking_keyword: masking_keyword_id,
                                        policy_keyword: policy_keyword_id,
                                        policy_name,
                                        using_keyword,
                                        using_l_paren,
                                        using_r_paren,
                                        span,
                                    };
                                    masking_policy_id = Some(
                                        parser
                                            .syntax_arena
                                            .alloc_view_column_masking_policy(masking_node),
                                    );
                                    continue;
                                }
                            }
                        }
                    }
                    continue;
                } else if projection_policy_id.is_none()
                    && next_tok
                        .lexeme(parser.source)
                        .eq_ignore_ascii_case("PROJECTION")
                {
                    // WITH PROJECTION POLICY
                    let with_keyword_id = parser.current_token_id();
                    let with_tok = parser
                        .advance()
                        .expect_invariant("WITH keyword: checked in outer if-let");
                    let attr_start = with_tok.span.start;

                    let projection_keyword_id = parser.current_token_id();
                    parser.advance(); // PROJECTION

                    if let Some(policy_tok2) = parser.peek() {
                        if policy_tok2
                            .lexeme(parser.source)
                            .eq_ignore_ascii_case("POLICY")
                        {
                            let policy_keyword_id = parser.current_token_id();
                            parser.advance(); // POLICY

                            if let Some(name_tok) = parser.peek() {
                                if parser.can_be_identifier_token(name_tok)
                                    || parser.object_name_end(parser.idx).is_some()
                                {
                                    let policy = parser.parse_object_ref()?;
                                    let policy_name = policy.span;
                                    column_end = policy.span.end;
                                    projection_policy = Some(policy);

                                    let span = Span {
                                        start: attr_start,
                                        end: column_end,
                                    };
                                    projection_policy_span = Some(span);
                                    let projection_node = SyntaxViewColumnProjectionPolicy {
                                        with_keyword: Some(with_keyword_id),
                                        projection_keyword: projection_keyword_id,
                                        policy_keyword: policy_keyword_id,
                                        policy_name,
                                        span,
                                    };
                                    projection_policy_id = Some(
                                        parser
                                            .syntax_arena
                                            .alloc_view_column_projection_policy(projection_node),
                                    );
                                    continue;
                                }
                            }
                        }
                    }
                    continue;
                } else if tag_id.is_none()
                    && next_tok.lexeme(parser.source).eq_ignore_ascii_case("TAG")
                {
                    // WITH TAG
                    let with_keyword_id = parser.current_token_id();
                    let with_tok = parser
                        .advance()
                        .expect_invariant("WITH keyword: checked in outer if-let");
                    let attr_start = with_tok.span.start;

                    let tag_keyword_id = parser.current_token_id();
                    parser.advance(); // TAG

                    if let Some(lparen_tok) = parser.peek() {
                        if matches!(
                            lparen_tok.kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                        ) {
                            let l_paren_id = parser.current_token_id();
                            if let Some((_, read)) = parser
                                .parenthesised_tag_list_at(parser.idx, TagListShape::Assignments)
                            {
                                parser.record_tag_list_secrets(&read);
                                tags = read;
                            }
                            parser.advance();

                            let mut depth = 1;
                            let mut r_paren_id = None;
                            while depth > 0 {
                                if let Some(t) = parser.peek() {
                                    if matches!(
                                        t.kind,
                                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                                    ) {
                                        depth += 1;
                                    } else if matches!(
                                        t.kind,
                                        TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                                    ) {
                                        depth -= 1;
                                        if depth == 0 {
                                            r_paren_id = Some(parser.current_token_id());
                                            let rparen = parser.advance().expect_invariant(
                                                "closing paren: verified RParen match above",
                                            );
                                            column_end = rparen.span.end;
                                            break;
                                        }
                                    }
                                    parser.advance();
                                } else {
                                    break;
                                }
                            }

                            if let Some(r_paren) = r_paren_id {
                                let span = Span {
                                    start: attr_start,
                                    end: column_end,
                                };
                                tag_span = Some(span);
                                let tag_node = SyntaxViewColumnTag {
                                    with_keyword: Some(with_keyword_id),
                                    tag_keyword: tag_keyword_id,
                                    l_paren: l_paren_id,
                                    r_paren,
                                    span,
                                };
                                tag_id = Some(parser.syntax_arena.alloc_view_column_tag(tag_node));
                                continue;
                            }
                        }
                    }
                    continue;
                }
            }
        }

        // MASKING POLICY (without WITH)
        if masking_policy_id.is_none() && tok.lexeme(parser.source).eq_ignore_ascii_case("MASKING")
        {
            let masking_keyword_id = parser.current_token_id();
            let masking_tok = parser
                .advance()
                .expect_invariant("MASKING keyword: checked in if-let above");
            let attr_start = masking_tok.span.start;

            if let Some(policy_tok) = parser.peek() {
                if policy_tok
                    .lexeme(parser.source)
                    .eq_ignore_ascii_case("POLICY")
                {
                    let policy_keyword_id = parser.current_token_id();
                    parser.advance();

                    if let Some(name_tok) = parser.peek() {
                        if parser.can_be_identifier_token(name_tok)
                            || parser.object_name_end(parser.idx).is_some()
                        {
                            let policy = parser.parse_object_ref()?;
                            let policy_name = policy.span;
                            let mut attr_end = policy.span.end;
                            masking_policy = Some(policy);

                            // Optional USING clause
                            let mut using_keyword = None;
                            let mut using_l_paren = None;
                            let mut using_r_paren = None;

                            if let Some(using_tok) = parser.peek() {
                                if using_tok
                                    .lexeme(parser.source)
                                    .eq_ignore_ascii_case("USING")
                                {
                                    using_keyword = Some(parser.current_token_id());
                                    parser.advance();

                                    if let Some(lparen_tok) = parser.peek() {
                                        if matches!(
                                            lparen_tok.kind,
                                            TokenKind::Punctuation(
                                                crate::lexer::Punctuation::LParen
                                            )
                                        ) {
                                            using_l_paren = Some(parser.current_token_id());
                                            masking_policy_using =
                                                parser.column_spans_in_parens(parser.idx);
                                            parser.advance();

                                            let mut depth = 1;
                                            while depth > 0 {
                                                if let Some(t) = parser.peek() {
                                                    if matches!(
                                                        t.kind,
                                                        TokenKind::Punctuation(
                                                            crate::lexer::Punctuation::LParen
                                                        )
                                                    ) {
                                                        depth += 1;
                                                    } else if matches!(
                                                        t.kind,
                                                        TokenKind::Punctuation(
                                                            crate::lexer::Punctuation::RParen
                                                        )
                                                    ) {
                                                        depth -= 1;
                                                        if depth == 0 {
                                                            using_r_paren =
                                                                Some(parser.current_token_id());
                                                            let rparen = parser.advance().expect_invariant("USING closing paren: verified RParen match above");
                                                            attr_end = rparen.span.end;
                                                            break;
                                                        }
                                                    }
                                                    parser.advance();
                                                } else {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            column_end = attr_end;
                            let span = Span {
                                start: attr_start,
                                end: attr_end,
                            };
                            masking_policy_span = Some(span);
                            let masking_node = SyntaxViewColumnMaskingPolicy {
                                with_keyword: None,
                                masking_keyword: masking_keyword_id,
                                policy_keyword: policy_keyword_id,
                                policy_name,
                                using_keyword,
                                using_l_paren,
                                using_r_paren,
                                span,
                            };
                            masking_policy_id = Some(
                                parser
                                    .syntax_arena
                                    .alloc_view_column_masking_policy(masking_node),
                            );
                            continue;
                        }
                    }
                }
            }
            continue;
        }

        // PROJECTION POLICY (without WITH)
        if projection_policy_id.is_none()
            && tok.lexeme(parser.source).eq_ignore_ascii_case("PROJECTION")
        {
            let projection_keyword_id = parser.current_token_id();
            let projection_tok = parser
                .advance()
                .expect_invariant("PROJECTION keyword: checked in if-let above");
            let attr_start = projection_tok.span.start;

            if let Some(policy_tok) = parser.peek() {
                if policy_tok
                    .lexeme(parser.source)
                    .eq_ignore_ascii_case("POLICY")
                {
                    let policy_keyword_id = parser.current_token_id();
                    parser.advance();

                    if let Some(name_tok) = parser.peek() {
                        if parser.can_be_identifier_token(name_tok)
                            || parser.object_name_end(parser.idx).is_some()
                        {
                            let policy = parser.parse_object_ref()?;
                            let policy_name = policy.span;
                            column_end = policy.span.end;
                            projection_policy = Some(policy);

                            let span = Span {
                                start: attr_start,
                                end: column_end,
                            };
                            projection_policy_span = Some(span);
                            let projection_node = SyntaxViewColumnProjectionPolicy {
                                with_keyword: None,
                                projection_keyword: projection_keyword_id,
                                policy_keyword: policy_keyword_id,
                                policy_name,
                                span,
                            };
                            projection_policy_id = Some(
                                parser
                                    .syntax_arena
                                    .alloc_view_column_projection_policy(projection_node),
                            );
                            continue;
                        }
                    }
                }
            }
            continue;
        }

        // TAG (without WITH)
        if tag_id.is_none() && tok.lexeme(parser.source).eq_ignore_ascii_case("TAG") {
            let tag_keyword_id = parser.current_token_id();
            let tag_tok = parser
                .advance()
                .expect_invariant("TAG keyword: checked in if-let above");
            let attr_start = tag_tok.span.start;

            if let Some(lparen_tok) = parser.peek() {
                if matches!(
                    lparen_tok.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                ) {
                    let l_paren_id = parser.current_token_id();
                    if let Some((_, read)) =
                        parser.parenthesised_tag_list_at(parser.idx, TagListShape::Assignments)
                    {
                        parser.record_tag_list_secrets(&read);
                        tags = read;
                    }
                    parser.advance();

                    let mut depth = 1;
                    let mut r_paren_id = None;
                    while depth > 0 {
                        if let Some(t) = parser.peek() {
                            if matches!(
                                t.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                            ) {
                                depth += 1;
                            } else if matches!(
                                t.kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                            ) {
                                depth -= 1;
                                if depth == 0 {
                                    r_paren_id = Some(parser.current_token_id());
                                    let rparen = parser.advance().expect_invariant(
                                        "TAG closing paren: verified RParen match above",
                                    );
                                    column_end = rparen.span.end;
                                    break;
                                }
                            }
                            parser.advance();
                        } else {
                            break;
                        }
                    }

                    if let Some(r_paren) = r_paren_id {
                        let span = Span {
                            start: attr_start,
                            end: column_end,
                        };
                        tag_span = Some(span);
                        let tag_node = SyntaxViewColumnTag {
                            with_keyword: None,
                            tag_keyword: tag_keyword_id,
                            l_paren: l_paren_id,
                            r_paren,
                            span,
                        };
                        tag_id = Some(parser.syntax_arena.alloc_view_column_tag(tag_node));
                        continue;
                    }
                }
            }
            continue;
        }

        // BigQuery's `OPTIONS (…)`.
        if options_span.is_none() && tok.lexeme(parser.source).eq_ignore_ascii_case("OPTIONS") {
            let start = tok.span.start;
            if let Some(past) = parser.parens_end(parser.idx + 1) {
                parser.record_option_list_secrets(parser.idx + 1);
                options = parser.property_list_entries(parser.idx + 1);
                let end = parser.tokens[past - 1].span.end;
                options_span = Some(Span { start, end });
                column_end = end;
                parser.idx = past;
                continue;
            }
        }

        // Databricks' `MASK function [USING COLUMNS (…)]`.
        if masking_policy.is_none() {
            let start = tok.span.start;
            if let Some(clause) = parser.mask_function_at(parser.idx) {
                let end = parser.tokens[clause.next - 1].span.end;
                let span = Span { start, end };
                masking_policy = Some(clause.policy);
                masking_policy_using = clause.columns;
                masking_policy_span = Some(span);
                mask = Some(span);
                column_end = end;
                parser.idx = clause.next;
                continue;
            }
        }

        // Text the column's syntax does not write: the rest of the item,
        // kept as unread.
        let end = view_item_end(parser, parser.idx);
        unread = parser.unread_item_rest(item_start, parser.idx, end);
        if let Some(last) = end.checked_sub(1).and_then(|at| parser.tokens.get(at)) {
            column_end = column_end.max(last.span.end);
        }
        parser.idx = end;
        break;
    }

    // Build syntax node
    let column_span = Span {
        start: column_start,
        end: column_end,
    };

    let syntax_column = SyntaxViewColumn {
        name: name_token_id,
        data_type: data_type.map(|span| Span {
            start: span.start,
            end: not_null.map_or(span.end, |not_null| not_null.end),
        }),
        comment_id,
        masking_policy_id,
        projection_policy_id,
        tag_id,
        mask,
        options: options_span,
        span: column_span,
    };

    let syntax_id = parser.syntax_arena.alloc_view_column(syntax_column);

    // Build AST node
    let ast_column = AstCreateViewColumn {
        node_id: parser.id_gen.next(),
        name_span,
        data_type,
        data_type_read,
        not_null,
        comment_span,
        masking_policy_span,
        masking_policy,
        masking_policy_using,
        projection_policy_span,
        projection_policy,
        tag_span,
        tags,
        comment: comment.or_else(|| parser.options_description(&options)),
        options,
        full_span: column_span,
        unread,
    };

    Ok((ast_column, syntax_id))
}

/// The index of the `,` or `)` that ends the column-list item at `from`,
/// outside the item's own parentheses; where neither comes before the
/// statement ends, that end (a `;` or the end of the input).
fn view_item_end(parser: &Parser, from: usize) -> usize {
    use crate::lexer::Punctuation;
    let mut depth = 0usize;
    let mut at = from;
    while let Some(tok) = parser.tokens.get(at) {
        let is = |punctuation: Punctuation| tok.kind == TokenKind::Punctuation(punctuation);
        let ends_statement = is(Punctuation::Semi) || tok.kind == TokenKind::Eof;
        if ends_statement || (depth == 0 && (is(Punctuation::Comma) || is(Punctuation::RParen))) {
            return at;
        }
        if is(Punctuation::LParen) {
            depth += 1;
        } else if is(Punctuation::RParen) {
            depth -= 1;
        }
        at += 1;
    }
    at
}

/// The index past the value of the view option written `KEY = value`
/// whose value starts at `from`: the next option's key, outside
/// parentheses, ends it.
fn view_option_value_end(parser: &Parser, from: usize, end_idx: usize) -> usize {
    use crate::lexer::Punctuation;
    let mut depth = 0usize;
    let mut at = from;
    while at < end_idx {
        let tok = &parser.tokens[at];
        if depth == 0 && at > from {
            let lexeme = tok.lexeme(parser.source);
            if parser.assigned_option_at(at)
                || is_view_options_boundary(lexeme)
                || ["ROW", "WITH", "OPTIONS"]
                    .iter()
                    .any(|word| lexeme.eq_ignore_ascii_case(word))
            {
                return at;
            }
        }
        if tok.kind == TokenKind::Punctuation(Punctuation::LParen) {
            depth += 1;
        } else if tok.kind == TokenKind::Punctuation(Punctuation::RParen) {
            depth = depth.saturating_sub(1);
        }
        at += 1;
    }
    end_idx
}

/// Parse view-level options (policies, tags, change tracking, etc.)
fn parse_create_view_options(
    parser: &mut Parser,
    start_idx: usize,
    end_idx: usize,
) -> CreateViewOptions {
    let mut row_access_policy_span = None;
    let mut row_access_policy = None;
    let mut aggregation_policy_span = None;
    let mut aggregation_policy = None;
    let mut join_policy_span = None;
    let mut join_policy = None;
    let mut tag_span = None;
    let mut tags = Vec::new();
    let mut with_contact_span = None;
    let mut contacts = Vec::new();
    let mut copies = Vec::new();
    let mut data_metric_functions = Vec::new();
    let mut default_collation = None;
    let mut change_tracking_span = None;
    let mut copy_grants_span = None;
    let mut comment_span = None;
    let mut comment = None;
    let mut schema_mode = None;
    let mut nocopy_span = None;
    let mut partition_keys = Vec::new();
    let mut dist_style = None;
    let mut dist_key_present = false;
    let mut sort_key = None;
    let mut backup = None;
    let mut with_options_span = None;
    let mut with_options: Vec<AstObjectProperty> = Vec::new();
    let mut properties: Vec<crate::ast::AstTableProperty> = Vec::new();
    let mut storage_format = None;
    let mut location = None;
    let mut metrics = None;
    let mut metrics_language = None;

    let mut idx = start_idx;
    while idx < end_idx {
        let tok = &parser.tokens[idx];
        // Databricks' `WITH SCHEMA { BINDING | COMPENSATION | [TYPE] EVOLUTION }`.
        {
            use crate::ast::AstViewSchemaMode as M;
            let read = [
                (&["WITH", "SCHEMA", "BINDING"][..], M::Binding),
                (&["WITH", "SCHEMA", "COMPENSATION"][..], M::Compensation),
                (
                    &["WITH", "SCHEMA", "TYPE", "EVOLUTION"][..],
                    M::TypeEvolution,
                ),
                (&["WITH", "SCHEMA", "EVOLUTION"][..], M::Evolution),
            ]
            .into_iter()
            .find_map(|(words, mode)| Some((parser.words_end(idx, words)?, mode)))
            .filter(|&(past, _)| past <= end_idx);
            if let Some((past, mode)) = read {
                schema_mode = Some(mode);
                idx = past;
                continue;
            }
        }
        // Databricks' `NOCOPY *`.
        if let Some(past) = parser
            .words_end(idx, &["NOCOPY", "*"])
            .filter(|&past| past <= end_idx)
        {
            nocopy_span = parser.tokens_span(idx, past);
            idx = past;
            continue;
        }
        // Databricks' `DEFAULT COLLATION <collation>`.
        if let Some(at) = parser
            .words_end(idx, &["DEFAULT", "COLLATION"])
            .filter(|&at| at < end_idx)
        {
            if let Some((past, span)) = parser
                .name_span_at(at, crate::parser::core::NamePosition::Object)
                .filter(|(past, _)| *past <= end_idx)
            {
                default_collation = Some(span);
                idx = past;
                continue;
            }
        }
        // Snowflake's `[WITH] DATA METRIC FUNCTION (function ON (col, …), …)`.
        let metric_open = parser
            .any_words_end(
                idx,
                &[
                    &["WITH", "DATA", "METRIC", "FUNCTION"],
                    &["DATA", "METRIC", "FUNCTION"],
                ],
            )
            .filter(|&open| open < end_idx);
        if let Some(open) = metric_open {
            if let Some(past) = parser.parens_end(open).filter(|&past| past <= end_idx) {
                if let Some(read) = parser.metric_functions_in_parens(open) {
                    data_metric_functions = read;
                    idx = past;
                    continue;
                }
            }
        }
        // Databricks' metric view: `WITH METRICS LANGUAGE <name>`.
        if let Some(past) = parser
            .words_end(idx, &["WITH", "METRICS"])
            .filter(|&past| past <= end_idx)
        {
            metrics = parser.tokens_span(idx, past);
            idx = past;
            continue;
        }
        if parser.word_at(idx, "LANGUAGE") && idx + 1 < end_idx && parser.is_word_at(idx + 1) {
            metrics_language = Some(parser.tokens[idx + 1].span);
            idx += 2;
            continue;
        }
        // Redshift's `DISTSTYLE`, `DISTKEY`, `SORTKEY` and `BACKUP` of a
        // materialized view.
        if let Some((past, key)) = parser
            .storage_key_at(idx)
            .filter(|(past, _)| *past <= end_idx)
        {
            match key {
                StorageKey::DistStyle(style) => dist_style = Some(style),
                StorageKey::DistKey => dist_key_present = true,
                StorageKey::SortKey(spec) => sort_key = Some(spec),
                StorageKey::Backup(mode) => backup = Some(mode),
            }
            idx = past;
            continue;
        }
        // A materialized view's `PARTITIONED BY (…)`.
        if let Some(past) = parser
            .words_end(idx, &["PARTITIONED", "BY"])
            .and_then(|open| parser.parens_end(open))
            .filter(|&past| past <= end_idx)
        {
            partition_keys = parser.partition_keys_at(idx, past);
            idx = past;
            continue;
        }
        // Redshift's `USING <format>`, `LOCATION '…'` and `TABLE PROPERTIES
        // (…)` of a materialized view.
        if parser.word_at(idx, "USING") {
            if let Some((past, format)) = parser
                .name_span_at(idx + 1, crate::parser::core::NamePosition::Object)
                .filter(|(past, _)| *past <= end_idx)
            {
                storage_format = Some(format);
                idx = past;
                continue;
            }
        }
        if parser.word_at(idx, "LOCATION") && idx + 1 < end_idx {
            if let Some(path) = parser.string_literal_at(idx + 1) {
                location = Some(path);
                idx += 2;
                continue;
            }
        }
        if let Some(open) = parser
            .words_end(idx, &["TABLE", "PROPERTIES"])
            .filter(|&open| open < end_idx)
        {
            if let Some(past) = parser.parens_end(open).filter(|&past| past <= end_idx) {
                parser.record_property_list_secrets(open);
                properties.extend(parser.property_list_entries(open));
                idx = past;
                continue;
            }
        }
        // BigQuery's `OPTIONS (…)`: the view's properties.
        if tok.lexeme(parser.source).eq_ignore_ascii_case("OPTIONS")
            && parser.tokens.get(idx + 1).is_some_and(|next| {
                next.kind == TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            })
        {
            properties.extend(parser.property_list_entries(idx + 1));
            idx = parser.parens_end(idx + 1).unwrap_or(end_idx).min(end_idx);
            continue;
        }
        // An option written `KEY = value` is a property, whatever clause
        // below also reads it.
        if parser.assigned_option_at(idx) {
            let past = view_option_value_end(parser, idx + 2, end_idx);
            if let Some(span) = parser.tokens_span(idx, past) {
                properties.push(crate::ast::AstTableProperty {
                    span,
                    key_span: tok.span,
                    value: parser.expr_of_tokens(idx + 2, past),
                    value_span: parser.tokens_span(idx + 2, past),
                    options: parser.switched_options(idx + 2, past),
                    switch: parser.option_switch(idx + 2, past),
                });
            }
        }

        if tok.lexeme(parser.source).eq_ignore_ascii_case("ROW")
            || tok.lexeme(parser.source).eq_ignore_ascii_case("WITH")
        {
            // Check for ROW ACCESS POLICY or WITH ROW ACCESS POLICY
            let start = tok.span.start;
            let mut is_row_access = false;
            let mut temp_idx = idx;

            if tok.lexeme(parser.source).eq_ignore_ascii_case("WITH") {
                temp_idx += 1;
                if temp_idx < end_idx {
                    let next = &parser.tokens[temp_idx];
                    if next.lexeme(parser.source).eq_ignore_ascii_case("ROW") {
                        is_row_access = true;
                    }
                }
            } else if tok.lexeme(parser.source).eq_ignore_ascii_case("ROW") {
                is_row_access = true;
            }

            if is_row_access {
                // A row filter is the row access policy of Databricks.
                row_access_policy = parser
                    .row_access_policy_at(idx)
                    .or_else(|| parser.row_filter_at(idx));
                // Scan to end of policy clause (before next keyword)
                while idx < end_idx {
                    let t = &parser.tokens[idx];
                    if is_view_options_boundary(t.lexeme(parser.source)) {
                        break;
                    }
                    idx += 1;
                }
                let end = parser.tokens[idx.saturating_sub(1)].span.end;
                row_access_policy_span = Some(Span { start, end });
                continue;
            }

            // PostgreSQL view options: WITH ( option [= value], ... )
            if tok.lexeme(parser.source).eq_ignore_ascii_case("WITH")
                && idx + 1 < end_idx
                && matches!(
                    parser.tokens[idx + 1].kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                )
            {
                let close_idx = find_matching_paren(parser.tokens, idx + 2, end_idx);
                with_options.extend(view_option_entries(parser, idx + 2, close_idx));
                properties.extend(parser.property_list_entries(idx + 1));
                let end_tok_idx = close_idx.min(end_idx.saturating_sub(1));
                with_options_span = Some(Span {
                    start,
                    end: parser.tokens[end_tok_idx].span.end,
                });
                idx = close_idx + 1;
                continue;
            }
        }

        if tok
            .lexeme(parser.source)
            .eq_ignore_ascii_case("AGGREGATION")
        {
            let start = tok.span.start;
            aggregation_policy = parser.aggregation_policy_at(idx);
            match aggregation_policy
                .as_ref()
                .filter(|clause| clause.next <= end_idx)
            {
                // The clause ends where its reader stops.
                Some(clause) => idx = clause.next,
                None => {
                    while idx < end_idx {
                        let t = &parser.tokens[idx];
                        if is_view_options_boundary_agg(t.lexeme(parser.source)) {
                            break;
                        }
                        idx += 1;
                    }
                }
            }
            let end = parser.tokens[idx.saturating_sub(1)].span.end;
            aggregation_policy_span = Some(Span { start, end });
            continue;
        }

        if tok.lexeme(parser.source).eq_ignore_ascii_case("JOIN") {
            // Check if this is "JOIN POLICY" not a query JOIN
            let start = tok.span.start;
            let temp_idx = idx + 1;
            if temp_idx < end_idx {
                let next = &parser.tokens[temp_idx];
                if next.lexeme(parser.source).eq_ignore_ascii_case("POLICY") {
                    join_policy = parser.join_policy_at(idx);
                    match join_policy.as_ref().filter(|clause| clause.next <= end_idx) {
                        // The clause ends where its reader stops.
                        Some(clause) => idx = clause.next,
                        None => {
                            while idx < end_idx {
                                let t = &parser.tokens[idx];
                                if is_view_options_boundary_join(t.lexeme(parser.source)) {
                                    break;
                                }
                                idx += 1;
                            }
                        }
                    }
                    let end = parser.tokens[idx.saturating_sub(1)].span.end;
                    join_policy_span = Some(Span { start, end });
                    continue;
                }
            }
        }

        if tok.lexeme(parser.source).eq_ignore_ascii_case("TAG") {
            // The clause starts at a `WITH` written before `TAG`.
            let start = match idx.checked_sub(1).filter(|&prev| prev >= start_idx) {
                Some(prev)
                    if parser.tokens[prev]
                        .lexeme(parser.source)
                        .eq_ignore_ascii_case("WITH") =>
                {
                    parser.tokens[prev].span.start
                }
                Some(_) | None => tok.span.start,
            };
            idx += 1;
            // Find opening paren, then use helper to find matching close
            while idx < end_idx {
                let t = &parser.tokens[idx];
                if matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                ) {
                    idx = match parser.parenthesised_tag_list_at(idx, TagListShape::Assignments) {
                        Some((next, read)) => {
                            tags = read;
                            next
                        }
                        None => find_matching_paren(parser.tokens, idx + 1, end_idx) + 1,
                    };
                    break;
                }
                idx += 1;
            }
            let end = parser.tokens[idx.saturating_sub(1)].span.end;
            tag_span = Some(Span { start, end });
            continue;
        }

        if tok.lexeme(parser.source).eq_ignore_ascii_case("CONTACT") {
            let start = tok.span.start;
            idx += 1;
            if idx < end_idx
                && matches!(
                    parser.tokens[idx].kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                )
            {
                contacts = parser.contacts_in_parens(idx).unwrap_or_default();
                let close_idx = find_matching_paren(parser.tokens, idx + 1, end_idx);
                idx = close_idx + 1;
            }
            let end = parser.tokens[idx.saturating_sub(1)].span.end;
            with_contact_span = Some(Span { start, end });
            continue;
        }

        if tok
            .lexeme(parser.source)
            .eq_ignore_ascii_case("CHANGE_TRACKING")
        {
            let start = tok.span.start;
            idx += 1;
            // CHANGE_TRACKING = TRUE/FALSE
            while idx < end_idx {
                let t = &parser.tokens[idx];
                if t.lexeme(parser.source).eq_ignore_ascii_case("TRUE")
                    || t.lexeme(parser.source).eq_ignore_ascii_case("FALSE")
                {
                    idx += 1;
                    break;
                }
                idx += 1;
            }
            let end = parser.tokens[idx.saturating_sub(1)].span.end;
            change_tracking_span = Some(Span { start, end });
            continue;
        }

        if tok.lexeme(parser.source).eq_ignore_ascii_case("COPY") {
            if let Some((past, read)) = parser
                .copied_metadata_at(idx)
                .filter(|(past, _)| *past <= end_idx)
            {
                if read.contains(&crate::ast::AstCopiedMetadata::Grants) {
                    copy_grants_span = parser.tokens_span(idx, past);
                }
                copies = read;
                idx = past;
                continue;
            }
            let start = tok.span.start;
            idx += 1;
            if idx < end_idx {
                let next = &parser.tokens[idx];
                if next.lexeme(parser.source).eq_ignore_ascii_case("GRANTS") {
                    idx += 1;
                    let end = parser.tokens[idx - 1].span.end;
                    copy_grants_span = Some(Span { start, end });
                    continue;
                }
                // `COPY = (GRANTS, TAGS)`: what the replaced view's copy
                // keeps, `GRANTS` among them.
                if next.kind == TokenKind::Operator(crate::lexer::Operator::Eq) {
                    let open = idx + 1;
                    if let Some(past) = parser.parens_end(open).filter(|&past| past <= end_idx) {
                        if (open + 1..past).any(|at| parser.word_at(at, "GRANTS")) {
                            copy_grants_span = parser.tokens_span(idx - 1, past);
                        }
                        idx = past;
                        continue;
                    }
                }
            }
        }

        if tok.lexeme(parser.source).eq_ignore_ascii_case("COMMENT") {
            let start = tok.span.start;
            idx += 1;
            // COMMENT = 'string'
            while idx < end_idx {
                let t = &parser.tokens[idx];
                if t.kind.is_string_literal() {
                    comment = Some(t.span);
                    idx += 1;
                    break;
                }
                idx += 1;
            }
            let end = parser.tokens[idx.saturating_sub(1)].span.end;
            comment_span = Some(Span { start, end });
            continue;
        }

        idx += 1;
    }

    CreateViewOptions {
        row_access_policy_span,
        row_access_policy,
        aggregation_policy_span,
        aggregation_policy,
        join_policy_span,
        join_policy,
        tag_span,
        tags,
        with_contact_span,
        contacts,
        copies,
        data_metric_functions,
        default_collation,
        change_tracking_span,
        copy_grants_span,
        comment_span,
        comment,
        schema_mode,
        nocopy_span,
        partition_keys,
        dist_style,
        dist_key_present,
        sort_key,
        backup,
        with_options_span,
        with_options,
        properties,
        storage_format,
        location,
        metrics,
        metrics_language,
    }
}

// =============================================================================
// Parser methods - CREATE VIEW parsing
// =============================================================================

impl Parser<'_> {
    // Wrapper method that delegates to the standalone function above.

    pub(crate) fn try_parse_create_view_stmt_with_parser(
        &mut self,
    ) -> crate::error::ParseResult<AstStmt> {
        try_parse_create_view_stmt_with_parser(self)
    }
}
