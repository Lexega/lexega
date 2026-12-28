// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

// CREATE TABLE statement parsing
// Extracted from core.rs to reduce monolithic file size

use crate::ast::{
    AstCreateTable, AstCreateTableColumn, AstCreateTableConstraint, AstCreateTableVariant, AstExpr,
    AstObjectRef, AstStmt, AstTableElements,
};
use crate::ast::{AstOrClause, AstOrWord};
use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResult, ParseResultExt};
use crate::lexer::{Keyword, Span, TokenKind};
use crate::parser::core::{ends_statement, Parser};
use crate::parser::tag::TagListShape;

/// Helper function to check if a token starts a table option
#[inline]
fn is_table_option_starter(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("CLUSTER")
        || lexeme.eq_ignore_ascii_case("PARTITION")
        || lexeme.eq_ignore_ascii_case("COPY")
        || lexeme.eq_ignore_ascii_case("DATA_RETENTION_TIME_IN_DAYS")
        || lexeme.eq_ignore_ascii_case("MAX_DATA_EXTENSION_TIME_IN_DAYS")
        || lexeme.eq_ignore_ascii_case("ENABLE_SCHEMA_EVOLUTION")
        || lexeme.eq_ignore_ascii_case("CHANGE_TRACKING")
        || lexeme.eq_ignore_ascii_case("DEFAULT_DDL_COLLATION")
        || lexeme.eq_ignore_ascii_case("ROW")
        || lexeme.eq_ignore_ascii_case("AGGREGATION")
        || lexeme.eq_ignore_ascii_case("JOIN")
        || lexeme.eq_ignore_ascii_case("STORAGE")
        || lexeme.eq_ignore_ascii_case("TAG")
        || lexeme.eq_ignore_ascii_case("WITH")
        || lexeme.eq_ignore_ascii_case("COMMENT")
        // Databricks Delta table properties.
        || lexeme.eq_ignore_ascii_case("TBLPROPERTIES")
        // Redshift physical-layout options.
        || lexeme.eq_ignore_ascii_case("DISTSTYLE")
        || lexeme.eq_ignore_ascii_case("DISTKEY")
        || lexeme.eq_ignore_ascii_case("SORTKEY")
        || lexeme.eq_ignore_ascii_case("COMPOUND")
        || lexeme.eq_ignore_ascii_case("INTERLEAVED")
        || lexeme.eq_ignore_ascii_case("BACKUP")
}

/// Whether `tok` ends a `CREATE TABLE`'s text: its `;`, the end of the input,
/// or the operator that pipes one statement's result into the next.
fn ends_table_text(tok: &crate::lexer::Token) -> bool {
    ends_statement(tok) || matches!(tok.kind, TokenKind::Operator(crate::lexer::Operator::Pipe))
}

/// Helper to check if a lexeme is a column tail clause keyword
#[inline]
/// Storage keyword closing a generated-column expression:
/// MySQL `VIRTUAL`/`STORED`, PG `STORED`, MSSQL `PERSISTED`.
pub(crate) fn is_generated_storage_lexeme(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("VIRTUAL")
        || lexeme.eq_ignore_ascii_case("STORED")
        || lexeme.eq_ignore_ascii_case("PERSISTED")
}

/// The column options of one or more words that are no constraint.
const PLAIN_COLUMN_WORDS: &[&[&str]] = &[
    &["NOT", "NULL", "NO", "INHERIT"],
    &["NOT", "NULL"],
    &["NULL"],
    &["VISIBLE"],
    &["AUTO_INCREMENT"],
    &["SERIAL", "DEFAULT", "VALUE"],
    &["UNSIGNED"],
    &["SIGNED"],
    &["ZEROFILL"],
    &["BINARY"],
    &["ASCII"],
    &["UNICODE"],
    &["SPARSE"],
    &["FILESTREAM"],
    &["ROWGUIDCOL"],
    &["PERSISTED"],
    &["VIRTUAL"],
    &["STORED"],
    &["COLUMN_SET", "FOR", "ALL_SPARSE_COLUMNS"],
    &["DISTKEY"],
    &["SORTKEY"],
    &["ORDER"],
    &["NOORDER"],
    &["WITH", "OPTIONS"],
    &["WITH", "VALUES"],
];

/// What a column option is ([`Parser::column_option_at`]).
enum ColumnOption {
    /// An option that is no constraint and the column keeps no part of.
    Plain,
    Constraint(crate::ast::AstConstraintDetails),
    /// The state of the constraint before it.
    State(crate::ast::AstConstraintState),
    /// T-SQL `HIDDEN`, MySQL `INVISIBLE`.
    Hidden(Span),
    /// The entries of T-SQL's `ENCRYPTED WITH (…)`.
    Encrypted(Vec<crate::ast::AstTableProperty>),
    /// The collation of `COLLATE <collation>`.
    Collation(Span),
    /// The entries of BigQuery's `OPTIONS (…)`.
    Options(Vec<crate::ast::AstTableProperty>),
    /// `GENERATED {ALWAYS | BY DEFAULT} AS IDENTITY [(…)]`.
    Identity(crate::ast::AstIdentityGeneration),
    /// T-SQL `GENERATED ALWAYS AS ROW START` and the like.
    Period(crate::ast::AstGeneratedPeriod),
}

/// What a column's options say, as the walk over them reads it
/// ([`Parser::table_item_at`]): its own constraints, and what else it keeps.
#[derive(Default)]
pub(crate) struct ColumnRead {
    pub(crate) constraints: Vec<crate::ast::AstConstraintDetails>,
    pub(crate) hidden: Option<Span>,
    pub(crate) encryption: Vec<crate::ast::AstTableProperty>,
    pub(crate) collation: Option<Span>,
    pub(crate) options: Vec<crate::ast::AstTableProperty>,
    pub(crate) identity_generation: Option<crate::ast::AstIdentityGeneration>,
    pub(crate) generated_period: Option<crate::ast::AstGeneratedPeriod>,
    /// `NOT FOR REPLICATION` read where no constraint precedes it: the
    /// identity's.
    pub(crate) not_for_replication: bool,
}

/// Adds to `state` what `later`, read after it, writes.
fn add_constraint_state(
    state: &mut crate::ast::AstConstraintState,
    later: crate::ast::AstConstraintState,
) {
    let crate::ast::AstConstraintState {
        enforced,
        deferrable,
        initially_deferred,
        rely,
        enabled,
        validated,
        not_for_replication,
        no_inherit,
        comment,
    } = later;
    state.enforced = enforced.or(state.enforced);
    state.deferrable = deferrable.or(state.deferrable);
    state.initially_deferred = initially_deferred.or(state.initially_deferred);
    state.rely = rely.or(state.rely);
    state.enabled = enabled.or(state.enabled);
    state.validated = validated.or(state.validated);
    state.not_for_replication |= not_for_replication;
    state.no_inherit |= no_inherit;
    state.comment = comment.or(state.comment);
}

/// The columns of a constraint's `(…)` list
/// ([`Parser::constraint_columns_at`]).
#[derive(Default)]
pub(crate) struct ConstraintColumns {
    pub(crate) columns: Vec<Span>,
    /// The column written with Databricks' `TIMESERIES`.
    pub(crate) timeseries: Option<Span>,
}

pub(crate) fn is_column_tail_clause_lexeme(lexeme: &str) -> bool {
    lexeme.eq_ignore_ascii_case("DEFAULT")
        || lexeme.eq_ignore_ascii_case("NOT")
        || lexeme.eq_ignore_ascii_case("CONSTRAINT")
        || lexeme.eq_ignore_ascii_case("PRIMARY")
        || lexeme.eq_ignore_ascii_case("UNIQUE")
        || lexeme.eq_ignore_ascii_case("FOREIGN")
        || lexeme.eq_ignore_ascii_case("CHECK")
        || lexeme.eq_ignore_ascii_case("REFERENCES")
        || lexeme.eq_ignore_ascii_case("MASKING")
        || lexeme.eq_ignore_ascii_case("TAG")
        || lexeme.eq_ignore_ascii_case("COMMENT")
        || lexeme.eq_ignore_ascii_case("COLLATE")
        || lexeme.eq_ignore_ascii_case("IDENTITY")
        || lexeme.eq_ignore_ascii_case("AUTOINCREMENT")
        || lexeme.eq_ignore_ascii_case("AUTO_INCREMENT")
}

/// How the end of a column's default, or of what it is generated from, is
/// found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ColumnValue {
    /// Its expression is parsed, where the column's reader parses it too.
    Expression,
    /// A literal, a name with or without arguments, or parentheses: by its
    /// tokens.
    Literal,
}

/// A policy clause as read: the policy's name and the columns of the list
/// written after it.
pub(crate) struct PolicyClause {
    /// The index past the clause.
    pub(crate) next: usize,
    /// The index past the policy's name.
    pub(crate) named: usize,
    pub(crate) policy: AstObjectRef,
    pub(crate) columns: Vec<Span>,
}

/// An option whose value is a text ([`Parser::option_value`]).
struct TextOption {
    /// The whole entry.
    span: Span,
    /// The string literal it is; `None` for any other expression, whose text
    /// is not known.
    text: Option<Span>,
}

impl PolicyClause {
    /// The policy and columns of `clause`, empty where none was read.
    pub(crate) fn parts(clause: Option<Self>) -> (Option<AstObjectRef>, Vec<Span>) {
        clause
            .map(|c| (Some(c.policy), c.columns))
            .unwrap_or_default()
    }
}

/// The policies a table's options name.
#[derive(Default)]
struct TablePolicies {
    row_access: Option<PolicyClause>,
    aggregation: Option<PolicyClause>,
    join: Option<PolicyClause>,
    row_filter: Option<PolicyClause>,
    storage_lifecycle: Option<PolicyClause>,
}

impl TablePolicies {
    /// `self`, each policy it does not hold taken from `other`.
    fn or(self, other: Self) -> Self {
        Self {
            row_access: self.row_access.or(other.row_access),
            aggregation: self.aggregation.or(other.aggregation),
            join: self.join.or(other.join),
            row_filter: self.row_filter.or(other.row_filter),
            storage_lifecycle: self.storage_lifecycle.or(other.storage_lifecycle),
        }
    }
}

/// `held`, or `other` where `held` is empty.
fn first_listed<T>(held: Vec<T>, other: Vec<T>) -> Vec<T> {
    if held.is_empty() {
        other
    } else {
        held
    }
}

/// `span`, widened to cover `held` where one is held.
fn joined(held: Option<Span>, span: Span) -> Span {
    held.map_or(span, |held| Span {
        start: held.start.min(span.start),
        end: held.end.max(span.end),
    })
}

/// A `PARTITION OF parent …` clause as read.
pub(crate) struct PartitionOfClause {
    /// The index past the clause: its column list and its bound.
    pub(crate) next: usize,
    pub(crate) parent: AstObjectRef,
    /// The `(` of its column list, where one is written.
    pub(crate) columns_open: Option<usize>,
    pub(crate) bound: Option<crate::ast::AstPartitionBound>,
}

/// The tables the options of a table name as its sources.
#[derive(Default)]
struct TableSources {
    copy: Option<AstObjectRef>,
    partition_of: Option<AstObjectRef>,
    partition_bound: Option<crate::ast::AstPartitionBound>,
    inherits: Vec<AstObjectRef>,
    union_of: Vec<AstObjectRef>,
}

impl TableSources {
    /// `self`, each source it does not hold taken from `other`.
    fn or(self, other: Self) -> Self {
        Self {
            copy: self.copy.or(other.copy),
            partition_of: self.partition_of.or(other.partition_of),
            partition_bound: self.partition_bound.or(other.partition_bound),
            inherits: first_listed(self.inherits, other.inherits),
            union_of: first_listed(self.union_of, other.union_of),
        }
    }
}

/// What a Hive storage clause sets; `properties` is the `(` of its `WITH
/// SERDEPROPERTIES`, where written.
pub(crate) enum HiveFormat {
    Delimited(Vec<crate::ast::AstRowDelimiter>),
    Serde {
        class: Span,
        properties: Option<usize>,
    },
    StoredAs(Span),
    InputOutput {
        input: Span,
        output: Span,
    },
    Handler {
        class: Span,
        properties: Option<usize>,
    },
}

/// A Redshift storage option of a table or a materialized view.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StorageKey {
    /// `DISTSTYLE { EVEN | KEY | ALL | AUTO }`
    DistStyle(crate::ast::AstDistStyle),
    /// `DISTKEY (column)`
    DistKey,
    /// `[COMPOUND | INTERLEAVED] SORTKEY (…)`, `SORTKEY AUTO`
    SortKey(crate::ast::AstSortKeySpec),
    /// `BACKUP { YES | NO }`
    Backup(crate::ast::AstBackupMode),
}

/// The clauses of a `CREATE TABLE`'s options, each read once.
///
/// The span of a clause that an option word opens runs from that word to
/// the next one written outside parentheses ([`is_table_option_starter`]),
/// or to the end of the options.
#[derive(Default)]
struct TableOptionClauses {
    cluster_by_span: Option<Span>,
    cluster_by_exprs: Option<Vec<AstExpr>>,
    copy_grants_span: Option<Span>,
    copy_tags_span: Option<Span>,
    data_retention_time_in_days_span: Option<Span>,
    max_data_extension_time_in_days_span: Option<Span>,
    default_ddl_collation_span: Option<Span>,
    /// `ROW ACCESS POLICY` or `ROW FILTER` written without `WITH`.
    row_access_policy_span: Option<Span>,
    /// `WITH ROW ACCESS POLICY`, `WITH ROW FILTER`.
    with_row_access_policy_span: Option<Span>,
    aggregation_policy_span: Option<Span>,
    join_policy_span: Option<Span>,
    storage_lifecycle_policy_span: Option<Span>,
    tag_span: Option<Span>,
    tags: Vec<crate::ast::AstTagRef>,
    enable_schema_evolution_span: Option<Span>,
    comment: Option<crate::ast::AstTableComment>,
    /// The `WITH <option>` clause no other field holds.
    with_contact_span: Option<Span>,
    contacts: Vec<crate::ast::AstContact>,
    copies: Vec<crate::ast::AstCopiedMetadata>,
    default_collation: Option<Span>,
    partition_layout: Option<crate::ast::AstPartitionLayout>,
    start_transaction_span: Option<Span>,
    /// T-SQL's `AS FILETABLE`, `AS NODE`, `AS EDGE`.
    written_kind: Option<crate::ast::AstTableKind>,
    bucketing: Option<crate::ast::AstBucketing>,
    row_format: Option<crate::ast::AstRowFormat>,
    stored_as: Option<crate::ast::AstStoredAs>,
    change_tracking_span: Option<Span>,
    /// `PARTITION BY …` and `PARTITION OF …`, joined where both are written.
    partition_by_span: Option<Span>,
    /// The keys of `PARTITIONED BY (…)` or `PARTITION BY …`.
    partition_keys: Vec<Span>,
    /// The columns a `PARTITIONED BY (name type …)` adds to the table.
    partition_columns: Vec<AstCreateTableColumn>,
    dist_style: Option<crate::ast::AstDistStyle>,
    dist_key_present: bool,
    sort_key: Option<crate::ast::AstSortKeySpec>,
    backup: Option<crate::ast::AstBackupMode>,
    /// The string of `LOCATION '…'`.
    location: Option<Span>,
    /// The credential `LOCATION '…' WITH (CREDENTIAL <name>)` names.
    location_credential: Option<Span>,
    /// The name `USING` gives.
    data_source: Option<Span>,
    tblproperties: Vec<crate::ast::AstTableProperty>,
    /// An `OPTIONS (…)`: a data source's where `USING` names one, else the
    /// table's own properties.
    source_options: Vec<crate::ast::AstTableProperty>,
    /// The options written `KEY = value`.
    properties: Vec<crate::ast::AstTableProperty>,
    /// MySQL's `IGNORE` / `REPLACE` before the query.
    duplicates: Option<crate::ast::AstDuplicateRows>,
    /// PostgreSQL's `ON COMMIT …`.
    on_commit: Option<crate::ast::AstOnCommit>,
    /// The type `OF type` makes the table of.
    of_type: Option<AstObjectRef>,
    /// The items of the list after `OF type` or `PARTITION OF parent`:
    /// `column [WITH OPTIONS] constraint …` and table constraints.
    typed_elements: Option<AstTableElements>,
    policies: TablePolicies,
    sources: TableSources,
}

impl TableOptionClauses {
    /// `self`, each clause it does not hold taken from `other`.
    fn or(self, other: Self) -> Self {
        Self {
            cluster_by_span: self.cluster_by_span.or(other.cluster_by_span),
            cluster_by_exprs: self.cluster_by_exprs.or(other.cluster_by_exprs),
            copy_grants_span: self.copy_grants_span.or(other.copy_grants_span),
            copy_tags_span: self.copy_tags_span.or(other.copy_tags_span),
            data_retention_time_in_days_span: self
                .data_retention_time_in_days_span
                .or(other.data_retention_time_in_days_span),
            max_data_extension_time_in_days_span: self
                .max_data_extension_time_in_days_span
                .or(other.max_data_extension_time_in_days_span),
            default_ddl_collation_span: self
                .default_ddl_collation_span
                .or(other.default_ddl_collation_span),
            row_access_policy_span: self.row_access_policy_span.or(other.row_access_policy_span),
            with_row_access_policy_span: self
                .with_row_access_policy_span
                .or(other.with_row_access_policy_span),
            aggregation_policy_span: self
                .aggregation_policy_span
                .or(other.aggregation_policy_span),
            join_policy_span: self.join_policy_span.or(other.join_policy_span),
            storage_lifecycle_policy_span: self
                .storage_lifecycle_policy_span
                .or(other.storage_lifecycle_policy_span),
            // The tags are those of the clause `tag_span` holds.
            tags: if self.tag_span.is_some() {
                self.tags
            } else {
                other.tags
            },
            tag_span: self.tag_span.or(other.tag_span),
            enable_schema_evolution_span: self
                .enable_schema_evolution_span
                .or(other.enable_schema_evolution_span),
            comment: self.comment.or(other.comment),
            with_contact_span: self.with_contact_span.or(other.with_contact_span),
            contacts: first_listed(self.contacts, other.contacts),
            copies: first_listed(self.copies, other.copies),
            default_collation: self.default_collation.or(other.default_collation),
            partition_layout: self.partition_layout.or(other.partition_layout),
            start_transaction_span: self.start_transaction_span.or(other.start_transaction_span),
            written_kind: self.written_kind.or(other.written_kind),
            bucketing: self.bucketing.or(other.bucketing),
            row_format: self.row_format.or(other.row_format),
            stored_as: self.stored_as.or(other.stored_as),
            change_tracking_span: self.change_tracking_span.or(other.change_tracking_span),
            partition_by_span: self.partition_by_span.or(other.partition_by_span),
            partition_keys: first_listed(self.partition_keys, other.partition_keys),
            partition_columns: first_listed(self.partition_columns, other.partition_columns),
            dist_style: self.dist_style.or(other.dist_style),
            dist_key_present: self.dist_key_present || other.dist_key_present,
            sort_key: self.sort_key.or(other.sort_key),
            backup: self.backup.or(other.backup),
            location_credential: match self.location {
                Some(_) => self.location_credential,
                None => other.location_credential,
            },
            location: self.location.or(other.location),
            data_source: self.data_source.or(other.data_source),
            tblproperties: first_listed(self.tblproperties, other.tblproperties),
            source_options: first_listed(self.source_options, other.source_options),
            properties: self
                .properties
                .into_iter()
                .chain(other.properties)
                .collect(),
            duplicates: self.duplicates.or(other.duplicates),
            on_commit: self.on_commit.or(other.on_commit),
            of_type: self.of_type.or(other.of_type),
            typed_elements: self.typed_elements.or(other.typed_elements),
            policies: self.policies.or(other.policies),
            sources: self.sources.or(other.sources),
        }
    }
}

impl Parser<'_> {
    /// The keys of a `PARTITIONED BY (…)` or `PARTITION BY [RANGE | LIST |
    /// HASH | KEY | LINEAR | COLUMNS …] {(…) | <expr>}` clause at `i`: of
    /// `PARTITIONED BY`, each item's column name; else each item, or the one
    /// expression written without parentheses.
    /// The column T-SQL's `ON scheme (column)` at `i` partitions the table
    /// by; none for any other `ON` (a filegroup, PostgreSQL's `ON COMMIT`).
    fn partition_scheme_column_at(&self, i: usize, to: usize) -> Vec<Span> {
        let Some(name_at) = self
            .words_end(i, &["ON"])
            .filter(|&at| !self.word_at(at, "COMMIT"))
        else {
            return Vec::new();
        };
        let Some(open) = self.object_name_end(name_at) else {
            return Vec::new();
        };
        match self.parens_end(open) {
            Some(past) if past <= to && past == open + 3 && self.is_word_at(open + 1) => {
                vec![self.tokens[open + 1].span]
            }
            Some(_) | None => Vec::new(),
        }
    }

    pub(crate) fn partition_keys_at(&self, i: usize, to: usize) -> Vec<Span> {
        if self
            .any_words_end(i, &[&["PARTITIONED", "BY"], &["PARTITION", "BY"]])
            .is_none()
        {
            return self.partition_scheme_column_at(i, to);
        }
        self.partition_key_list_at(i, to)
            .map(|(_, keys)| keys)
            .unwrap_or_default()
    }

    /// The keys of `PARTITION BY …`, `PARTITIONED BY (…)` or MySQL's
    /// `SUBPARTITION BY …` at `i`, each as written, and the index past them.
    fn partition_key_list_at(&self, i: usize, to: usize) -> Option<(usize, Vec<Span>)> {
        let (columns_only, mut at) = match (
            self.words_end(i, &["PARTITIONED", "BY"]),
            self.any_words_end(i, &[&["PARTITION", "BY"], &["SUBPARTITION", "BY"]]),
        ) {
            (Some(past), _) => (true, past),
            (None, Some(past)) => (false, past),
            (None, None) => return None,
        };
        while ["RANGE", "LIST", "HASH", "KEY", "LINEAR", "COLUMNS"]
            .iter()
            .any(|word| self.word_at(at, word))
        {
            at += 1;
        }
        // MySQL's `KEY ALGORITHM = {1 | 2}` before the key list.
        if self.word_at(at, "ALGORITHM") && self.eq_at(at + 1) {
            at += 3;
        }
        let span_of = |from: usize, last: usize| Span {
            start: self.tokens[from].span.start,
            end: self.tokens[last].span.end,
        };
        let Some(past) = self.parens_end(at).filter(|&past| past <= to) else {
            // One expression: a word, with the parentheses of a call after it.
            if at >= to || !self.is_word_at(at) {
                return None;
            }
            let last = self
                .parens_end(at + 1)
                .filter(|&past| past <= to)
                .map_or(at, |past| past - 1);
            return Some((last + 1, vec![span_of(at, last)]));
        };
        // A column of `PARTITIONED BY`, without its type; a transform
        // (`DAY(placed_at)`) whole.
        let keys = self
            .element_ranges_in_parens(at)
            .into_iter()
            .map(|(first, last)| {
                let transform = self.tokens.get(first + 1).is_some_and(|t| {
                    t.kind == TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                });
                if columns_only && !transform {
                    span_of(first, first)
                } else {
                    span_of(first, last)
                }
            })
            .collect();
        Some((past, keys))
    }

    /// The partition clause at `i`, read up to `to`: the index past it, and
    /// what MySQL's writes after its keys: `PARTITIONS n`, `SUBPARTITION BY
    /// … [SUBPARTITIONS n]` and the `(PARTITION name VALUES …, …)` it
    /// defines, `None` where it writes none of them.
    fn partition_clause_at(
        &self,
        i: usize,
        to: usize,
    ) -> Option<(usize, Option<crate::ast::AstPartitionLayout>)> {
        let (mut at, _) = self.partition_key_list_at(i, to)?;
        let mut layout = crate::ast::AstPartitionLayout::default();
        let number_after = |word: &str, at: usize| {
            self.words_end(at, &[word])
                .filter(|&n| n < to)
                .filter(|&n| {
                    matches!(
                        self.tokens[n].kind,
                        TokenKind::Literal(crate::lexer::LiteralKind::Number)
                    )
                })
        };
        if let Some(n) = number_after("PARTITIONS", at) {
            layout.count = Some(self.tokens[n].span);
            at = n + 1;
        }
        if self.words_end(at, &["SUBPARTITION", "BY"]).is_some() {
            if let Some((past, keys)) = self.partition_key_list_at(at, to) {
                layout.subpartition_keys = keys;
                at = past;
            }
        }
        if let Some(n) = number_after("SUBPARTITIONS", at) {
            layout.subpartition_count = Some(self.tokens[n].span);
            at = n + 1;
        }
        if let Some(past) = self.parens_end(at).filter(|&past| past <= to) {
            layout.partitions = self
                .element_ranges_in_parens(at)
                .into_iter()
                .filter_map(|(first, _)| self.partition_definition_at(first))
                .collect();
            at = past;
        }
        let written = layout.count.is_some()
            || !layout.subpartition_keys.is_empty()
            || layout.subpartition_count.is_some()
            || !layout.partitions.is_empty();
        Some((at, written.then_some(layout)))
    }

    /// The partition `PARTITION name [VALUES …]` at `i`.
    fn partition_definition_at(&self, i: usize) -> Option<crate::ast::AstPartitionDefinition> {
        use crate::ast::AstPartitionBound as B;
        let name_at = self.words_end(i, &["PARTITION"])?;
        let (values, name) =
            self.name_span_at(name_at, crate::parser::core::NamePosition::Object)?;
        let elements = |open: usize| -> Vec<Span> {
            self.element_ranges_in_parens(open)
                .into_iter()
                .filter_map(|(first, last)| self.tokens_span(first, last + 1))
                .collect()
        };
        let bound = if let Some(open) = self.words_end(values, &["VALUES", "LESS", "THAN"]) {
            Some(match self.word_at(open, "MAXVALUE") {
                true => B::LessThan(vec![self.tokens[open].span]),
                false => B::LessThan(elements(open)),
            })
        } else {
            self.words_end(values, &["VALUES", "IN"])
                .map(|open| B::In(elements(open)))
        };
        Some(crate::ast::AstPartitionDefinition { name, bound })
    }

    /// How deep inside a type's angle brackets (`STRUCT<…>`, `ARRAY<…>`,
    /// `MAP<…>`) the token at `i` leaves a scan that was `depth` deep before
    /// it. A `<` opens only after a type the dialect writes with angle
    /// brackets or inside one already open; `>>` closes two.
    fn type_angle_depth_after(&self, i: usize, depth: u32) -> u32 {
        use crate::lexer::Operator;
        let kind = &self.tokens[i].kind;
        if matches!(kind, TokenKind::Operator(Operator::Lt)) {
            let opens_type = i
                .checked_sub(1)
                .and_then(|before| self.tokens.get(before))
                .is_some_and(|t| self.dialect.takes_angle_brackets(t.lexeme(self.source)));
            if depth > 0 || opens_type {
                depth + 1
            } else {
                depth
            }
        } else if matches!(kind, TokenKind::Operator(Operator::Gt)) {
            depth.saturating_sub(1)
        } else if matches!(kind, TokenKind::Operator(Operator::GtGt)) {
            depth.saturating_sub(2)
        } else {
            depth
        }
    }

    /// The column list of a table's definition written in the parentheses that
    /// open at `open`, and the index past them; `None` where none do.
    pub(crate) fn table_elements_at(&mut self, open: usize) -> Option<(usize, AstTableElements)> {
        let past = self.parens_end(open)?;
        let elements = self.parse_create_table_columns_and_constraints(open + 1, past - 1);
        Some((past, elements))
    }

    /// Parse column definitions and constraints within CREATE TABLE, and
    /// the tables of its `LIKE table` items.
    pub(crate) fn parse_create_table_columns_and_constraints(
        &mut self,
        start_idx: usize,
        end_idx: usize,
    ) -> AstTableElements {
        let mut columns = Vec::new();
        let mut constraints = Vec::new();
        let mut like_elements = Vec::new();
        let mut periods = Vec::new();

        if end_idx <= start_idx {
            return AstTableElements {
                columns,
                constraints,
                like_elements,
                periods,
            };
        }

        // Find comma separators for items
        let mut items_ranges = Vec::new();
        let mut item_start = start_idx;
        let mut depth = 0;
        // A comma between a STRUCT's fields separates no items.
        let mut angle_depth = 0;

        for (i, t) in self.tokens.iter().enumerate().take(end_idx).skip(start_idx) {
            angle_depth = self.type_angle_depth_after(i, angle_depth);
            match &t.kind {
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => depth += 1,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => depth -= 1,
                TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                    if depth == 0 && angle_depth == 0 =>
                {
                    items_ranges.push((item_start, i));
                    item_start = i + 1;
                }
                _ => {}
            }
        }
        if item_start < end_idx {
            items_ranges.push((item_start, end_idx));
        }

        // Process each item
        for (item_start_idx, item_end_idx) in items_ranges {
            if let Some(table) = self.like_element_in(item_start_idx, item_end_idx) {
                like_elements.push(table);
                continue;
            }
            if let Some(period) = self.period_element_in(item_start_idx, item_end_idx) {
                periods.push(period);
                continue;
            }
            self.build_create_table_item(
                item_start_idx,
                item_end_idx,
                &mut columns,
                &mut constraints,
            );
        }

        AstTableElements {
            columns,
            constraints,
            like_elements,
            periods,
        }
    }

    /// The `PERIOD FOR name (start, end)` item from `start` to before `end`,
    /// where it is one.
    fn period_element_in(&self, start: usize, end: usize) -> Option<crate::ast::AstTablePeriod> {
        let name_at = self
            .words_end(start, &["PERIOD", "FOR"])
            .filter(|&k| k < end)?;
        if !self.is_word_at(name_at) {
            return None;
        }
        let first = self.tokens.get(start)?;
        let last = self.tokens.get(end.checked_sub(1)?)?;
        let punctuation = |k: usize, p: crate::lexer::Punctuation| {
            k < end
                && self
                    .tokens
                    .get(k)
                    .is_some_and(|t| t.kind == TokenKind::Punctuation(p))
        };
        use crate::lexer::Punctuation::{Comma, LParen, RParen};
        let (columns, read) = if punctuation(name_at + 1, LParen)
            && self.is_word_at(name_at + 2)
            && punctuation(name_at + 3, Comma)
            && self.is_word_at(name_at + 4)
            && punctuation(name_at + 5, RParen)
        {
            (
                Some((self.tokens[name_at + 2].span, self.tokens[name_at + 4].span)),
                name_at + 6,
            )
        } else {
            (None, name_at + 1)
        };
        Some(crate::ast::AstTablePeriod {
            name: self.tokens[name_at].span,
            columns,
            span: Span {
                start: first.span.start,
                end: last.span.end,
            },
            unread: self.unread_item_rest(start, read, end),
        })
    }

    /// Whether the column-list item whose first token is `at` (the item
    /// ends before `end`) is a constraint or an index definition rather than
    /// a column. The word that leads one names no column where the dialect
    /// reserves it; where it does not, the item is a column named by it
    /// (`primary INT`) unless what follows the word continues a constraint
    /// (`PRIMARY KEY`, `CHECK (`, `CONSTRAINT pk PRIMARY KEY`).
    pub(crate) fn table_constraint_at(&self, at: usize, end: usize) -> bool {
        if at >= end || !self.is_word_at(at) {
            return false;
        }
        let lead = self.tokens[at].lexeme(self.source);
        let is = |word: &str| lead.eq_ignore_ascii_case(word);
        let reserved = self.dialect.is_reserved_keyword(lead);
        let opens = |i: usize| {
            i < end
                && matches!(
                    self.tokens[i].kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                )
        };
        let followed_by =
            |words: &[&str]| at + 1 < end && words.iter().any(|word| self.word_at(at + 1, word));
        if ["KEY", "INDEX", "FULLTEXT", "SPATIAL"]
            .iter()
            .any(|w| is(w))
        {
            // MySQL's `{KEY | INDEX} [name] (…)`, `{FULLTEXT | SPATIAL} …`,
            // T-SQL's `INDEX name …`.
            reserved
        } else if is("EXCLUDE") {
            // PostgreSQL's `EXCLUDE [USING method] (…)`.
            followed_by(&["USING"]) || opens(at + 1)
        } else if is("PRIMARY") || is("FOREIGN") {
            reserved || followed_by(&["KEY"])
        } else if is("CHECK") {
            reserved || opens(at + 1)
        } else if is("UNIQUE") {
            reserved
                || opens(at + 1)
                || followed_by(&["KEY", "INDEX", "CLUSTERED", "NONCLUSTERED", "NULLS"])
        } else if is("CONSTRAINT") {
            reserved
                || (self.is_word_at(at + 1)
                    && at + 2 < end
                    && (self.word_at(at + 2, "EXPECT") || self.table_constraint_at(at + 2, end)))
        } else {
            false
        }
    }

    /// The column-list item `LIKE table [INCLUDING …]` in tokens
    /// `start..end`; `None` for any other item.
    fn like_element_in(&self, start: usize, end: usize) -> Option<crate::ast::AstTableLikeItem> {
        let like = self.tokens.get(start)?;
        if !matches!(like.kind, TokenKind::Keyword(Keyword::Like)) {
            return None;
        }
        let last = self.tokens.get(end.checked_sub(1)?)?;
        let (mut read, table) = self
            .object_ref_at(start + 1, self.id_gen.next())
            .filter(|(next, _)| *next <= end)?;
        let mut options = Vec::new();
        while let Some(option) = self
            .any_words_end(read, &[&["INCLUDING"], &["EXCLUDING"]])
            .filter(|&option| self.is_word_at(option))
        {
            options.push(crate::ast::AstLikeOption {
                including: self.word_at(read, "INCLUDING"),
                property: self.tokens[option].span,
            });
            read = option + 1;
        }
        Some(crate::ast::AstTableLikeItem {
            table,
            options,
            span: Span {
                start: like.span.start,
                end: last.span.end,
            },
            unread: self.unread_item_rest(start, read, end),
        })
    }

    /// Parse table variant (LIKE, CLONE, AS SELECT, etc.) and associated spans
    #[allow(clippy::type_complexity)]
    fn parse_create_table_variant(
        &mut self,
        span: &mut Span,
    ) -> (
        AstCreateTableVariant,
        Option<Span>,                                         // like_source_span
        Option<Span>,                                         // clone_source_span
        Option<Result<Box<AstStmt>, crate::ast::UnreadText>>, // ctas_query - parsed AST or fallback span
        Option<Box<crate::ast::AstTimeTravelClause>>,         // time_travel (structured)
        Option<Span>,                                         // using_template_span
        Option<Span>,                                         // from_archive_span
        Option<Span>,                                         // from_snapshot_set_span
        Option<crate::ast::CloneKind>, // clone_kind (Databricks DEEP/SHALLOW)
        Option<Span>,                  // clone_kind_span (Databricks DEEP/SHALLOW keyword)
        Option<Span>,                  // clone_tblproperties_span (Databricks)
        Option<Span>,                  // clone_location_span (Databricks)
        Option<Span>,                  // clone_temporal_span (Databricks TIMESTAMP/VERSION AS OF)
        Option<AstObjectRef>,          // like_source
        Option<AstObjectRef>,          // clone_source
        Vec<crate::ast::AstTableProperty>, // the entries of a clone's TBLPROPERTIES (…)
        Option<crate::ast::AstArchiveSource>, // FROM ARCHIVE OF's source and condition
        Option<Result<Box<AstStmt>, crate::ast::UnreadText>>, // USING TEMPLATE's query
    ) {
        let mut variant = AstCreateTableVariant::Plain;
        let mut like_source_span = None;
        let mut clone_source_span = None;
        let mut like_source = None;
        let mut clone_source = None;
        let mut ctas_query_span = None;
        let mut time_travel_obj = None;
        let mut using_template_span = None;
        let mut template_query = None;
        let mut from_archive = None;
        let mut from_archive_span = None;
        let mut from_snapshot_set_span = None;
        let mut clone_kind = None;
        let mut clone_kind_span = None;
        let mut clone_tblproperties_span = None;
        let mut clone_tblproperties = Vec::new();
        let mut clone_location_span = None;
        let mut clone_temporal_span = None;

        // Databricks: Check for DEEP/SHALLOW prefix before CLONE
        if let Some(tok) = self.peek() {
            if (tok.lexeme(self.source).eq_ignore_ascii_case("DEEP")
                || tok.lexeme(self.source).eq_ignore_ascii_case("SHALLOW"))
                && self
                    .tokens
                    .get(self.idx + 1)
                    .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case("CLONE"))
            {
                clone_kind = Some(if tok.lexeme(self.source).eq_ignore_ascii_case("DEEP") {
                    crate::ast::CloneKind::Deep
                } else {
                    crate::ast::CloneKind::Shallow
                });
                clone_kind_span = Some(tok.span); // Capture the DEEP/SHALLOW span
                self.advance(); // consume DEEP/SHALLOW
                                // Now peek() will see CLONE, falling through to the existing CLONE branch
            }
        }

        if let Some(tok) = self.peek() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("LIKE") {
                let start = tok.span.start;
                let like_idx = self.idx;
                self.advance();
                // The source's name is read whole: a part named like an
                // option (`d1.copy.src`) does not end it.
                self.skip_trivia();
                like_source = self.parse_object_ref().ok();
                if like_source.is_none() {
                    // What is no name is left to be parsed on its own.
                    self.idx = like_idx + 1;
                }
                // The options up to the first an option word opens.
                while self
                    .peek()
                    .is_some_and(|t| !is_table_option_starter(t.lexeme(self.source)))
                {
                    match self.created_option_end(self.idx) {
                        Some(past) => self.idx = past,
                        None => break,
                    }
                }
                let end = self.last_consumed_span().map_or(start, |last| last.end);
                like_source_span = Some(Span { start, end });
                variant = AstCreateTableVariant::Like;
                span.end = end;
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("CLONE") {
                let start = tok.span.start;
                let clone_idx = self.idx;
                self.advance();
                // The source's name is read whole: a part named like a
                // clause (`d1.version.src`) does not end it.
                self.skip_trivia();
                clone_source = self.parse_object_ref().ok();
                if clone_source.is_none() {
                    // What is no name is left to be parsed on its own.
                    self.idx = clone_idx + 1;
                }
                // BigQuery's `FOR SYSTEM_TIME AS OF <moment>` and
                // Databricks' `@<version>` are kept with the source, each
                // read as a FROM item's.
                let at_sign = self.peek().is_some_and(|t| {
                    matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::At))
                });
                let resume = self.idx;
                let read = match at_sign {
                    true => self
                        .parse_databricks_time_travel()
                        .map(|read| read.map(crate::ast::AstTimeTravelClause::DatabricksAsOf)),
                    false => self
                        .parse_for_system_time()
                        .map(|read| read.map(crate::ast::AstTimeTravelClause::ForSystemTime)),
                };
                match read {
                    Ok(Some(clause)) => time_travel_obj = Some(Box::new(clause)),
                    // A moment no expression reads is kept as its text.
                    Ok(None) | Err(_) => {
                        self.idx = self
                            .words_end(resume, &["FOR", "SYSTEM_TIME", "AS", "OF"])
                            .or(at_sign.then_some(resume + 1))
                            .and_then(|moment| self.expr_end(moment))
                            .unwrap_or(resume);
                    }
                }
                let end = self.last_consumed_span().map_or(start, |last| last.end);
                clone_source_span = Some(Span { start, end });
                variant = AstCreateTableVariant::Clone;
                span.end = end;

                // Snowflake's `{AT | BEFORE} (…)`
                let at_end = self
                    .any_words_end(self.idx, &[&["AT"], &["BEFORE"]])
                    .and_then(|open| self.parens_end(open));
                if let Some(past) = at_end {
                    if let Some(at) = self.parse_time_travel().ok().flatten() {
                        time_travel_obj = Some(Box::new(
                            crate::ast::AstTimeTravelClause::SnowflakeAtBefore(at),
                        ));
                    }
                    self.idx = past;
                    span.end = self.tokens[past - 1].span.end;
                }

                // Databricks' `[FOR] {[SYSTEM_]TIMESTAMP |
                // [SYSTEM_]VERSION} AS OF <moment>`
                let kind = self.words_end(self.idx, &["FOR"]).unwrap_or(self.idx);
                let moment_at = self.any_words_end(
                    kind,
                    &[
                        &["SYSTEM_TIMESTAMP", "AS", "OF"],
                        &["SYSTEM_VERSION", "AS", "OF"],
                        &["TIMESTAMP", "AS", "OF"],
                        &["VERSION", "AS", "OF"],
                    ],
                );
                if let Some((moment, past)) =
                    moment_at.and_then(|moment| Some((moment, self.expr_end(moment)?)))
                {
                    clone_temporal_span = self.tokens_span(self.idx, past);
                    let version = self
                        .any_words_end(kind, &[&["SYSTEM_VERSION"], &["VERSION"]])
                        .is_some();
                    if let (None, Some(expr), Some(clause_span)) = (
                        &time_travel_obj,
                        self.expr_of_tokens(moment, past),
                        clone_temporal_span,
                    ) {
                        time_travel_obj =
                            Some(Box::new(crate::ast::AstTimeTravelClause::DatabricksAsOf(
                                crate::ast::AstDatabricksAsOf {
                                    node_id: self.id_gen.next(),
                                    kind: match version {
                                        true => crate::ast::DatabricksTimeTravelKind::Version,
                                        false => crate::ast::DatabricksTimeTravelKind::Timestamp,
                                    },
                                    expr,
                                    span: clause_span,
                                },
                            )));
                    }
                    self.idx = past;
                    span.end = self.tokens[past - 1].span.end;
                }

                // Databricks TBLPROPERTIES (...)
                if let Some(open) = self.words_end(self.idx, &["TBLPROPERTIES"]) {
                    self.record_option_list_secrets(open);
                    clone_tblproperties = self.property_list_entries(open);
                    if let Some(past) = self.parens_end(open) {
                        clone_tblproperties_span = self.tokens_span(self.idx, past);
                        self.idx = past;
                        span.end = self.tokens[past - 1].span.end;
                    }
                }

                // Databricks LOCATION 'path'
                let location_end = self
                    .words_end(self.idx, &["LOCATION"])
                    .and_then(|path| self.written_string_end(path));
                if let Some(past) = location_end {
                    clone_location_span = self.tokens_span(self.idx, past);
                    self.idx = past;
                    span.end = self.tokens[past - 1].span.end;
                }
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("AS")
                || self.bare_query_at(self.idx)
            {
                variant = AstCreateTableVariant::Ctas;
                ctas_query_span = self.created_query(span);
            } else if let Some(end) = self.using_template_end(self.idx) {
                using_template_span = self.tokens_span(self.idx, end);
                template_query = self.template_query_at(self.idx);
                variant = AstCreateTableVariant::UsingTemplate;
            } else if let Some(end) = self.archive_clause_end(self.idx) {
                from_archive_span = self.tokens_span(self.idx, end);
                from_archive = self.archive_source_at(self.idx, end);
                variant = AstCreateTableVariant::FromArchive;
            } else if let Some(end) = self.backup_set_clause_end(self.idx) {
                from_snapshot_set_span = self.tokens_span(self.idx, end);
                variant = AstCreateTableVariant::FromSnapshotSet;
            }
        }
        let whole = using_template_span
            .or(from_archive_span)
            .or(from_snapshot_set_span);
        if let Some(clause) = whole {
            span.end = clause.end;
            while self.peek().is_some_and(|t| t.span.start < clause.end) {
                self.advance()
                    .expect_invariant("clause token should be available after peek");
            }
        }

        (
            variant,
            like_source_span,
            clone_source_span,
            ctas_query_span,
            time_travel_obj,
            using_template_span,
            from_archive_span,
            from_snapshot_set_span,
            clone_kind,
            clone_kind_span,
            clone_tblproperties_span,
            clone_location_span,
            clone_temporal_span,
            like_source,
            clone_source,
            clone_tblproperties,
            from_archive,
            template_query,
        )
    }

    /// The query of `USING TEMPLATE (query)` at `i`, or the text inside its
    /// parentheses where it is no query. The parser is left where it was.
    fn template_query_at(
        &mut self,
        i: usize,
    ) -> Option<Result<Box<AstStmt>, crate::ast::UnreadText>> {
        let open = self.words_end(i, &["USING", "TEMPLATE"])?;
        let close = self.parens_end(open)? - 1;
        let resume = self.idx;
        self.idx = open + 1;
        let query = crate::parser::set_operations::parenthesised_query(self)
            .ok()
            .flatten()
            .filter(|_| self.idx == close);
        self.idx = resume;
        match query {
            Some(query) => Some(Ok(Box::new(query))),
            None => self.unread_between(open + 1, close).map(Err),
        }
    }

    /// The source and condition of Snowflake's `FROM ARCHIVE OF name [[AS]
    /// alias] WHERE condition` over the tokens `i..end`.
    fn archive_source_at(&mut self, i: usize, end: usize) -> Option<crate::ast::AstArchiveSource> {
        let name_at = self.words_end(i, &["FROM", "ARCHIVE", "OF"])?;
        let (past, name) = self.object_ref_at(name_at, self.id_gen.next())?;
        let alias_at = self.words_end(past, &["AS"]).unwrap_or(past);
        let (alias, condition_word) = match self.words_end(alias_at, &["WHERE"]) {
            Some(_) => (None, alias_at),
            None => {
                let tok = self.tokens.get(alias_at).filter(|_| alias_at < end)?;
                let alias = crate::ast::AstIdentifier {
                    node_id: self.id_gen.next(),
                    span: tok.span,
                    kind: crate::ast::AstIdentifierKind::of(&tok.kind),
                    templated: None,
                };
                (Some(alias), alias_at + 1)
            }
        };
        let condition_at = self.words_end(condition_word, &["WHERE"])?;
        let condition = self.expr_of_tokens(condition_at, end)?;
        let source_span = Span {
            start: name.span.start,
            end: alias.as_ref().map_or(name.span.end, |alias| alias.span.end),
        };
        let source = crate::parser::sql_stmt::build_table_ref(
            self.id_gen.next(),
            source_span,
            crate::ast::AstTableSource::Named(Box::new(name)),
            alias,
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
        );
        Some(crate::ast::AstArchiveSource {
            node_id: self.id_gen.next(),
            source: Box::new(source),
            condition: Box::new(condition),
            span: self.tokens_span(i, end)?,
        })
    }

    /// The index past Snowflake's `USING TEMPLATE (query)` at `i`.
    fn template_end(&self, i: usize) -> Option<usize> {
        self.parens_end(self.words_end(i, &["USING", "TEMPLATE"])?)
    }

    /// The index past Snowflake's `USING TEMPLATE (query)` at `i` and the
    /// options after it.
    fn using_template_end(&mut self, i: usize) -> Option<usize> {
        let past = self.template_end(i)?;
        Some(self.created_options_end(past))
    }

    /// The index past Snowflake's `FROM ARCHIVE OF table [[AS] alias] WHERE
    /// condition` at `i`.
    fn archive_clause_end(&mut self, i: usize) -> Option<usize> {
        let k = self.object_name_end(self.words_end(i, &["FROM", "ARCHIVE", "OF"])?)?;
        let alias = self.words_end(k, &["AS"]).unwrap_or(k);
        let k = match self.words_end(alias, &["WHERE"]) {
            Some(_) => alias,
            None => self.object_name_end(alias)?,
        };
        let condition = self.words_end(k, &["WHERE"])?;
        self.expr_end(condition)
    }

    /// The index past Snowflake's `FROM {BACKUP | SNAPSHOT} SET name
    /// [IDENTIFIER 'id']` at `i`.
    fn backup_set_clause_end(&self, i: usize) -> Option<usize> {
        let name = self.any_words_end(
            i,
            &[&["FROM", "BACKUP", "SET"], &["FROM", "SNAPSHOT", "SET"]],
        )?;
        let past = self.object_name_end(name)?;
        let id = self
            .words_end(past, &["IDENTIFIER"])
            .and_then(|id| self.written_string_end(id));
        Some(id.unwrap_or(past))
    }

    /// The index past the string at `i`, or past a template, a placeholder
    /// or a bind variable in its place.
    fn written_string_end(&self, i: usize) -> Option<usize> {
        self.literal_end(i)
            .or_else(|| self.template_word_end(i))
            .or_else(|| {
                let first = self.tokens.get(i)?;
                let name = self.tokens.get(i + 1)?;
                if crate::parser::principal::is_bind_reference(first, name) {
                    Some(i + 2)
                } else {
                    matches!(first.kind, TokenKind::Placeholder).then_some(i + 1)
                }
            })
    }

    /// Reads `WITH [NO] DATA` at the current token, which may follow the
    /// query a table or a materialized view is made from, and returns its
    /// span. `WITH data AS (…)` starts the next statement.
    pub(crate) fn take_with_data(&mut self) -> Option<(Span, bool)> {
        let first = self.idx;
        let no_data = self.words_end(first, &["WITH", "NO", "DATA"]);
        let past = no_data.or_else(|| {
            self.words_end(first, &["WITH", "DATA"])
                .filter(|&past| !self.word_at(past, "AS") && self.parens_end(past).is_none())
        })?;
        self.idx = past;
        Some((self.tokens_span(first, past)?, no_data.is_some()))
    }

    /// Whether the query of a table starts at `i`, any parentheses around it
    /// included, where the dialect takes one without an `AS` before it.
    fn bare_query_at(&self, i: usize) -> bool {
        let opens = |k: usize| {
            self.tokens.get(k).is_some_and(|t| {
                matches!(
                    t.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                )
            })
        };
        let mut k = i;
        while opens(k) {
            k += 1;
        }
        self.dialect.takes_table_query_without_as()
            && self
                .any_words_end(k, &[&["SELECT"], &["WITH"], &["VALUES", "ROW"], &["TABLE"]])
                .is_some()
    }

    /// The query at the current token a table is made from, after its `AS`
    /// where one is written; `span` is extended over it. `None` where a
    /// template's tag follows the `AS` (`CREATE TABLE x AS {% endif %}`): the
    /// query is written after the template.
    fn created_query(
        &mut self,
        span: &mut Span,
    ) -> Option<Result<Box<AstStmt>, crate::ast::UnreadText>> {
        let mut query_start = self.current_span().start;
        if let Some(query) = self.words_end(self.idx, &["AS"]) {
            span.end = self.tokens[self.idx].span.end;
            query_start = span.end;
            self.idx = query;
        }
        if let Some(tok) = self.peek() {
            query_start = tok.span.start;
            if matches!(
                tok.kind,
                TokenKind::JinjaStmtOpen | TokenKind::JinjaStmtClose
            ) {
                span.end = query_start;
                return None;
            }
        }
        let (query, end) = self.table_query(query_start);
        span.end = end;
        Some(query)
    }

    /// Leaves the parser at `end`, where the options written from `from`
    /// end, and returns them. All the text up to the current token is read
    /// as options first: the secrets it holds are recorded.
    fn read_created_options(&mut self, from: usize, end: usize) -> TableOptionClauses {
        let clauses = self.parse_create_table_options(from, self.idx);
        self.table_text_read_to = self.table_text_read_to.max(self.idx);
        if self.idx <= end {
            return clauses;
        }
        self.idx = end;
        self.parse_create_table_options(from, end)
    }

    /// The index past the `CREATE TABLE` options at `i`, each read whole, in
    /// any order, with or without a comma between them.
    fn created_options_end(&mut self, i: usize) -> usize {
        let mut end = i;
        loop {
            let next = end + usize::from(end > i && self.comma_at(end));
            match self.created_option_end(next) {
                Some(past) => end = past,
                None => return end,
            }
        }
    }

    /// The index past the `CREATE TABLE` option at `i`, or past a template
    /// block that holds only options.
    fn created_option_end(&mut self, i: usize) -> Option<usize> {
        self.written_option_end(i)
            .or_else(|| self.option_block_end(i, |p, at| p.written_option_end(at)))
    }

    /// The index past the `CREATE TABLE` option at `i`: one a dialect
    /// documents, any other written `name = value`, or a template's word.
    fn written_option_end(&self, i: usize) -> Option<usize> {
        // A whole option.
        const WORDS: &[&[&str]] = &[
            &["AS", "NODE"],
            &["AS", "EDGE"],
            &["AS", "FILETABLE"],
            &["BACKUP", "NO"],
            &["BACKUP", "YES"],
            &["COPY", "GRANTS"],
            &["COPY", "TAGS"],
            &["DISTSTYLE", "ALL"],
            &["DISTSTYLE", "AUTO"],
            &["DISTSTYLE", "EVEN"],
            &["DISTSTYLE", "KEY"],
            &["ENCODE", "AUTO"],
            &["ON", "COMMIT", "DELETE", "ROWS"],
            &["ON", "COMMIT", "DROP"],
            &["ON", "COMMIT", "PRESERVE", "ROWS"],
            &["SORTKEY", "AUTO"],
            // MySQL's `START TRANSACTION` before a `CREATE TABLE`'s query.
            &["START", "TRANSACTION"],
            &["STORAGE", "MEMORY"],
            &["WITH", "OIDS"],
            &["WITHOUT", "OIDS"],
        ];
        // Followed by a list in parentheses.
        const LISTED: &[&[&str]] = &[
            &["COMPOUND", "SORTKEY"],
            &["DISTKEY"],
            &["INHERITS"],
            &["INTERLEAVED", "SORTKEY"],
            &["OPTIONS"],
            &["PARTITIONED", "BY"],
            &["SORTKEY"],
            &["TAG"],
            &["TBLPROPERTIES"],
            &["WITH", "CONTACT"],
            &["WITH", "DATA", "METRIC", "FUNCTION"],
            &["WITH", "TAG"],
            &["WITH"],
        ];
        // Followed by a name.
        const NAMED: &[&[&str]] = &[
            &["DEFAULT", "COLLATION"],
            &["FILESTREAM_ON"],
            &["TEXTIMAGE_ON"],
            &["WITH", "CONNECTION"],
        ];
        let name = |k: usize| self.object_name_end(k).or_else(|| self.option_value_end(k));
        if let Some(clause) = self.partition_of_at(i) {
            return Some(clause.next);
        }
        if let Some(past) = self.any_words_end(i, WORDS) {
            return Some(past);
        }
        if let Some(past) = self
            .any_words_end(i, LISTED)
            .and_then(|open| self.parens_end(open))
        {
            return Some(past);
        }
        if let Some(named) = self.any_words_end(i, NAMED) {
            return name(named);
        }
        if let Some(templated) = self
            .any_words_end(i, &[&["BACKUP"], &["DISTSTYLE"]])
            .and_then(|value| self.template_word_end(value))
        {
            return Some(templated);
        }
        if let Some(typed) = self.words_end(i, &["OF"]) {
            let past = self.object_name_end(typed)?;
            return Some(self.parens_end(past).unwrap_or(past));
        }
        if let Some(source) = self.words_end(i, &["USING"]) {
            return self
                .object_name_end(source)
                .filter(|_| !self.word_at(source, "TEMPLATE"));
        }
        if let Some(path) = self.words_end(i, &["LOCATION"]) {
            let past = self.written_string_end(path)?;
            return Some(
                self.location_credential_at(past)
                    .map_or(past, |(credential, _)| credential),
            );
        }
        if self.words_end(i, &["CLUSTER", "BY"]).is_some() {
            return self.cluster_by_end(i);
        }
        if let Some(keys) = self.words_end(i, &["PARTITION", "BY"]) {
            return self
                .partition_by_end(keys)
                .or_else(|| self.layout_key_end(keys));
        }
        if let Some((past, _)) = self.bucketing_at(i) {
            return Some(past);
        }
        // `ON COMMIT` names no filegroup: `COMMIT` is reserved where one is.
        let on_commit = self.words_end(i, &["ON", "COMMIT"]).is_some();
        self.hive_format_end(i)
            .or_else(|| self.table_schedule_end(i))
            .or_else(|| self.created_policy_end(i))
            .or_else(|| self.filegroup_end(i).filter(|_| !on_commit))
            .or_else(|| self.stored_table_option_end(i))
            .or_else(|| self.query_conflict_end(i))
            .or_else(|| self.assigned_option_end(i))
            .or_else(|| self.templated_option_end(i))
    }

    /// `CLUSTERED BY (…) [SORTED BY (…)] INTO n BUCKETS` at `i`, and the
    /// index past it.
    pub(crate) fn bucketing_at(&self, i: usize) -> Option<(usize, crate::ast::AstBucketing)> {
        let keys = self.words_end(i, &["CLUSTERED", "BY"])?;
        let past = self.parens_end(keys)?;
        let columns = self.column_spans_in_parens(keys);
        let (past, sorted_by) = match self.words_end(past, &["SORTED", "BY"]) {
            Some(open) => (
                self.parens_end(open)?,
                self.element_ranges_in_parens(open)
                    .into_iter()
                    .map(|(first, last)| crate::ast::AstBucketSort {
                        column: self.tokens[first].span,
                        descending: last > first && self.word_at(last, "DESC"),
                    })
                    .collect(),
            ),
            None => (past, Vec::new()),
        };
        let count = self.words_end(past, &["INTO"])?;
        let buckets = self.number_end(count)?;
        let past = self.words_end(buckets, &["BUCKETS"])?;
        Some((
            past,
            crate::ast::AstBucketing {
                columns,
                sorted_by,
                buckets: self.tokens_span(count, buckets)?,
            },
        ))
    }

    /// The index past the `CLUSTER BY` clause at `i`.
    fn cluster_by_end(&self, i: usize) -> Option<usize> {
        let keys = self.words_end(i, &["CLUSTER", "BY"])?;
        self.comma_list_end(keys, |k| self.layout_key_end(k))
    }

    /// The `CLUSTER BY` clause the parser is at, read past its end, and each of
    /// its keys: those of a list in parentheses, a call (`LINEAR (…)`) or a word
    /// (`AUTO`). `None`, and nothing read, where none ends there.
    pub(crate) fn cluster_by_clause(&mut self) -> Option<(Span, Vec<AstExpr>)> {
        let from = self.idx;
        let past = self.cluster_by_end(from)?;
        let span = self.tokens_span(from, past)?;
        let keys = self.parse_cluster_by_expressions(from, past);
        if keys.is_none() {
            self.record_unparsed_secrets(from, past);
        }
        self.idx = past;
        Some((span, keys.unwrap_or_default()))
    }

    /// The index past a key of `CLUSTER BY` or `PARTITION BY` at `i`: a
    /// column or a call (BigQuery), or a list in parentheses.
    fn layout_key_end(&self, i: usize) -> Option<usize> {
        self.parens_end(i).or_else(|| {
            let past = self.object_name_end(i)?;
            Some(self.parens_end(past).unwrap_or(past))
        })
    }

    /// The index past `words (…)` at `i`: `i` where `words` are not there,
    /// `None` where no list follows them.
    fn clause_list_end(&self, i: usize, words: &[&str]) -> Option<usize> {
        match self.words_end(i, words) {
            Some(open) => self.parens_end(open),
            None => Some(i),
        }
    }

    /// The index past the policy at `i` that a table is created with, and
    /// its columns. A `WITH` may come first.
    fn created_policy_end(&self, i: usize) -> Option<usize> {
        const POLICIES: &[(&[&str], &[&str])] = &[
            (&["ROW", "ACCESS", "POLICY"], &["ON"]),
            (&["ROW", "FILTER"], &["ON"]),
            (&["AGGREGATION", "POLICY"], &["ENTITY", "KEY"]),
            (&["JOIN", "POLICY"], &["ALLOWED", "JOIN", "KEYS"]),
            (&["STORAGE", "LIFECYCLE", "POLICY"], &["ON"]),
        ];
        let first = self.words_end(i, &["WITH"]).unwrap_or(i);
        let (policy, columns) = POLICIES
            .iter()
            .find_map(|(words, columns)| Some((self.words_end(first, words)?, columns)))?;
        self.clause_list_end(self.object_name_end(policy)?, columns)
    }

    /// The index past Hive's `ROW FORMAT …`, `STORED AS …` or `STORED BY …`
    /// at `i`.
    fn hive_format_end(&self, i: usize) -> Option<usize> {
        self.hive_format_at(i).map(|(past, _)| past)
    }

    /// Hive's `ROW FORMAT …`, `STORED AS …` or `STORED BY …` at `i`, and the
    /// index past it.
    pub(crate) fn hive_format_at(&self, i: usize) -> Option<(usize, HiveFormat)> {
        use crate::ast::AstDelimiterKind as D;
        const DELIMITED: &[(&[&str], D)] = &[
            (&["FIELDS", "TERMINATED", "BY"], D::Fields),
            (&["ESCAPED", "BY"], D::Escape),
            (
                &["COLLECTION", "ITEMS", "TERMINATED", "BY"],
                D::CollectionItems,
            ),
            (&["MAP", "KEYS", "TERMINATED", "BY"], D::MapKeys),
            (&["LINES", "TERMINATED", "BY"], D::Lines),
            (&["NULL", "DEFINED", "AS"], D::Null),
        ];
        let string = |at: usize| Some((self.written_string_end(at)?, self.tokens.get(at)?.span));
        // The class, and the `(` of `WITH SERDEPROPERTIES (…)` after it.
        let with_class = |at: usize| {
            let (past, class) = string(at)?;
            match self.words_end(past, &["WITH", "SERDEPROPERTIES"]) {
                Some(open) => Some((self.parens_end(open)?, class, Some(open))),
                None => Some((past, class, None)),
            }
        };
        if let Some(input) = self.words_end(i, &["STORED", "AS", "INPUTFORMAT"]) {
            let (past, input) = string(input)?;
            let (past, output) = string(self.words_end(past, &["OUTPUTFORMAT"])?)?;
            return Some((past, HiveFormat::InputOutput { input, output }));
        }
        if let Some(format) = self.words_end(i, &["STORED", "AS"]) {
            let past = self.object_name_end(format)?;
            return Some((past, HiveFormat::StoredAs(self.tokens_span(format, past)?)));
        }
        if let Some(class) = self.words_end(i, &["STORED", "BY"]) {
            let (past, class, properties) = with_class(class)?;
            return Some((past, HiveFormat::Handler { class, properties }));
        }
        if let Some(class) = self.words_end(i, &["ROW", "FORMAT", "SERDE"]) {
            let (past, class, properties) = with_class(class)?;
            return Some((past, HiveFormat::Serde { class, properties }));
        }
        let mut past = self.words_end(i, &["ROW", "FORMAT", "DELIMITED"])?;
        let mut delimiters = Vec::new();
        while let Some((value, kind)) = DELIMITED
            .iter()
            .find_map(|&(words, kind)| Some((self.words_end(past, words)?, kind)))
        {
            let (next, value) = string(value)?;
            delimiters.push(crate::ast::AstRowDelimiter { kind, value });
            past = next;
        }
        Some((past, HiveFormat::Delimited(delimiters)))
    }

    /// The index past MySQL's `IGNORE` or `REPLACE` at `i`, before the
    /// table's query.
    fn query_conflict_end(&self, i: usize) -> Option<usize> {
        let query = self.any_words_end(i, &[&["IGNORE"], &["REPLACE"]])?;
        let first = self.words_end(query, &["AS"]).unwrap_or(query);
        self.bare_query_at(first).then_some(query)
    }

    /// The index past `[WITH] name = value` at `i`, part or all of the name
    /// and the value possibly written by a template.
    fn assigned_option_end(&self, i: usize) -> Option<usize> {
        let word = self.words_end(i, &["WITH"]).unwrap_or(i);
        let past = self
            .template_word_end(word)
            .or_else(|| self.is_word_at(word).then_some(word + 1))?;
        let value = past + 1;
        if !self.eq_at(past) {
            return None;
        }
        self.written_string_end(value)
            .or_else(|| self.option_value_end(value))
            .or_else(|| self.object_name_end(value))
    }

    /// The index past the word at `i` a template writes some of, which may
    /// be an option, and the list after it.
    fn templated_option_end(&self, i: usize) -> Option<usize> {
        let past = self.template_word_end(i)?;
        Some(self.parens_end(past).unwrap_or(past))
    }

    /// The index past the block (`{% if %}`, `{% for %}`) at `i`, where it
    /// and the blocks in it hold only options, each read by `option`.
    fn option_block_end(
        &mut self,
        i: usize,
        option: impl Fn(&mut Self, usize) -> Option<usize>,
    ) -> Option<usize> {
        let end = self.template_block_end(i)?;
        let mut at = i;
        while at < end {
            at = if matches!(self.tokens[at].kind, TokenKind::JinjaStmtOpen) {
                let close = self.tokens[at..end]
                    .iter()
                    .position(|t| matches!(t.kind, TokenKind::JinjaStmtClose))?;
                at + close + 1
            } else if self.comma_at(at) {
                at + 1
            } else {
                option(self, at)?
            };
        }
        (at == end).then_some(end)
    }

    /// The policy clause that `alternatives` open at `i`: the policy's name
    /// after them and, where `columns_after` is written after the name, the
    /// parenthesised column list that follows it. `None` where neither
    /// alternative is written or no name follows.
    fn policy_clause_at(
        &self,
        i: usize,
        alternatives: &[&[&str]],
        columns_after: Option<&[&str]>,
    ) -> Option<PolicyClause> {
        let (next, policy) =
            self.object_ref_at(self.any_words_end(i, alternatives)?, self.id_gen.next())?;
        let listed = columns_after
            .and_then(|words| self.words_end(next, words))
            .and_then(|open| Some((open, self.parens_end(open)?)));
        Some(match listed {
            Some((open, end)) => PolicyClause {
                next: end,
                named: next,
                policy,
                columns: self.column_spans_in_parens(open),
            },
            None => PolicyClause {
                next,
                named: next,
                policy,
                columns: Vec::new(),
            },
        })
    }

    /// `[WITH] MASKING POLICY name [USING (col, …)]` at `i`.
    pub(crate) fn masking_policy_at(&self, i: usize) -> Option<PolicyClause> {
        self.policy_arguments_at(
            i,
            &[&["WITH", "MASKING", "POLICY"], &["MASKING", "POLICY"]],
            &["USING"],
        )
    }

    /// Databricks `MASK function [USING COLUMNS (col, …)]` at `i`.
    pub(crate) fn mask_function_at(&self, i: usize) -> Option<PolicyClause> {
        self.policy_arguments_at(i, &[&["MASK"]], &["USING", "COLUMNS"])
    }

    /// [`Self::policy_clause_at`] where the list after `arguments_after`
    /// holds the policy's arguments, columns and constants: each element's
    /// first token.
    fn policy_arguments_at(
        &self,
        i: usize,
        alternatives: &[&[&str]],
        arguments_after: &[&str],
    ) -> Option<PolicyClause> {
        let mut clause = self.policy_clause_at(i, alternatives, Some(arguments_after))?;
        if let Some(open) = self.words_end(clause.named, arguments_after) {
            clause.columns = self.argument_spans_in_parens(open);
        }
        Some(clause)
    }

    /// SQL Server's `MASKED WITH (FUNCTION = '…')` at `i`, and the index
    /// past it.
    pub(crate) fn dynamic_mask_at(&self, i: usize) -> Option<(crate::ast::AstDynamicMask, usize)> {
        let open = self.words_end(i, &["MASKED", "WITH"])?;
        let next = self.parens_end(open)?;
        let function = self
            .words_end(open + 1, &["FUNCTION"])
            .filter(|&eq| {
                eq + 1 < next
                    && matches!(
                        self.tokens[eq].kind,
                        TokenKind::Operator(crate::lexer::Operator::Eq)
                    )
            })
            .map(|eq| &self.tokens[eq + 1])
            .filter(|value| value.kind.is_string_literal())
            .map(|value| value.span);
        Some((
            crate::ast::AstDynamicMask {
                masked_span: self.tokens[i].span,
                with_span: Span {
                    start: self.tokens[open - 1].span.start,
                    end: self.tokens[next - 1].span.end,
                },
                function,
            },
            next,
        ))
    }

    /// `[WITH] PROJECTION POLICY name` at `i`.
    pub(crate) fn projection_policy_at(&self, i: usize) -> Option<PolicyClause> {
        self.policy_clause_at(
            i,
            &[&["WITH", "PROJECTION", "POLICY"], &["PROJECTION", "POLICY"]],
            None,
        )
    }

    /// `[WITH] ROW ACCESS POLICY name [ON (col, …)]` at `i`.
    pub(crate) fn row_access_policy_at(&self, i: usize) -> Option<PolicyClause> {
        self.policy_clause_at(
            i,
            &[
                &["WITH", "ROW", "ACCESS", "POLICY"],
                &["ROW", "ACCESS", "POLICY"],
            ],
            Some(&["ON"]),
        )
    }

    /// Databricks `[WITH] ROW FILTER function [ON (col, …)]` at `i`.
    pub(crate) fn row_filter_at(&self, i: usize) -> Option<PolicyClause> {
        self.policy_clause_at(
            i,
            &[&["WITH", "ROW", "FILTER"], &["ROW", "FILTER"]],
            Some(&["ON"]),
        )
    }

    /// `[WITH] AGGREGATION POLICY name [ENTITY KEY (col, …)]` at `i`.
    pub(crate) fn aggregation_policy_at(&self, i: usize) -> Option<PolicyClause> {
        self.policy_clause_at(
            i,
            &[
                &["WITH", "AGGREGATION", "POLICY"],
                &["AGGREGATION", "POLICY"],
            ],
            Some(&["ENTITY", "KEY"]),
        )
    }

    /// `[WITH] JOIN POLICY name [ALLOWED JOIN KEYS (col, …)]` at `i`.
    pub(crate) fn join_policy_at(&self, i: usize) -> Option<PolicyClause> {
        self.policy_clause_at(
            i,
            &[&["WITH", "JOIN", "POLICY"], &["JOIN", "POLICY"]],
            Some(&["ALLOWED", "JOIN", "KEYS"]),
        )
    }

    /// The comment a column's BigQuery `OPTIONS (description = …)` gives it,
    /// where it is a string.
    pub(crate) fn options_description(
        &self,
        options: &[crate::ast::AstTableProperty],
    ) -> Option<Span> {
        self.option_value(options, "description")?.text
    }

    /// The BigQuery option `key` of `options`, whose value is a text.
    fn option_value(
        &self,
        options: &[crate::ast::AstTableProperty],
        key: &str,
    ) -> Option<TextOption> {
        let entry = options.iter().find(|entry| {
            self.source
                .get(entry.key_span.start as usize..entry.key_span.end as usize)
                .is_some_and(|written| written.eq_ignore_ascii_case(key))
        })?;
        let value = entry.value.as_ref().and_then(AstExpr::written);
        let text = value.and_then(|value| match value {
            crate::ast::AstWritten::Literal(literal) => match literal {
                crate::ast::AstLiteral::String { span } => Some(*span),
                // No text, or one that is not written as one string.
                crate::ast::AstLiteral::Number { .. }
                | crate::ast::AstLiteral::Money { .. }
                | crate::ast::AstLiteral::Adjacent { .. }
                | crate::ast::AstLiteral::StringWithJinja { .. }
                | crate::ast::AstLiteral::Boolean { .. }
                | crate::ast::AstLiteral::Null { .. }
                | crate::ast::AstLiteral::Interval { .. } => None,
            },
            crate::ast::AstWritten::Name(_) | crate::ast::AstWritten::Variable => None,
        });
        Some(TextOption {
            span: entry.span,
            text,
        })
    }

    /// Snowflake's contacts in the `(purpose = contact, …)` that opens at
    /// `open`; `None` where the list is not written so.
    pub(crate) fn contacts_in_parens(&self, open: usize) -> Option<Vec<crate::ast::AstContact>> {
        self.items_in_parens(open, |k| {
            let (purpose_end, purpose) =
                self.name_span_at(k, crate::parser::core::NamePosition::Object)?;
            if !self.eq_at(purpose_end) {
                return None;
            }
            let (next, contact) = self.object_ref_at(purpose_end + 1, self.id_gen.next())?;
            Some((next, crate::ast::AstContact { purpose, contact }))
        })
    }

    /// The items of the `(item, …)` that opens at `open`, each read by
    /// `item` from its first token: the index past it and what it is.
    /// `None` where an item is not read or the list does not end at `)`.
    fn items_in_parens<T>(
        &self,
        open: usize,
        item: impl Fn(usize) -> Option<(usize, T)>,
    ) -> Option<Vec<T>> {
        let close = self.parens_end(open)? - 1;
        let mut items = Vec::new();
        let mut at = open + 1;
        loop {
            let (next, read) = item(at)?;
            items.push(read);
            if next == close {
                return Some(items);
            }
            if !matches!(
                self.tokens.get(next)?.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
            ) {
                return None;
            }
            at = next + 1;
        }
    }

    /// Snowflake's data metric functions in the `(function ON (col, …), …)`
    /// that opens at `open`; `None` where the list is not written so.
    pub(crate) fn metric_functions_in_parens(
        &self,
        open: usize,
    ) -> Option<Vec<crate::ast::AstMetricFunction>> {
        self.items_in_parens(open, |k| {
            let (named, function) = self.object_ref_at(k, self.id_gen.next())?;
            let on = self.words_end(named, &["ON"])?;
            let next = self.parens_end(on)?;
            let columns = self.column_spans_in_parens(on);
            Some((next, crate::ast::AstMetricFunction { function, columns }))
        })
    }

    /// Snowflake's `COPY TAGS` or `COPY = (GRANTS | TAGS | COMMENTS, …)`, or
    /// Databricks' `COPY *`, at `i`: what it passes on, and the index past
    /// it.
    pub(crate) fn copied_metadata_at(
        &self,
        i: usize,
    ) -> Option<(usize, Vec<crate::ast::AstCopiedMetadata>)> {
        use crate::ast::AstCopiedMetadata as C;
        if let Some(past) = self.words_end(i, &["COPY", "TAGS"]) {
            return Some((past, vec![C::Tags]));
        }
        if let Some(past) = self.words_end(i, &["COPY", "*"]) {
            return Some((past, vec![C::Grants, C::Comments, C::Tags]));
        }
        let at = self.words_end(i, &["COPY"]).filter(|&at| self.eq_at(at))?;
        let past = self.parens_end(at + 1)?;
        let copies = self.items_in_parens(at + 1, |k| {
            [
                ("GRANTS", C::Grants),
                ("TAGS", C::Tags),
                ("COMMENTS", C::Comments),
            ]
            .into_iter()
            .find_map(|(word, copied)| Some((self.words_end(k, &[word])?, copied)))
        })?;
        Some((past, copies))
    }

    /// The first token of each element of the `(…)` that opens at `open`: a
    /// column's name or a constant a policy is given.
    pub(crate) fn argument_spans_in_parens(&self, open: usize) -> Vec<Span> {
        self.element_ranges_in_parens(open)
            .into_iter()
            .map(|(first, _)| self.tokens[first].span)
            .collect()
    }

    /// The first and last token of each element of the `(…)` that opens at
    /// `open`, split at its commas outside inner parentheses.
    pub(crate) fn element_ranges_in_parens(&self, open: usize) -> Vec<(usize, usize)> {
        use crate::lexer::Punctuation;
        let Some(past) = self.parens_end(open) else {
            return Vec::new();
        };
        let mut ranges = Vec::new();
        let mut first = open + 1;
        let mut depth = 0usize;
        for (k, token) in self.tokens.iter().enumerate().take(past).skip(open + 1) {
            let kind = &token.kind;
            let ends = if matches!(kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
                false
            } else if matches!(kind, TokenKind::Punctuation(Punctuation::RParen)) {
                // The list's own `)` ends its last element.
                match depth.checked_sub(1) {
                    Some(inner) => {
                        depth = inner;
                        false
                    }
                    None => true,
                }
            } else {
                depth == 0 && matches!(kind, TokenKind::Punctuation(Punctuation::Comma))
            };
            if ends {
                if k > first {
                    ranges.push((first, k - 1));
                }
                first = k + 1;
            }
        }
        ranges
    }

    /// Snowflake `[WITH] STORAGE LIFECYCLE POLICY name ON (col, …)` at `i`.
    pub(crate) fn storage_lifecycle_policy_at(&self, i: usize) -> Option<PolicyClause> {
        self.policy_clause_at(
            i,
            &[
                &["WITH", "STORAGE", "LIFECYCLE", "POLICY"],
                &["STORAGE", "LIFECYCLE", "POLICY"],
            ],
            Some(&["ON"]),
        )
    }

    /// The single-token names of the `(col, …)` that opens at `open`.
    pub(crate) fn column_spans_in_parens(&self, open: usize) -> Vec<Span> {
        self.parens_end(open)
            .map(|end| self.constraint_columns_at(open, end).columns)
            .unwrap_or_default()
    }

    /// The index past the names the policy or tag option at `i` holds:
    /// `ROW ACCESS POLICY name [ON (…)]`, `ROW FILTER name [ON (…)]`,
    /// `AGGREGATION POLICY name`, `JOIN POLICY name`, `TAG ( name = value
    /// [, …] )`, each with the `WITH` that may open it. `None` for any other
    /// option, or where its names are not read whole.
    fn option_names_end(&self, i: usize) -> Option<usize> {
        use crate::parser::core::NamePosition;
        if let Some(clause) = self
            .row_access_policy_at(i)
            .or_else(|| self.row_filter_at(i))
            .or_else(|| self.aggregation_policy_at(i))
            .or_else(|| self.join_policy_at(i))
            .or_else(|| self.storage_lifecycle_policy_at(i))
        {
            return Some(clause.next);
        }
        let open = self.any_words_end(i, &[&["WITH", "TAG"], &["TAG"]])?;
        let close_end = self.parens_end(open)?;
        let tag = |j: usize| {
            self.name_span_at(j, NamePosition::Object)
                .and_then(|(next, _)| self.eq_value_end(next))
        };
        (self.comma_list_end(open + 1, tag)? + 1 == close_end).then_some(close_end)
    }

    /// The `PARTITION OF parent [(columns)] { FOR VALUES … | DEFAULT }` clause
    /// at `i`. The bound is read through its parentheses (`IN (…)`,
    /// `FROM (…) TO (…)`, `WITH (…)`); one that is not written that way ends
    /// the clause where it was last read.
    pub(crate) fn partition_of_at(&self, i: usize) -> Option<PartitionOfClause> {
        let name_at = self.words_end(i, &["PARTITION", "OF"])?;
        let (mut next, parent) = self.object_ref_at(name_at, self.id_gen.next())?;
        let columns_open = self.parens_end(next).map(|_| next);
        if let Some(end) = self.parens_end(next) {
            next = end;
        }
        let bound = match self.partition_bound_at(next) {
            Some((past, bound)) => {
                next = past;
                Some(bound)
            }
            None => {
                if let Some(values) = self.words_end(next, &["FOR", "VALUES"]) {
                    next = values;
                }
                None
            }
        };
        Some(PartitionOfClause {
            next,
            parent,
            columns_open,
            bound,
        })
    }

    /// A partition's bound at `i`: `DEFAULT`, or `FOR VALUES` with `IN (…)`,
    /// `FROM (…) TO (…)` or `WITH (MODULUS m, REMAINDER r)`; and the index
    /// past it.
    fn partition_bound_at(&self, i: usize) -> Option<(usize, crate::ast::AstPartitionBound)> {
        use crate::ast::AstPartitionBound as B;
        if let Some(past) = self.words_end(i, &["DEFAULT"]) {
            return Some((past, B::Default));
        }
        let values = self.words_end(i, &["FOR", "VALUES"])?;
        let elements = |open: usize| -> Vec<Span> {
            self.element_ranges_in_parens(open)
                .into_iter()
                .filter_map(|(first, last)| self.tokens_span(first, last + 1))
                .collect()
        };
        if let Some(open) = self.words_end(values, &["IN"]) {
            return Some((self.parens_end(open)?, B::In(elements(open))));
        }
        if let Some(open) = self.words_end(values, &["WITH"]) {
            let past = self.parens_end(open)?;
            let ranges = self.element_ranges_in_parens(open);
            let number = |word: &str| {
                ranges
                    .iter()
                    .find(|&&(first, last)| last == first + 1 && self.word_at(first, word))
                    .map(|&(_, last)| self.tokens[last].span)
            };
            return Some((
                past,
                B::Hash {
                    modulus: number("MODULUS"),
                    remainder: number("REMAINDER"),
                },
            ));
        }
        let from = self.words_end(values, &["FROM"])?;
        let to = self
            .parens_end(from)
            .and_then(|past| self.words_end(past, &["TO"]))?;
        Some((
            self.parens_end(to)?,
            B::Range {
                from: elements(from),
                to: elements(to),
            },
        ))
    }

    /// The query a table is made from, at the current token, which starts
    /// at `query_start`: a `SELECT`, a `VALUES`, a set operation or a pipe
    /// query, else the text to the statement's end, unread. Returned with
    /// its end.
    pub(crate) fn table_query(
        &mut self,
        query_start: u32,
    ) -> (Result<Box<AstStmt>, crate::ast::UnreadText>, u32) {
        let query_start_idx = self.idx;
        match self.parse_statement() {
            Ok(stmt) if stmt.as_query().is_some() => {
                let end = stmt.span().end;
                return (Ok(Box::new(stmt)), end);
            }
            // Another statement: the text after it is read as unread.
            Ok(_) => {}
            Err(_) => self.idx = query_start_idx,
        }
        let mut end = query_start;
        while let Some(t) = self.peek() {
            match t.kind {
                TokenKind::Eof
                | TokenKind::Punctuation(crate::lexer::Punctuation::Semi)
                | TokenKind::Operator(crate::lexer::Operator::Pipe) => break,
                _ => {
                    let t2 = self
                        .advance()
                        .expect_invariant("table query token should be available after peek");
                    end = t2.span.end;
                }
            }
        }
        (
            Err(crate::ast::UnreadText {
                span: Span {
                    start: query_start,
                    end,
                },
            }),
            end,
        )
    }

    /// Whether a Databricks streaming table's `FLOW` clause starts at `i`:
    /// `FLOW` followed by `INSERT`, `AUTO` or `REPLACE`.
    fn table_flow_at(&self, i: usize) -> bool {
        self.word_at(i, "FLOW")
            && ["INSERT", "AUTO", "REPLACE"]
                .iter()
                .any(|word| self.word_at(i + 1, word))
    }

    /// The index past `WITH ( CREDENTIAL <name> )` at `i`, which names the
    /// credential a Databricks table's `LOCATION` is read with, and the
    /// name's span.
    fn location_credential_at(&self, i: usize) -> Option<(usize, Span)> {
        let open = self.words_end(i, &["WITH"])?;
        let opens = self.tokens.get(open).is_some_and(|t| {
            matches!(
                t.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            )
        });
        if !opens || !self.word_at(open + 1, "CREDENTIAL") {
            return None;
        }
        let (past, name) =
            self.name_span_at(open + 2, crate::parser::core::NamePosition::Object)?;
        let closes = self.tokens.get(past).is_some_and(|t| {
            matches!(
                t.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            )
        });
        closes.then_some((past + 1, name))
    }

    /// The string literal at `i`.
    /// The Redshift storage option at `i` of a table or a materialized
    /// view, and the index past it.
    pub(crate) fn storage_key_at(&self, i: usize) -> Option<(usize, StorageKey)> {
        use crate::ast::{AstBackupMode as B, AstDistStyle as D, AstSortKeySpec as S};
        let value_of = |at: usize, values: &[(&str, StorageKey)]| {
            values
                .iter()
                .find(|(word, _)| self.word_at(at, word))
                .map(|&(_, key)| (at + 1, key))
        };
        if let Some(value) = self.words_end(i, &["DISTSTYLE"]) {
            return value_of(
                value,
                &[
                    ("EVEN", StorageKey::DistStyle(D::Even)),
                    ("KEY", StorageKey::DistStyle(D::Key)),
                    ("ALL", StorageKey::DistStyle(D::All)),
                    ("AUTO", StorageKey::DistStyle(D::Auto)),
                ],
            );
        }
        if let Some(value) = self.words_end(i, &["BACKUP"]) {
            return value_of(
                value,
                &[
                    ("YES", StorageKey::Backup(B::Yes)),
                    ("NO", StorageKey::Backup(B::No)),
                ],
            );
        }
        if let Some(open) = self.words_end(i, &["DISTKEY"]) {
            return Some((self.parens_end(open).unwrap_or(open), StorageKey::DistKey));
        }
        let (open, spec) = if let Some(open) = self.words_end(i, &["COMPOUND", "SORTKEY"]) {
            (open, S::Compound)
        } else if let Some(open) = self.words_end(i, &["INTERLEAVED", "SORTKEY"]) {
            (open, S::Interleaved)
        } else if let Some(auto) = self.words_end(i, &["SORTKEY", "AUTO"]) {
            return Some((auto, StorageKey::SortKey(S::Auto)));
        } else {
            (self.words_end(i, &["SORTKEY"])?, S::Compound)
        };
        Some((
            self.parens_end(open).unwrap_or(open),
            StorageKey::SortKey(spec),
        ))
    }

    pub(crate) fn string_literal_at(&self, i: usize) -> Option<Span> {
        self.tokens
            .get(i)
            .filter(|t| t.kind.is_string_literal())
            .map(|t| t.span)
    }

    /// The string literal token that ends at `end`.
    fn string_literal_ending_at(&self, end: u32) -> Option<Span> {
        let at = self.tokens.partition_point(|t| t.span.end < end);
        self.string_literal_at(at).filter(|span| span.end == end)
    }

    /// The MySQL table option at `i` ([`Self::valued_table_option_at`]):
    /// the index past its key and past its value. BigQuery's `WITH
    /// CONNECTION` is no such option.
    fn mysql_table_option_at(&self, i: usize) -> Option<(usize, usize)> {
        let connection_of_with = self.word_at(i, "CONNECTION")
            && i.checked_sub(1)
                .is_some_and(|prev| self.word_at(prev, "WITH"));
        self.valued_table_option_at(i)
            .filter(|_| !connection_of_with)
    }

    /// The data type the type parser reads at `at`, where it ends within
    /// the column's type run `run`, and the index past it. The parser is
    /// left where it was.
    fn column_data_type_at(
        &mut self,
        at: usize,
        run: Span,
    ) -> Option<(crate::ast::AstDataType, usize)> {
        let resume = self.idx;
        self.idx = at;
        let read = self.parse_data_type().and_then(Result::ok);
        let end = self.idx;
        self.idx = resume;
        read.filter(|_| end > at && self.tokens[end - 1].span.end <= run.end)
            .map(|data_type| (data_type, end))
    }

    /// Whether the token at `i` is a word an `=` follows: the key of an
    /// option written `KEY = value`.
    pub(crate) fn assigned_option_at(&self, i: usize) -> bool {
        self.is_word_at(i)
            && self
                .tokens
                .get(i + 1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Eq)))
    }

    /// The clauses of the `CREATE TABLE` options written over the tokens
    /// `from..to`, read in one walk of them. Outside parentheses, an option
    /// word ([`is_table_option_starter`]) or the key of an option written
    /// `KEY = value` opens a clause read by
    /// [`Self::read_opened_table_option`]; the clauses no option word
    /// opens are read where they start ([`Self::read_unopened_table_option`]).
    /// The names a policy or tag option holds are read whole, so no part of
    /// them starts an option (`TAG (gov.comment.t = 'x')`); nor does the
    /// bound of a partition, or a partition clause (`PARTITION BY KEY
    /// ALGORITHM = 2 (id)`).
    fn parse_create_table_options(&mut self, from: usize, to: usize) -> TableOptionClauses {
        use crate::lexer::Punctuation;
        let mut clauses = TableOptionClauses::default();
        let to = to.min(self.tokens.len());
        let mut starters = Vec::new();
        let mut depth = 0usize;
        let mut i = from;
        while i < to {
            if depth == 0 {
                self.read_unopened_table_option(i, to, &mut clauses);
                if let Some((_, past)) = self
                    .mysql_table_option_at(i)
                    .filter(|&(_, past)| past <= to)
                {
                    starters.push(i);
                    i = past;
                    continue;
                }
                // The word a `WITH` opens its option with (`WITH CONTACT =
                // …`) is that option's.
                let opened_by_with = i.checked_sub(1).is_some_and(|with| {
                    starters.last() == Some(&with) && self.word_at(with, "WITH")
                });
                if is_table_option_starter(self.tokens[i].lexeme(self.source))
                    || (self.assigned_option_at(i) && !opened_by_with)
                {
                    starters.push(i);
                    if let Some(next) = self
                        .partition_of_at(i)
                        .map(|clause| clause.next)
                        .or_else(|| self.option_names_end(i))
                        .or_else(|| self.partition_clause_at(i, to).map(|(past, _)| past))
                        .filter(|&next| next <= to)
                    {
                        i = next;
                        continue;
                    }
                }
            }
            let kind = &self.tokens[i].kind;
            if matches!(kind, TokenKind::Punctuation(Punctuation::LParen)) {
                depth += 1;
            } else if matches!(kind, TokenKind::Punctuation(Punctuation::RParen)) {
                depth = depth.saturating_sub(1);
            }
            i += 1;
        }
        for (pos, &start) in starters.iter().enumerate() {
            let end = starters.get(pos + 1).copied().unwrap_or(to);
            self.read_opened_table_option(start, end, to, &mut clauses);
        }
        clauses
    }

    /// Reads into `clauses` the table option at `i` that no option word
    /// opens: `INHERITS (…)`, `LOCATION '…'`, `DEFAULT COLLATION name`, the
    /// name `USING` gives
    /// (`USING DELTA`, PostgreSQL's `USING heap`), `OPTIONS (…)`,
    /// `TBLPROPERTIES (…)`, or the keys of a partition clause. The options
    /// end at `to`.
    fn read_unopened_table_option(
        &mut self,
        i: usize,
        to: usize,
        clauses: &mut TableOptionClauses,
    ) {
        if clauses.bucketing.is_none() {
            clauses.bucketing = self
                .bucketing_at(i)
                .filter(|(past, _)| *past <= to)
                .map(|(_, bucketing)| bucketing);
        }
        if let Some((_, format)) = self.hive_format_at(i).filter(|(past, _)| *past <= to) {
            use crate::ast::{AstRowFormat, AstStoredAs};
            let entries = |p: &mut Self, open: Option<usize>| {
                open.map(|open| p.property_list_entries(open))
                    .unwrap_or_default()
            };
            match format {
                HiveFormat::Delimited(delimiters) => {
                    clauses.row_format = Some(AstRowFormat::Delimited(delimiters));
                }
                HiveFormat::Serde { class, properties } => {
                    let properties = entries(self, properties);
                    clauses.row_format = Some(AstRowFormat::Serde { class, properties });
                }
                HiveFormat::StoredAs(format) => {
                    clauses.stored_as = Some(AstStoredAs::Format(format));
                }
                HiveFormat::InputOutput { input, output } => {
                    clauses.stored_as = Some(AstStoredAs::InputOutput { input, output });
                }
                HiveFormat::Handler { class, properties } => {
                    let properties = entries(self, properties);
                    clauses.stored_as = Some(AstStoredAs::Handler { class, properties });
                }
            }
        }
        // MySQL's `IGNORE` / `REPLACE` right before the query.
        let before_query = |k: usize| {
            self.word_at(k, "AS")
                || self.word_at(k, "SELECT")
                || self.word_at(k, "WITH")
                || self.word_at(k, "TABLE")
                || self.tokens.get(k).is_some_and(|t| {
                    matches!(
                        t.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    )
                })
        };
        if clauses.written_kind.is_none() {
            use crate::ast::AstTableKind as K;
            clauses.written_kind = [
                ("FILETABLE", K::FileTable),
                ("NODE", K::Node),
                ("EDGE", K::Edge),
            ]
            .into_iter()
            .find_map(|(word, kind)| {
                self.words_end(i, &["AS", word])
                    .filter(|&past| past <= to)
                    .map(|_| kind)
            });
        }
        if clauses.start_transaction_span.is_none() {
            if let Some(past) = self
                .words_end(i, &["START", "TRANSACTION"])
                .filter(|&past| past <= to)
            {
                clauses.start_transaction_span = self.tokens_span(i, past);
            }
        }
        if clauses.duplicates.is_none() && (i + 1 >= to || before_query(i + 1)) {
            if self.word_at(i, "IGNORE") {
                clauses.duplicates =
                    Some(crate::ast::AstDuplicateRows::Ignore(self.tokens[i].span));
            } else if self.word_at(i, "REPLACE") {
                clauses.duplicates =
                    Some(crate::ast::AstDuplicateRows::Replace(self.tokens[i].span));
            }
        }
        if clauses.on_commit.is_none() {
            use crate::ast::AstOnCommit;
            clauses.on_commit = [
                (
                    &["ON", "COMMIT", "PRESERVE", "ROWS"][..],
                    AstOnCommit::PreserveRows,
                ),
                (
                    &["ON", "COMMIT", "DELETE", "ROWS"][..],
                    AstOnCommit::DeleteRows,
                ),
                (&["ON", "COMMIT", "DROP"][..], AstOnCommit::Drop),
            ]
            .into_iter()
            .find(|(words, _)| self.words_end(i, words).is_some_and(|past| past <= to))
            .map(|(_, on_commit)| on_commit);
        }
        // PostgreSQL's typed table, `OF type [(column [WITH OPTIONS] …)]`.
        if clauses.of_type.is_none() {
            if let Some((past, of_type)) = self
                .words_end(i, &["OF"])
                .and_then(|name_at| self.object_ref_at(name_at, self.id_gen.next()))
                .filter(|(past, _)| *past <= to)
            {
                clauses.of_type = Some(of_type);
                if let Some(close) = self.parens_end(past).filter(|&close| close <= to) {
                    clauses.typed_elements =
                        Some(self.parse_create_table_columns_and_constraints(past + 1, close - 1));
                }
            }
        }
        if self.word_at(i, "INHERITS") {
            if clauses.sources.inherits.is_empty() {
                clauses.sources.inherits = self.object_ref_list_at(i + 1);
            }
        } else if self.word_at(i, "LOCATION") {
            if clauses.location.is_none() && i + 1 < to {
                clauses.location = self.string_literal_at(i + 1);
                if clauses.location.is_some() {
                    clauses.location_credential = self
                        .location_credential_at(i + 2)
                        .filter(|(past, _)| *past <= to)
                        .map(|(_, name)| name);
                }
            }
        } else if self.word_at(i, "USING") && !self.word_at(i + 1, "TEMPLATE") {
            if clauses.data_source.is_none() && i + 1 < to {
                clauses.data_source = self
                    .name_span_at(i + 1, crate::parser::core::NamePosition::Object)
                    .filter(|(past, _)| *past <= to)
                    .map(|(_, span)| span);
            }
        } else if let Some(at) = self
            .words_end(i, &["DEFAULT", "COLLATION"])
            .filter(|&at| at < to)
        {
            // Databricks' `DEFAULT COLLATION <collation>`.
            clauses.default_collation = self
                .name_span_at(at, crate::parser::core::NamePosition::Object)
                .filter(|(past, _)| *past <= to)
                .map(|(_, span)| span);
        } else if self.word_at(i, "TBLPROPERTIES") {
            clauses.tblproperties = self.property_list_entries(i + 1);
        } else if self.word_at(i, "OPTIONS") {
            clauses.source_options = self.property_list_entries(i + 1);
        } else if clauses.partition_keys.is_empty() {
            clauses.partition_keys = self.partition_keys_at(i, to);
            // A `PARTITIONED BY` item with a type is a column of the table.
            if let Some(open) = self.words_end(i, &["PARTITIONED", "BY"]) {
                if let Some(close) = self.parens_end(open).filter(|&close| close <= to) {
                    clauses.partition_columns = self
                        .parse_create_table_columns_and_constraints(open + 1, close - 1)
                        .columns
                        .into_iter()
                        .filter(|column| column.data_type_span.is_some())
                        .collect();
                }
            }
        }
    }

    /// Reads into `clauses` the table option the option word at `start_idx`
    /// opens, written over the tokens `start_idx..end_idx`. The options end
    /// at `options_end_idx`.
    fn read_opened_table_option(
        &mut self,
        start_idx: usize,
        end_idx: usize,
        options_end_idx: usize,
        clauses: &mut TableOptionClauses,
    ) {
        let tok = &self.tokens[start_idx];
        let lexeme = tok.lexeme(self.source);
        let opt_span = Span {
            start: tok.span.start,
            end: self.tokens[end_idx - 1].span.end,
        };
        // A MySQL table option is a property; `ENGINE` names the data
        // source, `DATA DIRECTORY` where the table's files are.
        if let Some((key_end, past)) = self
            .mysql_table_option_at(start_idx)
            .filter(|&(_, past)| past <= end_idx)
        {
            let value_at = match self.eq_at(key_end) {
                true => key_end + 1,
                false => key_end,
            };
            // The key is the option's name: MySQL's `[DEFAULT] CHARACTER SET`
            // is `CHARACTER SET`.
            let key_at = match self.word_at(start_idx, "DEFAULT") && start_idx + 1 < key_end {
                true => start_idx + 1,
                false => start_idx,
            };
            if let (Some(span), Some(key_span)) = (
                self.tokens_span(start_idx, past),
                self.tokens_span(key_at, key_end),
            ) {
                clauses.properties.push(crate::ast::AstTableProperty {
                    span,
                    key_span,
                    value: self.expr_of_tokens(value_at, past),
                    value_span: self.tokens_span(value_at, past),
                    options: self.switched_options(value_at, past),
                    switch: self.option_switch(value_at, past),
                });
            }
            if self.word_at(start_idx, "UNION") && clauses.sources.union_of.is_empty() {
                clauses.sources.union_of = self.object_ref_list_at(value_at);
            }
            if self.word_at(start_idx, "ENGINE") && clauses.data_source.is_none() {
                clauses.data_source = self
                    .name_span_at(value_at, crate::parser::core::NamePosition::Object)
                    .filter(|(name_past, _)| *name_past <= past)
                    .map(|(_, span)| span);
            }
            if self.words_end(start_idx, &["DATA", "DIRECTORY"]).is_some()
                && clauses.location.is_none()
            {
                clauses.location = self.string_literal_at(value_at);
            }
            return;
        }
        // An option written `KEY = value` is a property, whatever clause
        // below also reads it.
        if self.assigned_option_at(start_idx) && start_idx + 2 <= end_idx {
            clauses.properties.push(crate::ast::AstTableProperty {
                span: opt_span,
                key_span: tok.span,
                value: self.expr_of_tokens(start_idx + 2, end_idx),
                value_span: self.tokens_span(start_idx + 2, end_idx),
                options: self.switched_options(start_idx + 2, end_idx),
                switch: self.option_switch(start_idx + 2, end_idx),
            });
        }
        let next_word =
            |word: &str| start_idx + 1 < options_end_idx && self.word_at(start_idx + 1, word);

        // A policy whose name is read whole; the options below hold the
        // clauses whose names are not.
        let in_options = |clause: PolicyClause| (clause.next <= options_end_idx).then_some(clause);
        let with = self.word_at(start_idx, "WITH");
        if let Some(clause) = self.row_access_policy_at(start_idx).and_then(in_options) {
            if with {
                clauses.with_row_access_policy_span = Some(opt_span);
            } else {
                clauses.row_access_policy_span = Some(opt_span);
            }
            clauses.policies.row_access = Some(clause);
        } else if let Some(clause) = self.row_filter_at(start_idx).and_then(in_options) {
            // A row filter is the row access policy of Databricks: its
            // clause takes the span of one.
            if with {
                clauses.with_row_access_policy_span = Some(opt_span);
            } else {
                clauses.row_access_policy_span = Some(opt_span);
            }
            clauses.policies.row_filter = Some(clause);
        } else if let Some(clause) = self.aggregation_policy_at(start_idx).and_then(in_options) {
            clauses.aggregation_policy_span = Some(opt_span);
            clauses.policies.aggregation = Some(clause);
        } else if let Some(clause) = self.join_policy_at(start_idx).and_then(in_options) {
            clauses.join_policy_span = Some(opt_span);
            clauses.policies.join = Some(clause);
        } else if let Some(clause) = self
            .storage_lifecycle_policy_at(start_idx)
            .and_then(in_options)
        {
            clauses.storage_lifecycle_policy_span = Some(opt_span);
            clauses.policies.storage_lifecycle = Some(clause);
        } else if lexeme.eq_ignore_ascii_case("CLUSTER") {
            clauses.cluster_by_span = Some(opt_span);
            clauses.cluster_by_exprs = self.parse_cluster_by_expressions(start_idx, end_idx);
        } else if let Some(clause) = self
            .partition_of_at(start_idx)
            .filter(|clause| clause.next <= options_end_idx)
        {
            clauses.partition_by_span = Some(joined(clauses.partition_by_span, opt_span));
            clauses.sources.partition_of = Some(clause.parent);
            clauses.sources.partition_bound = clause.bound;
            if let Some(open) = clause.columns_open {
                if let Some(close) = self.parens_end(open) {
                    clauses.typed_elements =
                        Some(self.parse_create_table_columns_and_constraints(open + 1, close - 1));
                }
            }
        } else if lexeme.eq_ignore_ascii_case("PARTITION") {
            // A partition that is itself partitioned: both clauses.
            clauses.partition_by_span = Some(joined(clauses.partition_by_span, opt_span));
            if clauses.partition_layout.is_none() {
                clauses.partition_layout = self
                    .partition_clause_at(start_idx, end_idx)
                    .and_then(|(_, layout)| layout);
            }
        } else if lexeme.eq_ignore_ascii_case("COPY") {
            // COPY TAGS, COPY GRANTS, or BigQuery's COPY table
            if let Some((_, copies)) = self.copied_metadata_at(start_idx) {
                clauses.copies = copies;
            }
            if next_word("TAGS") {
                clauses.copy_tags_span = Some(opt_span);
            } else if next_word("GRANTS") {
                clauses.copy_grants_span = Some(opt_span);
            } else if let Some((_, table)) = (start_idx + 1 < options_end_idx)
                .then(|| self.object_ref_at(start_idx + 1, self.id_gen.next()))
                .flatten()
                .filter(|(next, _)| *next <= options_end_idx)
            {
                clauses.sources.copy = Some(table);
            } else {
                clauses.copy_grants_span = Some(opt_span);
            }
        } else if lexeme.eq_ignore_ascii_case("DATA_RETENTION_TIME_IN_DAYS") {
            clauses.data_retention_time_in_days_span = Some(opt_span);
        } else if lexeme.eq_ignore_ascii_case("MAX_DATA_EXTENSION_TIME_IN_DAYS") {
            clauses.max_data_extension_time_in_days_span = Some(opt_span);
        } else if lexeme.eq_ignore_ascii_case("DEFAULT_DDL_COLLATION") {
            clauses.default_ddl_collation_span = Some(opt_span);
        } else if lexeme.eq_ignore_ascii_case("ROW") {
            if next_word("ACCESS") {
                clauses.row_access_policy_span = Some(opt_span);
            }
        } else if lexeme.eq_ignore_ascii_case("AGGREGATION") {
            clauses.aggregation_policy_span = Some(opt_span);
        } else if lexeme.eq_ignore_ascii_case("JOIN") {
            clauses.join_policy_span = Some(opt_span);
        } else if lexeme.eq_ignore_ascii_case("STORAGE") {
            clauses.storage_lifecycle_policy_span = Some(opt_span);
        } else if let Some(open) = self.any_words_end(start_idx, &[&["WITH", "TAG"], &["TAG"]]) {
            clauses.tag_span = Some(opt_span);
            if let Some((_, read)) = self.parenthesised_tag_list_at(open, TagListShape::Assignments)
            {
                self.record_tag_list_secrets(&read);
                clauses.tags = read;
            }
        } else if lexeme.eq_ignore_ascii_case("ENABLE_SCHEMA_EVOLUTION") {
            clauses.enable_schema_evolution_span = Some(opt_span);
        } else if lexeme.eq_ignore_ascii_case("COMMENT") {
            let equals = self
                .tokens
                .get(start_idx + 1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Eq)));
            let value = start_idx + 1 + usize::from(equals);
            clauses.comment = Some(crate::ast::AstTableComment {
                span: opt_span,
                text: (value < options_end_idx)
                    .then(|| self.string_literal_at(value))
                    .flatten(),
            });
        } else if with {
            // Distinguish WITH ROW ACCESS POLICY vs WITH <other>; a
            // `LOCATION`'s `WITH (CREDENTIAL <name>)` is read with it.
            let location_credential = start_idx > 1
                && self.word_at(start_idx - 2, "LOCATION")
                && self.location_credential_at(start_idx).is_some();
            if next_word("ROW") {
                clauses.with_row_access_policy_span = Some(opt_span);
            } else if !location_credential
                && self.tokens.get(start_idx + 1).is_some_and(|t| {
                    matches!(
                        t.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    )
                })
            {
                // `WITH (…)`: the table's options (PostgreSQL storage
                // parameters, T-SQL `DATA_COMPRESSION = PAGE`).
                let entries = self.property_list_entries(start_idx + 1);
                clauses.properties.extend(entries);
            } else if next_word("CONNECTION") {
                // BigQuery's `WITH CONNECTION <name>`: the connection the
                // table's files are read and written with.
                if clauses.location_credential.is_none() {
                    clauses.location_credential = self
                        .name_span_at(start_idx + 2, crate::parser::core::NamePosition::Object)
                        .filter(|(past, _)| *past <= end_idx)
                        .map(|(_, span)| span);
                }
            } else if start_idx + 1 < options_end_idx && !location_credential {
                clauses.with_contact_span = Some(opt_span);
                if let Some(open) = self.words_end(start_idx, &["WITH", "CONTACT"]) {
                    clauses.contacts = self.contacts_in_parens(open).unwrap_or_default();
                }
            }
        } else if lexeme.eq_ignore_ascii_case("CHANGE_TRACKING") {
            clauses.change_tracking_span = Some(opt_span);
        } else if let Some((_, key)) = self.storage_key_at(start_idx) {
            match key {
                StorageKey::DistStyle(style) => clauses.dist_style = Some(style),
                StorageKey::DistKey => clauses.dist_key_present = true,
                // The `SORTKEY` after `COMPOUND` / `INTERLEAVED` keeps it.
                StorageKey::SortKey(spec) => {
                    clauses.sort_key.get_or_insert(spec);
                }
                StorageKey::Backup(mode) => clauses.backup = Some(mode),
            }
        }
    }
    pub(crate) fn try_parse_create_table_stmt(&mut self) -> crate::error::ParseResult<AstStmt> {
        use crate::error::{ExpectInvariant, ParseError, ParseErrorKind, ParseResultExt};

        let create_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["CREATE".to_string()])?; // CREATE
        let keyword_span = create_tok.span;
        let mut span = keyword_span;
        let mut temp_kind_span: Option<Span> = None;
        let mut persistence: Option<crate::ast::AstTablePersistence> = None;
        let mut table_kind: Option<crate::ast::AstTableKind> = None;
        let mut table_kind_span: Option<Span> = None;

        let mut columns_span: Option<Span> = None;
        let mut lparen_span: Option<Span> = None;
        let mut rparen_span: Option<Span> = None;

        let mut columns: Vec<AstCreateTableColumn> = Vec::new();
        let mut like_elements: Vec<crate::ast::AstTableLikeItem> = Vec::new();
        let mut periods: Vec<crate::ast::AstTablePeriod> = Vec::new();
        let mut constraints: Vec<AstCreateTableConstraint> = Vec::new();

        // Optional OR REPLACE / OR ALTER (Snowflake) / OR REFRESH (Databricks
        // pipeline table). Databricks `REPLACE TABLE`: the leading keyword is
        // the replace; Snowflake's `DEFINE TABLE`: it is the `OR ALTER`.
        let defines = create_tok
            .lexeme(self.source)
            .eq_ignore_ascii_case("DEFINE");
        let replaces = matches!(create_tok.kind, TokenKind::Keyword(Keyword::Replace));
        let or_clause =
            self.parse_or_clause(&[AstOrWord::Replace, AstOrWord::Alter, AstOrWord::Refresh])?;
        let ast_or_clause = match (replaces, defines) {
            (true, _) => Some(AstOrClause {
                word: AstOrWord::Replace,
                span: keyword_span,
            }),
            (false, true) => Some(AstOrClause {
                word: AstOrWord::Alter,
                span: keyword_span,
            }),
            (false, false) => or_clause.clause(),
        };
        if let Some(clause) = or_clause.span {
            span.end = clause.end;
        }

        // Optional Snowflake procedure-scoped temp-table prefix:
        // `PROCEDURE SCOPED { TEMP | TEMPORARY } TABLE` declares a table that
        // lives only for the current stored-procedure execution. Despite the
        // PROCEDURE keyword it creates a TABLE; the dispatcher routes it here
        // when SCOPED follows PROCEDURE. The TEMP/TEMPORARY keyword is left for
        // the temp-modifier block below, so the table is also marked temporary.
        let mut scoped_span: Option<Span> = None;
        if let Some(tok) = self.peek() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("PROCEDURE")
                && self
                    .tokens
                    .get(self.idx + 1)
                    .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case("SCOPED"))
            {
                let proc_tok = self
                    .advance()
                    .expect_invariant("PROCEDURE keyword should be available after peek");
                let scoped_tok = self
                    .advance()
                    .expect_invariant("SCOPED identifier should be available after peek");
                scoped_span = Some(Span {
                    start: proc_tok.span.start,
                    end: scoped_tok.span.end,
                });
                span.end = scoped_tok.span.end;
            }
        }

        // Optional temp/transient modifiers as a single span.
        // Syntax: [ { [ { LOCAL | GLOBAL } ] TEMP | TEMPORARY | VOLATILE | TRANSIENT } ]
        if let Some(tok) = self.peek() {
            let mut start_span: Option<Span> = None;
            let mut end_span: Option<Span> = None;

            // Check for optional LOCAL or GLOBAL prefix
            if tok.lexeme(self.source).eq_ignore_ascii_case("LOCAL")
                || tok.lexeme(self.source).eq_ignore_ascii_case("GLOBAL")
            {
                let t = self
                    .advance()
                    .expect_invariant("LOCAL/GLOBAL keyword should be available after peek");
                start_span = Some(t.span);
                end_span = Some(t.span);

                // After LOCAL/GLOBAL, check for table type keyword
                if let Some(tok2) = self.peek() {
                    if tok2.lexeme(self.source).eq_ignore_ascii_case("TEMP")
                        || tok2.lexeme(self.source).eq_ignore_ascii_case("TEMPORARY")
                        || tok2.lexeme(self.source).eq_ignore_ascii_case("VOLATILE")
                    {
                        let t2 = self.advance().expect_invariant(
                            "TEMP/TEMPORARY/VOLATILE keyword should be available after peek",
                        );
                        end_span = Some(t2.span);
                        persistence =
                            Some(if t2.lexeme(self.source).eq_ignore_ascii_case("VOLATILE") {
                                crate::ast::AstTablePersistence::Volatile
                            } else {
                                crate::ast::AstTablePersistence::Temporary
                            });
                    }
                }
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("TEMP")
                || tok.lexeme(self.source).eq_ignore_ascii_case("TEMPORARY")
                || tok.lexeme(self.source).eq_ignore_ascii_case("VOLATILE")
                || tok.lexeme(self.source).eq_ignore_ascii_case("TRANSIENT")
            {
                // No LOCAL/GLOBAL prefix, just table type keyword
                let t = self
                    .advance()
                    .expect_invariant("Table type keyword (TEMP/TEMPORARY/VOLATILE/TRANSIENT) should be available after peek");
                let word = t.lexeme(self.source);
                persistence = Some(if word.eq_ignore_ascii_case("TRANSIENT") {
                    crate::ast::AstTablePersistence::Transient
                } else if word.eq_ignore_ascii_case("VOLATILE") {
                    crate::ast::AstTablePersistence::Volatile
                } else {
                    crate::ast::AstTablePersistence::Temporary
                });
                start_span = Some(t.span);
                end_span = Some(t.span);
            }

            // PostgreSQL `UNLOGGED`: a persistent table whose writes skip
            // the write-ahead log; it is not a temporary table.
            if start_span.is_none() && tok.lexeme(self.source).eq_ignore_ascii_case("UNLOGGED") {
                let t = self
                    .advance()
                    .expect_invariant("UNLOGGED keyword should be available after peek");
                span.end = t.span.end;
                persistence = Some(crate::ast::AstTablePersistence::Unlogged);
            }

            // Set temp_kind_span if we found any table type keywords
            if let (Some(start), Some(end)) = (start_span, end_span) {
                temp_kind_span = Some(Span {
                    start: start.start,
                    end: end.end,
                });
                span.end = end.end;
            }
        }

        // Snowflake's `READ ONLY` before `TABLE`: a clone that refuses DML.
        let read_only_span = self
            .words_end(self.idx, &["READ", "ONLY"])
            .filter(|&past| self.word_at(past, "TABLE"))
            .and_then(|past| self.tokens_span(self.idx, past));
        if let Some(read_only) = read_only_span {
            self.idx += 2;
            span.end = read_only.end;
        }

        // Databricks / Hive `EXTERNAL` before `TABLE`.
        let mut external_span: Option<Span> = None;
        if self.word_at(self.idx, "EXTERNAL") && self.word_at(self.idx + 1, "TABLE") {
            let external = self
                .advance()
                .expect_invariant("EXTERNAL keyword should be available after peek");
            span.end = external.span.end;
            external_span = Some(external.span);
        }

        // Databricks `PRIVATE` before `STREAMING TABLE`: a pipeline's private
        // streaming table.
        let mut private_span: Option<Span> = None;
        if self.word_at(self.idx, "PRIVATE") && self.word_at(self.idx + 1, "STREAMING") {
            let private = self
                .advance()
                .expect_invariant("PRIVATE keyword should be available after peek");
            span.end = private.span.end;
            private_span = Some(private.span);
        }

        // Optional Databricks `STREAMING` modifier: a streaming table is a
        // table, so the word is consumed and marks nothing; before `LIVE` it
        // opens that modifier's span.
        let mut streaming_span: Option<Span> = None;
        if self
            .peek()
            .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case("STREAMING"))
            && (self.word_at(self.idx + 1, "TABLE") || self.word_at(self.idx + 1, "LIVE"))
        {
            let streaming = self
                .advance()
                .expect_invariant("STREAMING keyword should be available after peek");
            span.end = streaming.span.end;
            streaming_span = Some(streaming.span);
        }

        // Optional Databricks DLT modifier: LIVE TABLE
        if let Some(tok) = self.peek() {
            if tok.lexeme(self.source).eq_ignore_ascii_case("LIVE") {
                let live_tok = self
                    .advance()
                    .expect_invariant("LIVE keyword should be available after peek");
                span.end = live_tok.span.end;
                temp_kind_span = Some(match temp_kind_span.or(streaming_span) {
                    Some(existing) => Span {
                        start: existing.start,
                        end: live_tok.span.end,
                    },
                    None => live_tok.span,
                });
            }
        }

        // Optional Snowflake table-kind variant: ICEBERG | HYBRID | EVENT |
        // INTERACTIVE, captured only when immediately followed by TABLE (so a bare
        // `CREATE EVENT <name>` is left for other handlers).
        if let Some(tok) = self.peek() {
            let kind = if tok.lexeme(self.source).eq_ignore_ascii_case("ICEBERG") {
                Some(crate::ast::AstTableKind::Iceberg)
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("HYBRID") {
                Some(crate::ast::AstTableKind::Hybrid)
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("EVENT") {
                Some(crate::ast::AstTableKind::Event)
            } else if tok.lexeme(self.source).eq_ignore_ascii_case("INTERACTIVE") {
                Some(crate::ast::AstTableKind::Interactive)
            } else {
                None
            };
            if let Some(k) = kind {
                if self
                    .tokens
                    .get(self.idx + 1)
                    .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case("TABLE"))
                {
                    let kind_tok = self
                        .advance()
                        .expect_invariant("table-kind keyword should be available after peek");
                    table_kind = Some(k);
                    table_kind_span = Some(kind_tok.span);
                    span.end = kind_tok.span.end;
                }
            }
        }

        // Expect TABLE keyword; if we see PROCEDURE instead, surface a clear
        // not-yet-supported error to keep tests and user experience aligned.
        let table_tok = self.advance().ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "CREATE TABLE requires TABLE keyword".to_string(),
                },
            )
        })?;
        if table_tok
            .lexeme(self.source)
            .eq_ignore_ascii_case("PROCEDURE")
        {
            return Err(ParseError::new(
                table_tok.span,
                ParseErrorKind::InvalidStatement {
                    message:
                        "CREATE PROCEDURE statements are not yet fully supported in this context"
                            .to_string(),
                },
            ));
        }
        if !table_tok.lexeme(self.source).eq_ignore_ascii_case("TABLE") {
            return Err(ParseError::new(
                table_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!(
                        "Expected TABLE keyword, found {}",
                        Parser::token_description(table_tok, self.source)
                    ),
                },
            ));
        }
        let table_keyword_span: Option<Span> = Some(table_tok.span);
        span.end = table_tok.span.end;

        // The name region is `[IF NOT EXISTS] part ('.' part)*`, where a part
        // may be an identifier, a keyword usable as an identifier, or a Jinja
        // expression (`{{ ... }}`) in a templated model. At a *name-part
        // position* — the first token, and each token right after a '.' — a
        // clause/option keyword sitting there IS the name (`clone`, `copy`,
        // `tag`), not the start of a clause. A part goes on only through
        // tokens written against it with nothing between (`${env}_db`,
        // `{{ prefix }}_orders`): a word after whitespace starts what follows
        // the name.
        // Consume an optional IF NOT EXISTS prefix so the scan lands on the name,
        // keeping the following part-position logic correct across dialects.
        let mut if_not_exists_span = None;
        if self
            .peek()
            .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case("IF"))
            && self
                .tokens
                .get(self.idx + 1)
                .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case("NOT"))
            && self
                .tokens
                .get(self.idx + 2)
                .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case("EXISTS"))
        {
            let if_tok = self
                .advance()
                .expect_invariant("IF should be available after peek");
            self.advance();
            let exists = self
                .advance()
                .expect_invariant("EXISTS should be available after peek");
            span.end = exists.span.end;
            if_not_exists_span = Some(Span {
                start: if_tok.span.start,
                end: exists.span.end,
            });
        }
        let name_start_idx = self.idx;
        // `IDENTIFIER(<expression>)` names the table by its argument.
        let identifier_call = self.identifier_arguments_at(name_start_idx);
        if let Some((end, _)) = &identifier_call {
            self.idx = *end;
        }

        let mut at_part_start = true;
        while let Some(tok) = self.peek() {
            if identifier_call.is_some() {
                break;
            }
            let step = self.name_region_step(name_start_idx, self.idx);
            if matches!(tok.kind, TokenKind::JinjaExprOpen) {
                if let Some(next) = step {
                    self.idx = next;
                    at_part_start = false;
                    continue;
                }
            }
            if at_part_start && self.can_be_identifier_token(tok) {
                let _ = self.advance();
                at_part_start = false;
                continue;
            }
            if self.should_stop_scan_at_statement_start(tok)
                || self.ends_create_table_name_at(self.idx)
            {
                break;
            }
            let lexeme = tok.lexeme(self.source);
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::Dot)
            ) {
                let _ = self.advance();
                at_part_start = true;
                continue;
            }
            let ends_name = matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                    | TokenKind::Keyword(Keyword::Like)
                    | TokenKind::Keyword(Keyword::As)
                    | TokenKind::Keyword(Keyword::Using)
                    | TokenKind::Keyword(Keyword::From)
                    | TokenKind::Eof
                    | TokenKind::Punctuation(crate::lexer::Punctuation::Semi)
                    | TokenKind::Operator(crate::lexer::Operator::Pipe)
            ) || lexeme.eq_ignore_ascii_case("CLONE")
                // Databricks: DEEP/SHALLOW before CLONE
                || ((lexeme.eq_ignore_ascii_case("DEEP")
                    || lexeme.eq_ignore_ascii_case("SHALLOW"))
                    && self.word_at(self.idx + 1, "CLONE"))
                || is_table_option_starter(lexeme)
                // `OPTIONS (…)` / `TBLPROPERTIES (…)` written straight after the name.
                || ["OPTIONS", "TBLPROPERTIES"]
                    .iter()
                    .any(|w| lexeme.eq_ignore_ascii_case(w));
            if ends_name {
                break;
            }
            match step {
                Some(next) => self.idx = next,
                None => break,
            }
        }
        let name_end_idx = self.idx;
        let mut name: Option<crate::ast::AstObjectRef> = None;
        if name_end_idx > name_start_idx {
            let node_id = self.id_gen.next();
            let mut read = self.object_ref_of_range(name_start_idx, name_end_idx, node_id);
            match identifier_call {
                Some((_, arguments)) => read.set_identifier_args(arguments),
                // `identifier` written before its column list is a one-part name.
                None if read.parts.is_none()
                    && name_end_idx == name_start_idx + 1
                    && self.word_at(name_start_idx, "IDENTIFIER") =>
                {
                    read.parts = Some(vec![Some(crate::ast::AstNamePart::Word(
                        self.tokens[name_start_idx].span,
                    ))]);
                }
                None => {}
            }
            span.end = read.span.end;
            name = Some(read);
        }

        // `CLUSTER BY (…)` before the column list, as Snowflake's `GET_DDL`
        // writes it.
        let list_at = self
            .cluster_by_end(self.idx)
            .filter(|past| self.parens_end(*past).is_some() && !self.bare_query_at(*past));
        let mut leading_options = TableOptionClauses::default();
        if let Some(past) = list_at {
            let from = self.idx;
            self.idx = past;
            leading_options = self.read_created_options(from, past);
        }

        // Optional column list starting with '('. Capture balanced parentheses.
        // MySQL's `t (SELECT …)` has a query there.
        if let Some(tok) = self.peek() {
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            ) && !self.bare_query_at(self.idx)
            {
                let start = tok.span.start;
                // Capture the opening paren span
                lparen_span = Some(tok.span);
                // The `)` that closes it before the statement ends. A `(` left
                // open at the statement's end is a parse error, so the statement
                // surfaces as OpaqueContent rather than absorbing the statements
                // after it into its column list.
                if let Some(close) = self.closing_paren_index(self.idx) {
                    let close_span = self.tokens[close].span;
                    rparen_span = Some(close_span);
                    columns_span = Some(Span {
                        start,
                        end: close_span.end,
                    });
                    span.end = close_span.end;
                    self.idx = close + 1;
                }
                if columns_span.is_none() {
                    return Err(ParseError::new(
                        Span {
                            start,
                            end: start + 1,
                        },
                        ParseErrorKind::UnexpectedEof {
                            expected: vec![")".to_string()],
                        },
                    ));
                }
            }
        }

        // Parse table options BEFORE checking for variant keywords
        // This ensures CLUSTER BY, COPY GRANTS, etc. are consumed before we look for AS/LIKE/CLONE
        let options_start_idx = self.idx;
        let mut options_end_idx = self.created_options_end(options_start_idx);
        // BigQuery's `COPY source`, which follows the table's name: after a
        // column list, a `COPY` is a statement.
        if options_end_idx == options_start_idx && columns_span.is_none() {
            let copied = self
                .words_end(options_start_idx, &["COPY"])
                .and_then(|source| self.object_name_end(source));
            if let Some(past) = copied {
                options_end_idx = self.created_options_end(past);
            }
        }

        // Past the options, on to a variant keyword or the end: the secrets
        // of that text are recorded too, once. The parser is then left where
        // the options end.
        let text_read = options_end_idx < self.table_text_read_to;
        while let Some(tok) = self.peek() {
            if self.idx >= options_end_idx
                && (text_read
                    || self.should_stop_scan_at_statement_start(tok)
                    // A streaming table's `FLOW` clause ends the options.
                    || self.table_flow_at(self.idx))
            {
                break;
            }
            let using_template_start = tok.lexeme(self.source).eq_ignore_ascii_case("USING")
                && self
                    .tokens
                    .get(self.idx + 1)
                    .is_some_and(|t| t.lexeme(self.source).eq_ignore_ascii_case("TEMPLATE"));
            // A partition's bound (`FROM (…) TO (…)`) is part of its option.
            if let Some(clause) = self.partition_of_at(self.idx) {
                self.idx = clause.next;
                continue;
            }
            // Databricks / Hive `STORED AS <format>`: an option, its `AS`
            // heads no query.
            if let Some(past) = self.words_end(self.idx, &["STORED", "AS"]) {
                self.idx = past;
                continue;
            }
            let starts_variant = using_template_start
                || matches!(
                    tok.kind,
                    TokenKind::Keyword(
                        Keyword::Like | Keyword::As | Keyword::From | Keyword::Select
                    )
                )
                || self
                    .any_words_end(
                        self.idx,
                        &[&["CLONE"], &["DEEP", "CLONE"], &["SHALLOW", "CLONE"]],
                    )
                    .is_some();
            if self.idx >= options_end_idx && (ends_table_text(tok) || starts_variant) {
                break;
            }
            // The secrets of a data source's `OPTIONS (…)` and of
            // `TBLPROPERTIES (…)`, at any depth.
            if ["OPTIONS", "TBLPROPERTIES"]
                .iter()
                .any(|w| tok.lexeme(self.source).eq_ignore_ascii_case(w))
            {
                self.record_property_list_secrets(self.idx + 1);
            }
            self.advance()
                .expect_invariant("table option token should be available after peek");
        }
        let read = self.read_created_options(options_start_idx, options_end_idx);
        let mut options = leading_options.or(read);

        // Set table_options_span from parsed options
        let mut table_options_span = self.tokens_span(options_start_idx, options_end_idx);
        if let Some(options_span) = table_options_span {
            span.end = options_span.end;
        }

        // Databricks: a streaming table's `FLOW` clause. An insert flow's
        // query is the table's, as `AS <query>`'s is.
        let mut flow_query = None;
        let flow = if self.table_flow_at(self.idx) {
            let flow = self.table_flow()?;
            span.end = flow.span.end;
            if matches!(flow.kind, crate::ast::AstTableFlowKind::Insert { .. }) {
                let query_start = self.current_span().start;
                let (query, end) = self.table_query(query_start);
                span.end = end;
                flow_query = Some(query);
            }
            Some(flow)
        } else {
            None
        };

        // NOW check for variant keywords (LIKE, CLONE, AS, etc.)
        // Since table options are already consumed, we're positioned right at the variant keyword
        let as_span = self
            .peek()
            .filter(|t| matches!(t.kind, TokenKind::Keyword(Keyword::As)))
            .map(|t| t.span);
        let variant_result = self.parse_create_table_variant(&mut span);
        let mut variant: AstCreateTableVariant = variant_result.0;
        let mut as_span = as_span.filter(|_| variant == AstCreateTableVariant::Ctas);
        let like_source_span: Option<Span> = variant_result.1;
        let clone_source_span: Option<Span> = variant_result.2;
        let mut ctas_query: Option<Result<Box<AstStmt>, crate::ast::UnreadText>> = match flow_query
        {
            Some(query) => {
                variant = AstCreateTableVariant::Ctas;
                Some(query)
            }
            None => variant_result.3,
        };
        let time_travel = variant_result.4;
        let using_template_span: Option<Span> = variant_result.5;
        let from_archive_span: Option<Span> = variant_result.6;
        let from_snapshot_set_span: Option<Span> = variant_result.7;
        let clone_kind: Option<crate::ast::CloneKind> = variant_result.8;
        let clone_kind_span: Option<Span> = variant_result.9;
        let clone_tblproperties_span: Option<Span> = variant_result.10;
        let clone_location_span: Option<Span> = variant_result.11;
        let clone_temporal_span: Option<Span> = variant_result.12;
        let like_source: Option<AstObjectRef> = variant_result.13;
        let clone_source: Option<AstObjectRef> = variant_result.14;
        let clone_tblproperties: Vec<crate::ast::AstTableProperty> = variant_result.15;
        let from_archive = variant_result.16;
        let template_query = variant_result.17;
        if variant == AstCreateTableVariant::Plain && options.sources.copy.is_some() {
            variant = AstCreateTableVariant::Copy;
        }

        // The table's options after its source (`CREATE TABLE t LIKE s COPY
        // GRANTS`).
        if variant.takes_options_after_its_source() {
            // The text of a LIKE clause, and of a template, runs over the
            // options after it: they are read from just past the source.
            let past_source = match variant {
                AstCreateTableVariant::Like => like_source.as_ref().map(|source| {
                    self.tokens
                        .partition_point(|t| t.span.end <= source.span.end)
                }),
                AstCreateTableVariant::UsingTemplate => using_template_span.and_then(|clause| {
                    self.template_end(self.tokens.partition_point(|t| t.span.start < clause.start))
                }),
                AstCreateTableVariant::Clone
                | AstCreateTableVariant::Plain
                | AstCreateTableVariant::Copy
                | AstCreateTableVariant::Ctas
                | AstCreateTableVariant::FromArchive
                | AstCreateTableVariant::FromSnapshotSet => None,
            };
            let post_variant_start_idx = past_source.map_or(self.idx, |past| past.min(self.idx));
            let post_variant_end_idx = self.created_options_end(post_variant_start_idx);
            let text_read = post_variant_end_idx < self.table_text_read_to;
            while let Some(tok) = self.peek() {
                if self.idx >= post_variant_end_idx
                    && (text_read
                        || ends_table_text(tok)
                        || self.should_stop_scan_at_statement_start(tok))
                {
                    break;
                }
                self.advance()
                    .expect_invariant("table option token should be available after peek");
            }
            let post = self.read_created_options(post_variant_start_idx, post_variant_end_idx);
            options = options.or(post);

            // Update table_options_span to include post-variant options
            if let Some(post_span) = self.tokens_span(post_variant_start_idx, post_variant_end_idx)
            {
                table_options_span = Some(joined(table_options_span, post_span));
                span.end = span.end.max(post_span.end);
            }

            // BigQuery's `LIKE source … AS query`: the query fills the table.
            if variant == AstCreateTableVariant::Like && self.word_at(self.idx, "AS") {
                as_span = Some(self.tokens[self.idx].span);
                ctas_query = self.created_query(&mut span);
                variant = AstCreateTableVariant::Ctas;
            }
        }

        // Update span to include CTAS query if present
        if let Some(query_result) = &ctas_query {
            let query_end = match query_result {
                Ok(stmt) => stmt.span().end,
                Err(text) => text.span.end,
            };
            span.end = query_end;
        }
        let with_data = match &ctas_query {
            Some(_) => self.take_with_data(),
            None => None,
        };
        let with_data_clause_span = with_data.map(|(clause, _)| clause);
        let with_no_data = with_data.is_some_and(|(_, no_data)| no_data);
        if let Some(clause) = with_data_clause_span {
            span.end = clause.end;
        }

        // Shallow column/constraint splitter inside columns_span, if present.
        if let Some(cols_span) = columns_span {
            // Find token indices corresponding to the interior of the outer ( ... ).
            let mut start_idx_opt: Option<usize> = None;
            let mut end_idx_opt: Option<usize> = None;
            let from = self
                .tokens
                .partition_point(|t| t.span.start < cols_span.start);
            for (i, tok) in self.tokens.iter().enumerate().skip(from) {
                if tok.span.start == cols_span.start {
                    start_idx_opt = Some(i + 1); // token after '('
                }
                if tok.span.end == cols_span.end {
                    end_idx_opt = Some(i); // index of ')'
                    break;
                }
            }
            if let (Some(inner_start), Some(inner_end)) = (start_idx_opt, end_idx_opt) {
                if inner_end > inner_start {
                    let elements =
                        self.parse_create_table_columns_and_constraints(inner_start, inner_end);
                    columns = elements.columns;
                    constraints = elements.constraints;
                    like_elements = elements.like_elements;
                    periods = elements.periods;
                }
            }
        }

        // Note: Snowflake allows multiple PRIMARY KEY constraints (both inline and out-of-line)
        // on the same column. This is valid syntax per the official documentation.
        // We parse and preserve all constraints without validation here.

        let name = name.ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "CREATE TABLE requires table name".to_string(),
                },
            )
        })?;
        let table_keyword_span = table_keyword_span.ok_or_else(|| {
            ParseError::new(
                self.current_span(),
                ParseErrorKind::InvalidStatement {
                    message: "CREATE TABLE requires TABLE keyword".to_string(),
                },
            )
        })?;
        let TableOptionClauses {
            cluster_by_span,
            cluster_by_exprs,
            copy_grants_span,
            copy_tags_span,
            data_retention_time_in_days_span,
            max_data_extension_time_in_days_span,
            default_ddl_collation_span,
            row_access_policy_span,
            with_row_access_policy_span,
            aggregation_policy_span,
            join_policy_span,
            storage_lifecycle_policy_span,
            tag_span,
            tags,
            enable_schema_evolution_span,
            mut comment,
            with_contact_span,
            contacts,
            copies,
            default_collation,
            partition_layout,
            start_transaction_span,
            written_kind,
            bucketing,
            row_format,
            stored_as,
            change_tracking_span,
            partition_by_span,
            partition_keys,
            partition_columns,
            dist_style,
            dist_key_present,
            sort_key,
            backup,
            mut location,
            location_credential,
            data_source,
            tblproperties,
            source_options,
            mut properties,
            duplicates,
            on_commit,
            of_type,
            typed_elements,
            policies,
            sources,
        } = options;
        // An `OPTIONS (…)` with no data source is the table's own (BigQuery):
        // its `description` is the table's comment, its `storage_uri` where
        // the table's files are.
        let source_options = match data_source {
            Some(_) => source_options,
            None => {
                if comment.is_none() {
                    comment = self.option_value(&source_options, "description").map(
                        |TextOption { span, text }| crate::ast::AstTableComment { span, text },
                    );
                }
                if location.is_none() {
                    location = self
                        .option_value(&source_options, "storage_uri")
                        .and_then(|option| option.text);
                }
                properties.extend(source_options);
                Vec::new()
            }
        };
        let (row_access_policy, row_access_policy_columns) =
            PolicyClause::parts(policies.row_access);
        let (aggregation_policy, aggregation_entity_key) =
            PolicyClause::parts(policies.aggregation);
        let (join_policy, join_allowed_keys) = PolicyClause::parts(policies.join);
        let (storage_lifecycle_policy, storage_lifecycle_columns) =
            PolicyClause::parts(policies.storage_lifecycle);
        let (row_filter_function, row_filter_columns) = PolicyClause::parts(policies.row_filter);
        // The columns a `PARTITIONED BY` adds come after the declared ones.
        let partition_columns_added = partition_columns;
        // A typed table's or a partition's list holds its columns' options
        // and its constraints, where no column list is written.
        if let (Some(elements), true) =
            (typed_elements, columns.is_empty() && constraints.is_empty())
        {
            columns = elements.columns;
            constraints = elements.constraints;
        }
        columns.extend(partition_columns_added);
        let stmt = AstCreateTable {
            node_id: self.id_gen.next(),
            span,
            keyword_span,
            or_clause: ast_or_clause,
            scoped_span,
            temp_kind_span,
            persistence,
            private_span,
            flow,
            table_kind: table_kind.or(written_kind),
            table_kind_span,
            table_keyword_span,
            if_not_exists_span,
            name,
            columns_span,
            lparen_span,
            rparen_span,
            variant,
            like_source_span,
            clone_source_span,
            like_source,
            clone_source,
            copy_source: sources.copy,
            of_type,
            partition_of: sources.partition_of,
            partition_bound: sources.partition_bound,
            inherits: sources.inherits,
            union_of: sources.union_of,
            partition_layout,
            start_transaction_span,
            bucketing,
            row_format,
            stored_as,
            external_span,
            like_elements,
            periods,
            read_only_span,
            from_archive,
            clone_kind,
            clone_kind_span,
            clone_tblproperties_span,
            clone_location_span,
            clone_temporal_span,
            as_span,
            ctas_query,
            template_query,
            with_data_clause_span,
            // A clone's properties are read with its source; the table's
            // own options after it.
            tblproperties: clone_tblproperties
                .into_iter()
                .chain(tblproperties)
                .collect(),
            source_options,
            properties,
            duplicates,
            on_commit,
            with_no_data,
            comment,
            // A clone's `LOCATION '…'` is where the new table's files are.
            location: location.or_else(|| {
                clone_location_span.and_then(|clause| self.string_literal_ending_at(clause.end))
            }),
            location_credential,
            data_source,
            partition_keys,
            time_travel,
            table_options_span,
            cluster_by_span,
            cluster_by_exprs,
            dist_style,
            dist_key_present,
            sort_key,
            backup,
            partition_by_span,
            copy_grants_span,
            copy_tags_span,
            change_tracking_span,
            data_retention_time_in_days_span,
            max_data_extension_time_in_days_span,
            default_ddl_collation_span,
            row_access_policy_span,
            row_access_policy,
            row_access_policy_columns,
            aggregation_policy_span,
            aggregation_policy,
            join_policy_span,
            join_policy,
            row_filter_function,
            row_filter_columns,
            storage_lifecycle_policy_span,
            storage_lifecycle_policy,
            storage_lifecycle_columns,
            tag_span,
            tags,
            enable_schema_evolution_span,
            with_row_access_policy_span,
            with_contact_span,
            aggregation_entity_key,
            join_allowed_keys,
            contacts,
            copies,
            default_collation,
            using_template_span,
            from_archive_span,
            from_snapshot_set_span,
            columns,
            constraints,
        };
        Ok(AstStmt::CreateTable(Box::new(stmt)))
    }

    /// Whether the token at `i`, after a `CREATE TABLE` name's first part,
    /// starts what follows the name: MySQL's query written without `AS`
    /// (`SELECT`, or `IGNORE` / `REPLACE` before it or before `AS`), a
    /// table option written `word = value`, or PostgreSQL's `ON COMMIT …`,
    /// `WITHOUT OIDS` or `TABLESPACE …`.
    fn ends_create_table_name_at(&self, i: usize) -> bool {
        let select = |at: usize| {
            self.tokens
                .get(at)
                .is_some_and(|t| matches!(t.kind, TokenKind::Keyword(Keyword::Select)))
        };
        let assigned = self.is_word_at(i)
            && self
                .tokens
                .get(i + 1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Eq)));
        select(i)
            || ((self.word_at(i, "IGNORE") || self.word_at(i, "REPLACE"))
                && (select(i + 1) || self.word_at(i + 1, "AS")))
            || assigned
            || (self.word_at(i, "ON") && self.word_at(i + 1, "COMMIT"))
            || (self.word_at(i, "WITHOUT") && self.word_at(i + 1, "OIDS"))
            || self.word_at(i, "TABLESPACE")
    }

    /// True when tokens at `i` start a `GENERATED ALWAYS` / `GENERATED BY
    /// DEFAULT` clause (PG / MySQL / Databricks generated or identity columns).
    fn is_generated_clause_at(&self, i: usize, end_idx: usize) -> bool {
        if i + 1 >= end_idx
            || !self.tokens[i]
                .lexeme(self.source)
                .eq_ignore_ascii_case("GENERATED")
        {
            return false;
        }
        let next = self.tokens[i + 1].lexeme(self.source);
        next.eq_ignore_ascii_case("ALWAYS")
            || (next.eq_ignore_ascii_case("BY")
                && i + 2 < end_idx
                && self.tokens[i + 2]
                    .lexeme(self.source)
                    .eq_ignore_ascii_case("DEFAULT"))
    }

    /// The index past the column definition at `i`, the column's name past:
    /// its type, where one is written, and its options in any order, each
    /// read whole.
    pub(crate) fn column_definition_end(&mut self, i: usize, value: ColumnValue) -> usize {
        self.column_definition_at(i, value).0
    }

    /// [`Self::column_definition_end`], and the column's own constraints.
    fn column_definition_at(&mut self, i: usize, value: ColumnValue) -> (usize, ColumnRead) {
        // A column may have no type: `total AS price * quantity`. A one-word
        // option written before `(` is a type and its length: MySQL's
        // `BINARY(16)`, where the `BINARY` attribute takes none.
        let length_follows = self.tokens.get(i + 1).is_some_and(|t| {
            matches!(
                t.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            )
        });
        let end = match self.column_option_end(i, value) {
            Some(past) if past == i + 1 && length_follows => self.column_type_end(i).unwrap_or(i),
            Some(_) => i,
            None => self.column_type_end(i).unwrap_or(i),
        };
        self.column_options_at(end, value)
    }

    /// The index past the column options from `i` on, and the words and
    /// blocks of a template among them.
    fn column_options_end(&mut self, i: usize, value: ColumnValue) -> usize {
        self.column_options_at(i, value).0
    }

    /// [`Self::column_options_end`], and the constraints among the options,
    /// each with the state written after it. A constraint in a template's
    /// block is not read: the block may not be rendered.
    fn column_options_at(&mut self, i: usize, value: ColumnValue) -> (usize, ColumnRead) {
        let option = |p: &mut Self, at: usize| {
            p.column_option_end(at, value)
                .or_else(|| p.templated_option_end(at))
        };
        let mut read_options = ColumnRead::default();
        // Whether the option read last is a constraint.
        let mut after_constraint = false;
        let mut end = i;
        loop {
            if let Some((next, read)) = self.column_option_at(end, value) {
                match read {
                    ColumnOption::Plain => after_constraint = false,
                    ColumnOption::Hidden(span) => {
                        read_options.hidden = Some(span);
                        after_constraint = false;
                    }
                    ColumnOption::Encrypted(entries) => {
                        read_options.encryption = entries;
                        after_constraint = false;
                    }
                    ColumnOption::Collation(span) => {
                        read_options.collation = Some(span);
                        after_constraint = false;
                    }
                    ColumnOption::Options(entries) => {
                        read_options.options.extend(entries);
                        after_constraint = false;
                    }
                    ColumnOption::Identity(kind) => {
                        read_options.identity_generation = Some(kind);
                        after_constraint = false;
                    }
                    ColumnOption::Period(period) => {
                        read_options.generated_period = Some(period);
                        after_constraint = false;
                    }
                    ColumnOption::Constraint(constraint) => {
                        read_options.constraints.push(constraint);
                        after_constraint = true;
                    }
                    ColumnOption::State(state) => {
                        if !after_constraint {
                            read_options.not_for_replication |= state.not_for_replication;
                        }
                        if let Some(last) = read_options
                            .constraints
                            .last_mut()
                            .filter(|_| after_constraint)
                        {
                            add_constraint_state(&mut last.state, state);
                            if let Some(read) = self.tokens_span(end, next) {
                                last.span.end = read.end;
                            }
                        }
                    }
                }
                end = next;
                continue;
            }
            after_constraint = false;
            match self
                .templated_option_end(end)
                .or_else(|| self.option_block_end(end, option))
            {
                Some(next) => end = next,
                None => return (end, read_options),
            }
        }
    }

    /// [`Self::column_definition_end`] in an `ALTER TABLE`, which may also
    /// place the column: `FIRST` or `AFTER column`, more options after it.
    pub(crate) fn altered_definition_end(&mut self, i: usize, value: ColumnValue) -> usize {
        let end = self.column_definition_end(i, value);
        self.placed_column_end(end, value)
    }

    /// The index past the place a column is given at `i`, and the options
    /// after it; `i` where none is.
    fn placed_column_end(&mut self, i: usize, value: ColumnValue) -> usize {
        let placed = self.words_end(i, &["FIRST"]).or_else(|| {
            self.words_end(i, &["AFTER"])
                .and_then(|column| self.object_name_end(column))
        });
        placed.map_or(i, |end| self.column_options_end(end, value))
    }

    /// The index past the column whose name, a struct's field
    /// (`address.city`) included, starts at `first`.
    pub(crate) fn named_column_end(&mut self, first: usize) -> usize {
        self.named_column_at(first).0
    }

    /// [`Self::named_column_end`], and the column's own constraints.
    fn named_column_at(&mut self, first: usize) -> (usize, ColumnRead) {
        // A word the dialect reserves may name a column and no object.
        let named = self.object_name_end(first).unwrap_or(first + 1);
        self.column_definition_at(named, ColumnValue::Expression)
    }

    /// The index past the item of a table's definition at `first`, which
    /// ends before `end`: a period, a constraint, an index or a column.
    /// `first` where it starts as a constraint or an index and is not
    /// written as one.
    pub(crate) fn table_item_end(&mut self, first: usize, end: usize) -> usize {
        self.table_item_at(first, end).0
    }

    /// [`Self::table_item_end`], and what the item declares: a column's own
    /// constraints and options, or the table constraint it is.
    pub(crate) fn table_item_at(&mut self, first: usize, end: usize) -> (usize, ColumnRead) {
        if let Some(k) = self.words_end(first, &["PERIOD", "FOR", "SYSTEM_TIME"]) {
            return (self.parens_end(k).unwrap_or(k), ColumnRead::default());
        }
        if !self.table_constraint_at(first, end) {
            return self.named_column_at(first);
        }
        let index = self.any_words_end(first, &[&["KEY"], &["INDEX"], &["FULLTEXT"], &["SPATIAL"]]);
        let (past, constraints) = match index {
            Some(k) => (self.table_index_end(k, end).unwrap_or(first), Vec::new()),
            None => match self.read_table_constraint(first) {
                Some((past, constraint)) => (past, vec![constraint]),
                None => (first, Vec::new()),
            },
        };
        (
            past,
            ColumnRead {
                constraints,
                ..ColumnRead::default()
            },
        )
    }

    /// The index past what follows the word an index in a table's
    /// definition starts with, at `i`. A filter (`WHERE …`) runs to `end`.
    fn table_index_end(&self, i: usize, end: usize) -> Option<usize> {
        let k = self.added_index_end(i)?;
        // A columnstore index may list its columns and its order.
        let k = self.parens_end(k).unwrap_or(k);
        let k = self
            .any_words_end(k, &[&["INCLUDE"], &["ORDER"]])
            .and_then(|at| self.parens_end(at))
            .unwrap_or(k);
        if self.word_at(k, "WHERE") {
            return Some(end);
        }
        let k = self.with_parens_end(k).unwrap_or(k);
        let k = self.filegroup_end(k).unwrap_or(k);
        Some(
            self.words_end(k, &["FILESTREAM_ON"])
                .and_then(|at| self.object_name_end(at))
                .unwrap_or(k),
        )
    }

    /// [`Self::table_item_end`] of an item an `ALTER TABLE` adds, which ends
    /// before `end` and may place its column.
    pub(crate) fn added_item_end(&mut self, first: usize, end: usize) -> usize {
        let read = self.table_item_end(first, end);
        self.placed_column_end(read, ColumnValue::Expression)
    }

    /// The index past the column's type at `i`.
    fn column_type_end(&mut self, i: usize) -> Option<usize> {
        if !self.is_word_at(i) {
            return self.data_type_end(i);
        }
        // `STRUCT<…>`, `ARRAY<…>`, `RANGE<…>`, where the dialect has them.
        let angles = self
            .tokens
            .get(i + 1)
            .filter(|t| matches!(t.kind, TokenKind::Operator(crate::lexer::Operator::Lt)))
            .filter(|_| {
                self.dialect
                    .takes_angle_brackets(self.tokens[i].lexeme(self.source))
            });
        if angles.is_some() {
            let mut depth = 1;
            for at in i + 2..self.tokens.len() {
                if crate::parser::core::ends_statement(&self.tokens[at]) {
                    return None;
                }
                depth = self.type_angle_depth_after(at, depth);
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            return None;
        }
        if let Some(end) = self.any_words_end(i, &[&["LONG", "VARCHAR"], &["LONG", "VARBINARY"]]) {
            return Some(end);
        }
        // `SET('a', 'b')` and `xml(CONTENT s)` hold no length.
        let listed = self
            .name_span_at(i, crate::parser::core::NamePosition::DataType)
            .map_or(i + 1, |(past, _)| past);
        self.data_type_end(i).max(self.parens_end(listed))
    }

    /// The index past the column option at `i`, one that says more of its
    /// type (`UNSIGNED`) included.
    fn column_option_end(&mut self, i: usize, value: ColumnValue) -> Option<usize> {
        self.column_option_at(i, value).map(|(end, _)| end)
    }

    /// [`Self::column_option_end`], and what the option is: a constraint,
    /// the state of the constraint before it, or neither.
    fn column_option_at(&mut self, i: usize, value: ColumnValue) -> Option<(usize, ColumnOption)> {
        use crate::ast::AstConstraintKind as K;
        let constraint = |p: &Self, end: usize, kind, state| {
            Some((
                end,
                ColumnOption::Constraint(crate::ast::AstConstraintDetails {
                    node_id: p.id_gen.next(),
                    name: None,
                    kind,
                    state,
                    span: p.tokens_span(i, end)?,
                }),
            ))
        };
        if let Some(end) = self.words_end(i, &["NOT", "FOR", "REPLICATION"]) {
            let state = crate::ast::AstConstraintState {
                not_for_replication: true,
                ..crate::ast::AstConstraintState::default()
            };
            return Some((end, ColumnOption::State(state)));
        }
        // MySQL's `KEY` in a column's definition is its primary key.
        if let Some(end) = self.words_end(i, &["KEY"]) {
            let kind = K::PrimaryKey {
                columns: Vec::new(),
                index: crate::ast::AstKeyIndex::default(),
            };
            return constraint(self, end, kind, crate::ast::AstConstraintState::default());
        }
        if let Some(end) = self.any_words_end(i, &[&["HIDDEN"], &["INVISIBLE"]]) {
            return Some((end, ColumnOption::Hidden(self.tokens[i].span)));
        }
        if let Some(open) = self.words_end(i, &["ENCRYPTED", "WITH"]) {
            let end = self.parens_end(open)?;
            return Some((
                end,
                ColumnOption::Encrypted(self.property_list_entries(open)),
            ));
        }
        if let Some(k) = self.words_end(i, &["COLLATE"]) {
            let end = self.literal_end(k).or_else(|| self.object_name_end(k))?;
            return Some((end, ColumnOption::Collation(self.tokens_span(k, end)?)));
        }
        if let Some(open) = self.words_end(i, &["OPTIONS"]) {
            let end = self.parens_end(open)?;
            return Some((end, ColumnOption::Options(self.property_list_entries(open))));
        }
        if let Some(k) = self.words_end(i, &["GENERATED", "ALWAYS", "AS"]) {
            use crate::ast::AstGeneratedPeriod as G;
            const PERIODS: [(&str, &str, G); 6] = [
                ("ROW", "START", G::RowStart),
                ("ROW", "END", G::RowEnd),
                ("TRANSACTION_ID", "START", G::TransactionIdStart),
                ("TRANSACTION_ID", "END", G::TransactionIdEnd),
                ("SEQUENCE_NUMBER", "START", G::SequenceNumberStart),
                ("SEQUENCE_NUMBER", "END", G::SequenceNumberEnd),
            ];
            if let Some((end, period)) = PERIODS
                .iter()
                .find_map(|&(what, edge, period)| Some((self.words_end(k, &[what, edge])?, period)))
            {
                return Some((end, ColumnOption::Period(period)));
            }
        }
        let generation = [
            (
                &["GENERATED", "ALWAYS", "AS", "IDENTITY"][..],
                crate::ast::AstIdentityGeneration::Always,
            ),
            (
                &["GENERATED", "BY", "DEFAULT", "AS", "IDENTITY"][..],
                crate::ast::AstIdentityGeneration::ByDefault,
            ),
        ]
        .into_iter()
        .find_map(|(words, kind)| Some((self.words_end(i, words)?, kind)));
        if let Some((identity, kind)) = generation {
            let end = self.parens_end(identity).unwrap_or(identity);
            return Some((end, ColumnOption::Identity(kind)));
        }
        if let Some(end) = self.any_words_end(i, PLAIN_COLUMN_WORDS) {
            return Some((end, ColumnOption::Plain));
        }
        let mut state = crate::ast::AstConstraintState::default();
        let options = self.read_constraint_state(i, &mut state);
        if options > i {
            return Some((options, ColumnOption::State(state)));
        }
        if let Some(k) = self.words_end(i, &["CONSTRAINT"]) {
            let body = self.object_name_end(k)?;
            let name = self.tokens_span(k, body);
            let read = if let Some(at) = self.words_end(body, &["DEFAULT"]) {
                let end = self.column_value_end(at, value)?;
                let kind = K::Default {
                    value: self.expr_of_tokens(at, end).map(Box::new),
                    column: None,
                };
                constraint(self, end, kind, crate::ast::AstConstraintState::default())
            } else if let Some(at) = self.words_end(body, &["NOT", "NULL"]) {
                let state = crate::ast::AstConstraintState {
                    no_inherit: self.words_end(at, &["NO", "INHERIT"]).is_some(),
                    ..crate::ast::AstConstraintState::default()
                };
                let end = self.words_end(at, &["NO", "INHERIT"]).unwrap_or(at);
                constraint(self, end, K::NotNull { column: None }, state)
            } else {
                self.column_option_at(body, value)
            };
            return read.map(|(end, read)| match read {
                ColumnOption::Constraint(mut named) => {
                    named.name = name;
                    if let Some(written) = self.tokens.get(i) {
                        named.span.start = written.span.start;
                    }
                    (end, ColumnOption::Constraint(named))
                }
                ColumnOption::Plain
                | ColumnOption::State(_)
                | ColumnOption::Hidden(_)
                | ColumnOption::Encrypted(_)
                | ColumnOption::Collation(_)
                | ColumnOption::Options(_)
                | ColumnOption::Identity(_)
                | ColumnOption::Period(_) => (end, read),
            });
        }
        if let Some(k) = self.words_end(i, &["PRIMARY", "KEY"]) {
            let (end, _, index) = self.column_key_read(k);
            let kind = K::PrimaryKey {
                columns: Vec::new(),
                index,
            };
            return constraint(self, end, kind, crate::ast::AstConstraintState::default());
        }
        if let Some(k) = self.words_end(i, &["UNIQUE"]) {
            let (end, _, index) = self.column_key_read(k);
            let kind = K::Unique {
                columns: Vec::new(),
                index,
            };
            return constraint(self, end, kind, crate::ast::AstConstraintState::default());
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
            let (end, condition) = self.condition_at(k)?;
            let kind = K::Check {
                condition: Some(Box::new(condition)),
            };
            return constraint(self, end, kind, state);
        }
        let references = if self.word_at(i, "REFERENCES") {
            Some(i)
        } else {
            self.words_end(i, &["FOREIGN", "KEY"])
        };
        if let Some(at) = references {
            let tail = self.read_foreign_key_tail(at)?;
            let (_, references_table) = self.object_ref_at(tail.table_at, self.id_gen.next())?;
            let kind = K::ForeignKey {
                columns: Vec::new(),
                references_table,
                references_columns: tail.columns,
                match_kind: tail.match_kind,
                on_delete: tail.on_delete,
                on_update: tail.on_update,
            };
            return constraint(self, tail.end, kind, tail.state);
        }
        self.plain_column_option_end(i, value)
            .map(|end| (end, ColumnOption::Plain))
    }

    /// The index past the column option at `i` that is no constraint and
    /// no constraint's state ([`Self::column_option_at`]).
    fn plain_column_option_end(&mut self, i: usize, value: ColumnValue) -> Option<usize> {
        // MySQL's `ON UPDATE CURRENT_TIMESTAMP [(n)]`.
        if let Some(k) = self.words_end(i, &["ON", "UPDATE"]) {
            let k = self.any_words_end(
                k,
                &[
                    &["CURRENT_TIMESTAMP"],
                    &["NOW"],
                    &["LOCALTIME"],
                    &["LOCALTIMESTAMP"],
                ],
            )?;
            return Some(self.parens_end(k).unwrap_or(k));
        }
        if let Some(k) = self.words_end(i, &["DEFAULT"]) {
            return self.column_value_end(k, value);
        }
        let generated = self.any_words_end(
            i,
            &[&["GENERATED", "ALWAYS"], &["GENERATED", "BY", "DEFAULT"]],
        );
        if let Some(k) = self.words_end(generated.unwrap_or(i), &["AS"]) {
            return match self.words_end(k, &["IDENTITY"]) {
                Some(identity) => Some(self.parens_end(identity).unwrap_or(identity)),
                None => self.column_value_end(k, value),
            };
        }
        if let Some(k) = self.any_words_end(i, &[&["IDENTITY"], &["AUTOINCREMENT"]]) {
            let counted = |at: usize, words: &[&[&str]]| {
                self.any_words_end(at, words)
                    .and_then(|number| self.number_end(number))
                    .unwrap_or(at)
            };
            return Some(self.parens_end(k).unwrap_or_else(|| {
                let start = counted(k, &[&["START", "WITH"], &["START"]]);
                counted(start, &[&["INCREMENT", "BY"], &["INCREMENT"]])
            }));
        }
        if let Some(k) = self.words_end(i, &["INDEX"]) {
            let name = self.object_name_end(k)?;
            let kind = self
                .any_words_end(
                    name,
                    &[
                        &["CLUSTERED"],
                        &["NONCLUSTERED", "HASH"],
                        &["NONCLUSTERED"],
                        &["HASH"],
                    ],
                )
                .unwrap_or(name);
            let with = self.with_parens_end(kind).unwrap_or(kind);
            let on = self.filegroup_end(with).unwrap_or(with);
            return Some(
                self.words_end(on, &["FILESTREAM_ON"])
                    .and_then(|at| self.object_name_end(at))
                    .unwrap_or(on),
            );
        }
        // Options that take one value.
        if let Some(k) = self.any_words_end(
            i,
            &[
                &["CHARACTER", "SET"],
                &["CHARSET"],
                &["ENCODE"],
                &["STORAGE"],
                &["COMPRESSION"],
                &["COLUMN_FORMAT"],
                &["SRID"],
                &["ENGINE_ATTRIBUTE"],
                &["SECONDARY_ENGINE_ATTRIBUTE"],
            ],
        ) {
            return self.eq_value_end(k).or_else(|| self.option_value_end(k));
        }
        if let Some(k) = self.any_words_end(i, &[&["WITH", "CONTACT"], &["WITH", "TAG"], &["TAG"]])
        {
            return self.parens_end(k);
        }
        self.masking_policy_at(i)
            .or_else(|| self.projection_policy_at(i))
            .or_else(|| self.mask_function_at(i))
            .map(|clause| clause.next)
            .or_else(|| self.dynamic_mask_at(i).map(|(_, next)| next))
    }

    /// The index past a column's default, or what it is generated from, at
    /// `i`.
    fn column_value_end(&mut self, i: usize, value: ColumnValue) -> Option<usize> {
        match value {
            ColumnValue::Expression => self.expr_end(i),
            ColumnValue::Literal => {
                let end = self.literal_end(i).or_else(|| self.option_value_end(i))?;
                // `CURRENT_TIMESTAMP(3)`.
                Some(if self.is_word_at(i) {
                    self.parens_end(end).unwrap_or(end)
                } else {
                    end
                })
            }
        }
    }

    /// The index past what follows a column's own `PRIMARY KEY` or `UNIQUE`
    /// at `i`, and the `(` of the key's index options (`WITH (…)`) where
    /// they are written. MySQL's `ON UPDATE` there is the column's.
    fn column_key_at(&self, i: usize) -> (usize, Option<usize>) {
        let (end, options, _) = self.column_key_read(i);
        (end, options)
    }

    /// [`Self::column_key_at`], and the index the key's words say holds it.
    fn column_key_read(&self, i: usize) -> (usize, Option<usize>, crate::ast::AstKeyIndex) {
        let mut index = crate::ast::AstKeyIndex::default();
        let mut k = i;
        while let Some(next) = (!self.word_at(k, "INDEX"))
            .then(|| self.read_key_index_word(k, &mut index))
            .flatten()
        {
            k = next;
        }
        let k = self.parens_end(k).unwrap_or(k);
        let (k, options) = self.index_parameters_at(k);
        if self.words_end(k, &["ON", "UPDATE"]).is_some() {
            return (k, options, index);
        }
        (self.filegroup_end(k).unwrap_or(k), options, index)
    }

    /// What is left of the item of a table's definition over the tokens
    /// `start..end`, past `read`, where its syntax ends. None where a
    /// template is in the item: it may write any part of it.
    pub(crate) fn unread_item_rest(
        &self,
        start: usize,
        read: usize,
        end: usize,
    ) -> Option<crate::ast::UnreadText> {
        if read >= end {
            return None;
        }
        let written = self.tokens[start..end]
            .iter()
            .any(|t| matches!(t.kind, TokenKind::JinjaExprOpen | TokenKind::JinjaStmtOpen));
        if written || self.span_overlaps_placeholder(self.tokens_span(start, end)?) {
            return None;
        }
        self.tokens_span(read, end)
            .map(|span| crate::ast::UnreadText { span })
    }

    /// The column definition written over the tokens `start_idx..end_idx`,
    /// read as a `CREATE TABLE` column is; `None` where they are no column.
    pub(crate) fn column_as_created(
        &mut self,
        start_idx: usize,
        end_idx: usize,
    ) -> Option<AstCreateTableColumn> {
        let mut columns = Vec::new();
        let mut constraints = Vec::new();
        self.build_create_table_item(start_idx, end_idx, &mut columns, &mut constraints);
        columns.pop()
    }

    fn build_create_table_item(
        &mut self,
        start_idx: usize,
        end_idx: usize,
        columns: &mut Vec<AstCreateTableColumn>,
        constraints: &mut Vec<AstCreateTableConstraint>,
    ) {
        if end_idx <= start_idx {
            return;
        }
        // The item is read by its tokens, not by the expression parser.
        self.record_unparsed_secrets(start_idx, end_idx);
        let first = &self.tokens[start_idx];
        let last = &self.tokens[end_idx - 1];
        let full_span = Span {
            start: first.span.start,
            end: last.span.end,
        };
        // Classify by first non-EOF token in the item.
        let mut j = start_idx;
        while j < end_idx {
            let t0 = &self.tokens[j];
            if matches!(t0.kind, TokenKind::Eof) {
                j += 1;
                continue;
            }
            if self.table_constraint_at(j, end_idx) {
                let (read, mut item) = self.table_item_at(j, end_idx);
                let details = item.constraints.pop();
                let expressions = self.constraint_expressions(start_idx, end_idx);
                let key_options = self.table_key_options(j);
                constraints.push(AstCreateTableConstraint {
                    node_id: self.id_gen.next(),
                    full_span,
                    details,
                    expressions,
                    key_options,
                    unread: self.unread_item_rest(start_idx, read, end_idx),
                });
            } else {
                // Column-level splitting for 3.3: name/type and key constraint spans.
                let mut name_span: Option<Span> = None;
                let mut type_span: Option<Span> = None;
                let mut collate_span: Option<Span> = None;
                let mut not_null_span: Option<Span> = None;
                let mut default_expr_span: Option<Span> = None;
                // Where the `DEFAULT` keyword of `default_expr_span` is: after
                // the `CONSTRAINT name` that names it, where one does.
                let mut default_keyword_at: Option<u32> = None;
                // Where a `CONSTRAINT name` naming the column's default starts.
                let mut default_named_from: Option<u32> = None;
                let mut identity_or_autoincrement_span: Option<Span> = None;
                let mut generated_always_span: Option<Span> = None;
                let mut virtual_expr_span: Option<Span> = None;
                let mut storage_keyword_span: Option<Span> = None;
                let mut inline_constraint_id: Option<crate::syntax::SyntaxInlineConstraintId> =
                    None;
                let mut key_options: Vec<crate::ast::AstTableProperty> = Vec::new();
                let mut not_null_after_constraint = false;
                let mut masking_policy_span: Option<Span> = None;
                let mut masking_policy: Option<AstObjectRef> = None;
                let mut masking_policy_using: Vec<Span> = Vec::new();
                let mut projection_policy: Option<AstObjectRef> = None;
                let mut dynamic_mask: Option<crate::ast::AstDynamicMask> = None;
                let mut tag_span: Option<Span> = None;
                let mut tags: Vec<crate::ast::AstTagRef> = Vec::new();
                let mut comment_span: Option<Span> = None;
                let mut comment: Option<Span> = None;

                // Simple heuristic pass over the item tokens.
                let mut i = start_idx;
                // 1) First word → name_span: a column's name, whatever the
                // word, as no other item starts with it (`row INT`).
                while i < end_idx {
                    let t = &self.tokens[i];
                    if self.is_word_at(i) {
                        name_span = Some(t.span);
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                // Hive's `name: type` (Databricks): the colon is written with
                // the type, which is read past it.
                let colon = self.tokens.get(i).filter(|_| i < end_idx).and_then(|t| {
                    matches!(
                        t.kind,
                        TokenKind::Punctuation(crate::lexer::Punctuation::Colon)
                    )
                    .then_some(t.span.start)
                });
                if colon.is_some() {
                    i += 1;
                }
                let after_name = i;

                // 2) Type tokens up to first constraint keyword. Generated-column
                // clauses (`AS ( expr )`, `GENERATED ALWAYS ...`) end the type run;
                // MSSQL typeless computed columns (`name AS expr`) leave it None.
                let mut type_start: Option<u32> = colon;
                let mut data_start: Option<u32> = None;
                // The type's text ends before a policy clause in its run.
                let mut data_type_span: Option<Span> = None;
                let mut policy_seen = false;
                // Inside `STRUCT<…>`, `ARRAY<…>` or `OBJECT(…)` a field's own
                // `COMMENT` or `NOT NULL` belongs to the type.
                let mut angle_depth: u32 = 0;
                let mut paren_depth: u32 = 0;
                while i < end_idx {
                    let t = &self.tokens[i];
                    let in_fields = angle_depth > 0 || paren_depth > 0;
                    angle_depth = self.type_angle_depth_after(i, angle_depth);
                    let is = |mark| t.kind == TokenKind::Punctuation(mark);
                    if is(crate::lexer::Punctuation::LParen) {
                        paren_depth += 1;
                    } else if is(crate::lexer::Punctuation::RParen) {
                        paren_depth = paren_depth.saturating_sub(1);
                    }
                    // A type the dialect collates keeps its `COLLATE name`.
                    let type_collation = self.collated_type_at(after_name, false)
                        && self.collation_suffix_end(i).is_some();
                    if !in_fields
                        && !type_collation
                        && (is_column_tail_clause_lexeme(t.lexeme(self.source))
                            || self.words_end(i, &["WITH", "OPTIONS"]).is_some())
                    {
                        break;
                    }
                    if !in_fields
                        && (matches!(t.kind, TokenKind::Keyword(Keyword::As))
                            || self.is_generated_clause_at(i, end_idx))
                    {
                        break;
                    }
                    // These clauses stay in the type run; their names are kept.
                    if projection_policy.is_none() {
                        projection_policy = self.projection_policy_at(i).map(|c| c.policy);
                        policy_seen |= projection_policy.is_some();
                    }
                    if masking_policy.is_none() {
                        if let Some(clause) = self.mask_function_at(i) {
                            masking_policy = Some(clause.policy);
                            masking_policy_using = clause.columns;
                            policy_seen = true;
                        }
                    }
                    if dynamic_mask.is_none() {
                        if let Some((mask, _)) = self.dynamic_mask_at(i) {
                            dynamic_mask = Some(mask);
                            policy_seen = true;
                        }
                    }
                    if !policy_seen {
                        data_type_span = Some(Span {
                            start: *data_start.get_or_insert(t.span.start),
                            end: t.span.end,
                        });
                    }
                    if type_start.is_none() {
                        type_start = Some(t.span.start);
                    }
                    type_span = Some(Span {
                        start: type_start
                            .expect_invariant("type_start should be set in previous line"),
                        end: t.span.end,
                    });
                    i += 1;
                }
                let read_type =
                    data_type_span.and_then(|run| self.column_data_type_at(after_name, run));
                // The column's options its type run holds after the type:
                // Redshift's `DISTKEY` / `SORTKEY`, BigQuery's `OPTIONS (…)`,
                // whose `description` is the column's comment.
                let mut dist_key_span: Option<Span> = None;
                let mut sort_key_span: Option<Span> = None;
                if let Some((_, type_end)) = &read_type {
                    let mut at = *type_end;
                    while at < i {
                        if self.word_at(at, "DISTKEY") {
                            dist_key_span = Some(self.tokens[at].span);
                        } else if self.word_at(at, "SORTKEY") {
                            sort_key_span = Some(self.tokens[at].span);
                        }
                        at += 1;
                    }
                }
                let data_type = read_type.map(|(data_type, _)| data_type);

                // 3) Constraint-like tails: carve NOT NULL, DEFAULT expr, IDENTITY/AUTOINCREMENT,
                // MASKING POLICY, TAG, COMMENT, COLLATE.
                while i < end_idx {
                    let t = &self.tokens[i];
                    // GENERATED ALWAYS | GENERATED BY DEFAULT prefix. When followed
                    // by `AS IDENTITY` (identity column, not an expression), fold the
                    // AS into the prefix so the IDENTITY branch carves contiguously.
                    if generated_always_span.is_none() && self.is_generated_clause_at(i, end_idx) {
                        let start = t.span.start;
                        let mut j2 = i + 1;
                        if self.tokens[j2]
                            .lexeme(self.source)
                            .eq_ignore_ascii_case("BY")
                        {
                            j2 += 2; // BY DEFAULT
                        } else {
                            j2 += 1; // ALWAYS
                        }
                        let mut end = self.tokens[j2 - 1].span.end;
                        if j2 + 1 < end_idx
                            && matches!(self.tokens[j2].kind, TokenKind::Keyword(Keyword::As))
                            && self.tokens[j2 + 1]
                                .lexeme(self.source)
                                .eq_ignore_ascii_case("IDENTITY")
                        {
                            end = self.tokens[j2].span.end;
                            j2 += 1;
                        }
                        generated_always_span = Some(Span { start, end });
                        i = j2;
                        continue;
                    }
                    // Generated/virtual/computed expression: `AS ( expr )` or
                    // MSSQL unparenthesized `AS expr` (bounded by tail-clause or
                    // storage keywords). Span includes the AS keyword.
                    if virtual_expr_span.is_none()
                        && matches!(t.kind, TokenKind::Keyword(Keyword::As))
                    {
                        let start = t.span.start;
                        let mut end = t.span.end;
                        let mut j2 = i + 1;
                        if j2 < end_idx
                            && matches!(
                                self.tokens[j2].kind,
                                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                            )
                        {
                            let mut depth: usize = 0;
                            while j2 < end_idx {
                                let t2 = &self.tokens[j2];
                                end = t2.span.end;
                                j2 += 1;
                                if matches!(
                                    t2.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                                ) {
                                    depth += 1;
                                } else if matches!(
                                    t2.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                                ) {
                                    depth -= 1;
                                    if depth == 0 {
                                        break;
                                    }
                                }
                            }
                        } else {
                            let mut depth: usize = 0;
                            while j2 < end_idx {
                                let t2 = &self.tokens[j2];
                                let lex = t2.lexeme(self.source);
                                if depth == 0
                                    && (is_column_tail_clause_lexeme(lex)
                                        || is_generated_storage_lexeme(lex))
                                {
                                    break;
                                }
                                if matches!(
                                    t2.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                                ) {
                                    depth += 1;
                                } else if matches!(
                                    t2.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
                                ) {
                                    depth = depth.saturating_sub(1);
                                }
                                end = t2.span.end;
                                j2 += 1;
                            }
                        }
                        // Absorb trailing tokens until a known clause boundary so
                        // the reconstructing formatter never drops unclaimed
                        // tokens (greedy-until-boundary, like the other carves).
                        // WITH only bounds when it starts [WITH] MASKING / TAG.
                        while j2 < end_idx {
                            let t2 = &self.tokens[j2];
                            let lex = t2.lexeme(self.source);
                            if is_column_tail_clause_lexeme(lex)
                                || is_generated_storage_lexeme(lex)
                                || (lex.eq_ignore_ascii_case("WITH") && j2 + 1 < end_idx && {
                                    let nx = self.tokens[j2 + 1].lexeme(self.source);
                                    nx.eq_ignore_ascii_case("MASKING")
                                        || nx.eq_ignore_ascii_case("TAG")
                                })
                            {
                                break;
                            }
                            end = t2.span.end;
                            j2 += 1;
                        }
                        virtual_expr_span = Some(Span { start, end });
                        i = j2;
                        continue;
                    }
                    // Storage keyword closing a generated expression.
                    if storage_keyword_span.is_none()
                        && virtual_expr_span.is_some()
                        && is_generated_storage_lexeme(t.lexeme(self.source))
                    {
                        storage_keyword_span = Some(t.span);
                        i += 1;
                        continue;
                    }
                    // Column-level COLLATE '<spec>' immediately after type.
                    if collate_span.is_none()
                        && t.lexeme(self.source).eq_ignore_ascii_case("COLLATE")
                    {
                        let start = t.span.start;
                        let mut end = t.span.end;
                        let mut j2 = i + 1;
                        while j2 < end_idx {
                            let t2 = &self.tokens[j2];
                            end = t2.span.end;
                            j2 += 1;
                            // Stop after the string literal or first non-string token.
                            if t2.kind.is_string_literal() {
                                break;
                            }
                        }
                        collate_span = Some(Span { start, end });
                        i = j2;
                        continue;
                    }
                    // IDENTITY / AUTOINCREMENT / MySQL AUTO_INCREMENT clause: capture from
                    // keyword through its trailing parenthesized argument list if present.
                    if identity_or_autoincrement_span.is_none()
                        && (t.lexeme(self.source).eq_ignore_ascii_case("IDENTITY")
                            || t.lexeme(self.source).eq_ignore_ascii_case("AUTOINCREMENT")
                            || t.lexeme(self.source).eq_ignore_ascii_case("AUTO_INCREMENT"))
                    {
                        let start = t.span.start;
                        let mut end = t.span.end;
                        let mut j2 = i + 1;
                        if j2 < end_idx {
                            if let TokenKind::Punctuation(crate::lexer::Punctuation::LParen) =
                                self.tokens[j2].kind
                            {
                                let mut depth: usize = 0;
                                while j2 < end_idx {
                                    let t2 = &self.tokens[j2];
                                    match t2.kind {
                                        TokenKind::Punctuation(
                                            crate::lexer::Punctuation::LParen,
                                        ) => {
                                            depth += 1;
                                        }
                                        TokenKind::Punctuation(
                                            crate::lexer::Punctuation::RParen,
                                        ) => {
                                            if depth == 0 {
                                                end = t2.span.end;
                                                j2 += 1;
                                                break;
                                            }
                                            depth -= 1;
                                        }
                                        _ => {}
                                    }
                                    end = t2.span.end;
                                    j2 += 1;
                                }
                            } else {
                                end = self.tokens[j2 - 1].span.end;
                            }
                        }
                        identity_or_autoincrement_span = Some(Span { start, end });
                        // Continue scanning to allow NOT NULL / DEFAULT after identity.
                        i = j2;
                        continue;
                    }
                    // A projection policy or a Databricks mask written after
                    // another clause: its name is kept, its tokens are read
                    // past.
                    if projection_policy.is_none() {
                        if let Some(clause) = self
                            .projection_policy_at(i)
                            .filter(|clause| clause.next <= end_idx)
                        {
                            projection_policy = Some(clause.policy);
                            i = clause.next;
                            continue;
                        }
                    }
                    if masking_policy.is_none() {
                        if let Some(clause) = self
                            .mask_function_at(i)
                            .filter(|clause| clause.next <= end_idx)
                        {
                            masking_policy = Some(clause.policy);
                            masking_policy_using = clause.columns;
                            i = clause.next;
                            continue;
                        }
                    }
                    // SQL Server dynamic data masking written after another
                    // clause (`COLLATE`).
                    if dynamic_mask.is_none() {
                        if let Some((mask, next)) =
                            self.dynamic_mask_at(i).filter(|(_, next)| *next <= end_idx)
                        {
                            dynamic_mask = Some(mask);
                            i = next;
                            continue;
                        }
                    }
                    // Column-level masking policy: [WITH] MASKING POLICY ...
                    // Triggers on MASKING, or on a leading WITH directly before it.
                    if masking_policy_span.is_none()
                        && (t.lexeme(self.source).eq_ignore_ascii_case("MASKING")
                            || (t.lexeme(self.source).eq_ignore_ascii_case("WITH")
                                && i + 1 < end_idx
                                && self.tokens[i + 1]
                                    .lexeme(self.source)
                                    .eq_ignore_ascii_case("MASKING")))
                    {
                        let start = t.span.start;
                        let mut end = self.tokens[i].span.end;
                        let mut j2 = i + 1;
                        // The policy's name is read whole: a part named like a
                        // clause (`gov.comment.p`) does not end the clause.
                        if let Some(clause) = self
                            .masking_policy_at(i)
                            .filter(|clause| clause.next <= end_idx)
                        {
                            j2 = clause.next;
                            end = self.tokens[clause.next - 1].span.end;
                            masking_policy = Some(clause.policy);
                            masking_policy_using = clause.columns;
                        }
                        while j2 < end_idx {
                            let t2 = &self.tokens[j2];
                            if is_column_tail_clause_lexeme(t2.lexeme(self.source))
                                && !t2.lexeme(self.source).eq_ignore_ascii_case("MASKING")
                            {
                                break;
                            }
                            end = t2.span.end;
                            j2 += 1;
                        }
                        masking_policy_span = Some(Span { start, end });
                        i = j2;
                        continue;
                    }
                    // Column-level [WITH] TAG (...) clause.
                    if tag_span.is_none()
                        && (t.lexeme(self.source).eq_ignore_ascii_case("TAG")
                            || (t.lexeme(self.source).eq_ignore_ascii_case("WITH")
                                && i + 1 < end_idx
                                && self.tokens[i + 1]
                                    .lexeme(self.source)
                                    .eq_ignore_ascii_case("TAG")))
                    {
                        let tag_at = if t.lexeme(self.source).eq_ignore_ascii_case("TAG") {
                            i
                        } else {
                            i + 1
                        };
                        if let Some((_, read)) =
                            self.parenthesised_tag_list_at(tag_at + 1, TagListShape::Assignments)
                        {
                            self.record_tag_list_secrets(&read);
                            tags = read;
                        }
                        let start = t.span.start;
                        let mut end = t.span.end;
                        let mut j2 = i + 1;
                        let mut depth: usize = 0;
                        while j2 < end_idx {
                            let t2 = &self.tokens[j2];
                            // Stop TAG span before the next column tail clause start so that
                            // subsequent clauses (e.g. COMMENT) can be carved separately.
                            if depth == 0
                                && is_column_tail_clause_lexeme(t2.lexeme(self.source))
                                && !t2.lexeme(self.source).eq_ignore_ascii_case("TAG")
                            {
                                break;
                            }
                            match t2.kind {
                                TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                                    depth += 1;
                                }
                                TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                                    if depth == 0 {
                                        end = t2.span.end;
                                        j2 += 1;
                                        break;
                                    }
                                    depth -= 1;
                                }
                                _ => {}
                            }
                            end = t2.span.end;
                            j2 += 1;
                        }
                        tag_span = Some(Span { start, end });
                        // Do not consume trailing COMMENT; allow separate comment_span carving.
                        i = j2;
                        continue;
                    }
                    // Column-level COMMENT '...' clause.
                    if comment_span.is_none()
                        && t.lexeme(self.source).eq_ignore_ascii_case("COMMENT")
                    {
                        let start = t.span.start;
                        let mut end = t.span.end;
                        let mut j2 = i + 1;
                        while j2 < end_idx {
                            let t2 = &self.tokens[j2];
                            end = t2.span.end;
                            j2 += 1;
                            if t2.kind.is_string_literal() {
                                comment = Some(t2.span);
                                break;
                            }
                        }
                        comment_span = Some(Span { start, end });
                        i = j2;
                        continue;
                    }
                    if t.lexeme(self.source).eq_ignore_ascii_case("NOT") {
                        // Expect NULL immediately after.
                        if i + 1 < end_idx {
                            let t2 = &self.tokens[i + 1];
                            if t2.lexeme(self.source).eq_ignore_ascii_case("NULL") {
                                not_null_span = Some(Span {
                                    start: t.span.start,
                                    end: t2.span.end,
                                });
                                i += 2;
                                continue;
                            }
                        }
                    }
                    // T-SQL names a column's default: `CONSTRAINT name DEFAULT …`.
                    if default_expr_span.is_none()
                        && default_named_from.is_none()
                        && t.lexeme(self.source).eq_ignore_ascii_case("CONSTRAINT")
                        && i + 2 < end_idx
                        && self.can_be_identifier_token(&self.tokens[i + 1])
                        && self.tokens[i + 2]
                            .lexeme(self.source)
                            .eq_ignore_ascii_case("DEFAULT")
                    {
                        default_named_from = Some(t.span.start);
                        i += 2;
                        continue;
                    }
                    if t.lexeme(self.source).eq_ignore_ascii_case("DEFAULT") {
                        let start = t.span.start;
                        let mut j2 = i + 1;
                        let mut end = t.span.end;
                        while j2 < end_idx {
                            let t2 = &self.tokens[j2];
                            if is_column_tail_clause_lexeme(t2.lexeme(self.source))
                                && !t2.lexeme(self.source).eq_ignore_ascii_case("DEFAULT")
                            {
                                break;
                            }
                            end = t2.span.end;
                            j2 += 1;
                        }
                        default_keyword_at = Some(start);
                        default_expr_span = Some(Span {
                            start: default_named_from.unwrap_or(start),
                            end,
                        });
                        i = j2;
                        continue;
                    }
                    // Inline constraints: CONSTRAINT name PRIMARY KEY | UNIQUE | FOREIGN KEY REFERENCES ... | CHECK (...) | REFERENCES table(col)
                    if inline_constraint_id.is_none()
                        && (t.lexeme(self.source).eq_ignore_ascii_case("CONSTRAINT")
                            || t.lexeme(self.source).eq_ignore_ascii_case("PRIMARY")
                            || t.lexeme(self.source).eq_ignore_ascii_case("UNIQUE")
                            || t.lexeme(self.source).eq_ignore_ascii_case("FOREIGN")
                            || t.lexeme(self.source).eq_ignore_ascii_case("CHECK")
                            || t.lexeme(self.source).eq_ignore_ascii_case("REFERENCES"))
                    {
                        let constraint_start = t.span.start;
                        let mut j2 = i;

                        // Parse constraint structure and capture tokens
                        let mut constraint_keyword: Option<crate::cst::TokenId> = None;
                        let mut constraint_name: Option<crate::cst::TokenId> = None;
                        let mut constraint_type_keyword: Option<crate::cst::TokenId> = None;
                        let mut key_keyword: Option<crate::cst::TokenId> = None;
                        let mut references_keyword: Option<crate::cst::TokenId> = None;
                        let mut on_keyword: Option<crate::cst::TokenId> = None;
                        let mut action_trigger_keyword: Option<crate::cst::TokenId> = None;
                        let mut action_keyword: Option<crate::cst::TokenId> = None;

                        // CONSTRAINT keyword
                        if self.tokens[j2]
                            .lexeme(self.source)
                            .eq_ignore_ascii_case("CONSTRAINT")
                        {
                            constraint_keyword = Some(crate::cst::TokenId(j2 as u32));
                            j2 += 1;
                            // Constraint name (identifier)
                            if j2 < end_idx && self.can_be_identifier_token(&self.tokens[j2]) {
                                constraint_name = Some(crate::cst::TokenId(j2 as u32));
                                j2 += 1;
                            }
                        }

                        // Constraint type: PRIMARY, UNIQUE, FOREIGN, CHECK, or REFERENCES
                        // REFERENCES by itself is shorthand for FOREIGN KEY REFERENCES
                        let mut initial_references_target_start: Option<u32> = None;
                        if j2 < end_idx {
                            let type_tok = &self.tokens[j2];
                            if type_tok.lexeme(self.source).eq_ignore_ascii_case("PRIMARY")
                                || type_tok.lexeme(self.source).eq_ignore_ascii_case("UNIQUE")
                                || type_tok.lexeme(self.source).eq_ignore_ascii_case("FOREIGN")
                                || type_tok.lexeme(self.source).eq_ignore_ascii_case("CHECK")
                                || type_tok
                                    .lexeme(self.source)
                                    .eq_ignore_ascii_case("REFERENCES")
                            {
                                constraint_type_keyword = Some(crate::cst::TokenId(j2 as u32));

                                // For REFERENCES, also set references_keyword since it IS the constraint
                                // and set up target start for the next token
                                if type_tok
                                    .lexeme(self.source)
                                    .eq_ignore_ascii_case("REFERENCES")
                                {
                                    references_keyword = Some(crate::cst::TokenId(j2 as u32));
                                    if j2 + 1 < end_idx {
                                        initial_references_target_start =
                                            Some(self.tokens[j2 + 1].span.start);
                                    }
                                }

                                j2 += 1;

                                // KEY keyword (after PRIMARY/FOREIGN)
                                if j2 < end_idx
                                    && self.tokens[j2]
                                        .lexeme(self.source)
                                        .eq_ignore_ascii_case("KEY")
                                {
                                    key_keyword = Some(crate::cst::TokenId(j2 as u32));
                                    j2 += 1;
                                }
                            }
                        }

                        // Scan rest of constraint for REFERENCES, ON DELETE/UPDATE CASCADE/etc.
                        let mut depth: i32 = 0;
                        let mut constraint_end = self.tokens[j2.saturating_sub(1)].span.end;
                        let mut check_expr_span: Option<Span> = None;
                        let mut references_target_span: Option<Span> = None;
                        // Initialize with value from REFERENCES-as-constraint-type case
                        let mut references_target_start: Option<u32> =
                            initial_references_target_start;

                        while j2 < end_idx {
                            let t2 = &self.tokens[j2];

                            // Track parenthesis depth for CHECK (...) expressions
                            match t2.kind {
                                TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                                    depth += 1
                                }
                                TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                                    depth = depth.saturating_sub(1);
                                }
                                _ => {}
                            }

                            // Capture CHECK expression span (starts at first LParen after CHECK)
                            if check_expr_span.is_none()
                                && constraint_type_keyword.is_some()
                                && self.tokens[constraint_type_keyword
                                    .expect_invariant("checked is_some above")
                                    .0 as usize]
                                    .lexeme(self.source)
                                    .eq_ignore_ascii_case("CHECK")
                                && matches!(
                                    t2.kind,
                                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                                )
                            {
                                let check_start = t2.span.start;
                                // Find matching closing paren
                                let mut check_depth = 1;
                                let mut check_j = j2 + 1;
                                while check_j < end_idx && check_depth > 0 {
                                    match self.tokens[check_j].kind {
                                        TokenKind::Punctuation(
                                            crate::lexer::Punctuation::LParen,
                                        ) => check_depth += 1,
                                        TokenKind::Punctuation(
                                            crate::lexer::Punctuation::RParen,
                                        ) => check_depth -= 1,
                                        _ => {}
                                    }
                                    check_j += 1;
                                }
                                if check_depth == 0 {
                                    check_expr_span = Some(Span {
                                        start: check_start,
                                        end: self.tokens[check_j - 1].span.end,
                                    });
                                }
                            }

                            // A `NOT NULL` after the constraint is the column's.
                            if depth == 0
                                && t2.lexeme(self.source).eq_ignore_ascii_case("NOT")
                                && self.tokens.get(j2 + 1).is_some_and(|next| {
                                    j2 + 1 < end_idx
                                        && next.lexeme(self.source).eq_ignore_ascii_case("NULL")
                                })
                            {
                                not_null_after_constraint = true;
                            }

                            // Stop at clauses that come AFTER constraints
                            if depth == 0
                                && (t2.lexeme(self.source).eq_ignore_ascii_case("COMMENT")
                                    || t2.lexeme(self.source).eq_ignore_ascii_case("MASKING")
                                    || t2.lexeme(self.source).eq_ignore_ascii_case("TAG"))
                            {
                                break;
                            }

                            // Capture REFERENCES keyword
                            if references_keyword.is_none()
                                && t2.lexeme(self.source).eq_ignore_ascii_case("REFERENCES")
                            {
                                references_keyword = Some(crate::cst::TokenId(j2 as u32));
                                // Start of references target is the next token
                                if j2 + 1 < end_idx {
                                    references_target_start = Some(self.tokens[j2 + 1].span.start);
                                }
                            }

                            // Capture ON keyword (for referential actions)
                            if on_keyword.is_none()
                                && t2.lexeme(self.source).eq_ignore_ascii_case("ON")
                            {
                                on_keyword = Some(crate::cst::TokenId(j2 as u32));
                                // End of references target is just before ON keyword
                                if let Some(ref_start) = references_target_start {
                                    references_target_span = Some(Span {
                                        start: ref_start,
                                        end: self.tokens[j2.saturating_sub(1)].span.end,
                                    });
                                }
                            }

                            // Capture DELETE/UPDATE keyword (after ON)
                            if on_keyword.is_some()
                                && action_trigger_keyword.is_none()
                                && (t2.lexeme(self.source).eq_ignore_ascii_case("DELETE")
                                    || t2.lexeme(self.source).eq_ignore_ascii_case("UPDATE"))
                            {
                                action_trigger_keyword = Some(crate::cst::TokenId(j2 as u32));
                            }

                            // Capture action keyword (CASCADE, SET NULL, etc.)
                            if action_trigger_keyword.is_some()
                                && action_keyword.is_none()
                                && (t2.lexeme(self.source).eq_ignore_ascii_case("CASCADE")
                                    || t2.lexeme(self.source).eq_ignore_ascii_case("SET")
                                    || t2.lexeme(self.source).eq_ignore_ascii_case("RESTRICT")
                                    || t2.lexeme(self.source).eq_ignore_ascii_case("NO"))
                            {
                                action_keyword = Some(crate::cst::TokenId(j2 as u32));
                            }

                            constraint_end = t2.span.end;
                            j2 += 1;
                        }

                        // If we have REFERENCES but no ON keyword, span extends to end of constraint
                        if references_keyword.is_some() && references_target_span.is_none() {
                            if let Some(ref_start) = references_target_start {
                                references_target_span = Some(Span {
                                    start: ref_start,
                                    end: constraint_end,
                                });
                            }
                        }

                        // A `PRIMARY KEY` or `UNIQUE` is a key of this column,
                        // with the options of its index.
                        let options_open = constraint_type_keyword
                            .and_then(|type_kw| {
                                self.any_words_end(
                                    type_kw.0 as usize,
                                    &[&["PRIMARY", "KEY"], &["UNIQUE"]],
                                )
                            })
                            .and_then(|k| self.column_key_at(k).1);
                        if let Some(open) = options_open {
                            key_options = self.property_list_entries(open);
                        }

                        // Create syntax node only if we have a valid constraint type
                        if let Some(type_kw) = constraint_type_keyword {
                            let constraint_node = crate::syntax::SyntaxInlineConstraint {
                                constraint_keyword,
                                constraint_name,
                                constraint_type_keyword: type_kw,
                                key_keyword,
                                references_keyword,
                                references_target_span,
                                on_keyword,
                                action_trigger_keyword,
                                action_keyword,
                                check_expr_span,
                                span: Span {
                                    start: constraint_start,
                                    end: constraint_end,
                                },
                            };
                            inline_constraint_id =
                                Some(self.syntax_arena.alloc_inline_constraint(constraint_node));
                        }

                        i = j2;
                        continue;
                    }
                    i += 1;
                }

                // The expressions the column holds, each after its keyword.
                let default_expr = default_expr_span
                    .and_then(|span| {
                        self.expr_after_keyword(Span {
                            start: default_keyword_at.unwrap_or(span.start),
                            end: span.end,
                        })
                    })
                    .map(Box::new);
                let virtual_expr = virtual_expr_span
                    .and_then(|span| self.expr_after_keyword(span))
                    .map(Box::new);
                // The values written into the column: its default, the
                // expression it is generated from, its identity's seed.
                if let Some(name) = name_span {
                    for value in [default_expr.as_deref(), virtual_expr.as_deref()]
                        .into_iter()
                        .flatten()
                    {
                        self.record_written_literal(name, value);
                    }
                    if let Some(identity) = identity_or_autoincrement_span {
                        self.record_assigned_seed(name, identity);
                    }
                }
                let (read, item) = self.table_item_at(after_name.saturating_sub(1), end_idx);
                let unread = self.unread_item_rest(start_idx, read, end_idx);
                let column_options = item.options;
                // The column's own `COLLATE`, else its type's.
                let collation = item.collation.or_else(|| {
                    data_type
                        .as_ref()
                        .and_then(crate::ast::AstDataType::collation)
                });
                let comment = comment.or_else(|| self.options_description(&column_options));
                columns.push(AstCreateTableColumn {
                    node_id: self.id_gen.next(),
                    unread,
                    full_span,
                    name_span,
                    type_span,
                    data_type_span,
                    data_type,
                    dist_key_span,
                    sort_key_span,
                    options: column_options,
                    collate_span,
                    not_null_span,
                    default_expr_span,
                    identity_or_autoincrement_span,
                    generated_always_span,
                    virtual_expr_span,
                    storage_keyword_span,
                    inline_constraint_id,
                    constraints: item.constraints,
                    key_options,
                    hidden: item.hidden,
                    encryption: item.encryption,
                    collation,
                    identity_generation: item.identity_generation,
                    identity_not_for_replication: item.not_for_replication,
                    generated_period: item.generated_period,
                    not_null: not_null_span.is_some() || not_null_after_constraint,
                    masking_policy_span,
                    masking_policy,
                    masking_policy_using,
                    projection_policy,
                    dynamic_mask,
                    tag_span,
                    tags,
                    comment_span,
                    comment,
                    default_expr,
                    virtual_expr,
                });
            }
            break;
        }
    }

    /// Every expression the constraint written over the tokens
    /// `start_idx..end_idx` holds: a `CHECK`'s condition, an `EXCLUDE`'s
    /// elements and `WHERE` predicate, a T-SQL `DEFAULT … FOR`'s value; none
    /// for a key. `None` where one of them is not one expression, or a
    /// string literal is written outside them.
    pub(crate) fn constraint_expressions(
        &mut self,
        start_idx: usize,
        end_idx: usize,
    ) -> Option<Vec<AstExpr>> {
        use crate::lexer::{IdentifierKind, LiteralKind, Punctuation};
        let end_idx = end_idx.min(self.tokens.len());
        let source = self.source;
        let tokens = self.tokens;
        let word = |i: usize| (i < end_idx).then(|| tokens[i].lexeme(source));
        let is = |i: usize, w: &str| word(i).is_some_and(|l| l.eq_ignore_ascii_case(w));
        let opens = |i: usize| {
            i < end_idx && matches!(tokens[i].kind, TokenKind::Punctuation(Punctuation::LParen))
        };
        // The `)` closing the `(` at `open`.
        let closing = |open: usize| {
            let mut depth = 0usize;
            for (k, tok) in tokens.iter().enumerate().take(end_idx).skip(open) {
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                    depth += 1;
                } else if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                    depth -= 1;
                    if depth == 0 {
                        return Some(k);
                    }
                }
            }
            None
        };
        // The first token from `from` to `to` that is `w` outside parentheses.
        let outside = |from: usize, to: usize, w: &str| {
            let mut depth = 0usize;
            for (k, tok) in tokens.iter().enumerate().take(to).skip(from) {
                if matches!(tok.kind, TokenKind::Punctuation(Punctuation::LParen)) {
                    depth += 1;
                } else if matches!(tok.kind, TokenKind::Punctuation(Punctuation::RParen)) {
                    depth = depth.saturating_sub(1);
                } else if depth == 0 && tok.lexeme(source).eq_ignore_ascii_case(w) {
                    return Some(k);
                }
            }
            None
        };
        let span_of = |from: usize, to: usize| {
            (from < to).then(|| Span {
                start: tokens[from].span.start,
                end: tokens[to - 1].span.end,
            })
        };
        let mut i = start_idx;
        if is(i, "CONSTRAINT") {
            i += 2;
        }
        // The token ranges read as expressions.
        let mut read: Vec<(usize, usize)> = Vec::new();
        if is(i, "CHECK") && opens(i + 1) {
            read.push((i + 1, closing(i + 1)? + 1));
        } else if is(i, "EXCLUDE") {
            let mut open = i + 1;
            if is(open, "USING") {
                open += 2;
            }
            if !opens(open) {
                return None;
            }
            let close = closing(open)?;
            let mut from = open + 1;
            while from < close {
                let to = outside(from, close, ",").unwrap_or(close);
                read.push((from, self.expr_end(from).filter(|&past| past <= to)?));
                from = to + 1;
            }
            if let Some(at) = outside(close + 1, end_idx, "WHERE") {
                if !opens(at + 1) {
                    return None;
                }
                read.push((at + 1, closing(at + 1)? + 1));
            }
        } else if is(i, "DEFAULT") {
            read.push((i + 1, outside(i + 1, end_idx, "FOR")?));
        } else if !(is(i, "PRIMARY") || is(i, "UNIQUE") || is(i, "FOREIGN") || is(i, "REFERENCES"))
        {
            return None;
        }
        let unread_literal = (start_idx..end_idx).any(|k| {
            matches!(
                tokens[k].kind,
                TokenKind::Literal(LiteralKind::String | LiteralKind::StringFragment)
                    | TokenKind::Unknown
                    | TokenKind::Identifier {
                        kind: IdentifierKind::DollarQuoteDelimiter,
                        ..
                    }
            ) && !read.iter().any(|&(from, to)| from <= k && k < to)
        });
        if unread_literal {
            return None;
        }
        read.into_iter()
            .map(|(from, to)| self.expr_written_at(span_of(from, to)?))
            .collect()
    }

    /// The value of the T-SQL `[CONSTRAINT name] DEFAULT <value> FOR
    /// <column>` constraint written from `start_idx` to `end_idx`.
    pub(crate) fn constraint_default(&self, start_idx: usize, end_idx: usize) -> Option<Span> {
        let end_idx = end_idx.min(self.tokens.len());
        let is = |i: usize, w: &str| {
            i < end_idx && self.tokens[i].lexeme(self.source).eq_ignore_ascii_case(w)
        };
        let mut i = start_idx;
        if is(i, "CONSTRAINT") {
            i += 2;
        }
        if !is(i, "DEFAULT") {
            return None;
        }
        let first = i + 1;
        let mut depth = 0usize;
        let mut last = None;
        for (k, token) in self.tokens.iter().enumerate().take(end_idx).skip(first) {
            let kind = &token.kind;
            if matches!(
                kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
            ) {
                depth += 1;
            } else if matches!(
                kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            ) {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && is(k, "FOR") {
                break;
            }
            last = Some(k);
        }
        let last = last?;
        Some(Span {
            start: self.tokens.get(first)?.span.start,
            end: self.tokens.get(last)?.span.end,
        })
    }

    /// Records, to be masked out of every output, the value of the T-SQL
    /// `[CONSTRAINT name] DEFAULT <value> FOR <column>` constraint written
    /// from `start_idx` to `end_idx` ([`Self::constraint_default`]) where
    /// the column's name names a secret: a default is a value written into
    /// its column.
    pub(crate) fn record_constraint_default_secrets(&mut self, start_idx: usize, end_idx: usize) {
        use crate::parser::principal::next_non_trivia_idx;
        let Some(value) = self.constraint_default(start_idx, end_idx) else {
            return;
        };
        let past = self.tokens.partition_point(|t| t.span.start < value.end);
        let column = next_non_trivia_idx(self.tokens, past)
            .filter(|&at| at < end_idx && self.word_at(at, "FOR"))
            .and_then(|at| next_non_trivia_idx(self.tokens, at + 1))
            .filter(|&at| at < end_idx);
        let written = self.expr_written_at(value);
        if let (Some(column), Some(written)) = (column, written) {
            self.record_written_literal(self.tokens[column].span, &written);
        }
    }

    /// The columns of the parenthesized list `(col1, col2, ...)` that opens
    /// at or after `start_idx`, within `tokens[..end_idx]`: the span of each
    /// element's column name, its first identifier. What follows it (`ASC`,
    /// `DESC`, an operator class) is not a column; Databricks' `TIMESERIES`
    /// marks it.
    pub(crate) fn constraint_columns_at(
        &self,
        start_idx: usize,
        end_idx: usize,
    ) -> ConstraintColumns {
        let mut timeseries = None;
        let columns = self
            .constraint_column_list(start_idx, end_idx, &mut timeseries)
            .unwrap_or_default();
        ConstraintColumns {
            columns,
            timeseries,
        }
    }

    /// [`Self::constraint_columns_at`]'s columns, `None` where none is read.
    fn constraint_column_list(
        &self,
        start_idx: usize,
        end_idx: usize,
        timeseries: &mut Option<Span>,
    ) -> Option<Vec<Span>> {
        let mut idx = start_idx;

        // Helper to safely get token at index
        let get_token = |i: usize| -> Option<&crate::lexer::Token> {
            if i < end_idx && i < self.tokens.len() {
                Some(&self.tokens[i])
            } else {
                None
            }
        };

        // Skip to opening paren
        while idx < end_idx {
            if let Some(tok) = get_token(idx) {
                if matches!(
                    tok.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                ) {
                    break;
                }
            }
            idx += 1;
        }

        if idx >= end_idx {
            return None; // No opening paren
        }

        idx += 1; // Skip opening paren
        let mut columns = Vec::new();
        let mut depth = 1;
        // Whether the element at depth 1 has named no column yet.
        let mut unnamed = true;

        while idx < end_idx && depth > 0 {
            if let Some(tok) = get_token(idx) {
                match &tok.kind {
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                        depth += 1;
                        idx += 1;
                    }
                    TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        idx += 1;
                    }
                    _ if self.can_be_identifier_token(tok) && depth == 1 => {
                        // Only collect identifiers/keywords at depth 1 (not nested)
                        if unnamed {
                            columns.push(tok.span);
                            unnamed = false;
                        } else if tok.lexeme(self.source).eq_ignore_ascii_case("TIMESERIES") {
                            *timeseries = columns.last().copied();
                        }
                        idx += 1;
                    }
                    TokenKind::Punctuation(crate::lexer::Punctuation::Comma) => {
                        unnamed |= depth == 1;
                        idx += 1;
                    }
                    TokenKind::Eof => {
                        idx += 1;
                    }
                    _ => {
                        idx += 1;
                    }
                }
            } else {
                break;
            }
        }

        if columns.is_empty() {
            None
        } else {
            Some(columns)
        }
    }

    /// Parse CLUSTER BY expressions: CLUSTER BY (expr1, expr2, ...)
    /// Uses smart parsing: tries to parse expressions, falls back to None on failure.
    ///
    /// This allows the formatter to work with structured expression data when parsing
    /// succeeds, while preserving backward compatibility via cluster_by_span.
    pub(crate) fn parse_cluster_by_expressions(
        &mut self,
        start_idx: usize,
        end_idx: usize,
    ) -> Option<Vec<AstExpr>> {
        // Save current parser position
        let saved_idx = self.idx;

        // Find "CLUSTER BY (" pattern
        let mut idx = start_idx;
        let mut found_cluster = false;
        let mut found_by = false;
        let mut paren_idx = None;

        while idx < end_idx {
            if idx >= self.tokens.len() {
                break;
            }
            let tok = &self.tokens[idx];

            if !found_cluster && tok.lexeme(self.source).eq_ignore_ascii_case("CLUSTER") {
                found_cluster = true;
                idx += 1;
                continue;
            }

            if found_cluster && !found_by && tok.lexeme(self.source).eq_ignore_ascii_case("BY") {
                found_by = true;
                idx += 1;
                continue;
            }

            if found_cluster && found_by {
                // The keys follow `BY`: in parentheses, or as BigQuery's
                // list written without them.
                if matches!(
                    tok.kind,
                    TokenKind::Punctuation(crate::lexer::Punctuation::LParen)
                ) {
                    paren_idx = Some(idx);
                }
                break;
            }

            idx += 1;
        }

        let paren_idx = match paren_idx {
            Some(p) => p,
            None if found_by && idx < end_idx => {
                self.idx = idx;
                let mut exprs = Vec::new();
                while self.idx < end_idx {
                    match self.parse_expr() {
                        Ok(expr) => exprs.push(expr),
                        Err(_) => {
                            self.idx = saved_idx;
                            return None;
                        }
                    }
                    let comma = self.idx < end_idx
                        && matches!(
                            self.tokens[self.idx].kind,
                            TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
                        );
                    if !comma {
                        break;
                    }
                    self.idx += 1;
                }
                self.idx = saved_idx;
                return (!exprs.is_empty()).then_some(exprs);
            }
            None => {
                self.idx = saved_idx;
                return None; // No opening paren found
            }
        };

        // Find matching closing paren
        let mut depth = 0;
        let mut close_paren_idx = None;
        idx = paren_idx;

        while idx < end_idx {
            if idx >= self.tokens.len() {
                break;
            }
            let tok = &self.tokens[idx];

            match &tok.kind {
                TokenKind::Punctuation(crate::lexer::Punctuation::LParen) => {
                    depth += 1;
                }
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen) => {
                    depth -= 1;
                    if depth == 0 {
                        close_paren_idx = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
            idx += 1;
        }

        let close_paren_idx = match close_paren_idx {
            Some(c) => c,
            None => {
                self.idx = saved_idx;
                return None; // No closing paren found
            }
        };

        // Now parse expressions between parens using streaming parser
        self.idx = paren_idx + 1; // Position after opening paren
        let mut exprs = Vec::new();

        loop {
            // Check if we've reached the closing paren
            if self.idx >= close_paren_idx {
                break;
            }

            // Try to parse an expression
            let expr = match self.parse_expr() {
                Ok(e) => e,
                Err(_) => {
                    // Parse failed - restore position and return None (fallback to span)
                    self.idx = saved_idx;
                    return None;
                }
            };

            exprs.push(expr);

            // Check for comma or closing paren
            if self.idx >= self.tokens.len() || self.idx >= close_paren_idx {
                break;
            }

            let tok = &self.tokens[self.idx];
            if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::Comma)
            ) {
                self.idx += 1; // Skip comma
                continue;
            } else if matches!(
                tok.kind,
                TokenKind::Punctuation(crate::lexer::Punctuation::RParen)
            ) {
                // Reached closing paren
                break;
            } else {
                // Unexpected token - fall back to span
                self.idx = saved_idx;
                return None;
            }
        }

        // Restore parser position
        self.idx = saved_idx;

        if exprs.is_empty() {
            None
        } else {
            Some(exprs)
        }
    }

    /// Parse UNDROP TABLE statement.
    pub(crate) fn try_parse_undrop_table(&mut self) -> ParseResult<AstStmt> {
        let _depth = self.track_depth("undrop_table")?;

        // UNDROP - Identifier, not keyword!
        let undrop_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["UNDROP".to_string()])?;
        let undrop_span = undrop_tok.span;

        // `TABLE`, or Databricks' `MATERIALIZED VIEW` or `VOLUME`.
        let table_tok = self
            .advance()
            .ok_or_eof(self.current_span(), vec!["TABLE".to_string()])?;
        let (table_span, object) = if matches!(table_tok.kind, TokenKind::Keyword(Keyword::Table)) {
            (table_tok.span, crate::ast::AstUndropObject::Table)
        } else if table_tok.lexeme(self.source).eq_ignore_ascii_case("VOLUME") {
            (table_tok.span, crate::ast::AstUndropObject::Volume)
        } else if table_tok
            .lexeme(self.source)
            .eq_ignore_ascii_case("MATERIALIZED")
            && self.word_at(self.idx, "VIEW")
        {
            let view = self
                .advance()
                .ok_or_eof(self.current_span(), vec!["VIEW".to_string()])?;
            (
                Span {
                    start: table_tok.span.start,
                    end: view.span.end,
                },
                crate::ast::AstUndropObject::MaterializedView,
            )
        } else {
            return Err(ParseError::new(
                table_tok.span,
                ParseErrorKind::InvalidStatement {
                    message: format!("Expected TABLE, found '{}'", table_tok.lexeme(self.source)),
                },
            ));
        };

        // `WITH ID '<id>'` names the relation by its id; else its name
        // (may be qualified: db.schema.table).
        let id = self
            .words_end(self.idx, &["WITH", "ID"])
            .and_then(|i| self.tokens.get(i))
            .filter(|t| t.kind.is_string_literal())
            .map(|t| t.span);
        let target = match id {
            Some(id) => {
                self.idx += 3;
                crate::ast::AstUndropTarget::Id(id)
            }
            None => crate::ast::AstUndropTarget::Name(self.parse_qualified_name_span()?),
        };
        let (crate::ast::AstUndropTarget::Name(end) | crate::ast::AstUndropTarget::Id(end)) =
            target;

        let span = Span {
            start: undrop_span.start,
            end: end.end,
        };

        Ok(AstStmt::UndropTable(Box::new(crate::ast::AstUndropTable {
            node_id: self.id_gen.next(),
            span,
            undrop_span,
            table_span,
            object,
            target,
        })))
    }
}
