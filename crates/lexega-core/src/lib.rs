// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! # lexega-core
//!
//! Recognition engine for SQL governance: lowers parsed statements to a
//! relational plan, projects each statement onto a typed fact base, and
//! evaluates a YAML rule corpus against those facts.
//!
//! ## Pipeline
//!
//! `lexega-syntax` (lexer, parser, AST) → [`ir`] (plan and lowering) →
//! [`facts`] (the statement fact base) → [`rules`] (predicate evaluation)
//! → [`analyzer`] (reports, SARIF, GitLab SAST).
//!
//! ## Depth
//!
//! [`Engine`] runs the pipeline against a [`facts::reasoning::Reasoning`]
//! provider. [`Engine::recognition`] uses no provider: every fact a
//! statement's own structure determines is produced, and every fact that
//! needs semantic analysis across scopes, statements or scripts is left
//! at its default, so a rule that reads one stays silent or reports more
//! coarsely. [`facts::reasoning::REASONING_FIELDS`] lists those facts.
//!
//! [`api`] holds function-style entry points over the recognition engine.

pub mod analyzer;
pub mod api;
pub mod catalog;
pub mod catalog_schema;
pub mod context;
pub mod engine;
pub mod extract;
pub mod facts;
pub mod ir;
pub mod rules;
pub mod template;

// Lexing, parsing, AST/CST and formatting live in `lexega-syntax`;
// re-exported here so `crate::ast`, `crate::parser`, … resolve.
pub use lexega_syntax::{ast, cst, dialect, error, formatter, lexer, parser, span_utils, syntax};
pub use lexega_syntax::{
    format_script_with_config, format_sql, format_sql_with_config, parse_sql,
    parse_sql_with_dialect, parse_stmt_from_str, try_parse_script_from_str,
    try_parse_stmt_from_str, verify_copied_spans, verify_formatting_safe,
    verify_formatting_safe_with_dialect,
};

/// A unit of the open edition and the Business Source License it is made
/// available under.
#[derive(Debug, Clone, Copy)]
pub struct UnitLicense {
    /// The unit, as its license's Licensed Work names it.
    pub unit: &'static str,
    /// The license's text.
    pub text: &'static str,
}

/// The license of each open-edition unit this crate is built from or
/// carries: lexega-syntax, lexega-core and the built-in rule corpus.
pub const OPEN_EDITION_LICENSES: [UnitLicense; 3] = [
    UnitLicense {
        unit: "lexega-syntax",
        text: lexega_syntax::LICENSE,
    },
    UnitLicense {
        unit: "lexega-core",
        text: include_str!("../LICENSE"),
    },
    UnitLicense {
        unit: "Lexega built-in rule corpus",
        text: include_str!("../../../rules/LICENSE"),
    },
];

/// Conditional debug macro for template rendering - only prints in debug builds with LEXEGA_DEBUG env var
#[macro_export]
macro_rules! debug_template {
    ($($arg:tt)*) => {
        #[cfg(debug_assertions)]
        if std::env::var("LEXEGA_DEBUG").is_ok() {
            eprintln!($($arg)*);
        }
    };
}

pub use ast::{AstExpr, AstScript, AstSelect, AstStmt};
pub use catalog::{
    builtin_provider_names as builtin_catalog_provider_names,
    default_provider as default_catalog_provider, enrich_policy_dependencies,
    extract_tables_from_policy_body, provider_by_name as catalog_provider_by_name, CatalogError,
    CatalogIdent, CatalogIndex, CatalogObjectName, CatalogPolicy, CatalogPolicyKind,
    CatalogPolicyReference, CatalogProvider, CatalogSnapshot, UnquotedIdentCase,
    CATALOG_SCHEMA_VERSION,
};
pub use cst::{Cst, TokenId};
pub use dialect::{
    dialect_from_name, BigQueryDialect, DatabricksDialect, Dialect, DialectRef, MsSqlDialect,
    MySqlDialect, PostgresDialect, RedshiftDialect, SnowflakeDialect,
};
pub use error::{ParseError, ParseErrorKind, ParseResult};
pub use formatter::config::{
    ArrayLiteralStyle, BooleanOperatorPosition, CommaStyle, CopyIntoOptionsStyle,
    CreateStageClauseStyle, CteIndentStyle, FlattenStyle, FormatterConfig, IdentifierCase,
    IndentStyle, KeywordCase, LineBreak, MatchRecognizeDefineStyle, MatchRecognizeFormat,
    MatchRecognizeMeasuresStyle, NewlineStyle, ObjectLiteralStyle, ParamListStyle,
    ParenthesizedExprStyle, PipeChainStyle, SubqueryParenStyle, WindowFrameStyle,
};
pub use formatter::Formatter;
pub use parser::core::MIN_PARSE_STACK_BYTES;
// New CST-based formatter (v2)
pub use crate::context::node_metadata::IdentKey;
pub use crate::ir::normalize_identifier;
pub use crate::ir::reset_identifier_case_mode_cache;
pub use crate::ir::set_normalization_dialect;
pub use lexer::token::{
    IdentifierKind, Keyword, LiteralKind, Operator, Punctuation, Span, Token, TokenKind, Trivia,
    TriviaKind,
};
pub use lexer::tokenize;
pub use lexer::Lexer;
pub use parser::{parse_script, parse_select_from_tokens, parse_stmt, Parser};
pub use span_utils::{offset_to_line_col, span_to_line_col, LineCol};

// Strict-analysis plumbing. Re-exported for CLI / external consumers.
pub use engine::Engine;
pub use ir::{AnalysisOptions, OpaqueReason, StrictMode};

use std::borrow::Cow;

/// Parse SQL source with optional dialect override.
///
/// If `dialect` is `Some`, uses dialect-aware tokenization and parsing.
/// If `None`, falls back to the default Snowflake dialect.
pub fn parse_with_optional_dialect(
    src: &str,
    dialect: &Option<dialect::DialectRef>,
    placeholder_spans: &[lexer::token::Span],
) -> ParseResult<AstScript> {
    if let Some(ref d) = dialect {
        let tokens = crate::ir::normalize::tokenize_in_force(src, d.as_ref()).tokens;
        parser::try_parse_script_with_placeholders(
            src,
            &tokens,
            Some(d.as_ref()),
            placeholder_spans,
        )
    } else {
        let tokens =
            crate::ir::normalize::tokenize_in_force(src, &crate::dialect::SnowflakeDialect).tokens;
        parser::try_parse_script_with_placeholders(src, &tokens, None, placeholder_spans)
    }
}

/// The dialect the current thread analyses under, for as long as this value
/// lives: how names fold, which quotes delimit an identifier, and what the
/// dynamic-SQL recognition reads of the dialect. Dropping it puts back what
/// the thread had before, so scopes nest and no dialect outlives the
/// analysis that adopted it.
///
/// Scopes are dropped innermost first. Dropping a scope while scopes opened
/// inside it are alive ends them too, innermost first, whichever engine
/// opened each: the thread goes back to what it had when the dropped scope
/// was opened, a scope ended that way changes nothing when it is dropped
/// later, and a debug build panics at the first drop. A scope that is
/// never dropped stays open until a scope around it is dropped or its
/// thread ends.
///
/// Keep no scope in a thread-local: dropped out of order by the thread's
/// own teardown, the debug build's panic comes from a destructor and
/// aborts the process.
///
/// A name is folded only inside a scope. A debug build panics on a fold
/// with none open; a release build folds it as Snowflake does.
///
/// The value is a token: what it puts back is kept by the thread that
/// opened it, so it can be neither sent to another thread nor shared with
/// one:
///
/// ```compile_fail
/// fn sent<T: Send>(_: T) {}
/// sent(lexega_core::Engine::recognition().apply_dialect(&None));
/// ```
///
/// ```compile_fail
/// fn shared<T: Sync>(_: &T) {}
/// shared(&lexega_core::Engine::recognition().apply_dialect(&None));
/// ```
#[must_use = "the thread gives the dialect up when this value is dropped"]
pub struct DialectScope {
    /// Its id among the scopes its thread has open.
    id: u64,
    // The thread that opened it keeps what it puts back.
    _thread: std::marker::PhantomData<*const ()>,
}

impl Drop for DialectScope {
    fn drop(&mut self) {
        let ended = ir::normalize::leave_dialect_scope(self.id);
        // Reported once the thread is back; a thread already unwinding is
        // not made to panic again.
        debug_assert!(
            ended <= 1 || std::thread::panicking(),
            "a dialect scope was dropped before a scope opened inside it"
        );
    }
}

/// Adopt `dialect` (Snowflake when none is named) for the current thread
/// until the returned scope is dropped. An entry point holds the scope for
/// the length of its analysis; one that adopts nothing folds names as the
/// scope it runs inside does, and must run inside one.
pub(crate) fn adopt_dialect(
    dialect: Option<&dyn dialect::Dialect>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> DialectScope {
    let name = dialect.map_or("snowflake", |d| d.name());
    // The scope is open before the provider is asked: a panic in the
    // provider unwinds through it.
    let scope = DialectScope {
        id: ir::normalize::enter_dialect_scope(name),
        _thread: std::marker::PhantomData,
    };
    ir::normalize::hold_in_dialect_scope(scope.id, reasoning.configure_dialect(dialect));
    scope
}

//
// Risk Analysis APIs
//

/// Build CatalogInfo from loaded catalog index for trust assessment in reports.
/// Computes staleness warnings and identifies tables not found in catalog.
/// `subjects` are the tables the script names, in the order it names them;
/// `fold` gives the session defaults in effect where it names each, and
/// `relations` the relations the statements before it made.
fn build_catalog_info(
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    subjects: &[&analyzer::CatalogSubject],
    fold: &ScriptContextFold,
    relations: &catalog::ScriptRelations,
) -> analyzer::CatalogInfo {
    let mut info = analyzer::CatalogInfo::default();

    if let Some(catalog) = catalog_index {
        info.catalog_loaded = true;
        info.catalog_path = catalog_path.map(|s| s.to_string());
        info.catalog_sha256 = Some(catalog.snapshot_sha256().to_string());

        let snapshot = catalog.snapshot();

        // Count tables in catalog
        let table_count: usize = snapshot
            .databases
            .iter()
            .flat_map(|db| db.schemas.iter())
            .map(|schema| schema.tables.len())
            .sum();
        info.catalog_table_count = Some(table_count);

        // Extract generated_at timestamp and compute age
        if let Some(generated) = &snapshot.generated_at {
            info.generated_at = Some(generated.to_rfc3339());

            let now = chrono::Utc::now();
            let age = now.signed_duration_since(*generated);
            let age_hours = age.num_minutes() as f64 / 60.0;
            info.age_hours = Some(age_hours);

            // Warn if catalog is stale (>24h old)
            if age_hours > 24.0 {
                info.stale_warning = Some(format!(
                    "Catalog is {:.1} hours old (>24h). Consider refreshing for accurate FK/PK analysis.",
                    age_hours
                ));
            }
        }

        let unordered = catalog.tables_without_column_order();
        if unordered > 0 {
            let tables = match unordered {
                1 => "1 table in the catalog lists its columns".to_string(),
                n => format!("{n} tables in the catalog list their columns"),
            };
            info.column_order_warning = Some(format!(
                "{tables} without recording their order. Lexega can't tell which column \
                 a position reads in them, such as `$2` or the second column of `SELECT *`. \
                 To record the order, run `lexega catalog pull` again, or set \
                 \"columns_in_order\": true on a table whose columns are listed in order."
            ));
        }

        // The tables the catalog does not have, each once, by the answer
        // lowering got for it or, for a statement's target lowering asked
        // nothing of, the same question. A table an earlier statement
        // made, while it stands, is not one, nor is the table a statement
        // creates, nor one a catalog of named tables does not name, nor a
        // session's own table or a stage a query names. Each is listed as
        // the reference it is told apart by: its parts as written, the
        // session's defaults filling the parts it omits.
        let mut listed: std::collections::HashSet<crate::context::node_metadata::TableRef> =
            std::collections::HashSet::new();
        for subject in subjects.iter().filter(|subject| !subject.created) {
            // The reference as lowering resolves one: the session's
            // defaults fill the parts it omits.
            let session = fold.session_context_at(subject.at);
            let mut table = subject.table.clone();
            ir::span_extract::apply_session_defaults_to_table_ref(&mut table, &session);
            let in_catalog = subject.in_catalog.or_else(|| {
                (!subject.queried).then(|| {
                    relations
                        .at(subject.at)
                        .table_presence(catalog, &subject.table, &session)
                })?
            });
            if in_catalog == Some(false) && !listed.contains(&table) {
                info.missing_tables.push(table.canonical());
                listed.insert(table);
            }
        }
    } else {
        info.catalog_loaded = false;
    }

    info
}

/// Find the largest valid char boundary less than or equal to `index`.
/// Safely handles multi-byte UTF-8 characters to prevent panics on string slicing.
fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    if s.is_char_boundary(index) {
        return index;
    }
    // Walk backwards to find the start of the character
    let mut i = index;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn convert_facts_risk_level(rl: facts::RiskLevel) -> analyzer::RiskLevel {
    match rl {
        facts::RiskLevel::Info => analyzer::RiskLevel::Info,
        facts::RiskLevel::Low => analyzer::RiskLevel::Low,
        facts::RiskLevel::Medium => analyzer::RiskLevel::Medium,
        facts::RiskLevel::High => analyzer::RiskLevel::High,
        facts::RiskLevel::Critical => analyzer::RiskLevel::Critical,
    }
}

/// Where a report places a byte of the analyzed text.
#[derive(Clone, Copy)]
struct Placing<'a> {
    /// The analyzed text, and its line index.
    text: &'a str,
    lines: &'a analyzer::LineIndex,
    /// How the text was rendered from a template, where it was.
    source_map: Option<&'a template::SourceMap>,
    source_file: Option<&'a str>,
}

impl Placing<'_> {
    /// The template line of byte `offset` of the analyzed text, where a
    /// template was rendered, and its place in the file the user wrote (the
    /// template, else the text). A byte with no place of its own in the
    /// template is placed at the start of the template line its line maps
    /// to.
    fn written(&self, offset: usize) -> (Option<usize>, analyzer::TextPosition) {
        let at = lexer::token::Span {
            start: offset as u32,
            end: offset as u32,
        };
        let resolved = self.lines.resolve_span(at, self.source_map);
        match (self.source_map, resolved.template_line) {
            (Some(map), Some(line)) => match map.template_position(offset) {
                Some(at) => (Some(at.line), at),
                None => (Some(line), analyzer::TextPosition::line_start(line)),
            },
            (Some(_), None) | (None, _) => (None, self.lines.position(self.text, offset)),
        }
    }

    /// Place `evidence` at byte `offset` of the analyzed text: its place in
    /// the file the user wrote (the template, else the text), which its line,
    /// column and `location` name; its rendered line and column, in the
    /// analyzed text; and the template line and the macro that wrote it
    /// where a template was rendered.
    fn place(&self, evidence: &mut analyzer::RiskEvidence, offset: usize) {
        let analyzer::RiskEvidence::RuleMatch {
            line_number,
            column_number,
            rendered_line_number,
            rendered_column_number,
            template_line_number,
            is_generated,
            macro_name,
            location,
            position,
            ..
        } = evidence
        else {
            return;
        };
        let (template_line, written) = self.written(offset);
        let at = lexer::token::Span {
            start: offset as u32,
            end: offset as u32,
        };
        let resolved = self.lines.resolve_span(at, self.source_map);
        let analyzed = self.lines.position(self.text, offset);
        *line_number = Some(written.line);
        *column_number = Some(written.column);
        *rendered_line_number = Some(resolved.rendered_line);
        *rendered_column_number = Some(analyzed.column);
        *template_line_number = template_line;
        *is_generated = Some(resolved.is_generated);
        *macro_name = resolved.macro_name;
        *location = Some(format!(
            "{}:{}:{}",
            self.source_file.unwrap_or_default(),
            written.line,
            written.column
        ));
        *position = Some(written);
    }
}

/// Wrap a `rules::Finding` (the v1 fact-based output shape) inside the
/// `AnalysisReport.findings` envelope. Customer JSON-output contracts
/// (line numbers, evidence, role context) read off `AnalysisFinding`, so
/// every fact-engine finding is converted into one `RuleMatch::Analysis`
/// at the `analyze_risk_core` seam.
///
/// The witness is placed by [`Placing::place`]: a dbt / Jinja finding at the
/// place in the template the user wrote, through the render's source map.
/// Each pre-merge witness keeps its own `location`, so a finding merged by
/// dedup still gives one SARIF result per witness. `raised_on` is the
/// statement whose facts raised it, which the finding records in `analyzed`
/// ([`analyzer::AnalysisFinding::statements`]).
fn rule_finding_to_report_finding(
    raised_on: lexer::token::Span,
    analyzed: &AnalyzedText<'_>,
    finding: rules::Finding,
    placing: Placing<'_>,
    fold: &ScriptContextFold,
    quoted: QuotedSource<'_>,
    statements: &[lexer::token::Span],
) -> analyzer::RuleMatch {
    let statement_preview = finding
        .source_span
        .and_then(|sp| quoted.finding_preview(sp));
    // Role active at this finding's own position (not the whole-script
    // last role): the role in effect when the flagged statement runs.
    let assumed_role = finding
        .source_span
        .and_then(|sp| fold.role_at(sp.start))
        .map(|r| r.raw.clone());

    let mut witness = analyzer::RiskEvidence::RuleMatch {
        finding_type: "v1_fact".to_string(),
        resolution_status: None,
        rule_id: finding.rule_id.clone(),
        line_number: None,
        column_number: None,
        rendered_line_number: None,
        rendered_column_number: None,
        template_line_number: None,
        is_generated: None,
        macro_name: None,
        statement_preview: statement_preview.clone(),
        source_file: placing.source_file.map(String::from),
        location: None,
        position: None,
        subject: finding
            .source_span
            .and_then(|span| innermost_holding_at(statements, span.start as usize)),
        assumed_role: assumed_role.clone(),
        message: None,
    };
    if let Some(span) = finding.source_span {
        placing.place(&mut witness, span.start as usize);
    }
    // The line user-facing reports show: the template line where a render
    // maps one, else the line of the analyzed text.
    let display_line = match &witness {
        analyzer::RiskEvidence::RuleMatch {
            line_number,
            template_line_number,
            ..
        } => template_line_number.or(*line_number),
        analyzer::RiskEvidence::TableReference { .. }
        | analyzer::RiskEvidence::PredicateInfo { .. } => None,
    };
    let evidence = vec![witness];

    let analysis = analyzer::AnalysisFinding {
        message: finding.message,
        risk_level: convert_facts_risk_level(finding.risk_level),
        matched_rule: finding.rule_id,
        finding_type: "v1_fact".to_string(),
        findings_merged: None,
        // Count entries in our local `evidence` Vec (always 1 pre-dedup —
        // each rule fire produces one `RiskEvidence::RuleMatch`). The
        // post-dedup pass in `deduplicate()` overrides this to the
        // deduplicated count when findings aggregate. We deliberately do
        // NOT use `finding.evidence.witnesses.len()` here — that's the
        // rules-engine's quantifier-match count, which is 0 for
        // property-only predicates (no `each:`/`exists:`) and would
        // surface as `evidence_count = 0` for the SNW-UNKNOWN path
        // (excluded from dedup-aggregation override).
        evidence_count: Some(evidence.len()),
        scope: Some("statement".to_string()),
        statement_line_number: display_line,
        statement_lines: None,
        topic_key: None,
        source: Some(analyzer::FindingSource::BuiltIn),
        contributors: None,
        parent_context: None,
        evidence,
        scan_type: None,
        affected_tables: None,
        tables_modified: None,
        statement_cross_schema: None,
        statement_cross_database: None,
        unbounded_write: None,
        assumed_role,
        origin: analyzer::FindingOrigin::Source,
        folded_message: finding.folded_message,
        statements: Some(analyzed.statements(&[raised_on])),
        flagged: finding
            .source_span
            .and_then(|span| analyzed.statements(&[span]).pop()),
        merged: Vec::new(),
    };
    analyzer::RuleMatch::Analysis(analysis)
}

/// The text an analysis reads, copied once to be shared by the statements
/// its report records, where it records one.
struct AnalyzedText<'t> {
    text: &'t str,
    shared: std::cell::OnceCell<std::sync::Arc<str>>,
}

impl<'t> AnalyzedText<'t> {
    fn new(text: &'t str) -> Self {
        Self {
            text,
            shared: std::cell::OnceCell::new(),
        }
    }

    /// The statements at `spans` of the text, as a report records them.
    fn statements(&self, spans: &[lexer::token::Span]) -> Vec<analyzer::StatementAt> {
        let shared = self.shared.get_or_init(|| std::sync::Arc::from(self.text));
        spans
            .iter()
            .map(|span| {
                analyzer::StatementAt::new(std::sync::Arc::clone(shared), span.start, span.end)
            })
            .collect()
    }
}

/// The order a report lists its findings in: by severity, then by blast
/// radius priority, then by rule id, message and place in the script (the
/// lines of its statements, then the line and column of each witness), so
/// that it does not depend on the order deduplication left them in. Two
/// findings equal in all of these keep the order they were raised in.
pub(crate) fn finding_order(
    a: &analyzer::RuleMatch,
    b: &analyzer::RuleMatch,
) -> std::cmp::Ordering {
    fn get_priority(finding: &analyzer::RuleMatch) -> u8 {
        let msg = finding.message().to_uppercase();
        if msg.contains("PUBLIC") {
            100
        } else if msg.contains("SHARE") {
            90
        } else if msg.contains("ACCOUNTADMIN") || msg.contains("PRIVILEGE ESCALATION") {
            80
        } else if msg.contains("COPY INTO") || msg.contains("EXFILTRATION") {
            70
        } else if msg.contains("OWNERSHIP") {
            60
        } else if msg.contains("CLONE") {
            50
        } else if msg.contains("UNBOUNDED") {
            40
        } else {
            0
        }
    }

    // The lines of the statements a finding was raised on.
    fn place(finding: &analyzer::RuleMatch) -> (Option<usize>, Option<&[usize]>) {
        let analyzer::RuleMatch::Analysis(finding) = finding;
        (
            finding.statement_line_number,
            finding.statement_lines.as_deref(),
        )
    }

    // The line and column of each witness a finding holds, in the file the
    // user wrote and then in the analyzed text.
    type Witness = (Option<usize>, Option<usize>, Option<usize>, Option<usize>);
    fn witnesses(finding: &analyzer::RuleMatch) -> impl Iterator<Item = Witness> + '_ {
        let analyzer::RuleMatch::Analysis(finding) = finding;
        finding
            .evidence
            .iter()
            .filter_map(|evidence| match evidence {
                analyzer::RiskEvidence::RuleMatch {
                    line_number,
                    column_number,
                    rendered_line_number,
                    rendered_column_number,
                    ..
                } => Some((
                    *line_number,
                    *column_number,
                    *rendered_line_number,
                    *rendered_column_number,
                )),
                analyzer::RiskEvidence::TableReference { .. }
                | analyzer::RiskEvidence::PredicateInfo { .. } => None,
            })
    }

    b.risk_level()
        .cmp(&a.risk_level())
        .then_with(|| get_priority(b).cmp(&get_priority(a)))
        .then_with(|| a.rule_id().cmp(&b.rule_id()))
        .then_with(|| a.message().cmp(b.message()))
        .then_with(|| place(a).cmp(&place(b)))
        .then_with(|| witnesses(a).cmp(witnesses(b)))
}

/// Internal core risk analysis - single implementation used by all public APIs.
/// This prevents duplication and ensures consistent behavior.
///
/// `render.sql` must be the exact text `script` was parsed from — redaction
/// spans, the line index, and the script-context fold all index it.
pub(crate) fn analyze_risk_core(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<analyzer::AnalysisReport, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        None,
        reasoning,
        false,
        None,
    )
    .map(|(report, ..)| report)
}

/// A parameter of a routine a script creates that the routine writes, or
/// passes, where a secret's value goes: an argument bound to it is a
/// secret ([`Engine::secret_parameters`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretParameter {
    /// The span of the statement creating the routine.
    pub routine: lexer::token::Span,
    /// The parameter's key ([`ir::dynamic_sql::variable_key`]).
    pub name: IdentKey,
}

/// [`analyze_risk_core`]'s reading of `script`, giving the parameters of
/// the routines it creates that take a secret, by the evidence that
/// analysis finds ([`SecretParameter`]).
pub(crate) fn secret_parameters_of(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<Vec<SecretParameter>, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    let (_, _, quoted) = analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        None,
        None,
        None,
        None,
        None,
        reasoning,
        false,
        None,
    )?;
    Ok(quoted
        .secret_parameters
        .into_iter()
        .map(|(routine, name)| SecretParameter { routine, name })
        .collect())
}

/// [`analyze_risk_core`], `read_last` reading the script's last statement
/// as the analysis lowers it ([`LastStatement`]).
#[allow(clippy::too_many_arguments)] // mirrors `analyze_risk_core`
pub(crate) fn analyze_reading_last(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    reasoning: &dyn facts::reasoning::Reasoning,
    read_last: &mut ReadsLast<'_>,
) -> Result<analyzer::AnalysisReport, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        None,
        reasoning,
        false,
        Some(read_last),
    )
    .map(|(report, ..)| report)
}

/// [`analyze_risk_core`], `carried` the relations the scripts run before
/// it leave, which then holds those this script leaves for the script run
/// after it ([`CarriedRelations`]); unchanged where the analysis fails.
#[allow(clippy::too_many_arguments)] // mirrors `analyze_risk_core`
pub(crate) fn analyze_carrying(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    carried: &mut CarriedRelations,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<analyzer::AnalysisReport, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        Some(carried),
        reasoning,
        false,
        None,
    )
    .map(|(report, ..)| report)
}

/// [`analyze_risk_core`], keeping what comparing the script with another
/// reads: each statement's facts and the report's findings occurrence by
/// occurrence.
#[allow(clippy::too_many_arguments)] // mirrors `analyze_risk_core`
pub(crate) fn analyze_for_comparison(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<ScriptAnalysis, analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    let (report, kept, quoted) = analyze_with_run_bodies(
        render,
        script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        None,
        reasoning,
        true,
        None,
    )?;
    let (statement_facts, kept) = kept.unwrap_or_default();
    Ok(ScriptAnalysis {
        report,
        render: render.clone(),
        statement_facts,
        masked_sql: facts::secrets::masked_fixed(
            &render.sql,
            0,
            render.sql.len(),
            &quoted.masked_runs,
        )
        .into_owned(),
        masked_runs: quoted.masked_runs,
        comment_spans: quoted.comments,
        kept,
    })
}

/// [`analyze_risk_core`], `read` the script's fold and the SQL text it runs
/// where they were read with the text that runs the script (a body of
/// dynamic SQL); `None` reads them here. `carried`, where given, is the
/// relations the scripts run before leave, and then those this script
/// leaves ([`analyze_carrying`]). With `keep`, also each statement's facts
/// and the findings before they are folded into the report. Last, the text
/// analysed as the report quotes it ([`QuotedText`]).
#[allow(clippy::too_many_arguments)] // the analysis inputs, and what was read with the script
fn analyze_with_run_bodies(
    render: &template::RenderArtifacts,
    script: &ast::AstScript,
    read: Option<(&ScriptContextFold, &DynamicBodies)>,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    mut carried: Option<&mut CarriedRelations>,
    reasoning: &dyn facts::reasoning::Reasoning,
    keep: bool,
    read_last: Option<&mut ReadsLast<'_>>,
) -> Result<(analyzer::AnalysisReport, Option<KeptAnalysis>, QuotedText), analyzer::RiskError> {
    let _jinja = crate::ir::normalize::read_jinja_as(render.jinja_delimiters);
    // Everything below folds names as the script's dialect does.
    let _dialect = adopt_dialect(policy_config.dialect.as_deref(), reasoning);
    let src = render.sql.as_str();

    let parse_dialect = policy_config
        .dialect
        .clone()
        .unwrap_or_else(dialect::snowflake);
    // Fold USE ROLE transitions into the script-level session context,
    // overlaid onto each statement's facts before rule evaluation. The
    // session starts in the database and schema the run is given.
    let mut script_fold = match read {
        Some((fold, _)) => fold.clone(),
        None => script_context_fold_reading(script, src, parse_dialect.as_ref(), reasoning),
    }
    .starting_under(&ir::SessionContext {
        db: policy_config.session_db.clone(),
        schema: policy_config.session_schema.clone(),
        search_path: Vec::new(),
        unknown: policy_config.session_unknown.clone(),
    })
    .binding(&policy_config.parameters);
    if let Some(carried) = carried.as_deref() {
        script_fold = script_fold.knowing_principals(&carried.principals);
    }

    let functions = script_functions(
        &script_fold,
        parse_dialect.as_ref(),
        &policy_config.function_catalogs,
    );
    // The relations the script's statements make, which the catalog is
    // asked beside, and the SQL text it runs, read with them where it was
    // not read with the text that runs the script.
    let (mut relations, runs_read) = script_relations(
        script,
        src,
        &render.placeholder_spans,
        render.holes(),
        &script_fold,
        &functions,
        parse_dialect.as_ref(),
        catalog_index,
        reasoning,
        model_catalog,
        carried.as_deref_mut().map(|carried| &mut carried.relations),
        &render.session_sql,
        match read {
            Some((_, bodies)) => RunTexts::Recorded(bodies),
            None => RunTexts::Read {
                dialect: &parse_dialect,
                withheld: &render.withheld,
                analysed: reasoning.provides_analysis(),
            },
        },
    );
    // The columns whose values the script, or another script of the run,
    // reads back and runs as SQL text: a string stored there is SQL text
    // the run runs, whatever statement stores it.
    for run in run_columns(script, src, parse_dialect.as_ref(), &script_fold)
        .into_iter()
        .chain(reasoning.columns_run_elsewhere())
    {
        relations
            .relations
            .column_names_mut()
            .run_column(&catalog::Resolution::One(run.table), &run.column);
    }
    // The secrets a report masks: the credential values the script and the
    // SQL text it runs write.
    let read_here;
    let dynamic_bodies = match read {
        Some((_, bodies)) => bodies,
        None => {
            read_here = runs_read
                .unwrap_or_else(|| DynamicBodies::lending(&parse_dialect, &render.withheld));
            &read_here
        }
    };
    let body_flat = flat_stmts_for_rules(script);
    let unread: Vec<lexer::token::Span> = body_flat
        .iter()
        .flat_map(|stmt| unparsed_spans(stmt))
        .collect();
    // The secrets every report surface masks: those the text gives
    // evidence of, and those each statement's walk finds as the statement
    // is read.
    let secrets = std::rc::Rc::new(text_secrets(
        Some(script),
        src,
        parse_dialect.as_ref(),
        Some(dynamic_bodies),
        &render.withheld,
    ));
    secrets.add(&reference_secrets(
        script,
        src,
        parse_dialect.as_ref(),
        dynamic_bodies,
        &script_fold,
    ));

    // Build line index ONCE for O(log n) lookups (replaces thousands of O(n) scans)
    let line_index = analyzer::LineIndex::new(src);

    let mut report = analyzer::AnalysisReport::new();
    report.assumed_role = script_fold.last_role().map(|r| r.raw.clone());
    report.namespace_left = script_fold.namespace_left();
    report.dialect = Some(parse_dialect.name().to_string());

    // SourceMap available for template line mapping in custom-rules evaluator

    // `rules::evaluate_rules` is the authoritative rule-evaluation
    // seam. Resolve the corpus once: caller-supplied custom rules take
    // precedence (the CLI loader pre-merges them with built-ins per
    // `--no-builtin` and override-by-id semantics); otherwise fall
    // back to the unmodified built-in corpus.
    //
    // Every family's facts projection rides the same parse, and each
    // statement's are one record ([`evaluate_statements`]).
    let corpus: &[rules::Rule] = match policy_config.custom_rules.as_deref() {
        Some(custom) => custom,
        None => rules::all_builtin_rules().map_err(builtin_load_failure_to_risk_error)?,
    };
    // The DDL/query evaluators flatten procedure/function bodies into
    // the fact stream so inner statements are rule-evaluated. Collect
    // each body region up front so the ledger fold can suppress the
    // body's Opaque control-flow scaffolding (counted via
    // `statements_in_bodies`) rather than miscounting it as
    // unrecognized top-level SQL.
    // A routine's, trigger's, event's, task's or DO block's body.
    let body_regions: Vec<lexer::token::Span> = body_flat
        .iter()
        .flat_map(|s| s.bodies())
        .filter(|body| is_routine_body(body.role))
        .flat_map(|body| body.stmts.iter().map(ast::AstStmt::span))
        .collect();
    // The routine bodies the script defines and does not run: every one
    // but a `DO` block's, which runs where it stands.
    let defined_regions: Vec<lexer::token::Span> = body_flat
        .iter()
        .filter(|s| !matches!(s, ast::AstStmt::DoBlock(_)))
        .flat_map(|s| s.bodies())
        .filter(|body| is_routine_body(body.role))
        .flat_map(|body| body.stmts.iter().map(ast::AstStmt::span))
        .collect();

    // IR-native ledger, folded one statement at a time from the same
    // fact stream the rule evaluators read (via `evaluate_facts_into`'s
    // sink slot). No whole-script `Vec<StatementFacts>` accumulator is
    // kept — its retention would dominate peak memory on
    // statement-heavy scripts.
    let mut metrics = analyzer::MetricsCollector::new();
    let mut facts_sink = StatementFactsSink::new(
        &mut metrics,
        &body_regions,
        &defined_regions,
        policy_config.trace_mode,
    );
    if keep {
        facts_sink = facts_sink.keeping_facts();
    }
    let mut explanations_buf: Vec<analyzer::StatementExplanation> = Vec::new();

    let mut rule_findings: Vec<(lexer::token::Span, rules::Finding)> = Vec::new();
    let read_last = read_last
        .zip(script.stmts.last())
        .map(|(read, stmt)| ReadLast {
            stmt,
            read: std::cell::Cell::new(Some(read)),
        });
    // Script-wide reasoning state: one reading of the script, shared by
    // every rule family and by the analysis of the SQL text it runs.
    let mut script_reasoning = reasoning.for_script(facts::reasoning::ScriptInputs {
        script,
        source: src,
        dialect_name: parse_dialect.name(),
        fold: &script_fold,
        catalog: catalog_index,
        model_catalog,
        bodies: dynamic_bodies,
        functions: &functions,
        earlier: relations.relations.earlier(),
        temporary_drops: relations.relations.temporary_drops(),
    });
    // The SQL the script runs, analysed before any statement is read: the
    // secrets a body holds join the text's before any quote is made, a
    // statement's facts included. Its findings are placed below.
    let mut body_outcome = script_reasoning.dynamic_sql_literal_bodies(script, policy_config);
    secrets.add(&body_outcome.secrets);
    for reference in &body_outcome.secret_references {
        secrets.add(&script_fold.literals_held_at(src, parse_dialect.as_ref(), *reference));
    }
    // Each place a variable is written where a secret's value goes: the
    // parser's, the SQL text the script runs, a value bound to it, and each
    // statement's walk.
    let mut secret_places: Vec<lexer::token::Span> = script
        .secret_places
        .iter()
        .chain(&body_outcome.secret_references)
        .copied()
        .chain(bound_secret_values(
            script,
            src,
            dynamic_bodies,
            &script_fold,
        ))
        .collect();
    if !corpus.is_empty() {
        rule_findings = evaluate_script_families(
            ScriptRead {
                script,
                render,
                fold: &script_fold,
                dialect: parse_dialect.as_ref(),
                functions: &functions,
                relations: &relations,
                catalog: catalog_index,
                model_catalog,
                last: read_last
                    .as_ref()
                    .map(|read| read as &dyn ReadsLastStatement),
            },
            corpus,
            reasoning,
            script_reasoning.as_mut(),
            &mut facts_sink,
            if policy_config.trace_mode {
                Some(&mut explanations_buf)
            } else {
                None
            },
            &secrets,
            &mut secret_places,
        );
        if policy_config.trace_mode {
            report.statement_explanations.extend(explanations_buf);
        }
    }
    let secret_parameters = script_fold.secret_parameters(src, &secret_places);
    if let Some(carried) = carried {
        carried.relations = relations.relations.left(source_file);
    }
    // Redacted view of the source for OUTPUT surfaces only (finding previews /
    // evidence / SARIF). Analysis runs on the original `src` so value-pattern
    // detectors (e.g. hardcoded-AWS-key rules) still see the real credential;
    // only the quoted-back preview is masked. Offset-preserving, so the finding
    // source spans index it identically.
    let redacted_src = secrets.quote(src);
    let masked_runs = secrets.masked_runs();
    // The comments a preview leaves out: the script's, and those of the SQL
    // text it runs.
    let comments = quoted_comments(&script.comment_spans, &dynamic_bodies.comment_spans);
    let quoted = QuotedSource {
        text: &redacted_src,
        comments: &comments,
        masked: &masked_runs,
    };
    let placing = Placing {
        text: src,
        lines: &line_index,
        source_map: render.source_map.as_ref(),
        source_file,
    };
    // With `keep`, each statement's facts, and each rule finding raised on
    // its statement.
    let (statement_facts, raised) = facts_sink.take_kept().unzip();
    // End the sink's `&mut` ledger borrow. `retained_facts` is
    // `Some(_)` only in trace mode; the hot path retains nothing. The
    // trace's facts copies and rule explanations were masked as each
    // statement was read.
    let SinkTotals {
        procedure_bodies_analyzed,
        retained: retained_facts,
        lost_analysis,
        read_in_part,
    } = facts_sink.finish();

    // The statements the report's `subjects` list, in that order: a finding
    // names its statement by its place in them.
    let subject_spans: Vec<lexer::token::Span> =
        metrics.entries.values().map(|entry| entry.span).collect();
    let analyzed_text = AnalyzedText::new(src);
    let to_report = |statement, finding| {
        rule_finding_to_report_finding(
            statement,
            &analyzed_text,
            finding,
            placing,
            &script_fold,
            quoted,
            &subject_spans,
        )
    };
    let mut kept = raised.map(|raised| KeptFindings {
        occurrences: raised
            .into_iter()
            .map(|(statement, finding)| {
                (
                    vec![RaisedOn::Statement(statement)],
                    to_report(statement, finding),
                )
            })
            .collect(),
        per_statement_rules: std::collections::HashSet::new(),
    });
    for (statement, finding) in rule_findings {
        report.add_finding(to_report(statement, finding));
    }
    // A model's hooks and grants run beside it: each one's statements are
    // analysed as statements of their own, placed where it is placed.
    let hooks: Vec<HookAnalysis> = render
        .config_hooks()
        .map(|hook| {
            hook_analysis(
                hook,
                render,
                policy_config,
                catalog_index,
                catalog_path,
                source_file,
                model_catalog,
                reasoning,
            )
        })
        .collect::<Result<_, _>>()?;

    // Coverage tally — the single source of truth for the statement-count
    // summary fields. Counts every statement node at every depth (top-level
    // plus all proc/func/block/control-flow bodies) from the same flatten
    // already built above for `body_regions`, so it is consistent across
    // layouts (a DML buried in IF/WHILE counts the same as a top-level one).
    //
    // Bucketing is by AST shape, mode-independent:
    //   - `OpaqueContent` / `Error` (genuine parse coverage loss) -> skipped
    //   - a compound statement's header that did not parse -> one more skipped
    //   - `Jinja*` placeholder statements                          -> jinja
    //   - `Block` (BEGIN/END grouping) is structural punctuation, not a
    //     statement -> not counted (its inner statements already are)
    //   - everything else (DML/DDL/security/control-flow)          -> analyzed
    //
    // Genuine opacity therefore surfaces in `statements_skipped` and degrades
    // confidence regardless of strict mode; control-flow scaffolding counts as
    // an analyzed statement rather than being silently dropped.
    let mut cov_analyzed = 0usize;
    let mut cov_partial = 0usize;
    let mut cov_skipped = 0usize;
    let mut cov_jinja = 0usize;
    let mut cov_in_bodies = 0usize;
    let in_body = |sp: lexer::token::Span| {
        body_regions
            .iter()
            .any(|r| sp.start >= r.start && sp.end <= r.end)
    };
    // The innermost statement holding the stand-in of a macro call the
    // render could not resolve, by where it starts: SQL text the run cannot
    // see stands in it.
    let holding_unresolved_macro: std::collections::BTreeSet<u32> = {
        let statements: Vec<lexer::token::Span> = body_flat.iter().map(|s| s.span()).collect();
        render
            .unresolved_macro_spans
            .iter()
            .filter_map(|stand_in| innermost_holding(&statements, stand_in.start as usize))
            .map(|statement| statement.start)
            .collect()
    };
    // What the analysis did not read whole: statements, headers that did not
    // parse, and statements of a string the script runs that did not parse.
    let mut unread_spans: Vec<lexer::token::Span> = dynamic_bodies.unparsed.clone();
    for s in &body_flat {
        // Single source of truth: the exhaustive `coverage_class` classifier.
        // `Excluded` nodes (BEGIN/END grouping, GO separators) are structural
        // and not counted; their inner statements are counted on their own.
        // A statement read only up to a token the parser does not bind is
        // partial; its unread tail is the skipped node after it.
        // A block's statement kept as written is not parsed either.
        let class = match kept_as_written(s) {
            true => CoverageClass::Skipped,
            false => coverage_class(s),
        };
        // A block header that did not parse is counted as skipped below.
        let headers = unparsed_spans(s);
        // An expression of the statement the parser could not read.
        let unread_expression = class == CoverageClass::Analyzed && {
            let mut spans = Vec::new();
            // A name written with `IDENTIFIER(…)` is read under the values
            // in force at the statement.
            let values = || script_fold.enter_statement(s.span().start);
            ir::dynamic_sql::statement_unread_expressions(s, src, &values, &mut spans);
            spans.iter().any(|span| !headers.contains(span))
        };
        // An analyzed statement whose plan did not read text it was given,
        // that holds text the render could not produce, or an expression
        // the parser could not read.
        let class = match class == CoverageClass::Analyzed
            && (read_in_part.contains(&s.span().start)
                || holding_unresolved_macro.contains(&s.span().start)
                || unread_expression)
        {
            true => CoverageClass::Partial,
            false => class,
        };
        // A statement cut short has its unread tail reported as skipped;
        // one whose own text was not read whole is reported here.
        if class == CoverageClass::Partial {
            report.incomplete.push(analyzer::IncompleteStatement {
                line_number: line_index.get_line_number(s.span()),
                statement_prefix: quoted.prefix(s.span(), 60),
                extent: analyzer::IncompleteExtent::ReadInPart,
            });
        }
        let class = if class == CoverageClass::Analyzed && script_fold.is_cut(s.span()) {
            CoverageClass::Partial
        } else {
            class
        };
        match class {
            CoverageClass::Skipped | CoverageClass::Partial => unread_spans.push(s.span()),
            CoverageClass::Analyzed | CoverageClass::Jinja | CoverageClass::Excluded => {}
        }
        unread_spans.extend(headers);
        if lost_analysis.contains(&s.span().start) {
            unread_spans.push(s.span());
        }
        if class == CoverageClass::Excluded {
            continue;
        }
        if in_body(s.span()) {
            cov_in_bodies += 1;
        }
        // A header of the statement that did not parse is a piece skipped.
        if class != CoverageClass::Skipped {
            for header in unparsed_spans(s) {
                cov_skipped += 1;
                if in_body(header) {
                    cov_in_bodies += 1;
                }
            }
        }
        match class {
            CoverageClass::Skipped => cov_skipped += 1,
            CoverageClass::Jinja => cov_jinja += 1,
            CoverageClass::Analyzed => cov_analyzed += 1,
            // Partial is a recognized statement (verb + target known), so it
            // still counts toward analyzed — the dropped payload is surfaced
            // via the separate `cov_partial` tally and a confidence downgrade.
            CoverageClass::Partial => {
                cov_analyzed += 1;
                cov_partial += 1;
            }
            // Already `continue`d above; no-op keeps the match exhaustive
            // without a panic.
            CoverageClass::Excluded => {}
        }
    }
    // A statement of a string the script runs as SQL that does not parse,
    // and one of a hook.
    cov_skipped += dynamic_bodies.unparsed.len();
    cov_skipped += hooks.iter().map(|hook| hook.skipped.len()).sum::<usize>();
    // Each statement holding one of them, itself among them: a finding of
    // another analysis raised on one is not compared with this report's.
    // A statement holds one that starts and ends inside it.
    unread_spans.sort_by_key(|span| (span.start, span.end));
    unread_spans.dedup();
    let holding: std::collections::BTreeSet<(u32, u32)> = body_flat
        .iter()
        .map(|s| s.span())
        .filter(|span| {
            let from = unread_spans.partition_point(|unread| unread.start < span.start);
            unread_spans
                .get(from..)
                .unwrap_or_default()
                .iter()
                .take_while(|unread| unread.start < span.end)
                .any(|unread| unread.end <= span.end)
        })
        .map(|span| (span.start, span.end))
        .collect();
    let holding: Vec<lexer::token::Span> = holding
        .into_iter()
        .map(|(start, end)| lexer::token::Span { start, end })
        .collect();
    if !holding.is_empty() {
        report
            .unread_statements
            .extend(analyzed_text.statements(&holding));
    }
    for hook in &hooks {
        report.unread_statements.extend(hook.unread.iter().cloned());
    }

    // In trace mode, populate `report.statement_traces` with the
    // per-statement fact carriers so an explain-facts surface can
    // render them. Plan types are intentionally not exposed — the
    // public schema is facts-only.
    if policy_config.trace_mode {
        for fact in retained_facts.as_deref().unwrap_or(&[]) {
            let span = fact
                .source_span
                .unwrap_or(lexer::token::Span { start: 0, end: 0 });
            let safe_start = floor_char_boundary(src, (span.start as usize).min(src.len()));
            let line_number = src[..safe_start].matches('\n').count() + 1;
            let statement_preview = quoted.prefix(span, 80);
            report.statement_traces.push(analyzer::StatementTrace {
                line_number,
                statement_preview,
                matched_rules: Vec::new(),
                evaluation_summary: None,
                evaluated_but_not_matched: Vec::new(),
                almost_matched: Vec::new(),
                rejected_summary: None,
                resolution_warnings: Vec::new(),
                facts: Some(fact.clone()),
            });
        }
    }

    // PROCEDURE/FUNCTION BODY ANALYSIS: per-(procedure|function) body
    // counts folded by the sink from `ddl.procedure.body` /
    // `ddl.function.body` presence — one per `Some(body)`. CREATE
    // without parseable body and ALTER/DROP statements without bodies
    // contribute zero — they surface as `body: None` on the carrier.
    report.summary.procedure_bodies_analyzed = procedure_bodies_analyzed;
    // Body-nested statement count from the coverage tally — every node whose
    // span falls within a proc/func/DO body region (consistent with the
    // top-level partition below; both come from the same flatten).
    report.summary.statements_in_bodies = cov_in_bodies;

    // Deduplicate policy findings by topic_key (custom rules take precedence over built-in)
    report.deduplicate_by_topic();

    // INVARIANT CHECK: Verify ledger consistency before deriving counts
    if let Err(msg) = metrics.verify_invariant() {
        eprintln!("WARNING: {}", msg);
        #[cfg(debug_assertions)]
        panic!("{}", msg);
    }

    // Statement counts from the coverage tally (single source of truth) — a
    // count of every statement node at every depth, not just top-level. The
    // ledger still drives the data-operation metrics below (tables read/
    // written, DDL/security operation counts), but the statement-coverage
    // partition is the AST tally so it stays consistent regardless of how
    // facts deduplicate or which inner statements lower to a typed plan.
    //
    // `jinja_blocks` folds the renderer's standalone-Jinja count (blocks that
    // rendered to nothing, never reaching the AST) with any residual Jinja
    // statement nodes from a partial render.
    // INVARIANT: statements_analyzed + statements_skipped + jinja_blocks == statements_parsed
    report.summary.jinja_blocks = render.jinja_blocks + cov_jinja;
    report.summary.statements_analyzed = cov_analyzed;
    report.summary.statements_partial = cov_partial;
    report.summary.statements_skipped = cov_skipped;
    report.summary.statements_parsed = cov_analyzed + cov_skipped + report.summary.jinja_blocks;
    // A template branch not taken on a choice the run does not know may
    // hold statements that run: each counts as one skipped.
    let undecided = render.undecided_branches.len();
    report.summary.statements_skipped += undecided;
    report.summary.statements_parsed += undecided;
    // So may a hook or grant whose text the render does not know.
    let unread_hooks = render.unread_hooks().count();
    report.summary.statements_skipped += unread_hooks;
    report.summary.statements_parsed += unread_hooks;
    // And a statement a Jinja comment holds outside a dbt project.
    let commented = commented_statements(render, &policy_config.dialect);
    report.summary.statements_skipped += commented.len();
    report.summary.statements_parsed += commented.len();

    // Placeholder/taint tracking - set render completeness and baseline confidence
    let mut analysis_confidence = analyzer::ConfidenceLevel::High;
    if render.render_failed() {
        // Template present but not rendered: analysis ran on the template
        // text, so the rendered shape — and every zone classification — is
        // unknown. Never report this as a full, confident render.
        report.summary.render_completeness = analyzer::RenderCompleteness::NotRendered;
        analysis_confidence = analyzer::ConfidenceLevel::Low;
    } else if render.placeholders.total > 0 || undecided > 0 {
        // Use high_impact to determine render completeness level; a branch
        // not taken on an unknown choice leaves SQL out
        if render.placeholders.high_impact == 0 && undecided == 0 {
            report.summary.render_completeness = analyzer::RenderCompleteness::PartialLowImpactOnly;
        } else {
            report.summary.render_completeness = analyzer::RenderCompleteness::Partial;
        }
        report.summary.placeholders = Some(analyzer::PlaceholderSummary {
            total: render.placeholders.total,
            statements_impacted: 0, // Not tracked at this level yet
            high_impact: render.placeholders.high_impact,
            low_impact: render.placeholders.low_impact,
            top_sources: render.placeholders.top_sources(),
            top_kinds: render.placeholders.top_kinds(),
        });
        // Degraded confidence when high-impact placeholders present
        analysis_confidence = if render.placeholders.high_impact > 0 {
            analyzer::ConfidenceLevel::Medium
        } else {
            analyzer::ConfidenceLevel::High // Low-impact only = still high confidence
        };
    } else {
        report.summary.render_completeness = analyzer::RenderCompleteness::Full;
    }

    // Degrade confidence when SQL statements were skipped/unrecognized.
    // This captures parser/analyzer coverage loss even when rendering was complete.
    let sql_total = report.summary.statements_analyzed + report.summary.statements_skipped;
    if report.summary.statements_skipped > 0 && sql_total > 0 {
        let skipped = report.summary.statements_skipped;
        analysis_confidence = if skipped >= sql_total {
            analyzer::ConfidenceLevel::Low
        } else {
            match analysis_confidence {
                analyzer::ConfidenceLevel::High => analyzer::ConfidenceLevel::Medium,
                analyzer::ConfidenceLevel::Medium => analyzer::ConfidenceLevel::Low,
                analyzer::ConfidenceLevel::Low => analyzer::ConfidenceLevel::Low,
            }
        };
    }

    // Degrade confidence when a recognized statement's payload was only
    // partially parsed (an Unknown action / Unparsed grant shape): the verb is
    // known but some of its meaning was dropped, so we cannot claim a full
    // reading. Never escalates below the skipped-based level above.
    if report.summary.statements_partial > 0 {
        analysis_confidence = match analysis_confidence {
            analyzer::ConfidenceLevel::High => analyzer::ConfidenceLevel::Medium,
            other => other,
        };
    }

    // Degrade confidence when a statement parsed cleanly but its
    // analysis was lost afterwards, so findings it would have produced
    // were not. The coverage counts cannot express this — they are
    // defined by what the parser achieved, and the parser succeeded —
    // but confidence exists precisely to say how far the report can be
    // trusted, and a report that read nothing from a statement must not
    // claim a full reading of it.
    if !lost_analysis.is_empty() {
        let sql_total = report.summary.statements_analyzed + report.summary.statements_skipped;
        analysis_confidence = if sql_total > 0 && lost_analysis.len() >= sql_total {
            analyzer::ConfidenceLevel::Low
        } else {
            match analysis_confidence {
                analyzer::ConfidenceLevel::High => analyzer::ConfidenceLevel::Medium,
                other => other,
            }
        };
    }

    report.summary.analysis_confidence = analysis_confidence;

    if !reasoning.provides_analysis() {
        let rules_limited = corpus
            .iter()
            .filter(|rule| rule.triggers.reads_reasoning())
            .count();
        if rules_limited > 0 {
            report.summary.analysis_depth = Some(analyzer::AnalysisDepth {
                rules_total: corpus.len(),
                rules_limited,
            });
        }
    }

    // Populate skipped_details for transparency.
    // Also surface skipped statements as explicit analysis limitations, so users can see
    // the full set of statements we could not analyze (not only inner-construct limitations).
    {
        // Helper: accumulate limitations per statement (merge if same line+preview).
        let mut push_analysis_limitation =
            |line_number: usize, statement_preview: String, limitation: String| {
                if let Some(existing) = report.analysis_limitations.iter_mut().find(|x| {
                    x.line_number == line_number && x.statement_preview == statement_preview
                }) {
                    existing.limitations.push(limitation);
                    existing.limitations.sort();
                    existing.limitations.dedup();
                } else {
                    report
                        .analysis_limitations
                        .push(analyzer::AnalysisLimitation {
                            line_number,
                            statement_preview,
                            limitations: vec![limitation],
                        });
                }
            };

        // Statements that parsed but whose analysis was lost afterwards.
        // These are deliberately absent from `skipped_details` and from
        // `statements_skipped`: both are parse-defined, and these parsed.
        // They surface here — the channel for "what we could not fully
        // analyze" — so the confidence drop above is explainable.
        for stmt in &body_flat {
            let stmt_span = stmt.span();
            if !lost_analysis.contains(&stmt_span.start) {
                continue;
            }
            if stmt_span.start as usize >= src.len() {
                continue;
            }
            let line_number = line_index.get_line_number(stmt_span);
            let statement_prefix = quoted.prefix(stmt_span, 60);
            report.incomplete.push(analyzer::IncompleteStatement {
                line_number,
                statement_prefix: statement_prefix.clone(),
                extent: analyzer::IncompleteExtent::NotAnalyzed,
            });
            push_analysis_limitation(
                line_number,
                statement_prefix,
                "analysis_gave_up:statement:parsed:reason=not_analyzable".to_string(),
            );
        }

        // Skipped-statement detection derives from the same `unparsed_spans`
        // that produces the summary's `statements_skipped`, over the
        // same flattened statement set (`body_flat`) — so `skipped_details` and
        // `summary.statements_skipped` agree by construction. A piece is
        // "skipped" only when it is genuine parse-coverage loss
        // (`CoverageClass::Skipped` = OpaqueContent / Error / ClauseFragment,
        // or a compound statement's header that did not parse).
        // Recognized statements with no applicable rule (transaction control,
        // DESCRIBE, SET, …) lower to a real plan and are analyzed-with-zero-
        // findings, not skipped — they must not surface here or trip strict mode.
        {
            // With each statement a block keeps as written, and the
            // statements that do not parse of the strings the script runs
            // as SQL, each at its place in the string.
            let kept = body_flat
                .iter()
                .filter(|stmt| {
                    kept_as_written(stmt) && coverage_class(stmt) != CoverageClass::Skipped
                })
                .map(|stmt| stmt.span());
            let skipped_spans = unread
                .iter()
                .copied()
                .chain(kept)
                .chain(dynamic_bodies.unparsed.iter().copied());
            let sqlcmd_lines = unread_sqlcmd_lines(&body_flat);
            for stmt_span in skipped_spans {
                // Defensive: skip statements with invalid spans
                if stmt_span.start as usize >= src.len() {
                    continue;
                }

                // O(log n) line lookup via the index built once at function entry
                // (line 698), instead of an O(offset) newline scan per skipped
                // statement — keeps the skip path linear in statement count.
                let line_number = line_index.get_line_number(stmt_span);

                // A sqlcmd command parsed: what it runs is what was not read.
                if let Some(runs) = sqlcmd_lines.get(&stmt_span.start) {
                    let statement_prefix = quoted.prefix(stmt_span, 60);
                    push_analysis_limitation(
                        line_number,
                        statement_prefix.clone(),
                        format!(
                            "analysis_gave_up:statement:skipped:reason=sqlcmd_command:runs={}:findings_extracted=false",
                            runs.as_snake_case()
                        ),
                    );
                    report.skipped_details.push(analyzer::SkippedStatement {
                        reason: analyzer::SkipReason::SqlcmdCommand(*runs),
                        statement_prefix,
                        line_number,
                        impact_category: None,
                    });
                    continue;
                }

                // `CoverageClass::Skipped` is exactly the unparsed-construct
                // bucket (OpaqueContent / Error / ClauseFragment).
                let statement_prefix = quoted.prefix(stmt_span, 60);
                let (skipped, limitation) =
                    unparsed_construct(line_number, statement_prefix.clone());
                push_analysis_limitation(line_number, statement_prefix, limitation);
                report.skipped_details.push(skipped);
            }
        }
        // Each template branch the render did not take on a choice resting
        // on a value the run does not know, at its line.
        for branch in &render.undecided_branches {
            let statement_prefix = format!("{{% if {} %}}", branch.condition);
            push_analysis_limitation(
                branch.line,
                statement_prefix.clone(),
                "analysis_gave_up:statement:skipped:reason=template_branch:findings_extracted=false"
                    .to_string(),
            );
            report.skipped_details.push(analyzer::SkippedStatement {
                reason: analyzer::SkipReason::TemplateBranch {
                    condition: branch.condition.clone(),
                },
                statement_prefix,
                line_number: branch.line,
                impact_category: None,
            });
        }
        // Each statement a Jinja comment holds outside a dbt project, at its
        // line, by its first word.
        for (line, word) in commented_statements(render, &policy_config.dialect) {
            let statement_prefix = format!("{word} … in a Jinja comment");
            push_analysis_limitation(
                line,
                statement_prefix.clone(),
                "analysis_gave_up:statement:skipped:reason=jinja_comment:findings_extracted=false"
                    .to_string(),
            );
            report.skipped_details.push(analyzer::SkippedStatement {
                reason: analyzer::SkipReason::JinjaComment,
                statement_prefix,
                line_number: line,
                impact_category: None,
            });
        }
        // Each hook or grant whose text the render does not know, where it
        // is placed.
        for at in render.unread_hooks() {
            let statement_prefix = "dbt hook or grant".to_string();
            push_analysis_limitation(
                at.line,
                statement_prefix.clone(),
                "analysis_gave_up:statement:skipped:reason=hook_not_read:findings_extracted=false"
                    .to_string(),
            );
            report.skipped_details.push(analyzer::SkippedStatement {
                reason: analyzer::SkipReason::HookNotRead,
                statement_prefix,
                line_number: at.line,
                impact_category: None,
            });
        }
        // A hook's statements not read whole, at its `config(` call.
        for hook in &hooks {
            report.skipped_details.extend(hook.skipped.iter().cloned());
            report.incomplete.extend(hook.incomplete.iter().cloned());
            for limited in &hook.limited {
                for limitation in &limited.limitations {
                    push_analysis_limitation(
                        limited.line_number,
                        limited.statement_preview.clone(),
                        limitation.clone(),
                    );
                }
            }
        }
    }

    // The v1 fact-based engine exposes its explanation surface via
    // `Finding.explanation` (populated by `evaluate_rules` when
    // explain-mode is on).
    let trace_mode = policy_config.trace_mode;

    // Set trace_mode flag
    report.trace_mode = Some(trace_mode);

    // Derive all metrics from ledger (never stored, always computed).
    let derived = metrics.derive_metrics();

    // Apply derived metrics to summary. Keep the name SETS (not just the
    // counts) so the dynamic-SQL literal-body pass can union the tables read /
    // written inside executed literal bodies, then recompute the counts.
    report.subjects = derived.subjects;
    report.summary.tables_read_names = derived.tables_read;
    report.summary.tables_read = report.summary.tables_read_names.len();
    report.summary.tables_written_names = derived.tables_written;
    report.summary.tables_written = report.summary.tables_written_names.len();
    report.summary.cross_schema = derived.cross_schema;
    report.summary.cross_database = derived.cross_database;
    report.summary.databases_accessed = derived.databases_accessed.into_iter().collect();

    report.summary.ddl_operations = derived.ddl_operations;
    report.summary.security_operations = derived.security_operations;
    report.summary.control_operations = derived.control_operations;

    // Set role context in summary\n    report.summary.assumed_role = report.assumed_role.clone();\n\n    // Deduplicate identical findings
    // Recurse into static dynamic-SQL literal bodies: parse each and run the
    // full rule corpus on the inner statements, mapping findings back to the
    // literal's position in source. Appended before dedup/sort so inner
    // findings are ordered and de-duplicated alongside the rest.
    // A body's previews are quoted from the body's analysis.
    // What a statement runs goes under it.
    for (runner, ran) in std::mem::take(&mut body_outcome.subjects) {
        if let Some(subject) = report.subjects.iter_mut().find(|s| s.span == runner) {
            subject.runs.push(ran);
        }
    }
    // A body's finding comes with its rendered line and column, and its
    // statement's line, in the analyzed text; it is placed in the file the
    // user wrote as any other is. With no file it names no location.
    for (runner, finding) in &mut body_outcome.findings {
        let analyzer::RuleMatch::Analysis(finding) = finding;
        if let Some(line) = finding.statement_line_number {
            finding.statement_line_number = line_index
                .offset_at(src, line, 1)
                .map(|offset| placing.written(offset).1.line);
        }
        // The body's own statements are no subjects of this report: its
        // finding is on the statement that runs it.
        let runs_at = report.subjects.iter().position(|s| s.span == *runner);
        for evidence in &mut finding.evidence {
            evidence.set_subject(runs_at);
            let analyzer::RiskEvidence::RuleMatch {
                rendered_line_number: Some(line),
                rendered_column_number: Some(column),
                ..
            } = evidence
            else {
                continue;
            };
            let Some(offset) = line_index.offset_at(src, *line, *column) else {
                continue;
            };
            placing.place(evidence, offset);
            if let analyzer::RiskEvidence::RuleMatch { location, .. } = evidence {
                if source_file.is_none() {
                    *location = None;
                }
            }
        }
    }
    // A body's finding is raised on the statement that runs the body and on
    // the innermost statement holding the position it is reported at (the
    // string's, where a statement before assigns it). Merged by the body's
    // own analysis, it is one place of this report.
    let statements: Vec<lexer::token::Span> = body_flat.iter().map(|s| s.span()).collect();
    for (runs, finding) in &mut body_outcome.findings {
        let mut raised_on = vec![*runs];
        raised_on.extend(
            reported_position(finding)
                .and_then(|(line, column)| line_index.offset_at(src, line, column))
                .and_then(|offset| innermost_holding(&statements, offset))
                .filter(|holding| holding != runs),
        );
        let analyzer::RuleMatch::Analysis(found) = finding;
        found.statements = Some(analyzed_text.statements(&raised_on));
        found.merged.clear();
        if let Some(kept) = kept.as_mut() {
            kept.occurrences.push((
                raised_on.into_iter().map(RaisedOn::Statement).collect(),
                finding.clone(),
            ));
        }
    }
    report.findings.extend(
        body_outcome
            .findings
            .into_iter()
            .map(|(_, finding)| finding),
    );
    // Merge the tables read/written inside executed literal bodies into the
    // summary (set semantics dedupe against the top-level reads), then
    // recompute the counts — so `Tables Read` reflects SQL run via dynamic SQL.
    if !body_outcome.tables_read.is_empty() || !body_outcome.tables_written.is_empty() {
        report
            .summary
            .tables_read_names
            .extend(body_outcome.tables_read);
        report
            .summary
            .tables_written_names
            .extend(body_outcome.tables_written);
        report.summary.tables_read = report.summary.tables_read_names.len();
        report.summary.tables_written = report.summary.tables_written_names.len();
    }
    // A hook's finding is raised on the hook, which no statement of the
    // model's text is. The hook's statements are the report's too, after
    // the model's: each finding names the one it is on, which a policy's
    // exception scoped to objects reads.
    for (index, mut hook) in hooks.into_iter().enumerate() {
        let first = report.subjects.len();
        for finding in &mut hook.findings {
            let analyzer::RuleMatch::Analysis(finding) = finding;
            for evidence in &mut finding.evidence {
                let at = evidence.subject_index().map(|at| first + at);
                evidence.set_subject(at);
            }
        }
        report.subjects.append(&mut hook.subjects);
        if let Some(kept) = kept.as_mut() {
            kept.occurrences.extend(
                hook.findings
                    .iter()
                    .map(|finding| (vec![RaisedOn::Hook(index)], finding.clone())),
            );
        }
        report.findings.extend(hook.findings);
    }

    let per_statement_rules: std::collections::HashSet<String> = corpus
        .iter()
        .filter(|r| r.per_statement)
        .map(|r| r.id.clone())
        .collect();
    fold_findings(&mut report, &per_statement_rules);
    if let Some(kept) = kept.as_mut() {
        kept.per_statement_rules = per_statement_rules;
    }

    // Context-level entries are listed apart from findings; recount.
    report.separate_context();

    // Populate catalog_info for trust assessment: the tables each statement
    // reads, writes or targets by DDL, in the order the script names them;
    // a table a statement creates comes after what that statement names.
    let mut catalog_subjects: Vec<&analyzer::CatalogSubject> = metrics
        .entries
        .values()
        .flat_map(|e| e.catalog_subjects.iter())
        .collect();
    catalog_subjects.sort_by_key(|subject| subject.script_order());
    report.catalog_info = build_catalog_info(
        catalog_index,
        catalog_path,
        &catalog_subjects,
        &script_fold,
        &relations.relations,
    );

    // Validate invariants in debug builds
    #[cfg(debug_assertions)]
    {
        if let Err(errors) = report.validate() {
            eprintln!("⚠️  Risk report validation failed:");
            for error in &errors {
                eprintln!("  - {}", error);
            }
            eprintln!("⚠️  Report may be incorrect - please file a bug report");
        }
    }

    // Each trace explanation's preview, quoted as every preview is.
    for explanation in &mut report.statement_explanations {
        if let Some(sp) = explanation.source_span {
            explanation.statement_preview = quoted.statement_preview(sp);
        }
    }

    Ok((
        report,
        kept.map(|kept| (statement_facts.unwrap_or_default(), kept)),
        QuotedText {
            masked_runs,
            comments,
            secret_parameters,
        },
    ))
}

/// What the analysis of a hook of a model gives the model's report, each
/// placed at the `config(` call that gives the hook: its findings,
/// occurrence by occurrence, and its statements not read whole.
struct HookAnalysis {
    /// Each evidence names its statement by its place in `subjects`.
    findings: Vec<analyzer::RuleMatch>,
    /// What its statements act on, in order.
    subjects: Vec<analyzer::StatementSubject>,
    /// Its statements that did not parse.
    skipped: Vec<analyzer::SkippedStatement>,
    /// Its statements that parsed and were read in part or not analyzed.
    incomplete: Vec<analyzer::IncompleteStatement>,
    /// Its statements read with a limitation of the analysis.
    limited: Vec<analyzer::AnalysisLimitation>,
    /// Its statements not read whole, and each holding one
    /// ([`analyzer::AnalysisReport::unread_statements`]).
    unread: Vec<analyzer::StatementAt>,
}

/// Each statement the Jinja comments `render` keeps hold, read in `dialect`:
/// the template line it starts on and its first word, in line order. Such a
/// statement is one a client that reads the template as SQL, `{#` and `#}`
/// as text, runs from inside a comment: it starts inside one, where a
/// client starts a statement, at the text's start or after a `;`.
fn commented_statements(
    render: &template::RenderArtifacts,
    dialect: &Option<dialect::DialectRef>,
) -> Vec<(usize, String)> {
    let reading = dialect.clone().unwrap_or_else(dialect::snowflake);
    let Some(kept) = unread_jinja_comments(render, reading.as_ref()) else {
        return Vec::new();
    };
    let template = kept.template.as_str();
    let _jinja = crate::ir::normalize::read_jinja_as(lexer::JinjaDelimiters::Text);
    let Ok(script) = parse_with_optional_dialect(template, dialect, &[]) else {
        return Vec::new();
    };
    let tokens = crate::ir::normalize::tokenize_in_force(template, reading.as_ref()).tokens;
    let semicolon = lexer::TokenKind::Punctuation(lexer::Punctuation::Semi);
    let mut out = Vec::new();
    for stmt in &script.stmts {
        let statement = match coverage_class(stmt) {
            CoverageClass::Analyzed | CoverageClass::Partial => true,
            CoverageClass::Skipped | CoverageClass::Jinja | CoverageClass::Excluded => false,
        };
        let at = stmt.span().start;
        let inside = kept
            .comments
            .iter()
            .any(|span| span.start < at && at < span.end);
        if !statement || !inside {
            continue;
        }
        let starts_one = tokens
            .iter()
            .take_while(|token| token.span.end <= at)
            .last()
            .is_none_or(|before| before.kind == semicolon);
        if !starts_one {
            continue;
        }
        let at = at as usize;
        let line = template.get(..at).unwrap_or_default().matches('\n').count() + 1;
        let word = template
            .get(at..)
            .and_then(|text| text.split_whitespace().next())
            .unwrap_or_default()
            .to_uppercase();
        out.push((line, word));
    }
    out
}

/// The Jinja comments whose statements the analysis does not read: those
/// the render removed from a template outside a dbt project, or, where the
/// analysis reads a template as written, each `{# … #}` the lexer reads in
/// its text.
fn unread_jinja_comments<'r>(
    render: &'r template::RenderArtifacts,
    reading: &dyn dialect::Dialect,
) -> Option<Cow<'r, template::JinjaComments>> {
    if let Some(kept) = &render.jinja_comments {
        return Some(Cow::Borrowed(kept));
    }
    let as_written = match render.jinja_delimiters {
        lexer::JinjaDelimiters::Blocks => render.render_failed(),
        lexer::JinjaDelimiters::Text => false,
    };
    if !as_written {
        return None;
    }
    let comments = lexer::tokenize_with_jinja(&render.sql, reading, lexer::JinjaDelimiters::Blocks)
        .jinja_comments;
    (!comments.is_empty()).then(|| {
        Cow::Owned(template::JinjaComments {
            template: render.sql.clone(),
            comments,
        })
    })
}

/// `hook`, of the model `render` renders, analysed as a script of its own,
/// with the values the run withholds ([`HookAnalysis`]). A hook that does
/// not parse is one statement skipped.
#[allow(clippy::too_many_arguments)] // the model's analysis inputs, passed on
fn hook_analysis(
    hook: template::artifacts::ConfigHook<'_>,
    render: &template::RenderArtifacts,
    policy_config: &analyzer::AnalysisConfig,
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    source_file: Option<&str>,
    model_catalog: Option<&ir::model_catalog::ModelCatalog>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<HookAnalysis, analyzer::RiskError> {
    let at = hook.at;
    let mut text = template::RenderArtifacts {
        sql: hook.sql.to_string(),
        withheld: render.withheld.clone(),
        ..template::RenderArtifacts::default()
    };
    text.attach_placeholder_spans(hook.placeholders);
    let _jinja = crate::ir::normalize::read_jinja_as(text.jinja_delimiters);
    let Ok(script) = parse_with_optional_dialect(&text.sql, &policy_config.dialect, &[]) else {
        let dialect = policy_config
            .dialect
            .clone()
            .unwrap_or_else(dialect::snowflake);
        return Ok(HookAnalysis::unparsed(&text, at, dialect.as_ref()));
    };
    let (report, kept, _) = analyze_with_run_bodies(
        &text,
        &script,
        None,
        policy_config,
        catalog_index,
        catalog_path,
        source_file,
        model_catalog,
        None,
        reasoning,
        true,
        None,
    )?;
    let findings = kept
        .map(|(_, kept)| {
            kept.occurrences
                .into_iter()
                .map(|(_, finding)| placed_at_hook(finding, at, source_file))
                .collect()
        })
        .unwrap_or_default();
    Ok(HookAnalysis {
        findings,
        subjects: report.subjects,
        unread: report.unread_statements,
        skipped: report
            .skipped_details
            .into_iter()
            .map(|skipped| analyzer::SkippedStatement {
                line_number: at.line,
                ..skipped
            })
            .collect(),
        incomplete: report
            .incomplete
            .into_iter()
            .map(|incomplete| analyzer::IncompleteStatement {
                line_number: at.line,
                ..incomplete
            })
            .collect(),
        limited: report
            .analysis_limitations
            .into_iter()
            .map(|limited| analyzer::AnalysisLimitation {
                line_number: at.line,
                ..limited
            })
            .collect(),
    })
}

impl HookAnalysis {
    /// A hook whose text, `text`'s, does not parse in `dialect`: one
    /// statement skipped at `at`, quoted as a report quotes the text.
    fn unparsed(
        text: &template::RenderArtifacts,
        at: analyzer::TextPosition,
        dialect: &dyn dialect::Dialect,
    ) -> Self {
        let secrets = text_secrets(None, &text.sql, dialect, None, &text.withheld);
        let quoted = secrets.quote(&text.sql);
        let masked = secrets.masked_runs();
        let comments = lexer::comment_spans(
            &crate::ir::normalize::tokenize_in_force(&text.sql, dialect).tokens,
        );
        let statement_prefix = QuotedSource {
            text: &quoted,
            comments: &comments,
            masked: &masked,
        }
        .prefix(
            lexer::token::Span {
                start: 0,
                end: text.sql.len() as u32,
            },
            60,
        );
        let (skipped, limitation) = unparsed_construct(at.line, statement_prefix.clone());
        HookAnalysis {
            findings: Vec::new(),
            subjects: Vec::new(),
            unread: vec![analyzer::StatementAt::new(
                std::sync::Arc::from(text.sql.as_str()),
                0,
                text.sql.len() as u32,
            )],
            skipped: vec![skipped],
            incomplete: Vec::new(),
            limited: vec![analyzer::AnalysisLimitation {
                line_number: at.line,
                statement_preview: statement_prefix,
                limitations: vec![limitation],
            }],
        }
    }
}

/// A statement that does not parse, at `line_number`, quoted as
/// `statement_prefix`: its skip record, and the limitation that reports it.
/// Findings are not counted per statement: the limitation says `false`.
fn unparsed_construct(
    line_number: usize,
    statement_prefix: String,
) -> (analyzer::SkippedStatement, String) {
    let impact_category = analyzer::SkippedStatement::guess_impact_category(&statement_prefix);
    let mut limitation = format!(
        "analysis_gave_up:statement:skipped:reason=unparsed_construct:impact={}:findings_extracted=false",
        impact_category
    );
    limitation.retain(|c| c != '\n' && c != '\r');
    (
        analyzer::SkippedStatement {
            reason: analyzer::SkipReason::UnparsedConstruct,
            line_number,
            statement_prefix,
            impact_category: Some(impact_category),
        },
        limitation,
    )
}

/// `finding`, of a hook's statement, placed at `at`, where the hook is
/// placed in the file `source_file`: no line of the rendered text holds
/// it. Its evidence still names its statement among the hook's.
fn placed_at_hook(
    mut finding: analyzer::RuleMatch,
    at: analyzer::TextPosition,
    source_file: Option<&str>,
) -> analyzer::RuleMatch {
    let analyzer::RuleMatch::Analysis(analysis) = &mut finding;
    analysis.statement_line_number = Some(at.line);
    for evidence in &mut analysis.evidence {
        match evidence {
            analyzer::RiskEvidence::RuleMatch {
                line_number,
                column_number,
                rendered_line_number,
                rendered_column_number,
                template_line_number,
                is_generated,
                macro_name,
                location,
                position,
                ..
            } => {
                *line_number = Some(at.line);
                *column_number = Some(at.column);
                *rendered_line_number = None;
                *rendered_column_number = None;
                *template_line_number = Some(at.line);
                *is_generated = Some(false);
                *macro_name = None;
                *location = Some(format!(
                    "{}:{}:{}",
                    source_file.unwrap_or_default(),
                    at.line,
                    at.column
                ));
                *position = Some(at);
            }
            analyzer::RiskEvidence::TableReference { .. }
            | analyzer::RiskEvidence::PredicateInfo { .. } => {}
        }
    }
    finding
}

/// What a report masks of the analysed text and the comments no preview
/// quotes.
struct QuotedText {
    /// What the report masks, each run printed as one mask.
    masked_runs: Vec<lexer::token::Span>,
    comments: Vec<lexer::token::Span>,
    /// The parameters of the routines the text creates that take a secret
    /// ([`ScriptContextFold::secret_parameters`]).
    secret_parameters: Vec<(lexer::token::Span, IdentKey)>,
}

/// The comments a report's previews leave out, in source order, none
/// overlapping another: `script`'s, which the parser read, and `run`'s, those
/// of the SQL text the script runs.
fn quoted_comments(
    script: &[lexer::token::Span],
    run: &[lexer::token::Span],
) -> Vec<lexer::token::Span> {
    let mut all: Vec<lexer::token::Span> = script.iter().chain(run).copied().collect();
    all.sort_unstable_by_key(|span| (span.start, span.end));
    let mut out: Vec<lexer::token::Span> = Vec::with_capacity(all.len());
    for span in all {
        match out.last_mut() {
            Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
            Some(_) | None => out.push(span),
        }
    }
    out
}

/// The rendered line and column a finding is reported at: its first
/// evidence that has both.
fn reported_position(finding: &analyzer::RuleMatch) -> Option<(usize, usize)> {
    let analyzer::RuleMatch::Analysis(finding) = finding;
    finding.evidence.iter().find_map(|evidence| match evidence {
        analyzer::RiskEvidence::RuleMatch {
            rendered_line_number: Some(line),
            rendered_column_number: Some(column),
            ..
        } => Some((*line, *column)),
        analyzer::RiskEvidence::RuleMatch { .. }
        | analyzer::RiskEvidence::TableReference { .. }
        | analyzer::RiskEvidence::PredicateInfo { .. } => None,
    })
}

/// The span of the innermost of `statements` holding byte `offset`.
fn innermost_holding(
    statements: &[lexer::token::Span],
    offset: usize,
) -> Option<lexer::token::Span> {
    innermost_holding_at(statements, offset).map(|at| statements[at])
}

/// The place in `statements` of the narrowest span holding `offset`.
fn innermost_holding_at(statements: &[lexer::token::Span], offset: usize) -> Option<usize> {
    statements
        .iter()
        .enumerate()
        .filter(|(_, span)| (span.start as usize) <= offset && offset < span.end as usize)
        .min_by_key(|(_, span)| span.end - span.start)
        .map(|(at, _)| at)
}

/// One statement's facts as analysis derives them.
#[derive(Debug, Clone)]
pub struct StatementFactsAt {
    /// The span of the statement the facts were derived from.
    pub statement: lexer::token::Span,
    /// The facts, with the script context in force at the statement, as
    /// its rules were evaluated on them.
    pub facts: facts::StatementFacts,
    /// The database a bare name resolves under at the statement.
    pub database: Option<facts::IdentName>,
    /// The schema a bare name resolves under at the statement.
    pub schema: Option<facts::IdentName>,
}

/// An analysis of one script, with what comparing it with another reads:
/// the text analysed, the facts of each statement, and its findings
/// occurrence by occurrence, each with the statement it was raised on.
#[derive(Debug, Clone)]
pub struct ScriptAnalysis {
    /// The report, as the same analysis without a comparison gives it.
    pub report: analyzer::AnalysisReport,
    /// The text analysed, after the substitution pre-passes: every span of
    /// `statement_facts` indexes it.
    pub render: template::RenderArtifacts,
    /// Each statement's facts, in the order its rules were evaluated on
    /// them; none where the corpus holds no rule. A statement read by more
    /// than one fact family has the facts of each.
    pub statement_facts: Vec<StatementFactsAt>,
    /// `render`'s text as a report prints it whole: each run of what the
    /// report masks printed as one mask whatever its length, every line
    /// kept. Its offsets are not `render`'s: quote a span of `render`'s
    /// text through [`Self::finding_preview`].
    pub masked_sql: String,
    /// The comments the lexer read in `render`'s text and in the SQL text
    /// it runs, which no preview quotes.
    comment_spans: Vec<lexer::token::Span>,
    /// What the report masks of `render`'s text, each run printed as one
    /// mask.
    masked_runs: Vec<lexer::token::Span>,
    kept: KeptFindings,
}

impl ScriptAnalysis {
    /// Place `evidence` at byte `offset` of `render`'s text as the report
    /// places a finding there: its line and column, the template line and
    /// the macro that wrote it where a template was rendered, and its place
    /// in `source_file`, the file the user wrote.
    pub fn place_evidence(
        &self,
        evidence: &mut analyzer::RiskEvidence,
        offset: usize,
        source_file: &str,
    ) {
        let lines = analyzer::LineIndex::new(&self.render.sql);
        Placing {
            text: &self.render.sql,
            lines: &lines,
            source_map: self.render.source_map.as_ref(),
            source_file: Some(source_file),
        }
        .place(evidence, offset);
    }

    /// The line of the file the user wrote (the template, else the text)
    /// that byte `offset` of `render`'s text is placed at.
    pub fn written_line(&self, offset: usize) -> usize {
        let lines = analyzer::LineIndex::new(&self.render.sql);
        Placing {
            text: &self.render.sql,
            lines: &lines,
            source_map: self.render.source_map.as_ref(),
            source_file: None,
        }
        .written(offset)
        .1
        .line
    }

    /// A finding's preview of the statement at `span` of `render`'s text,
    /// quoted as the report quotes it: masked, its comments left out.
    pub fn finding_preview(&self, span: lexer::token::Span) -> Option<String> {
        QuotedSource {
            text: &self.render.sql,
            comments: &self.comment_spans,
            masked: &self.masked_runs,
        }
        .finding_preview(span)
    }

    /// The text at `span` of `render`'s text with each run of what the
    /// report masks of it printed as one mask, as its previews print it;
    /// every other character as written.
    pub fn masked_text(&self, span: lexer::token::Span) -> String {
        facts::secrets::masked_fixed(
            &self.render.sql,
            span.start as usize,
            span.end as usize,
            &self.masked_runs,
        )
        .into_owned()
    }
}

/// What a finding of a [`ScriptAnalysis`] was raised on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RaisedOn {
    /// The statement at this span of the analysed text.
    Statement(lexer::token::Span),
    /// The hook at this place of the model's
    /// [`template::RenderArtifacts::config_hooks`], which no span of the
    /// analysed text holds.
    Hook(usize),
}

/// The findings of an analysis before they are folded into its report, each
/// with what it was raised on, and the rules reported once per occurrence.
#[derive(Debug, Clone, Default)]
struct KeptFindings {
    occurrences: Vec<(Vec<RaisedOn>, analyzer::RuleMatch)>,
    per_statement_rules: std::collections::HashSet<String>,
}

/// What an analysis kept for a comparison: each statement's facts and the
/// findings before they are folded into the report.
type KeptAnalysis = (Vec<StatementFactsAt>, KeptFindings);

/// What the facts sink keeps for a comparison: each statement's facts as
/// recorded, and each rule finding with the statement it was raised on.
type KeptStatements = (
    Vec<StatementFactsAt>,
    Vec<(lexer::token::Span, rules::Finding)>,
);

impl ScriptAnalysis {
    /// The report's findings and context raised on `raised_on`, folded as
    /// the report folds them. A rule finding is raised on the statement
    /// whose facts raised it; a finding of SQL a statement runs from a
    /// string, on that statement and on the innermost statement holding the
    /// string; a finding of a model's hook, on the hook.
    pub fn findings_of(
        &self,
        raised_on: &std::collections::HashSet<RaisedOn>,
    ) -> Vec<analyzer::RuleMatch> {
        let mut report = analyzer::AnalysisReport::new();
        report.findings = self
            .kept
            .occurrences
            .iter()
            .filter(|(on, _)| on.iter().any(|on| raised_on.contains(on)))
            .map(|(_, finding)| finding.clone())
            .collect();
        fold_findings(&mut report, &self.kept.per_statement_rules);
        report.findings
    }
}

/// Fold per-occurrence findings as a report lists them: one finding per
/// rule, each occurrence of a per-statement rule on its own, in report
/// order.
fn fold_findings(
    report: &mut analyzer::AnalysisReport,
    per_statement_rules: &std::collections::HashSet<String>,
) {
    report.deduplicate_with_per_statement_rules(per_statement_rules);
    report.findings.sort_by(finding_order);
}

/// The function catalogs of a script read under `fold`, in `dialect`,
/// over the dialect's catalog `catalogs` holds.
fn script_functions(
    fold: &ScriptContextFold,
    dialect: &dyn dialect::Dialect,
    catalogs: &ir::DialectCatalogs,
) -> ir::ScriptFunctions {
    ir::ScriptFunctions::from_catalogs(
        catalogs,
        ir::CatalogDialect::from_dialect_name(dialect.name()),
        fold,
    )
}

/// A script as analysis has read it before its statements' facts are
/// derived.
struct ScriptRead<'a> {
    script: &'a ast::AstScript,
    render: &'a template::RenderArtifacts,
    /// Its fold, under the session the run starts in.
    fold: &'a ScriptContextFold,
    /// The dialect it was parsed in.
    dialect: &'a dyn dialect::Dialect,
    functions: &'a ir::ScriptFunctions,
    /// The relations its statements make.
    relations: &'a ReadRelations,
    catalog: Option<&'a crate::catalog::CatalogIndex>,
    model_catalog: Option<&'a ir::model_catalog::ModelCatalog>,
    /// Its last statement and what reads it as the query evaluator lowers
    /// it.
    last: Option<&'a dyn ReadsLastStatement>,
}

/// Derive the facts of every statement of `read.script` with every family,
/// hand each statement's record to `sink` and evaluate `corpus` on it: the
/// findings, each with the statement it was raised on
/// ([`evaluate_statements`]). `trace` collects the rule
/// explanations; `secrets` takes each secret a statement's walk finds, and
/// `references` each variable it finds written where a secret's value goes.
#[allow(clippy::too_many_arguments)] // the reading, and what it hands each statement's walk
fn evaluate_script_families(
    read: ScriptRead<'_>,
    corpus: &[rules::Rule],
    reasoning: &dyn facts::reasoning::Reasoning,
    script_reasoning: &mut dyn facts::reasoning::ScriptReasoning,
    sink: &mut StatementFactsSink<'_>,
    trace: Option<&mut Vec<analyzer::StatementExplanation>>,
    secrets: &std::rc::Rc<facts::secrets::Secrets>,
    references: &mut Vec<lexer::token::Span>,
) -> Vec<(lexer::token::Span, rules::Finding)> {
    let ScriptRead {
        script,
        render,
        fold,
        dialect,
        functions,
        relations,
        catalog,
        model_catalog,
        last,
    } = read;
    let src = render.sql.as_str();
    let query = QueryReading {
        sql: src,
        placeholders: &render.placeholder_spans,
        holes: render.holes(),
        fold,
        functions,
        meaning: dialect.syntax_meaning(),
        catalog,
        relations,
        model_catalog,
        reasoning,
        output_columns: sink.compares(),
        last,
    };
    let ddl = DdlReading::new(
        script,
        src,
        &render.placeholder_spans,
        fold,
        functions,
        reasoning,
        &query,
        script_reasoning,
    );
    let mut tree = Vec::new();
    for stmt in &script.stmts {
        flatten_statement_tree(stmt, None, &mut tree);
    }
    let around = ctes_around(&tree);
    let flat: Vec<&ast::AstStmt> = tree.iter().map(|&(stmt, _)| stmt).collect();
    evaluate_raised(
        &flat,
        fold,
        secrets,
        corpus,
        Some(sink),
        trace,
        |position, stmt, mut sink, readings| {
            ddl_statement_facts(
                stmt,
                &ddl,
                &*script_reasoning,
                sink.as_deref_mut(),
                &mut readings.families,
                None,
            );
            name_listed_objects(stmt, src, &mut readings.families);
            place_ddl_targets(src, fold, stmt.span().start, &mut readings.families);
            // A write a CTE holds reads the CTEs around it.
            let in_scope = around
                .get(position)
                .and_then(Option::as_ref)
                .and_then(|around| with_ctes_around(stmt, around));
            if in_scope.is_some() {
                // What reading the relations lowered is the write alone.
                drop(query.relations.take_lowered(stmt.span()));
            }
            let mut found = facts::secrets::Found::default();
            readings.query = query_facts(
                position,
                in_scope.as_ref().unwrap_or(stmt),
                &query,
                &mut *script_reasoning,
                sink,
                Some((dialect, &mut found)),
            );
            // A variable written where a secret's value goes holds it.
            readings.secrets = found.secrets;
            for reference in found.references {
                readings
                    .secrets
                    .extend(fold.literals_held_at(src, dialect, reference));
                references.push(reference);
            }
            // A string stored where the run runs it is SQL text: its
            // statements' secrets.
            for stored in found.run_texts {
                readings.secrets.extend(
                    statements_literal_masked(stored, src, dialect, &render.withheld)
                        .unwrap_or_default(),
                );
            }
        },
    )
}

/// Map a built-in rule corpus load failure to the `RiskError` surface
/// used by every public `analyze_risk*` entry point. Strictly an
/// invariant-violation arm — the YAML is `include_str!`d at compile
/// time, so this path only fires on a malformed build artifact —
/// surfaced as a typed error rather than a panic so customers / IDEs
/// see a structured diagnostic instead of a stack trace.
fn builtin_load_failure_to_risk_error(err: rules::LoadError) -> analyzer::RiskError {
    analyzer::RiskError::AnalysisError(format!(
        "built-in rule corpus failed to load (build artifact bug): {}",
        err
    ))
}

/// Like [`builtin_load_failure_to_risk_error`] but for the
/// `analyze_*_facts` entry points which return `error::ParseError`
/// rather than `RiskError`. Uses [`error::ParseErrorKind::Internal`]
/// — semantically "internal parser error" but the slot fits the
/// invariant-violation contract (build-time programming error).
#[doc(hidden)]
pub fn builtin_load_failure_to_parse_error(err: rules::LoadError) -> error::ParseError {
    error::ParseError::new(
        lexer::Span::default(),
        error::ParseErrorKind::Internal {
            message: format!(
                "built-in rule corpus failed to load (build artifact bug): {}",
                err
            ),
        },
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Jinja Rendering Helper for Risk Analysis
// ─────────────────────────────────────────────────────────────────────────────

/// Render `src` when it is a template; plain SQL passes through
/// untouched. Unrendered, `{{ ref('customers') }}` is literal text and
/// macros like `{{ config(...) }}` are invisible to analysis.
///
/// If `file_path` is provided, the template's project is discovered from
/// that file's directory; otherwise from the current directory.
pub(crate) fn prepare_sql_for_analysis_with_context(
    src: &str,
    file_path: Option<&std::path::Path>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<template::RenderArtifacts, analyzer::RiskError> {
    // Fast string heuristic before provisioning — plain SQL must not pay
    // for project discovery or macro loading.
    if !template::has_jinja_syntax(src) {
        return Ok(template::RenderArtifacts::raw(src.to_string()));
    }
    Ok(reasoning.render_template(src, file_path))
}

/// Each object `stmt` names in a list (`DROP TABLE a, b`, `TRUNCATE a, b`,
/// `LOCK TABLE a, b`, MySQL `OPTIMIZE TABLE a, b`), as its facts name an
/// object; empty where it names one or none.
fn listed_objects(stmt: &ast::AstStmt, sql: &str) -> Vec<facts::TableRef> {
    let names =
        |names: &mut dyn Iterator<Item = &ast::AstObjectRef>| -> Vec<ir::ddl_plan::DdlTarget> {
            names
                .filter_map(|name| ir::lower_ddl::target_from_name(name, sql))
                .collect()
        };
    let targets: Vec<ir::ddl_plan::DdlTarget> = if let ast::AstStmt::Drop(s) = stmt {
        names(&mut s.targets.iter().map(|target| &target.name))
    } else if let ast::AstStmt::Truncate(s) = stmt {
        names(&mut s.tables.iter().map(|table| &table.name))
    } else if let ast::AstStmt::PgLockTable(s) = stmt {
        names(&mut s.tables.iter())
    } else if let ast::AstStmt::MysqlAdmin(admin) = stmt {
        match &admin.kind {
            ast::AstMysqlAdminKind::TableMaintenance { tables, .. } => tables
                .iter()
                .filter_map(|table| ir::lower_ddl::target_from(*table, sql))
                .collect(),
            ast::AstMysqlAdminKind::Flush { .. }
            | ast::AstMysqlAdminKind::Kill { .. }
            | ast::AstMysqlAdminKind::AlterInstance
            | ast::AstMysqlAdminKind::Xa
            | ast::AstMysqlAdminKind::RenameUser { .. } => Vec::new(),
        }
    } else {
        Vec::new()
    };
    if targets.len() < 2 {
        return Vec::new();
    }
    targets
        .iter()
        .map(facts::extract::ddl_target_name)
        .collect()
}

/// Name each object `stmt` names in a list in the DDL facts of `records`:
/// `target` the first, `targets` every one, each of the kind the record
/// gives its target.
fn name_listed_objects(stmt: &ast::AstStmt, sql: &str, records: &mut [facts::StatementFacts]) {
    let objects = listed_objects(stmt, sql);
    if objects.is_empty() {
        return;
    }
    for ddl in records.iter_mut().filter_map(|record| record.ddl.as_mut()) {
        let kind = ddl
            .target
            .as_ref()
            .map_or(ddl.object_kind, |target| target.kind);
        ddl.targets = objects
            .iter()
            .map(|name| facts::ObjectRef {
                kind,
                name: name.clone(),
            })
            .collect();
        ddl.target = ddl.targets.first().cloned();
    }
}

/// Name each relation, function and procedure the DDL facts of `records`,
/// those of the statement starting at `position`, act on (`target`,
/// `targets`; [`ir::lower_dispatch::placed_in_session`]) as the relational
/// lowering names the relations a statement reads and writes
/// ([`facts::TableRef::placed_in`]): in the namespace `fold` has in force
/// there, or as computed when it runs where the values known there name
/// nothing. Objects of other kinds keep the name as written. A flow's
/// target and source are relations, named so.
fn place_ddl_targets(
    sql: &str,
    fold: &ScriptContextFold,
    position: u32,
    records: &mut [facts::StatementFacts],
) {
    let session = fold.session_context_at(position);
    let _values = fold.enter_statement(position);
    for ddl in records.iter_mut().filter_map(|record| record.ddl.as_mut()) {
        for object in ddl.target.iter_mut().chain(ddl.targets.iter_mut()) {
            if ir::lower_dispatch::placed_in_session(object.kind) {
                object.name = object.name.placed_in(sql, &session);
            }
        }
        if let Some(flow) = ddl.flow.as_mut() {
            for table in flow.target.iter_mut().chain(flow.source.iter_mut()) {
                *table = table.placed_in(sql, &session);
            }
        }
    }
}

/// Per-statement sink at the `evaluate_facts_into` seam.
///
/// Folds the summary ledger and body tallies incrementally instead of
/// retaining every `StatementFacts` for the whole script — the carrier
/// is ~24KB inline, so whole-stream retention made peak RSS scale with
/// statement count at a huge constant (~98MB for a 4000-statement
/// script before the fold). Masked carriers are retained only in trace
/// mode, whose explain surfaces render them per statement.
pub(crate) struct StatementFactsSink<'a> {
    metrics: &'a mut analyzer::MetricsCollector,
    body_regions: &'a [lexer::token::Span],
    defined_regions: &'a [lexer::token::Span],
    procedure_bodies_analyzed: usize,
    retained: Option<Vec<facts::StatementFacts>>,
    /// Each statement's facts as recorded, unmasked, and each rule finding
    /// with the statement it was raised on, in the order raised: kept only
    /// for a comparison.
    kept: Option<KeptStatements>,
    /// Span starts whose query lowering collapsed for a reason meaning
    /// findings were lost (`OpaqueReason::indicates_lost_analysis`).
    /// Drives the report's confidence level; the statement-coverage
    /// counts are parse-defined and deliberately untouched. Always on —
    /// confidence must not depend on trace mode.
    lost_analysis: std::collections::BTreeSet<u32>,
    /// Span starts of statements whose plan did not read text it was
    /// given: each is read in part.
    read_in_part: std::collections::BTreeSet<u32>,
}

impl<'a> StatementFactsSink<'a> {
    fn new(
        metrics: &'a mut analyzer::MetricsCollector,
        body_regions: &'a [lexer::token::Span],
        defined_regions: &'a [lexer::token::Span],
        retain: bool,
    ) -> Self {
        StatementFactsSink {
            metrics,
            body_regions,
            defined_regions,
            procedure_bodies_analyzed: 0,
            retained: if retain { Some(Vec::new()) } else { None },
            kept: None,
            lost_analysis: std::collections::BTreeSet::new(),
            read_in_part: std::collections::BTreeSet::new(),
        }
    }

    /// The sink, keeping each statement's facts and the statement of each
    /// rule finding.
    fn keeping_facts(mut self) -> Self {
        self.kept = Some((Vec::new(), Vec::new()));
        self
    }

    /// Whether the sink keeps facts for a comparison.
    fn compares(&self) -> bool {
        self.kept.is_some()
    }

    /// Record `findings`, raised on the statement at `statement`.
    fn record_findings(&mut self, statement: lexer::token::Span, findings: &[rules::Finding]) {
        if let Some((_, raised)) = &mut self.kept {
            raised.extend(findings.iter().map(|finding| (statement, finding.clone())));
        }
    }

    /// Take what the sink kept: each statement's facts in the order
    /// recorded, and each rule finding with its statement in the order
    /// raised.
    fn take_kept(&mut self) -> Option<KeptStatements> {
        self.kept.take()
    }

    /// Record that the lowering of the statement at `span` read nothing of
    /// it ([`reads_nothing`]).
    fn record_lost_analysis(&mut self, span: lexer::token::Span) {
        self.lost_analysis.insert(span.start);
    }

    /// Record that the plan of the statement at `span` did not read text
    /// it was given ([`DdlFamily::unread`]), or a query in the statement
    /// ([`holds_unread_query`]).
    fn record_read_in_part(&mut self, span: lexer::token::Span) {
        self.read_in_part.insert(span.start);
    }

    /// Record that the DDL target of the statement at `span` is a
    /// session's own table or a stage, never asked of a catalog.
    fn record_uncatalogued_ddl_target(&mut self, span: lexer::token::Span) {
        self.metrics.record_uncatalogued_ddl_target(span.start);
    }

    /// Record the facts of the statement at `statement`: fold the ledger
    /// entry and the procedure/function body tally, and keep them when
    /// the sink keeps facts. In retain (trace) mode also push the facts
    /// as a report prints them, each secret masked
    /// ([`facts::secrets::Secrets::printed`]); facts that cannot be
    /// masked are left out with a warning. The ledger reads only
    /// structural fields (kind / spans / table refs), never credential
    /// values, so it folds from the unmasked carrier.
    fn record(
        &mut self,
        statement: lexer::token::Span,
        facts: &facts::StatementFacts,
        fold: &ScriptContextFold,
        secrets: &std::rc::Rc<facts::secrets::Secrets>,
    ) {
        self.metrics
            .populate_from_fact(facts, self.body_regions, self.defined_regions);
        if let Some((kept, _)) = &mut self.kept {
            let (database, schema) = fold.namespace_at(statement.start);
            kept.push(StatementFactsAt {
                statement,
                facts: facts.clone(),
                database: database.cloned(),
                schema: schema.cloned(),
            });
        }
        if let Some(ddl) = &facts.ddl {
            if let Some(proc_facts) = &ddl.procedure {
                if proc_facts.body.is_some() {
                    self.procedure_bodies_analyzed += 1;
                }
            }
            if let Some(fn_facts) = &ddl.function {
                if fn_facts.body.is_some() {
                    self.procedure_bodies_analyzed += 1;
                }
            }
        }
        if let Some(out) = &mut self.retained {
            match secrets.printed(facts) {
                Ok(printed) => out.push(printed),
                Err(e) => eprintln!(
                    "WARNING: a statement's facts are left out of the trace: a secret they quote could not be masked ({e})"
                ),
            }
        }
    }

    /// Consume the sink, ending its `&mut` ledger borrow: the
    /// procedure/function body tally, the retained (trace-mode only)
    /// masked carriers, the span starts whose findings were lost, and
    /// those of statements whose plan read them in part.
    pub(crate) fn finish(self) -> SinkTotals {
        SinkTotals {
            procedure_bodies_analyzed: self.procedure_bodies_analyzed,
            retained: self.retained,
            lost_analysis: self.lost_analysis,
            read_in_part: self.read_in_part,
        }
    }
}

/// What a [`StatementFactsSink`] gathered over a run.
pub(crate) struct SinkTotals {
    pub(crate) procedure_bodies_analyzed: usize,
    pub(crate) retained: Option<Vec<facts::StatementFacts>>,
    pub(crate) lost_analysis: std::collections::BTreeSet<u32>,
    pub(crate) read_in_part: std::collections::BTreeSet<u32>,
}

/// The facts the families of a run derive for one statement.
#[derive(Default)]
struct StatementReadings {
    /// What the privilege, DDL and policy-attachment families derive, in
    /// that order.
    families: Vec<facts::StatementFacts>,
    /// What the query family derives.
    query: Option<facts::StatementFacts>,
    /// The span of each literal the statement's walk finds to be a
    /// secret's value ([`facts::secrets::plan_secrets`]).
    secrets: Vec<lexer::token::Span>,
}

impl StatementReadings {
    /// The statement's one fact record: the first family record, holding
    /// every carrier the others and the query record derive
    /// ([`facts::StatementFacts::absorb`]), so its kind is the kind that
    /// family reads; the query record alone where no other family reads
    /// the statement; `None` where none does.
    fn into_record(self) -> Option<facts::StatementFacts> {
        let StatementReadings {
            families,
            query,
            secrets: _,
        } = self;
        let mut families = families.into_iter();
        let Some(mut record) = families.next() else {
            return query;
        };
        for facts in families.chain(query) {
            record.absorb(facts);
        }
        record.complete_targets();
        Some(record)
    }
}

/// The findings [`evaluate_raised`] gives, without their statements.
fn evaluate_statements<'s, 'k>(
    flat: &[&'s ast::AstStmt],
    fold: &ScriptContextFold,
    secrets: &std::rc::Rc<facts::secrets::Secrets>,
    corpus: &[rules::Rule],
    sink: Option<&mut StatementFactsSink<'k>>,
    trace: Option<&mut Vec<analyzer::StatementExplanation>>,
    read: impl FnMut(
        usize,
        &'s ast::AstStmt,
        Option<&mut StatementFactsSink<'k>>,
        &mut StatementReadings,
    ),
) -> Vec<rules::Finding> {
    evaluate_raised(flat, fold, secrets, corpus, sink, trace, read)
        .into_iter()
        .map(|(_, finding)| finding)
        .collect()
}

/// Evaluate `corpus` on the facts of each of `flat`, a script's flattened
/// statements: the findings, statement by statement, each with the span of
/// the statement it was raised on.
///
/// Each statement is one fact record. `read` hands what every family it
/// reads derives for the statement at `position` to a
/// [`StatementReadings`], which makes them one record; the sink, the
/// trace and the rules see that record once. No family evaluates or
/// records facts of its own. `secrets` takes the secrets each statement's
/// walk finds before its record is printed.
fn evaluate_raised<'s, 'k>(
    flat: &[&'s ast::AstStmt],
    fold: &ScriptContextFold,
    secrets: &std::rc::Rc<facts::secrets::Secrets>,
    corpus: &[rules::Rule],
    mut sink: Option<&mut StatementFactsSink<'k>>,
    mut trace: Option<&mut Vec<analyzer::StatementExplanation>>,
    mut read: impl FnMut(
        usize,
        &'s ast::AstStmt,
        Option<&mut StatementFactsSink<'k>>,
        &mut StatementReadings,
    ),
) -> Vec<(lexer::token::Span, rules::Finding)> {
    let mut findings = Vec::new();
    // The statement each of `findings` was raised on.
    let mut raised_on: Vec<lexer::token::Span> = Vec::new();
    if corpus.is_empty() {
        return Vec::new();
    }
    // The statements holding the current one, each with the range of
    // `findings` it raised. `flat` lists a holder before what it holds, and
    // a held statement's span lies inside its holder's.
    let mut holders: Vec<(lexer::token::Span, std::ops::Range<usize>)> = Vec::new();
    for (position, &stmt) in flat.iter().enumerate() {
        let span = stmt.span();
        while holders
            .last()
            .is_some_and(|(holder, _)| !(holder.start <= span.start && span.end <= holder.end))
        {
            holders.pop();
        }
        let mut readings = StatementReadings::default();
        read(position, stmt, sink.as_deref_mut(), &mut readings);
        secrets.add(&readings.secrets);
        let raised_from = findings.len();
        if let Some(facts) = readings.into_record() {
            evaluate_facts_into(
                fold,
                secrets,
                &facts,
                corpus,
                stmt.span(),
                &mut findings,
                sink.as_deref_mut(),
                trace.as_deref_mut(),
            );
        }
        // A holder whose query runs what it holds (a data-modifying CTE)
        // has already judged it: the same finding at the same place is
        // reported once.
        let mut raised = findings.split_off(raised_from);
        raised.retain(|finding| {
            finding.source_span.is_none()
                || !holders.iter().any(|(_, range)| {
                    findings[range.clone()].iter().any(|held| {
                        held.rule_id == finding.rule_id
                            && held.source_span == finding.source_span
                            && held.message == finding.message
                    })
                })
        });
        raised_on.extend(std::iter::repeat_n(span, raised.len()));
        findings.extend(raised);
        holders.push((span, raised_from..findings.len()));
    }
    raised_on.into_iter().zip(findings).collect()
}

/// Single seam for v1 rule evaluation against a `StatementFacts`
/// snapshot, one statement's record ([`evaluate_statements`]).
///
/// Hot path (`trace_out: None`): runs `evaluate_rules` and appends
/// emitted findings into `findings_out`.
///
/// Explain path (`trace_out: Some(_)`): runs `evaluate_rules_with_explain`,
/// extracts the emitted `Finding`s from the per-rule results so the
/// hot-path return value (the finding stream) stays identical, and
/// pushes one `StatementExplanation` per statement onto `trace_out`.
///
/// `stmt_span` is the span of the statement (or sub-statement, e.g. a
/// nested `DECLARE HANDLER`) the facts derive from. Used purely for
/// the explain surface — passed through to `build_statement_explanation`.
/// A message's placeholder values and an explanation's fact values are
/// printed as `secrets` prints the statement's facts.
fn evaluate_facts_into(
    fold: &ScriptContextFold,
    secrets: &std::rc::Rc<facts::secrets::Secrets>,
    facts: &facts::StatementFacts,
    rules_corpus: &[rules::Rule],
    stmt_span: lexer::token::Span,
    findings_out: &mut Vec<rules::Finding>,
    mut facts_out: Option<&mut StatementFactsSink<'_>>,
    trace_out: Option<&mut Vec<analyzer::StatementExplanation>>,
) {
    // Overlay this statement's folded session context (active role, …)
    // so rule predicates can compose it. No overlay (and no clone) when
    // no session state is in effect — the common no-`USE ROLE` case.
    let overlaid;
    let facts = {
        let ctx = fold.context_for(stmt_span);
        if ctx == facts::ScriptContext::default() {
            facts
        } else {
            let mut f = facts.clone();
            f.script_context = ctx;
            overlaid = f;
            &overlaid
        }
    };

    // Fold the facts into the optional sink before evaluating rules.
    // `analyze_risk_core` uses this to derive summary metrics
    // (tables_read / written / cross_schema / cross_database) from the
    // same per-statement fact stream the rule evaluators read. Any
    // carrier the sink retains (trace mode) is credential-masked: it
    // feeds report output (`statement_traces` / fact explanations),
    // which must never reproduce a secret value — evaluation below
    // still reads the unmasked `facts`. The rule explanations, whose
    // predicate paths quote compared values, print each value as that
    // carrier does.
    if let Some(sink) = facts_out.as_deref_mut() {
        sink.record(stmt_span, facts, fold, secrets);
    }
    let raised_before = findings_out.len();
    match trace_out {
        Some(trace) => {
            let evaluated = rules::engine::evaluate_rules_with_explain_masking(
                facts,
                rules_corpus,
                Some(facts::secrets::PrintedAt { secrets }),
            );
            for e in &evaluated {
                findings_out.extend(e.findings.iter().cloned());
            }
            trace.push(build_statement_explanation(stmt_span, evaluated));
        }
        None => {
            findings_out.extend(rules::engine::evaluate_rules_masking(
                facts,
                rules_corpus,
                Some(facts::secrets::PrintedAt { secrets }),
            ));
        }
    }
    if let Some(sink) = facts_out {
        sink.record_findings(stmt_span, &findings_out[raised_before..]);
    }
}

/// Build a v1-shape `StatementExplanation` from the engine's per-rule
/// explain results. Splits matched-vs-rejected and attaches each
/// rejected rule's `RuleExplanation` (rendered path strings). Its preview
/// is quoted once the report's masked text is known
/// ([`QuotedSource::statement_preview`]).
fn build_statement_explanation(
    stmt_span: lexer::token::Span,
    evaluated: Vec<rules::engine::EvaluatedRule>,
) -> analyzer::StatementExplanation {
    let statement_preview = String::new();
    let mut matched_rules = Vec::new();
    let mut rejected_rules = Vec::new();
    for e in evaluated {
        if e.matched {
            matched_rules.push(e.rule_id);
        } else {
            rejected_rules.push(analyzer::RejectedRuleExplanation {
                rule_id: e.rule_id,
                explanation: e.explanation,
            });
        }
    }
    analyzer::StatementExplanation {
        source_span: Some(stmt_span),
        statement_preview,
        matched_rules,
        rejected_rules,
    }
}

/// Whether a script of `scripts`, each SQL text read in `dialect`, calls a
/// routine none of them defines whose definition decides what is run of
/// its arguments: a call statement into a routine that is no routine the
/// dialect defines ([`dialect::Dialect::system_routine`]), or, where a
/// function a user defines can run SQL text, a call of a function the
/// dialect does not define. A script that does not parse may call one.
pub fn calls_routine_defined_elsewhere(scripts: &[&str], dialect: &dialect::DialectRef) -> bool {
    let _scope = ir::set_normalization_dialect(dialect.name());
    let dialect = dialect.as_ref();
    let mut parsed = Vec::with_capacity(scripts.len());
    for sql in scripts {
        match parse_sql_with_dialect(sql, dialect) {
            Ok(script) => parsed.push((script, *sql)),
            Err(_) => return true,
        }
    }
    let mut defined: Vec<Vec<IdentKey>> = Vec::new();
    let mut calls: Vec<(bool, bool, Vec<IdentKey>)> = Vec::new();
    for (script, sql) in &parsed {
        for stmt in flat_stmts_for_rules(script) {
            if let Some((name, _)) = ir::dynamic_sql::created_routine(stmt) {
                defined.push(routine_name(name, sql));
            }
            for call in ir::dynamic_sql::routine_calls(stmt, sql) {
                calls.push((
                    call.node == stmt.node_id(),
                    call.table,
                    routine_name(call.name, sql),
                ));
            }
        }
    }
    calls.iter().any(|(statement, table, name)| {
        let held = defined
            .iter()
            .any(|routine| ir::lower::routine_names_agree(routine, name));
        let parts: Vec<&str> = name.iter().map(IdentKey::as_str).collect();
        let decided = dialect.system_routine(&parts).is_some()
            || (!statement
                && (!may_run_sql_text(dialect, *table) || names_builtin_function(name, dialect)));
        !name.is_empty() && !held && !decided
    })
}

/// `sql`, read under `dialect`, as every source-display surface quotes it:
/// what a recognition analysis of `sql` in `dialect` masks in its report,
/// each text of `withheld` among it, overwritten. Where the text does not
/// parse or its analysis fails, every string literal of it is masked, and
/// every secret the parse records.
pub fn redact_secrets_for_display(
    sql: &str,
    dialect: &dialect::DialectRef,
    withheld: &template::WithheldTexts,
) -> String {
    let every_literal = |script: Option<&ast::AstScript>| {
        text_secrets(script, sql, dialect.as_ref(), None, withheld).quote_fixed(sql)
    };
    let Ok(script) = parse_sql_with_dialect(sql, dialect.as_ref()) else {
        return every_literal(None);
    };
    let config = analyzer::AnalysisConfig {
        dialect: Some(dialect.clone()),
        ..analyzer::AnalysisConfig::default()
    };
    analyze_for_comparison(
        &template::RenderArtifacts {
            withheld: withheld.clone(),
            ..template::RenderArtifacts::raw(sql.to_string())
        },
        &script,
        &config,
        None,
        None,
        None,
        None,
        &facts::reasoning::RecognitionOnly,
    )
    .map_or_else(
        |_| every_literal(Some(&script)),
        |analysis| analysis.masked_sql,
    )
}

/// The secrets `src`, read under `dialect`, gives evidence of before any
/// statement's plan is read ([`facts::secrets::Secrets`]): each value the
/// parser records as a secret (`script`, the parse of `src`); each secret
/// of the SQL text a statement runs that `runs` read, and of the query an
/// `UNLOAD` writes as a string; each value of `withheld` where `src` uses
/// it as a value, inside a string or as a number, never as a name.
fn text_secrets(
    script: Option<&ast::AstScript>,
    src: &str,
    dialect: &dyn dialect::Dialect,
    runs: Option<&DynamicBodies>,
    withheld: &template::WithheldTexts,
) -> facts::secrets::Secrets {
    use lexer::{LiteralKind, TokenKind};
    let lexed = crate::ir::normalize::tokenize_in_force(src, dialect);
    let read_bodies: &[lexer::token::Span] = script.map_or(&[], |script| &script.read_bodies);
    // Where the text holds a value: a string's text, a dollar-quoted
    // string's that is no routine body read as statements, a number.
    let mut values: Vec<lexer::token::Span> = lexed
        .dollar_quotes
        .iter()
        .filter(|quote| {
            read_bodies
                .binary_search_by_key(&quote.span.start, |body| body.start)
                .is_err()
        })
        .map(|quote| quote.content)
        .collect();
    let mut strings: Vec<lexer::token::Span> = Vec::new();
    for tok in &lexed.tokens {
        match &tok.kind {
            TokenKind::Literal(LiteralKind::String | LiteralKind::StringFragment) => {
                strings.push(tok.span);
                values.push(lexega_syntax::secrets::string_literal_content(
                    tok.span, src, dialect,
                ));
            }
            // A string or a dollar-quoted text left open.
            TokenKind::Literal(LiteralKind::Number) | TokenKind::Unknown => values.push(tok.span),
            TokenKind::Keyword(_)
            | TokenKind::Identifier { .. }
            | TokenKind::Literal(_)
            | TokenKind::Operator(_)
            | TokenKind::Punctuation(_)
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
            | TokenKind::Eof => {}
        }
    }
    let mut spans: Vec<lexer::token::Span> = Vec::new();
    if let Some(script) = script {
        spans.extend_from_slice(&script.redaction_spans);
        for stmt in flat_stmts_for_rules(script) {
            if let Some(masked) = unload_query_literal(stmt, &strings)
                .and_then(|query| statements_literal_masked(query, src, dialect, withheld))
            {
                spans.extend(masked);
            }
        }
    }
    for (_, masked) in runs.into_iter().flat_map(DynamicBodies::run_texts) {
        spans.extend_from_slice(masked);
    }
    spans.extend(withheld.spans_in(src).into_iter().filter(|found| {
        values
            .iter()
            .any(|value| value.start <= found.start && found.end <= value.end)
    }));
    facts::secrets::Secrets::new(
        src,
        lexed.tokens.iter().map(|tok| tok.span).collect(),
        &spans,
    )
}

/// The text of each string literal, and each number, written in `src`,
/// read under `dialect`, at `at`.
fn literals_written(
    src: &str,
    dialect: &dyn dialect::Dialect,
    at: lexer::token::Span,
) -> Vec<lexer::token::Span> {
    let Some(text) = src.get(at.start as usize..at.end as usize) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for token in crate::ir::normalize::tokenize_in_force(text, dialect).tokens {
        let span = lexer::token::Span {
            start: at.start + token.span.start,
            end: at.start + token.span.end,
        };
        if matches!(
            token.kind,
            lexer::TokenKind::Literal(
                lexer::LiteralKind::String | lexer::LiteralKind::StringFragment
            )
        ) {
            out.push(lexega_syntax::secrets::string_literal_content(
                span, src, dialect,
            ));
        } else if matches!(
            token.kind,
            lexer::TokenKind::Literal(lexer::LiteralKind::Number)
        ) {
            out.push(span);
        }
    }
    out
}

/// The secrets held where `script`, the parse of `src` read under
/// `dialect`, writes a variable or a placeholder in a secret's place: what
/// a variable the parser reads there holds ([`ScriptContextFold::literals_held_at`]),
/// and the value a statement binds where the SQL text it runs takes one
/// ([`DynamicBodies::run_binds`]): each literal of it, or what the variable
/// it names holds.
fn reference_secrets(
    script: &ast::AstScript,
    src: &str,
    dialect: &dyn dialect::Dialect,
    runs: &DynamicBodies,
    fold: &ScriptContextFold,
) -> Vec<lexer::token::Span> {
    let mut out: Vec<lexer::token::Span> = script
        .secret_places
        .iter()
        .flat_map(|place| fold.literals_held_at(src, dialect, *place))
        .collect();
    // An argument bound to a parameter that takes a secret.
    out.extend(fold.secret_parameter_arguments(src, dialect));
    for value in bound_secret_values(script, src, runs, fold) {
        out.extend(literals_written(src, dialect, value));
        out.extend(fold.literals_held_at(src, dialect, value));
    }
    out
}

/// Where each value a statement of `script`, the parse of `src`, binds is
/// written, where the SQL text it runs takes a secret's value at the
/// placeholder it binds ([`DynamicBodies::run_binds`]).
fn bound_secret_values(
    script: &ast::AstScript,
    src: &str,
    runs: &DynamicBodies,
    fold: &ScriptContextFold,
) -> Vec<lexer::token::Span> {
    let mut out = Vec::new();
    if runs.run_binds.is_empty() {
        return out;
    }
    for stmt in flat_stmts_for_rules(script) {
        let Some(text) = ir::dynamic_sql::sql_run(stmt, src).and_then(|run| run.sql) else {
            continue;
        };
        let span = text.span();
        let Some(binds) = runs.run_binds.get(&(span.start, span.end)) else {
            continue;
        };
        // A statement the script prepares is bound by each execution of it.
        let bindings = if let ast::AstStmt::PgPrepare(_) = stmt {
            fold.executions_of(span)
        } else {
            vec![bound_values(stmt, src)]
        };
        for values in &bindings {
            out.extend(binds.iter().filter_map(|bind| bind.bound(values)));
        }
    }
    out
}

/// The string literal of `literals`, the spans of a text's string literals,
/// an `UNLOAD` writes its query as, where
/// `stmt` is one whose query was read.
fn unload_query_literal(
    stmt: &ast::AstStmt,
    literals: &[lexer::token::Span],
) -> Option<lexer::token::Span> {
    let ast::AstStmt::Unload {
        query_span,
        source: Ok(ast::AstUnloadSource::Subquery(_)),
        ..
    } = stmt
    else {
        return None;
    };
    literals
        .iter()
        .find(|literal| query_span.start <= literal.start && literal.end <= query_span.end)
        .copied()
}

/// The secrets of the string literal at `literal` of `src`, read under
/// `dialect`, whose text is SQL statements ([`masked_in_literal`]), each
/// mapped back to `src`. `None` where the text does not decode or parse.
fn statements_literal_masked(
    literal: lexer::token::Span,
    src: &str,
    dialect: &dyn dialect::Dialect,
    withheld: &template::WithheldTexts,
) -> Option<Vec<lexer::token::Span>> {
    let (text, map) = src
        .get(literal.start as usize..literal.end as usize)
        .and_then(|raw| ir::span_extract::decode_string_literal_text_with_map_in(raw, dialect))?;
    let script = parse_sql_with_dialect(&text, dialect).ok()?;
    masked_in_literal(&script, &text, &map, literal, dialect, None, withheld).0
}

/// The secrets of `text`, the SQL text the literal at `literal` holds,
/// parsed to `script` and read under `dialect` ([`text_secrets`],
/// [`standalone_plan_secrets`]), with those of the SQL text it runs that
/// `runs` read, each value of `withheld` among it, each span mapped back
/// through `map` (an offset of `text` to one of the literal's); `None`
/// where a span does not map. With them, the placeholders `text` writes
/// where its statements take a secret's value.
fn masked_in_literal(
    script: &ast::AstScript,
    text: &str,
    map: &[u32],
    literal: lexer::token::Span,
    dialect: &dyn dialect::Dialect,
    runs: Option<&DynamicBodies>,
    withheld: &template::WithheldTexts,
) -> (Option<Vec<lexer::token::Span>>, Vec<BindKey>) {
    let secrets = text_secrets(Some(script), text, dialect, runs, withheld);
    let found = standalone_plan_secrets(script, text, dialect);
    secrets.add(&found.secrets);
    let references: Vec<lexer::token::Span> = script
        .secret_places
        .iter()
        .copied()
        .chain(found.references)
        .collect();
    let binds = if references.is_empty() {
        Vec::new()
    } else {
        let tokens = crate::ir::normalize::tokenize_in_force(text, dialect).tokens;
        let mut binds: Vec<BindKey> = references
            .into_iter()
            .filter_map(|at| BindKey::at(text, &tokens, at))
            .collect();
        binds.dedup();
        binds
    };
    let masked = secrets
        .masked_spans()
        .into_iter()
        .map(
            |span| match (map.get(span.start as usize), map.get(span.end as usize)) {
                (Some(start), Some(end)) => Some(lexer::token::Span {
                    start: literal.start + start,
                    end: literal.start + end,
                }),
                (Some(_), None) | (None, Some(_)) | (None, None) => None,
            },
        )
        .collect();
    (masked, binds)
}

/// The secrets of `sql`, parsed to `script` and read under `dialect`
/// (Snowflake where none is given), that its text gives evidence of, where
/// no statement's plan is read ([`text_secrets`]). `sql` is text as the
/// caller wrote it, which no render read from an environment.
pub(crate) fn parsed_secrets(
    script: &ast::AstScript,
    sql: &str,
    dialect: Option<&dyn dialect::Dialect>,
) -> std::rc::Rc<facts::secrets::Secrets> {
    let snowflake = dialect::snowflake();
    let dialect = dialect.unwrap_or_else(|| snowflake.as_ref());
    std::rc::Rc::new(text_secrets(
        Some(script),
        sql,
        dialect,
        None,
        &template::WithheldTexts::default(),
    ))
}

/// The secrets the plans of `script`'s statements find, `script` the parse
/// of SQL text `text` read under `dialect` on its own
/// ([`statement_secrets`]): each statement lowered with no relation an
/// earlier statement made, no name declared around it and no catalog,
/// under the dialect's own session.
fn standalone_plan_secrets(
    script: &ast::AstScript,
    text: &str,
    dialect: &dyn dialect::Dialect,
) -> facts::secrets::Found {
    let functions =
        ir::FunctionCatalog::dialect_defined(ir::CatalogDialect::from_dialect_name(dialect.name()));
    let session = ir::SessionContext::default();
    let around = ir::lower::AroundStatement::under(dialect.syntax_meaning());
    let names = facts::secrets::ColumnNames::default();
    let mut secrets = facts::secrets::Found::default();
    for stmt in flat_stmts_for_rules(script) {
        let Ok((plan, _, bindings, _, policy)) = ir::lower::lower_query_with_declared_names(
            stmt,
            text,
            ir::StrictMode::Permissive,
            functions,
            &session,
            None,
            None,
            around,
        ) else {
            continue;
        };
        let held = policy
            .as_ref()
            .map(|policy| policy.held_plans())
            .unwrap_or_default();
        let plans: Vec<&ir::RelPlan> = std::iter::once(&plan).chain(held).collect();
        let bodies = policy
            .as_ref()
            .map(|policy| policy.bodies())
            .unwrap_or_default();
        secrets.extend(statement_secrets(
            stmt,
            &plans,
            &bodies,
            &bindings,
            &session,
            around,
            facts::secrets::Reading {
                source: text,
                dialect,
                functions,
                names: &names,
                places: facts::secrets::Places {
                    relations: around.relations,
                    catalog: None,
                    session: &session,
                    stated: &session,
                    declared: &[],
                },
            },
        ));
    }
    secrets
}

/// Each column whose values `script`, the parse of `sql` read under
/// `dialect`, reads back and runs as SQL text: each table column made of a
/// value a `SELECT` reads into a variable whose text a statement runs
/// ([`ScriptContextFold::run_reads`]), of the one value a query a statement
/// runs selects (`EXECUTE IMMEDIATE (SELECT q FROM jobs)`), of the field a
/// statement runs of the row a `FOR` loop over a query reads, and the
/// column a trigger's function runs of the row it fires on (`NEW.q`).
/// Each query is lowered on its own ([`facts::secrets::column_sources`]).
fn run_columns(
    script: &ast::AstScript,
    sql: &str,
    dialect: &dyn dialect::Dialect,
    fold: &ScriptContextFold,
) -> Vec<facts::reasoning::RunColumn> {
    let mut out: Vec<facts::reasoning::RunColumn> = Vec::new();
    let functions =
        ir::FunctionCatalog::dialect_defined(ir::CatalogDialect::from_dialect_name(dialect.name()));
    let session = ir::SessionContext::default();
    let around = ir::lower::AroundStatement::under(dialect.syntax_meaning());
    let sources = |query: &ast::AstStmt| {
        let (plan, _, bindings, _, _) = ir::lower::lower_query_with_declared_names(
            query,
            sql,
            ir::StrictMode::Permissive,
            functions,
            &session,
            None,
            None,
            around,
        )
        .ok()?;
        facts::secrets::column_sources(&plan, &bindings)
    };
    let mut add = |found: &[(crate::context::node_metadata::TableRef, String)]| {
        for (table, column) in found {
            let run = facts::reasoning::RunColumn {
                table: table.clone(),
                column: column.clone(),
            };
            if !out.contains(&run) {
                out.push(run);
            }
        }
    };
    let stmts = flat_stmts_for_rules(script);
    // The table each trigger of the script fires on, by the function it
    // runs.
    let triggers: Vec<(Vec<IdentKey>, crate::context::node_metadata::TableRef)> = stmts
        .iter()
        .filter_map(|stmt| {
            let ast::AstStmt::CreatePgTrigger(trigger) = stmt else {
                return None;
            };
            Some((
                routine_name(trigger.function_name, sql),
                ir::utils::slice_span(sql, trigger.table_name).and_then(written_table_name)?,
            ))
        })
        .collect();
    let key_at = |span: lexer::token::Span| {
        ir::utils::slice_span(sql, span).map(ir::dynamic_sql::variable_key)
    };
    for stmt in &stmts {
        let span = stmt.span();
        let places: Vec<usize> = fold
            .run_reads
            .iter()
            .filter(|(select, _)| *select == span)
            .map(|(_, place)| *place)
            .collect();
        if !places.is_empty() {
            if let Some(found) = sources(stmt) {
                for place in places {
                    add(found.get(place).map_or(&[], Vec::as_slice));
                }
            }
        }
        let Some(run) = ir::dynamic_sql::sql_run(stmt, sql).and_then(|run| run.sql) else {
            continue;
        };
        let run = ir::dynamic_sql::unparenthesized(run);
        if let ast::AstExpr::ScalarSubquery { subquery, .. } = run {
            if let Some(found) = sources(subquery) {
                add(found.first().map_or(&[], Vec::as_slice));
            }
        } else if let ast::AstExpr::Ident { column_ref, .. } = run {
            let (Some(row), Some(field)) = (
                column_ref
                    .qualifier
                    .as_ref()
                    .and_then(|row| key_at(row.span)),
                key_at(column_ref.name.span),
            ) else {
                continue;
            };
            // The innermost `FOR` loop over a query holding the
            // statement whose variable is the row.
            let looped = stmts.iter().rev().find_map(|holder| {
                let ast::AstStmt::For(looped) = holder else {
                    return None;
                };
                (looped.span.start <= span.start
                    && span.end <= looped.span.end
                    && looped.loop_var_span.and_then(key_at).as_ref() == Some(&row))
                .then_some(looped)
            });
            if let Some(looped) = looped {
                if let ast::AstForIterable::Query(query) = &looped.iterates {
                    let at = selected_place(query, sql, &field);
                    if let Some((at, found)) = at.zip(sources(query)) {
                        add(found.get(at).map_or(&[], Vec::as_slice));
                    }
                }
                continue;
            }
            // The row a trigger fires on, in the function it runs.
            if !["new", "old"]
                .iter()
                .any(|name| row.as_str().eq_ignore_ascii_case(name))
            {
                continue;
            }
            let function = stmts.iter().rev().find_map(|holder| {
                let (name, _) = ir::dynamic_sql::created_routine(holder)?;
                let held = holder.span();
                (held.start <= span.start && span.end <= held.end).then(|| routine_name(name, sql))
            });
            let Some(function) = function else {
                continue;
            };
            let field = ir::utils::slice_span(sql, column_ref.name.span).unwrap_or_default();
            for (_, table) in triggers
                .iter()
                .filter(|(runs, _)| ir::lower::routine_names_agree(runs, &function))
            {
                add(&[(table.clone(), field.to_string())]);
            }
        }
    }
    out
}

/// The place in `query`'s select list of the value it names `name`: by
/// its alias, else as the column it reads.
fn selected_place(query: &ast::AstStmt, sql: &str, name: &IdentKey) -> Option<usize> {
    let ast::AstStmt::Select(select) = query else {
        return None;
    };
    let ast::AstProjectionKind::Columns(items) = &select.projection.kind else {
        return None;
    };
    items.iter().position(|item| match &item.kind {
        ast::ProjectionItemKind::SelectItem(selected) => {
            let named = match (&selected.alias, &selected.expr) {
                (Some(alias), _) => Some(alias.span()),
                (None, ast::AstExpr::Ident { column_ref, .. }) => Some(column_ref.name.span),
                (None, _) => None,
            };
            named
                .and_then(|span| ir::utils::slice_span(sql, span))
                .map(ir::dynamic_sql::variable_key)
                .as_ref()
                == Some(name)
        }
        ast::ProjectionItemKind::JinjaBlock(_) => false,
    })
}

/// Each column whose values `script`, the parse of `sql` read under
/// `dialect`, reads back and runs as SQL text, for the other scripts of a
/// run: a string one of them stores there is SQL text the run runs.
pub fn columns_run(
    script: &ast::AstScript,
    sql: &str,
    dialect: &dialect::DialectRef,
) -> Vec<facts::reasoning::RunColumn> {
    let _scope = ir::set_normalization_dialect(dialect.name());
    let fold = script_context_fold(script, sql, dialect.as_ref());
    run_columns(script, sql, dialect.as_ref(), &fold)
}

/// What one run may spend reading the SQL text a script runs, the text that
/// text runs in turn included: bodies parsed, their decoded bytes, and
/// statements reporting the findings of a body they run. The depth bound
/// caps nesting but not total work: a body fanning out to K bodies, each
/// fanning out to K more, would read K^N bodies; the body and byte counts
/// bound that fan-out independent of depth, each body inside SQL text the
/// script runs charged once, when it is parsed or, a text the script
/// builds, when it is analysed. A literal the script writes is read once,
/// and is not charged. Far above any legitimate script.
#[derive(Debug, Clone, Copy)]
struct BodyBudget {
    bodies: u32,
    bytes: u64,
    sinks: u32,
}

impl BodyBudget {
    /// Levels of dynamic SQL inside dynamic SQL parsed.
    const MAX_DEPTH: usize = 3;

    /// Charge one body of `text`'s length to `budget`: `false` past it,
    /// where nothing is charged.
    fn charge(budget: &std::cell::Cell<Self>, text: &str) -> bool {
        let mut left = budget.get();
        let bytes = text.len() as u64;
        if left.bodies == 0 || left.bytes < bytes {
            return false;
        }
        left.bodies -= 1;
        left.bytes -= bytes;
        budget.set(left);
        true
    }
    const FULL: BodyBudget = BodyBudget {
        bodies: 256,
        bytes: 2_000_000,
        sinks: 256,
    };
}

/// The SQL text a script runs as string literals, each literal read once,
/// statement by statement as a script is, and its text parsed once for
/// what the reading takes of it: the secret values written in that text,
/// its statements that do not parse, and the string literals of the SQL text
/// it makes. The parse is not kept: the analysis of the text parses it
/// again ([`Self::analyze_literal`]). The literals the text of each runs in
/// turn are read with it, to three levels, and every level spends one
/// budget: a text past it, or past the depth, is not parsed. The texts the
/// script and that SQL build are parsed through it too, each parse shared
/// by the readers that hold it ([`Self::built`]). Read with a relation
/// reading of the script, the parse of each text a statement runs whole
/// decides what that text writes (`RelationReading::decide_read`).
pub struct DynamicBodies {
    /// Levels of dynamic SQL this reading is inside of.
    depth: usize,
    /// What every level of the run shares.
    run: std::rc::Rc<RunReading>,
    /// Whether the texts are kept for an analysis of them: a reading for
    /// masking and coverage alone keeps none.
    analysed: bool,
    unparsed: Vec<lexer::token::Span>,
    /// Each literal the script runs a run of which was read, by its span:
    /// the parts of it a report masks where it quotes the literal's SQL
    /// text, as that text's own statements are quoted.
    run_texts: std::collections::BTreeMap<(u32, u32), Vec<lexer::token::Span>>,
    /// The comments the lexer reads in the SQL text each literal the script
    /// runs makes (its own decoded, or that of a run of literal operands
    /// joined), mapped back onto the source.
    comment_spans: Vec<lexer::token::Span>,
    /// Each literal the script runs whole whose text was parsed and holds a
    /// statement that parses, cut from the rest where the literal cuts it
    /// ([`holds_a_statement`]), by its span, where the texts are kept.
    read: std::collections::BTreeMap<(u32, u32), RunBody>,
    /// The names the text of each literal a statement of the script runs
    /// whole gives, the texts it runs in turn included, as decided where the
    /// statement runs, by the literal's span, where a relation reading met
    /// the statement.
    run_names: std::collections::BTreeMap<(u32, u32), facts::secrets::ColumnNames>,
    /// Each argument a routine of the dialect runs as SQL.
    routine_runs: Vec<RoutineRun>,
    /// Each literal the script runs whole, by its span, with the
    /// placeholders its text writes where a statement of it takes a
    /// secret's value: the value bound there is a secret.
    run_binds: std::collections::BTreeMap<(u32, u32), Vec<BindKey>>,
}

/// A placeholder of SQL text a statement runs, as the statement binds a
/// value to it: the `n`th `?` (from 0), `$n` or `:n` (from 1), or a name
/// (`@p`, `:p`), its sigil left out.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BindKey {
    Position(usize),
    Number(usize),
    Name(IdentKey),
}

impl BindKey {
    /// The placeholder written at `at` of `text`, whose tokens are
    /// `tokens`; `None` where none is written there.
    fn at(text: &str, tokens: &[lexer::Token], at: lexer::token::Span) -> Option<Self> {
        let written = text.get(at.start as usize..at.end as usize)?;
        if written == "?" {
            let before = tokens
                .iter()
                .take_while(|token| token.span.start < at.start)
                .filter(|token| {
                    matches!(token.kind, lexer::TokenKind::Placeholder)
                        && text.get(token.span.start as usize..token.span.end as usize) == Some("?")
                })
                .count();
            return Some(Self::Position(before));
        }
        let rest = written
            .strip_prefix('$')
            .or_else(|| written.strip_prefix(':'))
            .or_else(|| written.strip_prefix('@'))?;
        match rest.parse::<usize>() {
            Ok(number) => Some(Self::Number(number)),
            Err(_) if !rest.is_empty() => Some(Self::Name(IdentKey::new(rest))),
            Err(_) => None,
        }
    }

    /// Where the value of `values`, the values a statement binds in order
    /// with the name each is bound under, bound to this placeholder is
    /// written.
    fn bound(
        &self,
        values: &[(Option<IdentKey>, lexer::token::Span)],
    ) -> Option<lexer::token::Span> {
        match self {
            Self::Position(at) => values.get(*at).map(|(_, value)| *value),
            Self::Number(number) => number
                .checked_sub(1)
                .and_then(|at| values.get(at))
                .map(|(_, value)| *value),
            Self::Name(name) => values
                .iter()
                .find(|(bound, _)| bound.as_ref() == Some(name))
                .map(|(_, value)| *value),
        }
    }
}

/// The values `stmt`, a statement of `src` that runs SQL text or a
/// statement the script prepares, binds to the text's placeholders, in
/// order, each where it is written with the name it is bound under:
/// `EXECUTE … USING`'s, the arguments `sp_executesql` passes by name, the
/// values after the text of T-SQL's dynamic `EXEC (…)`, and those an
/// `EXECUTE` of a prepared statement passes.
fn bound_values(stmt: &ast::AstStmt, src: &str) -> Vec<(Option<IdentKey>, lexer::token::Span)> {
    let name = |span: lexer::token::Span| {
        src.get(span.start as usize..span.end as usize)
            .map(|written| IdentKey::new(written.trim_start_matches(['@', ':'])))
    };
    if let ast::AstStmt::ExecuteImmediate { using_args, .. } = stmt {
        using_args
            .iter()
            .map(|arg| {
                (
                    arg.alias.as_ref().and_then(|alias| name(alias.ident.span)),
                    arg.expr.span(),
                )
            })
            .collect()
    } else if let ast::AstStmt::MssqlExec(exec) = stmt {
        let args = exec.args.as_deref().unwrap_or_default().iter();
        match exec.procedure_name_span {
            Some(_) => args
                .skip(2)
                .filter_map(|arg| {
                    arg.name
                        .as_ref()
                        .map(|bound| (name(bound.span), arg.value.span()))
                })
                .collect(),
            None => args.skip(1).map(|arg| (None, arg.value.span())).collect(),
        }
    } else if let ast::AstStmt::PgExecute(execute) = stmt {
        // Text not read binds no value it reads.
        execute
            .args
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|arg| (None, arg.span()))
            .collect()
    } else {
        Vec::new()
    }
}

/// The text of a string literal a script runs, decoded once, with what the
/// reading took of its parse. The parse is not kept: its analysis parses the
/// text again.
struct RunBody {
    text: String,
    /// The offset in the literal of each byte of `text`, and of its end.
    map: Vec<u32>,
    fold: ScriptContextFold,
    /// The literals the text runs in turn.
    bodies: DynamicBodies,
}

/// What every level of one run's reading shares: the dialect it reads as,
/// its budget, the texts it builds, parsed, and the texts every report of
/// the run withholds.
struct RunReading {
    dialect: dialect::DialectRef,
    budget: std::cell::Cell<BodyBudget>,
    built: BuiltTexts,
    withheld: template::WithheldTexts,
}

/// A text the script or the SQL it runs builds, parsed
/// ([`DynamicBodies::built`]).
pub struct BuiltText {
    text: String,
    /// Its parse; `None` where it does not parse.
    script: Option<ast::AstScript>,
}

impl BuiltText {
    /// The statement the text parses to, where it is exactly one statement
    /// and that statement parses.
    pub fn single_statement(&self) -> Option<&ast::AstStmt> {
        match self.script.as_ref()?.stmts.as_slice() {
            [stmt] if !is_unparsed_statement(stmt) => Some(stmt),
            [..] => None,
        }
    }

    /// The statements the text parses to, where it holds at least one and
    /// each parses.
    pub fn statements(&self) -> Option<&[ast::AstStmt]> {
        let stmts = self.script.as_ref()?.stmts.as_slice();
        (!stmts.is_empty() && !stmts.iter().any(is_unparsed_statement)).then_some(stmts)
    }
}

/// Bytes of built text one run holds. Past it a text is not read: a reader
/// of it learns nothing of its statements.
const BUILT_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// The texts one run builds, found by a hash of the text four bits a
/// level, each with the parse its readers hold. Insert-only.
#[derive(Default)]
struct BuiltTexts {
    root: BuiltSlots,
    /// Bytes of text held, of [`BUILT_TEXT_BYTES`].
    held: std::cell::Cell<usize>,
}

#[derive(Default)]
struct BuiltSlots([std::cell::OnceCell<Box<BuiltNode>>; 16]);

struct BuiltNode {
    text: String,
    /// What of the text is known only when the script runs.
    unknown: Vec<lexer::token::Span>,
    /// The text's parse, while a reader holds it.
    parse: std::cell::RefCell<std::rc::Weak<BuiltText>>,
    /// The texts whose hash this node's path also leads to.
    below: BuiltSlots,
}

impl BuiltTexts {
    /// The parse of `text` around `unknown`: the one a reader holds, else
    /// made by `parse`; `None` where they are met first past
    /// [`BUILT_TEXT_BYTES`].
    fn get_or_parse(
        &self,
        text: &str,
        unknown: &[lexer::token::Span],
        parse: &dyn Fn(&str) -> Option<ast::AstScript>,
    ) -> Option<std::rc::Rc<BuiltText>> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        text.hash(&mut hasher);
        let mut hash = hasher.finish();
        let mut slots = &self.root;
        loop {
            let slot = &slots.0[(hash & 0xF) as usize];
            let node = match slot.get() {
                Some(node) => node,
                None => {
                    let held = self.held.get() + text.len();
                    if held > BUILT_TEXT_BYTES {
                        return None;
                    }
                    self.held.set(held);
                    slot.get_or_init(|| {
                        Box::new(BuiltNode {
                            text: text.to_string(),
                            unknown: unknown.to_vec(),
                            parse: std::cell::RefCell::default(),
                            below: BuiltSlots::default(),
                        })
                    })
                }
            };
            if node.text == text && node.unknown == unknown {
                if let Some(held) = node.parse.borrow().upgrade() {
                    return Some(held);
                }
                let built = std::rc::Rc::new(BuiltText {
                    text: text.to_string(),
                    script: parse(text),
                });
                *node.parse.borrow_mut() = std::rc::Rc::downgrade(&built);
                return Some(built);
            }
            slots = &node.below;
            hash >>= 4;
        }
    }
}

impl DynamicBodies {
    /// The SQL text the string literals `fold` holds as the dynamic SQL
    /// the script `src` runs, read under `dialect` with the whole budget,
    /// its texts kept for analysis where it is `analysed`, each report of
    /// them withholding `withheld`; `deciding`, where given, the relation
    /// reading of the script, which decides what the text of each run it
    /// met writes ([`MetRun`]).
    fn read(
        src: &str,
        fold: &ScriptContextFold,
        dialect: &dialect::DialectRef,
        withheld: &template::WithheldTexts,
        analysed: bool,
        deciding: Option<(&mut RelationReading<'_>, &[MetRun])>,
    ) -> Self {
        let run = std::rc::Rc::new(RunReading {
            dialect: dialect.clone(),
            budget: std::cell::Cell::new(BodyBudget::FULL),
            built: BuiltTexts::default(),
            withheld: withheld.clone(),
        });
        Self::read_at(src, fold, 0, run, analysed, deciding)
    }

    /// A reading of no SQL text, under `dialect`: what it lends is the parse
    /// of each text built ([`Self::built`]), for an analysis of text no
    /// script runs (a routine another script of a run defines), each report
    /// of it withholding `withheld`.
    pub fn lending(dialect: &dialect::DialectRef, withheld: &template::WithheldTexts) -> Self {
        let run = std::rc::Rc::new(RunReading {
            dialect: dialect.clone(),
            budget: std::cell::Cell::new(BodyBudget::FULL),
            built: BuiltTexts::default(),
            withheld: withheld.clone(),
        });
        Self::read_literals(
            "",
            &[],
            &std::collections::BTreeSet::new(),
            0,
            run,
            false,
            None,
        )
    }

    fn read_at(
        src: &str,
        fold: &ScriptContextFold,
        depth: usize,
        run: std::rc::Rc<RunReading>,
        analysed: bool,
        deciding: Option<(&mut RelationReading<'_>, &[MetRun])>,
    ) -> Self {
        Self {
            routine_runs: fold.routine_runs.clone(),
            ..Self::read_literals(
                src,
                &fold.dynamic_sql_literals,
                &fold.run_as_written,
                depth,
                run,
                analysed,
                deciding,
            )
        }
    }

    /// The names the text of the literal at `literal`, which a statement of
    /// the script runs whole, gives, as decided where the statement runs;
    /// `None` where no relation reading met that statement.
    fn run_names(&self, literal: lexer::token::Span) -> Option<&facts::secrets::ColumnNames> {
        self.run_names.get(&(literal.start, literal.end))
    }

    /// Each argument of a call in the script that a routine of the dialect
    /// runs as SQL ([`dialect::Dialect::system_routine`]), with the
    /// statement that makes the call.
    pub fn routine_runs(&self) -> &[RoutineRun] {
        &self.routine_runs
    }

    /// Each literal the script runs a run of which was read, with the parts
    /// of it a report masks where it quotes the literal's SQL text.
    fn run_texts(&self) -> impl Iterator<Item = (lexer::token::Span, &[lexer::token::Span])> {
        self.run_texts.iter().map(|((start, end), masked)| {
            (
                lexer::token::Span {
                    start: *start,
                    end: *end,
                },
                masked.as_slice(),
            )
        })
    }

    /// Notes what a report masks of the literal at `literal` where one run
    /// of it, read, is quoted: what every run read finds is masked.
    fn note_run_text(&mut self, literal: lexer::token::Span, masked: Vec<lexer::token::Span>) {
        self.run_texts
            .entry((literal.start, literal.end))
            .or_default()
            .extend(masked);
    }

    /// `text`, a value written into SQL text the script runs, as a report
    /// quotes it: as written, each value the run withholds that it uses as
    /// a value masked (`text_secrets`).
    pub fn quoted_operand(&self, text: &str) -> String {
        text_secrets(
            None,
            text,
            self.run.dialect.as_ref(),
            None,
            &self.run.withheld,
        )
        .quote_fixed(text)
    }

    /// The render of `text`, SQL text this reading reads, for its analysis:
    /// as written, withholding what the run withholds.
    fn body_render(&self, text: String) -> template::RenderArtifacts {
        template::RenderArtifacts {
            withheld: self.run.withheld.clone(),
            ..template::RenderArtifacts::raw(text)
        }
    }

    /// The SQL text `literals`, literals of `src` a script runs, are, read
    /// `depth` levels inside dynamic SQL; `run_as_written` are those run as
    /// written. Where `deciding` is given, the relation reading there
    /// decides what the text of each run of `src` it met writes: from the
    /// parse made here, else from its own ([`RelationReading::decide_unread`]).
    fn read_literals(
        src: &str,
        literals: &[ir::dynamic_sql::ExecutedLiteral],
        run_as_written: &std::collections::BTreeSet<(u32, u32)>,
        depth: usize,
        run: std::rc::Rc<RunReading>,
        analysed: bool,
        deciding: Option<(&mut RelationReading<'_>, &[MetRun])>,
    ) -> Self {
        let dialect = run.dialect.clone();
        let dialect = dialect.as_ref();
        let mut out = Self {
            depth,
            run,
            analysed,
            unparsed: Vec::new(),
            run_texts: std::collections::BTreeMap::new(),
            comment_spans: Vec::new(),
            read: std::collections::BTreeMap::new(),
            run_names: std::collections::BTreeMap::new(),
            routine_runs: Vec::new(),
            run_binds: std::collections::BTreeMap::new(),
        };
        // The runs met, by the literal each runs.
        let (mut decider, met_runs) = match deciding {
            Some((decider, met)) => (Some(decider), met),
            None => (None, &[][..]),
        };
        let mut met: std::collections::BTreeMap<(u32, u32), Vec<&MetRun>> =
            std::collections::BTreeMap::new();
        for run in met_runs {
            met.entry((run.literal.start, run.literal.end))
                .or_default()
                .push(run);
        }
        // A literal run by two statements is read once, and decoded once for
        // every run that holds a part of it.
        let mut seen: std::collections::BTreeSet<(u32, u32)> = std::collections::BTreeSet::new();
        let mut decoded = DecodedLiterals::new();
        for executed in literals {
            match executed {
                // The whole text run: its statements, and the SQL they run.
                ir::dynamic_sql::ExecutedLiteral::Whole(literal) => {
                    if !seen.insert((literal.start, literal.end)) {
                        continue;
                    }
                    let Some((text, map)) = src
                        .get(literal.start as usize..literal.end as usize)
                        .and_then(|raw| {
                            ir::span_extract::decode_string_literal_text_with_map_in(raw, dialect)
                        })
                    else {
                        continue;
                    };
                    let outer = |span: lexer::token::Span| match (
                        map.get(span.start as usize),
                        map.get(span.end as usize),
                    ) {
                        (Some(start), Some(end)) => Some(lexer::token::Span {
                            start: literal.start + start,
                            end: literal.start + end,
                        }),
                        (Some(_), None) | (None, Some(_)) | (None, None) => None,
                    };
                    // The text is lexed once for everything the reading takes of it.
                    let tokens = lex_body(&text, dialect);
                    out.comment_spans
                        .extend(lexer::comment_spans(&tokens).into_iter().filter_map(outer));
                    // Only text run as written is a statement sequence; a literal
                    // a variable is built from is a piece of one.
                    let as_written = run_as_written.contains(&(literal.start, literal.end));
                    let runs = met.get(&(literal.start, literal.end));
                    let (script, tokens) = match out.parse(&text, tokens, dialect) {
                        BodyParse::Parsed(script, tokens) => (script, tokens),
                        BodyParse::Failed => {
                            if as_written {
                                out.unparsed.push(*literal);
                            }
                            if let Some((decider, runs)) = decider.as_deref_mut().zip(runs) {
                                let (names, _) = decider.decide_read(runs, &text, None);
                                out.run_names.insert((literal.start, literal.end), names);
                            }
                            continue;
                        }
                        BodyParse::NotRead => continue,
                    };
                    let kept = analysed && holds_a_statement(&script, &tokens);
                    drop(tokens);
                    // The names the text gives, decided from this parse
                    // where a statement met runs it; the runs it holds,
                    // decided as its own literals are read.
                    let decided = decider
                        .as_deref_mut()
                        .zip(runs)
                        .map(|(decider, runs)| decider.decide_read(runs, &text, Some(&script)));
                    let body_fold = script_context_fold(&script, &text, dialect);
                    let inner = decider
                        .as_deref_mut()
                        .zip(decided.as_ref())
                        .map(|(decider, (_, inner))| (decider, inner.as_slice()));
                    let bodies = Self::read_at(
                        &text,
                        &body_fold,
                        depth + 1,
                        out.run.clone(),
                        analysed,
                        inner,
                    );
                    // The secrets of the text and of the SQL text it runs,
                    // each mapped back; the literal's whole content where
                    // one does not map.
                    let (masked, binds) = masked_in_literal(
                        &script,
                        &text,
                        &map,
                        *literal,
                        dialect,
                        Some(&bodies),
                        &out.run.withheld,
                    );
                    let masked = masked.unwrap_or_else(|| {
                        vec![lexega_syntax::secrets::string_literal_content(
                            *literal, src, dialect,
                        )]
                    });
                    out.note_run_text(*literal, masked);
                    if !binds.is_empty() {
                        out.run_binds.insert((literal.start, literal.end), binds);
                    }
                    if let Some((mut names, inner)) = decided {
                        for run in &inner {
                            if let Some(theirs) = bodies.run_names(run.literal) {
                                names.merge(theirs);
                            }
                        }
                        out.run_names.insert((literal.start, literal.end), names);
                    }
                    out.comment_spans
                        .extend(bodies.comment_spans.iter().copied().filter_map(outer));
                    let own_unparsed = if as_written {
                        flat_stmts_for_rules(&script)
                            .into_iter()
                            .flat_map(unparsed_spans)
                            .collect()
                    } else {
                        Vec::new()
                    };
                    out.unparsed.extend(
                        own_unparsed
                            .into_iter()
                            .chain(bodies.unparsed.iter().copied())
                            .map(|span| outer(span).unwrap_or(*literal)),
                    );
                    if kept {
                        out.read.insert(
                            (literal.start, literal.end),
                            RunBody {
                                text,
                                map,
                                fold: body_fold,
                                bodies,
                            },
                        );
                    }
                }
                // Pieces of a statement, cut anywhere: their text joined,
                // read for its comments and its secrets. Literals the script
                // writes are read once and not charged; inside SQL text it
                // runs, they are charged to the budget.
                ir::dynamic_sql::ExecutedLiteral::Run(parts) => {
                    let joined = JoinedRun::of(src, parts, dialect, &mut decoded);
                    out.comment_spans.extend(joined.comment_spans(dialect));
                    // Quoted literals alone are values written into text
                    // the run does not hold: no statement is there to read.
                    let read = depth < BodyBudget::MAX_DEPTH
                        && parts.iter().any(|part| !part.quoted)
                        && !joined.text.trim().is_empty()
                        && (depth == 0 || out.charge(&joined.text));
                    if let Some(first) = parts.first().filter(|_| read) {
                        let masked = joined.secrets(dialect, &out.run.withheld);
                        out.note_run_text(first.literal, masked);
                    }
                }
            }
        }
        // A run met whose text was not parsed here (past the depth or the
        // budget, or not read as SQL text this text runs) is decided from
        // the relation reading's own parse.
        if let Some(decider) = decider {
            for (literal, runs) in &met {
                if !out.run_names.contains_key(literal) {
                    let names = decider.decide_unread(runs, src);
                    out.run_names.insert(*literal, names);
                }
            }
        }
        out
    }

    /// `text`, one level deeper than this reading, parsed under `dialect`
    /// from `tokens`, the tokens it lexes to; not read where it is blank or
    /// past the depth. Text inside SQL text the script runs is charged to
    /// the budget, and not read past it; a literal the script writes is
    /// read once, in time linear in the script, and is not charged.
    fn parse(
        &self,
        text: &str,
        tokens: Vec<lexer::Token>,
        dialect: &dyn dialect::Dialect,
    ) -> BodyParse {
        if self.depth >= BodyBudget::MAX_DEPTH
            || text.trim().is_empty()
            || (self.depth > 0 && !self.charge(text))
        {
            return BodyParse::NotRead;
        }
        match parse_body(text, &tokens, dialect) {
            Some(script) => BodyParse::Parsed(script, tokens),
            None => BodyParse::Failed,
        }
    }

    /// Charge one body of `text`'s length to the budget: `false` past it,
    /// where nothing is charged.
    fn charge(&self, text: &str) -> bool {
        BodyBudget::charge(&self.run.budget, text)
    }

    /// The parse of SQL text `text` the script or the SQL it runs builds,
    /// read as this run reads: lent to every reader, at any level, while one
    /// holds it, and freed when none does. It is not charged to the budget,
    /// and a level past the depth reads it too. `None` where `text` is
    /// blank, or met first once the run holds `BUILT_TEXT_BYTES` of built
    /// text.
    pub fn built(&self, text: &str) -> Option<std::rc::Rc<BuiltText>> {
        self.built_around(text, &[])
    }

    /// [`Self::built`] of `text`, where each of `unknown` stands for what is
    /// written there when the script runs
    /// ([`parser::try_parse_script_with_unknown_text`]).
    pub fn built_around(
        &self,
        text: &str,
        unknown: &[lexer::token::Span],
    ) -> Option<std::rc::Rc<BuiltText>> {
        if text.trim().is_empty() {
            return None;
        }
        let dialect = self.run.dialect.as_ref();
        self.run.built.get_or_parse(text, unknown, &|text| {
            let tokens = crate::ir::normalize::tokenize_in_force(text, dialect).tokens;
            parser::try_parse_script_with_unknown_text(text, &tokens, dialect, unknown).ok()
        })
    }

    /// The analysis by `reasoning`, under `config`, of the text the string
    /// literal at `literal` runs, its text parsed again as the reading parsed
    /// it, the SQL text it runs in turn read with it; with the text, the
    /// offset in the literal of each of its bytes and of its end, and the
    /// span in the text of each secret the analysis found. `None`
    /// where the text was not parsed, holds no statement that parses cut
    /// from the rest where the literal cuts it, or could not be analysed.
    pub fn analyze_literal(
        &self,
        literal: lexer::token::Span,
        reasoning: &dyn facts::reasoning::Reasoning,
        config: &analyzer::AnalysisConfig,
    ) -> Option<(
        analyzer::AnalysisReport,
        &str,
        &[u32],
        Vec<lexer::token::Span>,
    )> {
        let body = self.read.get(&(literal.start, literal.end))?;
        let dialect = self.run.dialect.as_ref();
        let tokens = crate::ir::normalize::tokenize_in_force(&body.text, dialect).tokens;
        let script = parse_body(&body.text, &tokens, dialect)?;
        drop(tokens);
        let report = analyze_with_run_bodies(
            &self.body_render(body.text.clone()),
            &script,
            Some((&body.fold, &body.bodies)),
            config,
            None,
            None,
            None,
            None,
            None,
            reasoning,
            false,
            None,
        )
        .ok()?;
        Some((
            report.0,
            body.text.as_str(),
            body.map.as_slice(),
            report.2.masked_runs,
        ))
    }

    /// The analysis by `reasoning`, under `config`, of the SQL text
    /// `built` the script builds and runs ([`Self::built`]), one level
    /// deeper than the text this reading is of: charged to the budget, and
    /// analysed where every statement of it parses, the SQL text it runs in
    /// turn read with it; with the span in `built`'s text of each secret the
    /// analysis found. `None` past the depth or the budget.
    pub fn analyze_built(
        &self,
        built: &BuiltText,
        reasoning: &dyn facts::reasoning::Reasoning,
        config: &analyzer::AnalysisConfig,
    ) -> Option<(analyzer::AnalysisReport, Vec<lexer::token::Span>)> {
        if self.depth >= BodyBudget::MAX_DEPTH || !self.charge(&built.text) {
            return None;
        }
        let script = built.script.as_ref()?;
        if script.stmts.is_empty() || script.stmts.iter().any(is_unparsed_statement) {
            return None;
        }
        let text = built.text.as_str();
        let dialect = config.dialect.clone().unwrap_or_else(dialect::snowflake);
        let fold = script_context_fold(script, text, dialect.as_ref());
        let bodies = Self::read_at(
            text,
            &fold,
            self.depth + 1,
            self.run.clone(),
            self.analysed,
            None,
        );
        analyze_with_run_bodies(
            &self.body_render(text.to_string()),
            script,
            Some((&fold, &bodies)),
            config,
            None,
            None,
            None,
            None,
            None,
            reasoning,
            false,
            None,
        )
        .ok()
        .map(|(report, _, quoted)| (report, quoted.masked_runs))
    }

    /// Charge one statement reporting the findings of a body it runs:
    /// `false` past the budget, where its body's findings are not secrets.
    pub fn charge_sink(&self) -> bool {
        let mut left = self.run.budget.get();
        if left.sinks == 0 {
            return false;
        }
        left.sinks -= 1;
        self.run.budget.set(left);
        true
    }
}

#[cfg(test)]
std::thread_local! {
    /// How many texts of string literals a script runs this thread has
    /// parsed.
    static BODY_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many texts of string literals a script runs this thread has parsed.
#[cfg(test)]
fn body_parses() -> usize {
    BODY_PARSES.with(std::cell::Cell::get)
}

#[cfg(test)]
std::thread_local! {
    /// How many texts of string literals a script runs this thread has
    /// lexed for the run's reading of them.
    static BODY_LEXINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many texts of string literals a script runs this thread has lexed
/// for the run's reading of them.
#[cfg(test)]
fn body_lexings() -> usize {
    BODY_LEXINGS.with(std::cell::Cell::get)
}

/// The tokens `dialect`'s lexer reads the text of a string literal a script
/// runs as, for the run's reading of it.
fn lex_body(text: &str, dialect: &dyn dialect::Dialect) -> Vec<lexer::Token> {
    #[cfg(test)]
    BODY_LEXINGS.with(|lexings| lexings.set(lexings.get() + 1));
    crate::ir::normalize::tokenize_in_force(text, dialect).tokens
}

/// The text of a string literal a script runs, parsed under `dialect` from
/// `tokens`, the tokens it lexes to; `None` where it does not parse.
fn parse_body(
    text: &str,
    tokens: &[lexer::Token],
    dialect: &dyn dialect::Dialect,
) -> Option<ast::AstScript> {
    #[cfg(test)]
    BODY_PARSES.with(|parses| parses.set(parses.get() + 1));
    parser::try_parse_script_with_dialect(text, tokens, dialect).ok()
}

/// What [`DynamicBodies::parse`] made of a text.
enum BodyParse {
    /// Not parsed: blank, or past the depth or the budget.
    NotRead,
    /// It does not parse.
    Failed,
    /// Its parse, with the tokens it was read from.
    Parsed(ast::AstScript, Vec<lexer::Token>),
}

/// Whether the routine `stmt` defines runs what is not established: its
/// body is in a language the dialect does not read as SQL, no statement of
/// it was read, it holds text in no statement, or one of its statements, at
/// any depth, does not parse.
pub fn definition_unread(stmt: &ast::AstStmt) -> bool {
    if let ast::AstStmt::CreateProcedure(procedure) = stmt {
        match procedure.language {
            ast::AstRoutineLanguage::Sql => {}
            ast::AstRoutineLanguage::Other(_) => return true,
        }
    }
    if !stmt.unread().is_empty() {
        return true;
    }
    let mut read = false;
    for body in stmt.bodies() {
        for inner in body.stmts {
            read = true;
            let mut held = Vec::new();
            flatten_stmts_for_rules(inner, &mut held);
            if held.iter().any(|held| kept_as_written(held)) {
                return true;
            }
        }
    }
    !read
}

/// Whether the parser kept `stmt` as written, reading nothing of what it
/// does: a statement that does not parse, or a block's statement read as
/// no assignment (`EXEC p @v` in a MySQL or BigQuery block).
fn kept_as_written(stmt: &ast::AstStmt) -> bool {
    coverage_class(stmt) == CoverageClass::Skipped
        || matches!(
            stmt,
            ast::AstStmt::Assign {
                assign_op_span: None,
                ..
            }
        )
}

fn is_unparsed_statement(stmt: &ast::AstStmt) -> bool {
    matches!(
        stmt,
        ast::AstStmt::OpaqueContent { .. } | ast::AstStmt::Error { .. }
    )
}

/// Whether the text a string literal runs, parsed to `script` from
/// `tokens`, holds a statement that parses, cut from the rest where the
/// literal cuts it. The literal is SQL the script runs, read statement by
/// statement as a script is. A statement that parses straight after one
/// that does not, with no `;` before it, is the parser's recovery, not the
/// literal's: such a text is a fragment (`col1, col2, drop table x`) or data
/// (a file path `C:\…\drop table.sql`), and holds none.
fn holds_a_statement(script: &ast::AstScript, tokens: &[lexer::Token]) -> bool {
    // The tokens are in source order: those ending by `start` lead the list.
    let cut_before = |start: u32| {
        tokens[..tokens.partition_point(|t| t.span.end <= start)]
            .iter()
            .rev()
            .filter(|t| {
                !matches!(
                    t.kind,
                    lexer::TokenKind::LineComment
                        | lexer::TokenKind::BlockComment
                        | lexer::TokenKind::Eof
                )
            })
            .map(|t| {
                matches!(
                    t.kind,
                    lexer::TokenKind::Punctuation(lexer::Punctuation::Semi)
                )
            })
            .next()
            .unwrap_or(true)
    };
    let mut parsed = false;
    let mut after_unparsed = false;
    for stmt in &script.stmts {
        if is_unparsed_statement(stmt) {
            after_unparsed = true;
            continue;
        }
        if after_unparsed && !cut_before(stmt.span().start) {
            return false;
        }
        after_unparsed = false;
        parsed = true;
    }
    parsed
}
/// Each string literal decoded, with the source offset of each decoded
/// byte, by its span; `None` for one that does not decode.
type DecodedLiterals = std::collections::BTreeMap<(u32, u32), Option<(String, Vec<u32>)>>;

/// The SQL text a run of literal operands makes ([`ir::dynamic_sql::RunPart`]):
/// the text of each part, decoded (once per literal, in a
/// [`DecodedLiterals`]), joined in order.
struct JoinedRun {
    text: String,
    /// For each part, where its text starts in `text`, and the source
    /// offset of each of its bytes and of its end.
    pieces: Vec<(usize, Vec<u32>)>,
}

impl JoinedRun {
    /// The text `parts`, of `src` read under `dialect`, join into.
    fn of(
        src: &str,
        parts: &[ir::dynamic_sql::RunPart],
        dialect: &dyn dialect::Dialect,
        decoded_literals: &mut DecodedLiterals,
    ) -> Self {
        let mut text = String::new();
        let mut pieces: Vec<(usize, Vec<u32>)> = Vec::new();
        for part in parts {
            let literal = part.literal;
            let Some(raw) = src.get(literal.start as usize..literal.end as usize) else {
                continue;
            };
            if part.quoted {
                // The literal as written, quotes and all.
                pieces.push((text.len(), (literal.start..=literal.end).collect()));
                text.push_str(raw);
                continue;
            }
            let Some((decoded, map)) = decoded_literals
                .entry((literal.start, literal.end))
                .or_insert_with(|| {
                    ir::span_extract::decode_string_literal_text_with_map_in(raw, dialect)
                })
                .as_ref()
            else {
                continue;
            };
            let at = |k: usize| literal.start + map[k];
            let (from, to) = match part.within {
                None => (0, decoded.len()),
                Some(within) => ir::dynamic_sql::decoded_range(decoded, map, literal.start, within),
            };
            pieces.push((text.len(), (from..=to).map(at).collect()));
            text.push_str(&decoded[from..to]);
        }
        Self { text, pieces }
    }

    /// `span`, a span of the joined text, onto `into` as the source spans
    /// of the parts it falls in.
    fn map_back(&self, span: lexer::token::Span, into: &mut Vec<lexer::token::Span>) {
        let (start, end) = (span.start as usize, span.end as usize);
        // The parts the span falls in, from the first that ends after its start.
        let first = self
            .pieces
            .partition_point(|(offset, sources)| offset + sources.len() - 1 <= start);
        for (offset, sources) in self.pieces[first..]
            .iter()
            .take_while(|(offset, _)| *offset < end)
        {
            let len = sources.len() - 1;
            let from = start.max(*offset);
            let to = end.min(offset + len);
            if from < to {
                into.push(lexer::token::Span {
                    start: sources[from - offset],
                    end: sources[to - offset],
                });
            }
        }
    }

    /// The comments the lexer reads in the text ([`lexer::comment_spans`]),
    /// mapped back.
    fn comment_spans(&self, dialect: &dyn dialect::Dialect) -> Vec<lexer::token::Span> {
        let tokens = crate::ir::normalize::tokenize_in_force(&self.text, dialect).tokens;
        let mut out = Vec::new();
        for span in lexer::comment_spans(&tokens) {
            self.map_back(span, &mut out);
        }
        out
    }

    /// The secrets of the text where it parses as SQL statements
    /// ([`text_secrets`], [`standalone_plan_secrets`]), each value of
    /// `withheld` among it, mapped back.
    fn secrets(
        &self,
        dialect: &dyn dialect::Dialect,
        withheld: &template::WithheldTexts,
    ) -> Vec<lexer::token::Span> {
        let tokens = crate::ir::normalize::tokenize_in_force(&self.text, dialect).tokens;
        let Some(script) = parse_body(&self.text, &tokens, dialect) else {
            return Vec::new();
        };
        let secrets = text_secrets(Some(&script), &self.text, dialect, None, withheld);
        secrets.add(&standalone_plan_secrets(&script, &self.text, dialect).secrets);
        let mut out = Vec::new();
        for span in secrets.masked_spans() {
            self.map_back(span, &mut out);
        }
        out
    }
}

/// The analysed text as a report quotes it: the source with every span the
/// report masks overwritten byte for byte, and the comments the lexer read
/// in it, which no quote reproduces. Every preview, statement prefix and
/// trace preview of a report is cut from it.
#[derive(Clone, Copy)]
struct QuotedSource<'a> {
    text: &'a str,
    /// In source order, none overlapping another.
    comments: &'a [lexer::token::Span],
    /// What `text` overwrites, in source order, none touching another:
    /// each printed as one mask ([`facts::secrets::masked_fixed`]).
    masked: &'a [lexer::token::Span],
}

impl<'a> QuotedSource<'a> {
    /// The text from `start` to `end`, each comment in it left out with the
    /// whitespace around it, one space standing where it separated two
    /// tokens. `None` where a bound is not a char boundary of the text.
    fn text(&self, start: usize, end: usize) -> Option<Cow<'a, str>> {
        let text = self.text;
        let piece = |from: usize, to: usize| -> Option<Cow<'a, str>> {
            text.get(from..to)?;
            Some(facts::secrets::masked_fixed(text, from, to, self.masked))
        };
        let first = self
            .comments
            .partition_point(|comment| comment.end as usize <= start);
        let mut within = self.comments[first..]
            .iter()
            .take_while(|comment| (comment.start as usize) < end)
            .peekable();
        if within.peek().is_none() {
            return piece(start, end);
        }
        let mut out = String::with_capacity(end.saturating_sub(start));
        let mut at = start;
        for comment in within {
            let from = (comment.start as usize).clamp(at, end);
            let to = (comment.end as usize).clamp(from, end);
            out.push_str(&piece(at, from)?);
            out.truncate(out.trim_end().len());
            let rest = text.get(to..end)?;
            at = end - rest.trim_start().len();
            if !out.is_empty() && at < end {
                out.push(' ');
            }
        }
        out.push_str(&piece(at, end)?);
        Some(Cow::Owned(out))
    }

    /// A finding's preview of the statement at `span`: its words on one line,
    /// to 80 characters. Whitespace is collapsed before the text is cut, so
    /// re-indenting a statement leaves its preview, and the fingerprint read
    /// from it, as they were.
    fn finding_preview(&self, span: lexer::token::Span) -> Option<String> {
        let start = (span.start as usize).min(self.text.len());
        let end = (span.end as usize).min(self.text.len());
        self.text(start, end).map(|text| {
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(80)
                .collect()
        })
    }

    /// A trace's preview of the statement at `span`: its words on one line,
    /// to 80 characters and an ellipsis.
    fn statement_preview(&self, span: lexer::token::Span) -> String {
        const PREVIEW_LEN: usize = 80;
        let start = (span.start as usize).min(self.text.len());
        let end = (span.end as usize).min(self.text.len()).max(start);
        let raw = self.text(start, end).unwrap_or_default();
        let trimmed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if trimmed.chars().count() <= PREVIEW_LEN {
            trimmed
        } else {
            let truncated: String = trimmed.chars().take(PREVIEW_LEN).collect();
            format!("{}…", truncated)
        }
    }

    /// The first line of the first `max` bytes of the statement at `span`,
    /// its comments left out, trimmed.
    fn prefix(&self, span: lexer::token::Span, max: usize) -> String {
        let start = floor_char_boundary(self.text, span.start as usize);
        let stop = (span.end as usize).min(self.text.len()).max(start);
        // Enough of the statement that `max` bytes are left once each comment
        // in it is left out.
        let mut end = (start + max).min(stop);
        let first = self
            .comments
            .partition_point(|comment| comment.end as usize <= start);
        for comment in &self.comments[first..] {
            if comment.start as usize >= end || end == stop {
                break;
            }
            end = (end + (comment.end - comment.start) as usize).min(stop);
        }
        let end = floor_char_boundary(self.text, end).max(start);
        let text = self.text(start, end).unwrap_or_default();
        let cut = floor_char_boundary(&text, max.min(text.len()));
        text[..cut].lines().next().unwrap_or("").trim().to_string()
    }
}

/// The facts the DDL families derive for `stmt`, read with `ddl`, onto
/// `out`: none for a statement no DDL family reads, one for most, and one
/// per sink a call of a routine reaches. `stmt` is read with the function
/// catalog in force at its start; `facts_out` is told of a DDL target no
/// catalog is asked for.
fn ddl_statement_facts(
    stmt: &ast::AstStmt,
    ddl: &DdlReading<'_>,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
    mut facts_out: Option<&mut StatementFactsSink<'_>>,
    out: &mut Vec<facts::StatementFacts>,
    only: Option<FamilyReader>,
) {
    let DdlReading {
        sql,
        placeholders,
        fold,
        functions,
        reasoning,
        query,
        handlers: _,
        routine_calls: _,
    } = *ddl;
    // Dynamic-SQL argument classifier over the whole script: a bare
    // variable argument resolves to the shape it was assigned, so
    // via-variable injection patterns classify as the built shape.
    let dynamic_sql = script_reasoning.dynamic_sql();
    // The texts its variables hold name what `IDENTIFIER($v)` names.
    let _values = fold.enter_statement(stmt.span().start);
    let function_catalog = functions.at(stmt.span().start);
    let family = ddl_family(stmt, sql, placeholders);
    if only.is_some_and(|reader| family.reader() != reader) {
        return;
    }
    if !family.unread().is_empty() {
        if let Some(sink) = facts_out.as_deref_mut() {
            sink.record_read_in_part(stmt.span());
        }
    }
    match family {
        DdlFamily::Stage(plan) => {
            let mut facts = facts::extract::derive_facts_from_stage_plan(&plan, sql);
            // A COPY INTO <location> or an UNLOAD: the columns its source
            // unloads out of the warehouse, each classified as the query it
            // reads is.
            if let ast::AstStmt::CopyIntoLocation {
                source: Some(src), ..
            }
            | ast::AstStmt::Unload {
                source: Ok(src), ..
            } = stmt
            {
                let exported = unload_query_facts(src, query)
                    .and_then(|read| read.query)
                    .map(|read| script_reasoning.exported_columns(&read))
                    .unwrap_or_default();
                if let Some(stage) = facts.ddl.as_mut().and_then(|d| d.stage.as_mut()) {
                    stage.exported_columns = exported;
                }
            }
            out.push(facts);
        }
        DdlFamily::DynamicTable(plan) => {
            let facts = facts::extract::derive_facts_from_dynamic_table_plan(&plan, sql);
            out.push(facts);
        }
        // Each plan with the name the statement's existing table carries.
        DdlFamily::Table(plan, existing_name) => {
            if let Some(sink) = facts_out {
                if existing_name
                    .is_some_and(|name| !ir::lower::names_a_catalog_object(name.name_kind))
                {
                    sink.record_uncatalogued_ddl_target(stmt.span());
                }
            }
            let mut facts = facts::extract::derive_facts_from_table_plan(&plan, sql);
            // A table an earlier statement of the script made temporary; a
            // CREATE states its own. A `TRUNCATE` of a list truncates temporary
            // tables alone where each it lists is one.
            let start = stmt.span().start;
            let creates = matches!(stmt, ast::AstStmt::CreateTable(_));
            let targets = plan.tables();
            let made_temporary = !creates
                && !targets.is_empty()
                && targets.iter().all(|target| {
                    let named = crate::context::node_metadata::TableRef {
                        server: None,
                        db: target.db.clone(),
                        schema: target.schema.clone(),
                        name: target.name.clone(),
                        span: None,
                        unknown: None,
                    };
                    target.temporary
                        || query
                            .relations
                            .relations
                            .at(start)
                            .temporary(&named, &fold.session_context_at(start))
                });
            if made_temporary {
                if let Some(table) = facts.ddl.as_mut().and_then(|ddl| ddl.table.as_mut()) {
                    table.temporary = true;
                }
            }
            out.push(facts);
        }
        DdlFamily::TableMaintenance(plan) => {
            let facts = facts::extract::derive_facts_from_table_maintenance_plan(&plan, sql);
            out.push(facts);
        }
        // View DDL (cross-dialect CREATE / ALTER / DROP VIEW and
        // ALTER MATERIALIZED VIEW). Same dispatch-filter pattern as
        // `MssqlDdlKind` / `PgDdlKind` / `BqDdlKind`: the AST variant
        // resolves the [`facts::extract::ViewDdlKind`], `lower_ddl_stmt`
        // produces a generic [`ir::DdlPlan`], and
        // `derive_facts_from_view_ddl_plan` projects to public
        // `StatementFacts`. Drives VIEW-REPLACE / VIEW-CHG / VIEW-DROP
        // / VIEW-CASCADE-DROP.
        DdlFamily::View(kind) => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                let mut facts = facts::extract::derive_facts_from_view_ddl_plan(&plan, kind);
                // The view lowers through the generic DdlPlan, so the MySQL
                // security-context prelude (DEFINER / SQL SECURITY) and the
                // action of an ALTER are projected straight from the AST here
                // and attached to `ddl.view`.
                if let ast::AstStmt::CreateView(cv) = stmt {
                    if let Some(ddl) = facts.ddl.as_mut() {
                        ddl.view = facts::extract::project_view_prelude_facts(cv, sql);
                    }
                }
                if let ast::AstStmt::AlterView(av) = stmt {
                    if let Some(ddl) = facts.ddl.as_mut() {
                        let (view, new_owner) = facts::extract::project_alter_view_facts(av, sql);
                        ddl.view = Some(view);
                        ddl.new_owner = new_owner;
                    }
                }
                if let ast::AstStmt::AlterMaterializedView(mv) = stmt {
                    if let Some(ddl) = facts.ddl.as_mut() {
                        let (view, new_owner) =
                            facts::extract::project_alter_materialized_view_facts(mv, sql);
                        ddl.view = Some(view);
                        ddl.new_owner = new_owner;
                    }
                }
                out.push(facts);
            }
        }
        DdlFamily::Pipe(plan) => {
            let facts = facts::extract::derive_facts_from_pipe_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake TAG lifecycle. CREATE / ALTER / UNDROP arrive as
        // typed variants; DROP TAG arrives as a generic `AstStmt::Drop`
        // gated on the object type (same pattern as the view family).
        // Surfaces `ddl.tag.*` facts — masking-policy attach/detach,
        // allowed-value changes, propagation.
        DdlFamily::Tag(plan) => {
            let facts = facts::extract::derive_facts_from_tag_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake CREATE / ALTER / DROP FILE FORMAT — surfaces
        // `ddl.file_format.*` facts (recognized type, rename target).
        DdlFamily::FileFormat(plan) => {
            let facts = facts::extract::derive_facts_from_file_format_plan(&plan, sql);
            out.push(facts);
        }
        // ALTER SESSION SET / UNSET, SET, RESET: `ddl.session_parameter`.
        DdlFamily::Session(plan) => {
            let facts = facts::extract::derive_facts_from_session_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Stream(plan) => {
            let facts = facts::extract::derive_facts_from_stream_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake NETWORK RULE — the destinations/origins that network
        // policies and external-access integrations reference by name
        // (`ddl.network_rule.*`). DROP arrives as a generic Drop gated
        // on the two-word object type.
        DdlFamily::NetworkRule(plan) => {
            let mode = fold.network_rule_mode(&plan, stmt.span());
            let facts = facts::extract::derive_facts_from_network_rule_plan(&plan, sql, &mode);
            out.push(facts);
        }
        // Snowflake RESOURCE MONITOR — compute cost-governance object
        // (`ddl.resource_monitor.*`). Its triggers decide whether crossing
        // a credit-usage threshold halts compute or merely notifies. DROP
        // arrives as a generic Drop gated on the two-word object type.
        DdlFamily::ResourceMonitor(plan) => {
            let facts = facts::extract::derive_facts_from_resource_monitor_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake COMPUTE POOL — Snowpark Container Services compute
        // capacity (`ddl.compute_pool.*`). Its instance family and node
        // counts drive cost; DROP arrives as a generic Drop gated on the
        // two-word object type.
        DdlFamily::ComputePool(plan) => {
            let facts = facts::extract::derive_facts_from_compute_pool_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake GIT REPOSITORY — connects Snowflake to an external git
        // remote (`ddl.git_repository.*`); code from it runs via EXECUTE
        // IMMEDIATE FROM. DROP arrives as a generic Drop gated on the
        // two-word object type.
        DdlFamily::GitRepository(plan) => {
            let facts = facts::extract::derive_facts_from_git_repository_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake EXTERNAL FUNCTION — a UDF that ships row data to an
        // external HTTPS endpoint via an API integration (`ddl.external_function.*`),
        // a data-egress surface. ALTER/DROP route through the regular function
        // paths; only CREATE carries the egress recognition surface.
        DdlFamily::CreateExternalFunction(s) => {
            let plan = ir::lower_create_external_function_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_external_function_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake IMAGE REPOSITORY — SPCS container-image registry
        // (`ddl.image_repository.*`). DROP arrives as a generic Drop gated on
        // the two-word object type.
        DdlFamily::ImageRepository(plan) => {
            let facts = facts::extract::derive_facts_from_image_repository_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake STREAMLIT — Python-app object (`ddl.streamlit.*`); the
        // recognition surface is EXTERNAL_ACCESS_INTEGRATIONS (egress). DROP
        // arrives as a generic Drop gated on the object type.
        DdlFamily::Streamlit(plan) => {
            let facts = facts::extract::derive_facts_from_streamlit_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake SERVICE — SPCS container service (`ddl.service.*`); the
        // recognition surface is the compute-pool binding and
        // EXTERNAL_ACCESS_INTEGRATIONS (egress). DROP arrives as a generic Drop
        // gated on the object type.
        DdlFamily::Service(plan) => {
            let facts = facts::extract::derive_facts_from_service_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake NOTEBOOK — code-from-stage object (`ddl.notebook.*`); the
        // recognition surface is EXTERNAL_ACCESS_INTEGRATIONS (egress). DROP
        // arrives as a generic Drop gated on the object type.
        DdlFamily::Notebook(plan) => {
            let facts = facts::extract::derive_facts_from_notebook_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake SEMANTIC VIEW — a named model over base tables
        // (`ddl.semantic_view.*`); the recognition surface is the base-table
        // access surface. DROP SEMANTIC VIEW arrives as a generic Drop gated
        // on the object type.
        DdlFamily::SemanticView(plan) => {
            let facts = facts::extract::derive_facts_from_semantic_view_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake CORTEX SEARCH SERVICE — AI search index over a source
        // query (`ddl.cortex_search_service.*`); the recognition surface is the
        // embedding model and that a source query is indexed. DROP arrives as a
        // generic Drop gated on the object type.
        DdlFamily::CortexSearchService(plan) => {
            let facts = facts::extract::derive_facts_from_cortex_search_service_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake MCP servers, hosted (`ddl.mcp_server.*`, the tools its
        // specification lists) and external (`ddl.external_mcp_server.*`).
        DdlFamily::McpServer(plan) => {
            out.push(facts::extract::derive_facts_from_mcp_server_plan(
                &plan, sql,
            ));
        }
        // Snowflake Native Apps: APPLICATION PACKAGE (provider container,
        // `ddl.application_package.*`). DROP arrives as a generic Drop gated
        // on the object type.
        DdlFamily::ApplicationPackage(plan) => {
            let facts = facts::extract::derive_facts_from_application_package_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake Native Apps: APPLICATION (consumer-installed app,
        // `ddl.application.*`); the recognition surface is the install-source
        // provenance and DEBUG_MODE. DROP arrives as a generic Drop gated on
        // the object type.
        DdlFamily::Application(plan) => {
            let facts = facts::extract::derive_facts_from_application_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake LISTING — Marketplace / data-exchange exposure
        // (`ddl.listing.*`); the recognition surface is whether it is external
        // (public) and published. DROP arrives as a generic Drop gated on the
        // object type.
        DdlFamily::Listing(plan) => {
            let facts = facts::extract::derive_facts_from_listing_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake MANAGED ACCOUNT — reader account that consumes shares from
        // outside the org (`ddl.managed_account.*`). Admin credentials are
        // never carried.
        DdlFamily::ManagedAccount(plan) => {
            let facts = facts::extract::derive_facts_from_managed_account_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake CREATE / DROP ACCOUNT — org-level account provisioning
        // (recognition only). Distinct from ALTER ACCOUNT parameter changes.
        DdlFamily::OrgAccount(plan) => {
            let facts = facts::extract::derive_facts_from_org_account_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake client file commands: PUT / GET / REMOVE / LIST. The
        // operation kind is the recognition surface (GET = data egress to the
        // client; REMOVE = stage file deletion).
        DdlFamily::StageFileCommand(s) => {
            let plan = ir::lower_stage_file_command_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_stage_file_command_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake SECRET — credential-object lifecycle (`ddl.secret.*`).
        // Property names only; secret values are never carried. DROP
        // SECRET arrives as a generic Drop gated on the object type.
        DdlFamily::Secret(plan) => {
            let facts = facts::extract::derive_facts_from_secret_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake SHARE — consumer-account changes are the cross-account
        // exposure primitives (`ddl.share.*`). DROP SHARE arrives as a
        // generic Drop gated on the object type. GRANT … TO SHARE flows
        // through the privilege substrate, not here.
        DdlFamily::Share(plan) => {
            let facts = facts::extract::derive_facts_from_share_plan(&plan, sql);
            out.push(facts);
        }
        // Redshift datashare — dedicated plan path that surfaces typed
        // `ddl.datashare.*` facts.
        DdlFamily::Datashare(plan) => {
            let facts = facts::extract::derive_facts_from_datashare_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Schema(plan) => {
            let facts = facts::extract::derive_facts_from_schema_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Catalog(plan) => {
            let facts = facts::extract::derive_facts_from_catalog_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Use(plan) => {
            let facts = facts::extract::derive_facts_from_use_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Task(plan) => {
            let facts = facts::extract::derive_facts_from_task_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake ALERT — scheduled SQL condition+action run under the
        // owner's role (`ddl.alert.*`). Same risk shape as TASK. DROP
        // ALERT arrives as a generic Drop gated on the object type.
        DdlFamily::Alert(plan) => {
            let facts = facts::extract::derive_facts_from_alert_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake DATA METRIC FUNCTION lifecycle (`ddl.data_metric_function`).
        // The table attachment is on the ALTER TABLE side; this is the
        // CREATE/DROP of the function object. DROP arrives as a generic Drop
        // gated on the three-word object type.
        DdlFamily::Dmf(plan) => {
            let facts = facts::extract::derive_facts_from_data_metric_function_plan(&plan, sql);
            out.push(facts);
        }
        // Snowflake REPLICATION / FAILOVER GROUP (`ddl.replication_failover_group`).
        // ALLOWED_ACCOUNTS is the cross-account egress primitive. DROP arrives
        // as a generic Drop gated on the two-word object type, which also
        // resolves the group kind.
        DdlFamily::ReplGroup(plan) => {
            let facts =
                facts::extract::derive_facts_from_replication_failover_group_plan(&plan, sql);
            out.push(facts);
        }
        // Functions, a generic `DROP FUNCTION` among them.
        DdlFamily::Function(plan) => out.push(function_facts(stmt, plan, sql, script_reasoning)),
        DdlFamily::CreateFunction(f) => out.push(function_facts(
            stmt,
            ir::lower_create_function_to_function_plan(f, sql, script_reasoning),
            sql,
            script_reasoning,
        )),
        DdlFamily::CreateTableFunction(f) => out.push(function_facts(
            stmt,
            ir::lower_create_table_function_to_function_plan(f, sql, script_reasoning),
            sql,
            script_reasoning,
        )),
        // Procedures, a generic `DROP PROCEDURE` among them.
        DdlFamily::Procedure(plan) => out.push(procedure_facts(stmt, plan, sql, script_reasoning)),
        DdlFamily::CreateProcedure(p) => out.push(procedure_facts(
            stmt,
            ir::lower_create_procedure_to_procedure_plan(p, sql, script_reasoning),
            sql,
            script_reasoning,
        )),
        DdlFamily::Database(plan) => {
            let facts = facts::extract::derive_facts_from_database_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Warehouse(plan) => {
            let facts = facts::extract::derive_facts_from_warehouse_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::StorageCredential(plan) => {
            let facts = facts::extract::derive_facts_from_storage_credential_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Volume(plan) => {
            let facts = facts::extract::derive_facts_from_volume_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::ExternalLocation(plan) => {
            let facts = facts::extract::derive_facts_from_external_location_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::AbacPolicy(plan) => {
            out.push(facts::extract::derive_facts_from_abac_policy_plan(
                &plan, sql,
            ));
        }
        DdlFamily::Connection(plan) => {
            let facts = facts::extract::derive_facts_from_connection_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::MssqlCreateExternalDataSource(s) => {
            let plan = ir::lower_create_external_data_source_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_external_data_source_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::MssqlAlterExternalDataSource(s) => {
            let plan = ir::lower_alter_external_data_source_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_external_data_source_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::ForeignServer(plan) => {
            let facts = facts::extract::derive_facts_from_foreign_server_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::MssqlAlterServerConfiguration(s) => {
            let plan = ir::lower_mssql_alter_server_configuration_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_server_configuration_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::MysqlLoadData(s) => {
            let plan = ir::lower_mysql_load_data_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_mysql_load_data_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Event(plan) => {
            let facts = facts::extract::derive_facts_from_event_plan(&plan, sql);
            out.push(facts);
            // The DO body was flattened in as later entries, each read on
            // its own.
        }
        DdlFamily::CreateMysqlTrigger(s) => {
            let plan = ir::lower_create_mysql_trigger_to_plan(s, sql);
            let mut facts = facts::extract::derive_facts_from_trigger_create_plan(&plan, sql);
            // Its body is projected as a T-SQL trigger's is.
            let mut body = ir::procedure_plan::project_mysql_trigger_body(s, sql, script_reasoning);
            if let (Some(shape), Some(body_stmt)) = (body.as_mut(), s.body_stmt.as_deref()) {
                shape
                    .dynamic_sql_calls
                    .extend(script_reasoning.inter_procedural_calls(body_stmt, &[]));
            }
            if let Some(ddl) = facts.ddl.as_mut() {
                ddl.trigger_body = body
                    .as_ref()
                    .map(|body| facts::extract::project_procedure_body(body, sql));
            }
            out.push(facts);
            // The trigger body was flattened in as later entries, each read on
            // its own.
        }
        // T-SQL `CREATE` / `ALTER` / `CREATE OR ALTER TRIGGER`; its body was
        // flattened in as later entries, and is projected as a procedure's
        // body is, inter-procedural findings included.
        DdlFamily::CreateMssqlTrigger(s) => {
            let plan = ir::lower_ddl::lower_mssql_trigger_definition(s, sql);
            let or_alter = matches!(s.verb, ast::AstDefinitionVerb::CreateOrAlter);
            let mut body = ir::procedure_plan::project_mssql_trigger_body(s, sql, script_reasoning);
            if let Some(shape) = body.as_mut() {
                for body_stmt in &s.body {
                    shape
                        .dynamic_sql_calls
                        .extend(script_reasoning.inter_procedural_calls(body_stmt, &[]));
                }
            }
            if let Some(facts) = facts::extract::derive_facts_from_mssql_trigger_plan(
                &plan,
                or_alter,
                body.as_ref(),
                sql,
            ) {
                out.push(facts);
            }
        }
        DdlFamily::CreateForeignTable(s) => {
            let plan = ir::lower_create_foreign_table_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_foreign_table_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::ImportForeignSchema(s) => {
            let plan = ir::lower_import_foreign_schema_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_import_foreign_schema_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::UserMapping(plan) => {
            let facts = facts::extract::derive_facts_from_user_mapping_plan(&plan, sql);
            out.push(facts);
        }
        DdlFamily::Flow(plan) => {
            let facts = facts::extract::derive_facts_from_flow_plan(&plan, sql);
            out.push(facts);
        }
        // Tag the dialect-of-origin at the AST-variant match site —
        // each `AstStmt::*Policy` variant is constructed by exactly
        // one dialect's parser, so the variant itself carries the
        // dialect. The IR plan stays dialect-clean; the tag is
        // recovered here and threaded into the projection. Same
        // pattern as `PgDdlKind` / `MssqlDdlKind` for DDL statements.
        DdlFamily::Policy(plan, origin) => {
            let facts = facts::extract::derive_facts_from_policy_plan(&plan, origin, sql);
            out.push(facts);
        }
        DdlFamily::Integration(plan) => {
            let facts = facts::extract::derive_facts_from_integration_plan(&plan, sql);
            out.push(facts);
        }
        // Postgres DOMAIN DDL (CREATE / ALTER / DROP DOMAIN). The
        // DdlPlan covers many statement kinds; we filter to the PG
        // family here via the narrow [`facts::extract::PgDdlKind`]
        // enum so the downstream projection avoids a `_ =>` catch-all
        // on the wide public `StatementKind` taxonomy.
        DdlFamily::Pg(kind) => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                let facts = facts::extract::derive_facts_from_pg_ddl_plan(&plan, kind, sql);
                out.push(facts);
            }
        }
        // T-SQL BACKUP (data-protection utility — target Database/Log +
        // destination Disk/Url/Tape). Top-level `StatementFacts.mssql_backup`
        // (parallel to `pg_copy`) since BACKUP is not DDL. Drives
        // MSSQL-BACKUP-TO-URL / INFO-MSSQL-BACKUP.
        DdlFamily::MssqlBackup(s) => {
            let plan = ir::lower_backup_to_backup_plan(s, sql);
            let mut facts = facts::extract::derive_facts_from_backup_plan(&plan, sql);
            facts.ddl = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning)
                .map(|plan| facts::extract::ddl_of_plan(&plan, facts::ObjectKind::Database));
            out.push(facts);
        }
        // T-SQL DBCC (database console / maintenance command). Top-level
        // `StatementFacts.mssql_dbcc` (parallel to `mssql_backup`) since DBCC is
        // not DDL. The command verb is the recognition primitive; which command
        // is dangerous is a YAML verdict. Drives MSSQL-DBCC-SENSITIVE /
        // INFO-MSSQL-DBCC.
        DdlFamily::MssqlDbcc(s) => {
            let plan = ir::lower_dbcc_to_dbcc_plan(s, sql);
            let facts = facts::extract::derive_facts_from_dbcc_plan(&plan, sql);
            out.push(facts);
        }
        // T-SQL encryption-key activation (OPEN/CLOSE { MASTER | SYMMETRIC }
        // KEY). Top-level `StatementFacts.mssql_key_management` (parallel to
        // `mssql_dbcc`) since key activation is a session context switch, not
        // DDL. Verb + key kind + inline-password presence are the recognition
        // primitives; severity is a YAML verdict. Drives
        // MSSQL-KEY-OPEN-INLINE-PASSWORD / MSSQL-OPEN-MASTER-KEY /
        // INFO-MSSQL-KEY-MANAGEMENT.
        DdlFamily::MssqlKeyManagement(s) => {
            let plan = ir::lower_key_management_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_key_management_plan(&plan, sql);
            out.push(facts);
        }
        // T-SQL Row-Level Security (CREATE/ALTER SECURITY POLICY). Top-level
        // `StatementFacts.mssql_security_policy`. Verb + STATE + filter/block
        // predicate presence are the recognition primitives; the disabled-
        // control verdict is a YAML rule. Drives MSSQL-RLS-POLICY-DISABLED /
        // MSSQL-RLS-POLICY-CREATED-DISABLED / INFO-MSSQL-SECURITY-POLICY.
        DdlFamily::MssqlSecurityPolicy(s) => {
            let plan = ir::lower_security_policy_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_security_policy_plan(&plan, sql);
            out.push(facts);
        }
        // T-SQL key-material protection (BACKUP/RESTORE { SERVICE MASTER KEY |
        // MASTER KEY | CERTIFICATE | ASYMMETRIC KEY }). Top-level
        // `StatementFacts.mssql_key_backup`. Verb + key object + inline-password
        // presence are the recognition primitives; the root-key export/restore
        // and credential verdicts are YAML rules. Drives MSSQL-MASTER-KEY-EXPORT
        // / MSSQL-MASTER-KEY-RESTORE / MSSQL-KEY-BACKUP-INLINE-PASSWORD /
        // INFO-MSSQL-KEY-BACKUP.
        DdlFamily::MssqlKeyBackup(s) => {
            let plan = ir::lower_key_backup_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_key_backup_plan(&plan, sql);
            out.push(facts);
        }
        // T-SQL CLR assembly (CREATE/ALTER ASSEMBLY). Top-level
        // `StatementFacts.mssql_assembly`. Verb + permission set +
        // filesystem-source flag are the recognition primitives; the UNSAFE /
        // EXTERNAL_ACCESS verdict is a YAML rule. Drives MSSQL-CLR-ASSEMBLY-UNSAFE
        // / MSSQL-CLR-ASSEMBLY-EXTERNAL-ACCESS / INFO-MSSQL-CLR-ASSEMBLY.
        DdlFamily::MssqlAssembly(s) => {
            let plan = ir::lower_assembly_to_plan(s);
            let facts = facts::extract::derive_facts_from_assembly_plan(&plan, sql);
            out.push(facts);
        }
        // T-SQL module signing (ADD [COUNTER] SIGNATURE). Top-level
        // `StatementFacts.mssql_add_signature`. Counter + signer kind +
        // inline-password presence are the recognition primitives; the
        // privilege-delegation / credential verdict is a YAML rule. Drives
        // MSSQL-MODULE-SIGNATURE-ADDED / MSSQL-SIGNATURE-INLINE-PASSWORD.
        DdlFamily::MssqlAddSignature(s) => {
            let plan = ir::lower_add_signature_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_add_signature_plan(&plan, sql);
            out.push(facts);
        }
        // T-SQL Service Master Key rotation (ALTER SERVICE MASTER KEY). Top-level
        // `StatementFacts.mssql_service_master_key`. Operation + force +
        // inline-password presence are the recognition primitives; the re-key /
        // data-loss / credential verdicts are YAML rules. Drives
        // MSSQL-SERVICE-MASTER-KEY-REGENERATE / -FORCE-REGENERATE /
        // -INLINE-PASSWORD / INFO-MSSQL-SERVICE-MASTER-KEY.
        DdlFamily::MssqlAlterServiceMasterKey(s) => {
            let plan = ir::lower_service_master_key_to_plan(s, sql);
            let facts = facts::extract::derive_facts_from_service_master_key_plan(&plan, sql);
            out.push(facts);
        }
        // PostgreSQL ALTER DEFAULT PRIVILEGES (default-grant policy on future
        // objects). Top-level `StatementFacts.pg_default_privileges`. Action +
        // object class + privileges + grantees + role/schema scope are the
        // recognition primitives; the default-to-PUBLIC / global-scope verdicts
        // are YAML rules. Drives PG-DEFAULT-PRIV-* / INFO-PG-DEFAULT-PRIVILEGES.
        DdlFamily::PgAlterDefaultPrivileges(s) => {
            let plan = ir::lower_pg_default_privileges_to_plan(s);
            let facts = facts::extract::derive_facts_from_pg_default_privileges_plan(&plan, sql);
            out.push(facts);
        }
        // T-SQL RESTORE (data-protection utility — target Database/Log +
        // source Disk/Url/Tape). Top-level `StatementFacts.mssql_restore`
        // (parallel to `mssql_backup`) since RESTORE is not DDL. Drives
        // MSSQL-RESTORE-FROM-URL / MSSQL-RESTORE-REPLACE / INFO-MSSQL-RESTORE.
        DdlFamily::MssqlRestore(s) => {
            let plan = ir::lower_restore_db_to_plan(s, sql);
            let mut facts = facts::extract::derive_facts_from_restore_plan(&plan, sql);
            facts.ddl = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning)
                .map(|plan| facts::extract::ddl_of_plan(&plan, facts::ObjectKind::Database));
            out.push(facts);
        }
        // PG COPY (data-movement utility — direction FROM/TO + target
        // File/Program/Stdin/Stdout). Sits at the top level of
        // `StatementFacts` (parallel to `use_stmt`) since COPY is not
        // DDL. Drives PG-COPY-FROM / PG-COPY-TO / PG-COPY-PROGRAM.
        DdlFamily::PgCopy(s) => {
            let plan = ir::lower_pg_copy_to_pg_copy_plan(s, sql);
            let facts = facts::extract::derive_facts_from_pg_copy_plan(&plan, sql);
            out.push(facts);
        }
        // BigQuery DDL (EXPORT DATA / LOAD DATA / ASSERT / MODEL /
        // SNAPSHOT TABLE / SEARCH INDEX / VECTOR INDEX). Same filter
        // pattern as the PG and MSSQL blocks: narrow
        // [`facts::extract::BqDdlKind`] enum picks the variant from the
        // AST, [`crate::ir::lower_ddl_stmt`] produces a generic
        // [`crate::ir::DdlPlan`], and
        // [`facts::extract::derive_facts_from_bq_ddl_plan`] projects to
        // public `StatementFacts` exhaustively.
        DdlFamily::Bq(kind) => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                let facts = facts::extract::derive_facts_from_bq_ddl_plan(&plan, kind, sql);
                out.push(facts);
            }
        }
        // MSSQL DDL (T-SQL Bulk Insert / External Model / Login / User /
        // SET option). The DdlPlan covers many statement kinds; we filter
        // to the MSSQL family here via the narrow
        // [`facts::extract::MssqlDdlKind`] enum so the downstream
        // projection avoids a `_ =>` catch-all on the wide public
        // `StatementKind` taxonomy.
        DdlFamily::Mssql(kind) => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                let facts = facts::extract::derive_facts_from_mssql_ddl_plan(&plan, kind, sql);
                out.push(facts);
            }
        }
        // CREATE / ALTER / DROP { USER | ROLE | LOGIN } —
        // dialect-neutral principal substrate. A T-SQL login or a user made
        // from one is the `Mssql` family's, so the `kind:
        // mssql_create_login` / `mssql_create_user` YAML predicates keep
        // firing. The neutral path projects the
        // `principal_options` typed bag (kind + password_literal +
        // mysql_host) under `ddl.principal.*`.
        DdlFamily::Principal => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                let facts = facts::extract::derive_facts_from_principal_plan(&plan, sql);
                out.push(facts);
            }
        }
        // `COMMENT ON <target-kind> <name>` — cross-dialect metadata
        // statement. Drives INFO-COMMENT-CHG (predicates `kind: comment`)
        // and the Databricks Unity Catalog target-specific variants
        // INFO-DBX-CAT/VOL/CONN-COMMENT-CHG (predicate
        // `comment.target_kind: catalog | volume | connection`).
        DdlFamily::CommentOn(c) => {
            let facts = facts::extract::derive_facts_from_comment_on(c, sql);
            out.push(facts);
        }
        // SHOW <objects> — metadata introspection. Lowers to a generic
        // DDL plan carrying the typed `show` recognition sibling; the
        // facts projection exposes it under `ddl.show.*`.
        DdlFamily::Show => {
            let session = ir::types::SessionContext::default();
            let inputs = ir::IrLowerInputs {
                source: sql,
                placeholder_spans: placeholders,
                holes: query.holes,
                strict: ir::StrictMode::Permissive,
                func_catalog: function_catalog,
                session: &session,
                meaning: query.meaning,
                catalog: None,
                model_catalog: None,
                reasoning,
                flatten_body_into: None,
            };
            if let Some(plan) = ir::lower_ddl_stmt(stmt, &inputs) {
                if let Some(facts) = facts::extract::derive_facts_from_show_plan(&plan) {
                    out.push(facts);
                }
            }
        }
        DdlFamily::ExecuteImmediate(span) => {
            let calls = statement_calls_at(stmt, ddl, dynamic_sql);
            let (run_call, _) = split_calls(calls.as_deref());
            if let Some(call_ir) = run_call {
                let call = facts::extract::project_dynamic_sql_call(call_ir);
                let facts = facts::extract::derive_facts_dynamic_sql_stmt(
                    facts::StatementKind::ExecuteImmediate,
                    *span,
                    call,
                );
                out.push(facts);
            }
        }
        DdlFamily::ExecuteImmediateFrom(e) => {
            // Snowflake `EXECUTE IMMEDIATE FROM <stage_file>` — executes SQL
            // loaded from a stage file (external/file-based code execution).
            // Distinct surface from inline `EXECUTE IMMEDIATE <expr>`: the
            // recognition primitive is the file location + whether it runs,
            // not an injected string shape.
            let eif_ir = ir::dynamic_sql::lower_execute_immediate_from(e, sql);
            let eif_facts = facts::extract::project_execute_immediate_from(&eif_ir);
            let facts = facts::extract::derive_facts_execute_immediate_from(e.span, eif_facts);
            out.push(facts);
        }
        DdlFamily::PgPrepare(p) => {
            let calls = statement_calls_at(stmt, ddl, dynamic_sql);
            let (run_call, _) = split_calls(calls.as_deref());
            // Top-level `PREPARE`. PG form (`PREPARE … AS <stmt>`)
            // carries a parsed body and is not itself a dynamic-SQL
            // surface (the AS branch executes a known statement). MySQL
            // form (`PREPARE … FROM <expr>`) IS a dynamic-SQL surface
            // — classify the FROM expression's shape and attach.
            let mut facts = match run_call {
                Some(c) => facts::extract::derive_facts_dynamic_sql_stmt(
                    facts::StatementKind::PgPrepare,
                    p.span,
                    facts::extract::project_dynamic_sql_call(c),
                ),
                None => facts::extract::derive_facts_stmt_kind_only(
                    facts::StatementKind::PgPrepare,
                    p.span,
                ),
            };
            // The prepared statement it names.
            let plan = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning);
            facts.ddl = facts::extract::derive_facts_from_command(
                facts::extract::CommandKind::Prepare,
                p.span,
                plan.as_ref(),
            )
            .ddl;
            out.push(facts);
        }
        // T-SQL impersonation statements — `EXECUTE AS LOGIN/USER = …`
        // and `REVERT`. Typed facts drive the MSSQL-EXECAS-* rules.
        DdlFamily::MssqlExecuteAs(e) => {
            let raw = sql
                .get(e.principal_span.start as usize..e.principal_span.end as usize)
                .unwrap_or("");
            // A string literal's value; a bare @variable as written.
            let inner = ir::span_extract::literal_value_or_text(raw);
            let impersonation = facts::ddl::ImpersonationFacts {
                principal_kind: impersonation_principal_kind(e.principal_kind),
                principal: facts::identity::IdentName::written(inner, e.principal_span),
                no_revert: e.no_revert,
            };
            let facts = facts::extract::derive_facts_mssql_impersonation(
                facts::StatementKind::MssqlExecuteAs,
                e.span,
                Some(impersonation),
            );
            out.push(facts);
        }
        DdlFamily::MssqlRevert(span) => {
            let facts = facts::extract::derive_facts_mssql_impersonation(
                facts::StatementKind::MssqlRevert,
                *span,
                None,
            );
            out.push(facts);
        }
        // T-SQL `SETUSER ['username']` — the legacy, database-scoped equivalent
        // of `EXECUTE AS USER`. Reuses the shared `ImpersonationFacts` carrier
        // (principal kind is always User); a bare `SETUSER` is the revert form
        // (no principal). Drives MSSQL-SETUSER-IMPERSONATION / INFO-MSSQL-SETUSER.
        DdlFamily::MssqlSetuser(s) => {
            let impersonation = s.principal_span.map(|p| {
                let raw = sql.get(p.start as usize..p.end as usize).unwrap_or("");
                let inner = ir::span_extract::literal_value_or_text(raw);
                facts::ddl::ImpersonationFacts {
                    principal_kind: facts::ddl::ImpersonationPrincipalKind::User,
                    principal: facts::identity::IdentName::written(inner, p),
                    no_revert: false,
                }
            });
            let facts = facts::extract::derive_facts_mssql_impersonation(
                facts::StatementKind::MssqlSetuser,
                s.span,
                impersonation,
            );
            out.push(facts);
        }
        DdlFamily::MssqlAuditDdl(a) => {
            let kind = match a.action {
                ast::types::AstMssqlAuditAction::Create => facts::StatementKind::MssqlCreateAudit,
                ast::types::AstMssqlAuditAction::Alter => facts::StatementKind::MssqlAlterAudit,
                ast::types::AstMssqlAuditAction::Drop => facts::StatementKind::MssqlDropAudit,
            };
            let name = sql
                .get(a.name_span.start as usize..a.name_span.end as usize)
                .unwrap_or("");
            let audit = facts::ddl::AuditFacts {
                scope: match a.scope {
                    ast::types::AstMssqlAuditScope::ServerAudit => {
                        facts::ddl::AuditScope::ServerAudit
                    }
                    ast::types::AstMssqlAuditScope::ServerAuditSpecification => {
                        facts::ddl::AuditScope::ServerAuditSpecification
                    }
                    ast::types::AstMssqlAuditScope::DatabaseAuditSpecification => {
                        facts::ddl::AuditScope::DatabaseAuditSpecification
                    }
                },
                name: facts::identity::IdentName::plain(name),
                state: a.state.map(|s| match s {
                    ast::types::AstMssqlAuditState::On => facts::ddl::DatabaseSwitchValue::On,
                    ast::types::AstMssqlAuditState::Off => facts::ddl::DatabaseSwitchValue::Off,
                }),
            };
            let mut facts = facts::extract::derive_facts_mssql_audit(kind, a.span, audit);
            facts.ddl = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning)
                .map(|plan| facts::extract::ddl_of_plan(&plan, facts::ObjectKind::Generic));
            out.push(facts);
        }
        DdlFamily::MssqlEventDdl(e) => {
            let kind = match e.kind {
                ast::types::AstMssqlEventDdlKind::CreateSession => {
                    facts::StatementKind::MssqlCreateEventSession
                }
                ast::types::AstMssqlEventDdlKind::AlterSession => {
                    facts::StatementKind::MssqlAlterEventSession
                }
                ast::types::AstMssqlEventDdlKind::CreateNotification => {
                    facts::StatementKind::MssqlCreateEventNotification
                }
            };
            let mut facts = facts::extract::derive_facts_stmt_kind_only(kind, e.span);
            facts.ddl = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning)
                .map(|plan| facts::extract::ddl_of_plan(&plan, facts::ObjectKind::Generic));
            out.push(facts);
        }
        DdlFamily::MssqlSecurityObjectDdl(s) => {
            let kind = match s.action {
                ast::types::AstMssqlAuditAction::Create => {
                    facts::StatementKind::MssqlCreateSecurityObject
                }
                ast::types::AstMssqlAuditAction::Alter => {
                    facts::StatementKind::MssqlAlterSecurityObject
                }
                ast::types::AstMssqlAuditAction::Drop => {
                    facts::StatementKind::MssqlDropSecurityObject
                }
            };
            let slice = |sp: lexer::token::Span| {
                sql.get(sp.start as usize..sp.end as usize)
                    .unwrap_or("")
                    .to_string()
            };
            let security_object = facts::ddl::SecurityObjectFacts {
                kind: match s.object {
                    ast::types::AstMssqlSecurityObjectKind::MasterKey => {
                        facts::ddl::SecurityObjectKind::MasterKey
                    }
                    ast::types::AstMssqlSecurityObjectKind::DatabaseEncryptionKey => {
                        facts::ddl::SecurityObjectKind::DatabaseEncryptionKey
                    }
                    ast::types::AstMssqlSecurityObjectKind::SymmetricKey => {
                        facts::ddl::SecurityObjectKind::SymmetricKey
                    }
                    ast::types::AstMssqlSecurityObjectKind::AsymmetricKey => {
                        facts::ddl::SecurityObjectKind::AsymmetricKey
                    }
                    ast::types::AstMssqlSecurityObjectKind::Certificate => {
                        facts::ddl::SecurityObjectKind::Certificate
                    }
                    ast::types::AstMssqlSecurityObjectKind::Credential => {
                        facts::ddl::SecurityObjectKind::Credential
                    }
                },
                name: s
                    .name_span
                    .map(|sp| facts::identity::IdentName::written(slice(sp), sp)),
                database_scoped: s.database_scoped,
                password_literal: s.password_literal.map(slice),
                secret_literal: s.secret_literal.map(slice),
            };
            let mut facts =
                facts::extract::derive_facts_mssql_security_object(kind, s.span, security_object);
            facts.ddl = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning)
                .map(|plan| facts::extract::ddl_of_plan(&plan, facts::ObjectKind::Generic));
            out.push(facts);
        }
        DdlFamily::MssqlExec(e) => {
            let calls = statement_calls_at(stmt, ddl, dynamic_sql);
            let (run_call, reached_calls) = split_calls(calls.as_deref());
            // Distinguish dynamic-SQL surfaces (`EXEC(@sql)` and
            // `EXEC sp_executesql ...`) from ordinary stored-procedure
            // calls (`EXEC proc_name args`). Also capture the typed
            // `mssql_exec` facts (lowercased procedure_name + args_text)
            // so rules like MSSQL-XP-CMDSHELL can predicate on the
            // specific procedure being invoked.
            // Base name part only (`xp_cmdshell` in `master.dbo.xp_cmdshell`),
            // quote-stripped via the central normalizer, then lowercased per
            // the facts contract — qualified and bracket-quoted invocations
            // must match the same rule predicate.
            let procedure_name_lower = e.procedure_base_name_span.map(|s| {
                crate::dialect::normalize_identifier(
                    sql.get(s.start as usize..s.end as usize).unwrap_or(""),
                )
                .to_ascii_lowercase()
            });
            let args_text_lower = e.args_span.map(|s| {
                facts::identity::WrittenText::at(
                    sql.get(s.start as usize..s.end as usize)
                        .unwrap_or("")
                        .to_ascii_lowercase(),
                    s,
                )
            });
            // Text not read has no typed argument.
            let args = e.args.as_deref().unwrap_or_default();
            // `EXEC (…) AS { LOGIN | USER } = '…'`: the text runs as that
            // principal, an impersonation as `EXECUTE AS` is.
            let impersonation = e.run_as.map(|run_as| {
                let raw = ir::utils::slice_span(sql, run_as.principal_span).unwrap_or("");
                facts::ddl::ImpersonationFacts {
                    principal_kind: impersonation_principal_kind(run_as.principal_kind),
                    principal: facts::identity::IdentName::written(
                        ir::span_extract::literal_value_or_text(raw),
                        run_as.principal_span,
                    ),
                    no_revert: false,
                }
            });
            let routine = documented_routine(sql, e.procedure_name_span);
            let mssql_exec_facts = Some(facts::ddl::MssqlExecFacts {
                procedure_name: procedure_name_lower.clone(),
                args_text: args_text_lower,
                args: facts::extract::project_call_arguments(args, sql, routine),
            });
            // An `EXEC` of a procedure names it as a `CALL` does, with its
            // arguments; `EXEC (@sql)` calls none.
            let procedure = e.procedure_name_span.map(|_| {
                let plan =
                    command_plan(stmt, sql, placeholders, function_catalog, query, reasoning);
                let ddl = facts::extract::derive_facts_from_command(
                    facts::extract::CommandKind::MssqlExec,
                    e.span,
                    plan.as_ref(),
                )
                .ddl;
                let call = facts::ddl::CallFacts {
                    arguments: facts::extract::project_call_arguments(args, sql, routine),
                };
                (ddl, call)
            });
            let named = |mut facts: facts::StatementFacts| {
                if let Some((ddl, call)) = &procedure {
                    facts.ddl = ddl.clone();
                    facts.call = Some(call.clone());
                }
                facts.impersonation = impersonation.clone();
                facts
            };

            // `EXEC (…)` and `EXEC sp_executesql …` run SQL text; any other
            // `EXEC` calls a procedure.
            if let Some(call_ir) = run_call {
                let call = facts::extract::project_dynamic_sql_call(call_ir);
                let mut facts = facts::extract::derive_facts_dynamic_sql_stmt(
                    facts::StatementKind::MssqlExec,
                    e.span,
                    call,
                );
                facts.mssql_exec = mssql_exec_facts;
                out.push(named(facts));
            } else {
                // Ordinary EXEC <proc_name> — no dynamic SQL at the
                // call itself, but the callee's body may pass an
                // argument on to a sink. Emit one row per sink it
                // reaches, each carrying its provenance chain. Always
                // also surface `mssql_exec` facts so procedure-name-keyed
                // rules (xp_cmdshell, …) fire.
                for call_ir in reached_calls {
                    let call = facts::extract::project_dynamic_sql_call(call_ir);
                    let mut facts = facts::extract::derive_facts_dynamic_sql_stmt(
                        facts::StatementKind::MssqlExec,
                        e.span,
                        call,
                    );
                    facts.mssql_exec = mssql_exec_facts.clone();
                    out.push(named(facts));
                }
                let mut facts = facts::extract::derive_facts_stmt_kind_only(
                    facts::StatementKind::MssqlExec,
                    e.span,
                );
                facts.mssql_exec = mssql_exec_facts;
                out.push(named(facts));
            }
        }
        DdlFamily::Call(span, name, args) => {
            // A call is one record whether or not the reasoning provider
            // reports a sink its callee reaches.
            let calls = statement_calls_at(stmt, ddl, dynamic_sql);
            let (_, reached_calls) = split_calls(calls.as_deref());
            for call_ir in reached_calls {
                let call = facts::extract::project_dynamic_sql_call(call_ir);
                out.push(facts::extract::derive_facts_dynamic_sql_stmt(
                    facts::StatementKind::Call,
                    *span,
                    call,
                ));
            }
            let plan = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning);
            let mut facts = facts::extract::derive_facts_from_command(
                facts::extract::CommandKind::Call,
                stmt.span(),
                plan.as_ref(),
            );
            facts.call = Some(facts::ddl::CallFacts {
                arguments: facts::extract::project_call_arguments(
                    args,
                    sql,
                    documented_routine(sql, Some(*name)),
                ),
            });
            out.push(facts);
        }
        // The variables a DECLARE makes.
        DdlFamily::Declare(variables) => {
            let mut facts = facts::extract::derive_facts_stmt_kind_only(
                facts::StatementKind::Declare,
                stmt.span(),
            );
            facts.declare = Some(facts::extract::project_declare(variables, sql));
            out.push(facts);
        }
        DdlFamily::DeclareTable(name, table) => {
            let mut facts = facts::extract::derive_facts_stmt_kind_only(
                facts::StatementKind::DeclareTable,
                stmt.span(),
            );
            facts.declare = Some(facts::extract::project_declare_table(
                name.span, *table, sql,
            ));
            out.push(facts);
        }
        DdlFamily::Stub(Stub::KindOnly(kind, span)) => {
            out.push(facts::extract::derive_facts_stmt_kind_only(kind, span));
        }
        DdlFamily::Stub(Stub::Command(kind)) => {
            let plan = command_plan(stmt, sql, placeholders, function_catalog, query, reasoning);
            let mut facts =
                facts::extract::derive_facts_from_command(kind, stmt.span(), plan.as_ref());
            if let Some(ddl) = facts.ddl.as_mut() {
                ddl.resources = facts::extract::command_resources(stmt, sql);
            }
            out.push(facts);
        }
        // A grantee of unstated kind is the principal the script creates
        // of its name before the statement, where it shows one; a
        // permission written with no `ON` is on the database the script's
        // `USE` names. With a catalog, the reasoning provider answers what
        // the grant reaches.
        DdlFamily::Privilege(mut plan) => {
            let at = stmt.span().start;
            plan.settle_grantees(|name, namespace| {
                fold.created_principal_at(sql, name, at, namespace)
            });
            plan.settle_current_database(fold.session_context_at(at).db.as_deref());
            out.push(privilege_plan_facts(&plan, sql, query.catalog, reasoning))
        }
        // Each handler but those in an exception handler, a loop's query or
        // an `INSERT … EXEC`.
        DdlFamily::Handler(h) => {
            if ddl.handlers.contains(&h.node_id) {
                let plan = ir::lower_declare_handler_to_handler_plan(h, sql);
                out.push(facts::extract::derive_facts_from_handler_plan(&plan, sql));
            }
        }
        DdlFamily::AlterUser(u) => out.push(alter_user_facts(u, sql)),
        DdlFamily::AlterAccount(a) => out.extend(alter_account_facts(a, sql)),
        DdlFamily::Query | DdlFamily::Unparsed | DdlFamily::Unread => {}
    }
}

/// The family of facts that reads a statement, with what its selection
/// lowered: one per family [`ddl_statement_facts`] dispatches on.
enum DdlFamily<'s> {
    Stage(ir::StagePlan),
    DynamicTable(ir::DynamicTablePlan),
    Table(ir::TablePlan, Option<&'s ast::AstObjectRef>),
    TableMaintenance(ir::TableMaintenancePlan),
    View(facts::extract::ViewDdlKind),
    Pipe(ir::PipePlan),
    Tag(ir::TagPlan),
    FileFormat(ir::FileFormatPlan),
    Session(ir::SessionPlan),
    Stream(ir::StreamPlan),
    NetworkRule(ir::NetworkRulePlan),
    ResourceMonitor(ir::ResourceMonitorPlan),
    ComputePool(ir::ComputePoolPlan),
    GitRepository(ir::GitRepositoryPlan),
    CreateExternalFunction(&'s ast::types::AstCreateExternalFunction),
    ImageRepository(ir::ImageRepositoryPlan),
    Streamlit(ir::StreamlitPlan),
    Service(ir::ServicePlan),
    Notebook(ir::NotebookPlan),
    SemanticView(ir::SemanticViewPlan),
    CortexSearchService(ir::CortexSearchServicePlan),
    McpServer(ir::McpServerPlan),
    ApplicationPackage(ir::ApplicationPackagePlan),
    Application(ir::ApplicationPlan),
    Listing(ir::ListingPlan),
    ManagedAccount(ir::ManagedAccountPlan),
    OrgAccount(ir::OrgAccountPlan),
    StageFileCommand(&'s ast::types::AstStageFileCommand),
    Secret(ir::SecretPlan),
    Share(ir::SharePlan),
    Datashare(ir::DatasharePlan),
    Schema(ir::SchemaPlan),
    Catalog(ir::CatalogPlan),
    Use(ir::UsePlan),
    Task(ir::TaskPlan),
    Alert(ir::AlertPlan),
    Dmf(ir::DataMetricFunctionPlan),
    ReplGroup(ir::ReplicationFailoverGroupPlan),
    Function(ir::FunctionPlan),
    Procedure(ir::ProcedurePlan),
    Database(ir::DatabasePlan),
    Warehouse(ir::WarehousePlan),
    StorageCredential(ir::StorageCredentialPlan),
    Volume(ir::VolumePlan),
    ExternalLocation(ir::ExternalLocationPlan),
    AbacPolicy(ir::AbacPolicyPlan),
    Connection(ir::ConnectionPlan),
    MssqlCreateExternalDataSource(&'s ast::types::AstMssqlCreateExternalDataSource),
    MssqlAlterExternalDataSource(&'s ast::types::AstMssqlAlterExternalDataSource),
    ForeignServer(ir::ForeignServerPlan),
    MssqlAlterServerConfiguration(&'s ast::types::AstMssqlAlterServerConfiguration),
    MysqlLoadData(&'s ast::types::AstMysqlLoadData),
    Event(ir::EventPlan),
    CreateMysqlTrigger(&'s ast::types::AstCreateMysqlTrigger),
    CreateMssqlTrigger(&'s ast::types::AstCreateMssqlTrigger),
    CreateForeignTable(&'s ast::types::AstCreateForeignTable),
    ImportForeignSchema(&'s ast::types::AstImportForeignSchema),
    UserMapping(ir::UserMappingPlan),
    Flow(ir::FlowPlan),
    Policy(ir::PolicyPlan, facts::extract::PolicyDialectOrigin),
    Integration(ir::IntegrationPlan),
    Pg(facts::extract::PgDdlKind),
    MssqlBackup(&'s ast::types::AstMssqlBackup),
    MssqlDbcc(&'s ast::types::AstMssqlDbcc),
    MssqlKeyManagement(&'s ast::types::AstMssqlKeyManagement),
    MssqlSecurityPolicy(&'s ast::types::AstMssqlSecurityPolicy),
    MssqlKeyBackup(&'s ast::types::AstMssqlKeyBackup),
    MssqlAssembly(&'s ast::types::AstMssqlAssembly),
    MssqlAddSignature(&'s ast::types::AstMssqlAddSignature),
    MssqlAlterServiceMasterKey(&'s ast::types::AstMssqlAlterServiceMasterKey),
    PgAlterDefaultPrivileges(&'s ast::types::AstPgAlterDefaultPrivileges),
    MssqlRestore(&'s ast::types::AstMssqlRestore),
    PgCopy(&'s ast::types::AstPgCopy),
    Bq(facts::extract::BqDdlKind),
    Mssql(facts::extract::MssqlDdlKind),
    Principal,
    CommentOn(&'s ast::types::AstCommentOn),
    Show,
    ExecuteImmediate(&'s lexer::Span),
    ExecuteImmediateFrom(&'s ast::types::AstExecuteImmediateFrom),
    PgPrepare(&'s ast::types::AstPgPrepare),
    MssqlExecuteAs(&'s ast::types::AstMssqlExecuteAs),
    MssqlRevert(&'s lexer::Span),
    MssqlSetuser(&'s ast::types::AstMssqlSetuser),
    MssqlAuditDdl(&'s ast::types::AstMssqlAuditDdl),
    MssqlEventDdl(&'s ast::types::AstMssqlEventDdl),
    MssqlSecurityObjectDdl(&'s ast::types::AstMssqlSecurityObjectDdl),
    MssqlExec(&'s ast::types::AstMssqlExec),
    Call(&'s lexer::Span, &'s lexer::Span, &'s [ast::AstCallArg]),
    Stub(Stub),
    /// Read by the query reading.
    Query,
    Declare(&'s [ast::AstDeclaredVariable]),
    DeclareTable(&'s ast::AstIdentifier, &'s lexer::Span),
    CreateFunction(&'s ast::types::AstCreateFunctionStmt),
    CreateTableFunction(&'s ast::types::AstCreateTableFunctionStmt),
    CreateProcedure(&'s ast::types::AstCreateProcedureStmt),
    /// A GRANT, REVOKE, DENY or ALTER AUTHORIZATION, read at any depth.
    Privilege(ir::privilege_plan::PrivilegePlan),
    /// A `DECLARE … HANDLER`.
    Handler(&'s ast::types::AstDeclareHandlerStmt),
    AlterUser(&'s ast::types::AstAlterUser),
    AlterAccount(&'s ast::types::AstAlterAccount),
    /// Text not parsed as a statement, or a batch separator.
    Unparsed,
    /// Read by no family, and named by no kind: its record is the query
    /// reading's, of kind `opaque`.
    Unread,
}

/// The reader of a family: the entry point whose facts it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FamilyReader {
    /// The DDL families.
    Ddl,
    /// GRANT, REVOKE, DENY and ALTER AUTHORIZATION.
    Privilege,
    /// `ALTER USER` and `ALTER ACCOUNT`.
    PolicyAttachment,
    /// No family reads it.
    None,
}

impl DdlFamily<'_> {
    /// The span of each text its plan was given and did not read: an MCP
    /// server's specification that is no YAML mapping. Text the parser kept
    /// as written is the statement's own ([`ast::AstStmt::unread`]).
    fn unread(&self) -> Vec<lexer::token::Span> {
        match self {
            DdlFamily::McpServer(plan) => match (&plan.specification, plan.specification_span) {
                (Some(ir::McpSpecificationIr::Unread), Some(span)) => vec![span],
                (
                    Some(ir::McpSpecificationIr::Unread | ir::McpSpecificationIr::Read { .. })
                    | None,
                    _,
                ) => Vec::new(),
            },
            DdlFamily::Stage(..)
            | DdlFamily::DynamicTable(..)
            | DdlFamily::Table(..)
            | DdlFamily::TableMaintenance(..)
            | DdlFamily::View(..)
            | DdlFamily::Pipe(..)
            | DdlFamily::Tag(..)
            | DdlFamily::FileFormat(..)
            | DdlFamily::Session(..)
            | DdlFamily::Stream(..)
            | DdlFamily::NetworkRule(..)
            | DdlFamily::ResourceMonitor(..)
            | DdlFamily::ComputePool(..)
            | DdlFamily::GitRepository(..)
            | DdlFamily::CreateExternalFunction(..)
            | DdlFamily::ImageRepository(..)
            | DdlFamily::Streamlit(..)
            | DdlFamily::Service(..)
            | DdlFamily::Notebook(..)
            | DdlFamily::SemanticView(..)
            | DdlFamily::CortexSearchService(..)
            | DdlFamily::ApplicationPackage(..)
            | DdlFamily::Application(..)
            | DdlFamily::Listing(..)
            | DdlFamily::ManagedAccount(..)
            | DdlFamily::OrgAccount(..)
            | DdlFamily::StageFileCommand(..)
            | DdlFamily::Secret(..)
            | DdlFamily::Share(..)
            | DdlFamily::Datashare(..)
            | DdlFamily::Schema(..)
            | DdlFamily::Catalog(..)
            | DdlFamily::Use(..)
            | DdlFamily::Task(..)
            | DdlFamily::Alert(..)
            | DdlFamily::Dmf(..)
            | DdlFamily::ReplGroup(..)
            | DdlFamily::Function(..)
            | DdlFamily::Procedure(..)
            | DdlFamily::Database(..)
            | DdlFamily::Warehouse(..)
            | DdlFamily::StorageCredential(..)
            | DdlFamily::Volume(..)
            | DdlFamily::ExternalLocation(..)
            | DdlFamily::AbacPolicy(..)
            | DdlFamily::Connection(..)
            | DdlFamily::MssqlCreateExternalDataSource(..)
            | DdlFamily::MssqlAlterExternalDataSource(..)
            | DdlFamily::ForeignServer(..)
            | DdlFamily::MssqlAlterServerConfiguration(..)
            | DdlFamily::MysqlLoadData(..)
            | DdlFamily::Event(..)
            | DdlFamily::CreateMysqlTrigger(..)
            | DdlFamily::CreateMssqlTrigger(..)
            | DdlFamily::CreateForeignTable(..)
            | DdlFamily::ImportForeignSchema(..)
            | DdlFamily::UserMapping(..)
            | DdlFamily::Flow(..)
            | DdlFamily::Policy(..)
            | DdlFamily::Integration(..)
            | DdlFamily::Pg(..)
            | DdlFamily::MssqlBackup(..)
            | DdlFamily::MssqlDbcc(..)
            | DdlFamily::MssqlKeyManagement(..)
            | DdlFamily::MssqlSecurityPolicy(..)
            | DdlFamily::MssqlKeyBackup(..)
            | DdlFamily::MssqlAssembly(..)
            | DdlFamily::MssqlAddSignature(..)
            | DdlFamily::MssqlAlterServiceMasterKey(..)
            | DdlFamily::PgAlterDefaultPrivileges(..)
            | DdlFamily::MssqlRestore(..)
            | DdlFamily::PgCopy(..)
            | DdlFamily::Bq(..)
            | DdlFamily::Mssql(..)
            | DdlFamily::CommentOn(..)
            | DdlFamily::ExecuteImmediate(..)
            | DdlFamily::ExecuteImmediateFrom(..)
            | DdlFamily::PgPrepare(..)
            | DdlFamily::MssqlExecuteAs(..)
            | DdlFamily::MssqlRevert(..)
            | DdlFamily::MssqlSetuser(..)
            | DdlFamily::MssqlAuditDdl(..)
            | DdlFamily::MssqlEventDdl(..)
            | DdlFamily::MssqlSecurityObjectDdl(..)
            | DdlFamily::MssqlExec(..)
            | DdlFamily::Call(..)
            | DdlFamily::Stub(..)
            | DdlFamily::Declare(..)
            | DdlFamily::DeclareTable(..)
            | DdlFamily::CreateFunction(..)
            | DdlFamily::CreateTableFunction(..)
            | DdlFamily::CreateProcedure(..)
            | DdlFamily::Privilege(..)
            | DdlFamily::Handler(..)
            | DdlFamily::AlterUser(..)
            | DdlFamily::AlterAccount(..)
            | DdlFamily::Principal
            | DdlFamily::Show
            | DdlFamily::Query
            | DdlFamily::Unparsed
            | DdlFamily::Unread => Vec::new(),
        }
    }

    /// The reader whose facts this family's are.
    fn reader(&self) -> FamilyReader {
        match self {
            DdlFamily::Stage(..)
            | DdlFamily::DynamicTable(..)
            | DdlFamily::Table(..)
            | DdlFamily::TableMaintenance(..)
            | DdlFamily::View(..)
            | DdlFamily::Pipe(..)
            | DdlFamily::Tag(..)
            | DdlFamily::FileFormat(..)
            | DdlFamily::Session(..)
            | DdlFamily::Stream(..)
            | DdlFamily::NetworkRule(..)
            | DdlFamily::ResourceMonitor(..)
            | DdlFamily::ComputePool(..)
            | DdlFamily::GitRepository(..)
            | DdlFamily::CreateExternalFunction(..)
            | DdlFamily::ImageRepository(..)
            | DdlFamily::Streamlit(..)
            | DdlFamily::Service(..)
            | DdlFamily::Notebook(..)
            | DdlFamily::SemanticView(..)
            | DdlFamily::CortexSearchService(..)
            | DdlFamily::McpServer(..)
            | DdlFamily::ApplicationPackage(..)
            | DdlFamily::Application(..)
            | DdlFamily::Listing(..)
            | DdlFamily::ManagedAccount(..)
            | DdlFamily::OrgAccount(..)
            | DdlFamily::StageFileCommand(..)
            | DdlFamily::Secret(..)
            | DdlFamily::Share(..)
            | DdlFamily::Datashare(..)
            | DdlFamily::Schema(..)
            | DdlFamily::Catalog(..)
            | DdlFamily::Use(..)
            | DdlFamily::Task(..)
            | DdlFamily::Alert(..)
            | DdlFamily::Dmf(..)
            | DdlFamily::ReplGroup(..)
            | DdlFamily::Function(..)
            | DdlFamily::Procedure(..)
            | DdlFamily::Database(..)
            | DdlFamily::Warehouse(..)
            | DdlFamily::StorageCredential(..)
            | DdlFamily::Volume(..)
            | DdlFamily::ExternalLocation(..)
            | DdlFamily::AbacPolicy(..)
            | DdlFamily::Connection(..)
            | DdlFamily::MssqlCreateExternalDataSource(..)
            | DdlFamily::MssqlAlterExternalDataSource(..)
            | DdlFamily::ForeignServer(..)
            | DdlFamily::MssqlAlterServerConfiguration(..)
            | DdlFamily::MysqlLoadData(..)
            | DdlFamily::Event(..)
            | DdlFamily::CreateMysqlTrigger(..)
            | DdlFamily::CreateMssqlTrigger(..)
            | DdlFamily::CreateForeignTable(..)
            | DdlFamily::ImportForeignSchema(..)
            | DdlFamily::UserMapping(..)
            | DdlFamily::Flow(..)
            | DdlFamily::Policy(..)
            | DdlFamily::Integration(..)
            | DdlFamily::Pg(..)
            | DdlFamily::MssqlBackup(..)
            | DdlFamily::MssqlDbcc(..)
            | DdlFamily::MssqlKeyManagement(..)
            | DdlFamily::MssqlSecurityPolicy(..)
            | DdlFamily::MssqlKeyBackup(..)
            | DdlFamily::MssqlAssembly(..)
            | DdlFamily::MssqlAddSignature(..)
            | DdlFamily::MssqlAlterServiceMasterKey(..)
            | DdlFamily::PgAlterDefaultPrivileges(..)
            | DdlFamily::MssqlRestore(..)
            | DdlFamily::PgCopy(..)
            | DdlFamily::Bq(..)
            | DdlFamily::Mssql(..)
            | DdlFamily::Principal
            | DdlFamily::CommentOn(..)
            | DdlFamily::Show
            | DdlFamily::ExecuteImmediate(..)
            | DdlFamily::ExecuteImmediateFrom(..)
            | DdlFamily::PgPrepare(..)
            | DdlFamily::MssqlExecuteAs(..)
            | DdlFamily::MssqlRevert(..)
            | DdlFamily::MssqlSetuser(..)
            | DdlFamily::MssqlAuditDdl(..)
            | DdlFamily::MssqlEventDdl(..)
            | DdlFamily::MssqlSecurityObjectDdl(..)
            | DdlFamily::MssqlExec(..)
            | DdlFamily::Call(..)
            | DdlFamily::Stub(..)
            | DdlFamily::CreateFunction(..)
            | DdlFamily::CreateTableFunction(..)
            | DdlFamily::CreateProcedure(..)
            | DdlFamily::Handler(..) => FamilyReader::Ddl,
            DdlFamily::Declare(..) | DdlFamily::DeclareTable(..) => FamilyReader::Ddl,
            DdlFamily::Privilege(..) => FamilyReader::Privilege,
            DdlFamily::AlterUser(..) | DdlFamily::AlterAccount(..) => {
                FamilyReader::PolicyAttachment
            }
            DdlFamily::Query | DdlFamily::Unparsed | DdlFamily::Unread => FamilyReader::None,
        }
    }
}

/// The family that reads `stmt`, a statement of the script `sql` parsed
/// with `placeholders`. Every statement is named here, so a new one is
/// given a family, or none, before it compiles; where several families
/// read one statement (`DROP <kind>`), the first that takes it reads it.
fn ddl_family<'s>(
    stmt: &'s ast::AstStmt,
    sql: &str,
    placeholders: &[lexer::token::Span],
) -> DdlFamily<'s> {
    use facts::extract::CommandKind as C;
    let kind_only = |kind| DdlFamily::Stub(Stub::KindOnly(kind, stmt.span()));
    match stmt {
        ast::AstStmt::CreateStage(s) => {
            DdlFamily::Stage(ir::lower_create_stage_to_stage_plan(s, sql, placeholders))
        }
        ast::AstStmt::AlterStage(s) => {
            DdlFamily::Stage(ir::lower_alter_stage_to_stage_plan(s, sql, placeholders))
        }
        ast::AstStmt::CopyIntoLocation {
            node_id,
            span,
            from_span,
            location_url,
            location_url_span,
            credentials,
            copy_options,
            into_stage,
            ..
        } => DdlFamily::Stage(ir::lower_copy_into_location_to_stage_plan(
            *span,
            *node_id,
            *from_span,
            sql,
            ir::StageLocation {
                url: location_url.as_deref(),
                span: *location_url_span,
                placeholders,
            },
            credentials,
            copy_options,
            into_stage.as_deref(),
        )),
        ast::AstStmt::CopyIntoTable {
            node_id,
            span,
            table_name,
            copy_options,
            from_location_url,
            from_location_url_span,
            credentials,
            ..
        } => DdlFamily::Stage(ir::lower_copy_into_table_to_stage_plan(
            *span,
            *node_id,
            table_name.span,
            sql,
            ir::StageLocation {
                url: from_location_url.as_deref(),
                span: *from_location_url_span,
                placeholders,
            },
            credentials,
            copy_options,
        )),
        ast::AstStmt::Unload {
            node_id,
            span,
            query_span,
            source,
            location_url,
            location_url_span,
            credentials,
            ..
        } => DdlFamily::Stage(ir::lower_unload_to_stage_plan(
            *span,
            *node_id,
            sql,
            *query_span,
            source.as_ref().ok(),
            ir::StageLocation {
                url: location_url.as_deref(),
                span: *location_url_span,
                placeholders,
            },
            credentials,
        )),
        ast::AstStmt::RedshiftCopy {
            node_id,
            span,
            name_span,
            location_url,
            location_url_span,
            credentials,
            ..
        } => DdlFamily::Stage(ir::lower_redshift_copy_to_stage_plan(
            *span,
            *node_id,
            sql,
            ir::StageLocation {
                url: location_url.as_deref(),
                span: *location_url_span,
                placeholders,
            },
            credentials,
            *name_span,
        )),
        // A DROP is read by the family of the kind its object words name.
        ast::AstStmt::Drop(s) => {
            use ast::AstObjectKind as K;
            match &s.object_kind {
                K::Stage => DdlFamily::Stage(ir::lower_drop_stage_to_stage_plan(s, sql)),
                K::DynamicTable => DdlFamily::DynamicTable(
                    ir::lower_drop_dynamic_table_to_dynamic_table_plan(s, sql),
                ),
                K::Table
                | K::IcebergTable
                | K::HybridTable
                | K::EventTable
                | K::InteractiveTable
                | K::OnlineFeatureTable
                | K::StreamingTable
                | K::ForeignTable => DdlFamily::Table(
                    ir::lower_drop_table_to_table_plan(s, s.temporary, sql),
                    s.target_name.as_ref(),
                ),
                K::View => DdlFamily::View(facts::extract::ViewDdlKind::DropView),
                K::MaterializedView => {
                    DdlFamily::View(facts::extract::ViewDdlKind::DropMaterializedView)
                }
                K::Tag => DdlFamily::Tag(ir::lower_drop_tag_to_tag_plan(s, sql)),
                K::FileFormat => DdlFamily::FileFormat(ir::lower_drop_file_format_to_plan(s, sql)),
                K::NetworkRule => {
                    DdlFamily::NetworkRule(ir::lower_drop_network_rule_to_network_rule_plan(s, sql))
                }
                K::ResourceMonitor => DdlFamily::ResourceMonitor(
                    ir::lower_drop_resource_monitor_to_resource_monitor_plan(s, sql),
                ),
                K::ComputePool => {
                    DdlFamily::ComputePool(ir::lower_drop_compute_pool_to_compute_pool_plan(s, sql))
                }
                K::GitRepository => DdlFamily::GitRepository(
                    ir::lower_drop_git_repository_to_git_repository_plan(s, sql),
                ),
                K::ImageRepository => DdlFamily::ImageRepository(
                    ir::lower_drop_image_repository_to_image_repository_plan(s, sql),
                ),
                K::Streamlit => {
                    DdlFamily::Streamlit(ir::lower_drop_streamlit_to_streamlit_plan(s, sql))
                }
                K::Service => DdlFamily::Service(ir::lower_drop_service_to_service_plan(s, sql)),
                K::Notebook => {
                    DdlFamily::Notebook(ir::lower_drop_notebook_to_notebook_plan(s, sql))
                }
                K::SemanticView => DdlFamily::SemanticView(
                    ir::lower_drop_semantic_view_to_semantic_view_plan(s, sql),
                ),
                K::CortexSearchService => DdlFamily::CortexSearchService(
                    ir::lower_drop_cortex_search_service_to_plan(s, sql),
                ),
                K::ApplicationPackage => DdlFamily::ApplicationPackage(
                    ir::lower_drop_application_package_to_plan(s, sql),
                ),
                K::Application => {
                    DdlFamily::Application(ir::lower_drop_application_to_plan(s, sql))
                }
                K::Listing => DdlFamily::Listing(ir::lower_drop_listing_to_plan(s, sql)),
                K::ManagedAccount => {
                    DdlFamily::ManagedAccount(ir::lower_drop_managed_account_to_plan(s, sql))
                }
                K::Account => DdlFamily::OrgAccount(ir::lower_drop_account_to_plan(s, sql)),
                K::Secret => DdlFamily::Secret(ir::lower_drop_secret_to_secret_plan(s, sql)),
                K::Share => DdlFamily::Share(ir::lower_drop_share_to_share_plan(s, sql)),
                K::Alert => DdlFamily::Alert(ir::lower_drop_alert_to_alert_plan(s, sql)),
                K::DataMetricFunction => {
                    DdlFamily::Dmf(ir::lower_drop_data_metric_function_to_plan(s, sql))
                }
                K::ReplicationGroup => {
                    DdlFamily::ReplGroup(ir::lower_drop_replication_failover_group_to_plan(
                        s,
                        ir::ReplicationGroupType::Replication,
                        sql,
                    ))
                }
                K::FailoverGroup => {
                    DdlFamily::ReplGroup(ir::lower_drop_replication_failover_group_to_plan(
                        s,
                        ir::ReplicationGroupType::Failover,
                        sql,
                    ))
                }
                K::Function | K::TableFunction => {
                    DdlFamily::Function(ir::lower_drop_function_to_function_plan(s, sql))
                }
                K::Procedure => {
                    DdlFamily::Procedure(ir::lower_drop_procedure_to_procedure_plan(s, sql))
                }
                K::SecurityIntegration => DdlFamily::Integration(
                    ir::lower_drop_security_integration_to_integration_plan(s),
                ),
                K::CatalogIntegration => DdlFamily::Integration(
                    ir::lower_drop_catalog_integration_to_integration_plan(s),
                ),
                K::McpServer => DdlFamily::McpServer(ir::lower_drop_mcp_server_to_plan(
                    s,
                    ir::McpServerKindIr::Hosted,
                )),
                K::ExternalMcpServer => DdlFamily::McpServer(ir::lower_drop_mcp_server_to_plan(
                    s,
                    ir::McpServerKindIr::External,
                )),
                K::Variable => kind_only(facts::StatementKind::DropVariable),
                K::Snapshot => DdlFamily::Stub(Stub::Command(C::DropSnapshot)),
                K::Contact => DdlFamily::Stub(Stub::Command(C::DropContact)),
                // A kind no family reads: its plan names what it drops.
                K::ExternalTable
                | K::Schema
                | K::Database
                | K::Sequence
                | K::Role
                | K::User
                | K::Trigger
                | K::Index
                | K::Type
                | K::Domain
                | K::Extension
                | K::Publication
                | K::Subscription
                | K::Rule
                | K::Tablespace
                | K::Catalog
                | K::Warehouse
                | K::Integration
                | K::ExternalVolume
                | K::Connection
                | K::Stream
                | K::Task
                | K::Pipe
                | K::MaskingPolicy
                | K::RowAccessPolicy
                | K::AggregationPolicy
                | K::AuthenticationPolicy
                | K::PasswordPolicy
                | K::NetworkPolicy
                | K::SessionPolicy
                | K::ProjectionPolicy
                | K::Volume
                | K::ExternalLocation
                | K::StorageCredential
                | K::ServiceCredential
                | K::Metastore
                | K::Workspace
                | K::Agent
                | K::CortexExtension
                | K::Dataset
                | K::DbtProject
                | K::DcmProject
                | K::Experiment
                | K::Gateway
                | K::JoinPolicy
                | K::MaintenancePolicy
                | K::Model
                | K::ModelMonitor
                | K::PackagesPolicy
                | K::PrivacyPolicy
                | K::RestrictedSessionScope
                | K::SnapshotPolicy
                | K::SnapshotSet
                | K::StorageLifecyclePolicy
                | K::ApplicationService
                | K::ArtifactRepository
                | K::OrganizationProfile
                | K::Column
                | K::ExternalMetadata
                | K::ForeignCatalog
                | K::ForeignSchema
                | K::ModelService
                | K::ModelProviderService
                | K::McpService
                | K::AgentService
                | K::Skill
                | K::Provider
                | K::Recipient
                | K::Credential
                | K::IamRole
                | K::SchemaObject
                | K::Other { .. } => DdlFamily::Stub(Stub::Command(C::DropObject)),
            }
        }
        ast::AstStmt::CreateDynamicTable(s) => {
            DdlFamily::DynamicTable(ir::lower_create_dynamic_table_to_dynamic_table_plan(s, sql))
        }
        ast::AstStmt::AlterDynamicTable(s) => {
            DdlFamily::DynamicTable(ir::lower_alter_dynamic_table_to_dynamic_table_plan(s, sql))
        }
        ast::AstStmt::CreateTable(s) => {
            DdlFamily::Table(ir::lower_create_table_to_table_plan(s, sql), None)
        }
        ast::AstStmt::AlterTable(s) => {
            DdlFamily::Table(ir::lower_alter_table_to_table_plan(s, sql), Some(&s.name))
        }
        ast::AstStmt::MysqlRenameTable(s) => {
            DdlFamily::Table(ir::lower_mysql_rename_table_to_table_plan(s, sql), None)
        }
        ast::AstStmt::Truncate(s) => DdlFamily::Table(
            ir::lower_truncate_to_table_plan(s, sql),
            s.target_table.as_ref(),
        ),
        ast::AstStmt::DropAllRowAccessPolicies(s) => DdlFamily::Table(
            ir::lower_drop_all_row_access_policies_to_table_plan(s, sql),
            None,
        ),
        ast::AstStmt::Vacuum(s) => {
            DdlFamily::TableMaintenance(ir::lower_vacuum_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::Optimize(s) => {
            DdlFamily::TableMaintenance(ir::lower_optimize_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::Restore(s) => {
            DdlFamily::TableMaintenance(ir::lower_restore_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::DescribeHistory(s) => DdlFamily::TableMaintenance(
            ir::lower_describe_history_to_table_maintenance_plan(s, sql),
        ),
        ast::AstStmt::RepairTable(s) => {
            DdlFamily::TableMaintenance(ir::lower_repair_table_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::CacheTable(s) => {
            DdlFamily::TableMaintenance(ir::lower_cache_table_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::UncacheTable(s) => {
            DdlFamily::TableMaintenance(ir::lower_uncache_table_to_table_maintenance_plan(s, sql))
        }
        ast::AstStmt::CreateView(view) => DdlFamily::View(match view.materialized_span {
            Some(_) => facts::extract::ViewDdlKind::CreateMaterializedView,
            None => facts::extract::ViewDdlKind::CreateView,
        }),
        ast::AstStmt::AlterView(_) => DdlFamily::View(facts::extract::ViewDdlKind::AlterView),
        ast::AstStmt::AlterMaterializedView(_) => {
            DdlFamily::View(facts::extract::ViewDdlKind::AlterMaterializedView)
        }
        ast::AstStmt::CreatePipe(s) => DdlFamily::Pipe(ir::lower_create_pipe_to_pipe_plan(s, sql)),
        ast::AstStmt::AlterPipe(s) => DdlFamily::Pipe(ir::lower_alter_pipe_to_pipe_plan(s, sql)),
        ast::AstStmt::DropPipe(s) => DdlFamily::Pipe(ir::lower_drop_pipe_to_pipe_plan(s, sql)),
        ast::AstStmt::CreateTag(s) => DdlFamily::Tag(ir::lower_create_tag_to_tag_plan(s, sql)),
        ast::AstStmt::AlterTag(s) => DdlFamily::Tag(ir::lower_alter_tag_to_tag_plan(s, sql)),
        ast::AstStmt::UndropTag(s) => DdlFamily::Tag(ir::lower_undrop_tag_to_tag_plan(s, sql)),
        ast::AstStmt::CreateFileFormat(s) => {
            DdlFamily::FileFormat(ir::lower_create_file_format_to_plan(s, sql))
        }
        ast::AstStmt::AlterFileFormat(s) => {
            DdlFamily::FileFormat(ir::lower_alter_file_format_to_plan(s, sql))
        }
        ast::AstStmt::AlterSession(s) => {
            DdlFamily::Session(ir::lower_alter_session_to_session_plan(s, sql))
        }
        ast::AstStmt::CreateStream(s) => {
            DdlFamily::Stream(ir::lower_create_stream_to_stream_plan(s, sql))
        }
        ast::AstStmt::DropStream(s) => {
            DdlFamily::Stream(ir::lower_drop_stream_to_stream_plan(s, sql))
        }
        ast::AstStmt::CreateNetworkRule(s) => {
            DdlFamily::NetworkRule(ir::lower_create_network_rule_to_network_rule_plan(s, sql))
        }
        ast::AstStmt::AlterNetworkRule(s) => {
            DdlFamily::NetworkRule(ir::lower_alter_network_rule_to_network_rule_plan(s, sql))
        }
        ast::AstStmt::CreateResourceMonitor(s) => DdlFamily::ResourceMonitor(
            ir::lower_create_resource_monitor_to_resource_monitor_plan(s, sql),
        ),
        ast::AstStmt::AlterResourceMonitor(s) => DdlFamily::ResourceMonitor(
            ir::lower_alter_resource_monitor_to_resource_monitor_plan(s, sql),
        ),
        ast::AstStmt::CreateComputePool(s) => {
            DdlFamily::ComputePool(ir::lower_create_compute_pool_to_compute_pool_plan(s, sql))
        }
        ast::AstStmt::AlterComputePool(s) => {
            DdlFamily::ComputePool(ir::lower_alter_compute_pool_to_compute_pool_plan(s, sql))
        }
        ast::AstStmt::CreateGitRepository(s) => DdlFamily::GitRepository(
            ir::lower_create_git_repository_to_git_repository_plan(s, sql),
        ),
        ast::AstStmt::AlterGitRepository(s) => DdlFamily::GitRepository(
            ir::lower_alter_git_repository_to_git_repository_plan(s, sql),
        ),
        ast::AstStmt::CreateExternalFunction(s) => DdlFamily::CreateExternalFunction(s),
        ast::AstStmt::CreateImageRepository(s) => DdlFamily::ImageRepository(
            ir::lower_create_image_repository_to_image_repository_plan(s, sql),
        ),
        ast::AstStmt::AlterImageRepository(s) => DdlFamily::ImageRepository(
            ir::lower_alter_image_repository_to_image_repository_plan(s, sql),
        ),
        ast::AstStmt::CreateStreamlit(s) => {
            DdlFamily::Streamlit(ir::lower_create_streamlit_to_streamlit_plan(s, sql))
        }
        ast::AstStmt::AlterStreamlit(s) => {
            DdlFamily::Streamlit(ir::lower_alter_streamlit_to_streamlit_plan(s, sql))
        }
        ast::AstStmt::CreateService(s) => {
            DdlFamily::Service(ir::lower_create_service_to_service_plan(s, sql))
        }
        ast::AstStmt::AlterService(s) => {
            DdlFamily::Service(ir::lower_alter_service_to_service_plan(s, sql))
        }
        ast::AstStmt::CreateNotebook(s) => {
            DdlFamily::Notebook(ir::lower_create_notebook_to_notebook_plan(s, sql))
        }
        ast::AstStmt::AlterNotebook(s) => {
            DdlFamily::Notebook(ir::lower_alter_notebook_to_notebook_plan(s, sql))
        }
        ast::AstStmt::CreateSemanticView(s) => {
            DdlFamily::SemanticView(ir::lower_create_semantic_view_to_semantic_view_plan(s, sql))
        }
        ast::AstStmt::AlterSemanticView(s) => {
            DdlFamily::SemanticView(ir::lower_alter_semantic_view_to_semantic_view_plan(s, sql))
        }
        ast::AstStmt::CreateCortexSearchService(s) => {
            DdlFamily::CortexSearchService(ir::lower_create_cortex_search_service_to_plan(s, sql))
        }
        ast::AstStmt::CreateMcpServer(s) => {
            DdlFamily::McpServer(ir::lower_create_mcp_server_to_plan(s))
        }
        ast::AstStmt::CreateExternalMcpServer(s) => {
            DdlFamily::McpServer(ir::lower_create_external_mcp_server_to_plan(s, sql))
        }
        ast::AstStmt::AlterCortexSearchService(s) => {
            DdlFamily::CortexSearchService(ir::lower_alter_cortex_search_service_to_plan(s, sql))
        }
        ast::AstStmt::CreateApplicationPackage(s) => {
            DdlFamily::ApplicationPackage(ir::lower_create_application_package_to_plan(s, sql))
        }
        ast::AstStmt::AlterApplicationPackage(s) => {
            DdlFamily::ApplicationPackage(ir::lower_alter_application_package_to_plan(s, sql))
        }
        ast::AstStmt::CreateApplication(s) => {
            DdlFamily::Application(ir::lower_create_application_to_plan(s, sql))
        }
        ast::AstStmt::AlterApplication(s) => {
            DdlFamily::Application(ir::lower_alter_application_to_plan(s, sql))
        }
        ast::AstStmt::CreateListing(s) => {
            DdlFamily::Listing(ir::lower_create_listing_to_plan(s, sql))
        }
        ast::AstStmt::AlterListing(s) => {
            DdlFamily::Listing(ir::lower_alter_listing_to_plan(s, sql))
        }
        ast::AstStmt::CreateManagedAccount(s) => {
            DdlFamily::ManagedAccount(ir::lower_create_managed_account_to_plan(s, sql))
        }
        ast::AstStmt::CreateAccount(s) => {
            DdlFamily::OrgAccount(ir::lower_create_account_to_plan(s, sql))
        }
        ast::AstStmt::StageFileCommand(s) => DdlFamily::StageFileCommand(s),
        ast::AstStmt::CreateSecret(s) => {
            DdlFamily::Secret(ir::lower_create_secret_to_secret_plan(s, sql))
        }
        ast::AstStmt::AlterSecret(s) => {
            DdlFamily::Secret(ir::lower_alter_secret_to_secret_plan(s, sql))
        }
        ast::AstStmt::CreateShare(s) => {
            DdlFamily::Share(ir::lower_create_share_to_share_plan(s, sql))
        }
        ast::AstStmt::AlterShare(s) => {
            DdlFamily::Share(ir::lower_alter_share_to_share_plan(s, sql))
        }
        ast::AstStmt::CreateDatashare(s) => {
            DdlFamily::Datashare(ir::lower_create_datashare_to_datashare_plan(s, sql))
        }
        ast::AstStmt::AlterDatashare(s) => {
            DdlFamily::Datashare(ir::lower_alter_datashare_to_datashare_plan(s, sql))
        }
        ast::AstStmt::CreateSchema(s) => {
            DdlFamily::Schema(ir::lower_create_schema_to_schema_plan(s, sql))
        }
        ast::AstStmt::AlterSchema(s) => {
            DdlFamily::Schema(ir::lower_alter_schema_to_schema_plan(s, sql))
        }
        ast::AstStmt::DropSchema(s) => {
            DdlFamily::Schema(ir::lower_drop_schema_to_schema_plan(s, sql))
        }
        ast::AstStmt::CreateCatalog(s) => {
            DdlFamily::Catalog(ir::lower_create_catalog_to_catalog_plan(s, sql))
        }
        ast::AstStmt::AlterCatalog(s) => {
            DdlFamily::Catalog(ir::lower_alter_catalog_to_catalog_plan(s, sql))
        }
        ast::AstStmt::DropCatalog(s) => {
            DdlFamily::Catalog(ir::lower_drop_catalog_to_catalog_plan(s, sql))
        }
        ast::AstStmt::Use(s) => DdlFamily::Use(ir::lower_use_to_use_plan(s, sql)),
        ast::AstStmt::CreateTask(s) => DdlFamily::Task(ir::lower_create_task_to_task_plan(s, sql)),
        ast::AstStmt::AlterTask(s) => DdlFamily::Task(ir::lower_alter_task_to_task_plan(s, sql)),
        ast::AstStmt::DropTask(s) => DdlFamily::Task(ir::lower_drop_task_to_task_plan(s, sql)),
        ast::AstStmt::ExecuteTask(s) => {
            DdlFamily::Task(ir::lower_execute_task_to_task_plan(s, sql))
        }
        ast::AstStmt::CreateAlert(s) => {
            DdlFamily::Alert(ir::lower_create_alert_to_alert_plan(s, sql))
        }
        ast::AstStmt::AlterAlert(s) => {
            DdlFamily::Alert(ir::lower_alter_alert_to_alert_plan(s, sql))
        }
        ast::AstStmt::CreateDataMetricFunction(s) => {
            DdlFamily::Dmf(ir::lower_create_data_metric_function_to_plan(s, sql))
        }
        ast::AstStmt::CreateReplicationFailoverGroup(s) => {
            DdlFamily::ReplGroup(ir::lower_create_replication_failover_group_to_plan(s, sql))
        }
        // A routine definition is lowered with the script's reasoning,
        // which the dispatch holds.
        ast::AstStmt::CreateFunction(s) => DdlFamily::CreateFunction(s),
        ast::AstStmt::CreateTableFunction(s) => DdlFamily::CreateTableFunction(s),
        ast::AstStmt::AlterFunction(s) => {
            DdlFamily::Function(ir::lower_alter_function_to_function_plan(s, sql))
        }
        ast::AstStmt::MysqlCreateLoadableFunction(s) => {
            DdlFamily::Function(ir::lower_loadable_function_to_function_plan(s, sql))
        }
        ast::AstStmt::CreateProcedure(s) => DdlFamily::CreateProcedure(s),
        ast::AstStmt::AlterProcedure(s) => {
            DdlFamily::Procedure(ir::lower_alter_procedure_to_procedure_plan(s, sql))
        }
        ast::AstStmt::CreateDatabase(s) => {
            DdlFamily::Database(ir::lower_create_database_to_database_plan(s, sql))
        }
        ast::AstStmt::AlterDatabase(s) => {
            DdlFamily::Database(ir::lower_alter_database_to_database_plan(s, sql))
        }
        ast::AstStmt::DropDatabase(s) => {
            DdlFamily::Database(ir::lower_drop_database_to_database_plan(s, sql))
        }
        ast::AstStmt::CreateWarehouse(s) => {
            DdlFamily::Warehouse(ir::lower_create_warehouse_to_warehouse_plan(s, sql))
        }
        ast::AstStmt::AlterWarehouse(s) => {
            DdlFamily::Warehouse(ir::lower_alter_warehouse_to_warehouse_plan(s, sql))
        }
        ast::AstStmt::DropWarehouse(s) => {
            DdlFamily::Warehouse(ir::lower_drop_warehouse_to_warehouse_plan(s, sql))
        }
        ast::AstStmt::CreateStorageCredential(s) => DdlFamily::StorageCredential(
            ir::lower_create_storage_credential_to_storage_credential_plan(s, sql, placeholders),
        ),
        ast::AstStmt::AlterStorageCredential(s) => DdlFamily::StorageCredential(
            ir::lower_alter_storage_credential_to_storage_credential_plan(s, sql, placeholders),
        ),
        ast::AstStmt::DropStorageCredential(s) => DdlFamily::StorageCredential(
            ir::lower_drop_storage_credential_to_storage_credential_plan(s, sql),
        ),
        ast::AstStmt::CreateVolume(s) => {
            DdlFamily::Volume(ir::lower_create_volume_to_volume_plan(s, sql))
        }
        ast::AstStmt::AlterVolume(s) => {
            DdlFamily::Volume(ir::lower_alter_volume_to_volume_plan(s, sql))
        }
        ast::AstStmt::DropVolume(s) => {
            DdlFamily::Volume(ir::lower_drop_volume_to_volume_plan(s, sql))
        }
        ast::AstStmt::CreateExternalLocation(s) => DdlFamily::ExternalLocation(
            ir::lower_create_external_location_to_external_location_plan(s, sql),
        ),
        ast::AstStmt::AlterExternalLocation(s) => DdlFamily::ExternalLocation(
            ir::lower_alter_external_location_to_external_location_plan(s, sql),
        ),
        ast::AstStmt::DropExternalLocation(s) => DdlFamily::ExternalLocation(
            ir::lower_drop_external_location_to_external_location_plan(s, sql),
        ),
        ast::AstStmt::CreateConnection(s) => {
            DdlFamily::Connection(ir::lower_create_connection_to_connection_plan(s, sql))
        }
        ast::AstStmt::AlterConnection(s) => {
            DdlFamily::Connection(ir::lower_alter_connection_to_connection_plan(s, sql))
        }
        ast::AstStmt::DropConnection(s) => {
            DdlFamily::Connection(ir::lower_drop_connection_to_connection_plan(s, sql))
        }
        ast::AstStmt::MssqlCreateExternalDataSource(s) => {
            DdlFamily::MssqlCreateExternalDataSource(s)
        }
        ast::AstStmt::MssqlAlterExternalDataSource(s) => DdlFamily::MssqlAlterExternalDataSource(s),
        ast::AstStmt::CreateForeignServer(s) => {
            DdlFamily::ForeignServer(ir::lower_create_foreign_server_to_plan(s, sql))
        }
        ast::AstStmt::AlterForeignServer(s) => {
            DdlFamily::ForeignServer(ir::lower_alter_foreign_server_to_plan(s, sql))
        }
        ast::AstStmt::MssqlAlterServerConfiguration(s) => {
            DdlFamily::MssqlAlterServerConfiguration(s)
        }
        ast::AstStmt::MysqlLoadData(s) => DdlFamily::MysqlLoadData(s),
        ast::AstStmt::CreateEvent(s) => DdlFamily::Event(ir::lower_create_event_to_plan(s, sql)),
        ast::AstStmt::AlterEvent(s) => DdlFamily::Event(ir::lower_alter_event_to_plan(s, sql)),
        ast::AstStmt::CreateMysqlTrigger(s) => DdlFamily::CreateMysqlTrigger(s),
        ast::AstStmt::CreateMssqlTrigger(s) => DdlFamily::CreateMssqlTrigger(s),
        ast::AstStmt::CreateForeignTable(s) => DdlFamily::CreateForeignTable(s),
        ast::AstStmt::ImportForeignSchema(s) => DdlFamily::ImportForeignSchema(s),
        ast::AstStmt::CreateUserMapping(s) => {
            DdlFamily::UserMapping(ir::lower_create_user_mapping_to_plan(s, sql))
        }
        ast::AstStmt::AlterUserMapping(s) => {
            DdlFamily::UserMapping(ir::lower_alter_user_mapping_to_plan(s, sql))
        }
        ast::AstStmt::DropUserMapping(s) => {
            DdlFamily::UserMapping(ir::lower_drop_user_mapping_to_plan(s, sql))
        }
        ast::AstStmt::CreateFlow(s) => DdlFamily::Flow(ir::lower_create_flow_to_flow_plan(s, sql)),
        ast::AstStmt::CreatePasswordPolicy(p) => DdlFamily::Policy(
            ir::lower_create_password_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterPasswordPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_password_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropPasswordPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_password_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateSessionPolicy(p) => DdlFamily::Policy(
            ir::lower_create_session_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterSessionPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_session_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropSessionPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_session_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateNetworkPolicy(p) => DdlFamily::Policy(
            ir::lower_create_network_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterNetworkPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_network_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropNetworkPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_network_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateAuthenticationPolicy(p) => DdlFamily::Policy(
            ir::lower_create_authentication_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterAuthenticationPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_authentication_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropAuthenticationPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_authentication_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateAggregationPolicy(p) => DdlFamily::Policy(
            ir::lower_create_aggregation_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterAggregationPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_aggregation_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropAggregationPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_aggregation_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateProjectionPolicy(p) => DdlFamily::Policy(
            ir::lower_create_projection_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterProjectionPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_projection_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropProjectionPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_projection_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateJoinPolicy(p) => DdlFamily::Policy(
            ir::lower_create_join_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterJoinPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_join_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropJoinPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_join_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateMaskingPolicy(p) => DdlFamily::Policy(
            ir::lower_create_masking_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterMaskingPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_masking_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropMaskingPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_masking_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreateRowAccessPolicy(p) => DdlFamily::Policy(
            ir::lower_create_row_access_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::AlterRowAccessPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_row_access_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::DropRowAccessPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_row_access_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Standard,
        ),
        ast::AstStmt::CreatePgPolicy(p) => DdlFamily::Policy(
            ir::lower_create_pg_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Postgres,
        ),
        ast::AstStmt::AlterPgPolicy(p) => DdlFamily::Policy(
            ir::lower_alter_pg_policy_to_policy_plan(p, sql),
            facts::extract::PolicyDialectOrigin::Postgres,
        ),
        ast::AstStmt::DropPgPolicy(p) => DdlFamily::Policy(
            ir::lower_drop_pg_policy_to_policy_plan(p),
            facts::extract::PolicyDialectOrigin::Postgres,
        ),
        ast::AstStmt::CreateApiIntegration(p) => {
            DdlFamily::Integration(ir::lower_create_api_integration_to_integration_plan(p, sql))
        }
        ast::AstStmt::AlterApiIntegration(p) => {
            DdlFamily::Integration(ir::lower_alter_api_integration_to_integration_plan(p, sql))
        }
        ast::AstStmt::DropApiIntegration(p) => {
            DdlFamily::Integration(ir::lower_drop_api_integration_to_integration_plan(p))
        }
        ast::AstStmt::CreateStorageIntegration(p) => DdlFamily::Integration(
            ir::lower_create_storage_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterStorageIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_storage_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::DropStorageIntegration(p) => {
            DdlFamily::Integration(ir::lower_drop_storage_integration_to_integration_plan(p))
        }
        ast::AstStmt::CreateExternalAccessIntegration(p) => DdlFamily::Integration(
            ir::lower_create_external_access_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterExternalAccessIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_external_access_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::DropExternalAccessIntegration(p) => DdlFamily::Integration(
            ir::lower_drop_external_access_integration_to_integration_plan(p),
        ),
        ast::AstStmt::CreateNotificationIntegration(p) => DdlFamily::Integration(
            ir::lower_create_notification_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterNotificationIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_notification_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::DropNotificationIntegration(p) => DdlFamily::Integration(
            ir::lower_drop_notification_integration_to_integration_plan(p),
        ),
        ast::AstStmt::CreateSecurityIntegration(p) => DdlFamily::Integration(
            ir::lower_create_security_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterSecurityIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_security_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::CreateCatalogIntegration(p) => DdlFamily::Integration(
            ir::lower_create_catalog_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::AlterCatalogIntegration(p) => DdlFamily::Integration(
            ir::lower_alter_catalog_integration_to_integration_plan(p, sql),
        ),
        ast::AstStmt::CreateDomain(_) => DdlFamily::Pg(facts::extract::PgDdlKind::CreateDomain),
        ast::AstStmt::AlterDomain(_) => DdlFamily::Pg(facts::extract::PgDdlKind::AlterDomain),
        ast::AstStmt::DropDomain(_) => DdlFamily::Pg(facts::extract::PgDdlKind::DropDomain),
        ast::AstStmt::CreateExtension(_) => {
            DdlFamily::Pg(facts::extract::PgDdlKind::CreateExtension)
        }
        ast::AstStmt::Refresh(_) => DdlFamily::Stub(Stub::Command(C::Refresh)),
        ast::AstStmt::Reindex(_) => DdlFamily::Pg(facts::extract::PgDdlKind::Reindex),
        ast::AstStmt::CreateIndex(_) => DdlFamily::Pg(facts::extract::PgDdlKind::CreateIndex),
        ast::AstStmt::AlterIndex(_) => DdlFamily::Pg(facts::extract::PgDdlKind::AlterIndex),
        ast::AstStmt::DoBlock(_) => DdlFamily::Pg(facts::extract::PgDdlKind::DoBlock),
        ast::AstStmt::CreatePgTrigger(_) => {
            DdlFamily::Pg(facts::extract::PgDdlKind::CreatePgTrigger)
        }
        ast::AstStmt::AlterPgTrigger(_) => DdlFamily::Pg(facts::extract::PgDdlKind::AlterPgTrigger),
        ast::AstStmt::DropPgTrigger(_) => DdlFamily::Pg(facts::extract::PgDdlKind::DropPgTrigger),
        ast::AstStmt::PgDropIndex(_) => DdlFamily::Pg(facts::extract::PgDdlKind::DropPgIndex),
        ast::AstStmt::PgDropExtension(_) => {
            DdlFamily::Pg(facts::extract::PgDdlKind::DropPgExtension)
        }
        ast::AstStmt::PgAlterTableTriggerState(_) => {
            DdlFamily::Pg(facts::extract::PgDdlKind::AlterPgTableTriggerState)
        }
        // CREATE / ALTER / DROP { USER | ROLE | LOGIN } now flow
        // through the dialect-neutral `AstStmt::CreatePrincipal` /
        // `AlterPrincipal` / `DropPrincipal` substrate; their
        // StatementKind mapping happens via `DdlPlan::statement_kind`
        // rather than the PG-prefixed `PgDdlKind` enum.
        ast::AstStmt::PgSet(s) => DdlFamily::Session(ir::lower_pg_set_to_session_plan(s, sql)),
        ast::AstStmt::PgDiscard(_) => DdlFamily::Pg(facts::extract::PgDdlKind::PgDiscard),
        ast::AstStmt::PgCreateRule(_) => DdlFamily::Pg(facts::extract::PgDdlKind::CreatePgRule),
        ast::AstStmt::PgAlterRule(_) => DdlFamily::Pg(facts::extract::PgDdlKind::AlterPgRule),
        ast::AstStmt::PgDropRule(_) => DdlFamily::Pg(facts::extract::PgDdlKind::DropPgRule),
        ast::AstStmt::PgDropOwned(_) => DdlFamily::Pg(facts::extract::PgDdlKind::PgDropOwned),
        ast::AstStmt::PgReassignOwned(_) => {
            DdlFamily::Pg(facts::extract::PgDdlKind::PgReassignOwned)
        }
        ast::AstStmt::PgCreateTablespace(_) => {
            DdlFamily::Pg(facts::extract::PgDdlKind::PgCreateTablespace)
        }
        ast::AstStmt::PgAlterTablespace(_) => {
            DdlFamily::Pg(facts::extract::PgDdlKind::PgAlterTablespace)
        }
        ast::AstStmt::PgDropTablespace(_) => {
            DdlFamily::Pg(facts::extract::PgDdlKind::PgDropTablespace)
        }
        ast::AstStmt::PgPublication(_) => DdlFamily::Pg(facts::extract::PgDdlKind::PgPublication),
        ast::AstStmt::PgSubscription(_) => DdlFamily::Pg(facts::extract::PgDdlKind::PgSubscription),
        ast::AstStmt::PgAlterSystem(_) => DdlFamily::Pg(facts::extract::PgDdlKind::PgAlterSystem),
        ast::AstStmt::PgLockTable(_) => DdlFamily::Pg(facts::extract::PgDdlKind::PgLockTable),
        ast::AstStmt::PgDropSequence(_) => DdlFamily::Pg(facts::extract::PgDdlKind::PgDropSequence),
        ast::AstStmt::PgDropType(_) => DdlFamily::Pg(facts::extract::PgDdlKind::PgDropType),
        ast::AstStmt::CreateSequence(_) => DdlFamily::Pg(facts::extract::PgDdlKind::CreateSequence),
        ast::AstStmt::AlterSequence(_) => DdlFamily::Pg(facts::extract::PgDdlKind::AlterSequence),
        ast::AstStmt::CreateType(_) => DdlFamily::Pg(facts::extract::PgDdlKind::CreateType),
        ast::AstStmt::AlterType(_) => DdlFamily::Pg(facts::extract::PgDdlKind::AlterType),
        ast::AstStmt::CreateSynonym(_) => DdlFamily::Pg(facts::extract::PgDdlKind::CreateSynonym),
        ast::AstStmt::MssqlBackup(s) => DdlFamily::MssqlBackup(s),
        ast::AstStmt::MssqlDbcc(s) => DdlFamily::MssqlDbcc(s),
        ast::AstStmt::MssqlKeyManagement(s) => DdlFamily::MssqlKeyManagement(s),
        ast::AstStmt::MssqlSecurityPolicy(s) => DdlFamily::MssqlSecurityPolicy(s),
        ast::AstStmt::MssqlKeyBackup(s) => DdlFamily::MssqlKeyBackup(s),
        ast::AstStmt::MssqlAssembly(s) => DdlFamily::MssqlAssembly(s),
        ast::AstStmt::MssqlAddSignature(s) => DdlFamily::MssqlAddSignature(s),
        ast::AstStmt::MssqlAlterServiceMasterKey(s) => DdlFamily::MssqlAlterServiceMasterKey(s),
        ast::AstStmt::PgAlterDefaultPrivileges(s) => DdlFamily::PgAlterDefaultPrivileges(s),
        ast::AstStmt::MssqlRestore(s) => DdlFamily::MssqlRestore(s),
        ast::AstStmt::PgCopy(s) => DdlFamily::PgCopy(s),
        ast::AstStmt::BqExportData(_) => DdlFamily::Bq(facts::extract::BqDdlKind::ExportData),
        ast::AstStmt::BqLoadData(_) => DdlFamily::Bq(facts::extract::BqDdlKind::LoadData),
        ast::AstStmt::BqAssert(_) => DdlFamily::Bq(facts::extract::BqDdlKind::Assert),
        ast::AstStmt::BqCreateModel(_) => DdlFamily::Bq(facts::extract::BqDdlKind::CreateModel),
        ast::AstStmt::BqAlterModel(_) => DdlFamily::Bq(facts::extract::BqDdlKind::AlterModel),
        ast::AstStmt::BqDropModel(_) => DdlFamily::Bq(facts::extract::BqDdlKind::DropModel),
        ast::AstStmt::BqExportModel(_) => DdlFamily::Bq(facts::extract::BqDdlKind::ExportModel),
        ast::AstStmt::BqCreateSnapshotTable(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateSnapshotTable)
        }
        ast::AstStmt::BqDropSnapshotTable(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::DropSnapshotTable)
        }
        ast::AstStmt::BqCreateSearchIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateSearchIndex)
        }
        ast::AstStmt::BqDropSearchIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::DropSearchIndex)
        }
        ast::AstStmt::BqCreateVectorIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateVectorIndex)
        }
        ast::AstStmt::BqAlterVectorIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::AlterVectorIndex)
        }
        ast::AstStmt::BqDropVectorIndex(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::DropVectorIndex)
        }
        // Cross-dialect — only routed here so the BQ-EXTTBL-*-LEAK
        // rules can fire on BQ-style external tables. The lowering
        // populates `bq_options: None` for Snowflake-style external
        // tables (LOCATION / INTEGRATION) so the BQ-side rules
        // correctly stay silent on the non-BQ shape.
        ast::AstStmt::CreateExternalTable(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateExternalTable)
        }
        ast::AstStmt::CreateExternalSchema(_) => {
            DdlFamily::Bq(facts::extract::BqDdlKind::CreateExternalSchema)
        }
        ast::AstStmt::MssqlBulkInsert(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::BulkInsert)
        }
        ast::AstStmt::MssqlCreateExternalModel(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::CreateExternalModel)
        }
        ast::AstStmt::MssqlAlterExternalModel(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::AlterExternalModel)
        }
        ast::AstStmt::MssqlDropExternalModel(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::DropExternalModel)
        }
        ast::AstStmt::CreatePrincipal(p) => {
            // CREATE LOGIN / CREATE USER (MSSQL) parse to the
            // dialect-neutral `AstStmt::CreatePrincipal`. The
            // MSSQL-specific source-clause classifier rides on
            // `options.mssql_source`; those statements go through the
            // MssqlDdlKind dispatch so rules keyed on
            // `kind: mssql_create_login` / `kind: mssql_create_user`
            // fire.
            if p.options.mssql_source.is_some() {
                if let Some(x) = match p.principal_kind {
                    ast::types::PrincipalKind::Login => {
                        Some(facts::extract::MssqlDdlKind::CreateLogin)
                    }
                    ast::types::PrincipalKind::User => {
                        Some(facts::extract::MssqlDdlKind::CreateUser)
                    }
                    ast::types::PrincipalKind::Role => None,
                    // A Redshift GROUP is never an MSSQL principal — it has no
                    // MSSQL DDL kind. (Only reachable when mssql_source is Some,
                    // which never holds for GROUP; the arm keeps the match total.)
                    ast::types::PrincipalKind::Group => None,
                    // Application roles ride the neutral principal path
                    // (kind discriminated via ddl.principal.kind).
                    ast::types::PrincipalKind::ApplicationRole => None,
                    // A Snowflake DATABASE ROLE is never an MSSQL principal
                    // (mssql_source never holds for it); keeps the match total.
                    ast::types::PrincipalKind::DatabaseRole => None,
                } {
                    return DdlFamily::Mssql(x);
                }
            }
            DdlFamily::Principal
        }
        ast::AstStmt::AlterPrincipal(p) => {
            // ALTER / DROP LOGIN — LOGIN statements are T-SQL-shaped in
            // every dialect that parses them, so they keep the
            // mssql_-prefixed kinds for naming consistency with
            // `mssql_create_login`.
            if p.principal_kind == ast::types::PrincipalKind::Login {
                return DdlFamily::Mssql(facts::extract::MssqlDdlKind::AlterLogin);
            }
            DdlFamily::Principal
        }
        ast::AstStmt::DropPrincipal(p) => {
            if p.principal_kind == ast::types::PrincipalKind::Login {
                return DdlFamily::Mssql(facts::extract::MssqlDdlKind::DropLogin);
            }
            DdlFamily::Principal
        }
        ast::AstStmt::MssqlSetOption(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::SetOption)
        }
        ast::AstStmt::DropMssqlTrigger(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::DropTrigger)
        }
        ast::AstStmt::MssqlTriggerState(_) => {
            DdlFamily::Mssql(facts::extract::MssqlDdlKind::TriggerState)
        }
        ast::AstStmt::CommentOn(c) => DdlFamily::CommentOn(c),
        ast::AstStmt::Show(_) => DdlFamily::Show,
        ast::AstStmt::ExecuteImmediate { span, .. } => DdlFamily::ExecuteImmediate(span),
        ast::AstStmt::ExecuteImmediateFrom(e) => DdlFamily::ExecuteImmediateFrom(e),
        ast::AstStmt::PgPrepare(p) => DdlFamily::PgPrepare(p),
        ast::AstStmt::MssqlExecuteAs(e) => DdlFamily::MssqlExecuteAs(e),
        ast::AstStmt::MssqlRevert { span, .. } => DdlFamily::MssqlRevert(span),
        ast::AstStmt::MssqlSetuser(s) => DdlFamily::MssqlSetuser(s),
        ast::AstStmt::MssqlAuditDdl(a) => DdlFamily::MssqlAuditDdl(a),
        ast::AstStmt::MssqlEventDdl(e) => DdlFamily::MssqlEventDdl(e),
        ast::AstStmt::MssqlSecurityObjectDdl(s) => DdlFamily::MssqlSecurityObjectDdl(s),
        ast::AstStmt::MssqlExec(e) => DdlFamily::MssqlExec(e),
        // An argument list not read has no typed argument.
        ast::AstStmt::Call {
            span,
            procedure_name_span,
            args,
            ..
        } => DdlFamily::Call(
            span,
            procedure_name_span,
            args.as_deref().unwrap_or_default(),
        ),
        ast::AstStmt::UndropTable(s) => DdlFamily::Stub(Stub::Command(match s.object {
            ast::AstUndropObject::Table | ast::AstUndropObject::MaterializedView => C::UndropTable,
            ast::AstUndropObject::Volume => C::UndropVolume,
        })),
        ast::AstStmt::UndropType(_) => DdlFamily::Stub(Stub::Command(C::UndropType)),
        ast::AstStmt::CreateSnapshot(_) => DdlFamily::Stub(Stub::Command(C::CreateSnapshot)),
        ast::AstStmt::AlterSnapshot(_) => DdlFamily::Stub(Stub::Command(C::AlterSnapshot)),
        ast::AstStmt::CreateContact(_) => DdlFamily::Stub(Stub::Command(C::CreateContact)),
        ast::AstStmt::AlterContact(_) => DdlFamily::Stub(Stub::Command(C::AlterContact)),
        ast::AstStmt::UndropDatabase(_) => DdlFamily::Stub(Stub::Command(C::UndropDatabase)),
        ast::AstStmt::UndropSchema(_) => DdlFamily::Stub(Stub::Command(C::UndropSchema)),
        ast::AstStmt::AnalyzeStmt(_) => DdlFamily::Stub(Stub::Command(C::Analyze)),
        ast::AstStmt::DbxCommand(c) => {
            use ast::AstDbxCommandKind as K;
            let command = |kind: C| DdlFamily::Stub(Stub::Command(kind));
            match &c.kind {
                K::Tag { unset: false, .. } => command(C::DbxSetTag),
                K::Tag { unset: true, .. } => command(C::DbxUnsetTag),
                K::CreateWidget { .. } => command(C::DbxCreateWidget),
                K::RemoveWidget { .. } => command(C::DbxRemoveWidget),
                K::CacheSelect { .. } => command(C::DbxCacheSelect),
                K::ClearCache => command(C::DbxClearCache),
                K::InsertDirectory { .. } => command(C::DbxInsertDirectory),
                K::ConvertToDelta { .. } => command(C::DbxConvertToDelta),
                K::Reorg { .. } => command(C::DbxReorg),
                K::Sync { .. } => command(C::DbxSync),
                K::Generate { .. } => command(C::DbxGenerate),
                K::CreateBloomFilterIndex { .. } => command(C::DbxCreateBloomFilterIndex),
                K::DropBloomFilterIndex { .. } => command(C::DbxDropBloomFilterIndex),
                K::CreateRecipient { using_id, .. } => command(C::DbxCreateRecipient {
                    using_id: using_id.is_some(),
                }),
                K::AlterRecipient { action, .. } => {
                    use ast::AstAlterRecipientAction as A;
                    use facts::ddl::RecipientAlterAction as F;
                    command(C::DbxAlterRecipient {
                        action: action.as_ref().map(|action| match action {
                            A::RenameTo(_) => F::RenameTo,
                            A::OwnerTo { .. } => F::OwnerTo,
                            A::SetProperties(_) => F::SetProperties,
                            A::UnsetProperties(_) => F::UnsetProperties,
                        }),
                    })
                }
                K::AlterProvider { action, .. } => {
                    use ast::AstAlterProviderAction as A;
                    use facts::ddl::ProviderAlterAction as F;
                    command(C::DbxAlterProvider {
                        action: action.as_ref().map(|action| match action {
                            A::RenameTo(_) => F::RenameTo,
                            A::OwnerTo { .. } => F::OwnerTo,
                        }),
                    })
                }
                K::AddResource { kind, .. } => command(C::DbxAdd(*kind)),
                K::ListResources { kind, .. } => command(C::DbxList(*kind)),
                K::Analyze { .. } => command(C::Analyze),
                K::FsckRepair { .. } => command(C::DbxFsckRepair),
                K::RepairPrivileges { .. } => command(C::DbxRepairPrivileges),
                K::LoadData { .. } => command(C::DbxLoadData),
                K::CreatePolicy(policy) => {
                    DdlFamily::AbacPolicy(ir::lower_create_abac_policy_to_plan(c, policy, sql))
                }
                K::DropPolicy { name, on } => {
                    DdlFamily::AbacPolicy(ir::lower_drop_abac_policy_to_plan(c, *name, on, sql))
                }
            }
        }
        ast::AstStmt::PgCluster(_) => DdlFamily::Stub(Stub::Command(C::Cluster)),
        ast::AstStmt::PgListen(_) => DdlFamily::Stub(Stub::Command(C::Listen)),
        ast::AstStmt::PgNotify(_) => DdlFamily::Stub(Stub::Command(C::Notify)),
        ast::AstStmt::PgUnlisten(_) => DdlFamily::Stub(Stub::Command(C::Unlisten)),
        ast::AstStmt::PgCreateAggregate(s) => DdlFamily::Stub(Stub::KindOnly(
            facts::StatementKind::PgCreateAggregate,
            s.span,
        )),
        ast::AstStmt::PgCreateOperator(s) => DdlFamily::Stub(Stub::KindOnly(
            facts::StatementKind::PgCreateOperator,
            s.span,
        )),
        ast::AstStmt::MssqlCreateVectorIndex(_) => {
            DdlFamily::Stub(Stub::Command(C::CreateVectorIndex))
        }
        // Scripting locals: scalar `DECLARE @var <type>` and T-SQL table
        // variable `DECLARE @t TABLE(...)`. Both lower to the IR's
        // (ControlFlow, Declare|DeclareTable) DdlPlan but don't have
        // per-family fact projections — emit a kind-only stub so they
        // classify as CONTROL in the ledger instead of falling through
        // to the query evaluator's Opaque RelPlan fallback.
        ast::AstStmt::Declare { variables, .. } => DdlFamily::Declare(variables),
        ast::AstStmt::DeclareTable {
            name,
            table_keyword_span,
            ..
        } => DdlFamily::DeclareTable(name, table_keyword_span),
        // PostgreSQL prepared-statement lifecycle: `EXECUTE` and
        // `DEALLOCATE` hold no statement (`PREPARE` is read above).
        ast::AstStmt::PgExecute(_) => DdlFamily::Stub(Stub::Command(C::Execute)),
        ast::AstStmt::PgDeallocate(_) => DdlFamily::Stub(Stub::Command(C::Deallocate)),
        ast::AstStmt::Reconfigure { span, .. } => {
            DdlFamily::Stub(Stub::KindOnly(facts::StatementKind::Reconfigure, *span))
        }
        ast::AstStmt::MssqlServerCommand { span, .. } => DdlFamily::Stub(Stub::KindOnly(
            facts::StatementKind::MssqlServerCommand,
            *span,
        )),
        ast::AstStmt::MysqlAdmin(admin) => {
            use ast::{AstMysqlAdminKind as A, AstMysqlTableOperation as Op};
            let kind_only = |kind| DdlFamily::Stub(Stub::KindOnly(kind, admin.span));
            match &admin.kind {
                A::TableMaintenance { operation, .. } => {
                    DdlFamily::Stub(Stub::Command(match operation {
                        Op::Analyze => C::Analyze,
                        Op::Optimize => C::OptimizeTable,
                        Op::Check => C::CheckTable,
                        Op::Checksum => C::ChecksumTable,
                        Op::Repair => C::RepairTable,
                    }))
                }
                A::Flush { .. } => kind_only(facts::StatementKind::Flush),
                A::Kill { .. } => kind_only(facts::StatementKind::Kill),
                A::AlterInstance => kind_only(facts::StatementKind::AlterInstance),
                A::Xa => kind_only(facts::StatementKind::XaTransaction),
                A::RenameUser { .. } => kind_only(facts::StatementKind::RenameUser),
            }
        }
        // The query reading reads these.
        ast::AstStmt::Select(_)
        | ast::AstStmt::SetSelect(_)
        | ast::AstStmt::ValuesQuery(_)
        | ast::AstStmt::PipeQuery(_)
        | ast::AstStmt::Insert(_)
        | ast::AstStmt::ReplaceInto(_)
        | ast::AstStmt::MultiInsert(_)
        | ast::AstStmt::Update(_)
        | ast::AstStmt::Delete(_)
        | ast::AstStmt::Merge(_)
        | ast::AstStmt::Explain(_)
        | ast::AstStmt::PsqlGexec(_)
        | ast::AstStmt::Perform(_)
        | ast::AstStmt::DeclareCursor { .. } => DdlFamily::Query,
        ast::AstStmt::Grant(g) => DdlFamily::Privilege(ir::lower_grant_to_privilege_plan(g)),
        ast::AstStmt::Revoke(r) => DdlFamily::Privilege(ir::lower_revoke_to_privilege_plan(r)),
        ast::AstStmt::Deny(d) => DdlFamily::Privilege(ir::lower_deny_to_privilege_plan(d)),
        ast::AstStmt::AlterAuthorization(a) => {
            DdlFamily::Privilege(ir::lower_alter_authorization_to_privilege_plan(a))
        }
        ast::AstStmt::DeclareHandler(h) => DdlFamily::Handler(h),
        ast::AstStmt::AlterUser(u) => DdlFamily::AlterUser(u),
        ast::AstStmt::AlterAccount(a) => DdlFamily::AlterAccount(a),
        // Text not parsed as a statement, and batch separators.
        ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::ClauseFragment { .. }
        | ast::AstStmt::JinjaPlaceholder { .. }
        | ast::AstStmt::JinjaConditionalStmt(_)
        | ast::AstStmt::Error { .. } => DdlFamily::Unparsed,
        // Transaction control, control flow, cursors and SET: their kind;
        // they name no object. A body's statements are read on their own.
        ast::AstStmt::MssqlTryCatch(_) => kind_only(facts::StatementKind::TryCatch),
        ast::AstStmt::MssqlIf(_) => kind_only(facts::StatementKind::If),
        ast::AstStmt::MssqlWhile(_) => kind_only(facts::StatementKind::While),
        ast::AstStmt::MysqlSet(_) => kind_only(facts::StatementKind::Set),
        ast::AstStmt::Savepoint(_) => DdlFamily::Stub(Stub::Command(C::Savepoint)),
        // Its values lower as a query's row ([`ir::lower_dispatch::route`]).
        ast::AstStmt::SetVariable { values, .. } => match values.is_empty() {
            false => DdlFamily::Query,
            true => kind_only(facts::StatementKind::Set),
        },
        ast::AstStmt::Block(_) => kind_only(facts::StatementKind::Block),
        ast::AstStmt::If(_) => kind_only(facts::StatementKind::If),
        ast::AstStmt::CaseStmt(_) => kind_only(facts::StatementKind::Case),
        ast::AstStmt::For(_) => kind_only(facts::StatementKind::For),
        ast::AstStmt::ForEach(_) => kind_only(facts::StatementKind::For),
        ast::AstStmt::While(_) => kind_only(facts::StatementKind::While),
        ast::AstStmt::Repeat(_) => kind_only(facts::StatementKind::Repeat),
        ast::AstStmt::Loop(_) => kind_only(facts::StatementKind::Loop),
        ast::AstStmt::OpenCursor { .. } => DdlFamily::Stub(Stub::Command(C::OpenCursor)),
        ast::AstStmt::FetchCursor { .. } => DdlFamily::Stub(Stub::Command(C::FetchCursor)),
        ast::AstStmt::CloseCursor { .. } => DdlFamily::Stub(Stub::Command(C::CloseCursor)),
        ast::AstStmt::BeginTransaction { .. } => kind_only(facts::StatementKind::BeginTransaction),
        ast::AstStmt::Commit { .. } => kind_only(facts::StatementKind::Commit),
        ast::AstStmt::Rollback { .. } => kind_only(facts::StatementKind::Rollback),
        ast::AstStmt::AlterReplicationGroup(_) => {
            DdlFamily::Stub(Stub::Command(C::AlterReplicationGroup))
        }
        ast::AstStmt::AlterFailoverGroup(_) => {
            DdlFamily::Stub(Stub::Command(C::AlterFailoverGroup))
        }
        ast::AstStmt::AlterStream(_) => DdlFamily::Stub(Stub::Command(C::AlterStream)),
        ast::AstStmt::MssqlWaitfor(_) => kind_only(facts::StatementKind::MssqlWaitfor),
        ast::AstStmt::MssqlPrint(_) => kind_only(facts::StatementKind::MssqlPrint),
        ast::AstStmt::MssqlThrow(_) => kind_only(facts::StatementKind::MssqlThrow),
        ast::AstStmt::MssqlRaiserror(_) => kind_only(facts::StatementKind::MssqlRaiserror),
        ast::AstStmt::MysqlDo(_) => kind_only(facts::StatementKind::MysqlDo),
        // A pipe chain's statements are read as statements of their own.
        ast::AstStmt::PipeChain { .. } => kind_only(facts::StatementKind::PipeChain),
        ast::AstStmt::Describe(s) => DdlFamily::Stub(Stub::Command(C::Describe {
            table_variant: ir::lower_ddl::described_table_variant(&s.kind),
        })),
        ast::AstStmt::MysqlUnlockTables(_) => kind_only(facts::StatementKind::UnlockTables),
        ast::AstStmt::MssqlGoto(_) => kind_only(facts::StatementKind::Goto),
        ast::AstStmt::MssqlLabel(_) => kind_only(facts::StatementKind::Label),
        ast::AstStmt::MssqlCreateRule(_) => kind_only(facts::StatementKind::MssqlCreateRule),
        ast::AstStmt::Assign { .. } | ast::AstStmt::Let { .. } => {
            kind_only(facts::StatementKind::Assign)
        }
        ast::AstStmt::LetCursor { .. } => kind_only(facts::StatementKind::DeclareCursor),
        // The value it returns lowers as a query's row.
        ast::AstStmt::Return { expr, .. } => match expr {
            Some(_) => DdlFamily::Query,
            None => kind_only(facts::StatementKind::Return),
        },
        ast::AstStmt::Raise { .. } => kind_only(facts::StatementKind::Raise),
        ast::AstStmt::Signal { .. } => kind_only(facts::StatementKind::Signal),
        ast::AstStmt::Resignal { .. } => kind_only(facts::StatementKind::Resignal),
        ast::AstStmt::GetDiagnostics { .. } => kind_only(facts::StatementKind::GetDiagnostics),
        ast::AstStmt::DeclareCondition { .. } => kind_only(facts::StatementKind::DeclareCondition),
        ast::AstStmt::Await { .. } => kind_only(facts::StatementKind::Await),
        ast::AstStmt::Cancel { .. } => kind_only(facts::StatementKind::Cancel),
        ast::AstStmt::Break { .. } => kind_only(facts::StatementKind::Break),
        ast::AstStmt::Continue { .. } => kind_only(facts::StatementKind::Continue),
        ast::AstStmt::Null { .. } => kind_only(facts::StatementKind::Null),
        // A sqlcmd command line runs what the analysis does not read: it is
        // counted as skipped, its record the query reading's.
        ast::AstStmt::SqlcmdCommand { .. } => DdlFamily::Unread,
    }
}

/// The dynamic-SQL calls `stmt` makes ([`statement_calls`]): a bare
/// variable argument resolves through the script's classifier, so
/// via-variable laundering (`v := '…' || x; EXECUTE v;`) reports the built
/// shape. One in a procedure, function or trigger body reads its variables
/// as that body assigns them ([`DdlReading::routine_calls`]).
fn statement_calls_at<'r>(
    stmt: &ast::AstStmt,
    ddl: &'r DdlReading<'_>,
    dynamic_sql: &dyn facts::reasoning::DynamicSqlClassifier,
) -> Option<std::borrow::Cow<'r, StatementCalls>> {
    let span = stmt.span();
    match ddl.routine_calls.get(&(span.start, span.end)) {
        Some(calls) => Some(std::borrow::Cow::Borrowed(calls)),
        None => statement_calls(stmt, ddl.sql, dynamic_sql, ddl.fold.parameters_at(span))
            .map(std::borrow::Cow::Owned),
    }
}

/// The facts of a function `plan`, the plan of `stmt`: the sinks a
/// function's body reaches in the routines it calls are its body's, as a
/// procedure's are.
fn function_facts(
    stmt: &ast::AstStmt,
    mut plan: ir::FunctionPlan,
    sql: &str,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
) -> facts::StatementFacts {
    if let ast::AstStmt::CreateFunction(s) = stmt {
        let body = ir::procedure_plan::parsed_body(s.body().and_then(|body| body.stmt.as_deref()));
        if let Some(shape) = plan.create_body.as_mut() {
            for body in body.into_iter().chain(s.statements()) {
                shape
                    .dynamic_sql_calls
                    .extend(script_reasoning.inter_procedural_calls(body, s.params()));
            }
        }
    }
    facts::extract::derive_facts_from_function_plan(&plan, sql)
}

/// The facts of a procedure `plan`, the plan of `stmt`, with the
/// inter-procedural calls its body makes in its dynamic-SQL calls, so the
/// DYNSQL family's `ddl.procedure.body.dynamic_sql_calls.exists` predicate
/// fires on multi-procedure laundering chains.
fn procedure_facts(
    stmt: &ast::AstStmt,
    mut plan: ir::ProcedurePlan,
    sql: &str,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
) -> facts::StatementFacts {
    if let ast::AstStmt::CreateProcedure(s) = stmt {
        let block = s.code.body().and_then(|body| body.stmt.as_deref());
        for body in block.into_iter().chain(s.code.statements()) {
            let inter_proc = script_reasoning.inter_procedural_calls(body, &s.params);
            if let Some(body_shape) = plan.create_body.as_mut() {
                body_shape.dynamic_sql_calls.extend(inter_proc);
            }
        }
    }
    facts::extract::derive_facts_from_procedure_plan(&plan, sql)
}

/// The impersonation facts' kind of a principal T-SQL's `EXECUTE AS` or
/// `EXEC (…) AS` names.
fn impersonation_principal_kind(
    kind: ast::types::AstImpersonationPrincipalKind,
) -> facts::ddl::ImpersonationPrincipalKind {
    match kind {
        ast::types::AstImpersonationPrincipalKind::Login => {
            facts::ddl::ImpersonationPrincipalKind::Login
        }
        ast::types::AstImpersonationPrincipalKind::User => {
            facts::ddl::ImpersonationPrincipalKind::User
        }
    }
}

/// The routine the dialect documents that the name written at `name` of
/// `sql` calls ([`dialect::Dialect::system_routine`]), where it is one.
fn documented_routine(
    sql: &str,
    name: Option<lexer::token::Span>,
) -> Option<&'static dialect::SystemRoutine> {
    let written = ir::utils::slice_span(sql, name?)?;
    let parts = ir::lower::routine_name(written);
    let parts: Vec<&str> = parts.iter().map(IdentKey::as_str).collect();
    ir::normalize::dialect_in_force().system_routine(&parts)
}

/// The facts of a privilege `plan`, read from the script `sql`. With a
/// `catalog`, the reasoning provider answers what the grant reaches.
fn privilege_plan_facts(
    plan: &ir::privilege_plan::PrivilegePlan,
    sql: &str,
    catalog: Option<&crate::catalog::CatalogIndex>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> facts::StatementFacts {
    match catalog {
        Some(_) => {
            facts::extract::derive_facts_from_privilege_plan_with_reasoning(plan, sql, reasoning)
        }
        None => facts::extract::derive_facts_from_privilege_plan(plan, sql),
    }
}

/// The policies an `ALTER USER` attaches or detaches.
fn alter_user_facts(alter: &ast::types::AstAlterUser, sql: &str) -> facts::StatementFacts {
    facts::extract::derive_facts_from_policy_attachment_plan(
        &ir::PolicyAttachmentPlan::from_alter_user(alter),
        sql,
    )
}

/// An `ALTER ACCOUNT` that attaches a policy, else one that sets or unsets
/// an account parameter; none for another.
fn alter_account_facts(
    alter: &ast::types::AstAlterAccount,
    sql: &str,
) -> Option<facts::StatementFacts> {
    match ir::PolicyAttachmentPlan::from_alter_account(alter) {
        Some(plan) => Some(facts::extract::derive_facts_from_policy_attachment_plan(
            &plan, sql,
        )),
        None => ir::lower_alter_account_params_to_plan(alter, sql)
            .map(|plan| facts::extract::derive_facts_from_account_plan(&plan, sql)),
    }
}

/// What `calls` makes: the call that runs SQL text, and each call of a
/// routine.
fn split_calls(
    calls: Option<&StatementCalls>,
) -> (
    Option<&ir::dynamic_sql::DynamicSqlCallIr>,
    &[ir::dynamic_sql::DynamicSqlCallIr],
) {
    match calls {
        Some(StatementCalls::Runs(call)) => (Some(call), &[]),
        Some(StatementCalls::Reaches(reached)) => (None, reached.as_slice()),
        None => (None, &[]),
    }
}

/// How a statement no family reads is read.
enum Stub {
    /// Its kind alone: it names no object.
    KindOnly(facts::StatementKind, lexer::Span),
    /// What it does to the object it names ([`facts::extract::derive_facts_from_command`]).
    Command(facts::extract::CommandKind),
}

/// The DDL plan of `stmt`, a statement of the script `sql`, lowered with no
/// session state.
fn command_plan(
    stmt: &ast::AstStmt,
    sql: &str,
    placeholders: &[lexer::token::Span],
    function_catalog: &ir::FunctionCatalog,
    query: &QueryReading<'_>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Option<ir::DdlPlan> {
    let session = ir::types::SessionContext::default();
    let inputs = ir::IrLowerInputs {
        source: sql,
        placeholder_spans: placeholders,
        holes: query.holes,
        strict: ir::StrictMode::Permissive,
        func_catalog: function_catalog,
        session: &session,
        meaning: query.meaning,
        catalog: None,
        model_catalog: None,
        reasoning,
        flatten_body_into: None,
    };
    ir::lower_ddl_stmt(stmt, &inputs)
}

/// What the DDL families read the statements of a script with.
struct DdlReading<'a> {
    sql: &'a str,
    /// The placeholder spans `sql` was parsed with.
    placeholders: &'a [lexer::token::Span],
    fold: &'a ScriptContextFold,
    /// The script's function catalogs, in the dialect it was parsed in.
    functions: &'a ir::ScriptFunctions,
    reasoning: &'a dyn facts::reasoning::Reasoning,
    /// What reads the query a statement holds, as the query family reads
    /// a statement where the query starts.
    query: &'a QueryReading<'a>,
    /// The `DECLARE … HANDLER` statements read as handlers: every one but
    /// those in an exception handler, a loop's query or an `INSERT … EXEC`.
    handlers: std::collections::HashSet<ast::NodeId>,
    /// The dynamic-SQL calls each statement in a procedure, function or
    /// trigger body makes, by the statement's span: its arguments read as
    /// that body assigns its variables, as the routine's own facts read them.
    routine_calls: std::collections::HashMap<(u32, u32), StatementCalls>,
}

impl<'a> DdlReading<'a> {
    fn new(
        script: &ast::AstScript,
        sql: &'a str,
        placeholders: &'a [lexer::token::Span],
        fold: &'a ScriptContextFold,
        functions: &'a ir::ScriptFunctions,
        reasoning: &'a dyn facts::reasoning::Reasoning,
        query: &'a QueryReading<'a>,
        script_reasoning: &dyn facts::reasoning::ScriptReasoning,
    ) -> Self {
        let mut handlers = Vec::new();
        for stmt in &script.stmts {
            collect_declare_handlers(stmt, &mut handlers);
        }
        DdlReading {
            sql,
            placeholders,
            fold,
            functions,
            reasoning,
            query,
            handlers: handlers.into_iter().map(|h| h.node_id).collect(),
            routine_calls: routine_calls(script, sql, fold, script_reasoning),
        }
    }
}

/// The dynamic-SQL calls a statement makes ([`statement_calls`]).
#[derive(Debug, Clone)]
enum StatementCalls {
    /// It runs SQL text: the call it makes.
    Runs(ir::dynamic_sql::DynamicSqlCallIr),
    /// It calls a routine: one call per sink an argument reaches in it.
    Reaches(Vec<ir::dynamic_sql::DynamicSqlCallIr>),
}

/// The dynamic-SQL calls `stmt` makes, its arguments read by `classifier`
/// as the statement holding them reads its variables; `parameters` are those
/// of the routine whose body holds `stmt`. `None` for a statement that
/// neither runs SQL text nor calls a routine.
fn statement_calls(
    stmt: &ast::AstStmt,
    sql: &str,
    classifier: &dyn facts::reasoning::DynamicSqlClassifier,
    parameters: &[IdentKey],
) -> Option<StatementCalls> {
    if let Some(run) = ir::dynamic_sql::sql_run(stmt, sql) {
        return Some(StatementCalls::Runs(ir::dynamic_sql::dynamic_sql_call(
            &run, classifier, sql, parameters,
        )));
    }
    procedure_call_site(stmt, sql, parameters)
        .map(|site| StatementCalls::Reaches(classifier.call_site_calls(&site)))
}

/// [`DdlReading::routine_calls`]: each routine's body read once for all the
/// calls it makes.
fn routine_calls(
    script: &ast::AstScript,
    sql: &str,
    fold: &ScriptContextFold,
    script_reasoning: &dyn facts::reasoning::ScriptReasoning,
) -> std::collections::HashMap<(u32, u32), StatementCalls> {
    use crate::error::ExpectInvariant;
    let statements = flat_stmts_for_rules(script);
    let mut by_routine: std::collections::BTreeMap<usize, Vec<&ast::AstStmt>> =
        std::collections::BTreeMap::new();
    for &stmt in &statements {
        let makes_calls = ir::dynamic_sql::sql_run(stmt, sql).is_some()
            || procedure_call_site(stmt, sql, &[]).is_some();
        if makes_calls {
            if let Some(place) = fold.routine_holding(stmt.span()) {
                by_routine.entry(place).or_default().push(stmt);
            }
        }
    }
    let mut out = std::collections::HashMap::new();
    for (place, stmts) in by_routine {
        let routine = statements
            .get(place)
            .expect_invariant("the fold lists the script's statements in flattened order");
        let classifier = script_reasoning.dynamic_sql_for_body(routine);
        for stmt in stmts {
            let span = stmt.span();
            if let Some(calls) =
                statement_calls(stmt, sql, classifier.as_ref(), fold.parameters_at(span))
            {
                out.insert((span.start, span.end), calls);
            }
        }
    }
    out
}

/// How a single statement node contributes to the coverage counts
/// (`statements_parsed` / `analyzed` / `skipped`, plus `jinja_blocks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageClass {
    /// A real, recognized statement — counted as analyzed.
    Analyzed,
    /// The statement's kind was recognized but its payload could not be fully
    /// parsed — an `ALTER TABLE` action that fell through to `Unknown`, or a
    /// `GRANT`/`REVOKE` that degraded to an `Unparsed` shape. Still counted as
    /// analyzed (the verb and target are known), but tracked separately and
    /// lowers analysis confidence so silently-dropped payloads are visible.
    Partial,
    /// Parse-coverage loss — the parser could not recognize the statement.
    /// Counted as skipped (lowers analysis confidence).
    Skipped,
    /// A Jinja/template directive, not SQL — counted toward `jinja_blocks`.
    Jinja,
    /// Structural punctuation that is not itself a statement (the BEGIN/END
    /// grouping wrapper, a `GO` batch separator). Not counted at all — its
    /// inner statements are counted on their own.
    Excluded,
}

/// The call `stmt` makes of a named routine, for the script's reasoning to
/// say which of its arguments the callee runs as SQL; `None` for a statement
/// that calls none, or that runs SQL text itself (`EXEC (…)`,
/// `EXEC sp_executesql …`). `parameters` are those of the routine whose
/// body holds `stmt`.
fn procedure_call_site<'s>(
    stmt: &'s ast::AstStmt,
    source: &str,
    parameters: &'s [IdentKey],
) -> Option<facts::reasoning::CallSite<'s>> {
    if let ast::AstStmt::MssqlExec(e) = stmt {
        if ir::dynamic_sql::sql_run(stmt, source).is_some() {
            return None;
        }
        return Some(facts::reasoning::CallSite {
            span: e.span,
            callee_name_span: e.procedure_name_span,
            args_span: e.args_span,
            args: e.args.as_deref().unwrap_or_default(),
            node_id: e.node_id,
            kind: facts::reasoning::CallSiteKind::MssqlExec,
            parameters,
        });
    }
    if let ast::AstStmt::Call {
        span,
        procedure_name_span,
        args_span,
        args,
        node_id,
        ..
    } = stmt
    {
        // An argument list not read has no typed argument.
        return Some(facts::reasoning::CallSite {
            span: *span,
            callee_name_span: Some(*procedure_name_span),
            args_span: *args_span,
            args: args.as_deref().unwrap_or_default(),
            node_id: *node_id,
            kind: facts::reasoning::CallSiteKind::Call,
            parameters,
        });
    }
    None
}

/// The pieces of `stmt` not parsed, each counted as one statement skipped:
/// the statement itself where [`coverage_class`] says so, else each header
/// of it that did not parse (an `IF` / `ELSEIF`, `WHILE`, `WHEN` or
/// `UNTIL` condition, a simple `CASE`'s operand, a FOR loop's range, cursor
/// or query), whose body is read.
fn unparsed_spans(stmt: &ast::AstStmt) -> Vec<lexer::token::Span> {
    if coverage_class(stmt) == CoverageClass::Skipped {
        return vec![stmt.span()];
    }
    let unparsed = |e: &ast::AstExpr| matches!(e, ast::AstExpr::Error { .. }).then(|| e.span());
    if let ast::AstStmt::If(i) = stmt {
        i.branches
            .iter()
            .filter_map(|b| unparsed(&b.condition))
            .collect()
    } else if let ast::AstStmt::CaseStmt(c) = stmt {
        c.operand
            .iter()
            .filter_map(|o| unparsed(o))
            .chain(c.branches.iter().flat_map(|b| {
                std::iter::once(b.condition.as_ref())
                    .chain(&b.more_values)
                    .filter_map(unparsed)
            }))
            .collect()
    } else if let ast::AstStmt::While(w) = stmt {
        unparsed(&w.condition).into_iter().collect()
    } else if let ast::AstStmt::Repeat(r) = stmt {
        unparsed(&r.until_condition).into_iter().collect()
    } else if let ast::AstStmt::For(f) = stmt {
        match &f.iterates {
            ast::AstForIterable::Expr(e) => unparsed(e).into_iter().collect(),
            ast::AstForIterable::Range { .. } | ast::AstForIterable::Query(_) => Vec::new(),
        }
    } else {
        Vec::new()
    }
}

/// What a sqlcmd command line runs that the analysis does not read; `None`
/// for a command that only sets or shows the client's state.
fn sqlcmd_unread(action: &ast::SqlcmdAction) -> Option<analyzer::SqlcmdUnread> {
    use analyzer::SqlcmdUnread;
    use ast::SqlcmdAction as A;
    match action {
        A::Client { .. } => None,
        A::Include { .. } => Some(SqlcmdUnread::IncludedFile),
        A::Connect { .. } => Some(SqlcmdUnread::OtherServer),
        A::OsCommand => Some(SqlcmdUnread::OsCommand),
        A::Edit => Some(SqlcmdUnread::EditedBatch),
        A::ExitQuery { .. } => Some(SqlcmdUnread::ExitQuery),
    }
}

/// The sqlcmd command lines of `stmts` that run what the analysis does not
/// read, by where each starts: what it runs. A report quotes the line as
/// written, a password its `-P` gives masked.
fn unread_sqlcmd_lines(
    stmts: &[&ast::AstStmt],
) -> std::collections::BTreeMap<u32, analyzer::SqlcmdUnread> {
    stmts
        .iter()
        .filter_map(|stmt| {
            let ast::AstStmt::SqlcmdCommand { span, action, .. } = stmt else {
                return None;
            };
            Some((span.start, sqlcmd_unread(action)?))
        })
        .collect()
}

/// Classify a statement node for coverage counting.
///
/// **Closed-enum exhaustive — NO `_ =>` arm.** Every `AstStmt` variant is
/// listed, so adding a new variant breaks this build and forces a deliberate
/// coverage decision. This is the compile-time guarantee that the statement
/// counts can never silently mis-bucket a statement type (the failure mode
/// that let `ClauseFragment`/`GoBatchSeparator` slip through a `matches!`
/// fallthrough). Counts are derived from this single classifier.
pub fn coverage_class(stmt: &ast::AstStmt) -> CoverageClass {
    use ast::AstStmt as S;
    match stmt {
        // ── Structural punctuation — not a statement, not counted ──
        S::Block(_) | S::GoBatchSeparator { .. } => CoverageClass::Excluded,

        // ── A sqlcmd command: the client's state passes; one that runs
        // what the analysis did not read counts as skipped ──
        S::SqlcmdCommand { action, .. } => match sqlcmd_unread(action) {
            Some(_) => CoverageClass::Skipped,
            None => CoverageClass::Excluded,
        },

        // ── Parse-coverage loss — counted as skipped ──
        S::OpaqueContent { .. } | S::Error { .. } | S::ClauseFragment { .. } => {
            CoverageClass::Skipped
        }

        // ── Template directives — counted toward jinja_blocks ──
        S::JinjaPlaceholder { .. } | S::JinjaConditionalStmt(_) => CoverageClass::Jinja,

        // ── Everything else is an analyzed statement. Enumerated in full
        //    (no catch-all) so a new `AstStmt` variant must be classified
        //    here explicitly rather than silently defaulting to analyzed. ──
        S::Select(_)
        | S::Perform(_)
        | S::SetSelect(_)
        | S::ValuesQuery(_)
        | S::PipeQuery(_)
        | S::Insert(_)
        | S::ReplaceInto(_)
        | S::MultiInsert(_)
        | S::Update(_)
        | S::Delete(_)
        | S::Merge(_)
        | S::CreateTable(_)
        | S::CreateView(_)
        | S::CreateDynamicTable(_)
        | S::CreateTask(_)
        | S::CreateStage(_)
        | S::CreateIndex(_)
        | S::CreateSynonym(_)
        | S::MssqlBackup(_)
        | S::MssqlRestore(_)
        | S::MssqlDbcc(_)
        | S::MssqlKeyManagement(_)
        | S::MssqlSecurityPolicy(_)
        | S::MssqlKeyBackup(_)
        | S::MssqlAssembly(_)
        | S::MssqlAddSignature(_)
        | S::MssqlSetuser(_)
        | S::MssqlAlterServiceMasterKey(_)
        | S::PgAlterDefaultPrivileges(_)
        | S::CommentOn(_)
        | S::DoBlock(_)
        | S::Vacuum(_)
        | S::AnalyzeStmt(_)
        | S::Explain(_)
        | S::PsqlGexec(_)
        | S::CreateRowAccessPolicy(_)
        | S::CreateMaskingPolicy(_)
        | S::CreateNetworkPolicy(_)
        | S::CreateSessionPolicy(_)
        | S::CreateAuthenticationPolicy(_)
        | S::CreateApiIntegration(_)
        | S::CreateNotificationIntegration(_)
        | S::CreatePasswordPolicy(_)
        | S::CreateAggregationPolicy(_)
        | S::CreateProjectionPolicy(_)
        | S::CreateJoinPolicy(_)
        | S::CreateStorageIntegration(_)
        | S::CreateExternalAccessIntegration(_)
        | S::AlterRowAccessPolicy(_)
        | S::AlterMaskingPolicy(_)
        | S::AlterNetworkPolicy(_)
        | S::AlterSessionPolicy(_)
        | S::AlterSession(_)
        | S::AlterAuthenticationPolicy(_)
        | S::AlterApiIntegration(_)
        | S::AlterNotificationIntegration(_)
        | S::AlterPasswordPolicy(_)
        | S::AlterAggregationPolicy(_)
        | S::AlterProjectionPolicy(_)
        | S::AlterJoinPolicy(_)
        | S::AlterStorageIntegration(_)
        | S::AlterExternalAccessIntegration(_)
        | S::CreateShare(_)
        | S::AlterShare(_)
        | S::CreateDatashare(_)
        | S::AlterDatashare(_)
        | S::CreateSecurityIntegration(_)
        | S::AlterSecurityIntegration(_)
        | S::CreateCatalogIntegration(_)
        | S::AlterCatalogIntegration(_)
        | S::CreateMcpServer(_)
        | S::CreateExternalMcpServer(_)
        | S::AlterReplicationGroup(_)
        | S::AlterFailoverGroup(_)
        | S::AlterUser(_)
        | S::AlterAccount(_)
        | S::DropRowAccessPolicy(_)
        | S::DropAllRowAccessPolicies(_)
        | S::DropMaskingPolicy(_)
        | S::DropNetworkPolicy(_)
        | S::DropSessionPolicy(_)
        | S::DropAuthenticationPolicy(_)
        | S::DropApiIntegration(_)
        | S::DropNotificationIntegration(_)
        | S::DropPasswordPolicy(_)
        | S::DropAggregationPolicy(_)
        | S::DropProjectionPolicy(_)
        | S::DropJoinPolicy(_)
        | S::DropStorageIntegration(_)
        | S::DropExternalAccessIntegration(_)
        | S::AlterTable(_)
        | S::AlterView(_)
        | S::AlterMaterializedView(_)
        | S::AlterDynamicTable(_)
        | S::AlterFunction(_)
        | S::AlterProcedure(_)
        | S::AlterStage(_)
        | S::AlterTask(_)
        | S::DropTask(_)
        | S::Drop(_)
        | S::Truncate(_)
        | S::CreateWarehouse(_)
        | S::AlterWarehouse(_)
        | S::DropWarehouse(_)
        | S::CreatePipe(_)
        | S::AlterPipe(_)
        | S::DropPipe(_)
        | S::CreateStream(_)
        | S::AlterStream(_)
        | S::DropStream(_)
        | S::CreateDatabase(_)
        | S::AlterDatabase(_)
        | S::DropDatabase(_)
        | S::UndropDatabase(_)
        | S::CreateSchema(_)
        | S::AlterSchema(_)
        | S::DropSchema(_)
        | S::UndropSchema(_)
        | S::UndropTable(_)
        | S::UndropType(_)
        | S::CreateTag(_)
        | S::AlterTag(_)
        | S::UndropTag(_)
        | S::CreateFileFormat(_)
        | S::AlterFileFormat(_)
        | S::CreateSecret(_)
        | S::AlterSecret(_)
        | S::CreateNetworkRule(_)
        | S::AlterNetworkRule(_)
        | S::CreateResourceMonitor(_)
        | S::AlterResourceMonitor(_)
        | S::CreateComputePool(_)
        | S::AlterComputePool(_)
        | S::CreateGitRepository(_)
        | S::CreateExternalFunction(_)
        | S::AlterGitRepository(_)
        | S::CreateImageRepository(_)
        | S::AlterImageRepository(_)
        | S::CreateStreamlit(_)
        | S::AlterStreamlit(_)
        | S::CreateService(_)
        | S::AlterService(_)
        | S::CreateNotebook(_)
        | S::CreateSnapshot(_)
        | S::AlterSnapshot(_)
        | S::CreateContact(_)
        | S::AlterContact(_)
        | S::AlterNotebook(_)
        | S::CreateSemanticView(_)
        | S::AlterSemanticView(_)
        | S::CreateCortexSearchService(_)
        | S::AlterCortexSearchService(_)
        | S::CreateApplication(_)
        | S::AlterApplication(_)
        | S::CreateApplicationPackage(_)
        | S::AlterApplicationPackage(_)
        | S::CreateListing(_)
        | S::AlterListing(_)
        | S::CreateManagedAccount(_)
        | S::CreateAccount(_)
        | S::StageFileCommand(_)
        | S::CreateAlert(_)
        | S::CreateDataMetricFunction(_)
        | S::CreateReplicationFailoverGroup(_)
        | S::AlterAlert(_)
        | S::Show(_)
        | S::Describe(_)
        | S::Use(_)
        | S::If(_)
        | S::CaseStmt(_)
        | S::For(_)
        | S::ForEach(_)
        | S::While(_)
        | S::Repeat(_)
        | S::Loop(_)
        | S::DeclareHandler(_)
        | S::CreateType(_)
        | S::AlterType(_)
        | S::CreateExtension(_)
        | S::CreateSequence(_)
        | S::AlterSequence(_)
        | S::CreateProcedure(_)
        | S::CreateFunction(_)
        | S::CreateTableFunction(_)
        | S::CreatePgTrigger(_)
        | S::AlterPgTrigger(_)
        | S::DropPgTrigger(_)
        | S::CreateDomain(_)
        | S::AlterDomain(_)
        | S::DropDomain(_)
        | S::CreatePgPolicy(_)
        | S::AlterPgPolicy(_)
        | S::DropPgPolicy(_)
        | S::AlterIndex(_)
        | S::Reindex(_)
        | S::PgPrepare(_)
        | S::PgExecute(_)
        | S::PgDeallocate(_)
        | S::PgCopy(_)
        | S::Refresh(_)
        | S::PgListen(_)
        | S::PgNotify(_)
        | S::PgUnlisten(_)
        | S::PgLockTable(_)
        | S::PgCreateRule(_)
        | S::MssqlCreateRule(_)
        | S::MysqlDo(_)
        | S::ExecuteTask(_)
        | S::MysqlCreateLoadableFunction(_)
        | S::MysqlAdmin(_)
        | S::PgCreateAggregate(_)
        | S::PgCreateOperator(_)
        | S::PgAlterSystem(_)
        | S::PgAlterTablespace(_)
        | S::PgDropOwned(_)
        | S::PgReassignOwned(_)
        | S::PgDiscard(_)
        | S::PgCluster(_)
        | S::PgPublication(_)
        | S::PgSubscription(_)
        | S::CreatePrincipal(_)
        | S::AlterPrincipal(_)
        | S::DropPrincipal(_)
        | S::PgDropExtension(_)
        | S::PgAlterRule(_)
        | S::PgDropRule(_)
        | S::PgAlterTableTriggerState(_)
        | S::PgSet(_)
        | S::PgDropSequence(_)
        | S::PgDropType(_)
        | S::PgDropIndex(_)
        | S::PgCreateTablespace(_)
        | S::PgDropTablespace(_)
        | S::DbxCommand(_)
        | S::BqExportData(_)
        | S::BqLoadData(_)
        | S::MysqlLoadData(_)
        | S::MysqlRenameTable(_)
        | S::CreateEvent(_)
        | S::AlterEvent(_)
        | S::CreateMysqlTrigger(_)
        | S::BqAssert(_)
        | S::BqCreateSnapshotTable(_)
        | S::BqDropSnapshotTable(_)
        | S::BqCreateSearchIndex(_)
        | S::BqDropSearchIndex(_)
        | S::BqCreateVectorIndex(_)
        | S::BqDropVectorIndex(_)
        | S::BqAlterVectorIndex(_)
        | S::BqCreateModel(_)
        | S::BqAlterModel(_)
        | S::BqExportModel(_)
        | S::BqDropModel(_)
        | S::CreateExternalTable(_)
        | S::CreateExternalSchema(_)
        | S::Optimize(_)
        | S::DescribeHistory(_)
        | S::Restore(_)
        | S::CacheTable(_)
        | S::UncacheTable(_)
        | S::RepairTable(_)
        | S::CreateCatalog(_)
        | S::AlterCatalog(_)
        | S::DropCatalog(_)
        | S::CreateVolume(_)
        | S::AlterVolume(_)
        | S::DropVolume(_)
        | S::CreateExternalLocation(_)
        | S::AlterExternalLocation(_)
        | S::DropExternalLocation(_)
        | S::CreateStorageCredential(_)
        | S::AlterStorageCredential(_)
        | S::DropStorageCredential(_)
        | S::AlterUserMapping(_)
        | S::DropUserMapping(_)
        | S::CreateUserMapping(_)
        | S::CreateForeignTable(_)
        | S::ImportForeignSchema(_)
        | S::CreateForeignServer(_)
        | S::AlterForeignServer(_)
        | S::MssqlAlterServerConfiguration(_)
        | S::MssqlCreateExternalDataSource(_)
        | S::MssqlAlterExternalDataSource(_)
        | S::CreateConnection(_)
        | S::AlterConnection(_)
        | S::DropConnection(_)
        | S::CreateFlow(_)
        | S::MssqlExec(_)
        | S::MssqlTryCatch(_)
        | S::MssqlIf(_)
        | S::MssqlWhile(_)
        | S::MssqlPrint(_)
        | S::MssqlThrow(_)
        | S::MssqlRaiserror(_)
        | S::MssqlSetOption(_)
        | S::Reconfigure { .. }
        | S::MssqlServerCommand { .. }
        | S::MysqlSet(_)
        | S::MysqlUnlockTables(_)
        | S::MssqlWaitfor(_)
        | S::MssqlGoto(_)
        | S::MssqlLabel(_)
        | S::CreateMssqlTrigger(_)
        | S::DropMssqlTrigger(_)
        | S::MssqlTriggerState(_)
        | S::MssqlBulkInsert(_)
        | S::MssqlCreateExternalModel(_)
        | S::MssqlAlterExternalModel(_)
        | S::MssqlDropExternalModel(_)
        | S::MssqlCreateVectorIndex(_)
        | S::Grant(_)
        | S::Revoke(_)
        | S::Deny(_)
        | S::AlterAuthorization(_)
        | S::MssqlExecuteAs(_)
        | S::MssqlRevert { .. }
        | S::MssqlAuditDdl(_)
        | S::MssqlEventDdl(_)
        | S::MssqlSecurityObjectDdl(_)
        | S::SetVariable { .. }
        | S::PipeChain { .. }
        | S::Assign { .. }
        | S::Declare { .. }
        | S::DeclareTable { .. }
        | S::DeclareCursor { .. }
        | S::Let { .. }
        | S::LetCursor { .. }
        | S::Return { .. }
        | S::Raise { .. }
        | S::Signal { .. }
        | S::Resignal { .. }
        | S::GetDiagnostics { .. }
        | S::DeclareCondition { .. }
        | S::Break { .. }
        | S::Continue { .. }
        | S::Null { .. }
        | S::OpenCursor { .. }
        | S::FetchCursor { .. }
        | S::CloseCursor { .. }
        | S::Await { .. }
        | S::Cancel { .. }
        | S::ExecuteImmediate { .. }
        | S::ExecuteImmediateFrom(_)
        | S::BeginTransaction { .. }
        | S::Commit { .. }
        | S::Rollback { .. }
        | S::Savepoint(_)
        | S::Call { .. }
        | S::CopyIntoTable { .. }
        | S::CopyIntoLocation { .. }
        | S::Unload { .. }
        | S::RedshiftCopy { .. } => match stmt.unread().is_empty() {
            true => CoverageClass::Analyzed,
            // Its kind was read; text it holds the parser kept as written.
            false => CoverageClass::Partial,
        },
    }
}

/// The canonical statement enumeration for rule evaluation: every top-level
/// statement plus every statement nested at any depth (proc / function / task /
/// trigger / event / DO bodies and all control-flow blocks). EVERY per-family
/// rule evaluator must enumerate via this — a family that iterates
/// `script.stmts` directly silently skips every statement inside a body.
pub fn flat_stmts_for_rules(script: &ast::AstScript) -> Vec<&ast::AstStmt> {
    let mut flat = Vec::with_capacity(script.stmts.len());
    for s in &script.stmts {
        flatten_stmts_for_rules(s, &mut flat);
    }
    flat
}

/// Depth-first walk over an [`ast::AstStmt`] subtree, pushing every
/// reachable statement (the input + every statement nested in a
/// body-bearing scripting / procedural arm, and the statements the value
/// of an assignment, a `DECLARE` default or a `RETURN` holds).
/// Mirrors the recursion pattern in `collect_declare_handlers` but pushes
/// every stmt rather than only `DeclareHandler` leaves.
///
/// The rule evaluators iterate the result so per-statement facts are
/// accumulated and rules are evaluated against inner-body statements.
/// Without this, e.g. `DECLARE c CURSOR FOR <SELECT>` inside a
/// `BEGIN ... END` block would silently fail to surface the cursor's
/// read set (the underlying SELECT only reaches the lowerer through the
/// wrapper's `decls` field, which the top-level `script.stmts`
/// iteration alone does not visit).
///
/// Every body a statement holds ([`ast::AstStmt::bodies`]) is descended;
/// what else holds statements is closed-enum exhaustive: adding a new
/// `AstStmt` variant breaks the compile.
pub fn flatten_stmts_for_rules<'a>(stmt: &'a ast::AstStmt, out: &mut Vec<&'a ast::AstStmt>) {
    let mut tree = Vec::new();
    flatten_statement_tree(stmt, None, &mut tree);
    out.extend(tree.into_iter().map(|(stmt, _)| stmt));
}

/// The writes a `WITH` clause runs: each CTE whose body is an `INSERT`,
/// `UPDATE`, `DELETE` or `MERGE`, flattened as a statement held by
/// `parent`. A CTE that queries is read as part of its statement's query.
fn flatten_writing_ctes<'a>(
    with: Option<&'a ast::AstWithClause>,
    parent: Option<usize>,
    out: &mut Vec<(&'a ast::AstStmt, Option<usize>)>,
) {
    for item in with.into_iter().flat_map(|with| &with.ctes) {
        match item {
            ast::CteItem::Cte(cte) => {
                if matches!(
                    cte.query.as_ref(),
                    ast::AstStmt::Insert(_)
                        | ast::AstStmt::Update(_)
                        | ast::AstStmt::Delete(_)
                        | ast::AstStmt::Merge(_)
                ) {
                    flatten_statement_tree(&cte.query, parent, out);
                }
            }
            // A template block's CTEs are read once it is rendered.
            ast::CteItem::JinjaBlock(_) => {}
        }
    }
}

/// The `WITH` clause a query or a write starts with.
fn with_clause_of(stmt: &ast::AstStmt) -> Option<&ast::AstWithClause> {
    if let ast::AstStmt::Select(s) = stmt {
        s.with_clause.as_deref()
    } else if let ast::AstStmt::Insert(s) = stmt {
        s.with_clause.as_ref()
    } else if let ast::AstStmt::Update(s) = stmt {
        s.with_clause.as_ref()
    } else if let ast::AstStmt::Delete(s) = stmt {
        s.with_clause.as_ref()
    } else if let ast::AstStmt::Merge(s) = stmt {
        s.with_clause.as_ref()
    } else {
        None
    }
}

/// The CTEs a write a CTE holds reads beside its own, and the `WITH` clause
/// of its holder.
struct CtesAround<'a> {
    clause: &'a ast::AstWithClause,
    ctes: Vec<&'a ast::CteItem>,
}

/// For each statement of `tree` ([`flatten_statement_tree`]), the CTEs a
/// write a CTE holds reads beside its own: those before it in its holder's
/// `WITH` clause (every other one of a `RECURSIVE` clause), after what its
/// holder reads. `None` for any other statement.
fn ctes_around<'a>(tree: &[(&'a ast::AstStmt, Option<usize>)]) -> Vec<Option<CtesAround<'a>>> {
    let mut around: Vec<Option<CtesAround<'a>>> = Vec::with_capacity(tree.len());
    for &(stmt, holder) in tree {
        let read = holder.and_then(|holder| {
            let clause = with_clause_of(tree.get(holder)?.0)?;
            let at = clause.ctes.iter().position(|item| match item {
                ast::CteItem::Cte(cte) => std::ptr::eq(cte.query.as_ref(), stmt),
                ast::CteItem::JinjaBlock(_) => false,
            })?;
            let recursive = clause.recursive_span.is_some();
            let mut ctes = around
                .get(holder)
                .and_then(Option::as_ref)
                .map(|outer| outer.ctes.clone())
                .unwrap_or_default();
            ctes.extend(
                clause
                    .ctes
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i < at || (recursive && i != at))
                    .map(|(_, item)| item),
            );
            Some(CtesAround { clause, ctes })
        });
        around.push(read);
    }
    around
}

/// `write` with the CTEs `around` it before its own `WITH` clause's, so a
/// CTE it reads resolves as it does where it runs; `None` where it reads
/// none.
fn with_ctes_around(write: &ast::AstStmt, around: &CtesAround<'_>) -> Option<ast::AstStmt> {
    if around.ctes.is_empty() {
        return None;
    }
    let mut write = write.clone();
    let with = if let ast::AstStmt::Insert(s) = &mut write {
        &mut s.with_clause
    } else if let ast::AstStmt::Update(s) = &mut write {
        &mut s.with_clause
    } else if let ast::AstStmt::Delete(s) = &mut write {
        &mut s.with_clause
    } else if let ast::AstStmt::Merge(s) = &mut write {
        &mut s.with_clause
    } else {
        return None;
    };
    let mut ctes: Vec<ast::CteItem> = around.ctes.iter().map(|&item| item.clone()).collect();
    *with = Some(match with.take() {
        // Its own CTEs come last: a name they define hides an outer one.
        Some(mut own) => {
            ctes.append(&mut own.ctes);
            own.ctes = ctes;
            own
        }
        None => ast::AstWithClause {
            node_id: around.clause.node_id,
            with_span: around.clause.with_span,
            recursive_span: around.clause.recursive_span,
            ctes,
            span: around.clause.span,
        },
    });
    Some(write)
}

/// [`flatten_stmts_for_rules`], each statement with the index in `out` of
/// the statement that holds it: in a body, or in a value it evaluates.
fn flatten_statement_tree<'a>(
    stmt: &'a ast::AstStmt,
    parent: Option<usize>,
    out: &mut Vec<(&'a ast::AstStmt, Option<usize>)>,
) {
    let me = Some(out.len());
    out.push((stmt, parent));
    // A body nested deeper than the stack lets the analyzer walk is not read.
    let Some(_frame) = ir::lower::enter_nested() else {
        return;
    };
    for body in stmt.bodies() {
        for s in body.stmts {
            flatten_statement_tree(s, me, out);
        }
    }
    match stmt {
        // T-SQL CETAS (`CREATE EXTERNAL TABLE … AS <query>`): recurse the egress
        // query so its reads/predicates are rule-evaluated — the query's results
        // are written out to external storage. Read-only external tables carry
        // no `AS` query (`None`) and are leaves.
        ast::AstStmt::CreateExternalTable(c) => {
            if let Some(Ok(q)) = c.as_query.as_ref() {
                flatten_statement_tree(q, me, out);
            }
        }
        // Redshift `UNLOAD ('<query>')`: the query its literal holds, where it
        // was read, is a statement of its own, as CETAS's is.
        ast::AstStmt::Unload { source, .. } => match source {
            Ok(ast::AstUnloadSource::Subquery(q)) => flatten_statement_tree(q, me, out),
            Ok(ast::AstUnloadSource::Table { .. }) | Err(_) => {}
        },
        // PostgreSQL `PREPARE name AS <stmt>`: the statement it holds is
        // a statement of its own. MySQL's `PREPARE name FROM <expr>` holds
        // SQL text, read as the SQL text a script runs.
        ast::AstStmt::PgPrepare(p) => {
            if p.from_expr.is_none() {
                flatten_statement_tree(&p.body, me, out);
            }
        }
        // The value an assignment or a DECLARE default takes runs the
        // statements it holds: a scalar query (`SET x = (SELECT …)`) or
        // dynamic SQL (Snowflake `res := (EXECUTE IMMEDIATE :q)`, `LET res
        // RESULTSET := (…)`).
        ast::AstStmt::Assign { expr, .. } | ast::AstStmt::Let { expr, .. } => {
            flatten_statements_held_in(expr, me, out);
        }
        ast::AstStmt::Declare { variables, .. } => {
            for expr in variables.iter().filter_map(|v| v.default_expr.as_deref()) {
                flatten_statements_held_in(expr, me, out);
            }
        }
        ast::AstStmt::SetVariable { values, .. } => {
            for expr in values {
                flatten_statements_held_in(expr, me, out);
            }
        }
        ast::AstStmt::MysqlSet(s) => match &s.kind {
            ast::AstMysqlSetKind::Assignments(assignments) => {
                for a in assignments {
                    flatten_statements_held_in(&a.value, me, out);
                }
            }
            ast::AstMysqlSetKind::Names(_)
            | ast::AstMysqlSetKind::CharacterSet(_)
            | ast::AstMysqlSetKind::Password(_)
            | ast::AstMysqlSetKind::Role(_)
            | ast::AstMysqlSetKind::DefaultRole(_)
            | ast::AstMysqlSetKind::Transaction(_) => {}
        },
        ast::AstStmt::Return { expr, .. } => {
            if let Some(expr) = expr.as_deref() {
                flatten_statements_held_in(expr, me, out);
            }
        }
        // A data-modifying CTE (PostgreSQL `WITH d AS (DELETE … RETURNING
        // *) SELECT …`) runs its write whatever the statement around it
        // reads: the write is a statement of its own.
        ast::AstStmt::Select(s) => flatten_writing_ctes(s.with_clause.as_deref(), me, out),
        ast::AstStmt::Insert(s) => flatten_writing_ctes(s.with_clause.as_ref(), me, out),
        ast::AstStmt::Update(s) => flatten_writing_ctes(s.with_clause.as_ref(), me, out),
        ast::AstStmt::Delete(s) => flatten_writing_ctes(s.with_clause.as_ref(), me, out),
        ast::AstStmt::Merge(s) => flatten_writing_ctes(s.with_clause.as_ref(), me, out),
        // No statement held beside the bodies read above.
        ast::AstStmt::Block(_)
        | ast::AstStmt::DeclareHandler(_)
        | ast::AstStmt::If(_)
        | ast::AstStmt::CaseStmt(_)
        | ast::AstStmt::While(_)
        | ast::AstStmt::For(_)
        | ast::AstStmt::ForEach(_)
        | ast::AstStmt::Loop(_)
        | ast::AstStmt::Repeat(_)
        | ast::AstStmt::MssqlTryCatch(_)
        | ast::AstStmt::MssqlIf(_)
        | ast::AstStmt::MssqlWhile(_)
        | ast::AstStmt::CreateProcedure(_)
        | ast::AstStmt::CreateFunction(_)
        | ast::AstStmt::DoBlock(_)
        | ast::AstStmt::CreateEvent(_)
        | ast::AstStmt::AlterEvent(_)
        | ast::AstStmt::CreateMysqlTrigger(_)
        | ast::AstStmt::CreateTask(_)
        | ast::AstStmt::CreateMssqlTrigger(_)
        | ast::AstStmt::Perform(_)
        | ast::AstStmt::SetSelect(_)
        | ast::AstStmt::ValuesQuery(_)
        | ast::AstStmt::PipeQuery(_)
        | ast::AstStmt::ReplaceInto(_)
        | ast::AstStmt::MultiInsert(_)
        | ast::AstStmt::Explain(_)
        | ast::AstStmt::PsqlGexec(_)
        | ast::AstStmt::ExecuteImmediate { .. }
        | ast::AstStmt::ExecuteImmediateFrom(_)
        | ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::ClauseFragment { .. }
        | ast::AstStmt::JinjaPlaceholder { .. }
        | ast::AstStmt::JinjaConditionalStmt(_)
        | ast::AstStmt::Error { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::SqlcmdCommand { .. }
        | ast::AstStmt::AlterAccount(_)
        | ast::AstStmt::AlterAggregationPolicy(_)
        | ast::AstStmt::AlterApiIntegration(_)
        | ast::AstStmt::AlterNotificationIntegration(_)
        | ast::AstStmt::CreateShare(_)
        | ast::AstStmt::AlterShare(_)
        | ast::AstStmt::CreateDatashare(_)
        | ast::AstStmt::AlterDatashare(_)
        | ast::AstStmt::CreateSecurityIntegration(_)
        | ast::AstStmt::AlterSecurityIntegration(_)
        | ast::AstStmt::CreateCatalogIntegration(_)
        | ast::AstStmt::AlterCatalogIntegration(_)
        | ast::AstStmt::CreateMcpServer(_)
        | ast::AstStmt::CreateExternalMcpServer(_)
        | ast::AstStmt::AlterReplicationGroup(_)
        | ast::AstStmt::AlterFailoverGroup(_)
        | ast::AstStmt::AlterAuthenticationPolicy(_)
        | ast::AstStmt::AlterCatalog(_)
        | ast::AstStmt::AlterConnection(_)
        | ast::AstStmt::AlterDatabase(_)
        | ast::AstStmt::AlterDomain(_)
        | ast::AstStmt::AlterDynamicTable(_)
        | ast::AstStmt::AlterExternalAccessIntegration(_)
        | ast::AstStmt::AlterExternalLocation(_)
        | ast::AstStmt::AlterFunction(_)
        | ast::AstStmt::AlterIndex(_)
        | ast::AstStmt::AlterMaterializedView(_)
        | ast::AstStmt::AlterMaskingPolicy(_)
        | ast::AstStmt::AlterNetworkPolicy(_)
        | ast::AstStmt::AlterPasswordPolicy(_)
        | ast::AstStmt::AlterPgPolicy(_)
        | ast::AstStmt::AlterPgTrigger(_)
        | ast::AstStmt::AlterPipe(_)
        | ast::AstStmt::AlterProcedure(_)
        | ast::AstStmt::AlterProjectionPolicy(_)
        | ast::AstStmt::AlterJoinPolicy(_)
        | ast::AstStmt::AlterRowAccessPolicy(_)
        | ast::AstStmt::AlterSchema(_)
        | ast::AstStmt::AlterSequence(_)
        | ast::AstStmt::AlterSessionPolicy(_)
        | ast::AstStmt::AlterSession(_)
        | ast::AstStmt::AlterStage(_)
        | ast::AstStmt::AlterStorageCredential(_)
        | ast::AstStmt::AlterStorageIntegration(_)
        | ast::AstStmt::AlterStream(_)
        | ast::AstStmt::AlterTable(_)
        | ast::AstStmt::AlterTask(_)
        | ast::AstStmt::AlterType(_)
        | ast::AstStmt::AlterUser(_)
        | ast::AstStmt::AlterView(_)
        | ast::AstStmt::AlterVolume(_)
        | ast::AstStmt::AlterWarehouse(_)
        | ast::AstStmt::AnalyzeStmt(_)
        | ast::AstStmt::Await { .. }
        | ast::AstStmt::BeginTransaction { .. }
        | ast::AstStmt::BqAlterModel(_)
        | ast::AstStmt::BqAlterVectorIndex(_)
        | ast::AstStmt::BqAssert(_)
        | ast::AstStmt::BqCreateModel(_)
        | ast::AstStmt::BqCreateSearchIndex(_)
        | ast::AstStmt::BqCreateSnapshotTable(_)
        | ast::AstStmt::BqCreateVectorIndex(_)
        | ast::AstStmt::BqDropModel(_)
        | ast::AstStmt::BqDropSearchIndex(_)
        | ast::AstStmt::BqDropSnapshotTable(_)
        | ast::AstStmt::BqDropVectorIndex(_)
        | ast::AstStmt::DbxCommand(_)
        | ast::AstStmt::BqExportData(_)
        | ast::AstStmt::BqExportModel(_)
        | ast::AstStmt::BqLoadData(_)
        | ast::AstStmt::MysqlLoadData(_)
        | ast::AstStmt::MysqlRenameTable(_)
        | ast::AstStmt::Break { .. }
        | ast::AstStmt::CacheTable(_)
        | ast::AstStmt::Call { .. }
        | ast::AstStmt::Cancel { .. }
        | ast::AstStmt::CloseCursor { .. }
        | ast::AstStmt::CommentOn(_)
        | ast::AstStmt::Commit { .. }
        | ast::AstStmt::Continue { .. }
        | ast::AstStmt::CopyIntoLocation { .. }
        | ast::AstStmt::RedshiftCopy { .. }
        | ast::AstStmt::CopyIntoTable { .. }
        | ast::AstStmt::CreateAggregationPolicy(_)
        | ast::AstStmt::CreateApiIntegration(_)
        | ast::AstStmt::CreateNotificationIntegration(_)
        | ast::AstStmt::CreateAuthenticationPolicy(_)
        | ast::AstStmt::CreateCatalog(_)
        | ast::AstStmt::AlterUserMapping(_)
        | ast::AstStmt::DropUserMapping(_)
        | ast::AstStmt::CreateUserMapping(_)
        | ast::AstStmt::CreateForeignTable(_)
        | ast::AstStmt::ImportForeignSchema(_)
        | ast::AstStmt::CreateForeignServer(_)
        | ast::AstStmt::AlterForeignServer(_)
        | ast::AstStmt::MssqlAlterServerConfiguration(_)
        | ast::AstStmt::MssqlCreateExternalDataSource(_)
        | ast::AstStmt::MssqlAlterExternalDataSource(_)
        | ast::AstStmt::CreateConnection(_)
        | ast::AstStmt::CreateDatabase(_)
        | ast::AstStmt::CreateDomain(_)
        | ast::AstStmt::CreateDynamicTable(_)
        | ast::AstStmt::CreateExtension(_)
        | ast::AstStmt::CreateExternalAccessIntegration(_)
        | ast::AstStmt::CreateExternalLocation(_)
        | ast::AstStmt::CreateExternalSchema(_)
        | ast::AstStmt::CreateFlow(_)
        | ast::AstStmt::CreateIndex(_)
        | ast::AstStmt::CreateSynonym(_)
        | ast::AstStmt::CreateMaskingPolicy(_)
        | ast::AstStmt::CreateNetworkPolicy(_)
        | ast::AstStmt::CreatePasswordPolicy(_)
        | ast::AstStmt::CreatePgPolicy(_)
        | ast::AstStmt::CreatePgTrigger(_)
        | ast::AstStmt::CreatePipe(_)
        | ast::AstStmt::CreateProjectionPolicy(_)
        | ast::AstStmt::CreateJoinPolicy(_)
        | ast::AstStmt::CreateRowAccessPolicy(_)
        | ast::AstStmt::CreateSchema(_)
        | ast::AstStmt::CreateSequence(_)
        | ast::AstStmt::CreateSessionPolicy(_)
        | ast::AstStmt::CreateStage(_)
        | ast::AstStmt::CreateStorageCredential(_)
        | ast::AstStmt::CreateStorageIntegration(_)
        | ast::AstStmt::CreateStream(_)
        | ast::AstStmt::CreateTable(_)
        | ast::AstStmt::CreateTableFunction(_)
        | ast::AstStmt::CreateType(_)
        | ast::AstStmt::CreateView(_)
        | ast::AstStmt::CreateVolume(_)
        | ast::AstStmt::CreateWarehouse(_)
        | ast::AstStmt::DeclareCondition { .. }
        | ast::AstStmt::DeclareCursor { .. }
        | ast::AstStmt::DeclareTable { .. }
        | ast::AstStmt::Deny(_)
        | ast::AstStmt::AlterAuthorization(_)
        | ast::AstStmt::MssqlExecuteAs(_)
        | ast::AstStmt::MssqlRevert { .. }
        | ast::AstStmt::MssqlAuditDdl(_)
        | ast::AstStmt::MssqlEventDdl(_)
        | ast::AstStmt::MssqlSecurityObjectDdl(_)
        | ast::AstStmt::Describe(_)
        | ast::AstStmt::DescribeHistory(_)
        | ast::AstStmt::Drop(_)
        | ast::AstStmt::DropAggregationPolicy(_)
        | ast::AstStmt::DropAllRowAccessPolicies(_)
        | ast::AstStmt::DropApiIntegration(_)
        | ast::AstStmt::DropNotificationIntegration(_)
        | ast::AstStmt::DropAuthenticationPolicy(_)
        | ast::AstStmt::DropCatalog(_)
        | ast::AstStmt::DropConnection(_)
        | ast::AstStmt::DropDatabase(_)
        | ast::AstStmt::DropDomain(_)
        | ast::AstStmt::DropExternalAccessIntegration(_)
        | ast::AstStmt::DropExternalLocation(_)
        | ast::AstStmt::DropMaskingPolicy(_)
        | ast::AstStmt::DropMssqlTrigger(_)
        | ast::AstStmt::MssqlTriggerState(_)
        | ast::AstStmt::DropNetworkPolicy(_)
        | ast::AstStmt::DropPasswordPolicy(_)
        | ast::AstStmt::DropPgPolicy(_)
        | ast::AstStmt::DropPgTrigger(_)
        | ast::AstStmt::DropPipe(_)
        | ast::AstStmt::DropProjectionPolicy(_)
        | ast::AstStmt::DropJoinPolicy(_)
        | ast::AstStmt::DropRowAccessPolicy(_)
        | ast::AstStmt::DropSchema(_)
        | ast::AstStmt::DropSessionPolicy(_)
        | ast::AstStmt::DropStorageCredential(_)
        | ast::AstStmt::DropStorageIntegration(_)
        | ast::AstStmt::DropStream(_)
        | ast::AstStmt::DropTask(_)
        | ast::AstStmt::DropVolume(_)
        | ast::AstStmt::DropWarehouse(_)
        | ast::AstStmt::FetchCursor { .. }
        | ast::AstStmt::GetDiagnostics { .. }
        | ast::AstStmt::Grant(_)
        | ast::AstStmt::LetCursor { .. }
        | ast::AstStmt::MssqlAlterExternalModel(_)
        | ast::AstStmt::MssqlBulkInsert(_)
        | ast::AstStmt::MssqlCreateExternalModel(_)
        | ast::AstStmt::MssqlCreateVectorIndex(_)
        | ast::AstStmt::MssqlDropExternalModel(_)
        | ast::AstStmt::MssqlExec(_)
        | ast::AstStmt::MssqlGoto(_)
        | ast::AstStmt::MssqlLabel(_)
        | ast::AstStmt::MssqlPrint(_)
        | ast::AstStmt::MssqlRaiserror(_)
        | ast::AstStmt::MssqlSetOption(_)
        | ast::AstStmt::Reconfigure { .. }
        | ast::AstStmt::MssqlServerCommand { .. }
        | ast::AstStmt::MysqlUnlockTables(_)
        | ast::AstStmt::MssqlThrow(_)
        | ast::AstStmt::MssqlWaitfor(_)
        | ast::AstStmt::Null { .. }
        | ast::AstStmt::OpenCursor { .. }
        | ast::AstStmt::Optimize(_)
        | ast::AstStmt::AlterPrincipal(_)
        | ast::AstStmt::PgAlterRule(_)
        | ast::AstStmt::PgAlterSystem(_)
        | ast::AstStmt::PgAlterTableTriggerState(_)
        | ast::AstStmt::PgAlterTablespace(_)
        | ast::AstStmt::PgCluster(_)
        | ast::AstStmt::PgCopy(_)
        | ast::AstStmt::PgCreateAggregate(_)
        | ast::AstStmt::PgCreateOperator(_)
        | ast::AstStmt::CreatePrincipal(_)
        | ast::AstStmt::PgCreateRule(_)
        | ast::AstStmt::MssqlCreateRule(_)
        | ast::AstStmt::MysqlDo(_)
        | ast::AstStmt::ExecuteTask(_)
        | ast::AstStmt::MysqlCreateLoadableFunction(_)
        | ast::AstStmt::MysqlAdmin(_)
        | ast::AstStmt::PgCreateTablespace(_)
        | ast::AstStmt::PgDeallocate(_)
        | ast::AstStmt::PgDiscard(_)
        | ast::AstStmt::PgDropExtension(_)
        | ast::AstStmt::PgDropIndex(_)
        | ast::AstStmt::PgDropOwned(_)
        | ast::AstStmt::DropPrincipal(_)
        | ast::AstStmt::PgDropRule(_)
        | ast::AstStmt::PgDropSequence(_)
        | ast::AstStmt::PgDropTablespace(_)
        | ast::AstStmt::PgDropType(_)
        | ast::AstStmt::PgExecute(_)
        | ast::AstStmt::PgListen(_)
        | ast::AstStmt::PgLockTable(_)
        | ast::AstStmt::PgNotify(_)
        | ast::AstStmt::PgPublication(_)
        | ast::AstStmt::PgReassignOwned(_)
        | ast::AstStmt::Refresh(_)
        | ast::AstStmt::PgSet(_)
        | ast::AstStmt::PgSubscription(_)
        | ast::AstStmt::PgUnlisten(_)
        | ast::AstStmt::PipeChain { .. }
        | ast::AstStmt::Raise { .. }
        | ast::AstStmt::Reindex(_)
        | ast::AstStmt::RepairTable(_)
        | ast::AstStmt::Resignal { .. }
        | ast::AstStmt::Restore(_)
        | ast::AstStmt::MssqlBackup(_)
        | ast::AstStmt::MssqlRestore(_)
        | ast::AstStmt::MssqlDbcc(_)
        | ast::AstStmt::MssqlKeyManagement(_)
        | ast::AstStmt::MssqlSecurityPolicy(_)
        | ast::AstStmt::MssqlKeyBackup(_)
        | ast::AstStmt::MssqlAssembly(_)
        | ast::AstStmt::MssqlAddSignature(_)
        | ast::AstStmt::MssqlSetuser(_)
        | ast::AstStmt::MssqlAlterServiceMasterKey(_)
        | ast::AstStmt::PgAlterDefaultPrivileges(_)
        | ast::AstStmt::Revoke(_)
        | ast::AstStmt::Rollback { .. }
        | ast::AstStmt::Savepoint(_)
        | ast::AstStmt::Show(_)
        | ast::AstStmt::Signal { .. }
        | ast::AstStmt::Truncate(_)
        | ast::AstStmt::UncacheTable(_)
        | ast::AstStmt::UndropDatabase(_)
        | ast::AstStmt::UndropSchema(_)
        | ast::AstStmt::UndropTable(_)
        | ast::AstStmt::UndropType(_)
        | ast::AstStmt::CreateTag(_)
        | ast::AstStmt::AlterTag(_)
        | ast::AstStmt::UndropTag(_)
        | ast::AstStmt::CreateFileFormat(_)
        | ast::AstStmt::AlterFileFormat(_)
        | ast::AstStmt::CreateSecret(_)
        | ast::AstStmt::AlterSecret(_)
        | ast::AstStmt::CreateNetworkRule(_)
        | ast::AstStmt::AlterNetworkRule(_)
        | ast::AstStmt::CreateResourceMonitor(_)
        | ast::AstStmt::AlterResourceMonitor(_)
        | ast::AstStmt::CreateComputePool(_)
        | ast::AstStmt::AlterComputePool(_)
        | ast::AstStmt::CreateGitRepository(_)
        | ast::AstStmt::CreateExternalFunction(_)
        | ast::AstStmt::AlterGitRepository(_)
        | ast::AstStmt::CreateImageRepository(_)
        | ast::AstStmt::AlterImageRepository(_)
        | ast::AstStmt::CreateStreamlit(_)
        | ast::AstStmt::AlterStreamlit(_)
        | ast::AstStmt::CreateService(_)
        | ast::AstStmt::AlterService(_)
        | ast::AstStmt::CreateNotebook(_)
        | ast::AstStmt::CreateSnapshot(_)
        | ast::AstStmt::AlterSnapshot(_)
        | ast::AstStmt::CreateContact(_)
        | ast::AstStmt::AlterContact(_)
        | ast::AstStmt::AlterNotebook(_)
        | ast::AstStmt::CreateSemanticView(_)
        | ast::AstStmt::AlterSemanticView(_)
        | ast::AstStmt::CreateCortexSearchService(_)
        | ast::AstStmt::AlterCortexSearchService(_)
        | ast::AstStmt::CreateApplication(_)
        | ast::AstStmt::AlterApplication(_)
        | ast::AstStmt::CreateApplicationPackage(_)
        | ast::AstStmt::AlterApplicationPackage(_)
        | ast::AstStmt::CreateListing(_)
        | ast::AstStmt::AlterListing(_)
        | ast::AstStmt::CreateManagedAccount(_)
        | ast::AstStmt::CreateAccount(_)
        | ast::AstStmt::StageFileCommand(_)
        | ast::AstStmt::CreateAlert(_)
        | ast::AstStmt::CreateDataMetricFunction(_)
        | ast::AstStmt::CreateReplicationFailoverGroup(_)
        | ast::AstStmt::AlterAlert(_)
        | ast::AstStmt::Use(_)
        | ast::AstStmt::Vacuum(_) => {}
    }
}

/// Push every statement `expr` holds: a query (scalar, `EXISTS`, `IN`) and
/// dynamic SQL (`EXECUTE IMMEDIATE …`).
fn flatten_statements_held_in<'a>(
    expr: &'a ast::AstExpr,
    parent: Option<usize>,
    out: &mut Vec<(&'a ast::AstStmt, Option<usize>)>,
) {
    for inner in ir::dynamic_sql::collect_inner_stmts_from_expr(expr) {
        flatten_statement_tree(inner, parent, out);
    }
}

/// Recursively walk an [`ast::AstStmt`] subtree, collecting every
/// [`ast::AstDeclareHandlerStmt`] reachable through the bodies of
/// scripting / procedural statements ([`ast::AstStmt::bodies`]) other than
/// a block's exception handlers, a `FOR` loop's query and an `INSERT …
/// EXEC`'s `EXEC`.
fn collect_declare_handlers<'a>(
    stmt: &'a ast::AstStmt,
    out: &mut Vec<&'a ast::AstDeclareHandlerStmt>,
) {
    // A body nested deeper than the stack lets the analyzer walk is not read.
    let Some(_frame) = ir::lower::enter_nested() else {
        return;
    };
    if let ast::AstStmt::DeclareHandler(h) = stmt {
        out.push(h.as_ref());
    }
    for body in stmt.bodies() {
        match body.role {
            ast::BodyRole::ExceptionHandler
            | ast::BodyRole::LoopQuery
            | ast::BodyRole::Query
            | ast::BodyRole::InsertExec => continue,
            ast::BodyRole::Declarations
            | ast::BodyRole::Block
            | ast::BodyRole::Pipe
            | ast::BodyRole::Branch
            | ast::BodyRole::Else
            | ast::BodyRole::Loop
            | ast::BodyRole::Catch
            | ast::BodyRole::HandlerAction
            | ast::BodyRole::Routine => {}
        }
        for s in body.stmts {
            collect_declare_handlers(s, out);
        }
    }
}

/// What the query family reads the statements of a script with.
struct QueryReading<'a> {
    sql: &'a str,
    /// The placeholder spans `sql` was parsed with.
    placeholders: &'a [lexer::token::Span],
    /// Where the render wrote text the run cannot see
    /// ([`template::RenderArtifacts::holes`]).
    holes: template::TemplateHoles<'a>,
    fold: &'a ScriptContextFold,
    /// The script's function catalogs, in the dialect it was parsed in.
    functions: &'a ir::ScriptFunctions,
    /// What that dialect states its syntax means.
    meaning: dialect::SyntaxMeaning,
    catalog: Option<&'a crate::catalog::CatalogIndex>,
    /// The relations the script's statements make, which a name `catalog`
    /// does not have may name, and the statements reading them lowered,
    /// each taken in place of lowering it again ([`script_relations`]).
    relations: &'a ReadRelations,
    model_catalog: Option<&'a ir::model_catalog::ModelCatalog>,
    reasoning: &'a dyn facts::reasoning::Reasoning,
    /// Whether each statement's facts state the columns of the relation it
    /// returns or makes, which a comparison reads.
    output_columns: bool,
    /// The script's last statement and what reads it as it is lowered here.
    last: Option<&'a dyn ReadsLastStatement>,
}

/// What [`QueryReading`] reads a statement at one position with: the
/// function catalog and namespace in force there, the values its variables
/// hold (while this lives) and the names the scopes around it declare.
struct QueryPosition<'q> {
    function_catalog: &'q ir::FunctionCatalog,
    session: ir::SessionContext,
    declared: ir::lower::DeclaredNames,
    relations: catalog::RelationsAt<'q>,
    meaning: dialect::SyntaxMeaning,
    holes: template::TemplateHoles<'q>,
    _values: ir::statement_values::StatementValues,
}

impl QueryPosition<'_> {
    /// What the script and the dialect around the statement tell its
    /// lowering.
    fn around(&self) -> ir::lower::AroundStatement<'_> {
        ir::lower::AroundStatement {
            declared: &self.declared,
            meaning: self.meaning,
            relations: self.relations,
            holes: self.holes,
        }
    }
}

impl QueryReading<'_> {
    /// What a statement starting at `position` is read with.
    fn at(&self, position: u32) -> QueryPosition<'_> {
        // Qualify bare table references under the namespace
        // (USE DATABASE/SCHEMA) active at the position, and name what
        // `IDENTIFIER($v)` names by the text its variable holds.
        let session = self.fold.session_context_at(position);
        let values = self.fold.enter_statement(position);
        QueryPosition {
            function_catalog: self.functions.at(position),
            session,
            declared: self.fold.declared_at(position),
            relations: self.relations.relations.at(position),
            meaning: self.meaning,
            holes: self.holes,
            _values: values,
        }
    }

    /// `stmt` lowered as the query family lowers it at `at`: as reading the
    /// script's relations lowered it, where that lowering is `taken`, else
    /// lowered here.
    fn lower(
        &self,
        stmt: &ast::AstStmt,
        at: &QueryPosition<'_>,
        taken: Option<LoweredQuery>,
    ) -> Result<LoweredQuery, ir::LowerError> {
        match taken {
            Some(lowered) => Ok(lowered),
            None => ir::lower::lower_query_with_declared_names(
                stmt,
                self.sql,
                ir::StrictMode::Permissive,
                at.function_catalog,
                &at.session,
                self.catalog,
                self.model_catalog,
                at.around(),
            ),
        }
    }

    /// The facts of `plan` and `held_plans`, the statement at `span`
    /// lowered at `at` with `bindings` and `catalog_ctx`, with what they
    /// are derived from of `plan` and the scan index of `plan`; with
    /// `output_columns`, the columns of the relation it returns or makes.
    #[allow(clippy::too_many_arguments)] // one lowered statement, and where it was read
    fn plan_facts(
        &self,
        span: lexer::token::Span,
        at: &QueryPosition<'_>,
        plan: &ir::RelPlan,
        held_plans: &[&ir::RelPlan],
        bindings: &ir::BindingTable,
        catalog_ctx: &ir::IndexedCatalogContext,
        output_columns: bool,
    ) -> (
        facts::StatementFacts,
        ir::derived_facts::DerivedFacts,
        ir::expression_fact::ScanIndex,
    ) {
        // The scan index of the plan alone, and of the plan with the plans
        // its expressions hold, where it holds any.
        let own_index = ir::expression_fact::build_scan_index(plan);
        let held_index = (!held_plans.is_empty()).then(|| {
            let plans: Vec<&ir::RelPlan> = std::iter::once(plan)
                .chain(held_plans.iter().copied())
                .collect();
            ir::expression_fact::build_scan_index_over(&plans)
        });
        let derived_facts = ir::derived_facts::derive_facts_from_indexed_plan(
            self.sql,
            plan,
            held_plans,
            bindings,
            at.function_catalog,
            held_index.as_ref().unwrap_or(&own_index),
        );
        let catalog_for_facts = self.catalog.map(|_| catalog_ctx);
        // Pass the AST statement's outer span so root `RelPlan::Limit`
        // (top-level SELECT with TOP / LIMIT / OFFSET / FETCH) records
        // its `source_span` over the full statement bytes — not just the
        // limit-clause bytes. The analyzer ledger keys on
        // `source_span.start`; without the override, top-level row-cap
        // SELECTs end up mis-indexed and flagged as
        // `UnimplementedStatementType`.
        let facts = facts::extract::derive_facts_from_query_plan_and_held_plans(
            plan,
            held_index.as_ref().unwrap_or(&own_index),
            bindings,
            &derived_facts,
            self.sql,
            at.function_catalog,
            catalog_for_facts,
            Some(catalog_ctx),
            Some(span),
            self.reasoning,
            self.placeholders,
            output_columns,
        );
        (facts, derived_facts, own_index)
    }
}

/// A script read as its analysis reads it, for lowering its statements
/// where they start ([`Self::lower`]).
pub struct ScriptReading<'a> {
    sql: &'a str,
    /// The placeholder spans `sql` was parsed with.
    placeholders: &'a [lexer::token::Span],
    /// Where the render wrote text the run cannot see.
    holes: template::TemplateHoles<'a>,
    fold: &'a ScriptContextFold,
    functions: &'a ir::ScriptFunctions,
    meaning: dialect::SyntaxMeaning,
    catalog: Option<&'a crate::catalog::CatalogIndex>,
    model_catalog: Option<&'a ir::model_catalog::ModelCatalog>,
    /// The relations the script's statements make, alter and drop.
    relations: ReadRelations,
}

impl<'a> ScriptReading<'a> {
    /// `script`, parsed from `sql` with `placeholders` and folded into
    /// `fold`, with its function catalogs `functions`, read in `dialect`
    /// against `catalog` and `model_catalog`: the relations its statements
    /// make, alter and drop are read as the analysis reads them, `reasoning`
    /// giving what is found of the values a statement makes a relation with.
    /// `holes` are where the render wrote text the run cannot see
    /// ([`template::RenderArtifacts::holes`]).
    #[allow(clippy::too_many_arguments)] // the script as read, and what it is read against
    pub fn new(
        script: &ast::AstScript,
        sql: &'a str,
        placeholders: &'a [lexer::token::Span],
        holes: template::TemplateHoles<'a>,
        fold: &'a ScriptContextFold,
        functions: &'a ir::ScriptFunctions,
        dialect: &dyn dialect::Dialect,
        catalog: Option<&'a crate::catalog::CatalogIndex>,
        model_catalog: Option<&'a ir::model_catalog::ModelCatalog>,
        reasoning: &dyn facts::reasoning::Reasoning,
    ) -> Self {
        let (relations, _) = script_relations(
            script,
            sql,
            placeholders,
            holes,
            fold,
            functions,
            dialect,
            catalog,
            reasoning,
            model_catalog,
            None,
            &[],
            RunTexts::Parsed,
        );
        Self {
            sql,
            placeholders,
            holes,
            fold,
            functions,
            meaning: dialect.syntax_meaning(),
            catalog,
            model_catalog,
            relations,
        }
    }

    /// `stmt`, a statement of the script, lowered as the analysis lowers a
    /// statement where it starts: under the namespace in force there, with
    /// the values its variables hold, the names the scopes around it
    /// declare, the function catalog and the relations the statements
    /// before it make there, against the catalog and the model catalog.
    pub fn lower(
        &self,
        stmt: &ast::AstStmt,
    ) -> Result<
        (
            ir::RelPlan,
            ir::IndexedCatalogContext,
            ir::BindingTable,
            ir::statement_facts::StatementFacts,
        ),
        ir::LowerError,
    > {
        let query = QueryReading {
            sql: self.sql,
            placeholders: self.placeholders,
            holes: self.holes,
            fold: self.fold,
            functions: self.functions,
            meaning: self.meaning,
            catalog: self.catalog,
            relations: &self.relations,
            model_catalog: self.model_catalog,
            reasoning: &facts::reasoning::RecognitionOnly,
            output_columns: false,
            last: None,
        };
        let at = query.at(stmt.span().start);
        query
            .lower(stmt, &at, self.relations.take_lowered(stmt.span()))
            .map(|(plan, catalog_ctx, bindings, facts, _)| (plan, catalog_ctx, bindings, facts))
    }
}

/// The kind of a statement the query family lowers as the one row its
/// expressions make: a `RETURN` of a value and a `SET` of variables.
fn row_statement_kind(stmt: &ast::AstStmt) -> Option<facts::StatementKind> {
    if let ast::AstStmt::Return { expr: Some(_), .. } = stmt {
        Some(facts::StatementKind::Return)
    } else if let ast::AstStmt::SetVariable { .. } = stmt {
        Some(facts::StatementKind::Set)
    } else {
        None
    }
}

/// The facts of the query an unload reads, the table form's
/// `SELECT * FROM <table>` among them, read as the query family reads a
/// statement where the query starts; `None` where it does not lower.
fn unload_query_facts(
    source: &ast::AstUnloadSource,
    query: &QueryReading<'_>,
) -> Option<facts::StatementFacts> {
    let stmt = match source {
        ast::AstUnloadSource::Subquery(stmt) => stmt,
        ast::AstUnloadSource::Table { query, .. } => query,
    };
    let at = query.at(stmt.span().start);
    let (plan, catalog_ctx, bindings, _, policy_facts) = query.lower(stmt, &at, None).ok()?;
    let held_plans = policy_facts
        .as_ref()
        .map(|policy| policy.held_plans())
        .unwrap_or_default();
    let (facts, ..) = query.plan_facts(
        stmt.span(),
        &at,
        &plan,
        &held_plans,
        &bindings,
        &catalog_ctx,
        false,
    );
    Some(facts)
}

/// The query facts of `stmt`, the statement at `position` of the
/// script's flattened statements (the position stale references are read
/// at), read with `query`: its plan's, what earlier statements made stale,
/// and the dynamic SQL its expressions run; `None` where it does not lower.
/// `facts_out` is told when the lowering lost the statement's analysis;
/// `secrets_out` takes the secrets its walk finds.
fn query_facts(
    position: usize,
    stmt: &ast::AstStmt,
    query: &QueryReading<'_>,
    script_reasoning: &mut dyn facts::reasoning::ScriptReasoning,
    facts_out: Option<&mut StatementFactsSink<'_>>,
    mut secrets_out: Option<(&dyn dialect::Dialect, &mut facts::secrets::Found)>,
) -> Option<facts::StatementFacts> {
    let sql = query.sql;
    let at = query.at(stmt.span().start);
    let function_catalog = at.function_catalog;
    let lowered = query.lower(stmt, &at, query.relations.take_lowered(stmt.span()));
    let (rel_plan, catalog_ctx, bindings, stmt_facts, policy_facts) = match lowered {
        Ok(t) => t,
        Err(_) => return None,
    };
    // The plans a policy statement's body holds: lowering returns
    // no plan for the statement, and their sources name the tables
    // of the columns read of them.
    let held_plans = policy_facts
        .as_ref()
        .map(|policy| policy.held_plans())
        .unwrap_or_default();
    if let Some((dialect, secrets)) = secrets_out.as_mut() {
        let plans: Vec<&ir::RelPlan> = std::iter::once(&rel_plan)
            .chain(held_plans.iter().copied())
            .collect();
        let bodies = policy_facts
            .as_ref()
            .map(|policy| policy.bodies())
            .unwrap_or_default();
        let stated = query.fold.stated_session_at(stmt.span().start);
        let declared = query.fold.declared_tables_at(stmt.span().start);
        secrets.extend(statement_secrets(
            stmt,
            &plans,
            &bodies,
            &bindings,
            &at.session,
            at.around(),
            facts::secrets::Reading {
                source: sql,
                dialect: *dialect,
                functions: function_catalog,
                names: query.relations.relations.column_names(),
                places: facts::secrets::Places {
                    relations: at.relations,
                    catalog: query.catalog,
                    session: &at.session,
                    stated: &stated,
                    declared: &declared,
                },
            },
        ));
    }
    // When lowering reads nothing of the statement, or of a query in it,
    // hand the statement span to the sink, the only channel from here to
    // the report. Drives confidence and `--strict`; the coverage counts
    // stay parse-defined.
    if let Some(sink) = facts_out {
        if reads_nothing(&rel_plan) {
            sink.record_lost_analysis(stmt.span());
        } else if std::iter::once(&rel_plan)
            .chain(held_plans.iter().copied())
            .any(holds_unread_query)
        {
            sink.record_read_in_part(stmt.span());
        }
    }
    let catalog_for_facts = query.catalog.map(|_| &catalog_ctx);
    let (mut facts, derived, tables) = query.plan_facts(
        stmt.span(),
        &at,
        &rel_plan,
        &held_plans,
        &bindings,
        &catalog_ctx,
        query.output_columns,
    );
    // A statement whose plan is the row its expressions make keeps its own
    // kind, not the `select` the row's would be.
    if let Some(kind) = row_statement_kind(stmt) {
        facts.kind = kind;
    }
    // The tables the session holds: named as one, or a table it writes that
    // an earlier statement of the script made temporary.
    let mut held_by_session = stmt_facts.session_tables.clone();
    let mut writes = Vec::new();
    plan_writes(&rel_plan, &mut writes);
    held_by_session.extend(writes.iter().filter_map(|write| {
        let (PlanWrite::Insert { target, .. }
        | PlanWrite::Update { target, .. }
        | PlanWrite::Merge { target, .. }
        | PlanWrite::Rows { target }
        | PlanWrite::Removes { target }) = write;
        target
            .span
            .filter(|_| at.relations.temporary(target, &at.session))
    }));
    if let Some(query_facts) = facts.query.as_mut() {
        let held = |event: &facts::query::TableEvent| {
            event
                .source_span
                .is_some_and(|span| held_by_session.contains(&span))
        };
        for event in query_facts
            .reads_table
            .iter_mut()
            .chain(query_facts.writes_table.iter_mut())
            .chain(
                query_facts
                    .scopes
                    .iter_mut()
                    .flat_map(|scope| scope.tables.iter_mut()),
            )
        {
            event.temporary = held(event);
        }
    }
    if let Some(last) = query.last {
        last.offer(
            stmt,
            LastStatement {
                plan: &rel_plan,
                bindings: &bindings,
                catalog: &catalog_ctx,
                functions: function_catalog,
                derived: &derived,
                tables: &tables,
            },
        );
    }

    // Function calls that run an argument as SQL text (`dblink_exec`,
    // `OPENQUERY`, `query_to_xml`): typed `DynamicSqlCall` entries, so the
    // DYNSQL rules fire at the statement level though the surface is an
    // expression, not a dedicated statement type.
    let function_calls = ir::dynamic_sql::collect_function_dynamic_sql_calls(
        &rel_plan,
        script_reasoning.dynamic_sql(),
    );
    for call_ir in &function_calls {
        facts
            .dynamic_sql_calls
            .push(facts::extract::project_dynamic_sql_call(call_ir));
    }
    // The values a query psql's `\gexec` sends returns run as SQL.
    if let ast::AstStmt::PsqlGexec(_) = stmt {
        if let Some(run) = ir::dynamic_sql::sql_run(stmt, sql) {
            // `\gexec` runs no argument a parameter could be.
            let call_ir =
                ir::dynamic_sql::dynamic_sql_call(&run, script_reasoning.dynamic_sql(), sql, &[]);
            facts
                .dynamic_sql_calls
                .push(facts::extract::project_dynamic_sql_call(&call_ir));
        }
    }

    // MySQL INTO OUTFILE / DUMPFILE file-export target: lower-time
    // sibling fact (not plan-derivable), projected onto the query
    // surface here. Powers MYSQL-INTO-OUTFILE.
    if let Some(query) = facts.query.as_mut() {
        facts::extract::project_file_export_into(query, stmt_facts.file_export.as_ref());
    }

    // References to tables / columns that earlier DDL in the script
    // dropped or renamed (Q-FLOW-DROP-REF / Q-FLOW-RENAME-REF /
    // Q-FLOW-COL-DROP).
    let places = StatementPlaces {
        relations: at.relations,
        catalog: query.catalog,
        session: &at.session,
    };
    script_reasoning.attach_stale_references(
        &mut facts,
        position,
        &rel_plan,
        &bindings,
        catalog_for_facts,
        &places,
    );
    Some(facts)
}

/// Where the tables a statement names are: as the relations the
/// statements before it made and the catalog resolve a name under the
/// statement's session ([`catalog::RelationsAt::resolved`]).
struct StatementPlaces<'a> {
    relations: catalog::RelationsAt<'a>,
    catalog: Option<&'a catalog::CatalogIndex>,
    session: &'a ir::SessionContext,
}

impl facts::reasoning::TablePlaces for StatementPlaces<'_> {
    fn place_of(&self, table: &facts::identity::TableRef) -> facts::reasoning::TableIdentity {
        let normalized =
            |part: &facts::IdentName| IdentKey::from_normalized(part.normalized.clone());
        let written = crate::context::node_metadata::TableRef {
            server: table.server.as_ref().map(|part| part.raw.clone()),
            db: table.database.as_ref().map(|part| part.raw.clone()),
            schema: table.schema.as_ref().map(|part| part.raw.clone()),
            name: table.name.raw.clone(),
            span: None,
            unknown: table
                .unknown
                .as_ref()
                .map(facts::identity::UnknownTable::name),
        };
        let resolved = self
            .relations
            .resolved(self.catalog, &written, self.session);
        facts::reasoning::TableIdentity {
            database: table.database.as_ref().map(normalized),
            schema: match (&table.schema, resolved.schema) {
                (Some(schema), _) => Some(normalized(schema)),
                (None, placed) => placed.as_deref().map(IdentKey::new),
            },
            name: normalized(&table.name),
        }
    }
}

/// The secrets of `stmt`, lowered to `plans` and the policy `bodies` with
/// `bindings`, and of the values it holds outside any query
/// ([`facts::secrets::plan_secrets`], [`facts::secrets::script_secrets`]).
fn statement_secrets(
    stmt: &ast::AstStmt,
    plans: &[&ir::RelPlan],
    bodies: &[&ir::ScalarExpr],
    bindings: &ir::column::BindingTable,
    session: &ir::SessionContext,
    around: ir::lower::AroundStatement<'_>,
    reading: facts::secrets::Reading<'_>,
) -> facts::secrets::Found {
    let mut found = facts::secrets::plan_secrets(plans, bodies, bindings, reading);
    found.extend(facts::secrets::script_secrets(
        stmt, session, around, reading,
    ));
    found
}

/// Fold one substitution stage's unresolved-variable placeholders (deployment
/// `${VAR}` or SnowSQL `&var`) into render artifacts so unresolved variables
/// lower analysis confidence — the same treatment the Jinja renderer gives an
/// unresolved ref. `sql` is that stage's own output text (the text the record
/// offsets index). No-op when there are no placeholders.
fn fold_substitution_placeholders(
    artifacts: &mut template::RenderArtifacts,
    sql: &str,
    placeholders: &[template::records::PlaceholderRecord],
) {
    if placeholders.is_empty() {
        return;
    }
    let stats = analyzer::compute_placeholder_stats(sql, placeholders);
    artifacts.placeholders.absorb(&stats);
    // Span attachment is gated on the substituted text being the analyzed
    // text — a later Jinja rewrite shifts offsets, so then only the counts
    // (confidence) carry over.
    artifacts.extend_placeholder_spans_if_current(sql, placeholders);
}

/// Everything `analyze_risk_core` needs, prepared identically at every
/// raw-source entry point. `script` is parsed from `artifacts.sql` — the
/// text/provenance pairing the core requires, by construction.
pub struct PreparedScript {
    pub artifacts: template::RenderArtifacts,
    pub script: ast::AstScript,
}

/// Shared pre-analysis seam: deployment-variable substitution, SnowSQL `&var`
/// substitution, Jinja render, unresolved-variable confidence folding and
/// dialect-aware parse — in that order, the same at every entry point.
pub(crate) fn prepare_and_parse_for_analysis(
    src: &str,
    dialect: &Option<dialect::DialectRef>,
    file_path: Option<&std::path::Path>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> Result<PreparedScript, analyzer::RiskError> {
    // Line-preserving substitution pre-passes: deployment-pipeline variables
    // first (the deployment tool runs before the client tool), then SnowSQL
    // `&var`. Each is a no-op without its markers.
    let deploy = template::deployvars::preprocess(
        src,
        dialect,
        &template::SubstitutionConfig::default(),
        None,
    );
    let prepared = template::snowsql::preprocess(&deploy.sql, dialect, None);
    let src: &str = &prepared.sql;
    let mut artifacts = prepare_sql_for_analysis_with_context(src, file_path, reasoning)?;
    fold_substitution_placeholders(&mut artifacts, src, &prepared.placeholders);
    fold_substitution_placeholders(&mut artifacts, &deploy.sql, &deploy.placeholders);

    let script =
        parse_with_optional_dialect(&artifacts.sql, dialect, &artifacts.placeholder_spans)?;
    Ok(PreparedScript { artifacts, script })
}

/// Fold the top-level statement sequence into the script-level session
/// context — the active-role transitions established by `USE ROLE` — and
/// the statements at every depth into the string literals the script runs
/// as dynamic SQL.
///
/// Reuses the typed `USE` recognition (`lower_use_to_use_plan`) and the
/// standard identifier normalization, so the role name matches the
/// `use_stmt` facts exactly. A role takes effect for statements after
/// its `USE ROLE`; a nested `USE ROLE` inside a body is session-scoped
/// and intentionally not tracked here.
pub fn build_script_context_fold(script: &ast::AstScript, sql: &str) -> ScriptContextFold {
    script_context_fold(script, sql, ir::normalize::dialect_in_force().as_ref())
}

/// [`build_script_context_fold`], the text the script builds read as
/// `dialect` reads its calls.
fn script_context_fold(
    script: &ast::AstScript,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> ScriptContextFold {
    script_context_fold_reading(script, sql, dialect, &facts::reasoning::RecognitionOnly)
}

/// [`script_context_fold`], the routines another script of the run defines
/// told by `elsewhere` ([`facts::reasoning::Reasoning::routines_elsewhere`]):
/// the arguments of a call into one are read as those of a call into a
/// routine the script defines.
fn script_context_fold_reading(
    script: &ast::AstScript,
    sql: &str,
    dialect: &dyn dialect::Dialect,
    elsewhere: &dyn facts::reasoning::Reasoning,
) -> ScriptContextFold {
    // What each statement at any depth sets the session's namespace to,
    // placed once every body that may not run is known.
    let mut namespace_events: Vec<NamespaceEvent> = Vec::new();
    let mut routine_search_paths: Vec<(std::ops::Range<u32>, Vec<facts::IdentName>)> = Vec::new();
    // The bodies of routines the dialect runs in the routine's own namespace.
    let mut routine_namespaces: Vec<(std::ops::Range<u32>, RoutineNamespace)> = Vec::new();
    // What the text run inside the text a statement runs is read with.
    let namespace_budget = std::cell::Cell::new(BodyBudget::FULL);
    let body_namespace = dialect.syntax_meaning().routine_body_namespace;
    // The stretch of the script each `CREATE SCHEMA`'s elements cover, with
    // the schema, and whether the statement read may be one of the last's.
    let mut schema_element_scopes: Vec<(std::ops::Range<u32>, facts::IdentName)> = Vec::new();
    let mut in_schema_elements = false;
    // Literals executed as written, (scope, variable name, literal)
    // assignments, and the variables executed, each with its scope.
    let mut dynamic_sql_literals: Vec<ir::dynamic_sql::ExecutedLiteral> = Vec::new();
    let mut assigned: Vec<(
        VariableScope,
        lexer::token::Span,
        ir::dynamic_sql::ExecutedLiteral,
    )> = Vec::new();
    let mut executed: Vec<(VariableScope, ir::dynamic_sql::ExecutedVariable)> = Vec::new();
    // Each string literal assigned to each variable, by where its statement
    // starts.
    let mut held_literals: std::collections::BTreeMap<
        FlowVariable,
        Vec<(u32, ir::dynamic_sql::ExecutedLiteral)>,
    > = std::collections::BTreeMap::new();
    // The texts assigned and executed, by where their statement starts.
    let mut text_events: Vec<(u32, VariableScope, TextEvent)> = Vec::new();
    // The routines the script creates and calls, and how each variable's
    // text reaches the text a statement runs.
    let mut flows = TextFlows::default();
    let names = VariableNames {
        sql,
        session_variables: ir::dynamic_sql::SessionVariables::of(dialect),
    };
    // The routines whose bodies hold the statement read, innermost last.
    let mut open: Vec<usize> = Vec::new();
    let mut nested: Vec<(&ast::AstStmt, Option<usize>)> = Vec::new();
    let mut batch = 0usize;
    let cut_ids: std::collections::BTreeSet<ast::NodeId> =
        script.cut_statements.iter().map(|cut| cut.stmt).collect();
    let mut cut_statements = std::collections::BTreeSet::new();
    // The names declared over stretches of the script, and those declared
    // at the top level of the batch read, each from where it is declared.
    let mut declared: Vec<DeclaredScope> = Vec::new();
    let mut batch_declared: Vec<(u32, Vec<IdentKey>)> = Vec::new();
    // The functions the script's top-level statements define.
    let mut declared_functions: Vec<(u32, String, ast::AstFunctionReturns)> = Vec::new();
    // What each assignment makes its variable hold, the statements whose
    // bodies may not run, or may run again, where they are written, where
    // each batch starts and where each call ends.
    let mut assignments: Vec<VariableAssignment> = Vec::new();
    let mut unsettled: Vec<UnsettledBody> = Vec::new();
    let mut batch_starts: Vec<u32> = Vec::new();
    let mut calls_end: Vec<u32> = Vec::new();
    // Every statement at every depth, and the index of each by its span.
    let mut statements: Vec<FoldStatement> = Vec::new();
    let mut statement_at: std::collections::BTreeMap<(u32, u32), usize> =
        std::collections::BTreeMap::new();
    // The statements the script prepares, each with the values every
    // `EXECUTE` of it binds.
    let mut prepared: Vec<PreparedStatement> = Vec::new();
    // Each variable a `SELECT` assigns a selected value, with the span of
    // the `SELECT` and the value's place in its select list.
    let mut selected: Vec<(FlowVariable, lexer::token::Span, usize)> = Vec::new();
    // Each table variable declared, by its batch, where its declaration
    // starts, its name and its columns in order.
    let mut declared_tables: Vec<DeclaredTable> = Vec::new();
    // Each statement that makes, drops or gives a `MODE` to a network rule.
    let mut network_rules: Vec<NetworkRuleEvent> = Vec::new();
    // Each statement that makes or drops a principal.
    let mut principals: Vec<PrincipalEvent> = Vec::new();
    // What each top-level statement does to a table's properties, and the
    // table each statement that maintains one acts on.
    let mut property_changes: Vec<PropertyChange> = Vec::new();
    let mut maintained: std::collections::BTreeMap<(u32, u32), ir::TableTarget> =
        std::collections::BTreeMap::new();
    for stmt in &script.stmts {
        // T-SQL's `GO` ends a batch: the next one's variables are its own.
        if let ast::AstStmt::GoBatchSeparator { .. } = stmt {
            batch += 1;
            batch_starts.push(stmt.span().start);
            let to = stmt.span().start;
            declared.extend(batch_declared.drain(..).map(|(from, names)| DeclaredScope {
                from,
                to,
                names,
            }));
        }
        // T-SQL's schema elements: the statements after a `CREATE SCHEMA`
        // that make or grant on objects, up to the first that does neither.
        let element = matches!(
            stmt,
            ast::AstStmt::CreateTable(_)
                | ast::AstStmt::CreateView(_)
                | ast::AstStmt::Grant(_)
                | ast::AstStmt::Revoke(_)
                | ast::AstStmt::Deny(_)
        );
        match schema_element_scopes.last_mut() {
            Some((covered, _)) if in_schema_elements && element => {
                covered.end = stmt.span().end;
            }
            Some(_) | None => in_schema_elements = false,
        }
        if let ast::AstStmt::CreateSchema(schema) = stmt {
            let named = use_target_components(sql, schema.name_span).pop();
            if let Some(named) = named.filter(|_| schema.elements_follow) {
                schema_element_scopes.push((schema.span.end..schema.span.end, named));
                in_schema_elements = true;
            }
        }
        let declares = declared_variables(stmt, sql);
        if !declares.is_empty() {
            batch_declared.push((stmt.span().start, declares));
        }
        nested.clear();
        flatten_statement_tree(stmt, None, &mut nested);
        let first = statements.len();
        for &(inner, parent) in &nested {
            let span = inner.span();
            statement_at
                .entry((span.start, span.end))
                .or_insert(statements.len());
            let at = inner.span().start;
            let scope = flows.scope_at(&mut open, at, batch);
            // The innermost routine whose body holds the statement.
            let holding_routine = open.last().copied();
            let set = namespace_set(inner, sql, dialect);
            if !set.is_empty() {
                namespace_events.push(NamespaceEvent {
                    span: inner.span(),
                    set,
                    routine: holding_routine,
                });
            }
            statements.push(FoldStatement {
                parent: parent.map(|p| first + p),
                body: holding_body(inner, sql),
                parameters: ir::dynamic_sql::created_routine(inner)
                    .map(|(_, params)| ir::dynamic_sql::parameter_keys(params, sql))
                    .unwrap_or_default(),
                scope,
            });
            if !cut_ids.is_empty() && cut_ids.contains(&inner.node_id()) {
                let span = inner.span();
                cut_statements.insert((span.start, span.end));
            }
            declared.extend(declared_in(inner, sql));
            // A routine's own `SET search_path` is its body's path.
            // Staged code and a body with no text have no range.
            let body_start = |body: Option<&ast::AstRoutineBody>, end: u32| {
                body.and_then(|body| body.span)
                    .map_or(end, |text| text.start)
            };
            let routine_path = if let ast::AstStmt::CreateFunction(function) = inner {
                function
                    .routine()
                    .and_then(|routine| routine.search_path.as_ref())
                    .map(|entries| {
                        let end = function.span.end;
                        (entries, body_start(function.body(), end)..end)
                    })
            } else if let ast::AstStmt::CreateProcedure(procedure) = inner {
                procedure.search_path.as_ref().map(|entries| {
                    let end = procedure.span.end;
                    (entries, body_start(procedure.code.body(), end)..end)
                })
            } else {
                None
            };
            if let Some((entries, body)) = routine_path {
                let listed = entries
                    .iter()
                    .filter_map(|span| search_path_schema(sql, *span))
                    .filter(|schema| schema.normalized != "$user")
                    .collect();
                routine_search_paths.push((body, listed));
            }
            if let ast::AstStmt::DeclareTable {
                name, column_names, ..
            } = inner
            {
                let columns: Option<Vec<String>> = column_names
                    .iter()
                    .map(|column| ir::utils::slice_span(sql, (*column)?).map(str::to_string))
                    .collect();
                if let (Some(columns), Some(name)) =
                    (columns, ir::utils::slice_span(sql, name.span))
                {
                    declared_tables.push(DeclaredTable {
                        batch,
                        at,
                        name: IdentKey::new(name),
                        columns,
                    });
                }
            }
            for (target, place) in ir::dynamic_sql::selected_into(inner) {
                if let Some(variable) = names.variable(scope, &target, false) {
                    selected.push((variable, inner.span(), place));
                }
            }
            let texts = ir::dynamic_sql::assigned_texts(inner, sql, dialect);
            for (text, literal) in ir::dynamic_sql::assigned_string_literals(&texts) {
                if let Some(variable) = names.variable(scope, &text.name, text.session) {
                    held_literals
                        .entry(variable)
                        .or_default()
                        .push((at, literal.clone()));
                }
                assigned.push((
                    names.scope(scope, &text.name, text.session),
                    text.name,
                    literal,
                ));
            }
            for text in &texts {
                flows.assigned(names, scope, text, at);
                if let Some(variable) = names.variable(scope, &text.name, text.session) {
                    // A value that is one of several texts holds none known.
                    assignments.push(VariableAssignment {
                        variable,
                        span: inner.span(),
                        pieces: (!text.choice).then(|| text.pieces.clone()),
                        scope,
                    });
                }
            }
            let bodies = inner.bodies();
            unsettled.extend(bodies.iter().filter_map(|body| {
                Some(UnsettledBody {
                    owner: inner.span(),
                    routine: unsettled_body(body.role)?,
                })
            }));
            for body in &bodies {
                let (Some(first), Some(last)) = (body.stmts.first(), body.stmts.last()) else {
                    continue;
                };
                let own = body.routine.and_then(|routine| {
                    routine_namespace(routine, inner.span().start, sql, body_namespace)
                });
                if let Some(own) = own {
                    routine_namespaces.push((first.span().start..last.span().end, own));
                }
            }
            // A call that may set a session variable: a procedure's (the
            // statement's own, or a table call the dialect may run one by),
            // or a function's where the dialect's functions may set one.
            let sets_session = |call: &ir::dynamic_sql::RoutineCall<'_>| {
                call.node == inner.node_id()
                    || (call.table && dialect.table_calls_may_run_procedures())
                    || names.session_variables.set_by_functions()
            };
            if ir::dynamic_sql::routine_calls(inner, sql)
                .iter()
                .any(sets_session)
            {
                calls_end.push(inner.span().end);
            }
            text_events.extend(
                texts
                    .into_iter()
                    .map(|text| (at, scope, TextEvent::Assigned(text))),
            );
            let pieces = ir::dynamic_sql::executed_pieces(inner, sql, dialect);
            if !pieces.is_empty() {
                // Text run that changes the namespace changes it as the text,
                // read, says.
                if dialect.executed_namespace_change_lasts() {
                    let set = executed_namespace_set(&pieces, sql, dialect, 0, &namespace_budget);
                    if !set.is_empty() {
                        namespace_events.push(NamespaceEvent {
                            span: inner.span(),
                            set,
                            routine: holding_routine,
                        });
                    }
                }
                flows.executed(names, scope, &pieces, at);
                dynamic_sql_literals.extend(ir::dynamic_sql::executed_literals(&pieces));
                executed.extend(
                    ir::dynamic_sql::executed_variables(&pieces)
                        .into_iter()
                        .map(|variable| names.executed(scope, variable)),
                );
                text_events.push((at, scope, TextEvent::Executed(pieces)));
            }
            flows.called(inner, at, scope, sql);
            if let Some(routine) = flows.created(inner, sql) {
                open.push(routine);
            }
            PreparedStatement::read(inner, sql, &mut prepared);
            network_rules.extend(NetworkRuleEvent::of(inner, sql, parent.is_none()));
            principals.extend(PrincipalEvent::of(inner, sql, parent.is_none()));
            PropertyChange::read(
                inner,
                sql,
                parent.is_none(),
                &mut property_changes,
                &mut maintained,
            );
        }
        declared_functions.extend(declared_function(stmt, sql));
    }
    declared.extend(
        batch_declared
            .into_iter()
            .map(|(from, names)| DeclaredScope {
                from,
                to: u32::MAX,
                names,
            }),
    );
    let NamespaceChanges {
        role_changes,
        db_changes,
        schema_changes,
        search_path_changes,
        user_path_changes,
        routine_unknown,
        pending: pending_uses,
    } = place_namespace_changes(namespace_events, &unsettled, &flows);
    let variable_texts = variable_timelines(
        assignments,
        &unsettled,
        &flows.routines,
        names,
        &calls_end,
        dialect,
    );
    let routine_spans: Vec<lexer::token::Span> =
        flows.routines.iter().map(|routine| routine.span).collect();
    // A call's argument that the routine called runs as SQL is text the
    // call runs.
    let ArgumentsRun {
        run: arguments_run,
        may_run,
        routine_runs,
        bound: parameter_arguments,
    } = flows.arguments_run(names, dialect, elsewhere);
    let arguments_run: Vec<ArgumentText> = arguments_run
        .into_iter()
        .filter(|(_, _, pieces)| !pieces.is_empty())
        .collect();
    for (at, scope, pieces) in arguments_run {
        dynamic_sql_literals.extend(ir::dynamic_sql::executed_literals(&pieces));
        executed.extend(
            ir::dynamic_sql::executed_variables(&pieces)
                .into_iter()
                .map(|variable| names.executed(scope, variable)),
        );
        text_events.push((at, scope, TextEvent::Executed(pieces)));
    }
    // The literals a statement runs as written, or through a variable
    // whose whole text one is.
    let mut run_as_written: std::collections::BTreeSet<(u32, u32)> = dynamic_sql_literals
        .iter()
        .filter_map(|literal| match literal {
            ir::dynamic_sql::ExecutedLiteral::Whole(span) => Some((span.start, span.end)),
            ir::dynamic_sql::ExecutedLiteral::Run(_) => None,
        })
        .collect();
    // Text a call may run is read for its secrets, not as statements run.
    for (_, scope, pieces) in may_run {
        dynamic_sql_literals.extend(ir::dynamic_sql::executed_literals(&pieces));
        executed.extend(
            ir::dynamic_sql::executed_variables(&pieces)
                .into_iter()
                .map(|variable| names.executed(scope, variable)),
        );
    }
    let reached = variables_written_into_executed(&executed, &text_events, names);
    executed.extend(reached);
    // A value a `SELECT` reads into a variable whose text is run is SQL
    // text the script runs.
    let run: std::collections::BTreeSet<FlowVariable> = executed
        .iter()
        .filter_map(|(scope, variable)| Some((*scope, variable_key(&variable.name, sql)?)))
        .collect();
    let run_reads: Vec<(lexer::token::Span, usize)> = selected
        .into_iter()
        .filter(|(variable, ..)| run.contains(variable))
        .map(|(_, select, place)| (select, place))
        .collect();
    dynamic_sql_literals.extend(executed_variable_literals(&assigned, &executed, sql));
    let through_variables = literals_run_through_variables(text_events, names);
    dynamic_sql_literals.extend(through_variables.spliced);
    run_as_written.extend(
        through_variables
            .as_written
            .iter()
            .map(|span| (span.start, span.end)),
    );
    calls_end.sort_unstable();
    ScriptContextFold {
        role_changes,
        db_changes,
        schema_changes,
        pending_uses,
        use_db_changes: Vec::new(),
        use_schema_changes: Vec::new(),
        unknown_at_start: Vec::new(),
        routine_unknown,
        search_path_changes,
        user_path_changes,
        routine_search_paths,
        routine_namespaces,
        schema_element_scopes,
        default_search_path: match dialect.syntax_meaning().default_search_path {
            dialect::DefaultSearchPath::Schemas(schemas) => schemas,
            dialect::DefaultSearchPath::SessionSchema | dialect::DefaultSearchPath::NotStated => {
                &[]
            }
        },
        dynamic_sql_literals,
        run_as_written,
        routine_runs,
        cut_statements,
        declared,
        declared_functions,
        variable_texts,
        routine_spans,
        statements,
        statement_at,
        batch_starts,
        calls_end,
        held_literals,
        parameter_arguments,
        session_variables: names.session_variables,
        prepared,
        run_reads,
        declared_tables,
        network_rules,
        principals,
        property_changes,
        maintained,
        run_principals: RunPrincipals::default(),
        bound: std::collections::BTreeMap::new(),
    }
    .resolving_uses()
}

/// What a statement of a script does to the `MODE` of the network rule it
/// names ([`ScriptContextFold::network_rule_mode`]).
#[derive(Debug, Clone)]
struct NetworkRuleEvent {
    /// The rule, each part as written, normalized.
    name: facts::reasoning::TableIdentity,
    /// Where the statement starts: the session there fills the parts the
    /// name leaves out.
    start: u32,
    /// Where it holds from: the statement's end.
    from: u32,
    left: NetworkRuleLeft,
}

/// What a statement leaves a network rule as ([`NetworkRuleEvent`]).
#[derive(Debug, Clone)]
enum NetworkRuleLeft {
    /// Standing, with this `MODE`.
    Mode(String),
    /// `CREATE … IF NOT EXISTS`: standing with this `MODE` where it did not
    /// stand before, else as it was.
    IfAbsent(String),
    /// Dropped.
    Dropped,
    /// Made, dropped or given a `MODE` by a statement in a body, which may
    /// not run, or not where the script stands.
    Unsettled,
}

impl NetworkRuleEvent {
    /// What `stmt`, at the script's top level where `top_level`, does to
    /// the `MODE` of the network rule it names; `None` for a statement
    /// that names none, or leaves its `MODE` as it is.
    fn of(stmt: &ast::AstStmt, sql: &str, top_level: bool) -> Option<Self> {
        let plan = if let ast::AstStmt::CreateNetworkRule(s) = stmt {
            ir::lower_create_network_rule_to_network_rule_plan(s, sql)
        } else if let ast::AstStmt::AlterNetworkRule(s) = stmt {
            ir::lower_alter_network_rule_to_network_rule_plan(s, sql)
        } else if let ast::AstStmt::Drop(s) = stmt {
            let ast::AstObjectKind::NetworkRule = s.object_kind else {
                return None;
            };
            ir::lower_drop_network_rule_to_network_rule_plan(s, sql)
        } else {
            return None;
        };
        let changed = match plan.action {
            ir::NetworkRuleAction::Create => plan.mode_given().map(|given| {
                let mode = given.mode().to_string();
                match plan.options.disposition {
                    ir::CreateDisposition::IfNotExists => NetworkRuleLeft::IfAbsent(mode),
                    ir::CreateDisposition::Create
                    | ir::CreateDisposition::OrReplace
                    | ir::CreateDisposition::OrAlter
                    | ir::CreateDisposition::OrRefresh
                    | ir::CreateDisposition::Alter => NetworkRuleLeft::Mode(mode),
                }
            }),
            ir::NetworkRuleAction::Alter => plan
                .mode_given()
                .map(|given| NetworkRuleLeft::Mode(given.mode().to_string())),
            ir::NetworkRuleAction::Drop => Some(NetworkRuleLeft::Dropped),
        }?;
        Some(Self {
            name: network_rule_identity(plan.target.as_ref()?)?,
            start: stmt.span().start,
            from: stmt.span().end,
            left: match top_level {
                true => changed,
                false => NetworkRuleLeft::Unsettled,
            },
        })
    }
}

/// A table's name, each part as the dialect compares it, the parts a
/// statement leaves out filled from its session
/// ([`ScriptContextFold::table_key`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TableKey {
    db: Option<IdentKey>,
    schema: Option<IdentKey>,
    name: IdentKey,
}

/// `table`'s properties after `changes`: each removed key dropped, each
/// key set given its new value.
fn apply_properties(table: &mut Vec<facts::SettingFacts>, changes: &[facts::SettingFacts]) {
    for change in changes {
        table.retain(|property| property.key.normalized != change.key.normalized);
        if !change.unset {
            table.push(change.clone());
        }
    }
}

/// What a top-level statement does to the properties of a table
/// ([`ScriptContextFold::target_properties_at`]).
#[derive(Debug, Clone)]
struct PropertyChange {
    /// Where the statement starts.
    at: u32,
    table: ir::TableTarget,
    change: PropertyChangeKind,
}

#[derive(Debug, Clone)]
enum PropertyChangeKind {
    /// A `CREATE TABLE` that replaces any table of its name: its own
    /// properties, none of those before.
    Replace(Vec<facts::SettingFacts>),
    /// Properties set or removed, the others kept: `ALTER TABLE … SET |
    /// UNSET TBLPROPERTIES`, and a `CREATE TABLE` that may leave a table
    /// of its name as it is.
    Update(Vec<facts::SettingFacts>),
    /// `DROP TABLE`: none left.
    Clear,
    /// A rename: the properties move to `to`.
    Rename { to: ir::TableTarget },
}

impl PropertyChange {
    /// Record what `stmt` does to a table's properties, where it is a
    /// top-level statement, and the table it maintains.
    fn read(
        stmt: &ast::AstStmt,
        sql: &str,
        top_level: bool,
        changes: &mut Vec<PropertyChange>,
        maintained: &mut std::collections::BTreeMap<(u32, u32), ir::TableTarget>,
    ) {
        let span = stmt.span();
        let family = ddl_family(stmt, sql, &[]);
        if let DdlFamily::TableMaintenance(plan) = family {
            if let Some(target) = plan.target {
                maintained.insert((span.start, span.end), target);
            }
            return;
        }
        let DdlFamily::Table(plan, _) = family else {
            return;
        };
        if !top_level {
            return;
        }
        let properties = || {
            plan.properties
                .iter()
                .map(facts::extract::project_table_property)
                .collect::<Vec<_>>()
        };
        let mut push = |table: ir::TableTarget, change| {
            changes.push(PropertyChange {
                at: span.start,
                table,
                change,
            })
        };
        if let ir::TableAction::Rename = plan.action {
            for pair in &plan.renames {
                push(
                    pair.from.clone(),
                    PropertyChangeKind::Rename {
                        to: pair.to.clone(),
                    },
                );
            }
            return;
        }
        let Some(table) = plan.target.clone() else {
            return;
        };
        let change = match plan.action {
            ir::TableAction::Create => Some(match plan.options.disposition {
                ir::CreateDisposition::Create | ir::CreateDisposition::OrReplace => {
                    PropertyChangeKind::Replace(properties())
                }
                ir::CreateDisposition::IfNotExists
                | ir::CreateDisposition::OrAlter
                | ir::CreateDisposition::Alter
                | ir::CreateDisposition::OrRefresh => PropertyChangeKind::Update(properties()),
            }),
            ir::TableAction::Alter => {
                (!plan.properties.is_empty()).then(|| PropertyChangeKind::Update(properties()))
            }
            ir::TableAction::Drop => Some(PropertyChangeKind::Clear),
            ir::TableAction::Rename
            | ir::TableAction::Truncate
            | ir::TableAction::DropAllRowAccessPolicies => None,
        };
        if let Some(change) = change {
            push(table.clone(), change);
        }
        // `ALTER TABLE … RENAME TO <name>`, after what else it changes.
        if let ast::AstStmt::AlterTable(alter) = stmt {
            for action in &alter.actions {
                if let ast::AstAlterTableActionKind::RenameTo { new_name_span, .. } = action.kind {
                    let to = ir::table_plan::target_from_span(sql, new_name_span);
                    push(table.clone(), PropertyChangeKind::Rename { to });
                }
            }
        }
    }
}

/// What a statement of a script makes of the name of a principal
/// ([`ScriptContextFold::created_principal_at`]).
#[derive(Debug, Clone)]
struct PrincipalEvent {
    /// The namespace the name is in.
    namespace: ir::privilege_plan::PrincipalNamespace,
    /// The name, as the dialect compares a principal's ([`principal_key`]).
    name: IdentKey,
    /// Where it holds from: the statement's end.
    from: u32,
    /// The principal the name stands for after the statement; `None` where
    /// the statement drops it, or makes or drops it in a body, which may
    /// not run, or makes it only where no principal of the name stands.
    left: Option<ir::privilege_plan::CreatedPrincipal>,
}

impl PrincipalEvent {
    /// What `stmt`, at the script's top level where `top_level`, makes of
    /// the names of the principals it creates or drops: a user, a role or
    /// an application role, of the database; a login or a server role, of
    /// the server.
    fn of(stmt: &ast::AstStmt, sql: &str, top_level: bool) -> Vec<Self> {
        use ast::types::PrincipalKind as Kind;
        use ir::privilege_plan::CreatedPrincipal as Created;
        let principal = |kind: Kind, server_scope: bool| match kind {
            Kind::User => Some(Created::User),
            Kind::Role if server_scope => Some(Created::ServerRole),
            Kind::Role => Some(Created::Role),
            Kind::ApplicationRole => Some(Created::ApplicationRole),
            Kind::Login => Some(Created::Login),
            Kind::Group | Kind::DatabaseRole => None,
        };
        let (names, made, left): (Vec<lexer::token::Span>, Created, Option<Created>) =
            if let ast::AstStmt::CreatePrincipal(create) = stmt {
                let Some(created) = principal(create.principal_kind, create.server_scope) else {
                    return Vec::new();
                };
                let left = (top_level && !create.if_not_exists).then_some(created);
                (vec![create.name_span], created, left)
            } else if let ast::AstStmt::DropPrincipal(drop) = stmt {
                let Some(dropped) = principal(drop.principal_kind, drop.server_scope) else {
                    return Vec::new();
                };
                (drop.names.clone(), dropped, None)
            } else {
                return Vec::new();
            };
        names
            .into_iter()
            .filter_map(|name| {
                Some(Self {
                    namespace: made.namespace(),
                    name: principal_key(sql, name)?,
                    from: stmt.span().end,
                    left,
                })
            })
            .collect()
    }
}

/// The principals the scripts of a run create, each known to every script
/// of it whatever their order: by namespace and name, the principal each
/// top-level `CREATE` of a script that creates it in any case makes, `None`
/// where the scripts make principals of the name of more than one kind.
#[derive(Debug, Clone, Default)]
pub struct RunPrincipals {
    known: std::sync::Arc<
        std::collections::BTreeMap<
            (ir::privilege_plan::PrincipalNamespace, IdentKey),
            Option<ir::privilege_plan::CreatedPrincipal>,
        >,
    >,
}

impl RunPrincipals {
    /// Adds the principals `script`, parsed from `sql`, creates at its top
    /// level, its names compared as the dialect in force compares a
    /// principal's.
    pub fn add_script(&mut self, script: &ast::AstScript, sql: &str) {
        let known = std::sync::Arc::make_mut(&mut self.known);
        for stmt in &script.stmts {
            for event in PrincipalEvent::of(stmt, sql, true) {
                let Some(made) = event.left else {
                    continue;
                };
                known
                    .entry((event.namespace, event.name))
                    .and_modify(|held| {
                        if *held != Some(made) {
                            *held = None;
                        }
                    })
                    .or_insert(Some(made));
            }
        }
    }

    /// The principal the run's scripts make of `name` in `namespace`.
    fn principal(
        &self,
        namespace: ir::privilege_plan::PrincipalNamespace,
        name: &IdentKey,
    ) -> Option<ir::privilege_plan::CreatedPrincipal> {
        *self.known.get(&(namespace, name.clone()))?
    }
}

/// The principal named at `span` of `sql`, its last part as the dialect
/// compares a principal's name.
fn principal_key(sql: &str, span: lexer::token::Span) -> Option<IdentKey> {
    let written = ir::utils::slice_span(sql, span)?.trim();
    let last = ir::lower_ddl::split_qualified(written).pop()?;
    Some(IdentKey::new_as(&last, dialect::NameKind::Principal))
}

/// The network rule `target` names, each part as written, normalized.
fn network_rule_identity(
    target: &ir::NetworkRuleTarget,
) -> Option<facts::reasoning::TableIdentity> {
    let parts = ir::lower_ddl::split_qualified(&target.name);
    let (name, qualifiers) = parts.split_last()?;
    let mut qualifiers = qualifiers.iter().rev().map(String::as_str);
    let schema = qualifiers.next();
    let database = qualifiers.next();
    Some(facts::reasoning::TableIdentity::from_components(
        database, schema, name,
    ))
}

/// A table variable a script declares ([`ScriptContextFold::declared_tables_at`]).
#[derive(Debug, Clone)]
struct DeclaredTable {
    /// The batch it lives in.
    batch: usize,
    /// Where its declaration starts.
    at: u32,
    name: IdentKey,
    /// Its columns' names, in order.
    columns: Vec<String>,
}

/// A statement a script prepares (`PREPARE name …`), and the values each
/// `EXECUTE name` after it, before the name is prepared again, binds.
#[derive(Debug, Clone)]
struct PreparedStatement {
    name: IdentKey,
    /// The text prepared: the statement PostgreSQL's `PREPARE … AS` holds,
    /// or the expression MySQL's `PREPARE … FROM` runs.
    text: lexer::token::Span,
    /// The values each execution binds, in order, by where each is written.
    executions: Vec<Vec<(Option<IdentKey>, lexer::token::Span)>>,
}

impl PreparedStatement {
    /// Record what `stmt`, a statement of `sql`, prepares or binds.
    fn read(stmt: &ast::AstStmt, sql: &str, prepared: &mut Vec<PreparedStatement>) {
        if let ast::AstStmt::PgPrepare(prepare) = stmt {
            let Some(name) = variable_key(&prepare.name, sql) else {
                return;
            };
            let text = match prepare.from_expr.as_deref() {
                Some(from) => from.span(),
                None => prepare.body.span(),
            };
            prepared.push(PreparedStatement {
                name,
                text,
                executions: Vec::new(),
            });
        } else if let ast::AstStmt::PgExecute(execute) = stmt {
            let Some(name) = variable_key(&execute.name, sql) else {
                return;
            };
            if let Some(statement) = prepared.iter_mut().rev().find(|p| p.name == name) {
                statement.executions.push(bound_values(stmt, sql));
            }
        }
    }

    /// Where each value an execution binds to the placeholder written at
    /// `reference` in the text this statement prepares is written, `sql`
    /// read under `dialect` ([`BindKey`]); `None` where `reference` is no
    /// placeholder of that text.
    fn bound_at(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        reference: lexer::token::Span,
    ) -> Option<Vec<lexer::token::Span>> {
        if !(self.text.start <= reference.start && reference.end <= self.text.end) {
            return None;
        }
        let text = sql.get(self.text.start as usize..self.text.end as usize)?;
        let tokens = crate::ir::normalize::tokenize_in_force(text, dialect).tokens;
        let at = lexer::token::Span {
            start: reference.start - self.text.start,
            end: reference.end - self.text.start,
        };
        let bind = BindKey::at(text, &tokens, at)?;
        Some(
            self.executions
                .iter()
                .filter_map(|values| bind.bound(values))
                .collect(),
        )
    }
}

/// The last statement of a script as its analysis lowered it to read it as
/// a query ([`Engine::analyze_script_reading_last`]): for a caller that
/// reads more of the statement than the report states.
pub struct LastStatement<'a> {
    pub plan: &'a ir::RelPlan,
    pub bindings: &'a ir::BindingTable,
    /// The catalog context the lowering built.
    pub catalog: &'a ir::IndexedCatalogContext,
    /// The function catalog in force at the statement.
    pub functions: &'a ir::FunctionCatalog,
    /// What the analysis derived of `plan`.
    pub derived: &'a ir::derived_facts::DerivedFacts,
    /// The table each scan of `plan` reads, by the scan's node.
    pub tables: &'a ir::expression_fact::ScanIndex,
}

/// What reads a script's last statement as its analysis lowers it.
type ReadsLast<'a> = dyn FnMut(LastStatement<'_>) + 'a;

/// A script's last statement and what reads it ([`LastStatement`]).
struct ReadLast<'a> {
    stmt: &'a ast::AstStmt,
    read: std::cell::Cell<Option<&'a mut ReadsLast<'a>>>,
}

/// Hands a statement of a script, as the analysis lowered it, to what
/// reads the script's last statement, where it is that statement.
trait ReadsLastStatement {
    fn offer(&self, stmt: &ast::AstStmt, lowered: LastStatement<'_>);
}

impl ReadsLastStatement for ReadLast<'_> {
    fn offer(&self, stmt: &ast::AstStmt, lowered: LastStatement<'_>) {
        if !std::ptr::eq(self.stmt, stmt) {
            return;
        }
        if let Some(read) = self.read.take() {
            read(lowered);
            self.read.set(Some(read));
        }
    }
}

/// What the scripts run so far leave for the script run next
/// ([`Engine::analyze_script_carrying`]): each table their statements
/// outside a routine's body create, rename, alter or drop, as the catalog
/// they were analysed with is read beside them, none a temporary table, a
/// session's own, holds; and the tables and columns they left removed
/// ([`facts::reasoning::EarlierRemovals`]). Beside them, the principals
/// every script of the run creates, whatever their order
/// ([`RunPrincipals`]).
#[derive(Debug, Clone, Default)]
pub struct CarriedRelations {
    relations: catalog::ScriptRelations,
    principals: RunPrincipals,
}

impl CarriedRelations {
    /// What a run whose scripts create `principals` carries before its
    /// first script.
    pub fn knowing(principals: RunPrincipals) -> Self {
        Self {
            relations: catalog::ScriptRelations::default(),
            principals,
        }
    }

    /// Whether no script run so far left a relation it changed.
    pub fn is_empty(&self) -> bool {
        self.relations.is_empty()
    }
}

/// A statement as the query evaluator lowers it.
type LoweredQuery = (
    ir::RelPlan,
    ir::IndexedCatalogContext,
    ir::BindingTable,
    ir::statement_facts::StatementFacts,
    Option<ir::policy_facts::PolicyStatementFacts>,
);

/// A script's relations as [`script_relations`] reads them, and the
/// statements it lowered to read them, each lowered as the query evaluator
/// lowers it, which the evaluator takes in place of lowering it again.
#[derive(Default)]
pub(crate) struct ReadRelations {
    pub(crate) relations: catalog::ScriptRelations,
    /// By the statement's span.
    lowered: std::cell::RefCell<std::collections::BTreeMap<(u32, u32), LoweredQuery>>,
}

impl ReadRelations {
    /// The statement at `span` as reading the relations lowered it, once.
    fn take_lowered(&self, span: lexer::token::Span) -> Option<LoweredQuery> {
        self.lowered.borrow_mut().remove(&(span.start, span.end))
    }
}

/// The relations `script`'s statements create, rename, alter and drop
/// ([`catalog::ScriptRelations`]), each from the end of its statement; one
/// in a routine's body to the end of the routine only. Without a catalog
/// what is known of a relation's columns is what its statements say, and
/// a lowering asks only which names the script's statements change
/// ([`catalog::RelationsAt::names`]). `placeholders` are the placeholder
/// spans `sql`, written in `dialect`, was parsed with. The relations the
/// scripts run before left, taken from `carried`, hold from the start; a
/// statement is lowered over `models` as the analysis lowers it. What the
/// SQL text a statement runs whole writes is read as `runs` says; with the
/// reading of the script's run texts where that is made here.
#[allow(clippy::too_many_arguments)] // the script as read, and what it is read against
fn script_relations(
    script: &ast::AstScript,
    sql: &str,
    placeholders: &[lexer::token::Span],
    holes: template::TemplateHoles<'_>,
    fold: &ScriptContextFold,
    functions: &ir::ScriptFunctions,
    dialect: &dyn dialect::Dialect,
    catalog: Option<&catalog::CatalogIndex>,
    reasoning: &dyn facts::reasoning::Reasoning,
    models: Option<&ir::model_catalog::ModelCatalog>,
    carried: Option<&mut catalog::ScriptRelations>,
    session_sql: &[template::artifacts::SessionSql],
    runs: RunTexts<'_>,
) -> (ReadRelations, Option<DynamicBodies>) {
    let mut read = ReadRelations::default();
    if let Some(carried) = carried {
        read.relations = std::mem::take(carried);
    }
    let meaning = dialect.syntax_meaning();
    read.relations =
        std::mem::take(&mut read.relations).placing_temporary_tables(meaning.temporary_tables);
    let mut reading = RelationReading {
        sql,
        placeholders,
        holes,
        fold,
        functions,
        dialect,
        meaning,
        catalog,
        models,
        reasoning,
        relations: &mut read.relations,
        lowered: &read.lowered,
        shared_sql: std::cell::OnceCell::new(),
        firing: Vec::new(),
        runs,
        met: Vec::new(),
    };
    reading.define_routines(&script.stmts, u32::MAX);
    reading.note_session_sql(session_sql);
    walk_statement_runs(
        &script.stmts,
        sql,
        &mut |stmt, run, reached| match reached {
            Reached::Statement => {
                reading.record(stmt, run);
                if let Some(insert) = run.inserted_by {
                    reading.record_insert_exec(insert, stmt, run);
                }
            }
            // What a statement holding bodies evaluates itself (a condition)
            // runs where it is written.
            Reached::Holder => reading.record_holder(stmt, run),
        },
    );
    // Each run met is decided where it runs, from the reading's parse of
    // its text: what a run writes holds at every statement of the script.
    let bodies = match runs {
        RunTexts::Read {
            dialect,
            withheld,
            analysed,
        } => {
            let met = std::mem::take(&mut reading.met);
            Some(DynamicBodies::read(
                sql,
                fold,
                dialect,
                withheld,
                analysed,
                Some((&mut reading, &met)),
            ))
        }
        RunTexts::Recorded(_) | RunTexts::Parsed => None,
    };
    (read, bodies)
}

/// What a statement assigns of the row a trigger is given (`NEW`)
/// ([`statement_assigns`]).
enum Assigns {
    /// It assigns variables and changes no relation: an assignment (`x :=
    /// v`), MySQL `SET x = v`.
    Only(catalog::RowAssigned),
    /// It may assign variables beside what else it does.
    Beside(catalog::RowAssigned),
}

/// What of the row a trigger is given a target names.
enum RowTarget {
    /// `NEW` itself: every column.
    Row,
    /// `NEW.col`, an element of it, `"NEW".col`.
    Column(IdentKey),
}

/// What of the row a trigger is given the target written at `span` names,
/// `sql` the script's text; `None` for any other target.
fn row_target(span: lexer::token::Span, sql: &str) -> Option<RowTarget> {
    let written = sql.get(span.start as usize..span.end as usize)?;
    let is_new = |part: &str| {
        IdentKey::new_as(part, ir::normalize::NameKind::Column)
            .as_str()
            .eq_ignore_ascii_case("new")
    };
    let parts = ir::lower_ddl::split_qualified(written.trim_start_matches(':'));
    match parts.as_slice() {
        [record] if is_new(record) => Some(RowTarget::Row),
        [record, column] if is_new(record) => Some(RowTarget::Column(IdentKey::new_as(
            column,
            ir::normalize::NameKind::Column,
        ))),
        [] | [_] | [_, _] | [_, _, _, ..] => None,
    }
}

/// What `stmt` assigns of the row a trigger is given: each column of
/// `NEW` a target names (`NEW.col`, an element of it, `"NEW".col`), and
/// the row where a target is `NEW` itself; `sql` the script's text. The
/// statements that assign are an assignment, MySQL's and the other
/// dialects' `SET`, Snowflake's `LET`, `SELECT … INTO`, `FETCH … INTO`,
/// `EXECUTE … INTO` and `GET DIAGNOSTICS`, and a `CALL` passing a column
/// of the row to a parameter `passes_back` says the routine called may
/// assign, by its position or the name written.
fn statement_assigns(
    stmt: &ast::AstStmt,
    sql: &str,
    passes_back: &dyn Fn(usize, Option<lexer::token::Span>) -> bool,
) -> Assigns {
    let mut row = catalog::RowAssigned::default();
    let mut target = |span: lexer::token::Span| match row_target(span, sql) {
        Some(RowTarget::Row) => row.whole = true,
        Some(RowTarget::Column(column)) if !row.columns.contains(&column) => {
            row.columns.push(column)
        }
        Some(RowTarget::Column(_)) | None => {}
    };
    match stmt {
        ast::AstStmt::Assign {
            name_span,
            assign_op_span,
            ..
        } => match assign_op_span {
            Some(_) => {
                target(*name_span);
                Assigns::Only(row)
            }
            None => Assigns::Beside(row),
        },
        ast::AstStmt::MysqlSet(set) => {
            match &set.kind {
                ast::AstMysqlSetKind::Assignments(assignments) => {
                    for assignment in assignments {
                        match &assignment.target {
                            ast::AstMysqlSetTarget::System {
                                scope_span: None,
                                name_span,
                            } => target(*name_span),
                            ast::AstMysqlSetTarget::System {
                                scope_span: Some(_),
                                ..
                            }
                            | ast::AstMysqlSetTarget::UserVar { .. }
                            | ast::AstMysqlSetTarget::SystemAtAt { .. } => {}
                        }
                    }
                }
                ast::AstMysqlSetKind::Names(_)
                | ast::AstMysqlSetKind::CharacterSet(_)
                | ast::AstMysqlSetKind::Password(_)
                | ast::AstMysqlSetKind::Role(_)
                | ast::AstMysqlSetKind::DefaultRole(_)
                | ast::AstMysqlSetKind::Transaction(_) => {}
            }
            Assigns::Only(row)
        }
        ast::AstStmt::Select(select) => {
            match select.into_target.as_deref() {
                Some(ast::AstSelectIntoTarget::ScriptingVars { vars, .. }) => {
                    for var in vars {
                        target(*var);
                    }
                }
                Some(
                    ast::AstSelectIntoTarget::NewTable(_) | ast::AstSelectIntoTarget::OutFile(_),
                )
                | None => {}
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::FetchCursor { into_targets, .. } => {
            for into in into_targets {
                target(into.span);
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::ExecuteImmediate { into_vars, .. } => {
            for into in into_vars {
                target(*into);
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::GetDiagnostics { targets, .. } => {
            for into in targets {
                target(*into);
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::SetVariable { variable_names, .. } => {
            for name in variable_names {
                target(name.span);
            }
            Assigns::Beside(row)
        }
        ast::AstStmt::Let { name, .. } => {
            target(name.span);
            Assigns::Beside(row)
        }
        // A routine called assigns an argument passed to an `OUT` or
        // `INOUT` parameter; an argument list not read, none.
        ast::AstStmt::Call { args, .. } => {
            for (position, arg) in args.as_deref().unwrap_or_default().iter().enumerate() {
                if let ast::AstExpr::Ident { column_ref, .. } = &arg.value {
                    let span = lexer::token::Span {
                        start: column_ref
                            .qualifier
                            .as_ref()
                            .map_or(column_ref.name.span.start, |record| record.span.start),
                        end: column_ref.name.span.end,
                    };
                    if row_target(span, sql).is_some()
                        && passes_back(position, arg.name.as_ref().map(|name| name.span))
                    {
                        target(span);
                    }
                }
            }
            Assigns::Beside(row)
        }
        // Assign no variable.
        ast::AstStmt::SetSelect(_)
        | ast::AstStmt::ValuesQuery(_)
        | ast::AstStmt::PipeQuery(_)
        | ast::AstStmt::OpaqueContent { .. }
        | ast::AstStmt::GoBatchSeparator { .. }
        | ast::AstStmt::SqlcmdCommand { .. }
        | ast::AstStmt::Reconfigure { .. }
        | ast::AstStmt::MssqlServerCommand { .. }
        | ast::AstStmt::MssqlExec(_)
        | ast::AstStmt::MssqlExecuteAs(_)
        | ast::AstStmt::MssqlRevert { .. }
        | ast::AstStmt::MssqlAuditDdl(_)
        | ast::AstStmt::MssqlEventDdl(_)
        | ast::AstStmt::MssqlSecurityObjectDdl(_)
        | ast::AstStmt::MssqlTryCatch(_)
        | ast::AstStmt::MssqlIf(_)
        | ast::AstStmt::MssqlWhile(_)
        | ast::AstStmt::MssqlPrint(_)
        | ast::AstStmt::MssqlThrow(_)
        | ast::AstStmt::MssqlRaiserror(_)
        | ast::AstStmt::MssqlSetOption(_)
        | ast::AstStmt::MysqlUnlockTables(_)
        | ast::AstStmt::MssqlWaitfor(_)
        | ast::AstStmt::MssqlGoto(_)
        | ast::AstStmt::MssqlLabel(_)
        | ast::AstStmt::CreateMssqlTrigger(_)
        | ast::AstStmt::DropMssqlTrigger(_)
        | ast::AstStmt::MssqlTriggerState(_)
        | ast::AstStmt::Savepoint(_)
        | ast::AstStmt::MssqlBulkInsert(_)
        | ast::AstStmt::MssqlCreateExternalModel(_)
        | ast::AstStmt::MssqlCreateExternalDataSource(_)
        | ast::AstStmt::MssqlAlterExternalDataSource(_)
        | ast::AstStmt::CreateForeignServer(_)
        | ast::AstStmt::AlterForeignServer(_)
        | ast::AstStmt::MssqlAlterServerConfiguration(_)
        | ast::AstStmt::CreateUserMapping(_)
        | ast::AstStmt::AlterUserMapping(_)
        | ast::AstStmt::DropUserMapping(_)
        | ast::AstStmt::CreateForeignTable(_)
        | ast::AstStmt::ImportForeignSchema(_)
        | ast::AstStmt::MssqlAlterExternalModel(_)
        | ast::AstStmt::MssqlDropExternalModel(_)
        | ast::AstStmt::MssqlCreateVectorIndex(_)
        | ast::AstStmt::ClauseFragment { .. }
        | ast::AstStmt::CreateTable(_)
        | ast::AstStmt::CreateView(_)
        | ast::AstStmt::CreateDynamicTable(_)
        | ast::AstStmt::CreateTask(_)
        | ast::AstStmt::CreateStage(_)
        | ast::AstStmt::CreateRowAccessPolicy(_)
        | ast::AstStmt::CreateMaskingPolicy(_)
        | ast::AstStmt::CreateNetworkPolicy(_)
        | ast::AstStmt::CreateSessionPolicy(_)
        | ast::AstStmt::CreateAuthenticationPolicy(_)
        | ast::AstStmt::CreateApiIntegration(_)
        | ast::AstStmt::CreateNotificationIntegration(_)
        | ast::AstStmt::CreatePasswordPolicy(_)
        | ast::AstStmt::CreateAggregationPolicy(_)
        | ast::AstStmt::CreateProjectionPolicy(_)
        | ast::AstStmt::CreateStorageIntegration(_)
        | ast::AstStmt::AlterRowAccessPolicy(_)
        | ast::AstStmt::AlterMaskingPolicy(_)
        | ast::AstStmt::AlterNetworkPolicy(_)
        | ast::AstStmt::AlterSessionPolicy(_)
        | ast::AstStmt::AlterSession(_)
        | ast::AstStmt::AlterAuthenticationPolicy(_)
        | ast::AstStmt::AlterUser(_)
        | ast::AstStmt::AlterAccount(_)
        | ast::AstStmt::AlterApiIntegration(_)
        | ast::AstStmt::AlterNotificationIntegration(_)
        | ast::AstStmt::CreateShare(_)
        | ast::AstStmt::AlterShare(_)
        | ast::AstStmt::CreateDatashare(_)
        | ast::AstStmt::AlterDatashare(_)
        | ast::AstStmt::CreateSecurityIntegration(_)
        | ast::AstStmt::AlterSecurityIntegration(_)
        | ast::AstStmt::CreateCatalogIntegration(_)
        | ast::AstStmt::AlterCatalogIntegration(_)
        | ast::AstStmt::CreateMcpServer(_)
        | ast::AstStmt::CreateExternalMcpServer(_)
        | ast::AstStmt::AlterReplicationGroup(_)
        | ast::AstStmt::AlterFailoverGroup(_)
        | ast::AstStmt::AlterPasswordPolicy(_)
        | ast::AstStmt::AlterAggregationPolicy(_)
        | ast::AstStmt::AlterProjectionPolicy(_)
        | ast::AstStmt::AlterStorageIntegration(_)
        | ast::AstStmt::AlterTable(_)
        | ast::AstStmt::AlterView(_)
        | ast::AstStmt::AlterMaterializedView(_)
        | ast::AstStmt::AlterDynamicTable(_)
        | ast::AstStmt::AlterFunction(_)
        | ast::AstStmt::AlterProcedure(_)
        | ast::AstStmt::AlterStage(_)
        | ast::AstStmt::AlterTask(_)
        | ast::AstStmt::Show(_)
        | ast::AstStmt::Describe(_)
        | ast::AstStmt::Use(_)
        | ast::AstStmt::Truncate(_)
        | ast::AstStmt::Drop(_)
        | ast::AstStmt::DropRowAccessPolicy(_)
        | ast::AstStmt::DropAllRowAccessPolicies(_)
        | ast::AstStmt::DropMaskingPolicy(_)
        | ast::AstStmt::DropNetworkPolicy(_)
        | ast::AstStmt::DropSessionPolicy(_)
        | ast::AstStmt::DropAuthenticationPolicy(_)
        | ast::AstStmt::DropApiIntegration(_)
        | ast::AstStmt::DropNotificationIntegration(_)
        | ast::AstStmt::DropPasswordPolicy(_)
        | ast::AstStmt::DropAggregationPolicy(_)
        | ast::AstStmt::DropProjectionPolicy(_)
        | ast::AstStmt::DropStorageIntegration(_)
        | ast::AstStmt::DropTask(_)
        | ast::AstStmt::CreateWarehouse(_)
        | ast::AstStmt::AlterWarehouse(_)
        | ast::AstStmt::DropWarehouse(_)
        | ast::AstStmt::CreatePipe(_)
        | ast::AstStmt::AlterPipe(_)
        | ast::AstStmt::DropPipe(_)
        | ast::AstStmt::CreateTag(_)
        | ast::AstStmt::AlterTag(_)
        | ast::AstStmt::UndropTag(_)
        | ast::AstStmt::CreateFileFormat(_)
        | ast::AstStmt::AlterFileFormat(_)
        | ast::AstStmt::CreateSecret(_)
        | ast::AstStmt::AlterSecret(_)
        | ast::AstStmt::CreateNetworkRule(_)
        | ast::AstStmt::AlterNetworkRule(_)
        | ast::AstStmt::CreateResourceMonitor(_)
        | ast::AstStmt::AlterResourceMonitor(_)
        | ast::AstStmt::CreateComputePool(_)
        | ast::AstStmt::AlterComputePool(_)
        | ast::AstStmt::CreateGitRepository(_)
        | ast::AstStmt::AlterGitRepository(_)
        | ast::AstStmt::CreateImageRepository(_)
        | ast::AstStmt::AlterImageRepository(_)
        | ast::AstStmt::CreateStreamlit(_)
        | ast::AstStmt::AlterStreamlit(_)
        | ast::AstStmt::CreateService(_)
        | ast::AstStmt::AlterService(_)
        | ast::AstStmt::CreateNotebook(_)
        | ast::AstStmt::CreateSnapshot(_)
        | ast::AstStmt::AlterSnapshot(_)
        | ast::AstStmt::CreateContact(_)
        | ast::AstStmt::AlterContact(_)
        | ast::AstStmt::AlterNotebook(_)
        | ast::AstStmt::CreateSemanticView(_)
        | ast::AstStmt::AlterSemanticView(_)
        | ast::AstStmt::CreateCortexSearchService(_)
        | ast::AstStmt::AlterCortexSearchService(_)
        | ast::AstStmt::CreateApplication(_)
        | ast::AstStmt::AlterApplication(_)
        | ast::AstStmt::CreateApplicationPackage(_)
        | ast::AstStmt::AlterApplicationPackage(_)
        | ast::AstStmt::CreateListing(_)
        | ast::AstStmt::AlterListing(_)
        | ast::AstStmt::CreateManagedAccount(_)
        | ast::AstStmt::CreateAccount(_)
        | ast::AstStmt::StageFileCommand(_)
        | ast::AstStmt::CreateAlert(_)
        | ast::AstStmt::AlterAlert(_)
        | ast::AstStmt::CreateJoinPolicy(_)
        | ast::AstStmt::AlterJoinPolicy(_)
        | ast::AstStmt::DropJoinPolicy(_)
        | ast::AstStmt::CreateDataMetricFunction(_)
        | ast::AstStmt::CreateReplicationFailoverGroup(_)
        | ast::AstStmt::CreateExternalAccessIntegration(_)
        | ast::AstStmt::AlterExternalAccessIntegration(_)
        | ast::AstStmt::DropExternalAccessIntegration(_)
        | ast::AstStmt::CreateStream(_)
        | ast::AstStmt::AlterStream(_)
        | ast::AstStmt::DropStream(_)
        | ast::AstStmt::CreateDatabase(_)
        | ast::AstStmt::AlterDatabase(_)
        | ast::AstStmt::DropDatabase(_)
        | ast::AstStmt::UndropDatabase(_)
        | ast::AstStmt::CreateSchema(_)
        | ast::AstStmt::AlterSchema(_)
        | ast::AstStmt::DropSchema(_)
        | ast::AstStmt::UndropSchema(_)
        | ast::AstStmt::UndropTable(_)
        | ast::AstStmt::UndropType(_)
        | ast::AstStmt::Insert(_)
        | ast::AstStmt::ReplaceInto(_)
        | ast::AstStmt::MultiInsert(_)
        | ast::AstStmt::Update(_)
        | ast::AstStmt::Delete(_)
        | ast::AstStmt::Merge(_)
        | ast::AstStmt::Explain(_)
        | ast::AstStmt::PsqlGexec(_)
        | ast::AstStmt::MysqlDo(_)
        | ast::AstStmt::ExecuteTask(_)
        | ast::AstStmt::MysqlCreateLoadableFunction(_)
        | ast::AstStmt::MysqlAdmin(_)
        | ast::AstStmt::CreateIndex(_)
        | ast::AstStmt::CreateSynonym(_)
        | ast::AstStmt::CommentOn(_)
        | ast::AstStmt::DoBlock(_)
        | ast::AstStmt::Perform(_)
        | ast::AstStmt::Vacuum(_)
        | ast::AstStmt::AnalyzeStmt(_)
        | ast::AstStmt::CreateType(_)
        | ast::AstStmt::AlterType(_)
        | ast::AstStmt::CreateExtension(_)
        | ast::AstStmt::CreateSequence(_)
        | ast::AstStmt::AlterSequence(_)
        | ast::AstStmt::CreatePgTrigger(_)
        | ast::AstStmt::AlterPgTrigger(_)
        | ast::AstStmt::DropPgTrigger(_)
        | ast::AstStmt::CreateDomain(_)
        | ast::AstStmt::AlterDomain(_)
        | ast::AstStmt::DropDomain(_)
        | ast::AstStmt::CreatePgPolicy(_)
        | ast::AstStmt::AlterPgPolicy(_)
        | ast::AstStmt::DropPgPolicy(_)
        | ast::AstStmt::AlterIndex(_)
        | ast::AstStmt::Reindex(_)
        | ast::AstStmt::PgPrepare(_)
        | ast::AstStmt::PgExecute(_)
        | ast::AstStmt::PgDeallocate(_)
        | ast::AstStmt::PgCopy(_)
        | ast::AstStmt::Refresh(_)
        | ast::AstStmt::PgListen(_)
        | ast::AstStmt::PgNotify(_)
        | ast::AstStmt::PgUnlisten(_)
        | ast::AstStmt::PgLockTable(_)
        | ast::AstStmt::PgCreateRule(_)
        | ast::AstStmt::MssqlCreateRule(_)
        | ast::AstStmt::PgCreateAggregate(_)
        | ast::AstStmt::PgCreateOperator(_)
        | ast::AstStmt::PgAlterSystem(_)
        | ast::AstStmt::PgAlterTablespace(_)
        | ast::AstStmt::PgDropOwned(_)
        | ast::AstStmt::PgReassignOwned(_)
        | ast::AstStmt::PgDiscard(_)
        | ast::AstStmt::PgCluster(_)
        | ast::AstStmt::PgPublication(_)
        | ast::AstStmt::PgSubscription(_)
        | ast::AstStmt::CreatePrincipal(_)
        | ast::AstStmt::AlterPrincipal(_)
        | ast::AstStmt::DropPrincipal(_)
        | ast::AstStmt::PgDropExtension(_)
        | ast::AstStmt::PgAlterRule(_)
        | ast::AstStmt::PgDropRule(_)
        | ast::AstStmt::PgAlterTableTriggerState(_)
        | ast::AstStmt::PgSet(_)
        | ast::AstStmt::PgDropSequence(_)
        | ast::AstStmt::PgDropType(_)
        | ast::AstStmt::PgDropIndex(_)
        | ast::AstStmt::PgCreateTablespace(_)
        | ast::AstStmt::PgDropTablespace(_)
        | ast::AstStmt::DbxCommand(_)
        | ast::AstStmt::BqExportData(_)
        | ast::AstStmt::BqLoadData(_)
        | ast::AstStmt::MysqlLoadData(_)
        | ast::AstStmt::MysqlRenameTable(_)
        | ast::AstStmt::CreateEvent(_)
        | ast::AstStmt::AlterEvent(_)
        | ast::AstStmt::CreateMysqlTrigger(_)
        | ast::AstStmt::BqAssert(_)
        | ast::AstStmt::BqCreateSnapshotTable(_)
        | ast::AstStmt::BqDropSnapshotTable(_)
        | ast::AstStmt::BqCreateSearchIndex(_)
        | ast::AstStmt::BqDropSearchIndex(_)
        | ast::AstStmt::BqCreateVectorIndex(_)
        | ast::AstStmt::BqDropVectorIndex(_)
        | ast::AstStmt::BqAlterVectorIndex(_)
        | ast::AstStmt::BqCreateModel(_)
        | ast::AstStmt::BqAlterModel(_)
        | ast::AstStmt::BqExportModel(_)
        | ast::AstStmt::BqDropModel(_)
        | ast::AstStmt::Optimize(_)
        | ast::AstStmt::DescribeHistory(_)
        | ast::AstStmt::Restore(_)
        | ast::AstStmt::MssqlBackup(_)
        | ast::AstStmt::MssqlRestore(_)
        | ast::AstStmt::MssqlDbcc(_)
        | ast::AstStmt::MssqlKeyManagement(_)
        | ast::AstStmt::MssqlSecurityPolicy(_)
        | ast::AstStmt::MssqlKeyBackup(_)
        | ast::AstStmt::MssqlAssembly(_)
        | ast::AstStmt::MssqlAddSignature(_)
        | ast::AstStmt::MssqlSetuser(_)
        | ast::AstStmt::MssqlAlterServiceMasterKey(_)
        | ast::AstStmt::PgAlterDefaultPrivileges(_)
        | ast::AstStmt::CacheTable(_)
        | ast::AstStmt::UncacheTable(_)
        | ast::AstStmt::RepairTable(_)
        | ast::AstStmt::CreateCatalog(_)
        | ast::AstStmt::AlterCatalog(_)
        | ast::AstStmt::DropCatalog(_)
        | ast::AstStmt::CreateVolume(_)
        | ast::AstStmt::AlterVolume(_)
        | ast::AstStmt::DropVolume(_)
        | ast::AstStmt::CreateExternalLocation(_)
        | ast::AstStmt::AlterExternalLocation(_)
        | ast::AstStmt::DropExternalLocation(_)
        | ast::AstStmt::CreateStorageCredential(_)
        | ast::AstStmt::AlterStorageCredential(_)
        | ast::AstStmt::DropStorageCredential(_)
        | ast::AstStmt::CreateConnection(_)
        | ast::AstStmt::AlterConnection(_)
        | ast::AstStmt::DropConnection(_)
        | ast::AstStmt::CreateFlow(_)
        | ast::AstStmt::CreateExternalTable(_)
        | ast::AstStmt::CreateExternalSchema(_)
        | ast::AstStmt::PipeChain { .. }
        | ast::AstStmt::Block(_)
        | ast::AstStmt::If(_)
        | ast::AstStmt::CaseStmt(_)
        | ast::AstStmt::Declare { .. }
        | ast::AstStmt::DeclareTable { .. }
        | ast::AstStmt::DeclareCursor { .. }
        | ast::AstStmt::LetCursor { .. }
        | ast::AstStmt::Return { .. }
        | ast::AstStmt::Raise { .. }
        | ast::AstStmt::Signal { .. }
        | ast::AstStmt::Resignal { .. }
        | ast::AstStmt::DeclareCondition { .. }
        | ast::AstStmt::DeclareHandler(_)
        | ast::AstStmt::For(_)
        | ast::AstStmt::ForEach(_)
        | ast::AstStmt::While(_)
        | ast::AstStmt::Repeat(_)
        | ast::AstStmt::Loop(_)
        | ast::AstStmt::Await { .. }
        | ast::AstStmt::Cancel { .. }
        | ast::AstStmt::Break { .. }
        | ast::AstStmt::Continue { .. }
        | ast::AstStmt::Null { .. }
        | ast::AstStmt::OpenCursor { .. }
        | ast::AstStmt::CloseCursor { .. }
        | ast::AstStmt::CreateProcedure(_)
        | ast::AstStmt::CreateFunction(_)
        | ast::AstStmt::CreateTableFunction(_)
        | ast::AstStmt::ExecuteImmediateFrom(_)
        | ast::AstStmt::CreateExternalFunction(_)
        | ast::AstStmt::BeginTransaction { .. }
        | ast::AstStmt::Commit { .. }
        | ast::AstStmt::Rollback { .. }
        | ast::AstStmt::CopyIntoTable { .. }
        | ast::AstStmt::CopyIntoLocation { .. }
        | ast::AstStmt::Unload { .. }
        | ast::AstStmt::RedshiftCopy { .. }
        | ast::AstStmt::JinjaPlaceholder { .. }
        | ast::AstStmt::JinjaConditionalStmt(_)
        | ast::AstStmt::Grant(_)
        | ast::AstStmt::Revoke(_)
        | ast::AstStmt::Deny(_)
        | ast::AstStmt::AlterAuthorization(_)
        | ast::AstStmt::Error { .. } => Assigns::Beside(row),
    }
}

/// What a statement sets to run at a write into a table, or changes of
/// what is set ([`RelationReading::write_hooks`]).
enum WriteHook {
    /// A write into `table` (any table where `None`) runs what
    /// `definition` says; `name` names a trigger or a rule, which replaces
    /// one of its name on its table where `replaces`.
    Defines {
        name: Option<IdentKey>,
        table: Option<crate::context::node_metadata::TableRef>,
        definition: catalog::TriggerDefinition,
        replaces: bool,
    },
    /// A trigger or a rule in force is changed.
    Changes(catalog::TriggerOp),
}

/// What [`script_relations`] reads the statements with.
struct RelationReading<'a> {
    sql: &'a str,
    placeholders: &'a [lexer::token::Span],
    /// Those of `placeholders` that are the stand-in of a macro call the
    /// render could not resolve.
    holes: template::TemplateHoles<'a>,
    fold: &'a ScriptContextFold,
    functions: &'a ir::ScriptFunctions,
    dialect: &'a dyn dialect::Dialect,
    meaning: dialect::SyntaxMeaning,
    catalog: Option<&'a catalog::CatalogIndex>,
    models: Option<&'a ir::model_catalog::ModelCatalog>,
    reasoning: &'a dyn facts::reasoning::Reasoning,
    relations: &'a mut catalog::ScriptRelations,
    /// The statements lowered to read them ([`ReadRelations`]).
    lowered: &'a std::cell::RefCell<std::collections::BTreeMap<(u32, u32), LoweredQuery>>,
    /// `sql`, shared by the queries of the relations its statements make.
    shared_sql: std::cell::OnceCell<std::sync::Arc<str>>,
    /// The triggers running, outermost first, each with what set it
    /// running ([`Self::fire_triggers`]).
    firing: Vec<(usize, catalog::Hook)>,
    /// Where what the SQL text a statement runs whole writes is taken from.
    runs: RunTexts<'a>,
    /// The runs met, where `runs` says they are read with the script.
    met: Vec<MetRun>,
}

/// A statement running SQL text written whole as one literal, as a
/// relation reading met it: the literal, where the statement starts, and
/// the session it runs under ([`RelationReading::note_run_names`]).
struct MetRun {
    literal: lexer::token::Span,
    at: u32,
    session: ir::SessionContext,
}

/// How [`script_relations`] reads the names the SQL text a statement runs
/// whole gives.
#[derive(Clone, Copy)]
enum RunTexts<'r> {
    /// With the script, as [`DynamicBodies::read`] reads it under
    /// `dialect`, its texts kept for analysis where `analysed`, once the
    /// statements are read: each run is met ([`MetRun`]) and decided from
    /// that reading's parse of its text ([`RelationReading::decide_read`]).
    Read {
        dialect: &'r dialect::DialectRef,
        /// The texts every report of the script withholds.
        withheld: &'r template::WithheldTexts,
        analysed: bool,
    },
    /// Read with the text that runs this script, which recorded the names
    /// each gives ([`DynamicBodies::run_names`]).
    Recorded(&'r DynamicBodies),
    /// Read by no reading: each text parsed where it is met.
    Parsed,
}

/// A write, as the triggers it runs see it ([`RelationReading::fire_triggers`]).
#[derive(Clone, Copy)]
struct Triggering<'r> {
    /// The events it raises.
    events: catalog::WriteEvents,
    /// The rows it writes; `None` where it only removes rows.
    rows: Option<&'r catalog::WrittenRows>,
    /// It writes the table alone, none of its children (`ONLY`).
    only: bool,
    /// The columns its update assigns.
    updated: &'r catalog::UpdatedColumns,
    /// Its rows are those a child's triggers assigned, written into the
    /// parents whose write ran them: they run only each parent's own
    /// child hook, on up to its parents.
    returns: bool,
}

/// How a hook runs at a write ([`RelationReading::fire_triggers`]).
#[derive(Clone, Copy)]
enum HookRun {
    /// Where the write runs it.
    Now,
    /// A child's hook run by its parent's: after the child's triggers,
    /// carrying back to the parent what they assign of each row.
    Returns,
    /// Not run.
    Skipped,
}

impl HookRun {
    /// How `hook` runs at a write: one of rows returning from a child
    /// where `returns`, the write of the hook `by` where one is.
    fn of(returns: bool, by: Option<catalog::Hook>, hook: catalog::Hook) -> HookRun {
        match (returns, by, hook) {
            (true, _, catalog::Hook::Child | catalog::Hook::Partition) => HookRun::Now,
            (true, _, catalog::Hook::Trigger | catalog::Hook::Rule | catalog::Hook::Parent) => {
                HookRun::Skipped
            }
            (
                false,
                Some(catalog::Hook::Child | catalog::Hook::Partition),
                catalog::Hook::Parent,
            ) => HookRun::Skipped,
            (
                false,
                Some(catalog::Hook::Parent),
                catalog::Hook::Child | catalog::Hook::Partition,
            ) => HookRun::Returns,
            (
                false,
                None | Some(catalog::Hook::Trigger | catalog::Hook::Rule),
                catalog::Hook::Trigger
                | catalog::Hook::Rule
                | catalog::Hook::Child
                | catalog::Hook::Partition
                | catalog::Hook::Parent,
            )
            | (
                false,
                Some(catalog::Hook::Child | catalog::Hook::Partition | catalog::Hook::Parent),
                catalog::Hook::Trigger | catalog::Hook::Rule,
            )
            | (
                false,
                Some(catalog::Hook::Child | catalog::Hook::Partition),
                catalog::Hook::Child | catalog::Hook::Partition,
            )
            | (false, Some(catalog::Hook::Parent), catalog::Hook::Parent) => HookRun::Now,
        }
    }
}

/// Where a statement [`for_each_statement_run`] hands over runs.
#[derive(Debug, Clone, Copy)]
pub struct StatementRun<'a> {
    /// The 0-indexed position, among the script's top-level statements,
    /// of the statement or of the one holding it.
    pub holder: u32,
    /// The end of the routine whose body holds it: `u32::MAX` for a
    /// statement that runs where it is written, outside any routine's,
    /// trigger's, event's or task's body (a DO block's body runs where it
    /// is written).
    pub until: u32,
    /// The bodies holding it, outermost first, that may not run, or may run
    /// again, where they are written (a branch, an `ELSE`, a loop, a
    /// handler).
    pub unsettled: &'a [UnsettledRange],
    /// The `INSERT` whose rows its result gives (T-SQL `INSERT … EXEC`).
    pub inserted_by: Option<&'a ast::AstStmt>,
}

/// A body that may not run, or may run again, where it is written
/// ([`StatementRun::unsettled`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsettledRange {
    /// From its first statement's start to its last's end.
    pub range: std::ops::Range<u32>,
    /// The statement holding it.
    pub owner: lexer::token::Span,
    /// Where the statement holding it runs exactly one of its bodies (the
    /// branches of an `IF` or a `CASE` and its `ELSE`, written or not):
    /// how many it has.
    pub alternatives: Option<usize>,
    /// The table it runs only where that table is absent
    /// ([`absence_guard`]): a statement in it that makes the table makes
    /// it on every path.
    pub absent: Option<facts::reasoning::TableIdentity>,
}

/// Hands `visit` each statement of `stmts`, and of the bodies they hold at
/// every depth, that holds no body, in source order, with where it runs
/// ([`StatementRun`]), `sql` the script's text. A body nested deeper than
/// the analyzer's walk allows is not read.
pub fn for_each_statement_run<'s>(
    stmts: &'s [ast::AstStmt],
    sql: &str,
    visit: &mut dyn FnMut(&'s ast::AstStmt, StatementRun<'_>),
) {
    walk_statement_runs(stmts, sql, &mut |stmt, run, reached| match reached {
        Reached::Statement => visit(stmt, run),
        Reached::Holder => {}
    });
}

/// What [`walk_statement_runs`] hands over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reached {
    /// A statement that holds no body.
    Statement,
    /// A statement that holds bodies, before them: what it evaluates
    /// itself (a condition, an operand) runs where it is written.
    Holder,
}

/// [`for_each_statement_run`], handing `visit` each statement holding
/// bodies too, before its bodies, where it runs.
fn walk_statement_runs<'s>(
    stmts: &'s [ast::AstStmt],
    sql: &str,
    visit: &mut dyn FnMut(&'s ast::AstStmt, StatementRun<'_>, Reached),
) {
    let mut unsettled = Vec::new();
    for (holder, stmt) in stmts.iter().enumerate() {
        let holder = u32::try_from(holder).unwrap_or(u32::MAX);
        visit_statement_run(stmt, sql, holder, u32::MAX, &mut unsettled, None, visit);
    }
}

/// [`walk_statement_runs`] of `stmt`, held by the top-level statement
/// `holder`, `until` the end of the routine whose body holds it, inside
/// the `unsettled` bodies, its result the rows of `inserted_by`.
fn visit_statement_run<'s>(
    stmt: &'s ast::AstStmt,
    sql: &str,
    holder: u32,
    until: u32,
    unsettled: &mut Vec<UnsettledRange>,
    inserted_by: Option<&'s ast::AstStmt>,
    visit: &mut dyn FnMut(&'s ast::AstStmt, StatementRun<'_>, Reached),
) {
    let bodies = stmt.bodies();
    let run = StatementRun {
        holder,
        until,
        unsettled,
        inserted_by,
    };
    if bodies.is_empty() {
        visit(stmt, run, Reached::Statement);
        return;
    }
    visit(stmt, run, Reached::Holder);
    let Some(_frame) = ir::lower::enter_nested() else {
        return;
    };
    // A conditional with an `ELSE` body, written or not, runs exactly one.
    let alternative =
        |role: ast::BodyRole| matches!(role, ast::BodyRole::Branch | ast::BodyRole::Else);
    let alternatives = (bodies.iter().all(|body| alternative(body.role))
        && bodies
            .iter()
            .any(|body| matches!(body.role, ast::BodyRole::Else)))
    .then_some(bodies.len());
    let absent = absence_guard(stmt, sql);
    for body in &bodies {
        // A routine's body runs when the routine is called; a DO block
        // runs where it is written.
        let until = if is_routine_body(body.role) && !matches!(stmt, ast::AstStmt::DoBlock(_)) {
            until.min(stmt.span().end)
        } else {
            until
        };
        let range = match (body.stmts.first(), body.stmts.last()) {
            (Some(first), Some(last)) => Some(first.span().start..last.span().end),
            (None, _) | (_, None) => None,
        };
        let held = match (unsettled_body(body.role), range) {
            (Some(false), Some(range)) => {
                unsettled.push(UnsettledRange {
                    range,
                    owner: stmt.span(),
                    alternatives,
                    absent: absent
                        .clone()
                        .filter(|_| matches!(body.role, ast::BodyRole::Branch)),
                });
                true
            }
            (Some(_) | None, _) => false,
        };
        let inserted_by = match body.role {
            ast::BodyRole::InsertExec => Some(stmt),
            ast::BodyRole::Query
            | ast::BodyRole::Routine
            | ast::BodyRole::Declarations
            | ast::BodyRole::Block
            | ast::BodyRole::Pipe
            | ast::BodyRole::Branch
            | ast::BodyRole::Else
            | ast::BodyRole::Loop
            | ast::BodyRole::LoopQuery
            | ast::BodyRole::Catch
            | ast::BodyRole::ExceptionHandler
            | ast::BodyRole::HandlerAction => None,
        };
        for inner in body.stmts {
            visit_statement_run(inner, sql, holder, until, unsettled, inserted_by, visit);
        }
        if held {
            unsettled.pop();
        }
    }
}

impl<'a> RelationReading<'a> {
    /// Record each routine `stmts`, and the bodies they hold at every
    /// depth, define, `until` the end of the routine whose body holds them
    /// ([`StatementRun::until`]): its name, and whether its body was read.
    fn define_routines(&mut self, stmts: &[ast::AstStmt], until: u32) {
        for stmt in stmts {
            // What a statement changes of the triggers in force is read
            // where it runs ([`Self::change_triggers`]).
            let session = self.fold.session_context_at(stmt.span().start);
            let _values = self.fold.enter_statement(stmt.span().start);
            for hook in self.write_hooks(stmt) {
                match hook {
                    WriteHook::Defines {
                        name,
                        table,
                        definition,
                        replaces: _,
                    } => self.relations.define_trigger(
                        name,
                        table.as_ref(),
                        &session,
                        stmt.span(),
                        until,
                        definition,
                    ),
                    WriteHook::Changes(_) => {}
                }
            }
            let bodies = stmt.bodies();
            let runs_where_written = matches!(stmt, ast::AstStmt::DoBlock(_));
            let routine: Vec<&ast::StatementBody<'_>> = bodies
                .iter()
                .filter(|body| is_routine_body(body.role))
                .collect();
            if !routine.is_empty() && !runs_where_written {
                if let Some(name) = self.routine_name(stmt) {
                    let read = routine.iter().any(|body| !body.stmts.is_empty());
                    let (signature, replaces) = routine_signature(stmt, self.sql, self.dialect);
                    self.relations.define_routine(
                        name,
                        signature,
                        routine_params(stmt, self.sql),
                        replaces,
                        stmt.span(),
                        until,
                        read,
                    );
                }
            }
            for body in &bodies {
                let inner = if is_routine_body(body.role) && !runs_where_written {
                    until.min(stmt.span().end)
                } else {
                    until
                };
                self.define_routines(body.stmts, inner);
            }
        }
    }

    /// What `stmt` sets to run at a write into a table, or changes of what
    /// is set: a trigger or a rule, which runs its body or its function; a
    /// table that is a child or a partition of others, a write into which
    /// writes rows into them, and the parent an update of which updates the
    /// child's rows; a trigger or a rule dropped, renamed, enabled or
    /// disabled. A table not read is any table, and a function not read
    /// runs what is not read.
    fn write_hooks(&self, stmt: &ast::AstStmt) -> Vec<WriteHook> {
        use catalog::WriteEvents;
        let table = |span| {
            ir::lower_ddl::target_from(span, self.sql).map(|target| ddl_target_table(&target))
        };
        let name = |span: lexer::token::Span| {
            let written = self.sql.get(span.start as usize..span.end as usize)?;
            ir::lower::routine_name(written).pop()
        };
        let body = || catalog::TriggerRuns::Body {
            end: stmt.span().end,
        };
        let defines = |name, table, hook, runs, events, sets_row, replaces| {
            vec![WriteHook::Defines {
                name,
                table,
                definition: catalog::TriggerDefinition {
                    hook,
                    runs,
                    events,
                    update_of: Vec::new(),
                    sets_row,
                },
                replaces,
            }]
        };
        // Rows written into a child are rows of each parent. An update or a
        // truncate of a parent changes the child's rows too; every row a
        // partitioned table is written goes into its partitions.
        let parents_of = |child: Option<crate::context::node_metadata::TableRef>,
                          parents: &[lexer::token::Span],
                          partition: bool,
                          at: u32| {
            let session = self.fold.session_context_at(at);
            let change = |target, change| catalog::RoutineChange {
                target,
                session: session.clone(),
                change,
                updated: catalog::UpdatedColumns::Unknown,
            };
            let read: Vec<crate::context::node_metadata::TableRef> =
                parents.iter().filter_map(|parent| table(*parent)).collect();
            // A parent not read is a write not read.
            let runs = (read.len() == parents.len()).then(|| {
                catalog::BodyChanges::of(
                    read.iter()
                        .map(|parent| {
                            change(
                                parent.clone(),
                                catalog::RoutineChangeKind::Rows(WriteEvents::ANY),
                            )
                        })
                        .collect(),
                )
            });
            let (child_hook, rows) = if partition {
                (
                    catalog::Hook::Partition,
                    WriteEvents::INSERT.union(WriteEvents::UPDATE),
                )
            } else {
                (catalog::Hook::Child, WriteEvents::UPDATE)
            };
            let mut hooks = defines(
                None,
                child.clone(),
                child_hook,
                catalog::TriggerRuns::Changes(runs),
                WriteEvents::ANY,
                false,
                false,
            );
            if let Some(child) = child {
                for parent in read {
                    let writes = vec![
                        change(child.clone(), catalog::RoutineChangeKind::Rows(rows)),
                        change(
                            child.clone(),
                            catalog::RoutineChangeKind::Removes(WriteEvents::TRUNCATE),
                        ),
                    ];
                    hooks.extend(defines(
                        None,
                        Some(parent),
                        catalog::Hook::Parent,
                        catalog::TriggerRuns::Changes(Some(catalog::BodyChanges::of(writes))),
                        rows.union(WriteEvents::TRUNCATE),
                        false,
                        false,
                    ));
                }
            }
            hooks
        };
        let drops = |name: Option<IdentKey>, table| {
            name.map(|name| WriteHook::Changes(catalog::TriggerOp::Drop { name, table }))
                .into_iter()
                .collect()
        };
        match stmt {
            ast::AstStmt::CreatePgTrigger(trigger) => {
                let runs = match table(trigger.function_name) {
                    Some(function) => catalog::TriggerRuns::Calls(routine_identity(&function)),
                    None => catalog::TriggerRuns::Changes(None),
                };
                let events = trigger
                    .events
                    .iter()
                    .fold(WriteEvents::NONE, |events, event| {
                        events.union(match event.kind {
                            ast::PgTriggerEventKind::Insert => WriteEvents::INSERT,
                            ast::PgTriggerEventKind::Update { .. } => WriteEvents::UPDATE,
                            ast::PgTriggerEventKind::Delete => WriteEvents::DELETE,
                            ast::PgTriggerEventKind::Truncate => WriteEvents::TRUNCATE,
                        })
                    });
                let sets_row = match (trigger.timing, trigger.for_each) {
                    (ast::PgTriggerTiming::Before, Some(ast::PgForEachMode::Row)) => true,
                    (
                        ast::PgTriggerTiming::Before
                        | ast::PgTriggerTiming::After
                        | ast::PgTriggerTiming::InsteadOf,
                        Some(ast::PgForEachMode::Row | ast::PgForEachMode::Statement) | None,
                    ) => false,
                };
                // `UPDATE OF a, b`: an update runs it where it assigns one.
                let update_of = trigger
                    .events
                    .iter()
                    .flat_map(|event| match &event.kind {
                        ast::PgTriggerEventKind::Update { columns } => columns.as_slice(),
                        ast::PgTriggerEventKind::Insert
                        | ast::PgTriggerEventKind::Delete
                        | ast::PgTriggerEventKind::Truncate => &[],
                    })
                    .filter_map(|span| ir::utils::slice_span(self.sql, *span))
                    .map(|column| IdentKey::new_as(column, ir::normalize::NameKind::Column))
                    .collect();
                vec![WriteHook::Defines {
                    name: name(trigger.trigger_name),
                    table: table(trigger.table_name),
                    definition: catalog::TriggerDefinition {
                        hook: catalog::Hook::Trigger,
                        runs,
                        events,
                        update_of,
                        sets_row,
                    },
                    replaces: trigger
                        .or_clause
                        .is_some_and(|clause| clause.word == ast::AstOrWord::Replace),
                }]
            }
            // A MySQL trigger of a name in use is not made.
            ast::AstStmt::CreateMysqlTrigger(trigger) => defines(
                name(trigger.name_span),
                table(trigger.target_table_span),
                catalog::Hook::Trigger,
                body(),
                match trigger.event {
                    ast::TriggerEvent::Insert => WriteEvents::INSERT,
                    ast::TriggerEvent::Update => WriteEvents::UPDATE,
                    ast::TriggerEvent::Delete => WriteEvents::DELETE,
                },
                match trigger.timing {
                    ast::TriggerTiming::Before => true,
                    ast::TriggerTiming::After => false,
                },
                false,
            ),
            ast::AstStmt::CreateMssqlTrigger(trigger) => defines(
                name(trigger.name_span),
                table(trigger.target_span),
                catalog::Hook::Trigger,
                body(),
                trigger
                    .events
                    .iter()
                    .fold(WriteEvents::NONE, |events, event| {
                        events.union(match event {
                            ast::MssqlTriggerEvent::Insert => WriteEvents::INSERT,
                            ast::MssqlTriggerEvent::Update => WriteEvents::UPDATE,
                            ast::MssqlTriggerEvent::Delete => WriteEvents::DELETE,
                            ast::MssqlTriggerEvent::Named => WriteEvents::NONE,
                        })
                    }),
                false,
                match trigger.verb {
                    ast::AstDefinitionVerb::Create => false,
                    ast::AstDefinitionVerb::Alter | ast::AstDefinitionVerb::CreateOrAlter => true,
                },
            ),
            ast::AstStmt::PgCreateRule(rule) => defines(
                name(rule.rule_name),
                table(rule.table_name),
                catalog::Hook::Rule,
                body(),
                WriteEvents::ANY,
                false,
                rule.or_clause
                    .is_some_and(|clause| clause.word == ast::AstOrWord::Replace),
            ),
            ast::AstStmt::CreateTable(create) => {
                let mut hooks = Vec::new();
                for (parents, partition) in [
                    (create.partition_of.as_slice(), true),
                    (create.inherits.as_slice(), false),
                ] {
                    let parents: Vec<lexer::token::Span> =
                        parents.iter().map(|parent| parent.span).collect();
                    if !parents.is_empty() {
                        hooks.extend(parents_of(
                            table(create.name.span),
                            &parents,
                            partition,
                            create.span.start,
                        ));
                    }
                }
                hooks
            }
            // `[NO] INHERIT parent`, `ATTACH` / `DETACH PARTITION child`:
            // the child's rows become, or stop being, rows of the parent.
            ast::AstStmt::AlterTable(alter) => {
                let child = table(alter.name.span);
                let mut hooks = Vec::new();
                for action in &alter.actions {
                    let (kind, parent) = match &action.kind {
                        // `ATTACH PARTITION p`: `p`'s rows become rows of
                        // the altered table, here the parent; `DETACH`
                        // ends that.
                        ast::AstAlterTableActionKind::AttachPartition { partition, .. } => {
                            hooks.extend(parents_of(
                                table(partition.span),
                                &[alter.name.span],
                                true,
                                alter.span.start,
                            ));
                            continue;
                        }
                        ast::AstAlterTableActionKind::DetachPartition { partition, .. } => {
                            if let (Some(child), Some(parent)) =
                                (table(partition.span), child.clone())
                            {
                                hooks.push(WriteHook::Changes(catalog::TriggerOp::Uninherit {
                                    child,
                                    parent,
                                }));
                            }
                            continue;
                        }
                        ast::AstAlterTableActionKind::NamedAction {
                            kind,
                            name_span: Some(parent),
                            ..
                        } => (kind, *parent),
                        ast::AstAlterTableActionKind::NamedAction {
                            name_span: None, ..
                        }
                        | ast::AstAlterTableActionKind::RenameTo { .. }
                        | ast::AstAlterTableActionKind::RenameColumn { .. }
                        | ast::AstAlterTableActionKind::ChangeColumn { .. }
                        | ast::AstAlterTableActionKind::SwapWith { .. }
                        | ast::AstAlterTableActionKind::AddColumn { .. }
                        | ast::AstAlterTableActionKind::DropColumn { .. }
                        | ast::AstAlterTableActionKind::AlterColumn { .. }
                        | ast::AstAlterTableActionKind::AlterColumnList { .. }
                        | ast::AstAlterTableActionKind::AddConstraint { .. }
                        | ast::AstAlterTableActionKind::DropConstraint { .. }
                        | ast::AstAlterTableActionKind::ClusterBy { .. }
                        | ast::AstAlterTableActionKind::DropClusteringKey { .. }
                        | ast::AstAlterTableActionKind::SuspendRecluster { .. }
                        | ast::AstAlterTableActionKind::ResumeRecluster { .. }
                        | ast::AstAlterTableActionKind::Set { .. }
                        | ast::AstAlterTableActionKind::Unset { .. }
                        | ast::AstAlterTableActionKind::AddRowAccessPolicy(_)
                        | ast::AstAlterTableActionKind::DropRowAccessPolicy { .. }
                        | ast::AstAlterTableActionKind::DropAllRowAccessPolicies { .. }
                        | ast::AstAlterTableActionKind::SetRowFilter { .. }
                        | ast::AstAlterTableActionKind::DropRowFilter { .. }
                        | ast::AstAlterTableActionKind::SetAggregationPolicy { .. }
                        | ast::AstAlterTableActionKind::UnsetAggregationPolicy { .. }
                        | ast::AstAlterTableActionKind::SetJoinPolicy { .. }
                        | ast::AstAlterTableActionKind::UnsetJoinPolicy { .. }
                        | ast::AstAlterTableActionKind::SetColumnMaskingPolicy { .. }
                        | ast::AstAlterTableActionKind::UnsetColumnMaskingPolicy { .. }
                        | ast::AstAlterTableActionKind::SetColumnMask { .. }
                        | ast::AstAlterTableActionKind::AddColumnMasked { .. }
                        | ast::AstAlterTableActionKind::DropColumnMask { .. }
                        | ast::AstAlterTableActionKind::SetColumnProjectionPolicy { .. }
                        | ast::AstAlterTableActionKind::UnsetColumnProjectionPolicy { .. }
                        | ast::AstAlterTableActionKind::SetTag { .. }
                        | ast::AstAlterTableActionKind::UnsetTag { .. }
                        | ast::AstAlterTableActionKind::SetColumnTag { .. }
                        | ast::AstAlterTableActionKind::UnsetColumnTag { .. }
                        | ast::AstAlterTableActionKind::AddSearchOptimization { .. }
                        | ast::AstAlterTableActionKind::DropSearchOptimization { .. }
                        | ast::AstAlterTableActionKind::SetDataMetricSchedule { .. }
                        | ast::AstAlterTableActionKind::UnsetDataMetricSchedule { .. }
                        | ast::AstAlterTableActionKind::AddDataMetricFunction { .. }
                        | ast::AstAlterTableActionKind::DropDataMetricFunction { .. }
                        | ast::AstAlterTableActionKind::AddStorageLifecyclePolicy { .. }
                        | ast::AstAlterTableActionKind::DropStorageLifecyclePolicy { .. }
                        | ast::AstAlterTableActionKind::SetOptions { .. }
                        | ast::AstAlterTableActionKind::SetDefaultCollate { .. }
                        | ast::AstAlterTableActionKind::DropPrimaryKey { .. }
                        | ast::AstAlterTableActionKind::AlterColumnSetOptions { .. }
                        | ast::AstAlterTableActionKind::AlterColumnDropNotNull { .. }
                        | ast::AstAlterTableActionKind::AlterColumnSetDataType { .. }
                        | ast::AstAlterTableActionKind::AlterColumnSetDefault { .. }
                        | ast::AstAlterTableActionKind::AlterColumnDropDefault { .. }
                        | ast::AstAlterTableActionKind::SetTblProperties { .. }
                        | ast::AstAlterTableActionKind::UnsetTblProperties { .. }
                        | ast::AstAlterTableActionKind::RowLevelSecurity { .. }
                        | ast::AstAlterTableActionKind::OwnerTo { .. }
                        | ast::AstAlterTableActionKind::SetSchema { .. }
                        | ast::AstAlterTableActionKind::SwitchTo { .. }
                        | ast::AstAlterTableActionKind::GovernanceSpan { .. }
                        | ast::AstAlterTableActionKind::Unknown { .. } => continue,
                    };
                    match kind {
                        ast::AstNamedTableAction::Inherit => {
                            hooks.extend(parents_of(
                                child.clone(),
                                &[parent],
                                false,
                                alter.span.start,
                            ));
                        }
                        ast::AstNamedTableAction::NoInherit => {
                            if let (Some(child), Some(parent)) = (child.clone(), table(parent)) {
                                hooks.push(WriteHook::Changes(catalog::TriggerOp::Uninherit {
                                    child,
                                    parent,
                                }));
                            }
                        }
                        ast::AstNamedTableAction::DropConstraint
                        | ast::AstNamedTableAction::DropIndex
                        | ast::AstNamedTableAction::DropForeignKey
                        | ast::AstNamedTableAction::DropCheck
                        | ast::AstNamedTableAction::DropPartition
                        | ast::AstNamedTableAction::DropPeriod
                        | ast::AstNamedTableAction::AddPrimaryKey
                        | ast::AstNamedTableAction::AddUnique
                        | ast::AstNamedTableAction::AddCheck
                        | ast::AstNamedTableAction::AddIndex
                        | ast::AstNamedTableAction::AddPartition
                        | ast::AstNamedTableAction::AddPeriod
                        | ast::AstNamedTableAction::AddDefault
                        | ast::AstNamedTableAction::CheckConstraint
                        | ast::AstNamedTableAction::NocheckConstraint
                        | ast::AstNamedTableAction::EnableTrigger
                        | ast::AstNamedTableAction::DisableTrigger
                        | ast::AstNamedTableAction::ChangeTracking
                        | ast::AstNamedTableAction::FiletableNamespace
                        | ast::AstNamedTableAction::Rebuild
                        | ast::AstNamedTableAction::RenameIndex
                        | ast::AstNamedTableAction::RenameConstraint
                        | ast::AstNamedTableAction::AlterIndex
                        | ast::AstNamedTableAction::AlterConstraint
                        | ast::AstNamedTableAction::ValidateConstraint
                        | ast::AstNamedTableAction::TableOption
                        | ast::AstNamedTableAction::ReplicaIdentity
                        | ast::AstNamedTableAction::Distribution
                        | ast::AstNamedTableAction::PartitionMaintenance
                        | ast::AstNamedTableAction::RuleState
                        | ast::AstNamedTableAction::SearchOptimization
                        | ast::AstNamedTableAction::DropUnique
                        | ast::AstNamedTableAction::ResetOptions
                        | ast::AstNamedTableAction::RowLevelSecurity
                        | ast::AstNamedTableAction::KeysState
                        | ast::AstNamedTableAction::DropFeature
                        | ast::AstNamedTableAction::SetLocation
                        | ast::AstNamedTableAction::ReplaceColumns
                        | ast::AstNamedTableAction::RefreshSchedule
                        | ast::AstNamedTableAction::RefreshFiles
                        | ast::AstNamedTableAction::AddFiles
                        | ast::AstNamedTableAction::RemoveFiles
                        | ast::AstNamedTableAction::PredictiveOptimization
                        | ast::AstNamedTableAction::AppendFrom => {}
                    }
                }
                hooks
            }
            ast::AstStmt::PgAlterTableTriggerState(state) => {
                vec![WriteHook::Changes(catalog::TriggerOp::State {
                    name: match state.target {
                        ast::PgAlterTableTriggerStateTarget::Named(span) => match name(span) {
                            Some(name) => Some(name),
                            None => return Vec::new(),
                        },
                        ast::PgAlterTableTriggerStateTarget::All
                        | ast::PgAlterTableTriggerStateTarget::User => None,
                    },
                    table: table(state.table_name),
                    // A trigger enabled for replication only may run.
                    enabled: match state.action {
                        ast::PgAlterTableTriggerStateAction::Disable => false,
                        ast::PgAlterTableTriggerStateAction::Enable
                        | ast::PgAlterTableTriggerStateAction::EnableAlways
                        | ast::PgAlterTableTriggerStateAction::EnableReplica => true,
                    },
                })]
            }
            ast::AstStmt::MssqlTriggerState(state) => {
                let on = match &state.scope {
                    ast::MssqlTriggerScope::Object(on) => table(on.span),
                    // A database or server trigger runs at no write.
                    ast::MssqlTriggerScope::Database | ast::MssqlTriggerScope::AllServer => {
                        return Vec::new()
                    }
                };
                let enabled = match state.action {
                    ast::MssqlTriggerStateAction::Enable => true,
                    ast::MssqlTriggerStateAction::Disable => false,
                };
                match &state.triggers {
                    ast::MssqlTriggerList::All => {
                        vec![WriteHook::Changes(catalog::TriggerOp::State {
                            name: None,
                            table: on,
                            enabled,
                        })]
                    }
                    ast::MssqlTriggerList::Named(triggers) => triggers
                        .iter()
                        .filter_map(|trigger| name(trigger.span))
                        .map(|name| {
                            WriteHook::Changes(catalog::TriggerOp::State {
                                name: Some(name),
                                table: on.clone(),
                                enabled,
                            })
                        })
                        .collect(),
                }
            }
            ast::AstStmt::AlterPgTrigger(alter) => match &alter.action {
                ast::PgAlterTriggerAction::RenameTo { new_name, .. } => {
                    match (name(alter.trigger_name), name(*new_name)) {
                        (Some(old), Some(to)) => {
                            vec![WriteHook::Changes(catalog::TriggerOp::Rename {
                                name: old,
                                table: table(alter.table_name),
                                to,
                            })]
                        }
                        (None, _) | (_, None) => Vec::new(),
                    }
                }
                ast::PgAlterTriggerAction::DependsOnExtension { .. } => Vec::new(),
            },
            ast::AstStmt::DropPgTrigger(drop) => {
                drops(name(drop.trigger_name), table(drop.table_name))
            }
            ast::AstStmt::PgDropRule(drop) => drops(name(drop.rule_name), table(drop.table_name)),
            ast::AstStmt::DropMssqlTrigger(drop) => drop
                .trigger_names
                .iter()
                .filter_map(|span| name(*span))
                .map(|name| WriteHook::Changes(catalog::TriggerOp::Drop { name, table: None }))
                .collect(),
            // MySQL's `DROP TRIGGER [schema.]name`.
            ast::AstStmt::Drop(drop) => {
                let session = self.fold.session_context_at(drop.span.start);
                let trigger = ir::lower_ddl_stmt(stmt, &self.ddl_inputs(drop.span.start, &session))
                    .is_some_and(|plan| {
                        matches!(plan.object_kind, facts::identity::ObjectKind::Trigger)
                    });
                drops(
                    drop.target_name
                        .as_ref()
                        .filter(|_| trigger)
                        .and_then(|target| name(target.span)),
                    None,
                )
            }
            ast::AstStmt::Select(_)
            | ast::AstStmt::SetSelect(_)
            | ast::AstStmt::ValuesQuery(_)
            | ast::AstStmt::PipeQuery(_)
            | ast::AstStmt::OpaqueContent { .. }
            | ast::AstStmt::GoBatchSeparator { .. }
            | ast::AstStmt::SqlcmdCommand { .. }
            | ast::AstStmt::Reconfigure { .. }
            | ast::AstStmt::MssqlServerCommand { .. }
            | ast::AstStmt::MssqlExec(_)
            | ast::AstStmt::MssqlExecuteAs(_)
            | ast::AstStmt::MssqlRevert { .. }
            | ast::AstStmt::MssqlAuditDdl(_)
            | ast::AstStmt::MssqlEventDdl(_)
            | ast::AstStmt::MssqlSecurityObjectDdl(_)
            | ast::AstStmt::MssqlTryCatch(_)
            | ast::AstStmt::MssqlIf(_)
            | ast::AstStmt::MssqlWhile(_)
            | ast::AstStmt::MssqlPrint(_)
            | ast::AstStmt::MssqlThrow(_)
            | ast::AstStmt::MssqlRaiserror(_)
            | ast::AstStmt::MssqlSetOption(_)
            | ast::AstStmt::MysqlSet(_)
            | ast::AstStmt::MysqlUnlockTables(_)
            | ast::AstStmt::MssqlWaitfor(_)
            | ast::AstStmt::MssqlGoto(_)
            | ast::AstStmt::MssqlLabel(_)
            | ast::AstStmt::Savepoint(_)
            | ast::AstStmt::MssqlBulkInsert(_)
            | ast::AstStmt::MssqlCreateExternalModel(_)
            | ast::AstStmt::MssqlCreateExternalDataSource(_)
            | ast::AstStmt::MssqlAlterExternalDataSource(_)
            | ast::AstStmt::CreateForeignServer(_)
            | ast::AstStmt::AlterForeignServer(_)
            | ast::AstStmt::MssqlAlterServerConfiguration(_)
            | ast::AstStmt::CreateUserMapping(_)
            | ast::AstStmt::AlterUserMapping(_)
            | ast::AstStmt::DropUserMapping(_)
            | ast::AstStmt::CreateForeignTable(_)
            | ast::AstStmt::ImportForeignSchema(_)
            | ast::AstStmt::MssqlAlterExternalModel(_)
            | ast::AstStmt::MssqlDropExternalModel(_)
            | ast::AstStmt::MssqlCreateVectorIndex(_)
            | ast::AstStmt::ClauseFragment { .. }
            | ast::AstStmt::CreateView(_)
            | ast::AstStmt::CreateDynamicTable(_)
            | ast::AstStmt::CreateTask(_)
            | ast::AstStmt::CreateStage(_)
            | ast::AstStmt::CreateRowAccessPolicy(_)
            | ast::AstStmt::CreateMaskingPolicy(_)
            | ast::AstStmt::CreateNetworkPolicy(_)
            | ast::AstStmt::CreateSessionPolicy(_)
            | ast::AstStmt::CreateAuthenticationPolicy(_)
            | ast::AstStmt::CreateApiIntegration(_)
            | ast::AstStmt::CreateNotificationIntegration(_)
            | ast::AstStmt::CreatePasswordPolicy(_)
            | ast::AstStmt::CreateAggregationPolicy(_)
            | ast::AstStmt::CreateProjectionPolicy(_)
            | ast::AstStmt::CreateStorageIntegration(_)
            | ast::AstStmt::AlterRowAccessPolicy(_)
            | ast::AstStmt::AlterMaskingPolicy(_)
            | ast::AstStmt::AlterNetworkPolicy(_)
            | ast::AstStmt::AlterSessionPolicy(_)
            | ast::AstStmt::AlterSession(_)
            | ast::AstStmt::AlterAuthenticationPolicy(_)
            | ast::AstStmt::AlterUser(_)
            | ast::AstStmt::AlterAccount(_)
            | ast::AstStmt::AlterApiIntegration(_)
            | ast::AstStmt::AlterNotificationIntegration(_)
            | ast::AstStmt::CreateShare(_)
            | ast::AstStmt::AlterShare(_)
            | ast::AstStmt::CreateDatashare(_)
            | ast::AstStmt::AlterDatashare(_)
            | ast::AstStmt::CreateSecurityIntegration(_)
            | ast::AstStmt::AlterSecurityIntegration(_)
            | ast::AstStmt::CreateCatalogIntegration(_)
            | ast::AstStmt::AlterCatalogIntegration(_)
            | ast::AstStmt::CreateMcpServer(_)
            | ast::AstStmt::CreateExternalMcpServer(_)
            | ast::AstStmt::AlterReplicationGroup(_)
            | ast::AstStmt::AlterFailoverGroup(_)
            | ast::AstStmt::AlterPasswordPolicy(_)
            | ast::AstStmt::AlterAggregationPolicy(_)
            | ast::AstStmt::AlterProjectionPolicy(_)
            | ast::AstStmt::AlterStorageIntegration(_)
            | ast::AstStmt::AlterView(_)
            | ast::AstStmt::AlterMaterializedView(_)
            | ast::AstStmt::AlterDynamicTable(_)
            | ast::AstStmt::AlterFunction(_)
            | ast::AstStmt::AlterProcedure(_)
            | ast::AstStmt::AlterStage(_)
            | ast::AstStmt::AlterTask(_)
            | ast::AstStmt::Show(_)
            | ast::AstStmt::Describe(_)
            | ast::AstStmt::Use(_)
            | ast::AstStmt::Truncate(_)
            | ast::AstStmt::DropRowAccessPolicy(_)
            | ast::AstStmt::DropAllRowAccessPolicies(_)
            | ast::AstStmt::DropMaskingPolicy(_)
            | ast::AstStmt::DropNetworkPolicy(_)
            | ast::AstStmt::DropSessionPolicy(_)
            | ast::AstStmt::DropAuthenticationPolicy(_)
            | ast::AstStmt::DropApiIntegration(_)
            | ast::AstStmt::DropNotificationIntegration(_)
            | ast::AstStmt::DropPasswordPolicy(_)
            | ast::AstStmt::DropAggregationPolicy(_)
            | ast::AstStmt::DropProjectionPolicy(_)
            | ast::AstStmt::DropStorageIntegration(_)
            | ast::AstStmt::DropTask(_)
            | ast::AstStmt::CreateWarehouse(_)
            | ast::AstStmt::AlterWarehouse(_)
            | ast::AstStmt::DropWarehouse(_)
            | ast::AstStmt::CreatePipe(_)
            | ast::AstStmt::AlterPipe(_)
            | ast::AstStmt::DropPipe(_)
            | ast::AstStmt::CreateTag(_)
            | ast::AstStmt::AlterTag(_)
            | ast::AstStmt::UndropTag(_)
            | ast::AstStmt::CreateFileFormat(_)
            | ast::AstStmt::AlterFileFormat(_)
            | ast::AstStmt::CreateSecret(_)
            | ast::AstStmt::AlterSecret(_)
            | ast::AstStmt::CreateNetworkRule(_)
            | ast::AstStmt::AlterNetworkRule(_)
            | ast::AstStmt::CreateResourceMonitor(_)
            | ast::AstStmt::AlterResourceMonitor(_)
            | ast::AstStmt::CreateComputePool(_)
            | ast::AstStmt::AlterComputePool(_)
            | ast::AstStmt::CreateGitRepository(_)
            | ast::AstStmt::AlterGitRepository(_)
            | ast::AstStmt::CreateImageRepository(_)
            | ast::AstStmt::AlterImageRepository(_)
            | ast::AstStmt::CreateStreamlit(_)
            | ast::AstStmt::AlterStreamlit(_)
            | ast::AstStmt::CreateService(_)
            | ast::AstStmt::AlterService(_)
            | ast::AstStmt::CreateNotebook(_)
            | ast::AstStmt::CreateSnapshot(_)
            | ast::AstStmt::AlterSnapshot(_)
            | ast::AstStmt::CreateContact(_)
            | ast::AstStmt::AlterContact(_)
            | ast::AstStmt::AlterNotebook(_)
            | ast::AstStmt::CreateSemanticView(_)
            | ast::AstStmt::AlterSemanticView(_)
            | ast::AstStmt::CreateCortexSearchService(_)
            | ast::AstStmt::AlterCortexSearchService(_)
            | ast::AstStmt::CreateApplication(_)
            | ast::AstStmt::AlterApplication(_)
            | ast::AstStmt::CreateApplicationPackage(_)
            | ast::AstStmt::AlterApplicationPackage(_)
            | ast::AstStmt::CreateListing(_)
            | ast::AstStmt::AlterListing(_)
            | ast::AstStmt::CreateManagedAccount(_)
            | ast::AstStmt::CreateAccount(_)
            | ast::AstStmt::StageFileCommand(_)
            | ast::AstStmt::CreateAlert(_)
            | ast::AstStmt::AlterAlert(_)
            | ast::AstStmt::CreateJoinPolicy(_)
            | ast::AstStmt::AlterJoinPolicy(_)
            | ast::AstStmt::DropJoinPolicy(_)
            | ast::AstStmt::CreateDataMetricFunction(_)
            | ast::AstStmt::CreateReplicationFailoverGroup(_)
            | ast::AstStmt::CreateExternalAccessIntegration(_)
            | ast::AstStmt::AlterExternalAccessIntegration(_)
            | ast::AstStmt::DropExternalAccessIntegration(_)
            | ast::AstStmt::CreateStream(_)
            | ast::AstStmt::AlterStream(_)
            | ast::AstStmt::DropStream(_)
            | ast::AstStmt::CreateDatabase(_)
            | ast::AstStmt::AlterDatabase(_)
            | ast::AstStmt::DropDatabase(_)
            | ast::AstStmt::UndropDatabase(_)
            | ast::AstStmt::CreateSchema(_)
            | ast::AstStmt::AlterSchema(_)
            | ast::AstStmt::DropSchema(_)
            | ast::AstStmt::UndropSchema(_)
            | ast::AstStmt::UndropTable(_)
            | ast::AstStmt::UndropType(_)
            | ast::AstStmt::Insert(_)
            | ast::AstStmt::ReplaceInto(_)
            | ast::AstStmt::MultiInsert(_)
            | ast::AstStmt::Update(_)
            | ast::AstStmt::Delete(_)
            | ast::AstStmt::Merge(_)
            | ast::AstStmt::Explain(_)
            | ast::AstStmt::PsqlGexec(_)
            | ast::AstStmt::MysqlDo(_)
            | ast::AstStmt::ExecuteTask(_)
            | ast::AstStmt::MysqlCreateLoadableFunction(_)
            | ast::AstStmt::MysqlAdmin(_)
            | ast::AstStmt::CreateIndex(_)
            | ast::AstStmt::CreateSynonym(_)
            | ast::AstStmt::CommentOn(_)
            | ast::AstStmt::DoBlock(_)
            | ast::AstStmt::Perform(_)
            | ast::AstStmt::Vacuum(_)
            | ast::AstStmt::AnalyzeStmt(_)
            | ast::AstStmt::CreateType(_)
            | ast::AstStmt::AlterType(_)
            | ast::AstStmt::CreateExtension(_)
            | ast::AstStmt::CreateSequence(_)
            | ast::AstStmt::AlterSequence(_)
            | ast::AstStmt::CreateDomain(_)
            | ast::AstStmt::AlterDomain(_)
            | ast::AstStmt::DropDomain(_)
            | ast::AstStmt::CreatePgPolicy(_)
            | ast::AstStmt::AlterPgPolicy(_)
            | ast::AstStmt::DropPgPolicy(_)
            | ast::AstStmt::AlterIndex(_)
            | ast::AstStmt::Reindex(_)
            | ast::AstStmt::PgPrepare(_)
            | ast::AstStmt::PgExecute(_)
            | ast::AstStmt::PgDeallocate(_)
            | ast::AstStmt::PgCopy(_)
            | ast::AstStmt::Refresh(_)
            | ast::AstStmt::PgListen(_)
            | ast::AstStmt::PgNotify(_)
            | ast::AstStmt::PgUnlisten(_)
            | ast::AstStmt::PgLockTable(_)
            | ast::AstStmt::MssqlCreateRule(_)
            | ast::AstStmt::PgCreateAggregate(_)
            | ast::AstStmt::PgCreateOperator(_)
            | ast::AstStmt::PgAlterSystem(_)
            | ast::AstStmt::PgAlterTablespace(_)
            | ast::AstStmt::PgDropOwned(_)
            | ast::AstStmt::PgReassignOwned(_)
            | ast::AstStmt::PgDiscard(_)
            | ast::AstStmt::PgCluster(_)
            | ast::AstStmt::PgPublication(_)
            | ast::AstStmt::PgSubscription(_)
            | ast::AstStmt::CreatePrincipal(_)
            | ast::AstStmt::AlterPrincipal(_)
            | ast::AstStmt::DropPrincipal(_)
            | ast::AstStmt::PgDropExtension(_)
            | ast::AstStmt::PgAlterRule(_)
            | ast::AstStmt::PgSet(_)
            | ast::AstStmt::PgDropSequence(_)
            | ast::AstStmt::PgDropType(_)
            | ast::AstStmt::PgDropIndex(_)
            | ast::AstStmt::PgCreateTablespace(_)
            | ast::AstStmt::PgDropTablespace(_)
            | ast::AstStmt::DbxCommand(_)
            | ast::AstStmt::BqExportData(_)
            | ast::AstStmt::BqLoadData(_)
            | ast::AstStmt::MysqlLoadData(_)
            | ast::AstStmt::MysqlRenameTable(_)
            | ast::AstStmt::CreateEvent(_)
            | ast::AstStmt::AlterEvent(_)
            | ast::AstStmt::BqAssert(_)
            | ast::AstStmt::BqCreateSnapshotTable(_)
            | ast::AstStmt::BqDropSnapshotTable(_)
            | ast::AstStmt::BqCreateSearchIndex(_)
            | ast::AstStmt::BqDropSearchIndex(_)
            | ast::AstStmt::BqCreateVectorIndex(_)
            | ast::AstStmt::BqDropVectorIndex(_)
            | ast::AstStmt::BqAlterVectorIndex(_)
            | ast::AstStmt::BqCreateModel(_)
            | ast::AstStmt::BqAlterModel(_)
            | ast::AstStmt::BqExportModel(_)
            | ast::AstStmt::BqDropModel(_)
            | ast::AstStmt::Optimize(_)
            | ast::AstStmt::DescribeHistory(_)
            | ast::AstStmt::Restore(_)
            | ast::AstStmt::MssqlBackup(_)
            | ast::AstStmt::MssqlRestore(_)
            | ast::AstStmt::MssqlDbcc(_)
            | ast::AstStmt::MssqlKeyManagement(_)
            | ast::AstStmt::MssqlSecurityPolicy(_)
            | ast::AstStmt::MssqlKeyBackup(_)
            | ast::AstStmt::MssqlAssembly(_)
            | ast::AstStmt::MssqlAddSignature(_)
            | ast::AstStmt::MssqlSetuser(_)
            | ast::AstStmt::MssqlAlterServiceMasterKey(_)
            | ast::AstStmt::PgAlterDefaultPrivileges(_)
            | ast::AstStmt::CacheTable(_)
            | ast::AstStmt::UncacheTable(_)
            | ast::AstStmt::RepairTable(_)
            | ast::AstStmt::CreateCatalog(_)
            | ast::AstStmt::AlterCatalog(_)
            | ast::AstStmt::DropCatalog(_)
            | ast::AstStmt::CreateVolume(_)
            | ast::AstStmt::AlterVolume(_)
            | ast::AstStmt::DropVolume(_)
            | ast::AstStmt::CreateExternalLocation(_)
            | ast::AstStmt::AlterExternalLocation(_)
            | ast::AstStmt::DropExternalLocation(_)
            | ast::AstStmt::CreateStorageCredential(_)
            | ast::AstStmt::AlterStorageCredential(_)
            | ast::AstStmt::DropStorageCredential(_)
            | ast::AstStmt::CreateConnection(_)
            | ast::AstStmt::AlterConnection(_)
            | ast::AstStmt::DropConnection(_)
            | ast::AstStmt::CreateFlow(_)
            | ast::AstStmt::CreateExternalTable(_)
            | ast::AstStmt::CreateExternalSchema(_)
            | ast::AstStmt::SetVariable { .. }
            | ast::AstStmt::PipeChain { .. }
            | ast::AstStmt::Block(_)
            | ast::AstStmt::Assign { .. }
            | ast::AstStmt::If(_)
            | ast::AstStmt::CaseStmt(_)
            | ast::AstStmt::Declare { .. }
            | ast::AstStmt::DeclareTable { .. }
            | ast::AstStmt::DeclareCursor { .. }
            | ast::AstStmt::Let { .. }
            | ast::AstStmt::LetCursor { .. }
            | ast::AstStmt::Return { .. }
            | ast::AstStmt::Raise { .. }
            | ast::AstStmt::Signal { .. }
            | ast::AstStmt::Resignal { .. }
            | ast::AstStmt::GetDiagnostics { .. }
            | ast::AstStmt::DeclareCondition { .. }
            | ast::AstStmt::DeclareHandler(_)
            | ast::AstStmt::For(_)
            | ast::AstStmt::ForEach(_)
            | ast::AstStmt::While(_)
            | ast::AstStmt::Repeat(_)
            | ast::AstStmt::Loop(_)
            | ast::AstStmt::Await { .. }
            | ast::AstStmt::Cancel { .. }
            | ast::AstStmt::Break { .. }
            | ast::AstStmt::Continue { .. }
            | ast::AstStmt::Null { .. }
            | ast::AstStmt::OpenCursor { .. }
            | ast::AstStmt::FetchCursor { .. }
            | ast::AstStmt::CloseCursor { .. }
            | ast::AstStmt::CreateProcedure(_)
            | ast::AstStmt::CreateFunction(_)
            | ast::AstStmt::CreateTableFunction(_)
            | ast::AstStmt::ExecuteImmediate { .. }
            | ast::AstStmt::ExecuteImmediateFrom(_)
            | ast::AstStmt::CreateExternalFunction(_)
            | ast::AstStmt::BeginTransaction { .. }
            | ast::AstStmt::Commit { .. }
            | ast::AstStmt::Rollback { .. }
            | ast::AstStmt::Call { .. }
            | ast::AstStmt::CopyIntoTable { .. }
            | ast::AstStmt::CopyIntoLocation { .. }
            | ast::AstStmt::Unload { .. }
            | ast::AstStmt::RedshiftCopy { .. }
            | ast::AstStmt::JinjaPlaceholder { .. }
            | ast::AstStmt::JinjaConditionalStmt(_)
            | ast::AstStmt::Grant(_)
            | ast::AstStmt::Revoke(_)
            | ast::AstStmt::Deny(_)
            | ast::AstStmt::AlterAuthorization(_)
            | ast::AstStmt::Error { .. } => Vec::new(),
        }
    }

    /// The name of the routine `stmt` defines, each part as written,
    /// normalized.
    fn routine_name(&self, stmt: &ast::AstStmt) -> Option<facts::reasoning::TableIdentity> {
        let session = self.fold.session_context_at(stmt.span().start);
        let _values = self.fold.enter_statement(stmt.span().start);
        let plan = ir::lower_ddl_stmt(stmt, &self.ddl_inputs(stmt.span().start, &session))?;
        plan.target
            .as_ref()
            .map(|target| routine_identity(&ddl_target_table(target)))
    }

    /// What the DDL lowering of a statement starting at `at` reads, under
    /// `session`.
    fn ddl_inputs<'i>(&'i self, at: u32, session: &'i ir::SessionContext) -> ir::IrLowerInputs<'i> {
        self.ddl_inputs_in(self.sql, self.placeholders, at, session)
    }

    /// Where the render wrote text the run cannot see in `sql`: the
    /// script's where `sql` is the script's text, none in any other.
    fn holes_in(&self, sql: &str) -> template::TemplateHoles<'a> {
        if sql == self.sql {
            self.holes
        } else {
            template::TemplateHoles::default()
        }
    }

    /// [`Self::ddl_inputs`] for a statement of the text `sql`, whose
    /// placeholders are at `placeholders`.
    fn ddl_inputs_in<'i>(
        &'i self,
        sql: &'i str,
        placeholders: &'i [lexer::token::Span],
        at: u32,
        session: &'i ir::SessionContext,
    ) -> ir::IrLowerInputs<'i> {
        ir::IrLowerInputs {
            source: sql,
            placeholder_spans: placeholders,
            holes: self.holes_in(sql),
            strict: ir::StrictMode::Permissive,
            func_catalog: self.functions.at(at),
            session,
            meaning: self.meaning,
            catalog: None,
            model_catalog: None,
            reasoning: self.reasoning,
            flatten_body_into: None,
        }
    }

    /// Record `edit` of the relation `target` names by the statement at
    /// `site`; one in a routine's body is a change a call of the routine
    /// makes. A relation that runs its query over a relation changed is
    /// read again.
    fn edit(
        &mut self,
        target: &crate::context::node_metadata::TableRef,
        edit: catalog::RelationEdit<'_>,
        site: catalog::RelationSite<'_>,
    ) {
        if site.until != u32::MAX {
            self.relations.routine_changes(
                site.until,
                target,
                site.session,
                catalog::RoutineChangeKind::Relation,
                &catalog::UpdatedColumns::NONE,
            );
        }
        let changed = self.relations.record(target, edit, site, self.catalog);
        self.read_again(changed, site);
    }

    /// Record what `stmt`, at `site`, changes of the triggers and rules in
    /// force, where it runs: a trigger made under a name in use that
    /// replaces the one of its name; a trigger dropped, renamed, enabled or
    /// disabled; a child no longer a parent's. One in a routine's body is
    /// changed where the routine is called ([`Self::run_changes`]); an
    /// enable there may run, so it is also read where it is written.
    fn change_triggers(&mut self, stmt: &ast::AstStmt, site: catalog::RelationSite<'_>) {
        let at = site.statement.start;
        for hook in self.write_hooks(stmt) {
            let op = match hook {
                WriteHook::Defines {
                    name: Some(name),
                    table,
                    replaces: true,
                    ..
                } if site.until == u32::MAX => catalog::TriggerOp::Replace { name, table },
                // Made where the routine whose body holds it is called.
                WriteHook::Defines {
                    name,
                    table,
                    definition,
                    replaces,
                } if site.until != u32::MAX => catalog::TriggerOp::Create {
                    name,
                    table,
                    definition,
                    replaces,
                },
                WriteHook::Defines { .. } => continue,
                WriteHook::Changes(op) => op,
            };
            let enables = match &op {
                catalog::TriggerOp::State { enabled, .. } => *enabled,
                catalog::TriggerOp::Drop { .. }
                | catalog::TriggerOp::Rename { .. }
                | catalog::TriggerOp::Uninherit { .. }
                | catalog::TriggerOp::Replace { .. }
                | catalog::TriggerOp::Create { .. } => false,
            };
            let change = catalog::TriggerChange {
                op,
                session: site.session.clone(),
            };
            if site.until != u32::MAX {
                self.relations.routine_changes_trigger(site.until, &change);
            }
            if site.until == u32::MAX || enables {
                self.relations.change_trigger(&change, at);
            }
        }
    }

    /// Record the routines `stmt`, at `site`, drops: a `DROP PROCEDURE` or
    /// `DROP FUNCTION` ends each routine of a name it lists, of the
    /// parameter types written where they are. One in a routine's body is
    /// not read: the routines it drops stand.
    fn drop_routines(&mut self, stmt: &ast::AstStmt, site: catalog::RelationSite<'_>) {
        if site.until != u32::MAX {
            return;
        }
        if let ast::AstStmt::Drop(drop) = stmt {
            if drop.targets.is_empty() {
                return;
            }
            let routine = ir::lower_ddl_stmt(stmt, &self.ddl_inputs(drop.span.start, site.session))
                .is_some_and(|plan| {
                    matches!(plan.action, ir::ddl_plan::DdlAction::Drop)
                        && matches!(
                            plan.object_kind,
                            facts::identity::ObjectKind::Procedure
                                | facts::identity::ObjectKind::Function
                        )
                });
            if !routine {
                return;
            }
            for target in &drop.targets {
                let Some(name) = ir::lower_ddl::target_from_name(&target.name, self.sql) else {
                    continue;
                };
                let signature = target
                    .signature
                    .and_then(|_| param_types(&target.params, self.sql, self.dialect));
                self.relations.drop_routine(
                    &routine_identity(&ddl_target_table(&name)),
                    signature.as_deref(),
                    site.statement.start,
                );
            }
        }
    }

    /// Record that the statement at `site` writes rows into `target` as
    /// `rows` says, by a write that raises `events`, its update assigning
    /// `updated`, into the table alone where `only`; one in a routine's
    /// body is a change a call of the routine makes. A relation that runs
    /// its query over a relation written is read again, and each trigger
    /// on a relation written runs.
    fn write(
        &mut self,
        target: &crate::context::node_metadata::TableRef,
        rows: &catalog::WrittenRows,
        events: catalog::WriteEvents,
        updated: &catalog::UpdatedColumns,
        only: bool,
        site: catalog::RelationSite<'_>,
    ) {
        if site.until != u32::MAX {
            self.relations.routine_changes(
                site.until,
                target,
                site.session,
                catalog::RoutineChangeKind::Rows(events),
                updated,
            );
        }
        let written = self
            .relations
            .write(target, rows, self.reasoning, site, self.catalog);
        self.read_again(written.clone(), site);
        let triggering = Triggering {
            events,
            rows: Some(rows),
            only,
            updated,
            returns: false,
        };
        self.fire_triggers(target, &written, triggering, site);
    }

    /// Record that the statement at `site` removes rows from `target`, by
    /// a write that raises `events`, from the table alone where `only`,
    /// writing none: what held of every row holds, and each trigger on it
    /// runs. One in a routine's body is a change a call of the routine
    /// makes.
    fn remove_rows(
        &mut self,
        target: &crate::context::node_metadata::TableRef,
        events: catalog::WriteEvents,
        only: bool,
        site: catalog::RelationSite<'_>,
    ) {
        if site.until != u32::MAX {
            self.relations.routine_changes(
                site.until,
                target,
                site.session,
                catalog::RoutineChangeKind::Removes(events),
                &catalog::UpdatedColumns::NONE,
            );
        }
        let triggering = Triggering {
            events,
            rows: None,
            only,
            updated: &catalog::UpdatedColumns::NONE,
            returns: false,
        };
        self.fire_triggers(target, &[], triggering, site);
    }

    /// Run, at the statement at `site`, each trigger the scripts define on
    /// the table `target` names, or on one of `written`, that the write
    /// `triggering` runs there: what it changes, read as a call, and, of one
    /// run before each row, the columns of the row it is given that it
    /// assigns, written in place into the table it is on. A parent's hook
    /// writes the rows of the write into each child, at the events it runs
    /// at that the write raises, except under `ONLY`; a hook's writes
    /// assign the columns the write's update assigns.
    /// In a routine's body nothing runs: the triggers in force where the
    /// routine is called run there. A trigger already running is not run
    /// again, and rows a child's hook writes into its parent do not go
    /// down to its children. Rows a parent's hook writes into a child do
    /// not come back, but what the child's triggers assign of them does:
    /// it is written into each parent, running none of the parent's own
    /// hooks but the one carrying it on up.
    fn fire_triggers(
        &mut self,
        target: &crate::context::node_metadata::TableRef,
        written: &[catalog::RelationKey],
        triggering: Triggering<'_>,
        site: catalog::RelationSite<'_>,
    ) {
        if !self.reasoning.provides_analysis() || site.until != u32::MAX {
            return;
        }
        let at = site.statement.start;
        let events = triggering.events;
        let updated = triggering.updated;
        // The hook whose write this is, where one is.
        let by = self.firing.last().map(|(_, hook)| *hook);
        // The hooks the write may run, each found by the table it is on.
        let hooks: Vec<catalog::Hook> = catalog::Hook::ALL
            .into_iter()
            .filter(|hook| match HookRun::of(triggering.returns, by, *hook) {
                HookRun::Now | HookRun::Returns => true,
                HookRun::Skipped => false,
            })
            .collect();
        let write = catalog::HookedWrite {
            at,
            events,
            updated,
            hooks: &hooks,
        };
        // Each trigger, with the relation it is on: `None` for `target`.
        let mut triggers: Vec<(catalog::Fired, Option<&catalog::RelationKey>)> = self
            .relations
            .triggers_on(target, site.session, self.catalog, write)
            .into_iter()
            .map(|fired| (fired, None))
            .collect();
        for key in written {
            triggers.extend(
                self.relations
                    .triggers_on_key(key, write)
                    .into_iter()
                    .map(|fired| (fired, Some(key))),
            );
        }
        triggers.sort_by_key(|(fired, _)| fired.index);
        triggers.dedup_by_key(|(fired, _)| fired.index);
        // What a trigger runs is a routine of the dialect: one MySQL lets
        // run no DDL changes no declaration.
        let reach = self.routine_reach();
        // What the triggers run before each row assign of it, by the
        // relation they are on, and the child hooks that carry it back.
        let mut assigned: Vec<(Option<&catalog::RelationKey>, catalog::RowAssigned)> = Vec::new();
        let mut returning: Vec<(catalog::Fired, Option<&catalog::RelationKey>)> = Vec::new();
        for (fired, on) in triggers {
            let trigger = fired.index;
            if self.firing.iter().any(|(running, _)| *running == trigger) {
                continue;
            }
            let run = HookRun::of(triggering.returns, by, fired.hook);
            match run {
                HookRun::Now => {}
                HookRun::Returns => {
                    returning.push((fired, on));
                    continue;
                }
                HookRun::Skipped => continue,
            }
            // Rows returning to a parent go on up through its own child
            // hook.
            if triggering.returns {
                if let Some(rows) = triggering.rows {
                    self.firing.push((trigger, fired.hook));
                    self.return_through(fired.runs, rows, updated, site);
                    self.firing.pop();
                }
                continue;
            }
            // The rows the hook writes: those of the write into a parent,
            // rows not known for what any other runs. A hook's writes
            // assign what the write assigns, a routine's what it assigns.
            let (rows, through) = match fired.hook {
                catalog::Hook::Parent if triggering.only => continue,
                catalog::Hook::Parent => (triggering.rows, Some(updated)),
                catalog::Hook::Child | catalog::Hook::Partition => (None, Some(updated)),
                catalog::Hook::Trigger | catalog::Hook::Rule => (None, None),
            };
            let changes = match fired.runs {
                catalog::TriggerRuns::Body { end } => self.relations.changes_of_body(end),
                catalog::TriggerRuns::Calls(name) => match self.relations.called(&name, at) {
                    catalog::Called::Changes(changes) => Some(changes),
                    catalog::Called::NotDefined | catalog::Called::Unread => None,
                },
                catalog::TriggerRuns::Changes(changes) => changes,
            };
            let changes = match fired.hook {
                catalog::Hook::Parent => changes.map(|changes| changes.raised_by(events)),
                catalog::Hook::Trigger
                | catalog::Hook::Rule
                | catalog::Hook::Child
                | catalog::Hook::Partition => changes,
            };
            if let Some(row) = changes
                .as_ref()
                .filter(|changes| fired.sets_row && !changes.row.is_empty())
                .map(|changes| changes.row.written())
            {
                let changed = match on {
                    Some(key) => self.relations.write_key(key, &row, self.reasoning, site),
                    None => self
                        .relations
                        .write(target, &row, self.reasoning, site, self.catalog),
                };
                self.read_again(changed, site);
                if let Some(changes) = &changes {
                    match assigned.iter_mut().find(|(held, _)| *held == on) {
                        Some((_, held)) => held.join(&changes.row),
                        None => assigned.push((on, changes.row.clone())),
                    }
                }
            }
            self.firing.push((trigger, fired.hook));
            self.run_changes(changes, site, reach, rows, through);
            self.firing.pop();
        }
        for (fired, on) in returning {
            let Some((_, row)) = assigned.iter().find(|(held, _)| *held == on) else {
                continue;
            };
            let rows = row.written();
            self.firing.push((fired.index, fired.hook));
            self.return_through(fired.runs, &rows, updated, site);
            self.firing.pop();
        }
    }

    /// Record that the statement at `site` writes `rows`, what a child's
    /// triggers assigned of its rows, into each parent the child's hook,
    /// which runs `runs`, writes; each parent runs only its own child hook
    /// ([`Triggering::returns`]), the write's update assigning `updated`.
    /// A parent not read is a run not read.
    fn return_through(
        &mut self,
        runs: catalog::TriggerRuns,
        rows: &catalog::WrittenRows,
        updated: &catalog::UpdatedColumns,
        site: catalog::RelationSite<'_>,
    ) {
        let changes = match runs {
            catalog::TriggerRuns::Changes(Some(changes)) => changes,
            catalog::TriggerRuns::Changes(None) => {
                self.unread_reaching(site, catalog::UnreadReach::Rows);
                return;
            }
            // A child's hook runs the rows it writes into its parents.
            catalog::TriggerRuns::Body { .. } | catalog::TriggerRuns::Calls(_) => return,
        };
        for change in &changes.changes {
            let site = catalog::RelationSite {
                session: &change.session,
                ..site
            };
            match change.change {
                catalog::RoutineChangeKind::Rows(events) => {
                    let written = self.relations.write(
                        &change.target,
                        rows,
                        self.reasoning,
                        site,
                        self.catalog,
                    );
                    self.read_again(written.clone(), site);
                    let triggering = Triggering {
                        events,
                        rows: Some(rows),
                        only: false,
                        updated,
                        returns: true,
                    };
                    self.fire_triggers(&change.target, &written, triggering, site);
                }
                // A child's hook writes rows into its parents, nothing else.
                catalog::RoutineChangeKind::Removes(_) | catalog::RoutineChangeKind::Relation => {}
            }
        }
    }

    /// Record that the statement at `site` runs what changes `changes`, a
    /// routine's: each relation it writes, rows written into it as `rows`
    /// says (rows not known where `None`), each it removes rows from, and
    /// each it makes, alters or drops, changed in a way not read; each
    /// trigger on a relation it writes or removes rows from runs; then each
    /// trigger it changes is changed. With `None`, a run not read, which
    /// changes what `reach` says ([`Self::unread_reaching`]). Each write's
    /// update assigns what `updated` says, else what the change says. In a
    /// routine's body, it is what a call of that routine runs.
    fn run_changes(
        &mut self,
        changes: Option<catalog::BodyChanges>,
        site: catalog::RelationSite<'_>,
        reach: catalog::UnreadReach,
        rows: Option<&catalog::WrittenRows>,
        updated: Option<&catalog::UpdatedColumns>,
    ) {
        let Some(changes) = changes else {
            self.unread_reaching(site, reach);
            return;
        };
        if site.until != u32::MAX {
            for change in &changes.changes {
                self.relations.routine_changes(
                    site.until,
                    &change.target,
                    &change.session,
                    change.change,
                    updated.unwrap_or(&change.updated),
                );
            }
            for change in &changes.triggers {
                self.relations.routine_changes_trigger(site.until, change);
            }
        }
        // A trigger the run makes runs at its own writes.
        if site.until == u32::MAX {
            for change in &changes.triggers {
                self.relations.create_for_call(change, site.statement);
            }
        }
        let rows = rows.unwrap_or(&catalog::WrittenRows::Unknown);
        let mut changed = Vec::new();
        let mut fired = Vec::new();
        for change in &changes.changes {
            let site = catalog::RelationSite {
                session: &change.session,
                ..site
            };
            match change.change {
                catalog::RoutineChangeKind::Rows(events) => {
                    let written = self.relations.write(
                        &change.target,
                        rows,
                        self.reasoning,
                        site,
                        self.catalog,
                    );
                    changed.extend(written.iter().cloned());
                    fired.push((change, written, Some(rows), events));
                }
                catalog::RoutineChangeKind::Removes(events) => {
                    fired.push((change, Vec::new(), None, events))
                }
                catalog::RoutineChangeKind::Relation => {
                    changed.extend(self.relations.unread_relation(
                        &change.target,
                        self.reasoning,
                        site,
                        self.catalog,
                    ))
                }
            }
        }
        self.read_again(changed, site);
        for (change, written, rows, events) in fired {
            let site = catalog::RelationSite {
                session: &change.session,
                ..site
            };
            let triggering = Triggering {
                events,
                rows,
                only: false,
                updated: updated.unwrap_or(&change.updated),
                returns: false,
            };
            self.fire_triggers(&change.target, &written, triggering, site);
        }
        // A trigger the run changes is changed after what it writes: one it
        // disables, drops or renames still runs at its writes.
        if site.until == u32::MAX {
            for change in &changes.triggers {
                self.relations.change_trigger(change, site.statement.start);
            }
        }
    }

    /// Record that the statement at `site` is not read: it may change any
    /// relation ([`catalog::ScriptRelations::unread`]). In a routine's body,
    /// a call of that routine runs what the run does not read.
    fn unread(&mut self, site: catalog::RelationSite<'_>) {
        self.unread_reaching(site, catalog::UnreadReach::Anything);
    }

    /// [`Self::unread`], of a statement that changes what `reach` says.
    fn unread_reaching(&mut self, site: catalog::RelationSite<'_>, reach: catalog::UnreadReach) {
        if !self.reasoning.provides_analysis() {
            return;
        }
        if site.until != u32::MAX {
            self.relations.routine_runs_unread(site.until);
        }
        let changed = self.relations.unread(self.reasoning, site, reach);
        self.read_again(changed, site);
    }

    /// What a function or trigger not read may change: rows, and, where
    /// the dialect lets one run DDL, what a relation declares.
    fn routine_reach(&self) -> catalog::UnreadReach {
        if self.dialect.user_functions_run_ddl() {
            catalog::UnreadReach::Anything
        } else {
            catalog::UnreadReach::Rows
        }
    }

    /// Read again, after the statement at `site`, the query of each
    /// relation that runs it over one of `written`, at any depth; one
    /// whose query is not kept takes rows not known.
    fn read_again(&mut self, written: Vec<catalog::RelationKey>, site: catalog::RelationSite<'_>) {
        if written.is_empty() {
            return;
        }
        let at = site.statement.end;
        for (key, query) in self.relations.reruns_over(&written, at) {
            match query {
                Some(query) => {
                    let declared = self.query_relation_columns(&query, at);
                    let every = declared.as_ref().is_none_or(|declared| declared.every);
                    let in_order = declared.as_ref().is_none_or(|declared| declared.in_order);
                    self.relations.requery(
                        &key,
                        declared.map(|declared| declared.columns),
                        every,
                        in_order,
                        site,
                    );
                }
                None => self.relations.write_unknown(&key, self.reasoning, site),
            }
        }
    }

    /// The columns the relation `query` makes gives from its query read at
    /// `at`, over the relations as they stand there.
    fn query_relation_columns(
        &self,
        query: &catalog::RelationQuery,
        at: u32,
    ) -> Option<DeclaredColumns> {
        let stmt = &query.stmt;
        let sql: &str = &query.sql;
        let session = &query.session;
        let query_columns =
            |body: &ast::AstStmt| self.query_columns(stmt, body, sql, session, at, None).0;
        let like_columns = |source: &ast::AstObjectRef| self.like_columns(source, sql, session, at);
        declared_columns(
            stmt,
            sql,
            self.meaning,
            session,
            &query_columns,
            &like_columns,
        )
    }

    /// Record what `stmt`, a statement holding no body, does to the
    /// relation it names.
    fn record(&mut self, stmt: &ast::AstStmt, run: StatementRun<'_>) {
        use catalog::RelationEdit;
        let span = stmt.span();
        let session = self.fold.session_context_at(span.start);
        let site = catalog::RelationSite {
            statement: span,
            holder: run.holder,
            until: run.until,
            unsettled: run.unsettled,
            session: &session,
        };
        // A trigger ended before here is in force at no later statement.
        self.relations.forget_ended_triggers(span.start);
        self.change_triggers(stmt, site);
        self.drop_routines(stmt, site);
        // The names it gives a table or a column.
        self.note_effect(stmt, self.sql, self.placeholders, span.start, &session);
        match change_beside_plan(stmt, self.sql) {
            Some(ChangeBesidePlan::Makes { target, temporary }) => {
                let edit = RelationEdit::Create {
                    columns: None,
                    every_column: true,
                    in_order: true,
                    temporary,
                    session_temporary: false,
                    if_not_exists: false,
                    clone_of: None,
                    fails_where_it_exists: false,
                    reruns: &[],
                    query: None,
                    keys: Vec::new(),
                };
                let made = ddl_target_table(&target);
                self.edit(&made, edit, site);
                return;
            }
            Some(ChangeBesidePlan::Renames(rename)) => {
                self.record_procedure_rename(rename, site);
                return;
            }
            None => {}
        }
        // An assignment to a column of the row a trigger is given, in a
        // routine's body, writes it where a write runs the trigger. One
        // that assigns variables alone changes no relation.
        // A routine a `CALL` runs, by the parameters the scripts declare.
        let passes_back = |position: usize, named: Option<lexer::token::Span>| {
            let Some(called) = self.routine_name(stmt) else {
                return true;
            };
            let named = named
                .and_then(|span| ir::utils::slice_span(self.sql, span))
                .map(|name| IdentKey::new_as(name, ir::normalize::NameKind::Column));
            self.relations
                .call_assigns(&called, span.start, position, named.as_ref())
        };
        let (row, only) = match statement_assigns(stmt, self.sql, &passes_back) {
            Assigns::Only(row) => (row, true),
            Assigns::Beside(row) => (row, false),
        };
        if site.until != u32::MAX && !row.is_empty() {
            self.relations.routine_assigns_row(site.until, &row);
        }
        if only {
            if self.reasoning.provides_analysis() {
                self.read_calls(stmt, site);
            }
            return;
        }
        let _values = self.fold.enter_statement(span.start);
        // What the evaluator takes in place of lowering the statement again.
        let kept = self.lowered;
        let keep = |lowered: Option<LoweredQuery>| {
            if let Some(lowered) = lowered {
                kept.borrow_mut().insert((span.start, span.end), lowered);
            }
        };
        // A statement the relational lowering reads, lowered once: as
        // reading the relations needs it, and for the evaluator.
        let route = ir::lower_dispatch::route(stmt);
        let lowered = match route {
            ir::lower_dispatch::StatementRoute::Relational
                if self.reasoning.provides_analysis() =>
            {
                let lowered = self.lower_relational(stmt, &session, span.start);
                // A plan read only in part, or not lowered, is not read;
                // else what it calls is read.
                let read = lowered
                    .as_ref()
                    .is_some_and(|lowered| self.plan_read(&lowered.0));
                if read {
                    self.read_calls(stmt, site);
                } else {
                    self.unread(site);
                }
                lowered
            }
            ir::lower_dispatch::StatementRoute::Relational => None,
            ir::lower_dispatch::StatementRoute::Ddl => {
                if self.reasoning.provides_analysis() {
                    self.read_calls(stmt, site);
                }
                None
            }
            // Text not parsed as a statement may change any relation.
            ir::lower_dispatch::StatementRoute::Opaque => {
                self.unread(site);
                return;
            }
            ir::lower_dispatch::StatementRoute::Separator => return,
        };
        let writes = lowered
            .as_ref()
            .map(|lowered| self.written_rows(lowered, &session, span.start))
            .unwrap_or_default();
        // A query in a routine's body that returns rows gives them to the
        // routine's caller.
        if let (Some(lowered), ast::AstStmt::Select(_)) = (&lowered, stmt) {
            if run.until != u32::MAX && writes.is_empty() && lowered.3.into_vars.is_empty() {
                let values = self.result_values(lowered, span.start);
                self.relations.routine_result(run.until, values);
            }
        }
        if !writes.is_empty() {
            keep(lowered);
            for write in &writes {
                match &write.rows {
                    Some(rows) => self.write(
                        &write.target,
                        rows,
                        write.events,
                        &write.updated,
                        write.only,
                        site,
                    ),
                    None => self.remove_rows(&write.target, write.events, write.only, site),
                }
            }
            return;
        }
        // Lowered as the DDL rules lower it.
        let Some(plan) = ir::lower_ddl_stmt(stmt, &self.ddl_inputs(span.start, &session)) else {
            // A query that writes nothing is lowered again by the evaluator
            // at its turn: kept until then, each would hold memory for the
            // rest of the script.
            drop(lowered);
            // A statement of the DDL lowering it does not read is not read.
            match route {
                ir::lower_dispatch::StatementRoute::Ddl => self.unread(site),
                ir::lower_dispatch::StatementRoute::Relational
                | ir::lower_dispatch::StatementRoute::Opaque
                | ir::lower_dispatch::StatementRoute::Separator => {}
            }
            return;
        };
        // A schema or database dropped, replaced or renamed takes the
        // relations in it.
        if ir::lower_ddl::changes_a_namespace(&plan) {
            keep(lowered);
            self.unread(site);
            return;
        }
        let names_a_relation = ir::lower_ddl::target_names_a_relation(stmt, &plan);
        let target = plan.target.as_ref().map(ddl_target_table);
        // A change of a relation whose name is not read is not read.
        if target.is_none() && names_a_relation && plan.truncated.is_empty() {
            match plan.action {
                ir::ddl_plan::DdlAction::Create
                | ir::ddl_plan::DdlAction::Drop
                | ir::ddl_plan::DdlAction::Alter
                | ir::ddl_plan::DdlAction::Rename
                | ir::ddl_plan::DdlAction::BulkLoad
                | ir::ddl_plan::DdlAction::Truncate => {
                    keep(lowered);
                    self.unread(site);
                    return;
                }
                ir::ddl_plan::DdlAction::Comment
                | ir::ddl_plan::DdlAction::Refresh
                | ir::ddl_plan::DdlAction::Grant
                | ir::ddl_plan::DdlAction::Revoke
                | ir::ddl_plan::DdlAction::Execute
                | ir::ddl_plan::DdlAction::Configure
                | ir::ddl_plan::DdlAction::Inspect
                | ir::ddl_plan::DdlAction::ControlFlow
                | ir::ddl_plan::DdlAction::Transaction
                | ir::ddl_plan::DdlAction::Backup
                | ir::ddl_plan::DdlAction::Restore => {}
            }
        }
        match plan.action {
            ir::ddl_plan::DdlAction::Create => {
                let Some(target) = target.filter(|_| names_a_relation) else {
                    keep(lowered);
                    return;
                };
                let lowered = std::cell::Cell::new(lowered);
                let clone_of = cloned_table(stmt, self.sql);
                // The tables the query reads, for a relation that runs it on
                // each read.
                let read = std::cell::RefCell::new(Vec::new());
                let from_query = std::cell::Cell::new(false);
                let query_columns = |query: &ast::AstStmt| {
                    from_query.set(true);
                    let (columns, tables, kept) = self.query_columns(
                        stmt,
                        query,
                        self.sql,
                        &session,
                        span.start,
                        lowered.take(),
                    );
                    read.borrow_mut().extend(tables);
                    keep(kept);
                    columns
                };
                let like_columns = |source: &ast::AstObjectRef| {
                    self.like_columns(source, self.sql, &session, span.start)
                };
                let declared = declared_columns(
                    stmt,
                    self.sql,
                    self.meaning,
                    &session,
                    &query_columns,
                    &like_columns,
                );
                keep(lowered.take());
                let reruns_query = matches!(
                    plan.object_kind,
                    facts::identity::ObjectKind::View
                        | facts::identity::ObjectKind::MaterializedView
                );
                let reruns = if reruns_query {
                    read.into_inner()
                } else {
                    Vec::new()
                };
                // The query a view runs on each read, read again at a
                // write into a relation it reads.
                let query = (reruns_query && !reruns.is_empty()).then(|| {
                    std::sync::Arc::new(catalog::RelationQuery {
                        stmt: stmt.clone(),
                        sql: self.shared_sql(),
                        session: session.clone(),
                    })
                });
                let mut keys = if let ast::AstStmt::CreateTable(table) = stmt {
                    declared_keys(table, self.sql)
                } else {
                    Vec::new()
                };
                if self.dialect.unnamed_index_takes_column_name() {
                    catalog::name_unnamed_keys(&mut keys, &[]);
                }
                let every_column = declared.as_ref().is_none_or(|declared| declared.every);
                let in_order = declared.as_ref().is_none_or(|declared| declared.in_order);
                let temporary = plan.options.temporary
                    || matches!(stmt, ast::AstStmt::CreateTable(table) if ir::table_plan::names_a_temporary_table(&table.name));
                let names_its_columns = matches!(
                    stmt,
                    ast::AstStmt::CreateTable(table)
                        if table.ctas_query.is_none() && table.columns_span.is_some()
                );
                let fails_where_it_exists = names_its_columns
                    && clone_of.is_none()
                    && !plan.options.disposition.or_replace()
                    && !plan.options.disposition.if_not_exists();
                let edit = RelationEdit::Create {
                    columns: declared.map(|declared| declared.columns),
                    every_column,
                    in_order,
                    temporary,
                    session_temporary: plan.options.temporary
                        && matches!(
                            self.meaning.temporary_tables,
                            dialect::TemporaryTables::SessionSchema { .. }
                        ),
                    if_not_exists: plan.options.disposition.if_not_exists(),
                    clone_of: clone_of.as_ref(),
                    fails_where_it_exists,
                    reruns: &reruns,
                    query,
                    keys,
                };
                self.edit(&target, edit, site);
            }
            ir::ddl_plan::DdlAction::Drop => {
                keep(lowered);
                let Some(target) = target else {
                    return;
                };
                if names_a_relation {
                    let kind = if matches!(
                        plan.object_kind,
                        facts::identity::ObjectKind::View
                            | facts::identity::ObjectKind::MaterializedView
                    ) {
                        facts::query::DroppedObjectKind::View
                    } else {
                        facts::query::DroppedObjectKind::Table
                    };
                    let temporary = matches!(
                        stmt,
                        ast::AstStmt::Drop(drop)
                            if drop.target_name.as_ref().is_some_and(ir::table_plan::names_a_temporary_table)
                    );
                    let edit = RelationEdit::Drop { kind, temporary };
                    self.edit(&target, edit, site);
                }
            }
            ir::ddl_plan::DdlAction::Alter | ir::ddl_plan::DdlAction::Rename => {
                keep(lowered);
                let Some(target) = target else {
                    return;
                };
                if !matches!(plan.object_kind, facts::identity::ObjectKind::Table) {
                    // Another relation altered is changed in a way not read.
                    if names_a_relation && self.reasoning.provides_analysis() {
                        let changed = self.relations.unread_relation(
                            &target,
                            self.reasoning,
                            site,
                            self.catalog,
                        );
                        self.read_again(changed.into_iter().collect(), site);
                    }
                    return;
                }
                let mutations = plan.schema_mutations.as_slice();
                let mut renamed = false;
                for mutation in mutations {
                    if let ir::ddl_plan::DdlSchemaMutation::RenameTo { new_target, source } =
                        mutation
                    {
                        let from = source
                            .as_ref()
                            .map_or_else(|| target.clone(), ddl_target_table);
                        let to = ddl_target_table(new_target);
                        let edit = RelationEdit::RenameTo { to: &to, mutations };
                        self.edit(&from, edit, site);
                        renamed = true;
                    }
                }
                // A swap exchanges the two tables; the target's other
                // changes come first.
                let (swaps, changes): (Vec<_>, Vec<_>) =
                    mutations.iter().cloned().partition(|mutation| {
                        matches!(mutation, ir::ddl_plan::DdlSchemaMutation::SwapWith { .. })
                    });
                if !renamed {
                    let (dropped, added) = if let ast::AstStmt::AlterTable(alter) = stmt {
                        (
                            ir::lower_ddl::dropped_declarations(alter, self.sql),
                            added_keys(alter, self.sql),
                        )
                    } else {
                        (Vec::new(), Vec::new())
                    };
                    let edit = RelationEdit::Alter {
                        mutations: &changes,
                        dropped: &dropped,
                        added: &added,
                        column_names: self.dialect.unnamed_index_takes_column_name(),
                    };
                    self.edit(&target, edit, site);
                }
                for mutation in &swaps {
                    if let ir::ddl_plan::DdlSchemaMutation::SwapWith { other } = mutation {
                        let other = ddl_target_table(other);
                        let edit = RelationEdit::SwapWith { other: &other };
                        self.edit(&target, edit, site);
                    }
                }
            }
            // A load adds rows whose values are not known.
            ir::ddl_plan::DdlAction::BulkLoad => {
                keep(lowered);
                if let Some(target) = target.filter(|_| self.reasoning.provides_analysis()) {
                    let kind = if plan.options.replaces_duplicates {
                        catalog::WriteKind::Replace
                    } else {
                        catalog::WriteKind::Insert
                    };
                    self.write(
                        &target,
                        &catalog::WrittenRows::Unknown,
                        kind.events(),
                        &catalog::UpdatedColumns::NONE,
                        false,
                        site,
                    );
                }
            }
            // A routine, prepared statement, task or SQL text run.
            ir::ddl_plan::DdlAction::Execute => {
                keep(lowered);
                self.record_run(&plan, site);
            }
            ir::ddl_plan::DdlAction::Truncate => {
                keep(lowered);
                let events = catalog::WriteKind::Truncate.events();
                if plan.truncated.is_empty() {
                    if let Some(target) = target {
                        self.remove_rows(&target, events, false, site);
                    }
                }
                for table in &plan.truncated {
                    self.remove_rows(&ddl_target_table(&table.target), events, table.only, site);
                }
            }
            ir::ddl_plan::DdlAction::Comment
            | ir::ddl_plan::DdlAction::Refresh
            | ir::ddl_plan::DdlAction::Grant
            | ir::ddl_plan::DdlAction::Revoke
            | ir::ddl_plan::DdlAction::Configure
            | ir::ddl_plan::DdlAction::Inspect
            | ir::ddl_plan::DdlAction::ControlFlow
            | ir::ddl_plan::DdlAction::Transaction
            | ir::ddl_plan::DdlAction::Backup
            | ir::ddl_plan::DdlAction::Restore => keep(lowered),
        }
    }

    /// What reasoning finds of each column, by position, of the rows the
    /// query `lowered`, the statement starting at `at`, returns; nothing
    /// with recognition alone.
    fn result_values(&self, lowered: &LoweredQuery, at: u32) -> Vec<catalog::MadeValue> {
        let (plan, known, bindings, ..) = lowered;
        if matches!(plan, ir::RelPlan::CreateAsQuery { .. }) {
            return Vec::new();
        }
        let reasoning = self.reasoning.for_query(facts::reasoning::QueryInputs {
            plan,
            bindings,
            catalog: Some(known),
            function_catalog: self.functions.at(at),
            source: self.sql,
        });
        plan.positional_columns()
            .known
            .iter()
            .map(|output| made_value(&*reasoning, plan, *output))
            .collect()
    }

    /// Record the rows the statement `exec`, at `run`, gives the `INSERT`
    /// `insert` holding it (T-SQL `INSERT … EXEC`): written into its target,
    /// by column what the routine called returns where its body is read,
    /// else rows not known.
    fn record_insert_exec(
        &mut self,
        insert: &ast::AstStmt,
        exec: &ast::AstStmt,
        run: StatementRun<'_>,
    ) {
        if !self.reasoning.provides_analysis() {
            return;
        }
        let span = insert.span();
        let session = self.fold.session_context_at(span.start);
        let site = catalog::RelationSite {
            statement: span,
            holder: run.holder,
            until: run.until,
            unsettled: run.unsettled,
            session: &session,
        };
        let _values = self.fold.enter_statement(span.start);
        let Some(lowered) = self.lower_relational(insert, &session, span.start) else {
            self.unread(site);
            return;
        };
        let mut writes = Vec::new();
        plan_writes(&lowered.0, &mut writes);
        let called = ir::lower_ddl_stmt(exec, &self.ddl_inputs(exec.span().start, &session))
            .and_then(|plan| {
                plan.target
                    .as_ref()
                    .map(|t| routine_identity(&ddl_target_table(t)))
            });
        let results = called.and_then(|name| self.relations.results_of_called(&name, span.start));
        let bindings = &lowered.2;
        for write in writes {
            let PlanWrite::Insert {
                target,
                target_columns,
                kind,
                ..
            } = write
            else {
                continue;
            };
            // The columns written, as the list names them; without a list,
            // the target's, by position, where its columns are known.
            let named: Option<Vec<IdentKey>> = if target_columns.is_empty() {
                self.relations
                    .at(span.start)
                    .catalogued_table(self.catalog, target, &session)
                    .filter(|table| !table.columns.is_empty())
                    .map(|table| {
                        table
                            .columns
                            .iter()
                            .map(|column| {
                                IdentKey::new_as(&column.name.name, ir::normalize::NameKind::Column)
                            })
                            .collect()
                    })
            } else {
                target_columns
                    .iter()
                    .map(|column| {
                        let binding = bindings.get(*column)?;
                        Some(IdentKey::new_as(
                            &binding.display_name,
                            ir::normalize::NameKind::Column,
                        ))
                    })
                    .collect()
            };
            let rows = match (&results, named) {
                (Some(results), Some(named)) => catalog::WrittenRows::Known {
                    columns: named.into_iter().zip(results.iter().cloned()).collect(),
                    replaces: false,
                },
                (Some(_), None) | (None, _) => catalog::WrittenRows::Unknown,
            };
            self.write(
                target,
                &rows,
                kind.events(),
                &catalog::UpdatedColumns::Unknown,
                false,
                site,
            );
        }
    }

    /// The script's text, shared by the queries of the relations its
    /// statements make.
    fn shared_sql(&self) -> std::sync::Arc<str> {
        self.shared_sql
            .get_or_init(|| std::sync::Arc::from(self.sql))
            .clone()
    }

    /// Record what the statement at `site`, which `plan` runs a routine,
    /// prepared statement, task or SQL text by, changes: a call of a
    /// routine the scripts define changes what its body changes, each
    /// relation written with rows not known; any other run, rows not known
    /// in every relation. In a routine's body, it is what a call of that
    /// routine runs.
    fn record_run(&mut self, plan: &ir::ddl_plan::DdlPlan, site: catalog::RelationSite<'_>) {
        if !self.reasoning.provides_analysis() {
            return;
        }
        let called = match (&plan.target, plan.options.dynamic_sql) {
            (Some(target), false) => Some(routine_identity(&ddl_target_table(target))),
            (Some(_), true) | (None, _) => None,
        };
        let changes =
            called.and_then(
                |name| match self.relations.called(&name, site.statement.start) {
                    catalog::Called::Changes(changes) => Some(changes),
                    catalog::Called::NotDefined | catalog::Called::Unread => None,
                },
            );
        self.run_changes(changes, site, catalog::UnreadReach::Anything, None, None);
    }

    /// Whether `plan`, a statement's plan, is read whole: no part of it
    /// is one the parser recovered past or could not structure, and, where
    /// a function the dialect lets a user define may write, no value of it
    /// is one not read, which may call one.
    fn plan_read(&self, plan: &ir::RelPlan) -> bool {
        let runs = plan_runs(plan);
        !(runs.partial || (runs.unread_value && self.dialect.user_functions_write()))
    }

    /// Record what the statement `stmt`, at `site`, runs by the functions
    /// it calls in the expressions it evaluates: a function a user may
    /// define that may write is a call of it, read through what the
    /// routines the scripts define change; a built-in the function catalog
    /// holds writes nothing; any other is not read, and changes what a
    /// function of the dialect may ([`Self::routine_reach`]). A routine the
    /// statement itself runs (`CALL`, `EXEC`) is read as the run it is.
    fn read_calls(&mut self, stmt: &ast::AstStmt, site: catalog::RelationSite<'_>) {
        let functions_write = self.dialect.user_functions_write();
        let tables_run = self.dialect.table_calls_may_run_procedures();
        if !functions_write && !tables_run {
            return;
        }
        let at = site.statement.start;
        let reach = self.routine_reach();
        for call in ir::dynamic_sql::routine_calls(stmt, self.sql) {
            if call.node == stmt.node_id() || !(functions_write || (call.table && tables_run)) {
                continue;
            }
            let Some(written) = self
                .sql
                .get(call.name.start as usize..call.name.end as usize)
            else {
                self.unread(site);
                return;
            };
            match self.relations.called(&called_identity(written), at) {
                catalog::Called::Changes(changes) => {
                    self.run_changes(Some(changes), site, reach, None, None)
                }
                catalog::Called::Unread => {
                    self.unread_reaching(site, reach);
                    return;
                }
                catalog::Called::NotDefined => {
                    let parts = ir::lower::routine_name(written);
                    if !names_builtin_function_in(&parts, self.dialect, self.functions.at(at)) {
                        self.unread_reaching(site, reach);
                        return;
                    }
                }
            }
        }
    }

    /// Record what `stmt`, a statement holding bodies, at `run`, writes
    /// itself (an `INSERT … EXEC`'s rows) as its effect states, and runs by
    /// the functions it calls in what it evaluates itself (a condition, an
    /// operand), before its bodies ([`Self::read_calls`]).
    fn record_holder(&mut self, stmt: &ast::AstStmt, run: StatementRun<'_>) {
        let _values = self.fold.enter_statement(stmt.span().start);
        {
            let session = self.fold.session_context_at(stmt.span().start);
            let site = catalog::RelationSite {
                statement: stmt.span(),
                holder: run.holder,
                until: run.until,
                unsettled: run.unsettled,
                session: &session,
            };
            self.change_triggers(stmt, site);
            self.note_effect(
                stmt,
                self.sql,
                self.placeholders,
                stmt.span().start,
                &session,
            );
        }
        if !self.reasoning.provides_analysis() {
            return;
        }
        // It runs before its bodies: up to the first statement they hold.
        let whole = stmt.span();
        let end = stmt
            .bodies()
            .iter()
            .filter_map(|body| body.stmts.first())
            .map(|first| first.span().start)
            .min()
            .unwrap_or(whole.end);
        let span = lexer::token::Span {
            start: whole.start,
            end: end.max(whole.start),
        };
        let session = self.fold.session_context_at(span.start);
        let site = catalog::RelationSite {
            statement: span,
            holder: run.holder,
            until: run.until,
            unsettled: run.unsettled,
            session: &session,
        };
        self.read_calls(stmt, site);
    }

    /// The tables `table` may name at `at` under the session the run
    /// states ([`ScriptContextFold::stated_session_at`]).
    fn stated_place(
        &self,
        table: &crate::context::node_metadata::TableRef,
        at: u32,
    ) -> catalog::Resolution {
        self.relations
            .at(at)
            .resolution(self.catalog, table, &self.fold.stated_session_at(at))
    }

    /// Record the names `stmt`, a statement of `sql` (whose placeholders are
    /// at `placeholders`) starting at `at` under `session`, gives a table or
    /// a column, as its effect states ([`statement_effect`]).
    fn note_effect(
        &mut self,
        stmt: &ast::AstStmt,
        sql: &str,
        placeholders: &[lexer::token::Span],
        at: u32,
        session: &ir::SessionContext,
    ) {
        match statement_effect(stmt, sql) {
            StatementEffect::Nothing => {}
            StatementEffect::Defines(made) => {
                self.note_made(stmt, made, sql, placeholders, at, session)
            }
            StatementEffect::Alters => self.note_changed(stmt, sql, placeholders, at, session),
            StatementEffect::RunsText => self.note_run_names(stmt, sql, session, at),
            StatementEffect::Calls => self.note_rename_calls(stmt, sql, at),
            // A statement it holds, each statement of its bodies included.
            StatementEffect::Runs(held) => {
                let mut inner = Vec::new();
                flatten_stmts_for_rules(held, &mut inner);
                for inner in inner {
                    self.note_effect(inner, sql, placeholders, at, session);
                }
            }
            // Each statement a value holds: `(EXECUTE IMMEDIATE …)`, a
            // subquery, a call.
            StatementEffect::Holds(held) => {
                let values: Vec<&ast::AstExpr> = match held {
                    Held::Value(value) => value.into_iter().collect(),
                    Held::Declared(variables) => variables
                        .iter()
                        .filter_map(|variable| variable.default_expr.as_deref())
                        .collect(),
                    Held::Values(values) => values.iter().collect(),
                };
                for value in values {
                    for inner in ir::dynamic_sql::collect_inner_stmts_from_expr(value) {
                        self.note_effect(inner, sql, placeholders, at, session);
                    }
                }
            }
        }
    }

    /// Record the names the run gives in the session beside the script:
    /// each statement of a text read, through its own effect
    /// ([`Self::note_effect`]).
    fn note_session_sql(&mut self, texts: &[template::artifacts::SessionSql]) {
        let session = self.fold.session_context_at(0);
        for text in texts {
            let text = match text {
                template::artifacts::SessionSql::Read(text)
                | template::artifacts::SessionSql::Hook { sql: text, .. } => text,
                template::artifacts::SessionSql::Unread
                | template::artifacts::SessionSql::UnreadHook { .. }
                | template::artifacts::SessionSql::Seed(_) => continue,
            };
            let tokens = lex_body(text, self.dialect);
            let Some(script) = parse_body(text, &tokens, self.dialect) else {
                continue;
            };
            self.parsing_runs(|reading| reading.note_text_names(&script, text, 0, &session));
        }
    }

    /// `stmt`, a statement of `sql` starting at `at`, lowered as the query
    /// evaluator lowers it, under `session`.
    fn lower_in(
        &self,
        stmt: &ast::AstStmt,
        sql: &str,
        at: u32,
        session: &ir::SessionContext,
    ) -> Option<LoweredQuery> {
        let relations = self.relations.at(at);
        let declared = self.fold.declared_at(at);
        let around = ir::lower::AroundStatement {
            declared: &declared,
            meaning: self.meaning,
            relations,
            holes: self.holes_in(sql),
        };
        ir::lower::lower_query_with_declared_names(
            stmt,
            sql,
            ir::StrictMode::Permissive,
            self.functions.at(at),
            session,
            self.catalog,
            self.models,
            around,
        )
        .ok()
    }

    /// The DDL plan of `stmt`, a statement of `sql` starting at `at`.
    fn ddl_plan_in(
        &self,
        stmt: &ast::AstStmt,
        sql: &str,
        placeholders: &[lexer::token::Span],
        at: u32,
        session: &ir::SessionContext,
    ) -> Option<ir::ddl_plan::DdlPlan> {
        let _values = self.fold.enter_statement(at);
        ir::lower_ddl_stmt(stmt, &self.ddl_inputs_in(sql, placeholders, at, session))
    }

    /// Record the names the relation `stmt` makes ([`Made`]) gives: a table
    /// the names of the table it clones; a view each column's names for the
    /// table columns its query shows; a synonym or a stream the names of the
    /// relation it stands for.
    fn note_made(
        &mut self,
        stmt: &ast::AstStmt,
        made: Made<'_>,
        sql: &str,
        placeholders: &[lexer::token::Span],
        at: u32,
        session: &ir::SessionContext,
    ) {
        let target = self
            .ddl_plan_in(stmt, sql, placeholders, at, session)
            .and_then(|plan| plan.target.as_ref().map(ddl_target_table));
        let Some(target) = target else {
            return;
        };
        let place = self.stated_place(&target, at);
        match made {
            Made::Table(made) => {
                if let Some(source) = clone_source(made, sql) {
                    let source = self.stated_place(&source, at);
                    self.relations
                        .column_names_mut()
                        .same_table(&place, &source);
                }
            }
            Made::View => self.note_view(stmt, sql, &target, at, session),
            Made::Synonym(synonym) => {
                let referent =
                    ir::utils::slice_span(sql, synonym.target_span).and_then(written_table_name);
                self.same_as(&place, referent, at);
            }
            Made::Stream(stream) => self.same_as(&place, streamed_table(stream, sql), at),
        }
    }

    /// Record that `place` and the relation `referent` names are one
    /// table.
    fn same_as(
        &mut self,
        place: &catalog::Resolution,
        referent: Option<crate::context::node_metadata::TableRef>,
        at: u32,
    ) {
        if let Some(referent) = referent {
            let referent = self.stated_place(&referent, at);
            self.relations
                .column_names_mut()
                .same_table(place, &referent);
        }
    }

    /// Record the names `stmt`, a change of a relation's schema, gives: the
    /// renames and swaps it makes.
    fn note_changed(
        &mut self,
        stmt: &ast::AstStmt,
        sql: &str,
        placeholders: &[lexer::token::Span],
        at: u32,
        session: &ir::SessionContext,
    ) {
        let Some(plan) = self.ddl_plan_in(stmt, sql, placeholders, at, session) else {
            return;
        };
        let Some(target) = plan.target.as_ref().map(ddl_target_table) else {
            return;
        };
        let place = self.stated_place(&target, at);
        for mutation in &plan.schema_mutations {
            match mutation {
                ir::ddl_plan::DdlSchemaMutation::RenameColumn { from, to } => self
                    .relations
                    .column_names_mut()
                    .same_column(&place, from, &place, to),
                ir::ddl_plan::DdlSchemaMutation::RenameTo { new_target, source } => {
                    let from = match source {
                        Some(source) => self.stated_place(&ddl_target_table(source), at),
                        None => place.clone(),
                    };
                    let to = self.stated_place(&ddl_target_table(new_target), at);
                    self.relations.column_names_mut().same_table(&from, &to);
                }
                ir::ddl_plan::DdlSchemaMutation::SwapWith { other } => {
                    let other = self.stated_place(&ddl_target_table(other), at);
                    self.relations.column_names_mut().same_table(&place, &other);
                }
                ir::ddl_plan::DdlSchemaMutation::NamesUnread
                | ir::ddl_plan::DdlSchemaMutation::AddColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::DropColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::PlaceColumn { .. }
                | ir::ddl_plan::DdlSchemaMutation::SetColumnTags { .. }
                | ir::ddl_plan::DdlSchemaMutation::UnsetColumnTags { .. }
                | ir::ddl_plan::DdlSchemaMutation::SetColumnType { .. }
                | ir::ddl_plan::DdlSchemaMutation::ColumnsUnread => {}
            }
        }
    }

    /// Record the rename each call `stmt`, a statement of `sql` starting at
    /// `at`, makes of the dialect's rename routine
    /// ([`dialect::Dialect::rename_routine`]): a column's, where the kind
    /// it gives is a column's, else a table's, its new name in the same
    /// schema.
    fn note_rename_calls(&mut self, stmt: &ast::AstStmt, sql: &str, at: u32) {
        let Some(rename) = self.dialect.rename_routine() else {
            return;
        };
        for call in ir::dynamic_sql::routine_calls(stmt, sql) {
            let Some(name) = ir::utils::slice_span(sql, call.name) else {
                continue;
            };
            let parts = ir::lower::routine_name(name);
            let parts: Vec<&str> = parts.iter().map(IdentKey::as_str).collect();
            let renames = self
                .dialect
                .system_routine(&parts)
                .is_some_and(|routine| routine.name == rename.name);
            if !renames {
                continue;
            }
            // Each argument by the parameter it is written to: by name,
            // else by its place.
            let parameters = [rename.object, rename.new_name, rename.kind];
            let mut given: [Option<String>; 3] = [None, None, None];
            for (place, (named, value)) in call.arguments.iter().enumerate() {
                let parameter = match named {
                    Some(named) => ir::utils::slice_span(sql, *named).and_then(|named| {
                        let named = named.trim_start_matches('@');
                        parameters
                            .iter()
                            .position(|parameter| parameter.eq_ignore_ascii_case(named))
                    }),
                    None => (place < parameters.len()).then_some(place),
                };
                let text = value
                    .and_then(|value| ir::utils::slice_span(sql, value.span()))
                    .and_then(|raw| {
                        ir::span_extract::decode_string_literal_text_with_map_in(raw, self.dialect)
                    })
                    .map(|(text, _)| text);
                if let (Some(parameter), Some(text)) = (parameter, text) {
                    given[parameter] = Some(text);
                }
            }
            let [Some(object), Some(new_name), kind] = given else {
                continue;
            };
            let column = kind
                .as_deref()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(rename.column_kind));
            if column {
                let mut parts = ir::lower_ddl::split_qualified(object.trim());
                let Some(column_name) = parts.pop() else {
                    continue;
                };
                let Some(table) = written_table_name(&parts.join(".")) else {
                    continue;
                };
                let table = self.stated_place(&table, at);
                self.relations.column_names_mut().same_column(
                    &table,
                    &column_name,
                    &table,
                    new_name.trim(),
                );
            } else {
                let Some(table) = written_table_name(&object) else {
                    continue;
                };
                let renamed = crate::context::node_metadata::TableRef {
                    name: new_name.trim().to_string(),
                    ..table.clone()
                };
                let (table, renamed) = (
                    self.stated_place(&table, at),
                    self.stated_place(&renamed, at),
                );
                self.relations
                    .column_names_mut()
                    .same_table(&table, &renamed);
            }
        }
    }

    /// Record the names the columns of `view`, a view, a materialized view
    /// or a dynamic table `stmt` makes, a statement of `sql` starting at
    /// `at` under `session`, are for the table columns its query shows
    /// ([`Self::note_view_names`]).
    fn note_view(
        &mut self,
        stmt: &ast::AstStmt,
        sql: &str,
        view: &crate::context::node_metadata::TableRef,
        at: u32,
        session: &ir::SessionContext,
    ) {
        let sources = std::cell::RefCell::new(None);
        let scanned = std::cell::RefCell::new((Vec::new(), false));
        let declared = {
            let query_columns = |query: &ast::AstStmt| {
                let (columns, _, kept) = self.query_columns(stmt, query, sql, session, at, None);
                if let Some((
                    ir::RelPlan::CreateAsQuery {
                        body: Some(body), ..
                    },
                    _,
                    bindings,
                    ..,
                )) = &kept
                {
                    *sources.borrow_mut() = facts::secrets::column_sources(body, bindings);
                    *scanned.borrow_mut() = facts::secrets::tables_scanned(body);
                }
                columns
            };
            let like_columns =
                |source: &ast::AstObjectRef| self.like_columns(source, sql, session, at);
            declared_columns(
                stmt,
                sql,
                self.meaning,
                session,
                &query_columns,
                &like_columns,
            )
        };
        let (mut sources, (mut scanned, mut renames)) =
            (sources.into_inner(), scanned.into_inner());
        // A query the statement's columns are not read from is lowered
        // with the statement.
        if scanned.is_empty() {
            if let Some((
                ir::RelPlan::CreateAsQuery {
                    body: Some(body), ..
                },
                _,
                bindings,
                ..,
            )) = self.lower_in(stmt, sql, at, session)
            {
                sources = facts::secrets::column_sources(&body, &bindings);
                (scanned, renames) = facts::secrets::tables_scanned(&body);
            }
        }
        if scanned.is_empty() && sources.is_none() {
            return;
        }
        self.note_view_names(view, declared.as_ref(), sources, (&scanned, renames), at);
    }

    /// Record that each column of the view `view`, which the statement
    /// starting at `at` makes, is a name for the table columns its query
    /// shows (`sources`, by position, of the columns `declared` names),
    /// where its columns and their sources are known; else that it names
    /// each table its query reads (`read`), whose columns it shows under
    /// their names, where the query gives no value a name of its own (an
    /// `UNPIVOT`'s value columns).
    fn note_view_names(
        &mut self,
        view: &crate::context::node_metadata::TableRef,
        declared: Option<&DeclaredColumns>,
        sources: Option<Vec<Vec<(crate::context::node_metadata::TableRef, String)>>>,
        (read, renames): (&[crate::context::node_metadata::TableRef], bool),
        at: u32,
    ) {
        let place = self.stated_place(view, at);
        let named = declared
            .zip(sources)
            .filter(|(declared, sources)| declared.columns.len() == sources.len());
        match named {
            Some((declared, sources)) => {
                for (column, sources) in declared.columns.iter().zip(sources) {
                    for (table, name) in sources {
                        let table = self.stated_place(&table, at);
                        self.relations.column_names_mut().same_column(
                            &place,
                            &column.column.name.name,
                            &table,
                            &name,
                        );
                    }
                }
            }
            // A query that gives a value a name of its own (an `UNPIVOT`'s
            // value columns) names no table's columns under theirs.
            None if renames => {}
            None => {
                for table in read {
                    let table = self.stated_place(table, at);
                    self.relations.column_names_mut().same_table(&place, &table);
                }
            }
        }
    }

    /// Record the names the SQL text `stmt`, a statement of `sql` starting
    /// at `at` under `session`, runs gives: the statement a PostgreSQL
    /// `PREPARE … AS` prepares, through its own effect
    /// ([`Self::note_effect`]); a text written whole as one literal as
    /// [`Self::runs`] says it is read.
    fn note_run_names(
        &mut self,
        stmt: &ast::AstStmt,
        sql: &str,
        session: &ir::SessionContext,
        at: u32,
    ) {
        if let ast::AstStmt::PgPrepare(prepare) = stmt {
            if prepare.from_expr.is_none() {
                self.note_effect(&prepare.body, sql, &[], at, session);
                return;
            }
        }
        if ir::dynamic_sql::sql_run(stmt, sql).is_none_or(|run| run.sql.is_none()) {
            return;
        }
        let pieces = ir::dynamic_sql::executed_pieces(stmt, sql, self.dialect);
        let [ir::dynamic_sql::TextPiece::Literal(literal)] = pieces.as_slice() else {
            return;
        };
        let literal = *literal;
        match self.runs {
            RunTexts::Read { .. } => self.met.push(MetRun {
                literal,
                at,
                session: session.clone(),
            }),
            RunTexts::Recorded(bodies) => {
                if let Some(names) = bodies.run_names(literal) {
                    self.relations.column_names_mut().merge(names);
                }
            }
            RunTexts::Parsed => self.parse_run_text(literal, sql, at, session),
        }
    }

    /// Record the names the text of the literal at `literal` in `sql`, run
    /// by a statement starting at `at` under `session`, gives, its text
    /// parsed here ([`Self::note_text_names`]).
    fn parse_run_text(
        &mut self,
        literal: lexer::token::Span,
        sql: &str,
        at: u32,
        session: &ir::SessionContext,
    ) {
        let text = ir::utils::slice_span(sql, literal)
            .and_then(|raw| {
                ir::span_extract::decode_string_literal_text_with_map_in(raw, self.dialect)
            })
            .map(|(text, _)| text);
        let Some(text) = text else {
            return;
        };
        let tokens = lex_body(&text, self.dialect);
        let Some(script) = parse_body(&text, &tokens, self.dialect) else {
            return;
        };
        drop(tokens);
        self.note_text_names(&script, &text, at, session);
    }

    /// Record the names `script`, the parse of SQL text `text` a statement
    /// starting at `at` under `session` runs, gives: each of its statements
    /// through its own effect ([`Self::note_effect`]). The one place a run
    /// text's names are decided, from whichever parse of it is made first.
    fn note_text_names(
        &mut self,
        script: &ast::AstScript,
        text: &str,
        at: u32,
        session: &ir::SessionContext,
    ) {
        for inner in flat_stmts_for_rules(script) {
            self.note_effect(inner, text, &[], at, session);
        }
    }

    /// Decide the names a text the reading of the script's run texts parsed
    /// to `script` gives, for each of `runs`, the runs of it met. What the
    /// text names itself, recorded here too, and the runs of text it holds
    /// in turn, met to be decided as the reading reads them.
    fn decide_read(
        &mut self,
        runs: &[&MetRun],
        text: &str,
        script: Option<&ast::AstScript>,
    ) -> (facts::secrets::ColumnNames, Vec<MetRun>) {
        let outer = std::mem::take(&mut self.met);
        let names = self.recording(|reading| {
            if let Some(script) = script {
                for run in runs {
                    reading.note_text_names(script, text, run.at, &run.session);
                }
            }
        });
        (names, std::mem::replace(&mut self.met, outer))
    }

    /// Decide the names the text of each of `runs`, runs met of one literal
    /// of `src` the reading did not parse, gives, from a parse made here.
    fn decide_unread(&mut self, runs: &[&MetRun], src: &str) -> facts::secrets::ColumnNames {
        self.parsing_runs(|reading| {
            reading.recording(|reading| {
                for run in runs {
                    reading.parse_run_text(run.literal, src, run.at, &run.session);
                }
            })
        })
    }

    /// What `note` records as named, recorded beside what was before.
    fn recording(&mut self, note: impl FnOnce(&mut Self)) -> facts::secrets::ColumnNames {
        let before = std::mem::take(self.relations.column_names_mut());
        note(self);
        let noted = std::mem::replace(self.relations.column_names_mut(), before);
        self.relations.column_names_mut().merge(&noted);
        noted
    }

    /// `note`, each text a statement runs whole parsed where it is met: for
    /// text no reading of run texts reads, whose literals are not the
    /// script's.
    fn parsing_runs<T>(&mut self, note: impl FnOnce(&mut Self) -> T) -> T {
        let outer = std::mem::replace(&mut self.runs, RunTexts::Parsed);
        let noted = note(self);
        self.runs = outer;
        noted
    }

    /// `stmt`, the statement starting at `at`, lowered as the query
    /// evaluator lowers it, under `session`, over the relations the
    /// statements before it made.
    fn lower_relational(
        &self,
        stmt: &ast::AstStmt,
        session: &ir::SessionContext,
        at: u32,
    ) -> Option<LoweredQuery> {
        let relations = self.relations.at(at);
        let declared = self.fold.declared_at(at);
        let around = ir::lower::AroundStatement {
            declared: &declared,
            meaning: self.meaning,
            relations,
            holes: self.holes,
        };
        ir::lower::lower_query_with_declared_names(
            stmt,
            self.sql,
            ir::StrictMode::Permissive,
            self.functions.at(at),
            session,
            self.catalog,
            self.models,
            around,
        )
        .ok()
    }

    /// The columns `query` gives the relation `stmt`, the statement
    /// starting at `at` of the script `sql`, makes from it
    /// ([`query_output_columns`]), with `stmt` lowered as the query
    /// evaluator lowers it, under `session`, over the relations as they
    /// stand at `at`, where `lowered` does not already hold it; and the
    /// tables its query reads, and the statement as lowered. With
    /// reasoning, each column carries the tags its value carries; with
    /// recognition alone, the tags of the column it copies.
    #[allow(clippy::type_complexity)] // the columns, the tables read, and the lowering kept
    fn query_columns(
        &self,
        stmt: &ast::AstStmt,
        query: &ast::AstStmt,
        sql: &str,
        session: &ir::SessionContext,
        at: u32,
        lowered: Option<LoweredQuery>,
    ) -> (
        Option<QueryColumns>,
        Vec<crate::context::node_metadata::TableRef>,
        Option<LoweredQuery>,
    ) {
        let relations = self.relations.at(at);
        let functions = self.functions.at(at);
        let lowered = lowered.or_else(|| {
            let declared = self.fold.declared_at(at);
            let around = ir::lower::AroundStatement {
                declared: &declared,
                meaning: self.meaning,
                relations,
                holes: self.holes_in(sql),
            };
            ir::lower::lower_query_with_declared_names(
                stmt,
                sql,
                ir::StrictMode::Permissive,
                functions,
                session,
                self.catalog,
                self.models,
                around,
            )
            .ok()
        });
        let source = |table: &crate::context::node_metadata::TableRef| {
            relations.catalogued_table(self.catalog, table, session)
        };
        let columns = match &lowered {
            Some((plan, known, bindings, ..)) => {
                let body = if let ir::RelPlan::CreateAsQuery {
                    body: Some(body), ..
                } = plan
                {
                    Some(body.as_ref())
                } else {
                    None
                };
                let reasoned = self.reasoning.provides_analysis().then(|| {
                    self.reasoning.for_query(facts::reasoning::QueryInputs {
                        plan,
                        bindings,
                        catalog: Some(known),
                        function_catalog: functions,
                        source: sql,
                    })
                });
                let lowered = body.map(|body| LoweredBody {
                    body,
                    known,
                    bindings,
                    reasoning: reasoned.as_deref(),
                });
                query_output_columns(query, sql, lowered, &source)
            }
            None => query_output_columns(query, sql, None, &source),
        };
        let read = lowered
            .as_ref()
            .map(|lowered| lowered.1.tables_read().cloned().collect())
            .unwrap_or_default();
        (columns, read, lowered)
    }

    /// The columns of the table `source` names, which the relation the
    /// statement starting at `at` of the script `sql` makes `LIKE` it
    /// copies: names, types, NULL-ability and tags, nothing of any value;
    /// and whether they are every column it has.
    fn like_columns(
        &self,
        source: &ast::AstObjectRef,
        sql: &str,
        session: &ir::SessionContext,
        at: u32,
    ) -> Option<LikeColumns> {
        let source = ddl_target_table(&ir::lower_ddl::target_from_name(source, sql)?);
        let relations = self.relations.at(at);
        let table = relations.catalogued_table(self.catalog, &source, session)?;
        let every = relations.lists_every_column(table)
            && self
                .catalog
                .is_none_or(|catalog| catalog.listed_columns(table).is_some());
        (!table.columns.is_empty()).then(|| LikeColumns {
            columns: table.columns.clone(),
            every,
            in_order: table.columns_in_order,
        })
    }

    /// What the statement `lowered` holds, the statement starting at `at`,
    /// writes into each relation it writes rows into, the relation named
    /// as written: rows an `INSERT` adds, or puts in place of every row
    /// where it overwrites, by column where reasoning knows their values
    /// and the relation is one the script holds; the columns an `UPDATE`
    /// or a `MERGE` changes, a `MERGE` that inserts adding rows not known;
    /// rows not known a multi-table `INSERT` adds to each of its targets;
    /// `None` for a relation it only removes rows from.
    fn written_rows(
        &self,
        lowered: &LoweredQuery,
        session: &ir::SessionContext,
        at: u32,
    ) -> Vec<StatementWrite> {
        let (plan, known, bindings, ..) = lowered;
        let mut writes = Vec::new();
        plan_writes(plan, &mut writes);
        if writes.is_empty() {
            return Vec::new();
        }
        let relations = self.relations.at(at);
        let functions = self.functions.at(at);
        // A column a write names is named as written.
        let name = |column: &ir::ColumnId| {
            bindings.get(*column).map(|binding| {
                IdentKey::new_as(&binding.display_name, ir::normalize::NameKind::Column)
            })
        };
        // Reasoning reads the rows only once, for a relation the script holds.
        let reasoning = std::cell::OnceCell::new();
        writes
            .into_iter()
            .map(|write| match write {
                PlanWrite::Insert {
                    target,
                    target_columns,
                    source,
                    overwrite,
                    on_conflict,
                    kind,
                } => {
                    let held = relations.holds(self.catalog, target, session);
                    let rows = match source {
                        ir::InsertSource::Query(body) | ir::InsertSource::Values(body)
                            if held && !target_columns.is_empty() && on_conflict.is_none() =>
                        {
                            let reasoning: &dyn facts::reasoning::QueryReasoning = &**reasoning
                                .get_or_init(|| {
                                    self.reasoning.for_query(facts::reasoning::QueryInputs {
                                        plan,
                                        bindings,
                                        catalog: Some(known),
                                        function_catalog: functions,
                                        source: self.sql,
                                    })
                                });
                            let outputs = body.positional_columns();
                            let columns = target_columns
                                .iter()
                                .zip(&outputs.known)
                                .filter_map(|(column, output)| {
                                    Some((name(column)?, made_value(reasoning, body, *output)))
                                })
                                .collect();
                            catalog::WrittenRows::Known {
                                columns,
                                replaces: overwrite,
                            }
                        }
                        ir::InsertSource::Query(_)
                        | ir::InsertSource::Values(_)
                        | ir::InsertSource::DefaultValues => catalog::WrittenRows::Unknown,
                    };
                    StatementWrite {
                        target: target.clone(),
                        rows: Some(rows),
                        events: kind.events(),
                        updated: conflict_updated(on_conflict, &name),
                        only: false,
                    }
                }
                PlanWrite::Update {
                    target,
                    assignments,
                    only,
                } => {
                    let columns = assignments
                        .iter()
                        .flat_map(|assignment| &assignment.columns)
                        .filter_map(name)
                        .collect();
                    StatementWrite {
                        target: target.clone(),
                        rows: Some(catalog::WrittenRows::Assigned(columns)),
                        events: catalog::WriteKind::Update.events(),
                        updated: assigned_columns(assignments, &name),
                        only,
                    }
                }
                PlanWrite::Merge {
                    target,
                    branches,
                    only,
                } => StatementWrite {
                    target: target.clone(),
                    rows: Some(merge_written(branches, &name)),
                    events: merge_events(branches),
                    updated: merge_updated(branches, &name),
                    only,
                },
                PlanWrite::Rows { target } => StatementWrite {
                    target: target.clone(),
                    rows: Some(catalog::WrittenRows::Unknown),
                    events: catalog::WriteKind::Insert.events(),
                    updated: catalog::UpdatedColumns::NONE,
                    only: false,
                },
                PlanWrite::Removes { target } => StatementWrite {
                    target: target.clone(),
                    rows: None,
                    events: catalog::WriteKind::Delete.events(),
                    updated: catalog::UpdatedColumns::NONE,
                    only: false,
                },
            })
            .collect()
    }

    /// Record what an `EXEC sp_rename` renames ([`ProcedureRename`]); a
    /// table it may rename in a way not read has columns not read.
    fn record_procedure_rename(
        &mut self,
        rename: ProcedureRename,
        site: catalog::RelationSite<'_>,
    ) {
        use catalog::RelationEdit;
        use ir::ddl_plan::DdlSchemaMutation;
        let unread = [DdlSchemaMutation::ColumnsUnread];
        match rename {
            ProcedureRename::Table { from, to } => {
                let to = ddl_target_table(&to);
                let edit = RelationEdit::RenameTo {
                    to: &to,
                    mutations: &[],
                };
                self.edit(&ddl_target_table(&from), edit, site);
            }
            ProcedureRename::Column { table, from, to } => {
                let renamed = [DdlSchemaMutation::RenameColumn { from, to }];
                let edit = RelationEdit::Alter {
                    mutations: &renamed,
                    dropped: &[],
                    added: &[],
                    column_names: false,
                };
                self.edit(&ddl_target_table(&table), edit, site);
            }
            ProcedureRename::Unread(tables) => {
                for table in tables {
                    let edit = RelationEdit::Alter {
                        mutations: &unread,
                        dropped: &[],
                        added: &[],
                        column_names: false,
                    };
                    self.edit(&ddl_target_table(&table), edit, site);
                }
            }
        }
    }
}

/// A write a statement's plan makes into a relation ([`plan_writes`]).
enum PlanWrite<'p> {
    /// The rows an `INSERT` adds, or puts in place of every row where it
    /// overwrites; values not known where it acts on a conflict.
    Insert {
        target: &'p crate::context::node_metadata::TableRef,
        target_columns: &'p [ir::ColumnId],
        source: &'p ir::InsertSource,
        overwrite: bool,
        on_conflict: Option<&'p ir::OnConflict>,
        kind: catalog::WriteKind,
    },
    /// The columns an `UPDATE` assigns, of the table alone where `only`.
    Update {
        target: &'p crate::context::node_metadata::TableRef,
        assignments: &'p [ir::Assignment],
        only: bool,
    },
    /// What the branches of a `MERGE` write, into the table alone where
    /// `only`.
    Merge {
        target: &'p crate::context::node_metadata::TableRef,
        branches: &'p [ir::MergeBranch],
        only: bool,
    },
    /// Rows whose values are not read: those a multi-table `INSERT` adds
    /// to each of its targets.
    Rows {
        target: &'p crate::context::node_metadata::TableRef,
    },
    /// Rows a `DELETE` removes: no row is written, and what held of every
    /// row holds of those left.
    Removes {
        target: &'p crate::context::node_metadata::TableRef,
    },
}

/// The names a statement gives a table or a column beyond its own
/// ([`statement_effect`]).
#[derive(Debug, Clone, Copy)]
enum StatementEffect<'s> {
    /// Gives none.
    Nothing,
    /// Makes a relation ([`Made`]).
    Defines(Made<'s>),
    /// Changes a relation's schema: the renames and swaps it makes.
    Alters,
    /// Runs SQL text: each statement of a text read whole.
    RunsText,
    /// Calls a routine: the rename the dialect's rename routine makes.
    Calls,
    /// Has a task run the statement it holds: that statement's effect.
    Runs(&'s ast::AstStmt),
    /// Evaluates values ([`Held`]): the effect of each statement they hold.
    Holds(Held<'s>),
}

/// The values a statement evaluates, which may hold statements
/// (`LET rs RESULTSET := (EXECUTE IMMEDIATE :q)`): every statement written
/// in them, whether or not a variable keeps the value.
#[derive(Debug, Clone, Copy)]
enum Held<'s> {
    /// One value: `LET v := …`, `v := …`, `RETURN …`.
    Value(Option<&'s ast::AstExpr>),
    /// The default of each variable a `DECLARE` declares.
    Declared(&'s [ast::AstDeclaredVariable]),
    /// Each value `SET` gives.
    Values(&'s [ast::AstExpr]),
}

/// The relation a statement makes ([`StatementEffect::Defines`]).
#[derive(Debug, Clone, Copy)]
enum Made<'s> {
    /// A table: the values its query writes, the rows it takes from
    /// another relation ([`made_rows`]).
    Table(MadeTable<'s>),
    /// A relation showing its query's columns: a view, a materialized view,
    /// a dynamic table.
    View,
    /// A synonym for another relation.
    Synonym(&'s ast::AstCreateSynonym),
    /// A stream on a table or a view, which shows its columns.
    Stream(&'s ast::AstCreateStream),
}

/// The statement making a table ([`Made::Table`]).
#[derive(Debug, Clone, Copy)]
enum MadeTable<'s> {
    /// `CREATE TABLE`.
    Create(&'s ast::AstCreateTable),
    /// `CACHE TABLE`.
    Cache,
    /// BigQuery `CREATE SNAPSHOT TABLE`.
    Snapshot,
}

/// The effect of `stmt`, a statement of `sql`, beside the bodies it holds
/// ([`ast::AstStmt::bodies`]), whose statements each state their own.
/// Every statement is listed, so a new one fails the build until its effect
/// is stated.
fn statement_effect<'s>(stmt: &'s ast::AstStmt, sql: &str) -> StatementEffect<'s> {
    use ast::AstStmt as S;
    match stmt {
        S::Select { .. }
        | S::SetSelect { .. }
        | S::ValuesQuery { .. }
        | S::PipeQuery { .. }
        | S::Insert { .. }
        | S::ReplaceInto { .. }
        | S::MultiInsert { .. }
        | S::Update { .. }
        | S::Delete { .. }
        | S::Merge { .. }
        | S::Explain { .. }
        | S::Perform { .. }
        | S::MysqlDo { .. }
        | S::PipeChain { .. } => StatementEffect::Nothing,
        S::CreateTable(table) => StatementEffect::Defines(Made::Table(MadeTable::Create(table))),
        S::CacheTable { .. } => StatementEffect::Defines(Made::Table(MadeTable::Cache)),
        S::BqCreateSnapshotTable { .. } => {
            StatementEffect::Defines(Made::Table(MadeTable::Snapshot))
        }
        S::CreateView { .. } | S::CreateDynamicTable { .. } => StatementEffect::Defines(Made::View),
        S::CreateStream(stream) => StatementEffect::Defines(Made::Stream(stream)),
        S::CreateSynonym(synonym) => StatementEffect::Defines(Made::Synonym(synonym)),
        S::AlterTable { .. }
        | S::AlterView { .. }
        | S::AlterMaterializedView { .. }
        | S::AlterDynamicTable { .. }
        | S::MysqlRenameTable { .. }
        | S::AlterSchema { .. }
        | S::AlterDatabase { .. } => StatementEffect::Alters,
        S::ExecuteImmediate { .. } | S::PgPrepare { .. } => StatementEffect::RunsText,
        S::Call { .. } | S::ExecuteTask { .. } => StatementEffect::Calls,
        // Text the run does not read, a load, and a routine, trigger, event,
        // task or block: what a body holds is read statement by statement
        // ([`ast::AstStmt::bodies`]).
        S::MssqlBulkInsert { .. }
        | S::CopyIntoTable { .. }
        | S::RedshiftCopy { .. }
        | S::BqLoadData { .. }
        | S::MysqlLoadData { .. }
        | S::Restore { .. }
        | S::OpaqueContent { .. }
        | S::Error { .. }
        | S::ClauseFragment { .. }
        | S::JinjaPlaceholder { .. }
        | S::JinjaConditionalStmt { .. }
        | S::ExecuteImmediateFrom { .. }
        | S::PsqlGexec { .. }
        | S::PgExecute { .. }
        | S::MssqlRestore { .. }
        | S::CreateFlow { .. }
        | S::CreateProcedure { .. }
        | S::CreateFunction { .. }
        | S::CreateTableFunction { .. }
        | S::DoBlock { .. }
        | S::CreateMssqlTrigger { .. }
        | S::CreatePgTrigger { .. }
        | S::CreateMysqlTrigger { .. }
        | S::CreateEvent { .. }
        | S::CreateTask { .. }
        | S::CreateAlert { .. }
        | S::AlterEvent { .. }
        | S::PgSubscription { .. }
        | S::CreatePipe { .. }
        | S::AlterPipe { .. } => StatementEffect::Nothing,
        S::Let { expr, .. } | S::Assign { expr, .. } => {
            StatementEffect::Holds(Held::Value(Some(expr)))
        }
        S::Return { expr, .. } => StatementEffect::Holds(Held::Value(expr.as_deref())),
        S::Declare { variables, .. } => StatementEffect::Holds(Held::Declared(variables)),
        S::SetVariable { values, .. } => StatementEffect::Holds(Held::Values(values)),
        S::PgCopy { .. } => StatementEffect::Nothing,
        // `ALTER TASK … MODIFY AS` gives the task the statement it holds,
        // which the task runs.
        S::AlterTask(task) => match &task.action.kind {
            ast::AstAlterTaskActionKind::ModifyAs { body: Ok(body), .. } => {
                StatementEffect::Runs(body)
            }
            ast::AstAlterTaskActionKind::ModifyAs { body: Err(_), .. }
            | ast::AstAlterTaskActionKind::Unknown { .. } => StatementEffect::Nothing,
            ast::AstAlterTaskActionKind::Resume { .. }
            | ast::AstAlterTaskActionKind::Suspend { .. }
            | ast::AstAlterTaskActionKind::AddAfter { .. }
            | ast::AstAlterTaskActionKind::RemoveAfter { .. }
            | ast::AstAlterTaskActionKind::Set { .. }
            | ast::AstAlterTaskActionKind::SetTag { .. }
            | ast::AstAlterTaskActionKind::SetFinalize { .. }
            | ast::AstAlterTaskActionKind::Unset { .. }
            | ast::AstAlterTaskActionKind::UnsetTag { .. }
            | ast::AstAlterTaskActionKind::UnsetFinalize { .. }
            | ast::AstAlterTaskActionKind::ModifyWhen { .. }
            | ast::AstAlterTaskActionKind::RemoveWhen { .. } => StatementEffect::Nothing,
        },
        // `EXEC (…)` and `sp_executesql` run text; any other `EXEC` calls.
        S::MssqlExec { .. } => match ir::dynamic_sql::sql_run(stmt, sql) {
            Some(_) => StatementEffect::RunsText,
            None => StatementEffect::Calls,
        },
        S::SqlcmdCommand { .. } => StatementEffect::Nothing,
        // Names none.
        S::GoBatchSeparator { .. }
        | S::Reconfigure { .. }
        | S::MssqlServerCommand { .. }
        | S::MssqlExecuteAs { .. }
        | S::MssqlRevert { .. }
        | S::MssqlAuditDdl { .. }
        | S::MssqlEventDdl { .. }
        | S::MssqlSecurityObjectDdl { .. }
        | S::MssqlTryCatch { .. }
        | S::MssqlIf { .. }
        | S::MssqlWhile { .. }
        | S::MssqlPrint { .. }
        | S::MssqlThrow { .. }
        | S::MssqlRaiserror { .. }
        | S::MssqlSetOption { .. }
        | S::MysqlSet { .. }
        | S::MysqlUnlockTables { .. }
        | S::MssqlWaitfor { .. }
        | S::MssqlGoto { .. }
        | S::MssqlLabel { .. }
        | S::DropMssqlTrigger { .. }
        | S::MssqlTriggerState { .. }
        | S::Savepoint { .. }
        | S::MssqlCreateExternalModel { .. }
        | S::MssqlCreateExternalDataSource { .. }
        | S::MssqlAlterExternalDataSource { .. }
        | S::CreateForeignServer { .. }
        | S::AlterForeignServer { .. }
        | S::MssqlAlterServerConfiguration { .. }
        | S::CreateUserMapping { .. }
        | S::AlterUserMapping { .. }
        | S::DropUserMapping { .. }
        | S::CreateForeignTable { .. }
        | S::ImportForeignSchema { .. }
        | S::MssqlAlterExternalModel { .. }
        | S::MssqlDropExternalModel { .. }
        | S::MssqlCreateVectorIndex { .. }
        | S::CreateStage { .. }
        | S::CreateRowAccessPolicy { .. }
        | S::CreateMaskingPolicy { .. }
        | S::CreateNetworkPolicy { .. }
        | S::CreateSessionPolicy { .. }
        | S::CreateAuthenticationPolicy { .. }
        | S::CreateApiIntegration { .. }
        | S::CreateNotificationIntegration { .. }
        | S::CreatePasswordPolicy { .. }
        | S::CreateAggregationPolicy { .. }
        | S::CreateProjectionPolicy { .. }
        | S::CreateStorageIntegration { .. }
        | S::AlterRowAccessPolicy { .. }
        | S::AlterMaskingPolicy { .. }
        | S::AlterNetworkPolicy { .. }
        | S::AlterSessionPolicy { .. }
        | S::AlterSession { .. }
        | S::AlterAuthenticationPolicy { .. }
        | S::AlterUser { .. }
        | S::AlterAccount { .. }
        | S::AlterApiIntegration { .. }
        | S::AlterNotificationIntegration { .. }
        | S::CreateShare { .. }
        | S::AlterShare { .. }
        | S::CreateDatashare { .. }
        | S::AlterDatashare { .. }
        | S::CreateSecurityIntegration { .. }
        | S::AlterSecurityIntegration { .. }
        | S::CreateCatalogIntegration { .. }
        | S::AlterCatalogIntegration { .. }
        | S::CreateMcpServer { .. }
        | S::CreateExternalMcpServer { .. }
        | S::AlterReplicationGroup { .. }
        | S::AlterFailoverGroup { .. }
        | S::AlterPasswordPolicy { .. }
        | S::AlterAggregationPolicy { .. }
        | S::AlterProjectionPolicy { .. }
        | S::AlterStorageIntegration { .. }
        | S::AlterFunction { .. }
        | S::AlterProcedure { .. }
        | S::AlterStage { .. }
        | S::Show { .. }
        | S::Describe { .. }
        | S::Use { .. }
        | S::Truncate { .. }
        | S::Drop { .. }
        | S::DropRowAccessPolicy { .. }
        | S::DropAllRowAccessPolicies { .. }
        | S::DropMaskingPolicy { .. }
        | S::DropNetworkPolicy { .. }
        | S::DropSessionPolicy { .. }
        | S::DropAuthenticationPolicy { .. }
        | S::DropApiIntegration { .. }
        | S::DropNotificationIntegration { .. }
        | S::DropPasswordPolicy { .. }
        | S::DropAggregationPolicy { .. }
        | S::DropProjectionPolicy { .. }
        | S::DropStorageIntegration { .. }
        | S::DropTask { .. }
        | S::CreateWarehouse { .. }
        | S::AlterWarehouse { .. }
        | S::DropWarehouse { .. }
        | S::DropPipe { .. }
        | S::CreateTag { .. }
        | S::AlterTag { .. }
        | S::UndropTag { .. }
        | S::CreateFileFormat { .. }
        | S::AlterFileFormat { .. }
        | S::CreateSecret { .. }
        | S::AlterSecret { .. }
        | S::CreateNetworkRule { .. }
        | S::AlterNetworkRule { .. }
        | S::CreateResourceMonitor { .. }
        | S::AlterResourceMonitor { .. }
        | S::CreateComputePool { .. }
        | S::AlterComputePool { .. }
        | S::CreateGitRepository { .. }
        | S::AlterGitRepository { .. }
        | S::CreateImageRepository { .. }
        | S::AlterImageRepository { .. }
        | S::CreateStreamlit { .. }
        | S::AlterStreamlit { .. }
        | S::CreateService { .. }
        | S::AlterService { .. }
        | S::CreateNotebook { .. }
        | S::CreateSnapshot { .. }
        | S::AlterSnapshot { .. }
        | S::CreateContact { .. }
        | S::AlterContact { .. }
        | S::AlterNotebook { .. }
        | S::CreateSemanticView { .. }
        | S::AlterSemanticView { .. }
        | S::CreateCortexSearchService { .. }
        | S::AlterCortexSearchService { .. }
        | S::CreateApplication { .. }
        | S::AlterApplication { .. }
        | S::CreateApplicationPackage { .. }
        | S::AlterApplicationPackage { .. }
        | S::CreateListing { .. }
        | S::AlterListing { .. }
        | S::CreateManagedAccount { .. }
        | S::CreateAccount { .. }
        | S::StageFileCommand { .. }
        | S::AlterAlert { .. }
        | S::CreateJoinPolicy { .. }
        | S::AlterJoinPolicy { .. }
        | S::DropJoinPolicy { .. }
        | S::CreateDataMetricFunction { .. }
        | S::CreateReplicationFailoverGroup { .. }
        | S::CreateExternalAccessIntegration { .. }
        | S::AlterExternalAccessIntegration { .. }
        | S::DropExternalAccessIntegration { .. }
        | S::AlterStream { .. }
        | S::DropStream { .. }
        | S::CreateDatabase { .. }
        | S::DropDatabase { .. }
        | S::UndropDatabase { .. }
        | S::CreateSchema { .. }
        | S::DropSchema { .. }
        | S::UndropSchema { .. }
        | S::UndropTable { .. }
        | S::UndropType { .. }
        | S::MysqlCreateLoadableFunction { .. }
        | S::MysqlAdmin { .. }
        | S::CreateIndex { .. }
        | S::CommentOn { .. }
        | S::Vacuum { .. }
        | S::AnalyzeStmt { .. }
        | S::CreateType { .. }
        | S::AlterType { .. }
        | S::CreateExtension { .. }
        | S::CreateSequence { .. }
        | S::AlterSequence { .. }
        | S::AlterPgTrigger { .. }
        | S::DropPgTrigger { .. }
        | S::CreateDomain { .. }
        | S::AlterDomain { .. }
        | S::DropDomain { .. }
        | S::CreatePgPolicy { .. }
        | S::AlterPgPolicy { .. }
        | S::DropPgPolicy { .. }
        | S::AlterIndex { .. }
        | S::Reindex { .. }
        | S::PgDeallocate { .. }
        | S::Refresh { .. }
        | S::PgListen { .. }
        | S::PgNotify { .. }
        | S::PgUnlisten { .. }
        | S::PgLockTable { .. }
        | S::PgCreateRule { .. }
        | S::MssqlCreateRule { .. }
        | S::PgCreateAggregate { .. }
        | S::PgCreateOperator { .. }
        | S::PgAlterSystem { .. }
        | S::PgAlterTablespace { .. }
        | S::PgDropOwned { .. }
        | S::PgReassignOwned { .. }
        | S::PgDiscard { .. }
        | S::PgCluster { .. }
        | S::PgPublication { .. }
        | S::CreatePrincipal { .. }
        | S::AlterPrincipal { .. }
        | S::DropPrincipal { .. }
        | S::PgDropExtension { .. }
        | S::PgAlterRule { .. }
        | S::PgDropRule { .. }
        | S::PgAlterTableTriggerState { .. }
        | S::PgSet { .. }
        | S::PgDropSequence { .. }
        | S::PgDropType { .. }
        | S::PgDropIndex { .. }
        | S::PgCreateTablespace { .. }
        | S::PgDropTablespace { .. }
        | S::DbxCommand { .. }
        | S::BqExportData { .. }
        | S::BqAssert { .. }
        | S::BqDropSnapshotTable { .. }
        | S::BqCreateSearchIndex { .. }
        | S::BqDropSearchIndex { .. }
        | S::BqCreateVectorIndex { .. }
        | S::BqDropVectorIndex { .. }
        | S::BqAlterVectorIndex { .. }
        | S::BqCreateModel { .. }
        | S::BqAlterModel { .. }
        | S::BqExportModel { .. }
        | S::BqDropModel { .. }
        | S::Optimize { .. }
        | S::DescribeHistory { .. }
        | S::MssqlBackup { .. }
        | S::MssqlDbcc { .. }
        | S::MssqlKeyManagement { .. }
        | S::MssqlSecurityPolicy { .. }
        | S::MssqlKeyBackup { .. }
        | S::MssqlAssembly { .. }
        | S::MssqlAddSignature { .. }
        | S::MssqlSetuser { .. }
        | S::MssqlAlterServiceMasterKey { .. }
        | S::PgAlterDefaultPrivileges { .. }
        | S::UncacheTable { .. }
        | S::RepairTable { .. }
        | S::CreateCatalog { .. }
        | S::AlterCatalog { .. }
        | S::DropCatalog { .. }
        | S::CreateVolume { .. }
        | S::AlterVolume { .. }
        | S::DropVolume { .. }
        | S::CreateExternalLocation { .. }
        | S::AlterExternalLocation { .. }
        | S::DropExternalLocation { .. }
        | S::CreateStorageCredential { .. }
        | S::AlterStorageCredential { .. }
        | S::DropStorageCredential { .. }
        | S::CreateConnection { .. }
        | S::AlterConnection { .. }
        | S::DropConnection { .. }
        | S::CreateExternalTable { .. }
        | S::CreateExternalSchema { .. }
        | S::Block { .. }
        | S::If { .. }
        | S::CaseStmt { .. }
        | S::DeclareTable { .. }
        | S::DeclareCursor { .. }
        | S::LetCursor { .. }
        | S::Raise { .. }
        | S::Signal { .. }
        | S::Resignal { .. }
        | S::GetDiagnostics { .. }
        | S::DeclareCondition { .. }
        | S::DeclareHandler { .. }
        | S::For { .. }
        | S::ForEach { .. }
        | S::While { .. }
        | S::Repeat { .. }
        | S::Loop { .. }
        | S::Await { .. }
        | S::Cancel { .. }
        | S::Break { .. }
        | S::Continue { .. }
        | S::Null { .. }
        | S::OpenCursor { .. }
        | S::FetchCursor { .. }
        | S::CloseCursor { .. }
        | S::CreateExternalFunction { .. }
        | S::BeginTransaction { .. }
        | S::Commit { .. }
        | S::Rollback { .. }
        | S::CopyIntoLocation { .. }
        | S::Unload { .. }
        | S::Grant { .. }
        | S::Revoke { .. }
        | S::Deny { .. }
        | S::AlterAuthorization { .. } => StatementEffect::Nothing,
    }
}

/// Each write `plan`, a statement's plan, makes into a relation: its own
/// and each data-modifying CTE's. The statement an `EXPLAIN ANALYZE` runs
/// is a statement of its own. Every variant is listed, so a new one that
/// writes breaks the build.
fn plan_writes<'p>(plan: &'p ir::RelPlan, writes: &mut Vec<PlanWrite<'p>>) {
    use ir::RelPlan;
    match plan {
        RelPlan::Insert {
            target,
            target_columns,
            source,
            on_conflict,
            overwrite,
            replace_into,
            ..
        } => writes.push(PlanWrite::Insert {
            target,
            target_columns,
            source,
            overwrite: matches!(overwrite, Some(ir::OverwriteScope::Table)),
            on_conflict: on_conflict.as_ref(),
            kind: insert_kind(*replace_into, overwrite.is_some(), on_conflict.as_ref()),
        }),
        RelPlan::Update {
            target,
            assignments,
            only,
            ..
        } => writes.push(PlanWrite::Update {
            target,
            assignments,
            only: only.is_some(),
        }),
        RelPlan::Merge {
            target,
            branches,
            only,
            ..
        } => writes.push(PlanWrite::Merge {
            target,
            branches,
            only: only.is_some(),
        }),
        RelPlan::MultiInsert {
            unconditional_clauses,
            when_clauses,
            else_clauses,
            ..
        } => {
            let targets = unconditional_clauses
                .iter()
                .chain(when_clauses.iter().flat_map(|when| &when.targets))
                .chain(else_clauses);
            for into in targets {
                writes.push(PlanWrite::Rows {
                    target: &into.target,
                });
            }
        }
        RelPlan::Delete { target, .. } => writes.push(PlanWrite::Removes { target }),
        RelPlan::WithScope { ctes, body, .. } => {
            for cte in ctes {
                match &cte.body {
                    ir::CteBody::NonRecursive(body) => plan_writes(body, writes),
                    ir::CteBody::Recursive { anchor, step, .. } => {
                        plan_writes(anchor, writes);
                        plan_writes(step, writes);
                    }
                }
            }
            plan_writes(body, writes);
        }
        RelPlan::Explain { .. } => {}
        // A query, or a relation made from one: no row is written.
        RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. }
        | RelPlan::ParseRecovery { .. }
        | RelPlan::Opaque { .. } => {}
    }
}

/// Whether `plan`, a node of a statement's plan, stands for text the
/// lowering read nothing of: text it could not structure or took for
/// ill-formed, or an opaque one whose reason means findings were lost, not
/// a statement the query path correctly declined.
fn reads_nothing(plan: &ir::RelPlan) -> bool {
    matches!(
        plan,
        ir::RelPlan::ParseRecovery { .. } | ir::RelPlan::InvalidInput { .. }
    ) || matches!(plan, ir::RelPlan::Opaque { reason, .. } if reason.indicates_lost_analysis())
}

/// Whether `plan` or a query in it, at any depth, [`reads_nothing`].
fn holds_unread_query(plan: &ir::RelPlan) -> bool {
    use ir::visitor::{walk_rel_plan, RelPlanVisitor};

    struct Unread(bool);

    impl<'p> RelPlanVisitor<'p> for Unread {
        fn visit_rel_plan(&mut self, plan: &'p ir::RelPlan) {
            self.0 |= reads_nothing(plan);
            walk_rel_plan(self, plan);
        }
    }

    let mut unread = Unread(false);
    unread.visit_rel_plan(plan);
    unread.0
}

/// What reading a statement's plan finds of the parts not read
/// ([`plan_runs`]).
#[derive(Default)]
struct PlanRuns {
    /// Part of it was not read: the parser recovered past it, or could not
    /// structure it.
    partial: bool,
    /// A value of it was not read, which may call a function.
    unread_value: bool,
}

/// What `plan`, a statement's plan, holds that is not read, at every depth
/// it runs; the statement an `EXPLAIN` holds is not read here.
fn plan_runs(plan: &ir::RelPlan) -> PlanRuns {
    use ir::visitor::{walk_rel_plan, walk_scalar_expr, RelPlanVisitor};

    struct Runs(PlanRuns);

    impl<'p> RelPlanVisitor<'p> for Runs {
        fn visit_rel_plan(&mut self, plan: &'p ir::RelPlan) {
            match plan_node_run(plan) {
                PlanNodeRun::Runs => walk_rel_plan(self, plan),
                PlanNodeRun::Partial => self.0.partial = true,
                PlanNodeRun::Shown => {}
            }
        }

        fn visit_scalar_expr(&mut self, expr: &'p ir::ScalarExpr) {
            match expr {
                ir::ScalarExpr::Opaque { .. } => self.0.unread_value = true,
                ir::ScalarExpr::FuncCall { .. }
                | ir::ScalarExpr::Column { .. }
                | ir::ScalarExpr::OuterRef { .. }
                | ir::ScalarExpr::Lit { .. }
                | ir::ScalarExpr::BinOp { .. }
                | ir::ScalarExpr::LogicalChain { .. }
                | ir::ScalarExpr::OperatorChain { .. }
                | ir::ScalarExpr::UnaryOp { .. }
                | ir::ScalarExpr::Case { .. }
                | ir::ScalarExpr::Cast { .. }
                | ir::ScalarExpr::InList { .. }
                | ir::ScalarExpr::Between { .. }
                | ir::ScalarExpr::Like { .. }
                | ir::ScalarExpr::Exists { .. }
                | ir::ScalarExpr::ScalarSubquery { .. }
                | ir::ScalarExpr::QuantifiedCmp { .. }
                | ir::ScalarExpr::RowCmp { .. }
                | ir::ScalarExpr::WindowFn { .. }
                | ir::ScalarExpr::FieldAccess { .. }
                | ir::ScalarExpr::Lambda { .. }
                | ir::ScalarExpr::PatternVarRef { .. } => {}
            }
            walk_scalar_expr(self, expr);
        }
    }

    let mut runs = Runs(PlanRuns::default());
    runs.visit_rel_plan(plan);
    runs.0
}

/// Whether a plan node runs what it holds ([`plan_node_run`]).
enum PlanNodeRun {
    Runs,
    /// The parser recovered past it, or could not structure it.
    Partial,
    /// It holds a statement it does not run as part of itself: one an
    /// `EXPLAIN` shows, or runs as a statement of its own (`ANALYZE`).
    Shown,
}

/// Whether `plan`, a node of a statement's plan, runs what it holds. Every
/// variant is listed, so a new one breaks the build.
fn plan_node_run(plan: &ir::RelPlan) -> PlanNodeRun {
    use ir::RelPlan;
    match plan {
        RelPlan::ParseRecovery { .. } | RelPlan::Opaque { .. } => PlanNodeRun::Partial,
        RelPlan::Explain { .. } => PlanNodeRun::Shown,
        RelPlan::Insert { .. }
        | RelPlan::Update { .. }
        | RelPlan::Merge { .. }
        | RelPlan::MultiInsert { .. }
        | RelPlan::Delete { .. }
        | RelPlan::WithScope { .. }
        | RelPlan::Scan { .. }
        | RelPlan::Values { .. }
        | RelPlan::CteRef { .. }
        | RelPlan::ModelRef { .. }
        | RelPlan::Project { .. }
        | RelPlan::Filter { .. }
        | RelPlan::Aggregate { .. }
        | RelPlan::Window { .. }
        | RelPlan::Join { .. }
        | RelPlan::SetOp { .. }
        | RelPlan::Sort { .. }
        | RelPlan::Limit { .. }
        | RelPlan::CreateAsQuery { .. }
        | RelPlan::CreateTableForm { .. }
        | RelPlan::DerivedTable { .. }
        | RelPlan::TableFunction { .. }
        | RelPlan::Lockstep { .. }
        | RelPlan::Unnest { .. }
        | RelPlan::Pivot { .. }
        | RelPlan::Unpivot { .. }
        | RelPlan::MatchRecognize { .. }
        | RelPlan::ConnectBy { .. }
        | RelPlan::TableSample { .. }
        | RelPlan::InvalidInput { .. } => PlanNodeRun::Runs,
    }
}

/// The routine a call naming `written` calls, each part normalized as a
/// routine's name a statement defines is ([`routine_identity`]).
fn called_identity(written: &str) -> facts::reasoning::TableIdentity {
    let mut parts = ir::lower_ddl::split_qualified(written);
    let name = parts.pop().unwrap_or_else(|| written.to_string());
    facts::reasoning::TableIdentity {
        name: IdentKey::new(&name),
        schema: parts.pop().as_deref().map(IdentKey::new),
        database: parts.pop().as_deref().map(IdentKey::new),
    }
}

/// A routine's name as `name` writes it, each part normalized.
fn routine_identity(
    name: &crate::context::node_metadata::TableRef,
) -> facts::reasoning::TableIdentity {
    facts::reasoning::TableIdentity {
        database: name.db.as_deref().map(IdentKey::new),
        schema: name.schema.as_deref().map(IdentKey::new),
        name: IdentKey::new(&name.name),
    }
}

/// The types of the parameters of the routine `stmt` defines that tell it
/// from another of its name: each but an `OUT` one's, as written, its
/// letters folded and its spaces gone; `None` where the statement defines
/// no routine so read, or a type is not written. With whether the
/// statement replaces the routine of its name and those types.
fn routine_signature(
    stmt: &ast::AstStmt,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> (Option<Vec<String>>, bool) {
    let Some(created) = ir::dynamic_sql::created_routine_parts(stmt) else {
        return (None, false);
    };
    (param_types(created.params, sql, dialect), created.replaces)
}

/// The types of `params`, a routine's parameters or the arguments a `DROP`
/// of one lists, that tell it from another of its name: each but an `OUT`
/// one's, as [`type_key`] reads it; `None` where a type is not written.
fn param_types(
    params: &[ast::AstProcedureParam],
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<Vec<String>> {
    params
        .iter()
        .filter(|param| match param.mode {
            ast::ProcedureParamMode::In
            | ast::ProcedureParamMode::InOut
            | ast::ProcedureParamMode::Variadic => true,
            ast::ProcedureParamMode::Out => false,
        })
        .map(|param| {
            let written = ir::utils::slice_span(sql, param.type_span?)?;
            Some(type_key(written, dialect))
        })
        .collect()
}

/// The type `written` names, as a routine's signature or a comparison of
/// two versions of a statement compares it: as written, its letters
/// folded and its spaces gone; of a type the dialect gives other names,
/// its name, then its length or precision as written (a precision written
/// alone with the scale the name implies for it), else the one the name
/// implies, and its array bounds as written
/// ([`dialect::Dialect::type_synonyms`]).
pub fn type_key(written: &str, dialect: &dyn dialect::Dialect) -> String {
    let folded = written.to_ascii_lowercase();
    // The words of the name, apart from what `(…)` and `[…]` hold.
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let (mut modifier, mut bounds) = (String::new(), String::new());
    let (mut parens, mut brackets) = (0usize, 0usize);
    for c in folded.chars() {
        if parens > 0 || c == '(' {
            parens = match c {
                '(' => parens + 1,
                ')' => parens.saturating_sub(1),
                _ => parens,
            };
            if !c.is_whitespace() {
                modifier.push(c);
            }
        } else if brackets > 0 || c == '[' {
            brackets = match c {
                '[' => brackets + 1,
                ']' => brackets.saturating_sub(1),
                _ => brackets,
            };
            if !c.is_whitespace() {
                bounds.push(c);
            }
        } else if c.is_whitespace() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    match dialect.type_synonym(&words.join(" ")) {
        Some(synonyms) => {
            let name: String = synonyms
                .name
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            // A precision written alone, of a type that takes a scale.
            let precision_alone = modifier
                .strip_prefix('(')
                .and_then(|inner| inner.strip_suffix(')'))
                .filter(|inner| !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()));
            let modifier = match (modifier.is_empty(), precision_alone) {
                (true, _) => synonyms.implied.to_string(),
                (false, Some(precision)) if !synonyms.scale.is_empty() => {
                    format!("({precision},{})", synonyms.scale)
                }
                (false, Some(_) | None) => modifier,
            };
            name + &modifier + &bounds
        }
        None => folded.chars().filter(|c| !c.is_whitespace()).collect(),
    }
}

/// The parameters of the routine `stmt` defines, in order, `sql` the
/// script's text; `None` for a statement that defines none.
fn routine_params(stmt: &ast::AstStmt, sql: &str) -> Option<Vec<catalog::RoutineParam>> {
    let created = ir::dynamic_sql::created_routine_parts(stmt)?;
    Some(
        created
            .params
            .iter()
            .map(|param| catalog::RoutineParam {
                name: param
                    .name_span
                    .and_then(|span| ir::utils::slice_span(sql, span))
                    .map(|name| IdentKey::new_as(name, ir::normalize::NameKind::Column)),
                assigns: match param.mode {
                    ast::ProcedureParamMode::Out | ast::ProcedureParamMode::InOut => true,
                    ast::ProcedureParamMode::In | ast::ProcedureParamMode::Variadic => false,
                },
            })
            .collect(),
    )
}

/// The kind of write an `INSERT` makes: one that replaces each row a
/// row it adds meets on a key (`replace_into`), one that puts its rows in
/// place of every row (`overwrite`), or one that acts on a conflict as
/// `on_conflict` says.
fn insert_kind(
    replace_into: bool,
    overwrite: bool,
    on_conflict: Option<&ir::OnConflict>,
) -> catalog::WriteKind {
    if replace_into {
        return catalog::WriteKind::Replace;
    }
    if overwrite {
        return catalog::WriteKind::Overwrite;
    }
    match on_conflict.map(|conflict| &conflict.action) {
        Some(
            ir::ConflictAction::DoUpdate { .. }
            | ir::ConflictAction::MySqlDuplicateKeyUpdate { .. },
        ) => catalog::WriteKind::InsertOrUpdate,
        Some(ir::ConflictAction::DoNothing) | None => catalog::WriteKind::Insert,
    }
}

/// The events the branches of a `MERGE` raise: each branch's.
fn merge_events(branches: &[ir::MergeBranch]) -> catalog::WriteEvents {
    branches
        .iter()
        .fold(catalog::WriteEvents::NONE, |events, branch| {
            let kind = match &branch.action {
                ir::MergeAction::Insert { .. }
                | ir::MergeAction::InsertStar { .. }
                | ir::MergeAction::InsertAllByName { .. } => catalog::WriteKind::Insert,
                ir::MergeAction::Update { .. }
                | ir::MergeAction::UpdateSetStar { .. }
                | ir::MergeAction::UpdateAllByName { .. } => catalog::WriteKind::Update,
                ir::MergeAction::Delete => catalog::WriteKind::Delete,
                ir::MergeAction::DoNothing => return events,
            };
            events.union(kind.events())
        })
}

/// A write a statement makes into a relation ([`RelationReading::written_rows`]).
struct StatementWrite {
    /// The relation, named as written.
    target: crate::context::node_metadata::TableRef,
    /// The rows written; `None` where rows are only removed.
    rows: Option<catalog::WrittenRows>,
    /// The events the write raises.
    events: catalog::WriteEvents,
    /// The columns its update assigns.
    updated: catalog::UpdatedColumns,
    /// It writes the table alone, none of its children (`ONLY`).
    only: bool,
}

/// The columns `assignments` assign, `name` naming each; not read where a
/// column has no name.
fn assigned_columns(
    assignments: &[ir::Assignment],
    name: &dyn Fn(&ir::ColumnId) -> Option<IdentKey>,
) -> catalog::UpdatedColumns {
    let mut columns = Vec::new();
    for column in assignments
        .iter()
        .flat_map(|assignment| &assignment.columns)
    {
        match name(column) {
            Some(column) => columns.push(column),
            None => return catalog::UpdatedColumns::Unknown,
        }
    }
    catalog::UpdatedColumns::Named(columns)
}

/// The columns an `INSERT`'s update on a conflict assigns (`ON CONFLICT
/// … DO UPDATE`, `ON DUPLICATE KEY UPDATE`): none without one.
fn conflict_updated(
    on_conflict: Option<&ir::OnConflict>,
    name: &dyn Fn(&ir::ColumnId) -> Option<IdentKey>,
) -> catalog::UpdatedColumns {
    match on_conflict.map(|conflict| &conflict.action) {
        Some(
            ir::ConflictAction::DoUpdate { assignments, .. }
            | ir::ConflictAction::MySqlDuplicateKeyUpdate { assignments },
        ) => assigned_columns(assignments, name),
        Some(ir::ConflictAction::DoNothing) | None => catalog::UpdatedColumns::NONE,
    }
}

/// The columns the branches of a `MERGE` that update assign; not read
/// where one sets every column.
fn merge_updated(
    branches: &[ir::MergeBranch],
    name: &dyn Fn(&ir::ColumnId) -> Option<IdentKey>,
) -> catalog::UpdatedColumns {
    let mut columns = Vec::new();
    for branch in branches {
        match &branch.action {
            ir::MergeAction::Update { assignments } => match assigned_columns(assignments, name) {
                catalog::UpdatedColumns::Named(named) => columns.extend(named),
                catalog::UpdatedColumns::Unknown => return catalog::UpdatedColumns::Unknown,
            },
            ir::MergeAction::UpdateSetStar { .. } | ir::MergeAction::UpdateAllByName { .. } => {
                return catalog::UpdatedColumns::Unknown
            }
            ir::MergeAction::Insert { .. }
            | ir::MergeAction::InsertStar { .. }
            | ir::MergeAction::InsertAllByName { .. }
            | ir::MergeAction::Delete
            | ir::MergeAction::DoNothing => {}
        }
    }
    catalog::UpdatedColumns::Named(columns)
}

/// What the branches of a `MERGE` write into its target, `name` naming
/// each column it writes: rows not known where a branch inserts, or sets
/// every column by name the catalog does not list; else the columns the
/// branches set.
fn merge_written(
    branches: &[ir::MergeBranch],
    name: &dyn Fn(&ir::ColumnId) -> Option<IdentKey>,
) -> catalog::WrittenRows {
    let mut assigned = Vec::new();
    for branch in branches {
        match &branch.action {
            ir::MergeAction::Insert { .. }
            | ir::MergeAction::InsertStar { .. }
            | ir::MergeAction::InsertAllByName { .. } => return catalog::WrittenRows::Unknown,
            ir::MergeAction::Update { assignments } => assigned.extend(
                assignments
                    .iter()
                    .flat_map(|assignment| &assignment.columns)
                    .filter_map(name),
            ),
            ir::MergeAction::UpdateSetStar { columns }
            | ir::MergeAction::UpdateAllByName { columns } => {
                if columns.is_empty() {
                    return catalog::WrittenRows::Unknown;
                }
                assigned.extend(columns.iter().filter_map(|column| name(&column.written)));
            }
            ir::MergeAction::Delete | ir::MergeAction::DoNothing => {}
        }
    }
    catalog::WrittenRows::Assigned(assigned)
}

/// The table the first branch of `stmt` runs only where it is absent, its
/// parts as written, each normalized: a T-SQL `IF OBJECT_ID('t'[, type]) IS
/// NULL`, or an `IF NOT EXISTS (SELECT … FROM sys.tables | sys.objects |
/// INFORMATION_SCHEMA.TABLES WHERE …)` naming the table by its name, and
/// its schema where one is written, or by `object_id = OBJECT_ID('t')`.
/// `None` for any other statement.
pub fn absence_guard(stmt: &ast::AstStmt, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstStmt::MssqlIf(branch) = stmt else {
        return None;
    };
    absent_table(&branch.condition, sql)
}

/// The table `condition` holds only where it is absent ([`absence_guard`]).
fn absent_table(condition: &ast::AstExpr, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    if let ast::AstExpr::Parenthesized { expr, .. } = condition {
        return absent_table(expr, sql);
    }
    if let ast::AstExpr::IsNull {
        expr,
        not_span: None,
        ..
    } = condition
    {
        return object_id_of(expr, sql);
    }
    if let ast::AstExpr::ExistsSubquery {
        subquery,
        negated: true,
        ..
    } = condition
    {
        return listed_table(subquery, sql);
    }
    None
}

/// The table `expr`, an `OBJECT_ID('t'[, type])`, names.
fn object_id_of(expr: &ast::AstExpr, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstExpr::FunctionCall {
        func_name, args, ..
    } = expr
    else {
        return None;
    };
    let function = ir::utils::slice_span(sql, func_name.span)?;
    if !crate::dialect::normalize_identifier(function).eq_ignore_ascii_case("object_id") {
        return None;
    }
    let ast::AstFunctionArg::Positional(name) = &**args.first()? else {
        return None;
    };
    table_written_in(name, sql)
}

/// The table the string literal `expr` writes the name of, its empty
/// parts not written (`tempdb..#t`).
fn table_written_in(expr: &ast::AstExpr, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstExpr::Literal {
        literal: ast::AstLiteral::String { span },
        ..
    } = expr
    else {
        return None;
    };
    let text = ir::span_extract::string_literal_value(ir::utils::slice_span(sql, *span)?)?;
    let parts = ir::lower::split_dotted_name(&text);
    let (name, qualifiers) = parts.split_last()?;
    let mut qualifiers = qualifiers
        .iter()
        .rev()
        .map(|part| Some(part.as_str()).filter(|part| !part.is_empty()));
    let schema = qualifiers.next().flatten();
    let database = qualifiers.next().flatten();
    Some(facts::reasoning::TableIdentity::from_components(
        database, schema, name,
    ))
}

/// The table `query`, a query of one catalog view of tables (`sys.tables`,
/// `sys.objects`, `INFORMATION_SCHEMA.TABLES`), lists where its filter
/// names it: by the view's name column and schema column equal to string
/// literals, or by `object_id = OBJECT_ID('t')`.
fn listed_table(query: &ast::AstStmt, sql: &str) -> Option<facts::reasoning::TableIdentity> {
    let ast::AstStmt::Select(select) = query else {
        return None;
    };
    let [from] = select.from.as_slice() else {
        return None;
    };
    let view = ir::lower_ddl::target_from_name(from.as_table_ref()?.source.named()?, sql)?;
    let is = |part: Option<&str>, name: &str| {
        part.is_some_and(|part| IdentKey::new(part) == IdentKey::new(name))
    };
    let (name_column, schema_column) = if is(view.schema.as_deref(), "sys")
        && (is(Some(&view.name), "tables") || is(Some(&view.name), "objects"))
    {
        ("name", None)
    } else if is(view.schema.as_deref(), "information_schema") && is(Some(&view.name), "tables") {
        ("table_name", Some("table_schema"))
    } else {
        return None;
    };
    let condition = &select.where_clause.as_ref()?.expr;
    let conjuncts: Vec<&ast::AstExpr> = if let ast::AstExpr::LogicalChain {
        operator: ast::LogicalChainOperator::And,
        operands,
        ..
    } = condition
    {
        operands.iter().map(|operand| &**operand).collect()
    } else if let ast::AstExpr::BinaryOp {
        operator: ast::BinaryOperator::And,
        left,
        right,
        ..
    } = condition
    {
        vec![&**left, &**right]
    } else {
        vec![condition]
    };
    let mut name = None;
    let mut schema = None;
    for conjunct in conjuncts {
        let ast::AstExpr::BinaryOp {
            operator: ast::BinaryOperator::Equal,
            left,
            right,
            ..
        } = conjunct
        else {
            continue;
        };
        let ast::AstExpr::Ident { column_ref, .. } = &**left else {
            continue;
        };
        let column = ir::utils::slice_span(sql, column_ref.name.span)?;
        if is(Some(column), "object_id") {
            if let Some(table) = object_id_of(right, sql) {
                return Some(table);
            }
        } else if is(Some(column), name_column) {
            name = table_written_in(right, sql).map(|table| table.name);
        } else if schema_column.is_some_and(|schema_column| is(Some(column), schema_column)) {
            schema = table_written_in(right, sql).map(|table| table.name);
        }
    }
    Some(facts::reasoning::TableIdentity {
        database: None,
        schema,
        name: name?,
    })
}

/// What a statement does to a relation that its DDL plan does not say
/// ([`change_beside_plan`]).
#[derive(Debug, Clone)]
pub enum ChangeBesidePlan {
    /// It makes the table `target` names: a T-SQL or PostgreSQL
    /// `SELECT … INTO t`, a PostgreSQL foreign table; `temporary` where the
    /// name is a T-SQL temporary table's.
    Makes {
        target: ir::ddl_plan::DdlTarget,
        temporary: bool,
    },
    /// A T-SQL `EXEC sp_rename`.
    Renames(ProcedureRename),
}

/// What T-SQL's `EXEC sp_rename objname, newname [, objtype]` renames, by
/// position or by name: a `COLUMN` renames the column `objname` ends in,
/// no type or `OBJECT` renames the table `objname` names, and any other
/// type renames no table or column.
#[derive(Debug, Clone)]
pub enum ProcedureRename {
    /// The table `from`, renamed `to`.
    Table {
        from: ir::ddl_plan::DdlTarget,
        to: ir::ddl_plan::DdlTarget,
    },
    /// The column `from` of `table`, renamed `to`.
    Column {
        table: ir::ddl_plan::DdlTarget,
        from: String,
        to: String,
    },
    /// A table or a column of one, each table it may be, renamed where an
    /// argument is not a literal.
    Unread(Vec<ir::ddl_plan::DdlTarget>),
}

/// What `stmt` does to a relation that its DDL plan does not say
/// ([`ChangeBesidePlan`]); `None` where it does nothing more.
pub fn change_beside_plan(stmt: &ast::AstStmt, sql: &str) -> Option<ChangeBesidePlan> {
    if let ast::AstStmt::MssqlExec(exec) = stmt {
        return procedure_rename(exec, sql).map(ChangeBesidePlan::Renames);
    }
    let (name, target) = created_beside_ddl_plan(stmt, sql)?;
    Some(ChangeBesidePlan::Makes {
        target,
        temporary: ir::table_plan::names_a_temporary_table(name),
    })
}

/// What `exec` renames, where it is an `EXEC sp_rename` that renames a
/// table or a column ([`ProcedureRename`]).
fn procedure_rename(exec: &ast::AstMssqlExec, sql: &str) -> Option<ProcedureRename> {
    use facts::ddl::{CallArgumentFacts, ValueKind};
    let procedure = exec
        .procedure_base_name_span
        .and_then(|span| ir::utils::slice_span(sql, span))?;
    if !crate::dialect::normalize_identifier(procedure).eq_ignore_ascii_case("sp_rename") {
        return None;
    }
    let args = facts::extract::project_call_arguments(
        exec.args.as_deref().unwrap_or_default(),
        sql,
        documented_routine(sql, exec.procedure_name_span),
    );
    let arg = |name: &str, position: u32| {
        args.iter()
            .find(|arg| arg.name.as_deref() == Some(name))
            .or_else(|| {
                args.iter()
                    .find(|arg| arg.name.is_none() && arg.position == position)
            })
    };
    let literal = |arg: &CallArgumentFacts| match arg.value_kind {
        ValueKind::StringLiteral => arg.value_literal.as_ref().map(|value| value.text.clone()),
        ValueKind::Number | ValueKind::Null | ValueKind::Variable | ValueKind::Other => None,
    };
    let object = arg("objname", 0).and_then(literal)?;
    let parts = ir::lower::split_dotted_name(&object);
    let new_name = arg("newname", 1).and_then(literal);
    // No type renames an object; a type not written as a literal is not
    // known. SQL Server compares the type without trailing spaces.
    let kind = match arg("objtype", 2) {
        None => Some(String::new()),
        Some(kind) => literal(kind).map(|kind| kind.trim_end_matches(' ').to_string()),
    };
    let table_of = |parts: &[String]| -> Option<ir::ddl_plan::DdlTarget> {
        let (name, qualifiers) = parts.split_last()?;
        let mut qualifiers = qualifiers.iter().rev();
        let schema = qualifiers.next().cloned();
        let db = qualifiers.next().cloned();
        Some(ir::ddl_plan::DdlTarget {
            name: name.clone(),
            schema,
            db,
            span: exec.span,
        })
    };
    let column_table = parts
        .split_last()
        .and_then(|(column, table)| Some((column.clone(), table_of(table)?)));
    match kind.as_deref() {
        Some("column") => {
            let (column, table) = column_table?;
            Some(match new_name {
                Some(to) => ProcedureRename::Column {
                    table,
                    from: column,
                    to,
                },
                None => ProcedureRename::Unread(vec![table]),
            })
        }
        Some("" | "object") => {
            let table = table_of(&parts)?;
            Some(match new_name {
                Some(to) => ProcedureRename::Table {
                    to: ir::ddl_plan::DdlTarget {
                        name: to,
                        ..table.clone()
                    },
                    from: table,
                },
                None => ProcedureRename::Unread(vec![table]),
            })
        }
        Some(_) => None,
        // Either the table `objname` names or the one its column is of.
        None => {
            let tables: Vec<_> = table_of(&parts)
                .into_iter()
                .chain(column_table.map(|(_, table)| table))
                .collect();
            (!tables.is_empty()).then_some(ProcedureRename::Unread(tables))
        }
    }
}

/// The relation `stmt` creates that its DDL plan does not name as one, by
/// the name written and its target: the table a T-SQL or PostgreSQL
/// `SELECT … INTO t` creates, and a PostgreSQL foreign table.
fn created_beside_ddl_plan<'s>(
    stmt: &'s ast::AstStmt,
    sql: &str,
) -> Option<(&'s ast::AstObjectRef, ir::ddl_plan::DdlTarget)> {
    let name = if let ast::AstStmt::Select(select) = stmt {
        let ast::AstSelectIntoTarget::NewTable(into) = select.into_target.as_deref()? else {
            return None;
        };
        &*into.name
    } else if let ast::AstStmt::CreateForeignTable(foreign) = stmt {
        &foreign.name
    } else {
        return None;
    };
    let target = ir::lower_ddl::target_from_name(name, sql)?;
    Some((name, target))
}

/// The table the name `written` writes, `server.database.schema.name`
/// read from the right; `None` for a name of no part.
fn written_table_name(written: &str) -> Option<crate::context::node_metadata::TableRef> {
    let parts = ir::lower_ddl::split_qualified(written.trim());
    let mut parts = parts.into_iter().rev();
    let name = parts.next().filter(|name| !name.is_empty())?;
    let mut table = crate::context::node_metadata::TableRef::new(name);
    table.schema = parts.next();
    table.db = parts.next();
    table.server = parts.next();
    Some(table)
}

/// The table reference a DDL target names, its parts as written, where
/// they are written.
fn ddl_target_table(target: &ir::ddl_plan::DdlTarget) -> crate::context::node_metadata::TableRef {
    crate::context::node_metadata::TableRef {
        server: None,
        db: target.db.clone(),
        schema: target.schema.clone(),
        name: target.name.clone(),
        span: Some(target.span),
        unknown: None,
    }
}

/// The table or view `stream` is on, as written.
fn streamed_table(
    stream: &ast::AstCreateStream,
    sql: &str,
) -> Option<crate::context::node_metadata::TableRef> {
    let target = ir::lower_ddl::target_from(stream.source_name_span?, sql)?;
    Some(ddl_target_table(&target))
}

/// The table `stmt`, a `CREATE TABLE … CLONE`, copies.
fn cloned_table(stmt: &ast::AstStmt, sql: &str) -> Option<crate::context::node_metadata::TableRef> {
    let ast::AstStmt::CreateTable(table) = stmt else {
        return None;
    };
    let target = ir::lower_ddl::target_from_name(table.clone_source.as_ref()?, sql)?;
    Some(ddl_target_table(&target))
}

/// The table whose columns the table `made`, made by a statement of `sql`,
/// has under their names: the source of a clone it names.
fn clone_source(made: MadeTable<'_>, sql: &str) -> Option<crate::context::node_metadata::TableRef> {
    match made {
        MadeTable::Create(table) => match table.variant {
            ast::AstCreateTableVariant::Clone => table
                .clone_source
                .as_ref()
                .and_then(|source| ir::lower_ddl::target_from_name(source, sql))
                .map(|source| ddl_target_table(&source)),
            ast::AstCreateTableVariant::Copy
            | ast::AstCreateTableVariant::FromArchive
            | ast::AstCreateTableVariant::FromSnapshotSet
            | ast::AstCreateTableVariant::Plain
            | ast::AstCreateTableVariant::Like
            | ast::AstCreateTableVariant::Ctas
            | ast::AstCreateTableVariant::UsingTemplate => None,
        },
        MadeTable::Cache | MadeTable::Snapshot => None,
    }
}

/// What a select item writes of its column's name
/// ([`query_output_columns`]).
enum ItemName {
    /// The name, as written: the item's alias, or the column it reads bare.
    Written(String),
    /// A star: each column it gives is named as the column it reads.
    Star,
    /// No name: an alias written as a string, or any other item.
    Unwritten,
}

/// The span of `item`, a select item, and what it writes of its column's
/// name. `None` for an item a template writes.
fn item_name(
    item: &ast::ProjectionItem,
    sql: &str,
    dialect: &dyn dialect::Dialect,
) -> Option<(lexer::token::Span, ItemName)> {
    let ast::ProjectionItemKind::SelectItem(item) = &item.kind else {
        return None;
    };
    let star = matches!(
        item.expr,
        ast::AstExpr::UnqualifiedStar { .. }
            | ast::AstExpr::QualifiedStar { .. }
            | ast::AstExpr::QualifiedStarFromExpr { .. }
    );
    if star {
        return Some((item.span, ItemName::Star));
    }
    let written = || {
        if item.assign_target.is_some() {
            return None;
        }
        let name = match (
            item.alias.as_ref().and_then(ast::AstSelectAlias::name),
            &item.expr,
        ) {
            (Some(alias), _) => alias,
            (None, ast::AstExpr::Ident { column_ref, .. }) => &column_ref.name,
            (None, _) => return None,
        };
        if name.templated.is_some() || name.kind != ast::AstIdentifierKind::Name {
            return None;
        }
        let written = ir::utils::slice_span(sql, name.span)?;
        // An alias written as a string (`AS 'x'`) names the column by its
        // value, not as a name is written.
        let as_string = ir::normalize::normalize_string_name(written, dialect)
            != dialect::normalize_identifier_as(written, dialect::NameKind::Column);
        (!as_string).then(|| written.to_string())
    };
    let name = written().map_or(ItemName::Unwritten, ItemName::Written);
    Some((item.span, name))
}

/// A relation's query as the statement holding it lowers, with what
/// lowering learned of the catalog, and the reasoning over the statement
/// where a provider gives it.
struct LoweredBody<'p> {
    body: &'p ir::RelPlan,
    known: &'p ir::IndexedCatalogContext,
    bindings: &'p ir::BindingTable,
    reasoning: Option<&'p dyn facts::reasoning::QueryReasoning>,
}

/// A column a relation's query gives: its name, the tags of the
/// catalogued column an item reads bare, and what reasoning found of its
/// value. A column the select list names no way is named by its item's
/// text, which no name a reader writes matches.
struct QueryColumn {
    name: Option<catalog::CatalogIdent>,
    tags: Vec<catalog::CatalogTag>,
    value: catalog::MadeValue,
}

/// The columns a relation's query gives: by position, then those it lists
/// at positions it does not know.
struct QueryColumns {
    columns: Vec<QueryColumn>,
    /// How many of `columns`, from the first, are at their positions.
    placed: usize,
    /// Whether columns the query does not list may follow.
    open: bool,
}

/// The columns a statement gives the relation it creates
/// ([`declared_columns`]).
struct DeclaredColumns {
    columns: Vec<catalog::MadeColumn>,
    /// Whether they are every column a reader can name.
    every: bool,
    /// Whether they are in the relation's order, where they are every one.
    in_order: bool,
}

/// The name, as written, a star of `items` gives by `RENAME` to the column
/// it renames to `alias`.
fn renamed_as(
    items: &[ir::ProjectItem],
    alias: &IdentKey,
    sql: &str,
) -> Option<catalog::CatalogIdent> {
    items.iter().find_map(|item| {
        let ir::ProjectItem::Star(star) = item else {
            return None;
        };
        let rename = star.rename.iter().find(|rename| rename.to == *alias)?;
        let written = ir::utils::slice_span(sql, rename.to_span)?;
        Some(catalog::CatalogIdent::from_name(written))
    })
}

/// The column a star of `items` replaces by the item with output `output`,
/// where its `REPLACE` gives that item: the entry lowering left reading
/// the item's output.
fn replaced(items: &[ir::ProjectItem], output: ir::ColumnId) -> Option<&IdentKey> {
    items.iter().find_map(|item| {
        let ir::ProjectItem::Star(star) = item else {
            return None;
        };
        star.replace.iter().find_map(|entry| {
            let ir::ScalarExpr::Column { column, .. } = &entry.expr else {
                return None;
            };
            (*column == output).then_some(&entry.column)
        })
    })
}

/// `tag`, a column tag as a catalog context names it (one qualified name
/// and a value), as a catalog tag: the qualified name split back into its
/// database, schema and name at its last two dots.
fn catalog_tag(tag: &ir::TagRef) -> catalog::CatalogTag {
    let mut parts = tag.qualified_name.rsplitn(3, '.');
    let tag_name = parts.next().unwrap_or_default().to_string();
    let tag_schema = parts.next().map(str::to_string);
    let tag_database = parts.next().map(str::to_string);
    catalog::CatalogTag {
        tag_database,
        tag_schema,
        tag_name,
        tag_value: tag.value.clone(),
    }
}

/// The columns `query` returns, by position, named as the select list
/// names them (of a set operation, its first branch's): an item's alias or
/// the column an item that is a bare column reads, as written; each column
/// a star gives, named as its source names it or as the star's `RENAME`
/// names it; any other item by its text. `lowered` places them and gives
/// each its tags; where it is missing, the names the items write, carrying
/// no tag, and no name for any other item. `None` where a select list does
/// not name them by position, and without `lowered` for a star.
fn query_output_columns<'c>(
    query: &ast::AstStmt,
    sql: &str,
    lowered: Option<LoweredBody<'_>>,
    source: &dyn Fn(&crate::context::node_metadata::TableRef) -> Option<&'c catalog::CatalogTable>,
) -> Option<QueryColumns> {
    let mut first = query;
    while let ast::AstStmt::SetSelect(set) = first {
        first = &set.left;
    }
    let ast::AstStmt::Select(select) = first else {
        return None;
    };
    if select.projection.exclude.is_some() {
        return None;
    }
    let dialect = ir::normalize::dialect_in_force();
    let written: Vec<(lexer::token::Span, ItemName)> = match &select.projection.kind {
        ast::AstProjectionKind::Star(_) => vec![(select.projection.span, ItemName::Star)],
        ast::AstProjectionKind::Columns(items) => items
            .iter()
            .map(|item| item_name(item, sql, dialect.as_ref()))
            .collect::<Option<_>>()?,
    };
    let Some(lowered) = lowered else {
        let columns = written
            .into_iter()
            .map(|(_, name)| match name {
                ItemName::Written(name) => Some(QueryColumn {
                    name: Some(catalog::CatalogIdent::from_name(name)),
                    tags: Vec::new(),
                    value: catalog::MadeValue::default(),
                }),
                ItemName::Unwritten => Some(QueryColumn {
                    name: None,
                    tags: Vec::new(),
                    value: catalog::MadeValue::default(),
                }),
                ItemName::Star => None,
            })
            .collect::<Option<Vec<_>>>()?;
        return Some(QueryColumns {
            placed: columns.len(),
            columns,
            open: false,
        });
    };
    let (input, items) = lowered.body.naming_select_at_root()?;
    let (placed, rest) = ir::schema::positioned_items(items);
    let outputs = lowered.body.positional_columns();
    // A first branch that places fewer columns than its set operation has
    // names those it places.
    let open = !outputs.lists_every_column() || placed.len() < outputs.known.len();
    // The items the naming select lists without placing name the columns
    // the query lists without placing, in the same order.
    let listed_items = match rest {
        ir::schema::Unplaced::Listed(listed) => listed,
        ir::schema::Unplaced::Nothing | ir::schema::Unplaced::Open => Vec::new(),
    };
    let at_positions = outputs.known.len().min(placed.len());
    // The column of a table `source` finds that `item` reads bare.
    let read = |item: &ir::ProjectExpr| -> Option<&'c catalog::CatalogColumn> {
        let ir::ScalarExpr::Column { column, .. } = item.as_written(input) else {
            return None;
        };
        let (table, key) = lowered.known.column_origin(*column)?;
        // A position has no catalog name.
        let name = key.name()?;
        source(table)?
            .columns
            .iter()
            .find(|held| IdentKey::new_as(&held.name.name, dialect::NameKind::Column) == *name)
    };
    let columns = outputs
        .columns()
        .zip(placed.iter().chain(&listed_items))
        .map(|(output, index)| {
            let ir::ProjectItem::Expr(item) = items.get(*index)? else {
                return None;
            };
            // The text lowering names the item's column by: its expression's,
            // or the name a star gives it.
            let text = || {
                lowered
                    .bindings
                    .get(item.output)
                    .map(|binding| catalog::CatalogIdent::from_name(binding.display_name.clone()))
            };
            // A star's column of no table (a join's merged column, a
            // reference's, a function's) as lowering names it: a merged
            // column by its folded name, spelled to read back as it.
            let of_no_table = || {
                let ir::ScalarExpr::Column { column, .. } = item.as_written(input) else {
                    return None;
                };
                let display = &lowered.bindings.get(item.output)?.display_name;
                let name = match &lowered.bindings.get(*column)?.origin {
                    ir::ColumnOrigin::Table { .. } | ir::ColumnOrigin::Unattributed { .. } => None,
                    ir::ColumnOrigin::Merged { .. } => {
                        ir::lower::written_as(&IdentKey::from_normalized(display.clone()))
                    }
                    ir::ColumnOrigin::Computed { .. }
                    | ir::ColumnOrigin::SetOp { .. }
                    | ir::ColumnOrigin::OuterRef { .. }
                    | ir::ColumnOrigin::RecursiveRef { .. } => Some(display.clone()),
                };
                name.map(catalog::CatalogIdent::from_name)
            };
            let name = match written.iter().find(|(span, _)| *span == item.span) {
                Some((_, ItemName::Written(name))) => Some(catalog::CatalogIdent::from_name(name)),
                // A column a star renames is named as its `RENAME` writes it,
                // one it replaces as the column its `REPLACE` entry replaces
                // (spelled as lowering names the item where the two agree),
                // whatever the replacement reads; a table's column the
                // catalog does not name has no name known.
                Some((_, ItemName::Star)) => match &item.alias {
                    Some(alias) => renamed_as(items, alias, sql).or_else(text),
                    None => match replaced(items, item.output) {
                        Some(column) => text()
                            .filter(|name| {
                                IdentKey::new_as(&name.name, dialect::NameKind::Column) == *column
                            })
                            .or_else(|| Some(catalog::CatalogIdent::from_name(column.as_str()))),
                        None => read(item)
                            .map(|held| held.name.clone())
                            .or_else(of_no_table),
                    },
                },
                Some((_, ItemName::Unwritten)) | None => text(),
            };
            let tags = read(item).map(|held| held.tags.clone()).unwrap_or_default();
            let value = lowered
                .reasoning
                .map(|reasoning| made_value(reasoning, lowered.body, output))
                .unwrap_or_default();
            Some(QueryColumn { name, tags, value })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(QueryColumns {
        placed: at_positions.min(columns.len()),
        columns,
        open,
    })
}

/// The columns of a table another is made `LIKE`.
struct LikeColumns {
    columns: Vec<catalog::CatalogColumn>,
    /// Whether they are every column it has.
    every: bool,
    /// Whether they are in its order.
    in_order: bool,
}

/// The columns of the primary key the table constraints of `table` declare,
/// each normalized.
fn declared_primary_key(table: &ast::AstCreateTable, sql: &str) -> Vec<IdentKey> {
    declared_keys(table, sql)
        .into_iter()
        .filter(|key| matches!(key.kind, catalog::CatalogConstraintKind::PrimaryKey))
        .flat_map(|key| key.columns)
        .map(|column| IdentKey::new_as(&column.name, ir::normalize::NameKind::Column))
        .collect()
}

/// The keys `table` declares: each column's own `PRIMARY KEY` or `UNIQUE`,
/// and each `PRIMARY KEY (…)` or `UNIQUE (…)` of its table constraints;
/// each column named as written.
fn declared_keys(table: &ast::AstCreateTable, sql: &str) -> Vec<catalog::CatalogConstraint> {
    let mut keys = Vec::new();
    for column in &table.columns {
        let (Some(kind), Some(name)) = (column.key, column.name_span) else {
            continue;
        };
        let Some(name) = ir::utils::slice_span(sql, name) else {
            continue;
        };
        let kind = match kind {
            ast::AstColumnKey::PrimaryKey => catalog::CatalogConstraintKind::PrimaryKey,
            ast::AstColumnKey::Unique => catalog::CatalogConstraintKind::Unique,
        };
        keys.push(catalog_key(kind, None, vec![name.to_string()]));
    }
    keys.extend(
        table
            .constraints
            .iter()
            .filter_map(|constraint| constraint.details.as_ref())
            .filter_map(|details| constraint_key(details, sql)),
    );
    keys
}

/// The keys `alter` adds: each `ADD [CONSTRAINT name] PRIMARY KEY (…)`,
/// `UNIQUE … (…)` or `FOREIGN KEY (…)`, each column named as written.
fn added_keys(alter: &ast::AstAlterTable, sql: &str) -> Vec<catalog::CatalogConstraint> {
    alter
        .actions
        .iter()
        .filter_map(|action| match &action.kind {
            ast::AstAlterTableActionKind::AddConstraint {
                details: Some(details),
                ..
            } => constraint_key(details, sql),
            ast::AstAlterTableActionKind::AddConstraint { details: None, .. }
            | ast::AstAlterTableActionKind::RenameTo { .. }
            | ast::AstAlterTableActionKind::RenameColumn { .. }
            | ast::AstAlterTableActionKind::ChangeColumn { .. }
            | ast::AstAlterTableActionKind::SwapWith { .. }
            | ast::AstAlterTableActionKind::AddColumn { .. }
            | ast::AstAlterTableActionKind::DropColumn { .. }
            | ast::AstAlterTableActionKind::AlterColumn { .. }
            | ast::AstAlterTableActionKind::AlterColumnList { .. }
            | ast::AstAlterTableActionKind::DropConstraint { .. }
            | ast::AstAlterTableActionKind::ClusterBy { .. }
            | ast::AstAlterTableActionKind::DropClusteringKey { .. }
            | ast::AstAlterTableActionKind::SuspendRecluster { .. }
            | ast::AstAlterTableActionKind::ResumeRecluster { .. }
            | ast::AstAlterTableActionKind::Set { .. }
            | ast::AstAlterTableActionKind::Unset { .. }
            | ast::AstAlterTableActionKind::AddRowAccessPolicy(_)
            | ast::AstAlterTableActionKind::DropRowAccessPolicy { .. }
            | ast::AstAlterTableActionKind::DropAllRowAccessPolicies { .. }
            | ast::AstAlterTableActionKind::SetRowFilter { .. }
            | ast::AstAlterTableActionKind::DropRowFilter { .. }
            | ast::AstAlterTableActionKind::SetAggregationPolicy { .. }
            | ast::AstAlterTableActionKind::UnsetAggregationPolicy { .. }
            | ast::AstAlterTableActionKind::SetJoinPolicy { .. }
            | ast::AstAlterTableActionKind::UnsetJoinPolicy { .. }
            | ast::AstAlterTableActionKind::SetColumnMaskingPolicy(_)
            | ast::AstAlterTableActionKind::UnsetColumnMaskingPolicy { .. }
            | ast::AstAlterTableActionKind::SetColumnMask { .. }
            | ast::AstAlterTableActionKind::AddColumnMasked { .. }
            | ast::AstAlterTableActionKind::DropColumnMask { .. }
            | ast::AstAlterTableActionKind::SetColumnProjectionPolicy(_)
            | ast::AstAlterTableActionKind::UnsetColumnProjectionPolicy { .. }
            | ast::AstAlterTableActionKind::SetTag { .. }
            | ast::AstAlterTableActionKind::UnsetTag { .. }
            | ast::AstAlterTableActionKind::SetColumnTag { .. }
            | ast::AstAlterTableActionKind::UnsetColumnTag { .. }
            | ast::AstAlterTableActionKind::AddSearchOptimization { .. }
            | ast::AstAlterTableActionKind::DropSearchOptimization { .. }
            | ast::AstAlterTableActionKind::SetDataMetricSchedule { .. }
            | ast::AstAlterTableActionKind::UnsetDataMetricSchedule { .. }
            | ast::AstAlterTableActionKind::AddDataMetricFunction { .. }
            | ast::AstAlterTableActionKind::DropDataMetricFunction { .. }
            | ast::AstAlterTableActionKind::AddStorageLifecyclePolicy { .. }
            | ast::AstAlterTableActionKind::DropStorageLifecyclePolicy { .. }
            | ast::AstAlterTableActionKind::SetOptions { .. }
            | ast::AstAlterTableActionKind::SetDefaultCollate { .. }
            | ast::AstAlterTableActionKind::DropPrimaryKey { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetOptions { .. }
            | ast::AstAlterTableActionKind::AlterColumnDropNotNull { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetDataType { .. }
            | ast::AstAlterTableActionKind::AlterColumnSetDefault { .. }
            | ast::AstAlterTableActionKind::AlterColumnDropDefault { .. }
            | ast::AstAlterTableActionKind::SetTblProperties { .. }
            | ast::AstAlterTableActionKind::UnsetTblProperties { .. }
            | ast::AstAlterTableActionKind::RowLevelSecurity { .. }
            | ast::AstAlterTableActionKind::OwnerTo { .. }
            | ast::AstAlterTableActionKind::SetSchema { .. }
            | ast::AstAlterTableActionKind::AttachPartition { .. }
            | ast::AstAlterTableActionKind::DetachPartition { .. }
            | ast::AstAlterTableActionKind::SwitchTo { .. }
            | ast::AstAlterTableActionKind::GovernanceSpan { .. }
            | ast::AstAlterTableActionKind::Unknown { .. }
            | ast::AstAlterTableActionKind::NamedAction { .. } => None,
        })
        .collect()
}

/// A key of `kind` named `name` on `columns`, each as written.
fn catalog_key(
    kind: catalog::CatalogConstraintKind,
    name: Option<String>,
    columns: Vec<String>,
) -> catalog::CatalogConstraint {
    catalog::CatalogConstraint {
        kind,
        name,
        columns: columns
            .into_iter()
            .map(catalog::CatalogIdent::from_name)
            .collect(),
        ref_table: None,
        ref_columns: Vec::new(),
        enforced: None,
        rely: None,
    }
}

/// The key a table constraint declares, its columns as written; `None`
/// where a column's name is not read.
fn constraint_key(
    details: &ast::AstConstraintDetails,
    sql: &str,
) -> Option<catalog::CatalogConstraint> {
    let (kind, columns) = match &details.kind {
        ast::AstConstraintKind::PrimaryKey { columns } => {
            (catalog::CatalogConstraintKind::PrimaryKey, columns)
        }
        ast::AstConstraintKind::Unique { columns } => {
            (catalog::CatalogConstraintKind::Unique, columns)
        }
        // Kept by its name, which a drop meets; it references no table
        // the catalog reads.
        ast::AstConstraintKind::ForeignKey { columns, .. } => {
            (catalog::CatalogConstraintKind::ForeignKey, columns)
        }
        // An expectation declares no key.
        ast::AstConstraintKind::Expect { .. } => return None,
    };
    let named: Vec<String> = columns
        .iter()
        .map(|span| ir::utils::slice_span(sql, *span).map(str::to_string))
        .collect::<Option<_>>()?;
    let name = details
        .name
        .and_then(|name| ir::utils::slice_span(sql, name))
        .map(str::to_string);
    Some(catalog_key(kind, name, named))
}

/// What `reasoning` finds of the value of `output`, an output column of
/// `relation`, as a column of a relation made from it.
fn made_value(
    reasoning: &dyn facts::reasoning::QueryReasoning,
    relation: &ir::RelPlan,
    output: ir::ColumnId,
) -> catalog::MadeValue {
    use facts::catalog::Nullability;
    let site = facts::reasoning::ReadSite {
        node: relation,
        at: facts::reasoning::ReadAt::Output,
    };
    catalog::MadeValue {
        tags: reasoning
            .output_catalog_tags(output)
            .iter()
            .map(catalog_tag)
            .collect(),
        exposure: match reasoning.output_value_exposure(output) {
            facts::catalog::ValueExposure::Value => None,
            held @ (facts::catalog::ValueExposure::Digest
            | facts::catalog::ValueExposure::Cardinality
            | facts::catalog::ValueExposure::Derived) => Some(held),
        },
        constraints: reasoning.output_constraints(relation, output),
        nullable: match reasoning.nullability(site, output) {
            Nullability::CatalogNullable | Nullability::DerivedNullable { .. } => Some(true),
            Nullability::CatalogNonNullable
            | Nullability::DerivedNonNullable { .. }
            | Nullability::FilteredNonNullable => Some(false),
            Nullability::Unknown => None,
        },
        unique: reasoning.output_unique(relation, output),
    }
}

/// The columns the relation `stmt` creates has, in order, each named as
/// written: its column list, unless another table gives it columns too
/// or, under `meaning`, the list is added beside the query's columns,
/// each column carrying the tags its tag clause gives it and, over a
/// query, the tags of the query's column at its position, and, where
/// `meaning` reads a shorter list as naming the first columns, the
/// query's other columns after them; without a list, the columns its
/// query gives (`query_columns`, [`query_output_columns`]), every one a
/// reader can name where the query places all of them. A tag the statement writes is placed by `session`
/// ([`catalog::tag_in_session`]). A column declared `NOT NULL` or a
/// primary key holds no NULL. A table made `LIKE` another has the columns
/// `like_columns` gives of it, and every one of them where it says so,
/// before those it lists. `None` where the statement names none of them.
fn declared_columns(
    stmt: &ast::AstStmt,
    sql: &str,
    meaning: dialect::SyntaxMeaning,
    session: &ir::SessionContext,
    query_columns: &dyn Fn(&ast::AstStmt) -> Option<QueryColumns>,
    like_columns: &dyn Fn(&ast::AstObjectRef) -> Option<LikeColumns>,
) -> Option<DeclaredColumns> {
    // `column`, a column of a relation's query, as a column of the relation.
    fn made(column: QueryColumn) -> Option<catalog::MadeColumn> {
        Some(catalog::MadeColumn {
            column: catalog::CatalogColumn {
                name: column.name?,
                data_type: None,
                nullable: None,
                tags: column.tags,
            },
            written: Vec::new(),
            value: column.value,
        })
    }
    // The columns `listed` names, as written, where each is written, each
    // carrying its own tags and those of the query's column at its
    // position, where the query places as many as are listed; under
    // `shorter`, a list naming fewer columns names the query's first and
    // the others keep the query's names. A column its own tag clause tags
    // holds the value those tags label.
    fn listed<'n>(
        sql: &str,
        session: &ir::SessionContext,
        shorter: dialect::ShorterColumnList,
        listed: impl ExactSizeIterator<Item = (Option<lexer::token::Span>, &'n [ast::AstTagRef], bool)>,
        query: Option<QueryColumns>,
    ) -> Option<DeclaredColumns> {
        let count = listed.len();
        let names_the_first = match shorter {
            dialect::ShorterColumnList::NamesTheFirst => true,
            dialect::ShorterColumnList::NotStated => false,
        };
        // Only a column the query places is the one at a listed position.
        let (by_position, rest, every) = match query {
            Some(mut query) if !query.open && query.columns.len() == count => {
                query.columns.truncate(query.placed);
                (query.columns, Vec::new(), true)
            }
            Some(query)
                if names_the_first
                    && query.columns.len() >= count
                    && query.placed == query.columns.len() =>
            {
                let mut by_position = query.columns;
                let rest = by_position.split_off(count);
                let every = !query.open && rest.iter().all(|column| column.name.is_some());
                (by_position, rest, every)
            }
            // Columns the query names may follow the listed ones, or sit at
            // positions it does not know: the positions it places give
            // their tags.
            Some(mut query)
                if names_the_first && (query.open || query.placed < query.columns.len()) =>
            {
                query.columns.truncate(query.placed);
                (query.columns, Vec::new(), false)
            }
            Some(_) | None => (Vec::new(), Vec::new(), true),
        };
        let mut by_position = by_position.into_iter();
        let mut columns: Vec<catalog::MadeColumn> = listed
            .map(|(name, tags, not_null)| {
                let column = by_position.next();
                let name = ir::utils::slice_span(sql, name?)?;
                let mut tags: Vec<catalog::CatalogTag> = ir::lower_ddl::written_tags(tags, sql)
                    .iter()
                    .map(|tag| catalog::tag_in_session(tag, session))
                    .collect();
                let written = tags.clone();
                let mut value = catalog::MadeValue::default();
                if let Some(column) = column {
                    tags.extend(column.tags);
                    value = column.value;
                    if !written.is_empty() {
                        value.exposure = None;
                    }
                }
                let mut column = catalog::made_column(name, tags);
                if not_null {
                    column.nullable = Some(false);
                }
                Some(catalog::MadeColumn {
                    column,
                    written,
                    value,
                })
            })
            .collect::<Option<_>>()?;
        columns.extend(rest.into_iter().filter_map(made));
        Some(DeclaredColumns {
            columns,
            every,
            in_order: true,
        })
    }
    // The columns `listed` names beside those of `query`
    // ([`dialect::TypedCreateAs::AddsColumns`]): each listed name the
    // query has no column of is a column of its own, before the query's
    // columns, carrying its own tags; one the query has a column of is
    // that column, carrying its own tags too.
    fn beside<'n>(
        sql: &str,
        session: &ir::SessionContext,
        listed: impl Iterator<Item = (Option<lexer::token::Span>, &'n [ast::AstTagRef], bool)>,
        query: Option<QueryColumns>,
    ) -> Option<DeclaredColumns> {
        let key = |name: &str| IdentKey::new_as(name, ir::normalize::NameKind::Column);
        let mut query = query.map(named);
        let mut own = Vec::new();
        for (name, tags, not_null) in listed {
            let name = ir::utils::slice_span(sql, name?)?;
            let written: Vec<catalog::CatalogTag> = ir::lower_ddl::written_tags(tags, sql)
                .iter()
                .map(|tag| catalog::tag_in_session(tag, session))
                .collect();
            let of_query = query.as_mut().and_then(|query| {
                query
                    .columns
                    .iter_mut()
                    .find(|column| key(&column.column.name.name) == key(name))
            });
            match of_query {
                Some(column) => {
                    if !written.is_empty() {
                        column.value.exposure = None;
                    }
                    if not_null {
                        column.column.nullable = Some(false);
                    }
                    column.column.tags.extend(written.iter().cloned());
                    column.written.extend(written);
                }
                None => {
                    let mut column = catalog::made_column(name, written.clone());
                    if not_null {
                        column.nullable = Some(false);
                    }
                    own.push(catalog::MadeColumn {
                        column,
                        written,
                        value: catalog::MadeValue::default(),
                    });
                }
            }
        }
        let (columns, every, in_order) = match query {
            Some(query) => {
                own.extend(query.columns);
                (own, query.every, query.in_order)
            }
            None => (own, false, false),
        };
        Some(DeclaredColumns {
            columns,
            every,
            in_order,
        })
    }
    // The columns of `query`: every column a reader can name, where the
    // query lists and names all of them; in its order where it places
    // them all.
    fn named(query: QueryColumns) -> DeclaredColumns {
        let every = !query.open && query.columns.iter().all(|column| column.name.is_some());
        let in_order = query.placed == query.columns.len();
        let columns = query.columns.into_iter().filter_map(made).collect();
        DeclaredColumns {
            columns,
            every,
            in_order,
        }
    }
    if let ast::AstStmt::CreateTable(table) = stmt {
        let query = || match &table.ctas_query {
            Some(Ok(query)) => query_columns(query),
            Some(Err(_)) | None => None,
        };
        let given_elsewhere = table.clone_source.is_some()
            || table.copy_source.is_some()
            || table.partition_of.is_some()
            || !table.inherits.is_empty();
        if given_elsewhere {
            return None;
        }
        let primary = declared_primary_key(table, sql);
        let columns = table.columns.iter().map(|column| {
            let not_null = column.not_null
                || matches!(column.key, Some(ast::AstColumnKey::PrimaryKey))
                || column.name_span.is_some_and(|name| {
                    ir::utils::slice_span(sql, name).is_some_and(|name| {
                        primary.contains(&IdentKey::new_as(name, ir::normalize::NameKind::Column))
                    })
                });
            (column.name_span, column.tags.as_slice(), not_null)
        });
        // The columns of each table it is made like, then those it lists.
        let like: Vec<&ast::AstObjectRef> = table
            .like_source
            .iter()
            .chain(table.like_elements.iter().map(|item| &item.table))
            .collect();
        if !like.is_empty() {
            let mut made = Vec::new();
            let mut every = true;
            let mut in_order = true;
            for source in like {
                let LikeColumns {
                    columns,
                    every: all,
                    in_order: ordered,
                } = like_columns(source)?;
                every &= all;
                in_order &= ordered;
                made.extend(columns.into_iter().map(|column| catalog::MadeColumn {
                    column,
                    written: Vec::new(),
                    value: catalog::MadeValue::default(),
                }));
            }
            if table.columns_span.is_some() {
                let own = listed(
                    sql,
                    session,
                    dialect::ShorterColumnList::NotStated,
                    columns,
                    None,
                )?;
                made.extend(own.columns);
            }
            return Some(DeclaredColumns {
                columns: made,
                every,
                in_order,
            });
        }
        if table.columns_span.is_none() {
            return query().map(named);
        }
        if table.ctas_query.is_some()
            && meaning.typed_create_as == dialect::TypedCreateAs::AddsColumns
        {
            return beside(sql, session, columns, query());
        }
        return listed(sql, session, meaning.shorter_column_list, columns, query());
    }
    if let ast::AstStmt::CreateView(view) = stmt {
        let query = || match &view.query {
            Some(Ok(query)) => query_columns(query),
            Some(Err(_)) | None => None,
        };
        if view.columns_span.is_none() && view.column_list_id.is_none() {
            return query().map(named);
        }
        let columns = view
            .columns
            .iter()
            .map(|column| (Some(column.name_span), column.tags.as_slice(), false));
        return listed(sql, session, meaning.shorter_column_list, columns, query());
    }
    None
}

/// An assignment the script makes ([`script_context_fold`]): the variable,
/// the statement making it, and the text it then holds where that is one
/// string literal written whole.
struct VariableAssignment {
    variable: FlowVariable,
    span: lexer::token::Span,
    /// The pieces of the text it writes, read in `scope`; `None` for a
    /// value that is one of several texts.
    pieces: Option<Vec<ir::dynamic_sql::TextPiece>>,
    scope: VariableScope,
}

/// What a change of the session sets one of its parts to.
#[derive(Debug, Clone)]
enum PartSet<T> {
    /// The value the statement names.
    To(T),
    /// A value the run does not know: the statement may not run, may run
    /// again, or runs text the run does not read.
    Unknown,
}

impl<T> PartSet<T> {
    fn known(&self) -> Option<&T> {
        match self {
            PartSet::To(value) => Some(value),
            PartSet::Unknown => None,
        }
    }
}

/// What one statement sets the session's role and namespace to.
#[derive(Debug, Default)]
struct NamespaceSet {
    role: Option<facts::IdentName>,
    db: Option<PartSet<facts::IdentName>>,
    /// `To(None)`: no schema, from a reset of the search path.
    schema: Option<PartSet<Option<facts::IdentName>>>,
    search_path: Option<Vec<facts::IdentName>>,
    /// Whether a path set names the session's user, whose schema the run
    /// does not know.
    user_path: Option<bool>,
    /// A `USE` written with `IDENTIFIER(…)`, read at its statement.
    pending: Option<PendingUse>,
}

/// A `USE` whose target is written with `IDENTIFIER(…)`: what it sets is
/// read at its statement, once the values its variables and the caller's
/// markers hold there are known ([`ScriptContextFold::resolving_uses`]).
#[derive(Debug, Clone)]
struct PendingUse {
    kind: ir::UseKind,
    /// The target's text.
    text: String,
    /// Where the statement starts.
    at: u32,
    schema_after_catalog: dialect::SchemaAfterCatalogChange,
    database_level: dialect::DatabaseLevel,
}

/// The database and schema a `USE` of `kind` naming `parts` sets, as the
/// dialect says setting the catalog alone sets the schema
/// (`schema_after_catalog`) and what a database is (`database_level`):
/// `Some` for a part it sets, a schema set to `None` being the catalog's
/// default one.
fn use_namespace(
    kind: ir::UseKind,
    parts: &[facts::IdentName],
    schema_after_catalog: dialect::SchemaAfterCatalogChange,
    database_level: dialect::DatabaseLevel,
) -> (Option<facts::IdentName>, Option<Option<facts::IdentName>>) {
    let catalog_set = |db: &facts::IdentName| {
        let schema = match schema_after_catalog {
            dialect::SchemaAfterCatalogChange::Named(schema) => {
                Some(Some(facts::IdentName::plain(schema)))
            }
            dialect::SchemaAfterCatalogChange::CatalogDefault => Some(None),
            dialect::SchemaAfterCatalogChange::NotStated => None,
        };
        (Some(db.clone()), schema)
    };
    match (kind, parts) {
        // `db.schema` (qualified USE / USE SCHEMA db.schema): set both.
        (_, [db, schema]) => (Some(db.clone()), Some(Some(schema.clone()))),
        // A database is the schema where the dialect says so.
        (ir::UseKind::Database, [db]) => match database_level {
            dialect::DatabaseLevel::Schema => (None, Some(Some(db.clone()))),
            dialect::DatabaseLevel::AboveSchema | dialect::DatabaseLevel::NotStated => {
                catalog_set(db)
            }
        },
        (ir::UseKind::Catalog, [db]) => catalog_set(db),
        (ir::UseKind::Schema, [schema]) => (None, Some(Some(schema.clone()))),
        // Empty, more than two parts, or a kind that sets no namespace.
        (
            ir::UseKind::Database
            | ir::UseKind::Catalog
            | ir::UseKind::Schema
            | ir::UseKind::Role
            | ir::UseKind::Warehouse
            | ir::UseKind::SecondaryRoles,
            _,
        ) => (None, None),
    }
}

impl NamespaceSet {
    /// A database and schema the run does not know.
    fn unknown() -> Self {
        Self {
            db: Some(PartSet::Unknown),
            schema: Some(PartSet::Unknown),
            ..Self::default()
        }
    }

    /// `set` after this one: each part it sets replaces this one's.
    fn follow(&mut self, set: NamespaceSet) {
        self.role = set.role.or(self.role.take());
        self.db = set.db.or(self.db.take());
        self.schema = set.schema.or(self.schema.take());
        self.search_path = set.search_path.or(self.search_path.take());
        self.user_path = set.user_path.or(self.user_path.take());
        self.pending = set.pending.or(self.pending.take());
    }

    fn is_empty(&self) -> bool {
        self.role.is_none()
            && self.db.is_none()
            && self.schema.is_none()
            && self.search_path.is_none()
            && self.user_path.is_none()
            && self.pending.is_none()
    }

    /// The parts of the namespace it sets; both, for a `USE` whose text is
    /// read at its statement.
    fn parts(&self) -> Vec<ir::SessionPart> {
        let mut parts = Vec::new();
        if self.db.is_some() || self.pending.is_some() {
            parts.push(ir::SessionPart::Database);
        }
        if self.schema.is_some() || self.pending.is_some() {
            parts.push(ir::SessionPart::Schema);
        }
        parts
    }
}

/// A statement that sets the session's role or namespace, and the routine
/// whose body holds it.
struct NamespaceEvent {
    span: lexer::token::Span,
    set: NamespaceSet,
    routine: Option<usize>,
}

/// Each part of the session's role and namespace by where a change of it
/// takes effect, ascending, and the parts not known within stretches of
/// routine bodies.
#[derive(Default)]
struct NamespaceChanges {
    role_changes: Vec<(u32, facts::IdentName)>,
    db_changes: Vec<(u32, PartSet<facts::IdentName>)>,
    schema_changes: Vec<(u32, PartSet<Option<facts::IdentName>>)>,
    search_path_changes: Vec<(u32, Vec<facts::IdentName>)>,
    user_path_changes: Vec<(u32, bool)>,
    routine_unknown: Vec<(std::ops::Range<u32>, Vec<ir::SessionPart>)>,
    /// Each `USE` written with `IDENTIFIER(…)` that runs where it is
    /// written, by where it takes effect.
    pending: Vec<(u32, PendingUse)>,
}

impl NamespaceChanges {
    /// `set` in force from `at`.
    fn apply(&mut self, at: u32, set: NamespaceSet) {
        self.pending
            .extend(set.pending.map(|pending| (at, pending)));
        self.role_changes.extend(set.role.map(|role| (at, role)));
        self.db_changes.extend(set.db.map(|db| (at, db)));
        self.schema_changes
            .extend(set.schema.map(|schema| (at, schema)));
        self.search_path_changes
            .extend(set.search_path.map(|path| (at, path)));
        self.user_path_changes
            .extend(set.user_path.map(|user| (at, user)));
    }

    /// `parts` not known from `at`.
    fn unknown_from(&mut self, at: u32, parts: &[ir::SessionPart]) {
        for part in parts {
            match part {
                ir::SessionPart::Database => self.db_changes.push((at, PartSet::Unknown)),
                ir::SessionPart::Schema => self.schema_changes.push((at, PartSet::Unknown)),
            }
        }
    }
}

/// Where each statement's change of the session takes effect. A statement
/// that runs once where it is written sets it from its end. One in a body
/// that may not run, or may run again, leaves the parts it sets unknown
/// from the start of the outermost statement holding that body, as an
/// assignment leaves its variable ([`variable_timelines`]). One in a
/// routine's body leaves them unknown in the rest of the body, and after
/// each call of the routine.
fn place_namespace_changes(
    events: Vec<NamespaceEvent>,
    unsettled: &[UnsettledBody],
    flows: &TextFlows<'_>,
) -> NamespaceChanges {
    let mut out = NamespaceChanges::default();
    let mut changing: std::collections::BTreeMap<usize, Vec<ir::SessionPart>> =
        std::collections::BTreeMap::new();
    for event in events {
        let span = event.span;
        let holds = |owner: lexer::token::Span| {
            owner.start <= span.start
                && span.end <= owner.end
                && (owner.start, owner.end) != (span.start, span.end)
        };
        let routine = unsettled
            .iter()
            .filter(|body| body.routine && holds(body.owner))
            .map(|body| body.owner)
            .min_by_key(|owner| owner.end - owner.start);
        let within = |owner: lexer::token::Span| {
            routine.is_none_or(|routine| routine.start <= owner.start && owner.end <= routine.end)
        };
        let outermost = unsettled
            .iter()
            .filter(|body| !body.routine && holds(body.owner) && within(body.owner))
            .map(|body| body.owner.start)
            .min();
        let parts = event.set.parts();
        match (routine, outermost) {
            (Some(routine), _) => {
                if parts.is_empty() {
                    continue;
                }
                let from = outermost.unwrap_or(span.end);
                out.routine_unknown.push((from..routine.end, parts.clone()));
                if let Some(id) = event.routine {
                    changing.entry(id).or_default().extend(parts);
                }
            }
            (None, Some(from)) => out.unknown_from(from, &parts),
            (None, None) => out.apply(span.end, event.set),
        }
    }
    // A call of a routine whose body changes the namespace leaves those
    // parts unknown after it.
    for call in &flows.calls {
        let Some(last) = call.name.last() else {
            continue;
        };
        for id in flows.named.get(last).into_iter().flatten() {
            if let Some(parts) = changing.get(id) {
                out.unknown_from(call.owner.end, parts);
            }
        }
    }
    out.role_changes.sort_by_key(|(at, _)| *at);
    out.db_changes.sort_by_key(|(at, _)| *at);
    out.schema_changes.sort_by_key(|(at, _)| *at);
    out.search_path_changes.sort_by_key(|(at, _)| *at);
    out.user_path_changes.sort_by_key(|(at, _)| *at);
    out
}

/// What `stmt` sets the session's role and namespace to: `USE`, `SET
/// search_path` and its reset.
fn namespace_set(stmt: &ast::AstStmt, sql: &str, dialect: &dyn dialect::Dialect) -> NamespaceSet {
    let mut set = NamespaceSet::default();
    if let ast::AstStmt::Use(u) = stmt {
        let plan = ir::lower_use_to_use_plan(u, sql);
        match plan.kind {
            ir::UseKind::Role => {
                if let Some(target) = plan.target {
                    set.role = Some(facts::IdentName::from_parts(
                        target.raw,
                        target.normalized,
                        facts::identity::TextOrigin::Name(target.span),
                    ));
                }
            }
            // `USE DATABASE`, `USE CATALOG` (the first of three name
            // levels, as in `catalog.schema.table`), `USE SCHEMA`, bare
            // `USE <db>`, and the qualified `USE <db>.<schema>` forms set
            // the default namespace that later bare table refs resolve
            // under.
            ir::UseKind::Database | ir::UseKind::Catalog | ir::UseKind::Schema => {
                let meaning = dialect.syntax_meaning();
                let written = ir::utils::slice_span(sql, u.object_span).unwrap_or_default();
                // A target written with `IDENTIFIER(…)` is read at the
                // statement, under the values in force there.
                if ir::utils::written_with_identifier(written) {
                    set.pending = Some(PendingUse {
                        kind: plan.kind,
                        text: written.trim().to_string(),
                        at: stmt.span().start,
                        schema_after_catalog: meaning.schema_after_catalog_change,
                        database_level: meaning.database_level,
                    });
                } else {
                    let (db, schema) = use_namespace(
                        plan.kind,
                        &use_target_components(sql, u.object_span),
                        meaning.schema_after_catalog_change,
                        meaning.database_level,
                    );
                    set.db = db.map(PartSet::To);
                    set.schema = schema.map(PartSet::To);
                }
            }
            ir::UseKind::Warehouse | ir::UseKind::SecondaryRoles => {}
        }
    }
    // `SET search_path` lists, past the user's own schema, where a name
    // written without a schema after it is looked for, in order: one
    // schema places such a name; more are searched, the first taking
    // what a statement makes. A reset leaves the dialect's own path.
    let set_config = set_config_where_written(stmt, sql);
    if let Some(listed) = set_config {
        let names_user = listed.iter().any(|schema| schema.normalized == "$user");
        set.user_path = Some(names_user);
        let mut listed: Vec<facts::IdentName> = listed
            .into_iter()
            .filter(|schema| schema.normalized != "$user")
            .collect();
        // A path naming the user's schema places a bare name in none
        // the run states.
        if listed.len() == 1 && !names_user {
            set.schema = Some(PartSet::To(listed.pop()));
            set.search_path = Some(Vec::new());
        } else {
            set.schema = Some(PartSet::To(None));
            set.search_path = Some(listed);
        }
    }
    if let ast::AstStmt::PgSet(pg_set) = stmt {
        match pg_set.kind {
            ast::PgSetKind::SetSearchPath => {
                let written: Vec<facts::IdentName> = pg_set
                    .search_path
                    .iter()
                    .filter_map(|span| search_path_schema(sql, *span))
                    .collect();
                // A schema not read as a name is one the run does not
                // know, as the user's is.
                let names_user = written.len() != pg_set.search_path.len()
                    || written.iter().any(|schema| schema.normalized == "$user");
                set.user_path = Some(names_user);
                let mut listed: Vec<facts::IdentName> = written
                    .into_iter()
                    .filter(|schema| schema.normalized != "$user")
                    .collect();
                if listed.len() == 1 && !names_user {
                    set.schema = Some(PartSet::To(listed.pop()));
                    set.search_path = Some(Vec::new());
                } else {
                    set.schema = Some(PartSet::To(None));
                    set.search_path = Some(listed);
                }
            }
            ast::PgSetKind::ResetSearchPath | ast::PgSetKind::ResetAll => {
                set.schema = Some(PartSet::To(None));
                set.search_path = Some(Vec::new());
                set.user_path = Some(false);
            }
            ast::PgSetKind::SetRole
            | ast::PgSetKind::SetSessionAuthorization
            | ast::PgSetKind::SetParameter
            | ast::PgSetKind::ResetRole
            | ast::PgSetKind::ResetSessionAuthorization
            | ast::PgSetKind::ResetParameter
            | ast::PgSetKind::ShowParameter => {}
        }
    }
    set
}

/// What the text `pieces` run (`depth` levels inside text a script runs)
/// sets the session's namespace to: what each of its statements that
/// changes it sets, in order, as [`namespace_set`] reads it, the text read
/// with each value whose text is not known as text the run does not know.
/// A part a statement names through such a value is not known, and so is
/// the namespace where a statement of the text is not read.
fn executed_namespace_set(
    pieces: &[ir::dynamic_sql::TextPiece],
    sql: &str,
    dialect: &dyn dialect::Dialect,
    depth: usize,
    budget: &std::cell::Cell<BodyBudget>,
) -> NamespaceSet {
    let Some((text, unknown)) = run_text(pieces, sql) else {
        return NamespaceSet::unknown();
    };
    // Text inside text a statement runs is charged to `budget`; past it,
    // the text is not read.
    if depth > 0 && !BodyBudget::charge(budget, &text) {
        return NamespaceSet::unknown();
    }
    let tokens = crate::ir::normalize::tokenize_in_force(&text, dialect).tokens;
    let Ok(script) = parser::try_parse_script_with_unknown_text(&text, &tokens, dialect, &unknown)
    else {
        return NamespaceSet::unknown();
    };
    let mut statements = Vec::new();
    for stmt in &script.stmts {
        flatten_stmts_for_rules(stmt, &mut statements);
    }
    let mut out = NamespaceSet::default();
    for stmt in statements {
        // A statement not read may be one that changes it.
        if is_unparsed_statement(stmt) {
            return NamespaceSet::unknown();
        }
        let set = namespace_set(stmt, &text, dialect);
        let set = match set.is_empty() {
            true => match ir::dynamic_sql::sql_run(stmt, &text) {
                // Text this text runs, read in turn to the depth bodies are.
                Some(_) if depth + 1 < BodyBudget::MAX_DEPTH => executed_namespace_set(
                    &ir::dynamic_sql::executed_pieces(stmt, &text, dialect),
                    &text,
                    dialect,
                    depth + 1,
                    budget,
                ),
                Some(_) => NamespaceSet::unknown(),
                None => continue,
            },
            false => set,
        };
        // A part named through text the run does not know is not known.
        let span = stmt.span();
        let names_unknown = set.pending.is_some() || unknown.iter().any(|at| at.overlaps(span));
        let set = match names_unknown {
            true => {
                let parts = set.parts();
                NamespaceSet {
                    role: set.role,
                    db: parts
                        .contains(&ir::SessionPart::Database)
                        .then_some(PartSet::Unknown),
                    schema: parts
                        .contains(&ir::SessionPart::Schema)
                        .then_some(PartSet::Unknown),
                    ..NamespaceSet::default()
                }
            }
            false => set,
        };
        out.follow(set);
    }
    out
}

/// The SQL text `pieces`, of `sql`, write, for reading what it does: each
/// literal's text, and a hole marker for each value whose text is not known
/// ([`ir::dynamic_sql::hole_marker`]), with the span of each marker; `None`
/// where a literal does not decode.
fn run_text(
    pieces: &[ir::dynamic_sql::TextPiece],
    sql: &str,
) -> Option<(String, Vec<lexer::token::Span>)> {
    use ir::dynamic_sql::TextPiece;
    let mut text = String::new();
    let mut unknown = Vec::new();
    for piece in pieces {
        let written = match piece {
            TextPiece::Literal(literal) => Some(ir::span_extract::string_literal_value(
                ir::utils::slice_span(sql, *literal)?,
            )?),
            TextPiece::QuotedLiteral(at) | TextPiece::Verbatim(at) => {
                Some(ir::utils::slice_span(sql, *at)?.to_string())
            }
            TextPiece::TemplateText { text, .. } => text.clone(),
            TextPiece::Variable { .. }
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => None,
        };
        match written {
            Some(written) => text.push_str(&written),
            None => {
                let marker = ir::dynamic_sql::hole_marker(unknown.len());
                let start = text.len() as u32;
                text.push_str(&marker);
                unknown.push(lexer::token::Span {
                    start,
                    end: text.len() as u32,
                });
            }
        }
    }
    Some((text, unknown))
}

/// The namespace a routine's body runs in where it is the routine's own,
/// which nothing in the body changes: each part the routine's name writes,
/// unknown where the statement computes the name when it runs; `None` for a
/// part the session gives where the routine is created, at `created_at`.
#[derive(Debug, Clone)]
struct RoutineNamespace {
    db: Option<PartSet<facts::IdentName>>,
    schema: Option<PartSet<facts::IdentName>>,
    created_at: u32,
}

/// The namespace `routine`'s body runs in, created by a statement starting
/// at `created_at`, where `meaning` puts it in the routine's own.
fn routine_namespace(
    routine: ast::DefinedRoutine,
    created_at: u32,
    sql: &str,
    meaning: dialect::RoutineBodyNamespace,
) -> Option<RoutineNamespace> {
    let own = match (meaning, routine.kind) {
        (
            dialect::RoutineBodyNamespace::RoutineDatabase,
            ast::DefinedRoutineKind::Procedure | ast::DefinedRoutineKind::Function,
        ) => true,
        (
            dialect::RoutineBodyNamespace::OwnersRightsProcedure,
            ast::DefinedRoutineKind::Procedure,
        ) => match routine.rights {
            None | Some(ast::ExecuteAsMode::Owner) => true,
            Some(
                ast::ExecuteAsMode::Caller
                | ast::ExecuteAsMode::RestrictedCaller
                | ast::ExecuteAsMode::Creator
                | ast::ExecuteAsMode::User { .. },
            ) => false,
        },
        (
            dialect::RoutineBodyNamespace::OwnersRightsProcedure,
            ast::DefinedRoutineKind::Function,
        )
        | (
            dialect::RoutineBodyNamespace::NotStated,
            ast::DefinedRoutineKind::Procedure | ast::DefinedRoutineKind::Function,
        ) => false,
    };
    if !own {
        return None;
    }
    let raw = ir::utils::slice_span(sql, routine.name_span)?.trim();
    let unknown = RoutineNamespace {
        db: Some(PartSet::Unknown),
        schema: Some(PartSet::Unknown),
        created_at,
    };
    if ir::utils::written_at_run_time(raw) {
        return Some(unknown);
    }
    let written = ir::utils::identifier_string_name(raw).unwrap_or_else(|| raw.to_string());
    let parts: Vec<facts::IdentName> = ir::lower_ddl::split_qualified(&written)
        .iter()
        .map(|part| facts::IdentName::plain(part.as_str()))
        .collect();
    let (db, schema) = match parts.as_slice() {
        [_] => (None, None),
        [schema, _] => (None, Some(schema.clone())),
        [db, schema, _] => (Some(db.clone()), Some(schema.clone())),
        // A name not read as one to three parts names no namespace known.
        [] | [_, _, _, _, ..] => return Some(unknown),
    };
    Some(RoutineNamespace {
        db: db.map(PartSet::To),
        schema: schema.map(PartSet::To),
        created_at,
    })
}

/// A statement holding a body that may not run, or may run again, where the
/// statement is written: a branch, a loop, a handler, or (`routine`) the
/// body of a routine, which runs when it is called.
struct UnsettledBody {
    owner: lexer::token::Span,
    routine: bool,
}

/// Whether a body in this role may not run, or may run again, where it is
/// written: `Some(true)` for a routine's body, `Some(false)` for a branch,
/// a loop or a handler, `None` for a body that runs once in place.
fn unsettled_body(role: ast::BodyRole) -> Option<bool> {
    match role {
        ast::BodyRole::Routine => Some(true),
        ast::BodyRole::Branch
        | ast::BodyRole::Else
        | ast::BodyRole::Loop
        | ast::BodyRole::LoopQuery
        | ast::BodyRole::Catch
        | ast::BodyRole::ExceptionHandler
        | ast::BodyRole::HandlerAction => Some(false),
        ast::BodyRole::Declarations
        | ast::BodyRole::Block
        | ast::BodyRole::Pipe
        | ast::BodyRole::Query
        | ast::BodyRole::InsertExec => None,
    }
}

/// The text `id` of `held` holds, its literals those of `sql`, read as a
/// variable's text spliced in place is ([`held_parts`]): `None` past those
/// bounds, at a break, and where a literal of it does not decode.
fn held_string(
    held: &[HeldText],
    id: HeldId,
    sql: &str,
    dialect: &dyn dialect::Dialect,
    decoded: &mut DecodedLiterals,
) -> Option<String> {
    let parts = held_parts(held, id)?;
    let joined = JoinedRun::of(sql, &parts, dialect, decoded);
    (joined.pieces.len() == parts.len()).then_some(joined.text)
}

/// What `timeline` says its variable holds at `position`: the last value
/// set before it; none known for a session variable where a call ends
/// between, as a caller's-rights procedure may set it.
fn held_at<'t, T>(
    timeline: &'t [(u32, Option<T>)],
    position: u32,
    session: bool,
    calls_end: &[u32],
) -> Option<&'t T> {
    let (from, text) = timeline
        .iter()
        .filter(|(from, _)| *from <= position)
        .max_by_key(|(from, _)| *from)?;
    let called = session && calls_end.iter().any(|end| (*from..=position).contains(end));
    if called {
        return None;
    }
    text.as_ref()
}

/// What each variable holds, from where, in order: the text an assignment
/// writes from the end of its statement, unknown (`None`) where it writes
/// any other value. Each text is held as its pieces, a variable written in
/// it by reference to the text that variable holds where the statement
/// starts, and read as a variable's text spliced in place is
/// ([`held_string`]). An assignment in a body that may not run, or may run
/// again, leaves its variable unknown from the start of the outermost
/// statement holding that body, within the variable's own routine for a
/// routine's variable.
fn variable_timelines(
    assignments: Vec<VariableAssignment>,
    unsettled: &[UnsettledBody],
    routines: &[CreatedRoutine],
    names: VariableNames<'_>,
    calls_end: &[u32],
    dialect: &dyn dialect::Dialect,
) -> std::collections::BTreeMap<FlowVariable, Vec<(u32, Option<String>)>> {
    let mut held: Vec<HeldText> = Vec::new();
    let mut timelines: std::collections::BTreeMap<FlowVariable, Vec<(u32, Option<HeldId>)>> =
        std::collections::BTreeMap::new();
    for assignment in assignments {
        let VariableAssignment {
            variable,
            span,
            pieces,
            scope,
        } = assignment;
        let own_routine = match variable.0 {
            VariableScope::Routine(id) => routines.get(id).map(|routine| routine.span),
            VariableScope::Session | VariableScope::Batch(_) => None,
        };
        let outermost = unsettled
            .iter()
            .filter(|body| {
                let holds = body.owner.start <= span.start
                    && span.end <= body.owner.end
                    && (body.owner.start, body.owner.end) != (span.start, span.end);
                let counted = match own_routine {
                    Some(routine) => {
                        !body.routine
                            && routine.start <= body.owner.start
                            && body.owner.end <= routine.end
                    }
                    None => true,
                };
                holds && counted
            })
            .map(|body| body.owner.start)
            .min();
        let entry = match (outermost, pieces) {
            (Some(from), _) => (from, None),
            (None, None) => (span.end, None),
            (None, Some(pieces)) => {
                let in_force = |written: FlowVariable| {
                    let session = written.0 == VariableScope::Session;
                    held_at(timelines.get(&written)?, span.start, session, calls_end).copied()
                };
                let text = splice_variables(pieces, scope, in_force, &held, names);
                held.push(text);
                (span.end, Some(HeldId(held.len() - 1)))
            }
        };
        timelines.entry(variable).or_default().push(entry);
    }
    let mut decoded = DecodedLiterals::new();
    timelines
        .into_iter()
        .map(|(variable, mut timeline)| {
            timeline.sort_by_key(|(from, _)| *from);
            let texts = timeline
                .into_iter()
                .map(|(from, id)| {
                    let text =
                        id.and_then(|id| held_string(&held, id, names.sql, dialect, &mut decoded));
                    (from, text)
                })
                .collect();
            (variable, texts)
        })
        .collect()
}

/// The function the top-level statement `stmt` defines: where the statement
/// starts, the name as written and what one call returns. A function with
/// no `RETURNS` returns one value: its body's (BigQuery, Databricks) or its
/// `OUT` parameters' (PostgreSQL).
fn declared_function(
    stmt: &ast::AstStmt,
    sql: &str,
) -> Option<(u32, String, ast::AstFunctionReturns)> {
    let (name_span, returns) = if let ast::AstStmt::CreateFunction(s) = stmt {
        (
            s.name_span,
            s.routine()
                .and_then(|routine| routine.returns)
                .map_or(ast::AstFunctionReturns::Scalar, |clause| clause.kind),
        )
    } else if let ast::AstStmt::CreateTableFunction(s) = stmt {
        (s.name_span, ast::AstFunctionReturns::Table)
    } else {
        return None;
    };
    let name = sql.get(name_span.start as usize..name_span.end as usize)?;
    Some((stmt.span().start, name.trim().to_string(), returns))
}

/// The scopes `stmt` declares names in for the statements it holds: its
/// parameters, for a routine's body; a `FOR` loop's variable, for its
/// body; and what each `DECLARE` and `LET` of a body it holds declares,
/// for the statements after it to the end of `stmt`.
fn declared_in(stmt: &ast::AstStmt, sql: &str) -> Vec<DeclaredScope> {
    let span = stmt.span();
    let mut own: Vec<IdentKey> = routine_parameters(stmt)
        .iter()
        .filter_map(|param| declared_name(param.name_span?, sql))
        .collect();
    if let ast::AstStmt::For(f) = stmt {
        own.extend(f.loop_var_span.and_then(|span| declared_name(span, sql)));
    }
    let own = (!own.is_empty()).then_some(DeclaredScope {
        from: span.start,
        to: span.end,
        names: own,
    });
    let bodies = stmt.bodies();
    let in_bodies = bodies
        .iter()
        .flat_map(|body| body.stmts)
        .filter_map(|held| {
            let names = declared_variables(held, sql);
            (!names.is_empty()).then(|| DeclaredScope {
                from: held.span().start,
                to: span.end,
                names,
            })
        });
    own.into_iter().chain(in_bodies).collect()
}

/// The parameters a routine `stmt` declares for its body: a procedure's, a
/// function's, a table function's.
fn routine_parameters(stmt: &ast::AstStmt) -> &[ast::AstProcedureParam] {
    if let ast::AstStmt::CreateProcedure(p) = stmt {
        &p.params
    } else if let ast::AstStmt::CreateFunction(f) = stmt {
        f.params()
    } else if let ast::AstStmt::CreateTableFunction(f) = stmt {
        &f.params
    } else {
        &[]
    }
}

/// The names `stmt` declares as variables: each a `DECLARE` declares, a
/// `LET`'s.
fn declared_variables(stmt: &ast::AstStmt, sql: &str) -> Vec<IdentKey> {
    if let ast::AstStmt::Declare { variables, .. } = stmt {
        variables
            .iter()
            .filter_map(|variable| declared_name(variable.name.span, sql))
            .collect()
    } else if let ast::AstStmt::Let { name, .. } = stmt {
        declared_name(name.span, sql).into_iter().collect()
    } else {
        Vec::new()
    }
}

/// The name written at `span`, keyed as a column's name is, as lowering
/// looks a bare name up.
fn declared_name(span: lexer::token::Span, sql: &str) -> Option<IdentKey> {
    let written = sql.get(span.start as usize..span.end as usize)?;
    // A name written `IDENTIFIER('r')` (Databricks) is the one its text names.
    let named = ir::utils::identifier_string_name(written);
    Some(IdentKey::new_as(
        named.as_deref().unwrap_or(written),
        ir::normalize::NameKind::Column,
    ))
}

/// The value `parameter` binds, read as the type it is bound as (a string
/// where it names none); `None` for text that is no value of its type.
fn bound_value(parameter: &analyzer::BoundParameter) -> Option<ir::statement_values::BoundValue> {
    use facts::literal::DataTypeKind as K;
    use ir::statement_values::BoundValue;
    let Some(value) = parameter.value.as_ref() else {
        return Some(BoundValue::Null);
    };
    let Some(type_name) = parameter.type_name.as_deref() else {
        return Some(BoundValue::Text(value.clone()));
    };
    let written = value.trim();
    match facts::extract::classify_catalog_data_type(type_name).kind {
        K::Char | K::Varchar | K::Text | K::NChar | K::NVarchar | K::Clob => {
            Some(BoundValue::Text(value.clone()))
        }
        K::Boolean => match written.to_ascii_lowercase().as_str() {
            "true" => Some(BoundValue::Boolean(true)),
            "false" => Some(BoundValue::Boolean(false)),
            _ => None,
        },
        K::TinyInt | K::SmallInt | K::Integer | K::BigInt => written
            .parse::<i128>()
            .ok()
            .map(|_| BoundValue::Integer(written.to_string())),
        K::Real | K::Double | K::Numeric | K::Decimal => written
            .parse::<f64>()
            .ok()
            .filter(|number| number.is_finite())
            .map(|_| BoundValue::Number(written.to_string())),
        K::Binary
        | K::Varbinary
        | K::Blob
        | K::Bytes
        | K::Date
        | K::Time
        | K::Timestamp
        | K::TimestampTz
        | K::TimestampLtz
        | K::TimestampNtz
        | K::Interval
        | K::Array
        | K::Map
        | K::Object
        | K::Struct
        | K::Variant
        | K::Json
        | K::Jsonb
        | K::Uuid
        | K::Geography
        | K::Geometry
        | K::Vector
        | K::Inet
        | K::Cidr
        | K::MacAddr
        | K::Other(_) => Some(BoundValue::Typed {
            type_name: type_name.trim().to_string(),
            value: value.clone(),
        }),
    }
}

/// Names a script declares, for the statements that start in `from..to`.
#[derive(Debug, Clone)]
struct DeclaredScope {
    from: u32,
    to: u32,
    names: Vec<IdentKey>,
}

/// The literals of `assigned` whose variable is one `executed` names in the
/// same scope, compared as normalized identifiers: as assigned where the
/// variable is executed whole, and as a run of its own where it is an
/// operand of the concatenation executed, a whole literal written quoted
/// where the operand writes its value as a quoted literal.
fn executed_variable_literals(
    assigned: &[(
        VariableScope,
        lexer::token::Span,
        ir::dynamic_sql::ExecutedLiteral,
    )],
    executed: &[(VariableScope, ir::dynamic_sql::ExecutedVariable)],
    sql: &str,
) -> Vec<ir::dynamic_sql::ExecutedLiteral> {
    if assigned.is_empty() || executed.is_empty() {
        return Vec::new();
    }
    let name = |scope: &VariableScope, span: &lexer::token::Span| {
        variable_key(span, sql).map(|key| (*scope, key))
    };
    // Per variable: (executed whole, as an operand, as a quoted operand).
    let mut ways: std::collections::BTreeMap<FlowVariable, (bool, bool, bool)> =
        std::collections::BTreeMap::new();
    for (scope, variable) in executed {
        if let Some(key) = name(scope, &variable.name) {
            let way = ways.entry(key).or_default();
            if variable.whole {
                way.0 = true;
            } else if variable.quoted {
                way.2 = true;
            } else {
                way.1 = true;
            }
        }
    }
    let mut out = Vec::new();
    for (scope, variable, literal) in assigned {
        let Some(&(whole, operand, quoted_operand)) =
            name(scope, variable).and_then(|key| ways.get(&key))
        else {
            continue;
        };
        if whole {
            out.push(literal.clone());
        }
        for (quoted, written) in [(false, operand), (true, quoted_operand)] {
            if !written {
                continue;
            }
            out.push(match literal {
                ir::dynamic_sql::ExecutedLiteral::Whole(span) => {
                    ir::dynamic_sql::ExecutedLiteral::Run(vec![ir::dynamic_sql::RunPart {
                        literal: *span,
                        within: None,
                        quoted,
                    }])
                }
                ir::dynamic_sql::ExecutedLiteral::Run(parts) => {
                    ir::dynamic_sql::ExecutedLiteral::Run(parts.clone())
                }
            });
        }
    }
    out
}

/// The variables written as operands of a value assigned to a variable
/// `executed` names, or to one so found, at any depth: each operand as an
/// [`ir::dynamic_sql::ExecutedVariable`] of the concatenation executed, its
/// quoting kept (`q := format('… %L', p)` then `EXECUTE q`), in the scope
/// the statement assigning it gives the operand. Each variable's
/// assignments are read once; compared as normalized identifiers within a
/// scope.
fn variables_written_into_executed(
    executed: &[(VariableScope, ir::dynamic_sql::ExecutedVariable)],
    events: &[(u32, VariableScope, TextEvent)],
    names: VariableNames<'_>,
) -> Vec<(VariableScope, ir::dynamic_sql::ExecutedVariable)> {
    use ir::dynamic_sql::ExecutedVariable;
    // Per variable assigned: the variable operands of its values.
    let mut operands: std::collections::BTreeMap<
        FlowVariable,
        Vec<(VariableScope, ExecutedVariable)>,
    > = std::collections::BTreeMap::new();
    for (_, scope, event) in events {
        let TextEvent::Assigned(text) = event else {
            continue;
        };
        let Some(target) = names.variable(*scope, &text.name, text.session) else {
            continue;
        };
        let written = operands.entry(target).or_default();
        written.extend(
            ir::dynamic_sql::executed_variables(&text.pieces)
                .into_iter()
                .map(|variable| names.executed(*scope, variable)),
        );
    }
    let mut out = Vec::new();
    let mut seen: std::collections::BTreeSet<FlowVariable> = std::collections::BTreeSet::new();
    let mut pending: Vec<FlowVariable> = executed
        .iter()
        .filter_map(|(scope, variable)| Some((*scope, variable_key(&variable.name, names.sql)?)))
        .collect();
    while let Some(variable) = pending.pop() {
        if !seen.insert(variable.clone()) {
            continue;
        }
        for &(scope, operand) in operands.get(&variable).into_iter().flatten() {
            out.push((
                scope,
                ExecutedVariable {
                    whole: false,
                    ..operand
                },
            ));
            pending.extend(variable_key(&operand.name, names.sql).map(|key| (scope, key)));
        }
    }
    out
}

/// A statement's text a script assigns to a variable or runs as SQL
/// ([`literals_run_through_variables`]).
enum TextEvent {
    /// A variable is assigned a text.
    Assigned(ir::dynamic_sql::AssignedText),
    /// The text of these pieces is run as SQL.
    Executed(Vec<ir::dynamic_sql::TextPiece>),
}

/// What the statements of a script run through its variables
/// ([`literals_run_through_variables`]).
struct RunThroughVariables {
    /// The literals run as written through a variable run whole.
    as_written: Vec<lexer::token::Span>,
    /// The runs of the texts statements run with a variable's literals
    /// spliced in ([`push_spliced_runs`]).
    spliced: Vec<ir::dynamic_sql::ExecutedLiteral>,
}

/// The literals the statements of `events` run as written through a
/// variable run whole whose text, as of that statement, is one literal
/// written whole: held there, or through variables that each hold only
/// another's ([`held_literal`]); and the runs of every other text they
/// run, theirs or a variable's run whole (each text read once), with each
/// variable written in it whose text is literals spliced in at its place
/// ([`push_spliced_runs`]). Each variable's text is its
/// last assignment before the statement, a variable written in that value
/// spliced in by reference to its text then. Variables are compared as
/// normalized identifiers within their scope, in source order.
fn literals_run_through_variables(
    mut events: Vec<(u32, VariableScope, TextEvent)>,
    names: VariableNames<'_>,
) -> RunThroughVariables {
    use ir::dynamic_sql::{RunPart, TextPiece};
    let mut out = RunThroughVariables {
        as_written: Vec::new(),
        spliced: Vec::new(),
    };
    events.sort_by_key(|(at, _, _)| *at);
    // Every text assigned, in the order written; each variable's text as of
    // the statement read last. A text holds only texts written before it.
    let mut held: Vec<HeldText> = Vec::new();
    let mut texts: std::collections::BTreeMap<FlowVariable, HeldId> =
        std::collections::BTreeMap::new();
    // Texts run whole whose runs were read, and the long literals spliced.
    let mut read: std::collections::BTreeSet<HeldId> = std::collections::BTreeSet::new();
    let mut long_spliced: std::collections::BTreeSet<(u32, u32)> =
        std::collections::BTreeSet::new();
    for (_, scope, event) in events {
        match event {
            TextEvent::Assigned(assigned) => {
                let Some(variable) = names.variable(scope, &assigned.name, assigned.session) else {
                    continue;
                };
                let latest = |variable: FlowVariable| texts.get(&variable).copied();
                let text = splice_variables(assigned.pieces, scope, latest, &held, names);
                texts.insert(variable, HeldId(held.len()));
                held.push(text);
            }
            TextEvent::Executed(pieces) => {
                let [TextPiece::Variable {
                    name,
                    quoting: ir::dynamic_sql::HoleQuoting::Raw,
                    session,
                    ..
                }] = pieces.as_slice()
                else {
                    let latest = |variable: FlowVariable| texts.get(&variable).copied();
                    let text = splice_variables(pieces, scope, latest, &held, names);
                    push_spliced_runs(&text.pieces, &held, &mut long_spliced, &mut out.spliced);
                    continue;
                };
                let Some(run_whole) = names
                    .variable(scope, name, *session)
                    .and_then(|variable| texts.get(&variable).copied())
                    .and_then(|id| held_text_followed(&held, id))
                else {
                    continue;
                };
                if let Some(RunPart { literal, .. }) = held_literal(&held, run_whole) {
                    out.as_written.push(literal);
                } else if read.insert(run_whole) {
                    if let Some(text) = held.get(run_whole.0) {
                        push_spliced_runs(&text.pieces, &held, &mut long_spliced, &mut out.spliced);
                    }
                }
            }
        }
    }
    out
}

/// A variable's literal at most this many bytes long, or text of several
/// pieces whose literals are, is spliced into every run that writes it
/// ([`push_spliced_runs`]); a longer literal into the first only, a longer
/// text into none, so the runs read stay linear in the source.
const SPLICED_LITERAL_BYTES: u32 = 1024;

/// Pieces a variable's text of several pieces spliced in place may hold at
/// most ([`held_parts`]), each text it holds counted.
const SPLICED_TEXT_PIECES: usize = 64;

/// The runs of `pieces` that hold a variable's literal spliced in at its
/// place ([`held_literal`], written quoted where the variable is), or the
/// literals of its text of several pieces ([`held_parts`]), each joining
/// them to the literals written beside them, so the string literals of the
/// text they make are read whole ([`JoinedRun`]). A literal
/// longer than [`SPLICED_LITERAL_BYTES`] already in `long_spliced` is a
/// break.
fn push_spliced_runs(
    pieces: &[HeldPiece],
    held: &[HeldText],
    long_spliced: &mut std::collections::BTreeSet<(u32, u32)>,
    out: &mut Vec<ir::dynamic_sql::ExecutedLiteral>,
) {
    use ir::dynamic_sql::{ExecutedLiteral, RunPart};
    let mut run: Vec<RunPart> = Vec::new();
    let mut spliced = false;
    let mut end_run = |run: &mut Vec<RunPart>, spliced: &mut bool| {
        if *spliced && run.len() > 1 {
            out.push(ExecutedLiteral::Run(std::mem::take(run)));
        }
        run.clear();
        *spliced = false;
    };
    for piece in pieces {
        match *piece {
            HeldPiece::Literal(part) => run.push(part),
            HeldPiece::Break => end_run(&mut run, &mut spliced),
            HeldPiece::Held { id, quoted } => {
                let parts = match held_literal(held, id) {
                    Some(part) => (part.literal.end.saturating_sub(part.literal.start)
                        <= SPLICED_LITERAL_BYTES
                        || long_spliced.insert((part.literal.start, part.literal.end)))
                    .then(|| vec![RunPart { quoted, ..part }]),
                    None if !quoted => held_parts(held, id),
                    None => None,
                };
                match parts {
                    Some(parts) => {
                        run.extend(parts);
                        spliced = true;
                    }
                    None => end_run(&mut run, &mut spliced),
                }
            }
        }
    }
    end_run(&mut run, &mut spliced);
}

/// The literals the text `id` holds, in order, where each of its pieces is
/// a literal or a text that is so made, at any depth: at most
/// [`SPLICED_TEXT_PIECES`] pieces and [`SPLICED_LITERAL_BYTES`] bytes of
/// source; `None` past either bound or at a break.
fn held_parts(held: &[HeldText], id: HeldId) -> Option<Vec<ir::dynamic_sql::RunPart>> {
    let mut parts = Vec::new();
    let mut pieces = 0usize;
    let mut bytes = 0u32;
    let mut stack = vec![held.get(id.0)?.pieces.iter()];
    loop {
        let next = match stack.last_mut() {
            Some(top) => top.next(),
            None => return Some(parts),
        };
        let Some(piece) = next else {
            stack.pop();
            continue;
        };
        pieces += 1;
        if pieces > SPLICED_TEXT_PIECES {
            return None;
        }
        let part = match *piece {
            HeldPiece::Literal(part) => part,
            HeldPiece::Break => return None,
            HeldPiece::Held { id, quoted: true } => ir::dynamic_sql::RunPart {
                quoted: true,
                ..held_literal(held, id)?
            },
            // A text holds only texts written before it.
            HeldPiece::Held { id, quoted: false } => {
                stack.push(held.get(id.0)?.pieces.iter());
                continue;
            }
        };
        let source = part.within.unwrap_or(part.literal);
        bytes = bytes.saturating_add(source.end.saturating_sub(source.start));
        if bytes > SPLICED_LITERAL_BYTES {
            return None;
        }
        parts.push(part);
    }
}

/// A text of [`literals_run_through_variables`], by its place among the
/// texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct HeldId(usize);

/// A variable's text, built of pieces ([`literals_run_through_variables`]).
struct HeldText {
    pieces: Vec<HeldPiece>,
}

/// A piece of a [`HeldText`].
#[derive(Debug, Clone, Copy)]
enum HeldPiece {
    /// A literal operand's text.
    Literal(ir::dynamic_sql::RunPart),
    /// Text not known here: the pieces on its two sides do not join.
    Break,
    /// A variable's text, spliced in by reference; `quoted` where the
    /// variable is written as a quoted literal, its text then one literal
    /// written whole.
    Held { id: HeldId, quoted: bool },
}

/// Texts that each hold only another's that [`held_text_followed`] follows
/// at most.
const HELD_LITERAL_LINKS: usize = 16;

/// The variable named at `span`, by its key
/// ([`ir::dynamic_sql::variable_key`]).
fn variable_key(span: &lexer::token::Span, sql: &str) -> Option<IdentKey> {
    sql.get(span.start as usize..span.end as usize)
        .map(ir::dynamic_sql::variable_key)
}

/// `pieces`, written in `scope`, with each variable written in them spliced
/// in by reference to the text `texts` says it holds (of `held`), marked
/// quoted where it is written quoted. A variable with no text, or written
/// quoted where its text is not one literal written whole, is a break.
fn splice_variables(
    pieces: Vec<ir::dynamic_sql::TextPiece>,
    scope: VariableScope,
    texts: impl Fn(FlowVariable) -> Option<HeldId>,
    held: &[HeldText],
    names: VariableNames<'_>,
) -> HeldText {
    use ir::dynamic_sql::TextPiece;
    let mut out = HeldText {
        pieces: Vec::with_capacity(pieces.len()),
    };
    for piece in ir::dynamic_sql::flattened(&pieces) {
        let (name, session, quoted) = match piece {
            TextPiece::Variable {
                name,
                quoting,
                session,
                ..
            } => (
                name,
                *session,
                *quoting == ir::dynamic_sql::HoleQuoting::LitQuoter,
            ),
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => {
                out.pieces.push(match ir::dynamic_sql::run_part(piece) {
                    Some(part) => HeldPiece::Literal(part),
                    None => HeldPiece::Break,
                });
                continue;
            }
        };
        let found = names
            .variable(scope, name, session)
            .and_then(&texts)
            .filter(|id| !quoted || held_literal(held, *id).is_some());
        out.pieces.push(match found {
            Some(id) => HeldPiece::Held { id, quoted },
            None => HeldPiece::Break,
        });
    }
    out
}

/// The literal the text `id` holds, where its text is one literal written
/// whole: held there, or through texts that each hold only another's
/// ([`held_text_followed`]).
fn held_literal(held: &[HeldText], id: HeldId) -> Option<ir::dynamic_sql::RunPart> {
    match held.get(held_text_followed(held, id)?.0)?.pieces.as_slice() {
        [HeldPiece::Literal(part)] if part.within.is_none() && !part.quoted => Some(*part),
        [..] => None,
    }
}

/// The text `id` holds, through texts that each hold only another's,
/// unquoted (at most [`HELD_LITERAL_LINKS`] of them).
fn held_text_followed(held: &[HeldText], mut id: HeldId) -> Option<HeldId> {
    for _ in 0..HELD_LITERAL_LINKS {
        match held.get(id.0)?.pieces.as_slice() {
            [HeldPiece::Held {
                id: inner,
                quoted: false,
            }] => id = *inner,
            [..] => return Some(id),
        }
    }
    None
}

/// Where the variables a statement names live: the body of the routine
/// (a procedure, function, trigger, event, task or `DO` block) that holds
/// the statement, innermost, by its place among the routines; else the
/// batch of the script it is in (T-SQL's `GO` ends one). A variable's text
/// reaches only the statements of its scope, but a session variable's
/// reaches every statement of the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum VariableScope {
    Session,
    Batch(usize),
    Routine(usize),
}

/// A variable as the script's statements read it: its scope and its key.
type FlowVariable = (VariableScope, IdentKey);

/// The text of a call's argument a routine runs ([`TextFlows::arguments_run`]):
/// where the call's statement starts, the scope of its variables, the
/// pieces of the text run.
type ArgumentText = (u32, VariableScope, Vec<ir::dynamic_sql::TextPiece>);

/// The variables a script's statements name, read in its source as its
/// dialect scopes them.
#[derive(Clone, Copy)]
struct VariableNames<'s> {
    sql: &'s str,
    session_variables: ir::dynamic_sql::SessionVariables,
}

impl VariableNames<'_> {
    /// The scope of the variable written at `name` in a statement whose
    /// variables live in `statement`, `marked` where the syntax tree says
    /// it is a session variable.
    fn scope(
        self,
        statement: VariableScope,
        name: &lexer::token::Span,
        marked: bool,
    ) -> VariableScope {
        let written = self
            .sql
            .get(name.start as usize..name.end as usize)
            .unwrap_or_default();
        if self.session_variables.names_session(written, marked) {
            VariableScope::Session
        } else {
            statement
        }
    }

    /// A variable a statement runs, with its scope in a statement whose
    /// variables live in `statement`.
    fn executed(
        self,
        statement: VariableScope,
        variable: ir::dynamic_sql::ExecutedVariable,
    ) -> (VariableScope, ir::dynamic_sql::ExecutedVariable) {
        (
            self.scope(statement, &variable.name, variable.session),
            variable,
        )
    }

    /// The variable written at `name`, as above.
    fn variable(
        self,
        statement: VariableScope,
        name: &lexer::token::Span,
        marked: bool,
    ) -> Option<FlowVariable> {
        Some((
            self.scope(statement, name, marked),
            variable_key(name, self.sql)?,
        ))
    }

    /// The variable a reference written whole at `reference` reads, in a
    /// statement whose variables live in `statement`: a session variable
    /// where the dialect writes a reference to one so (`$name`).
    fn referenced(
        self,
        statement: VariableScope,
        reference: &lexer::token::Span,
    ) -> Option<FlowVariable> {
        let written = self
            .sql
            .get(reference.start as usize..reference.end as usize)?;
        match self.session_variables.session_reference(written) {
            Some(name) => Some((VariableScope::Session, ir::dynamic_sql::variable_key(name))),
            None => self.variable(statement, reference, false),
        }
    }
}

/// Whether a body in this role is the body of a routine: its variables are
/// its own ([`VariableScope`]).
fn is_routine_body(role: ast::BodyRole) -> bool {
    match role {
        ast::BodyRole::Routine => true,
        ast::BodyRole::Declarations
        | ast::BodyRole::Block
        | ast::BodyRole::Pipe
        | ast::BodyRole::Branch
        | ast::BodyRole::Else
        | ast::BodyRole::Loop
        | ast::BodyRole::LoopQuery
        | ast::BodyRole::Catch
        | ast::BodyRole::ExceptionHandler
        | ast::BodyRole::HandlerAction
        | ast::BodyRole::Query
        | ast::BodyRole::InsertExec => false,
    }
}

/// The ways a text is written into the SQL text a statement runs: as that
/// whole text, as an operand of the concatenation that builds it, and as a
/// quoted literal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RunWays {
    whole: bool,
    operand: bool,
    quoted: bool,
}

impl RunWays {
    /// How the text `variable` holds is run where it is written so.
    fn of(variable: &ir::dynamic_sql::ExecutedVariable) -> Self {
        Self {
            whole: variable.whole,
            operand: !variable.whole && !variable.quoted,
            quoted: !variable.whole && variable.quoted,
        }
    }

    fn is_empty(self) -> bool {
        !(self.whole || self.operand || self.quoted)
    }

    fn union(self, other: Self) -> Self {
        Self {
            whole: self.whole || other.whole,
            operand: self.operand || other.operand,
            quoted: self.quoted || other.quoted,
        }
    }

    /// These ways with a whole run read as an operand's: the text is
    /// masked where it is written, and is not read as the statements run.
    fn written_into(self) -> Self {
        Self {
            whole: false,
            operand: self.operand || self.whole,
            quoted: self.quoted,
        }
    }

    /// How the text of `variable`, written in a value run these ways, is
    /// run: as the value is, where it is the whole value; else as
    /// [`Self::of`] says.
    fn carried_to(self, variable: &ir::dynamic_sql::ExecutedVariable) -> Self {
        match (self.is_empty(), variable.whole) {
            (true, _) => Self::default(),
            (false, true) => self,
            (false, false) => Self::of(variable),
        }
    }
}

/// A routine the script creates ([`TextFlows`]): its name's parts, each
/// parameter's key in order (`None` for one with no name), and the span of
/// the statement creating it, which its body's statements fall in. A
/// trigger, an event, a task or a `DO` block is a routine no call names:
/// no name and no parameters.
struct CreatedRoutine {
    name: Vec<IdentKey>,
    params: Vec<Option<IdentKey>>,
    span: lexer::token::Span,
    /// Whether its body was not read: none was, or a statement of it does
    /// not parse. What it runs of an argument is not established.
    unread: bool,
}

/// Where the calls of a script bind arguments to routine parameters
/// ([`TextFlows::arguments_run`]).
#[derive(Debug, Clone, Default)]
struct BoundArguments {
    /// Each argument bound to each parameter of a routine the script
    /// defines.
    parameters: std::collections::BTreeMap<FlowVariable, Vec<lexer::token::Span>>,
    /// Each argument bound to a parameter of a routine another script
    /// defines that takes a secret: its name says so, or the routine writes
    /// it where a secret's value goes ([`facts::reasoning::ParameterRun::secret`]).
    secret_elsewhere: Vec<lexer::token::Span>,
}

/// A call of a named routine ([`TextFlows`]): whether it is a statement
/// (`EXEC p`, `CALL p`) rather than a function call, where its statement
/// starts, the scope of its variables, the name called, and each argument
/// in order, with the key of the parameter it is written to by name.
struct ScriptCall<'a> {
    statement: bool,
    /// Whether a `FROM` reads the call as a table.
    table: bool,
    /// The statement that makes the call.
    owner: lexer::token::Span,
    at: u32,
    scope: VariableScope,
    name: Vec<IdentKey>,
    arguments: Vec<(Option<IdentKey>, Option<&'a ast::AstExpr>)>,
    /// The value of each argument that is one string literal, in order.
    texts: Vec<Option<String>>,
}

impl ScriptCall<'_> {
    /// The argument written to the parameter at `position`, named `param`:
    /// the one written to it by name, else the one at its position written
    /// by none.
    fn bound_argument(&self, position: usize, param: Option<&IdentKey>) -> Option<usize> {
        param
            .and_then(|param| {
                self.arguments
                    .iter()
                    .position(|(name, _)| name.as_ref() == Some(param))
            })
            .or_else(|| {
                self.arguments
                    .get(position)
                    .is_some_and(|(name, _)| name.is_none())
                    .then_some(position)
            })
    }
}

/// What [`script_context_fold`] reads of the routines a script creates
/// and calls: which variable's text each variable's value writes, which
/// variables the statements that run SQL text run, and each call. A call
/// writes each argument to the parameter it is bound to, by name or by
/// position, as an assignment does; a routine runs a parameter where its
/// text reaches the text a statement of its body runs.
#[derive(Default)]
struct TextFlows<'a> {
    routines: Vec<CreatedRoutine>,
    /// The routines by the last part of their name.
    named: std::collections::BTreeMap<IdentKey, Vec<usize>>,
    /// Each variable a statement runs, with how and where the statement
    /// starts.
    runs: Vec<(FlowVariable, RunWays, u32)>,
    /// Where the first statement assigning each variable starts.
    first_assigned: std::collections::BTreeMap<FlowVariable, u32>,
    /// For each variable assigned, the variables written in its values,
    /// each with where the statement assigning it starts.
    written: std::collections::BTreeMap<
        FlowVariable,
        Vec<(FlowVariable, ir::dynamic_sql::ExecutedVariable, u32)>,
    >,
    calls: Vec<ScriptCall<'a>>,
    /// The nodes of the calls read.
    calls_read: std::collections::BTreeSet<ast::NodeId>,
}

impl<'a> TextFlows<'a> {
    /// The scope of the variables of a statement that starts at `at` in
    /// `batch`, the statements before it read: the routine whose body holds
    /// it, else the batch. `open` holds the routines whose bodies may hold
    /// it, innermost last, and loses those that end before `at`.
    fn scope_at(&self, open: &mut Vec<usize>, at: u32, batch: usize) -> VariableScope {
        while open
            .last()
            .and_then(|&id| self.routines.get(id))
            .is_some_and(|routine| routine.span.end <= at)
        {
            open.pop();
        }
        match open.last() {
            Some(&id) => VariableScope::Routine(id),
            None => VariableScope::Batch(batch),
        }
    }

    /// A statement in `scope` that starts at `at` assigns `text` to its
    /// variable.
    fn assigned(
        &mut self,
        names: VariableNames<'_>,
        scope: VariableScope,
        text: &ir::dynamic_sql::AssignedText,
        at: u32,
    ) {
        let Some(target) = names.variable(scope, &text.name, text.session) else {
            return;
        };
        self.first_assigned.entry(target.clone()).or_insert(at);
        let written: Vec<_> = ir::dynamic_sql::executed_variables(&text.pieces)
            .into_iter()
            .filter_map(|variable| {
                Some((
                    names.variable(scope, &variable.name, variable.session)?,
                    variable,
                    at,
                ))
            })
            .collect();
        if !written.is_empty() {
            self.written.entry(target).or_default().extend(written);
        }
    }

    /// A statement in `scope` that starts at `at` runs the text of `pieces`.
    fn executed(
        &mut self,
        names: VariableNames<'_>,
        scope: VariableScope,
        pieces: &[ir::dynamic_sql::TextPiece],
        at: u32,
    ) {
        for variable in ir::dynamic_sql::executed_variables(pieces) {
            if let Some(key) = names.variable(scope, &variable.name, variable.session) {
                self.runs.push((key, RunWays::of(&variable), at));
            }
        }
    }

    /// Whether `variable` is a parameter of the routine whose body runs it
    /// at `at`, assigned in that body before: the text run is then what the
    /// assignment wrote, not the call's.
    fn parameter_assigned_before(&self, variable: &FlowVariable, at: u32) -> bool {
        let (scope, key) = variable;
        let id = match scope {
            VariableScope::Routine(id) => id,
            VariableScope::Session | VariableScope::Batch(_) => return false,
        };
        self.routines
            .get(*id)
            .is_some_and(|routine| routine.params.iter().flatten().any(|param| param == key))
            && self
                .first_assigned
                .get(variable)
                .is_some_and(|&assigned| assigned < at)
    }

    /// The calls of a named routine `stmt`, at `at` in `scope`, makes.
    fn called(&mut self, stmt: &'a ast::AstStmt, at: u32, scope: VariableScope, sql: &str) {
        for call in ir::dynamic_sql::routine_calls(stmt, sql) {
            // A query an assignment holds is read again as a statement of
            // its own; each call is read once.
            if !self.calls_read.insert(call.node) {
                continue;
            }
            let name = routine_name(call.name, sql);
            if name.is_empty() {
                continue;
            }
            let arguments: Vec<(Option<IdentKey>, Option<&ast::AstExpr>)> = call
                .arguments
                .into_iter()
                .map(|(name, value)| (name.and_then(|name| variable_key(&name, sql)), value))
                .collect();
            let texts = arguments
                .iter()
                .map(|(_, value)| {
                    let span = (*value)?.span();
                    let text = sql.get(span.start as usize..span.end as usize)?;
                    crate::ir::span_extract::string_literal_value(text)
                })
                .collect();
            self.calls.push(ScriptCall {
                statement: call.node == stmt.node_id(),
                table: call.table,
                owner: stmt.span(),
                at,
                scope,
                name,
                arguments,
                texts,
            });
        }
    }

    /// The routine `stmt` creates, by its place among the routines: a
    /// procedure or a function, or a statement holding a routine's body.
    fn created(&mut self, stmt: &ast::AstStmt, sql: &str) -> Option<usize> {
        let (name, params) = match ir::dynamic_sql::created_routine(stmt) {
            Some((name, params)) => (
                routine_name(name, sql),
                params
                    .into_iter()
                    .map(|param| param.and_then(|param| variable_key(&param, sql)))
                    .collect(),
            ),
            None if stmt.bodies().iter().any(|body| is_routine_body(body.role)) => {
                (Vec::new(), Vec::new())
            }
            None => return None,
        };
        let id = self.routines.len();
        if let Some(last) = name.last() {
            self.named.entry(last.clone()).or_default().push(id);
        }
        self.routines.push(CreatedRoutine {
            name,
            params,
            span: stmt.span(),
            unread: definition_unread(stmt),
        });
        Some(id)
    }

    /// The text of each call's argument that the routine called runs, as
    /// (where the call's statement starts, the scope of its variables, the
    /// pieces of the text run): the
    /// argument whole where the routine runs its parameter as the whole
    /// text, and each of its literals as written, quotes and all, where the
    /// routine writes it into the text run. A routine runs a parameter
    /// whose text reaches a variable a statement of its body runs, through
    /// the values of its variables and through the arguments of the calls
    /// its body makes, at any depth. A routine another script of the run
    /// defines, as `elsewhere` tells each of its definitions, runs an
    /// argument as that definition says; a call statement into a routine
    /// the run holds no definition of has every argument read as written
    /// into the text run. Each variable's ways grow at most three times,
    /// and each argument's text is read once. With them, the text of each
    /// argument one of several routines a name binds to may run whole, the
    /// text of each argument a routine of the dialect runs as SQL, by the
    /// statement that calls it, and where each call binds its arguments
    /// ([`ArgumentsRun`]).
    fn arguments_run(
        self,
        names: VariableNames<'_>,
        dialect: &dyn dialect::Dialect,
        elsewhere: &dyn facts::reasoning::Reasoning,
    ) -> ArgumentsRun {
        use ir::dynamic_sql::TextPiece;
        // Each argument bound to a parameter that takes a secret of a
        // routine another script defines.
        let mut secret_elsewhere: Vec<lexer::token::Span> = Vec::new();
        // Each argument a parameter is bound to, as (call, argument).
        let mut bound: std::collections::BTreeMap<FlowVariable, Vec<(usize, usize)>> =
            std::collections::BTreeMap::new();
        // The calls a name binds to more than one routine of (a bare name
        // over routines of several schemas, a routine several scripts
        // define): their arguments are masked as the routines run them, and
        // none is read as the statements run.
        let mut ambiguous: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        // How each argument is run by a routine the script does not define.
        let mut outside: std::collections::BTreeMap<(usize, usize), RunWays> =
            std::collections::BTreeMap::new();
        // The arguments a routine of the dialect runs as SQL.
        let mut system_runs: std::collections::BTreeSet<(usize, usize)> =
            std::collections::BTreeSet::new();
        // The dialect's functions, read once the first call needs them.
        for (c, call) in self.calls.iter().enumerate() {
            let Some(last) = call.name.last() else {
                continue;
            };
            let mut routines_bound = 0usize;
            for &id in self.named.get(last).into_iter().flatten() {
                let Some(routine) = self.routines.get(id) else {
                    continue;
                };
                if !ir::lower::routine_names_agree(&routine.name, &call.name) {
                    continue;
                }
                routines_bound += 1;
                // A routine whose body was not read may run any argument.
                if routine.unread {
                    for argument in 0..call.arguments.len() {
                        outside.entry((c, argument)).or_default().operand = true;
                    }
                }
                for (position, param) in routine.params.iter().enumerate() {
                    let Some(param) = param else {
                        continue;
                    };
                    if let Some(argument) = call.bound_argument(position, Some(param)) {
                        bound
                            .entry((VariableScope::Routine(id), param.clone()))
                            .or_default()
                            .push((c, argument));
                    }
                }
            }
            let definitions = elsewhere.routines_elsewhere(&call.name);
            routines_bound += definitions.len();
            if definitions.iter().any(|definition| definition.unread) {
                for argument in 0..call.arguments.len() {
                    outside.entry((c, argument)).or_default().operand = true;
                }
            }
            for definition in &definitions {
                for (position, param) in definition.parameters.iter().enumerate() {
                    let named_secret = param
                        .name
                        .as_ref()
                        .is_some_and(|name| lexega_syntax::secrets::is_secret_name(name.as_str()));
                    if named_secret || param.secret {
                        let value = call
                            .bound_argument(position, param.name.as_ref())
                            .and_then(|argument| call.arguments.get(argument))
                            .and_then(|(_, value)| *value);
                        secret_elsewhere.extend(value.map(|value| value.span()));
                    }
                    let how = match param.run {
                        Some(facts::reasoning::ArgumentRun::Whole) => RunWays {
                            whole: true,
                            ..RunWays::default()
                        },
                        Some(facts::reasoning::ArgumentRun::WrittenInto) => RunWays {
                            operand: true,
                            ..RunWays::default()
                        },
                        None => continue,
                    };
                    if let Some(argument) = call.bound_argument(position, param.name.as_ref()) {
                        let now = outside.entry((c, argument)).or_default();
                        *now = now.union(how);
                    }
                }
            }
            // A routine the dialect defines does with each argument what it
            // states, an argument it runs as SQL text read as text the call
            // runs. What cannot be established is withheld: a routine the
            // run holds no definition of may run any argument it is called
            // with, and a function too where a function a user defines can
            // run SQL text and the dialect defines none of its name.
            if routines_bound == 0 {
                let uses = match system_routine_uses(call, dialect) {
                    Some(uses) => uses,
                    None if call.statement
                        || (may_run_sql_text(dialect, call.table)
                            && !names_builtin_function(&call.name, dialect)) =>
                    {
                        vec![(None, None); call.arguments.len()]
                    }
                    None => Vec::new(),
                };
                for (argument, (reads, masked)) in uses.into_iter().enumerate() {
                    let how = match (reads, masked) {
                        (
                            Some(
                                dialect::ArgumentUse::Value
                                | dialect::ArgumentUse::Name
                                | dialect::ArgumentUse::Flag
                                | dialect::ArgumentUse::ConnectionString,
                            ),
                            _,
                        ) => continue,
                        (
                            Some(
                                dialect::ArgumentUse::RunsSql
                                | dialect::ArgumentUse::RunsSqlRemotely
                                | dialect::ArgumentUse::RunsSqlInJob,
                            ),
                            _,
                        ) => {
                            system_runs.insert((c, argument));
                            RunWays {
                                whole: true,
                                ..RunWays::default()
                            }
                        }
                        // The forms the call fits read the argument apart,
                        // as a name, an option, a connection or SQL text it
                        // runs: masked as the SQL text, which masks the most
                        // of those, and not read as statements.
                        (
                            None,
                            Some(
                                dialect::ArgumentUse::RunsSql
                                | dialect::ArgumentUse::RunsSqlRemotely
                                | dialect::ArgumentUse::RunsSqlInJob,
                            ),
                        ) => RunWays {
                            whole: true,
                            ..RunWays::default()
                        },
                        (None, Some(dialect::ArgumentUse::ConnectionString)) => continue,
                        (
                            Some(dialect::ArgumentUse::Command | dialect::ArgumentUse::Credential),
                            _,
                        )
                        | (
                            None,
                            Some(
                                dialect::ArgumentUse::Value
                                | dialect::ArgumentUse::Name
                                | dialect::ArgumentUse::Flag
                                | dialect::ArgumentUse::Command
                                | dialect::ArgumentUse::Credential,
                            )
                            | None,
                        ) => RunWays {
                            operand: true,
                            ..RunWays::default()
                        },
                    };
                    let now = outside.entry((c, argument)).or_default();
                    *now = now.union(how);
                }
            }
            if routines_bound > 1 {
                ambiguous.insert(c);
            }
        }
        // Where each argument bound to each parameter is written.
        let parameters = bound
            .iter()
            .map(|(param, arguments)| {
                let spans = arguments
                    .iter()
                    .filter_map(|&(c, a)| {
                        self.calls
                            .get(c)
                            .and_then(|call| call.arguments.get(a))
                            .and_then(|(_, value)| *value)
                            .map(|value| value.span())
                    })
                    .collect();
                (param.clone(), spans)
            })
            .collect();
        let parameter_arguments = BoundArguments {
            parameters,
            secret_elsewhere,
        };
        if bound.is_empty() && outside.is_empty() {
            return ArgumentsRun {
                bound: parameter_arguments,
                ..ArgumentsRun::default()
            };
        }
        let mut texts: std::collections::BTreeMap<(usize, usize), Vec<TextPiece>> =
            std::collections::BTreeMap::new();
        let mut text_of = |(c, a): (usize, usize)| -> Vec<TextPiece> {
            texts
                .entry((c, a))
                .or_insert_with(|| {
                    self.calls
                        .get(c)
                        .and_then(|call| call.arguments.get(a))
                        .and_then(|(_, value)| *value)
                        .map(|value| ir::dynamic_sql::text_pieces(value, names.sql, dialect))
                        .unwrap_or_default()
                })
                .clone()
        };
        // How each variable's text is run, grown from the statements that
        // run text until nothing grows.
        let mut ways: std::collections::BTreeMap<FlowVariable, RunWays> =
            std::collections::BTreeMap::new();
        let mut pending: Vec<FlowVariable> = Vec::new();
        fn reach(
            ways: &mut std::collections::BTreeMap<FlowVariable, RunWays>,
            pending: &mut Vec<FlowVariable>,
            variable: FlowVariable,
            how: RunWays,
        ) {
            let now = ways.entry(variable.clone()).or_default();
            let grown = now.union(how);
            if grown != *now {
                *now = grown;
                pending.push(variable);
            }
        }
        for (variable, how, at) in &self.runs {
            let how = if self.parameter_assigned_before(variable, *at) {
                how.written_into()
            } else {
                *how
            };
            reach(&mut ways, &mut pending, variable.clone(), how);
        }
        // A variable an argument run outside the script writes is run as the
        // argument is.
        for (&(c, a), how) in &outside {
            let Some(scope) = self.calls.get(c).map(|call| call.scope) else {
                continue;
            };
            for written in ir::dynamic_sql::executed_variables(&text_of((c, a))) {
                if let Some(variable) = names.variable(scope, &written.name, written.session) {
                    reach(&mut ways, &mut pending, variable, how.carried_to(&written));
                }
            }
        }
        while let Some(variable) = pending.pop() {
            let how = ways.get(&variable).copied().unwrap_or_default();
            for (written, as_written, at) in self.written.get(&variable).into_iter().flatten() {
                // A parameter assigned before its text is written into
                // another variable's gives it what the assignment wrote.
                let carried = how.carried_to(as_written);
                let carried = if self.parameter_assigned_before(written, *at) {
                    carried.written_into()
                } else {
                    carried
                };
                reach(&mut ways, &mut pending, written.clone(), carried);
            }
            for &(c, a) in bound.get(&variable).into_iter().flatten() {
                let Some(scope) = self.calls.get(c).map(|call| call.scope) else {
                    continue;
                };
                for written in ir::dynamic_sql::executed_variables(&text_of((c, a))) {
                    if let Some(variable) = names.variable(scope, &written.name, written.session) {
                        reach(&mut ways, &mut pending, variable, how.carried_to(&written));
                    }
                }
            }
        }
        // Each argument run, with every way a routine called runs it.
        let mut run: std::collections::BTreeMap<(usize, usize), RunWays> = outside;
        for (param, arguments) in &bound {
            let how = ways.get(param).copied().unwrap_or_default();
            if how.is_empty() {
                continue;
            }
            for &argument in arguments {
                let now = run.entry(argument).or_default();
                *now = now.union(how);
            }
        }
        let routine_runs = system_runs
            .iter()
            .filter_map(|&(c, a)| {
                Some(RoutineRun {
                    owner: self.calls.get(c)?.owner,
                    text: text_of((c, a)),
                })
            })
            .collect();
        let mut out = Vec::new();
        let mut may_run = Vec::new();
        for ((c, a), how) in run {
            let Some((at, scope)) = self.calls.get(c).map(|call| (call.at, call.scope)) else {
                continue;
            };
            let text = text_of((c, a));
            // A routine of several a name binds to that runs the argument
            // whole may run it: its text is read for what it masks alone.
            let how = if ambiguous.contains(&c) {
                if how.whole {
                    may_run.push((at, scope, text.clone()));
                }
                how.written_into()
            } else {
                how
            };
            out.extend(
                argument_run_texts(text, how)
                    .into_iter()
                    .map(|pieces| (at, scope, pieces)),
            );
        }
        ArgumentsRun {
            run: out,
            may_run,
            routine_runs,
            bound: parameter_arguments,
        }
    }
}

/// What [`TextFlows::arguments_run`] reads of a script's calls.
#[derive(Default)]
struct ArgumentsRun {
    /// The text of each argument a routine called runs.
    run: Vec<ArgumentText>,
    /// The text of each argument one of the routines a name binds to runs
    /// whole, where another may not: what it masks is read, never the
    /// statements it runs.
    may_run: Vec<ArgumentText>,
    /// Each argument a routine of the dialect runs as SQL.
    routine_runs: Vec<RoutineRun>,
    /// Where the calls bind arguments to parameters.
    bound: BoundArguments,
}

/// The text of an argument a routine of the dialect runs as SQL
/// ([`dialect::Dialect::system_routine`]), with the statement that calls it.
#[derive(Debug, Clone)]
pub struct RoutineRun {
    /// The span of the statement that makes the call.
    pub owner: lexer::token::Span,
    /// The pieces of the argument's text.
    pub text: Vec<ir::dynamic_sql::TextPiece>,
}

/// Whether a function call may run SQL text it is passed in `dialect`: a
/// function a user defines can, or, read as a `table` by a `FROM`, it may
/// call a procedure.
fn may_run_sql_text(dialect: &dyn dialect::Dialect, table: bool) -> bool {
    dialect.user_functions_run_sql_text() || (table && dialect.table_calls_may_run_procedures())
}

/// Whether a call naming the parts `name` names a function `dialect`
/// defines, which runs none of its arguments: written bare and known to its
/// catalog, or written in the schema its built-ins are in. The dialect's
/// catalog is built once for the process
/// ([`ir::FunctionCatalog::dialect_defined`]).
fn names_builtin_function(name: &[IdentKey], dialect: &dyn dialect::Dialect) -> bool {
    if name.is_empty() {
        return false;
    }
    let catalog =
        ir::FunctionCatalog::dialect_defined(ir::CatalogDialect::from_dialect_name(dialect.name()));
    names_builtin_function_in(name, dialect, catalog)
}

/// [`names_builtin_function`] against `catalog`, the dialect's.
pub(crate) fn names_builtin_function_in(
    name: &[IdentKey],
    dialect: &dyn dialect::Dialect,
    catalog: &ir::FunctionCatalog,
) -> bool {
    let Some((function, qualifier)) = name.split_last() else {
        return false;
    };
    match qualifier.last() {
        None => catalog.is_builtin(function),
        Some(schema) => dialect
            .builtin_function_schema()
            .is_some_and(|builtin| ir::lower::routine_name(builtin).last() == Some(schema)),
    }
}

/// What a routine of the dialect does with an argument, and what a report
/// masks of it where the forms a call fits read it apart
/// ([`system_routine_uses`]).
type ArgumentReading = (Option<dialect::ArgumentUse>, Option<dialect::ArgumentUse>);

/// What the routine of `dialect`'s own that `call` names does with each of
/// its arguments ([`dialect::Dialect::system_routine`]), each with what a
/// report masks of it where the forms the call fits read it apart
/// ([`dialect::SystemRoutine::masking_uses`]); `None` where the call names
/// none.
fn system_routine_uses(
    call: &ScriptCall<'_>,
    dialect: &dyn dialect::Dialect,
) -> Option<Vec<ArgumentReading>> {
    let parts: Vec<&str> = call.name.iter().map(IdentKey::as_str).collect();
    let routine = dialect.system_routine(&parts)?;
    let written: Vec<dialect::WrittenArgument<'_>> = call
        .arguments
        .iter()
        .zip(&call.texts)
        .map(|((name, value), text)| dialect::WrittenArgument {
            name: name.as_ref().map(IdentKey::as_str),
            value: value.map_or(dialect::WrittenValue::Other, dialect::WrittenValue::of),
            text: text.as_deref(),
        })
        .collect();
    Some(
        routine
            .argument_uses(&written)
            .into_iter()
            .zip(routine.masking_uses(&written))
            .collect(),
    )
}

/// The texts a routine run `how` runs of an argument whose text is `text`:
/// the text written in as one string where the routine writes it into the
/// text it runs, what is around it being the routine's and not the call's,
/// and the text whole where it runs it whole.
fn argument_run_texts(
    text: Vec<ir::dynamic_sql::TextPiece>,
    how: RunWays,
) -> Vec<Vec<ir::dynamic_sql::TextPiece>> {
    use ir::dynamic_sql::TextPiece;
    let mut out = Vec::new();
    if text.is_empty() {
        return out;
    }
    if how.operand || how.quoted {
        out.push(
            std::iter::once(TextPiece::Break)
                .chain(text.iter().map(written_quoted))
                .chain(std::iter::once(TextPiece::Break))
                .collect(),
        );
    }
    if how.whole {
        out.push(text);
    }
    out
}

/// `piece` written as a quoted literal: a literal's text with its quotes,
/// a variable's value quoted as a literal.
fn written_quoted(piece: &ir::dynamic_sql::TextPiece) -> ir::dynamic_sql::TextPiece {
    use ir::dynamic_sql::{HoleQuoting, TextPiece};
    match piece {
        TextPiece::Literal(literal) => TextPiece::QuotedLiteral(*literal),
        TextPiece::Variable {
            name,
            at,
            quoting: HoleQuoting::Raw,
            session,
        } => TextPiece::Variable {
            name: *name,
            at: *at,
            quoting: HoleQuoting::LitQuoter,
            session: *session,
        },
        TextPiece::Choice { at, choices } => TextPiece::Choice {
            at: *at,
            choices: choices
                .iter()
                .map(|choice| choice.iter().map(written_quoted).collect())
                .collect(),
        },
        TextPiece::QuotedLiteral(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Variable { .. }
        | TextPiece::Value { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Break => piece.clone(),
    }
}

/// The parts of the routine name written at `span` ([`ir::lower::routine_name`]).
fn routine_name(span: lexer::token::Span, sql: &str) -> Vec<IdentKey> {
    sql.get(span.start as usize..span.end as usize)
        .map(ir::lower::routine_name)
        .unwrap_or_default()
}

/// Split a `USE` target span into its dot-separated identifier
/// components, each normalized via the standard identifier
/// normalization. Mirrors `use_plan::first_component_target`'s
/// slice-and-normalize but keeps every component (a namespace can be
/// `db.schema`).
fn use_target_components(sql: &str, span: lexer::token::Span) -> Vec<facts::IdentName> {
    let Some(raw) = ir::use_plan::use_object_name(sql, span) else {
        return Vec::new();
    };
    ir::lower_ddl::split_qualified(&raw)
        .iter()
        .map(|component| facts::IdentName::plain(component.as_str()))
        .collect()
}

/// Script-level session context, folded once over the top-level
/// statement sequence. Overlaid onto each statement's `ScriptContext`
/// before rule evaluation, and used to qualify bare table references at
/// lowering. Tracks the active session role and the active
/// database / schema namespace, and holds the string literals the script
/// runs as dynamic SQL.
#[derive(Debug, Clone, Default)]
pub struct ScriptContextFold {
    /// (effect_position, role) — the role set by `USE ROLE`, in effect
    /// from this byte offset until the next change. Ordered ascending.
    role_changes: Vec<(u32, facts::IdentName)>,
    /// (effect_position, database) — the default database set by
    /// `USE DATABASE` / bare `USE <db>` / the db side of `USE <db>.<schema>`.
    /// Unknown from a change the run cannot place.
    db_changes: Vec<(u32, PartSet<facts::IdentName>)>,
    /// (effect_position, schema) — the default schema set by `USE SCHEMA`
    /// / the schema side of `USE <db>.<schema>` / `SET search_path`; `None`
    /// from a reset of the search path; unknown as the database is.
    schema_changes: Vec<(u32, PartSet<Option<facts::IdentName>>)>,
    /// Each `USE` written with `IDENTIFIER(…)` that runs where it is
    /// written, by where it takes effect, and what it sets
    /// ([`Self::resolving_uses`]), read into `use_db_changes` and
    /// `use_schema_changes`, which the readers take beside the changes
    /// above.
    pending_uses: Vec<(u32, PendingUse)>,
    use_db_changes: Vec<(u32, PartSet<facts::IdentName>)>,
    use_schema_changes: Vec<(u32, PartSet<Option<facts::IdentName>>)>,
    /// The parts the run starts the script in that hold a value it does
    /// not know: each until a change above sets it.
    unknown_at_start: Vec<ir::SessionPart>,
    /// The parts not known within stretches of routine bodies, after a
    /// statement of the body changes them.
    routine_unknown: Vec<(std::ops::Range<u32>, Vec<ir::SessionPart>)>,
    /// (effect_position, schemas) — the schemas a `SET search_path` of more
    /// than one schema lists, searched in order while no schema is set;
    /// empty from any other change of the schema, which leaves the
    /// dialect's own path.
    search_path_changes: Vec<(u32, Vec<facts::IdentName>)>,
    /// Where a search path set names the session's user (`$user`), whose
    /// schema the run does not know ([`Self::stated_session_at`]).
    user_path_changes: Vec<(u32, bool)>,
    /// The bodies of routines a `SET search_path` clause of their own runs
    /// under that path, each by the range of the script it covers and the
    /// schemas it lists.
    routine_search_paths: Vec<(std::ops::Range<u32>, Vec<facts::IdentName>)>,
    /// The bodies of routines that run in the routine's own namespace, each
    /// by the range of the script it covers and the parts its name gives.
    routine_namespaces: Vec<(std::ops::Range<u32>, RoutineNamespace)>,
    /// The schema elements of each T-SQL `CREATE SCHEMA`, by the range of
    /// the script they cover: a name written without a schema there is one
    /// of the new schema, whatever the session's is.
    schema_element_scopes: Vec<(std::ops::Range<u32>, facts::IdentName)>,
    /// The schemas the dialect looks for a name written without one in,
    /// where the script sets none; empty where the connection decides.
    default_search_path: &'static [&'static str],
    /// The string literals the script runs as dynamic SQL, at any depth,
    /// each the whole text run or a run of literal operands of the
    /// concatenation that builds it: one a statement executes as written,
    /// and one assigned to a variable a statement executes by name.
    dynamic_sql_literals: Vec<ir::dynamic_sql::ExecutedLiteral>,
    /// The spans (start, end) of those literals run as written: by a
    /// statement, or through a variable whose whole text one is when run.
    run_as_written: std::collections::BTreeSet<(u32, u32)>,
    /// Each argument a routine of the dialect runs as SQL.
    routine_runs: Vec<RoutineRun>,
    /// The spans (start, end) of the statements, at any depth, the parser
    /// read only up to a token it does not bind.
    cut_statements: std::collections::BTreeSet<(u32, u32)>,
    /// The variables and routine parameters the script declares, each
    /// with the stretch of the script whose statements read it.
    declared: Vec<DeclaredScope>,
    /// The functions the script's top-level statements define, in order:
    /// where the statement starts, the name as written, what a call returns.
    declared_functions: Vec<(u32, String, ast::AstFunctionReturns)>,
    /// What each variable holds, from where ([`variable_timelines`]).
    variable_texts: std::collections::BTreeMap<FlowVariable, Vec<(u32, Option<String>)>>,
    /// The span of each routine the script creates, by its place.
    routine_spans: Vec<lexer::token::Span>,
    /// Every statement at every depth, in the order
    /// [`flatten_stmts_for_rules`] gives them.
    statements: Vec<FoldStatement>,
    /// The index in `statements` of the statement written at each span.
    statement_at: std::collections::BTreeMap<(u32, u32), usize>,
    /// Where each batch after the first starts.
    batch_starts: Vec<u32>,
    /// Where each statement that calls a routine ends, in order.
    calls_end: Vec<u32>,
    /// Each string literal assigned to each variable, with where its
    /// statement starts.
    held_literals:
        std::collections::BTreeMap<FlowVariable, Vec<(u32, ir::dynamic_sql::ExecutedLiteral)>>,
    /// Where each argument a call of the script binds to a routine's
    /// parameter is written.
    parameter_arguments: BoundArguments,
    /// Which of the dialect's variables every statement reads.
    session_variables: ir::dynamic_sql::SessionVariables,
    /// The statements the script prepares, with the values each execution
    /// of them binds.
    prepared: Vec<PreparedStatement>,
    /// Each value a `SELECT` reads into a variable whose text a statement
    /// runs: the span of the `SELECT` and the value's place in its select
    /// list.
    run_reads: Vec<(lexer::token::Span, usize)>,
    /// Each table variable the script declares.
    declared_tables: Vec<DeclaredTable>,
    /// Each statement that makes, drops or gives a `MODE` to a network
    /// rule, in script order ([`Self::network_rule_mode`]).
    network_rules: Vec<NetworkRuleEvent>,
    /// Each statement that makes or drops a principal, in script order
    /// ([`Self::created_principal_at`]).
    principals: Vec<PrincipalEvent>,
    /// What each top-level statement does to a table's properties, in
    /// script order ([`Self::target_properties_at`]).
    property_changes: Vec<PropertyChange>,
    /// The table each statement that maintains one acts on, by the
    /// statement's span.
    maintained: std::collections::BTreeMap<(u32, u32), ir::TableTarget>,
    /// The principals the run's scripts create ([`Self::knowing_principals`]).
    run_principals: RunPrincipals,
    /// The values the caller binds to the text's parameter markers, by
    /// their key ([`Self::binding`]).
    bound: std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue>,
}

impl ScriptContextFold {
    /// What the variable written at `reference` of `sql`, the script read
    /// under `dialect`, holds there: the text of each string literal
    /// assigned to it before the statement that writes it, and, for a
    /// routine's parameter, each literal of the argument a call of the
    /// script binds to it ([`literals_written`]), or what the variable that
    /// argument names holds; for a placeholder of a statement the script
    /// prepares, each value an execution of it binds, read as an argument
    /// is. None for a reference in no statement of the script.
    pub(crate) fn literals_held_at(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        reference: lexer::token::Span,
    ) -> Vec<lexer::token::Span> {
        self.literals_held(sql, dialect, reference, true)
    }

    /// The variable the reference written at `reference` of `sql` reads, as
    /// the innermost statement of the script holding it scopes it, with
    /// where that statement starts. None for a reference in no statement of
    /// the script.
    fn variable_at(&self, sql: &str, reference: lexer::token::Span) -> Option<(u32, FlowVariable)> {
        // The innermost statement holding the reference: the last to start
        // at or before it that ends at or after it, the shortest of those
        // starting together.
        let mut holding: Option<((u32, u32), usize)> = None;
        for (&(start, end), &index) in self
            .statement_at
            .range(..=(reference.start, u32::MAX))
            .rev()
        {
            if holding.is_some_and(|((held, _), _)| start < held) {
                break;
            }
            if end >= reference.end {
                holding = Some(((start, end), index));
            }
        }
        let ((start, _), index) = holding?;
        let names = VariableNames {
            sql,
            session_variables: self.session_variables,
        };
        let variable = names.referenced(self.statements.get(index)?.scope, &reference)?;
        Some((start, variable))
    }

    /// The columns, in order, of each table variable declared before `at`
    /// in the batch holding it, by its name; the last declaration of a name
    /// stands.
    pub(crate) fn declared_tables_at(&self, at: u32) -> Vec<(IdentKey, Vec<String>)> {
        let batch = self
            .batch_starts
            .iter()
            .filter(|start| **start <= at)
            .count();
        let mut out: Vec<(IdentKey, Vec<String>)> = Vec::new();
        for table in self
            .declared_tables
            .iter()
            .filter(|table| table.batch == batch && table.at < at)
        {
            out.retain(|(name, _)| *name != table.name);
            out.push((table.name.clone(), table.columns.clone()));
        }
        out
    }

    /// The parameter of a procedure or function the script creates that the
    /// reference written at `reference` of `sql` reads: the span of the
    /// statement creating the routine, and the parameter's key.
    fn parameter_at(
        &self,
        sql: &str,
        reference: lexer::token::Span,
    ) -> Option<(lexer::token::Span, IdentKey)> {
        let (_, (scope, key)) = self.variable_at(sql, reference)?;
        let routine = match scope {
            VariableScope::Routine(id) => *self.routine_spans.get(id)?,
            VariableScope::Session | VariableScope::Batch(_) => return None,
        };
        let created = self
            .statement_at
            .get(&(routine.start, routine.end))
            .and_then(|&at| self.statements.get(at))?;
        created.parameters.contains(&key).then_some((routine, key))
    }

    /// [`Self::literals_held_at`], following an argument that names a
    /// variable to what it holds where `follow`.
    fn literals_held(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        reference: lexer::token::Span,
        follow: bool,
    ) -> Vec<lexer::token::Span> {
        let bound: Vec<lexer::token::Span> = self
            .prepared
            .iter()
            .filter_map(|prepared| prepared.bound_at(sql, dialect, reference))
            .flatten()
            .collect();
        if !bound.is_empty() {
            let mut out = Vec::new();
            for value in bound {
                out.extend(literals_written(sql, dialect, value));
                if follow {
                    out.extend(self.literals_held(sql, dialect, value, false));
                }
            }
            return out;
        }
        let Some((start, variable)) = self.variable_at(sql, reference) else {
            return Vec::new();
        };
        let content = |span: lexer::token::Span| {
            lexega_syntax::secrets::string_literal_content(span, sql, dialect)
        };
        let mut out: Vec<lexer::token::Span> = self
            .held_literals
            .get(&variable)
            .into_iter()
            .flatten()
            .filter(|(at, _)| *at < start)
            .flat_map(|(_, literal)| match literal {
                ir::dynamic_sql::ExecutedLiteral::Whole(span) => vec![content(*span)],
                ir::dynamic_sql::ExecutedLiteral::Run(parts) => parts
                    .iter()
                    .map(|part| part.within.unwrap_or_else(|| content(part.literal)))
                    .collect(),
            })
            .collect();
        for argument in self
            .parameter_arguments
            .parameters
            .get(&variable)
            .into_iter()
            .flatten()
        {
            out.extend(literals_written(sql, dialect, *argument));
            if follow {
                out.extend(self.literals_held(sql, dialect, *argument, false));
            }
        }
        out
    }

    /// The values each execution of the statement the script prepares from
    /// the text at `text` binds ([`bound_values`]).
    fn executions_of(
        &self,
        text: lexer::token::Span,
    ) -> Vec<Vec<(Option<IdentKey>, lexer::token::Span)>> {
        self.prepared
            .iter()
            .filter(|prepared| prepared.text == text)
            .flat_map(|prepared| prepared.executions.iter().cloned())
            .collect()
    }

    /// Each literal of each argument a call of the script binds to a
    /// parameter whose name says secret, of a routine this script or
    /// another of the run defines ([`literals_written`]), or what the
    /// variable that argument names holds.
    pub(crate) fn secret_parameter_arguments(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
    ) -> Vec<lexer::token::Span> {
        self.secret_bound_arguments()
            .flat_map(|argument| {
                let mut held = literals_written(sql, dialect, *argument);
                held.extend(self.literals_held(sql, dialect, *argument, false));
                held
            })
            .collect()
    }

    /// Where each argument a call of the script binds to a parameter that
    /// takes a secret is written: one whose name says secret, of a routine
    /// this script or another of the run defines, or one another script's
    /// routine writes in a secret's place.
    fn secret_bound_arguments(&self) -> impl Iterator<Item = &lexer::token::Span> {
        let bound = &self.parameter_arguments;
        bound
            .parameters
            .iter()
            .filter(|((_, key), _)| lexega_syntax::secrets::is_secret_name(key.as_str()))
            .flat_map(|(_, arguments)| arguments)
            .chain(&bound.secret_elsewhere)
    }

    /// The parameters of the procedures and functions the script creates
    /// that the references written at `places` of `sql` read, each a place
    /// a secret's value goes, and those passed to a parameter that takes a
    /// secret: each the span of the statement creating its routine, and its
    /// key.
    fn secret_parameters(
        &self,
        sql: &str,
        places: &[lexer::token::Span],
    ) -> Vec<(lexer::token::Span, IdentKey)> {
        let mut out: Vec<(lexer::token::Span, IdentKey)> = places
            .iter()
            .chain(self.secret_bound_arguments())
            .filter_map(|place| self.parameter_at(sql, *place))
            .collect();
        out.sort_by(|(a, a_key), (b, b_key)| {
            (a.start, a.end, a_key.as_str()).cmp(&(b.start, b.end, b_key.as_str()))
        });
        out.dedup();
        out
    }

    /// The texts the script's variables are known to hold at the statement
    /// that starts at `position`, in force while the guard lives: a name
    /// written `IDENTIFIER($v)` or `IDENTIFIER(:v)` in a statement lowered
    /// then is the name its variable holds. A session variable is unknown
    /// after a call: a caller's-rights procedure may set it. A parameter
    /// marker `:p` reads the value bound to it ([`Self::binding`]) where no
    /// variable of the statement's scope is declared or set under its name;
    /// a string bound so is also the name `IDENTIFIER(:p)` names.
    pub fn enter_statement(&self, position: u32) -> ir::statement_values::StatementValues {
        let local = self.scope_at(position);
        let mut values: std::collections::BTreeMap<_, _> = self
            .variable_texts
            .iter()
            .filter_map(|((scope, key), timeline)| {
                let session = *scope == VariableScope::Session;
                if !session && *scope != local {
                    return None;
                }
                let text = held_at(timeline, position, session, &self.calls_end)?;
                Some(((session, key.clone()), text.clone()))
            })
            .collect();
        let mut bound = std::collections::BTreeMap::new();
        for (key, value) in &self.bound {
            let declared = self.declared.iter().any(|scope| {
                (scope.from..scope.to).contains(&position) && scope.names.contains(key)
            });
            let set = self.variable_texts.iter().any(|((scope, set), timeline)| {
                *scope == local && set == key && timeline.iter().any(|(from, _)| *from <= position)
            });
            if declared || set {
                continue;
            }
            if let ir::statement_values::BoundValue::Text(text) = value {
                values
                    .entry((false, key.clone()))
                    .or_insert_with(|| text.clone());
            }
            bound.insert(key.clone(), value.clone());
        }
        ir::statement_values::StatementValues::enter(values, bound)
    }

    /// The fold with `parameters` bound to the text's parameter markers
    /// (`:name`), as the caller sends them with the text
    /// ([`Self::enter_statement`]). A value is read as the type it is bound
    /// as; one that is not a value of that type is bound to nothing.
    pub fn binding(mut self, parameters: &[analyzer::BoundParameter]) -> Self {
        self.bound = parameters
            .iter()
            .filter_map(|parameter| {
                let value = bound_value(parameter)?;
                Some((ir::dynamic_sql::variable_key(&parameter.name), value))
            })
            .collect();
        self.resolving_uses()
    }

    /// The fold with what each `USE` written with `IDENTIFIER(…)` sets read
    /// at its statement, under the values its variables and the caller's
    /// markers hold there ([`Self::enter_statement`]): the catalog and
    /// schema the text names, or, where the text is not known, each part
    /// the statement may set unknown.
    fn resolving_uses(mut self) -> Self {
        let mut db = Vec::new();
        let mut schema = Vec::new();
        for (effect, pending) in &self.pending_uses {
            let _values = self.enter_statement(pending.at);
            match ir::utils::identifier_string_name(&pending.text) {
                Some(name) => {
                    let parts: Vec<facts::IdentName> = ir::lower_ddl::split_qualified(&name)
                        .iter()
                        .map(|part| facts::IdentName::plain(part.as_str()))
                        .collect();
                    let (set_db, set_schema) = use_namespace(
                        pending.kind,
                        &parts,
                        pending.schema_after_catalog,
                        pending.database_level,
                    );
                    db.extend(set_db.map(|set| (*effect, PartSet::To(set))));
                    schema.extend(set_schema.map(|set| (*effect, PartSet::To(set))));
                }
                None => {
                    db.push((*effect, PartSet::Unknown));
                    schema.push((*effect, PartSet::Unknown));
                }
            }
        }
        db.sort_by_key(|(at, _)| *at);
        schema.sort_by_key(|(at, _)| *at);
        self.use_db_changes = db;
        self.use_schema_changes = schema;
        self
    }

    /// The change of the database in force at `position`: the last before
    /// it, a resolved `USE` among them.
    fn db_change_at(&self, position: u32) -> Option<&PartSet<facts::IdentName>> {
        latest_change_at(&self.db_changes, &self.use_db_changes, position)
    }

    /// The change of the schema in force at `position`, as
    /// [`Self::db_change_at`].
    fn schema_change_at(&self, position: u32) -> Option<&PartSet<Option<facts::IdentName>>> {
        latest_change_at(&self.schema_changes, &self.use_schema_changes, position)
    }

    /// The scope a statement that starts at `position` reads its own
    /// variables in: the innermost routine whose body holds it, else its
    /// batch.
    fn scope_at(&self, position: u32) -> VariableScope {
        let routine = self
            .routine_spans
            .iter()
            .enumerate()
            .filter(|(_, span)| span.start < position && position < span.end)
            .max_by_key(|(_, span)| span.start);
        match routine {
            Some((id, _)) => VariableScope::Routine(id),
            None => VariableScope::Batch(
                self.batch_starts
                    .iter()
                    .filter(|start| **start <= position)
                    .count(),
            ),
        }
    }

    /// The statements that hold the statement at `span`, innermost first.
    fn holders(&self, span: lexer::token::Span) -> impl Iterator<Item = &FoldStatement> {
        let first = self
            .statement_at
            .get(&(span.start, span.end))
            .and_then(|&at| self.statements.get(at))
            .and_then(|statement| statement.parent);
        std::iter::successors(first.and_then(|at| self.statements.get(at)), |holder| {
            holder.parent.and_then(|at| self.statements.get(at))
        })
    }

    /// The place, in the order [`flatten_stmts_for_rules`] gives the
    /// script's statements, of the innermost procedure, function or trigger
    /// whose body holds the statement at `span`.
    fn routine_holding(&self, span: lexer::token::Span) -> Option<usize> {
        let mut at = self
            .statement_at
            .get(&(span.start, span.end))
            .and_then(|&at| self.statements.get(at))
            .and_then(|statement| statement.parent);
        while let Some(place) = at {
            let holder = self.statements.get(place)?;
            if matches!(
                holder.body,
                Some(
                    facts::EnclosingKind::Procedure { .. }
                        | facts::EnclosingKind::Function { .. }
                        | facts::EnclosingKind::Trigger { .. }
                )
            ) {
                return Some(place);
            }
            at = holder.parent;
        }
        None
    }

    /// The parameters of the innermost procedure or function whose body
    /// holds the statement at `span`; none in a trigger's.
    fn parameters_at(&self, span: lexer::token::Span) -> &[IdentKey] {
        self.routine_holding(span)
            .and_then(|place| self.statements.get(place))
            .map_or(&[], |routine| routine.parameters.as_slice())
    }

    /// The bodies that hold the statement at `span`, outermost first.
    fn bodies_holding(&self, span: lexer::token::Span) -> Vec<facts::EnclosingKind> {
        let mut out: Vec<facts::EnclosingKind> = self
            .holders(span)
            .filter_map(|holder| holder.body.clone())
            .collect();
        out.reverse();
        out
    }

    /// The functions the script's top-level statements define, in order.
    pub(crate) fn declared_functions(&self) -> &[(u32, String, ast::AstFunctionReturns)] {
        &self.declared_functions
    }

    /// The variables and routine parameters declared around the
    /// statement that starts at `position`.
    fn declared_at(&self, position: u32) -> ir::lower::DeclaredNames {
        ir::lower::DeclaredNames::new(
            self.declared
                .iter()
                .filter(|scope| (scope.from..scope.to).contains(&position))
                .flat_map(|scope| scope.names.iter().cloned())
                .collect(),
        )
    }

    /// Whether the statement at `span` was read only up to a token the
    /// parser does not bind.
    fn is_cut(&self, span: lexer::token::Span) -> bool {
        self.cut_statements.contains(&(span.start, span.end))
    }

    /// The fold with `session` as the namespace in force from the start
    /// of the script: each part it names holds until a `USE` sets that
    /// part, so [`Self::session_context_at`] answers a part no `USE`
    /// before a position has set with `session`'s, a part `session` does
    /// not know included.
    pub fn starting_under(mut self, session: &ir::SessionContext) -> Self {
        if let Some(db) = session.db.as_deref() {
            self.db_changes
                .insert(0, (0, PartSet::To(facts::IdentName::plain(db))));
        }
        if let Some(schema) = session.schema.as_deref() {
            self.schema_changes
                .insert(0, (0, PartSet::To(Some(facts::IdentName::plain(schema)))));
        }
        self.unknown_at_start.clone_from(&session.unknown);
        self
    }

    /// The parts the session holds at `position` whose value the run does
    /// not know: those the last change before `position` leaves unknown,
    /// those it started in not knowing that no change before `position`
    /// set, and those a routine's body changes before `position` in it.
    fn unknown_at(&self, position: u32) -> Vec<ir::SessionPart> {
        let own = self.routine_namespace_at(position);
        [ir::SessionPart::Database, ir::SessionPart::Schema]
            .into_iter()
            .filter(|part| {
                // A routine's own namespace, in its body: the part its name
                // writes, else the session's where it is created.
                if let Some(own) = own {
                    let written = match part {
                        ir::SessionPart::Database => own.db.as_ref(),
                        ir::SessionPart::Schema => own.schema.as_ref(),
                    };
                    return match written {
                        Some(written) => written.known().is_none(),
                        None => self.unknown_at(own.created_at).contains(part),
                    };
                }
                let last_unknown = match part {
                    ir::SessionPart::Database => self
                        .db_change_at(position)
                        .map(|change| change.known().is_none()),
                    ir::SessionPart::Schema => self
                        .schema_change_at(position)
                        .map(|change| change.known().is_none()),
                };
                let in_routine = self
                    .routine_unknown
                    .iter()
                    .any(|(range, parts)| range.contains(&position) && parts.contains(part));
                in_routine || last_unknown.unwrap_or_else(|| self.unknown_at_start.contains(part))
            })
            .collect()
    }

    /// What the script's statements leave the database and schema as after
    /// its last statement: each part the last statement to set it names.
    pub fn namespace_left(&self) -> analyzer::NamespaceLeft {
        // What the session starts in is in force from position 0; a
        // statement's change from where the statement ends.
        let set_by_statement = |at: &u32| *at > 0;
        analyzer::NamespaceLeft {
            database: latest_change_at(&self.db_changes, &self.use_db_changes, u32::MAX)
                .filter(|_| {
                    self.db_changes
                        .iter()
                        .chain(&self.use_db_changes)
                        .any(|(at, _)| set_by_statement(at))
                })
                .map(|db| match db {
                    PartSet::To(db) => analyzer::DatabaseLeft::Named(db.raw.clone()),
                    PartSet::Unknown => analyzer::DatabaseLeft::Unknown,
                }),
            schema: latest_change_at(&self.schema_changes, &self.use_schema_changes, u32::MAX)
                .filter(|_| {
                    self.schema_changes
                        .iter()
                        .chain(&self.use_schema_changes)
                        .any(|(at, _)| set_by_statement(at))
                })
                .map(|schema| match schema {
                    PartSet::To(Some(schema)) => analyzer::SchemaLeft::Named(schema.raw.clone()),
                    PartSet::To(None) => analyzer::SchemaLeft::Unnamed,
                    PartSet::Unknown => analyzer::SchemaLeft::Unknown,
                }),
        }
    }

    /// Active role at a byte position: the last change at or before it.
    fn role_at(&self, position: u32) -> Option<&facts::IdentName> {
        last_change_at(&self.role_changes, position)
    }

    /// Last role established anywhere in the script (whole-script summary).
    fn last_role(&self) -> Option<&facts::IdentName> {
        self.role_changes.last().map(|(_, r)| r)
    }

    /// The session namespace (database / schema) in effect at `position`,
    /// for qualifying bare table references during lowering. The `raw`
    /// spelling is used so a session-filled ref reads the same as an
    /// explicitly-qualified one; canonicalization happens downstream.
    pub fn session_context_at(&self, position: u32) -> ir::SessionContext {
        self.session_at(position, true)
    }

    /// [`Self::session_context_at`] as the run states it: where no schema
    /// or search path is set, no path, though the dialect has its own, so
    /// a name written without a schema may be one of any schema.
    pub(crate) fn stated_session_at(&self, position: u32) -> ir::SessionContext {
        self.session_at(position, false)
    }

    /// The session at `position`, the dialect's own path taken where the
    /// run sets none and `dialect_path` holds, with the parts it holds that
    /// the run does not know. A schema the statement's own scope sets (a
    /// `CREATE SCHEMA`'s elements, a routine's path) is known there.
    fn session_at(&self, position: u32, dialect_path: bool) -> ir::SessionContext {
        let mut session = self.session_named_at(position, dialect_path);
        let own_schema = self.schema_of_elements_at(position).is_some()
            || self.routine_search_path_at(position).is_some();
        session.unknown = self
            .unknown_at(position)
            .into_iter()
            .filter(|part| match part {
                ir::SessionPart::Database => true,
                ir::SessionPart::Schema => !own_schema,
            })
            .collect();
        // A part the run does not know names nothing; no path places a
        // name in a schema it does not know.
        if session.unknown.contains(&ir::SessionPart::Database) {
            session.db = None;
        }
        if session.unknown.contains(&ir::SessionPart::Schema) {
            session.schema = None;
            session.search_path.clear();
        }
        session
    }

    /// The parts of the session at `position` each change before it, or
    /// the run's start, names ([`Self::session_at`]).
    fn session_named_at(&self, position: u32, dialect_path: bool) -> ir::SessionContext {
        // A routine's own namespace, in its body: each part its name
        // writes, else the session's where it is created.
        if let Some(own) = self.routine_namespace_at(position) {
            let created = self.session_named_at(own.created_at, dialect_path);
            let db = match &own.db {
                Some(db) => db.known().map(|d| d.raw.clone()),
                None => created.db,
            };
            return match &own.schema {
                Some(schema) => ir::SessionContext {
                    db,
                    schema: schema.known().map(|s| s.raw.clone()),
                    search_path: Vec::new(),
                    unknown: Vec::new(),
                },
                None => ir::SessionContext { db, ..created },
            };
        }
        let db = self
            .db_change_at(position)
            .and_then(PartSet::known)
            .map(|d| d.raw.clone());
        if let Some(schema) = self.schema_of_elements_at(position) {
            return ir::SessionContext {
                db,
                schema: Some(schema.raw.clone()),
                search_path: Vec::new(),
                unknown: Vec::new(),
            };
        }
        // A path naming the session's user places a bare name in a schema
        // the run does not know: as the run states it, none.
        let names_user =
            last_change_at(&self.user_path_changes, position).is_some_and(|user| *user);
        if names_user && !dialect_path && self.routine_search_path_at(position).is_none() {
            return ir::SessionContext {
                db,
                schema: None,
                search_path: Vec::new(),
                unknown: Vec::new(),
            };
        }
        // A routine's own path, in its body.
        if let Some(listed) = self.routine_search_path_at(position) {
            return match listed {
                [schema] => ir::SessionContext {
                    db,
                    schema: Some(schema.raw.clone()),
                    search_path: Vec::new(),
                    unknown: Vec::new(),
                },
                [] | [_, _, ..] => ir::SessionContext {
                    db,
                    schema: None,
                    search_path: listed.iter().map(|s| s.raw.clone()).collect(),
                    unknown: Vec::new(),
                },
            };
        }
        let schema = self
            .schema_change_at(position)
            .and_then(PartSet::known)
            .and_then(Option::as_ref)
            .map(|s| s.raw.clone());
        // Where no schema is set, the path a `SET search_path` lists, else
        // the dialect's own.
        let search_path = match (&schema, last_change_at(&self.search_path_changes, position)) {
            (Some(_), _) => Vec::new(),
            (None, Some(listed)) if !listed.is_empty() => {
                listed.iter().map(|s| s.raw.clone()).collect()
            }
            (None, Some(_) | None) if dialect_path => self
                .default_search_path
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            (None, Some(_) | None) => Vec::new(),
        };
        ir::SessionContext {
            db,
            schema,
            search_path,
            unknown: Vec::new(),
        }
    }

    /// The path the `SET search_path` clause of the innermost routine
    /// whose body holds `position` lists, where it writes one.
    fn routine_search_path_at(&self, position: u32) -> Option<&[facts::IdentName]> {
        self.routine_search_paths
            .iter()
            .rev()
            .find(|(range, _)| range.contains(&position))
            .map(|(_, listed)| listed.as_slice())
    }

    /// The namespace of the innermost routine whose body holds `position`,
    /// where the body runs in the routine's own.
    fn routine_namespace_at(&self, position: u32) -> Option<&RoutineNamespace> {
        self.routine_namespaces
            .iter()
            .rev()
            .find(|(range, _)| range.contains(&position))
            .map(|(_, own)| own)
    }

    /// The schema whose `CREATE SCHEMA` holds `position` among its
    /// schema elements.
    fn schema_of_elements_at(&self, position: u32) -> Option<&facts::IdentName> {
        self.schema_element_scopes
            .iter()
            .find(|(covered, _)| covered.contains(&position))
            .map(|(_, schema)| schema)
    }

    /// The database and schema a bare name resolves under at `position`.
    fn namespace_at(
        &self,
        position: u32,
    ) -> (Option<&facts::IdentName>, Option<&facts::IdentName>) {
        // A routine's own namespace, in its body: each part its name
        // writes, else the session's where it is created.
        if let Some(own) = self.routine_namespace_at(position) {
            let (db, schema) = self.namespace_at(own.created_at);
            return (
                own.db.as_ref().map_or(db, PartSet::known),
                own.schema.as_ref().map_or(schema, PartSet::known),
            );
        }
        let schema = match (
            self.schema_of_elements_at(position),
            self.routine_search_path_at(position),
        ) {
            (Some(schema), _) | (None, Some([schema])) => Some(schema),
            (None, Some([] | [_, _, ..])) => None,
            (None, None) => self
                .schema_change_at(position)
                .and_then(PartSet::known)
                .and_then(Option::as_ref),
        };
        // A part the run does not know at `position` names nothing.
        let unknown = self.unknown_at(position);
        let db = self
            .db_change_at(position)
            .and_then(PartSet::known)
            .filter(|_| !unknown.contains(&ir::SessionPart::Database));
        let schema = schema.filter(|_| {
            !unknown.contains(&ir::SessionPart::Schema)
                || self.schema_of_elements_at(position).is_some()
                || self.routine_search_path_at(position).is_some()
        });
        (db, schema)
    }

    /// `name` with the database and schema it leaves out given by the
    /// session at `position`.
    fn qualified_at(
        &self,
        name: &facts::reasoning::TableIdentity,
        position: u32,
    ) -> facts::reasoning::TableIdentity {
        let (database, schema) = self.namespace_at(position);
        facts::reasoning::TableIdentity {
            database: name
                .database
                .clone()
                .or_else(|| database.map(|database| IdentKey::new(&database.raw))),
            schema: name
                .schema
                .clone()
                .or_else(|| schema.map(|schema| IdentKey::new(&schema.raw))),
            name: name.name.clone(),
        }
    }

    /// Where the `MODE` of the network rule `plan`, the statement at
    /// `statement`, acts on is known from: the statement, where it gives
    /// one; else, for a statement at the script's top level, the last
    /// earlier statement that made the rule or gave it a `MODE`, naming it
    /// alike once the session fills the parts each leaves out. A statement
    /// between them that may name the rule and may not, or one in a body,
    /// leaves the mode unknown.
    pub(crate) fn network_rule_mode(
        &self,
        plan: &ir::NetworkRulePlan,
        statement: lexer::token::Span,
    ) -> ir::NetworkRuleModeKnown {
        use ir::NetworkRuleModeKnown as Known;
        if let Some(given) = plan.mode_given() {
            return Known::Given(given);
        }
        let named = plan.target.as_ref().and_then(network_rule_identity);
        let Some(name) = named.filter(|_| self.holders(statement).next().is_none()) else {
            return Known::Unknown;
        };
        let target = self.qualified_at(&name, statement.start);
        let mut if_absent: Option<&str> = None;
        for event in self
            .network_rules
            .iter()
            .rev()
            .filter(|event| event.from <= statement.start)
        {
            let named = self.qualified_at(&event.name, event.start);
            if !named.partial_match(&target) {
                continue;
            }
            if named != target {
                return Known::Unknown;
            }
            match &event.left {
                NetworkRuleLeft::Mode(mode) => return Known::Earlier(mode.clone()),
                NetworkRuleLeft::IfAbsent(mode) => if_absent = Some(mode),
                NetworkRuleLeft::Dropped => {
                    return if_absent
                        .map_or(Known::Unknown, |mode| Known::Earlier(mode.to_string()))
                }
                NetworkRuleLeft::Unsettled => return Known::Unknown,
            }
        }
        Known::Unknown
    }

    /// The principal of `namespace` the name written at `name` of `sql`
    /// stands for at `at`: the one the last statement before `at` naming
    /// it, at the script's top level, creates; where no statement before
    /// `at` names it, the one the dialect in force has built in, else the
    /// one the run's scripts create ([`Self::knowing_principals`]). None
    /// where the last statement naming it drops it or makes it in a body,
    /// and where neither the dialect nor the run knows it.
    pub(crate) fn created_principal_at(
        &self,
        sql: &str,
        name: lexer::token::Span,
        at: u32,
        namespace: ir::privilege_plan::PrincipalNamespace,
    ) -> Option<ir::privilege_plan::CreatedPrincipal> {
        use dialect::BuiltinPrincipalKind as Builtin;
        use ir::privilege_plan::CreatedPrincipal as Created;
        let key = principal_key(sql, name)?;
        if let Some(event) = self
            .principals
            .iter()
            .rev()
            .filter(|event| event.from <= at)
            .find(|event| event.namespace == namespace && event.name == key)
        {
            return event.left;
        }
        let builtin = ir::normalize::dialect_in_force()
            .builtin_principals()
            .iter()
            .find_map(|principal| {
                let created = match principal.kind {
                    Builtin::User => Created::User,
                    Builtin::DatabaseRole => Created::Role,
                    Builtin::ServerRole => Created::ServerRole,
                };
                (created.namespace() == namespace
                    && IdentKey::new_as(principal.name, dialect::NameKind::Principal) == key)
                    .then_some(created)
            });
        builtin.or_else(|| self.run_principals.principal(namespace, &key))
    }

    /// The fold, `run` the principals the run's scripts create, which a
    /// name no statement of this script makes or drops before it stands
    /// for (`Self::created_principal_at`).
    pub fn knowing_principals(mut self, run: &RunPrincipals) -> Self {
        self.run_principals = run.clone();
        self
    }

    /// The `ScriptContext` to overlay onto the statement at `span`: its
    /// folded session context. Default (no overlay) when no session
    /// state is in effect — the common no-`USE ROLE` case.
    fn context_for(&self, span: lexer::token::Span) -> facts::ScriptContext {
        let active_role = self.role_at(span.start).cloned();
        facts::ScriptContext {
            session: active_role.map(|r| facts::SessionContextFacts {
                active_role: Some(r),
            }),
            enclosing: self.bodies_holding(span),
            target_properties: self.target_properties_at(span),
            ..facts::ScriptContext::default()
        }
    }

    /// The table `table`, written in a statement at `position`, names: each
    /// part it leaves out is the session's there.
    fn table_key(&self, table: &ir::TableTarget, position: u32) -> TableKey {
        let session = self.session_context_at(position);
        let part = |written: &Option<String>, session: Option<String>| {
            written.clone().or(session).map(|part| IdentKey::new(&part))
        };
        TableKey {
            db: part(&table.db, session.db),
            schema: part(&table.schema, session.schema),
            name: IdentKey::new(&table.name),
        }
    }

    /// The properties the top-level statements before the statement at
    /// `span` set on the table it maintains, the last value of each key
    /// ([`facts::ScriptContext::target_properties`]).
    fn target_properties_at(&self, span: lexer::token::Span) -> Vec<facts::SettingFacts> {
        let Some(target) = self.maintained.get(&(span.start, span.end)) else {
            return Vec::new();
        };
        let mut tables: std::collections::BTreeMap<TableKey, Vec<facts::SettingFacts>> =
            std::collections::BTreeMap::new();
        for change in self
            .property_changes
            .iter()
            .take_while(|c| c.at < span.start)
        {
            let key = self.table_key(&change.table, change.at);
            match &change.change {
                PropertyChangeKind::Replace(properties) => {
                    let table = tables.entry(key).or_default();
                    table.clear();
                    apply_properties(table, properties);
                }
                PropertyChangeKind::Update(properties) => {
                    apply_properties(tables.entry(key).or_default(), properties);
                }
                PropertyChangeKind::Clear => {
                    tables.remove(&key);
                }
                PropertyChangeKind::Rename { to } => {
                    let moved = tables.remove(&key);
                    let to = self.table_key(to, change.at);
                    match moved {
                        Some(properties) => tables.insert(to, properties),
                        None => tables.remove(&to),
                    };
                }
            }
        }
        tables
            .remove(&self.table_key(target, span.start))
            .unwrap_or_default()
    }
}

/// A statement of a script at any depth ([`ScriptContextFold`]): the
/// statement that holds it, the body it holds statements in, and the keys
/// of the parameters of the procedure or function it creates.
#[derive(Debug, Clone)]
struct FoldStatement {
    parent: Option<usize>,
    body: Option<facts::EnclosingKind>,
    parameters: Vec<IdentKey>,
    /// Where the variables it names live.
    scope: VariableScope,
}

/// The body `stmt` holds statements in, as a statement held there names
/// it; `None` for a statement that holds no body, a `DO` (whose body is a
/// block) and an `INSERT … EXEC` (whose `EXEC` is part of the insert).
fn holding_body(stmt: &ast::AstStmt, sql: &str) -> Option<facts::EnclosingKind> {
    use facts::{ControlFlowKind as Flow, EnclosingKind as Body};
    let name = |span: lexer::token::Span| {
        facts::IdentName::written(ir::utils::slice_span(sql, span).unwrap_or("").trim(), span)
    };
    let flow = |flow_kind: Flow| Some(Body::ControlFlow { flow_kind });
    if let ast::AstStmt::CreateProcedure(p) = stmt {
        Some(Body::Procedure {
            name: name(p.name_span),
        })
    } else if let ast::AstStmt::CreateFunction(f) = stmt {
        Some(Body::Function {
            name: name(f.name_span),
        })
    } else if let ast::AstStmt::CreateMssqlTrigger(t) = stmt {
        Some(Body::Trigger {
            name: name(t.name_span),
        })
    } else if let ast::AstStmt::CreateMysqlTrigger(t) = stmt {
        Some(Body::Trigger {
            name: name(t.name_span),
        })
    } else if let ast::AstStmt::CreateEvent(e) = stmt {
        Some(Body::Event {
            name: name(e.name_span),
        })
    } else if let ast::AstStmt::AlterEvent(e) = stmt {
        Some(Body::Event {
            name: name(e.name_span),
        })
    } else if let ast::AstStmt::CreateTask(t) = stmt {
        Some(Body::Task {
            name: name(t.name_span),
        })
    } else if let ast::AstStmt::CreatePipe(p) = stmt {
        Some(Body::Pipe {
            name: name(p.name_span),
        })
    } else if let ast::AstStmt::PgCreateRule(r) = stmt {
        Some(Body::Rule {
            name: name(r.rule_name),
        })
    } else if let ast::AstStmt::Block(_) = stmt {
        Some(Body::Block)
    } else if let ast::AstStmt::DeclareHandler(_) = stmt {
        Some(Body::Handler)
    } else if let ast::AstStmt::If(_) | ast::AstStmt::MssqlIf(_) = stmt {
        flow(Flow::If)
    } else if let ast::AstStmt::CaseStmt(_) = stmt {
        flow(Flow::Case)
    } else if let ast::AstStmt::While(_) | ast::AstStmt::MssqlWhile(_) = stmt {
        flow(Flow::While)
    } else if let ast::AstStmt::For(_) | ast::AstStmt::ForEach(_) = stmt {
        flow(Flow::For)
    } else if let ast::AstStmt::Loop(_) = stmt {
        flow(Flow::Loop)
    } else if let ast::AstStmt::Repeat(_) = stmt {
        flow(Flow::Repeat)
    } else if let ast::AstStmt::MssqlTryCatch(_) = stmt {
        flow(Flow::TryCatch)
    } else {
        None
    }
}

/// Last `(position, value)` change at or before `position` in an
/// ascending-ordered change list.
/// The schema a `SET search_path` entry at `span` names: a string's value
/// as a name written in quotes, any other entry as written.
fn search_path_schema(sql: &str, span: lexer::token::Span) -> Option<facts::IdentName> {
    let written = ir::utils::slice_span(sql, span)?;
    Some(match ir::span_extract::string_literal_value(written) {
        // A string's value, read from the string at `span`.
        Some(value) => {
            facts::IdentName::written(format!("\"{}\"", value.replace('"', "\"\"")), span)
        }
        None => facts::IdentName::written(written, span),
    })
}

/// The path the last `set_config('search_path', …)` that `stmt` runs where
/// it is written sets ([`set_config_search_path`]): `stmt`'s own, or that of
/// a statement of the body of a DO block, at any depth, outside the body of
/// a routine it defines.
fn set_config_where_written(stmt: &ast::AstStmt, sql: &str) -> Option<Vec<facts::IdentName>> {
    if !matches!(stmt, ast::AstStmt::DoBlock(_)) {
        return set_config_search_path(stmt, sql);
    }
    fn last_in(stmts: &[ast::AstStmt], sql: &str) -> Option<Vec<facts::IdentName>> {
        stmts.iter().rev().find_map(|inner| {
            set_config_search_path(inner, sql).or_else(|| {
                inner
                    .bodies()
                    .iter()
                    .rev()
                    .filter(|body| !is_routine_body(body.role))
                    .find_map(|body| last_in(body.stmts, sql))
            })
        })
    }
    stmt.bodies()
        .iter()
        .rev()
        .find_map(|body| last_in(body.stmts, sql))
}

/// The schemas a `SELECT [pg_catalog.]set_config('search_path', '<path>',
/// …)`, or the same call `PERFORM`ed, sets the session's path to, each
/// entry of the path's text in order: `None` for any other statement, or a
/// path not written as a literal.
fn set_config_search_path(stmt: &ast::AstStmt, sql: &str) -> Option<Vec<facts::IdentName>> {
    if let ast::AstStmt::Perform(perform) = stmt {
        return set_config_search_path(&perform.query, sql);
    }
    let ast::AstStmt::Select(select) = stmt else {
        return None;
    };
    let ast::AstProjectionKind::Columns(items) = &select.projection.kind else {
        return None;
    };
    let [item] = items.as_slice() else {
        return None;
    };
    let ast::ProjectionItemKind::SelectItem(item) = &item.kind else {
        return None;
    };
    let ast::AstExpr::FunctionCall {
        func_name, args, ..
    } = &item.expr
    else {
        return None;
    };
    let name = ir::lower::split_dotted_name(ir::utils::slice_span(sql, func_name.span)?);
    let named = match name.as_slice() {
        [function] => function,
        [schema, function] if IdentKey::new(schema).as_str() == "pg_catalog" => function,
        _ => return None,
    };
    if IdentKey::new_as(named, ir::normalize::NameKind::Routine).as_str() != "set_config" {
        return None;
    }
    let literal = |arg: &ast::AstFunctionArg| {
        let ast::AstFunctionArg::Positional(expr) = arg else {
            return None;
        };
        let ast::AstExpr::Literal {
            literal: ast::AstLiteral::String { span },
            ..
        } = &**expr
        else {
            return None;
        };
        ir::span_extract::string_literal_value(ir::utils::slice_span(sql, *span)?)
    };
    let (parameter, path) = match args.as_slice() {
        [parameter, path, ..] => (literal(parameter)?, literal(path)?),
        _ => return None,
    };
    if !parameter.eq_ignore_ascii_case("search_path") {
        return None;
    }
    Some(
        path.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(facts::IdentName::plain)
            .collect(),
    )
}

/// The later of the last change of `changes` and of `more` at or before
/// `position` ([`last_change_at`]); one of `more` where both are at one
/// place.
fn latest_change_at<'a, T>(
    changes: &'a [(u32, T)],
    more: &'a [(u32, T)],
    position: u32,
) -> Option<&'a T> {
    let last = |list: &'a [(u32, T)]| {
        list.partition_point(|(at, _)| *at <= position)
            .checked_sub(1)
            .map(|index| &list[index])
    };
    match (last(changes), last(more)) {
        (Some((at, change)), Some((more_at, more_change))) => match more_at >= at {
            true => Some(more_change),
            false => Some(change),
        },
        (Some((_, change)), None) | (None, Some((_, change))) => Some(change),
        (None, None) => None,
    }
}

fn last_change_at<T>(changes: &[(u32, T)], position: u32) -> Option<&T> {
    // `changes` is ascending by position, so the active value is the last
    // entry at or before `position` — binary-search the boundary rather than
    // scan, keeping the lookup O(log U) (USE/role-heavy scripts stay linear).
    let boundary = changes.partition_point(|(change_pos, _)| *change_pos <= position);
    boundary.checked_sub(1).map(|i| &changes[i].1)
}

// ────────────────────────────────────────────────────────────────────────
// Strict-mode enforcement.
//
// These helpers let the CLI apply `AnalysisOptions` post-analysis. Today
// they gate on skipped / opaque statements; additional gates will be
// enabled in later releases.
// ────────────────────────────────────────────────────────────────────────

/// A single strict-mode violation. Owned strings so callers can surface
/// these to stdout/stderr without borrowing from the report.
#[derive(Debug, Clone)]
pub struct StrictViolation {
    pub code: &'static str,
    pub message: String,
    /// 1-indexed line number where the violation was observed, if known.
    pub line: Option<usize>,
}

/// Check an [`analyzer::AnalysisReport`] against [`AnalysisOptions`].
///
/// Returns the list of strict-mode violations. Empty list means the report
/// satisfies the requested strictness.
///
/// Behavior per mode:
/// - [`StrictMode::Permissive`]: always empty.
/// - [`StrictMode::Strict`]: one violation per unparsed or unsupported
///   statement the analyzer had to skip, and per statement read in part
///   (`E_STRICT_PARTIAL`). Unimplemented statement types
///   get a distinct error code so CI can accept-list them separately
///   from real regressions, and so do sqlcmd commands that run what the
///   analysis did not read (`E_STRICT_NOT_READ`).
/// - [`StrictMode::Pedantic`]: every check from the previous mode, plus one
///   violation per statement whose analysis could not be completed (recorded
///   as an analysis limitation — post-parse coverage loss).
pub fn enforce_strict_mode(
    report: &analyzer::AnalysisReport,
    opts: &AnalysisOptions,
) -> Vec<StrictViolation> {
    // A statement not read whole, then (pedantic only) each analysis
    // limitation: the statements read in part or not analyzed and each
    // construct inside a statement the analysis gave up on. Only genuine
    // give-ups are limitations; missing optional input (no catalog, an
    // unresolved template, an unknown function) is not.
    let found = analyzer::statement_gaps(report, None);
    found
        .gaps
        .iter()
        .chain(&found.limited)
        .filter(|gap| gap.refused_under(opts.strict))
        .map(|gap| StrictViolation {
            code: gap.code(),
            message: gap.message(),
            line: Some(gap.line),
        })
        .collect()
}

/// Parse a `--strict` CLI value / `LEXEGA_STRICT` env var value into
/// a [`StrictMode`]. Accepts case-insensitive values:
///
/// * `off` / `0` / `false` / `no` — no strict checks (default).
/// * `strict` / `on` / `1` / `true` / `yes` — fail on a statement that
///   was not parsed, was read in part, or parsed and was not analyzed.
/// * `pedantic` — strictest; also fails on every analysis limitation,
///   a construct inside a statement the analysis gave up on included.
///
/// Returns `Err(invalid_value)` on unknown input so the CLI can surface a
/// clean error message.
pub fn parse_strict_mode(value: &str) -> Result<StrictMode, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "off" | "0" | "false" | "no" => Ok(StrictMode::Permissive),
        "strict" | "on" | "1" | "true" | "yes" => Ok(StrictMode::Strict),
        "pedantic" | "full" => Ok(StrictMode::Pedantic),
        other => Err(other.to_string()),
    }
}

/// Read `LEXEGA_STRICT` and translate it to a [`StrictMode`]: `Permissive`
/// when it is unset, and the value as set when it names no mode, so a
/// misspelled gate is reported rather than read as off.
pub fn strict_mode_from_env() -> Result<StrictMode, String> {
    match std::env::var("LEXEGA_STRICT") {
        Ok(v) => parse_strict_mode(&v).map_err(|_| v),
        Err(std::env::VarError::NotPresent) => Ok(StrictMode::Permissive),
        Err(std::env::VarError::NotUnicode(v)) => Err(v.to_string_lossy().into_owned()),
    }
}

#[cfg(test)]
mod scan_index_tests {
    use super::*;

    // A query's facts are derived from one scan index of its plan.
    #[test]
    fn a_querys_facts_read_one_scan_index_of_its_plan() {
        let before = ir::expression_fact::scan_indexes_built();
        Engine::recognition()
            .analyze_risk("SELECT a, b FROM t WHERE a > 1")
            .expect("the script is analysed");
        assert_eq!(ir::expression_fact::scan_indexes_built() - before, 1);
    }

    // The reader of a script's last statement is handed that statement as
    // the analysis lowered it, once, the statements before it and those its
    // bodies hold never; the analysis builds no scan index more for it.
    #[test]
    fn the_last_statement_is_handed_over_as_the_analysis_lowered_it() {
        let sql = "SELECT a FROM t1; BEGIN SELECT c FROM t3; END; SELECT b FROM t2 WHERE b > 1";
        let analyse = |read_last: Option<&mut dyn FnMut(LastStatement<'_>)>| {
            let PreparedScript { artifacts, script } = prepare_and_parse_for_analysis(
                sql,
                &None,
                None,
                &facts::reasoning::RecognitionOnly,
            )
            .expect("the script parses");
            let engine = Engine::recognition();
            let config = analyzer::AnalysisConfig::default();
            let before = ir::expression_fact::scan_indexes_built();
            let report = match read_last {
                Some(read) => engine.analyze_script_reading_last(
                    &artifacts, &script, &config, None, None, None, None, read,
                ),
                None => engine.analyze_script(&artifacts, &script, &config, None, None, None, None),
            }
            .expect("the script is analysed");
            let mut report = serde_json::to_value(report).expect("a report serializes");
            report["timestamp"] = serde_json::Value::Null;
            (report, ir::expression_fact::scan_indexes_built() - before)
        };
        let mut read: Vec<(Vec<String>, bool)> = Vec::new();
        let mut reader = |last: LastStatement<'_>| {
            read.push((
                last.derived
                    .tables_read
                    .iter()
                    .map(|table| table.name.clone())
                    .collect(),
                last.plan.some_branch_has_where(),
            ));
        };
        let reading = analyse(Some(&mut reader));
        assert_eq!(read, vec![(vec!["t2".to_string()], true)]);
        assert_eq!(reading, analyse(None));
    }
}

#[cfg(test)]
mod finding_order_tests {
    use super::*;

    // Findings that differ in nothing but their statement are put in the
    // order of the script, whatever order they are handed over in.
    #[test]
    fn findings_that_differ_only_in_place_are_ordered_by_place() {
        let statements = 40;
        let sql: String = (0..statements)
            .map(|n| format!("CREATE STAGE stage_{n:02} UNKNOWN_FUTURE_OPTION = 'value';\n"))
            .collect();
        let report = Engine::recognition()
            .analyze_risk(&sql)
            .expect("the script is analysed");
        let mut findings: Vec<analyzer::RuleMatch> = report
            .findings
            .into_iter()
            .filter(|finding| finding.rule_id() == Some("SNW-UNKNOWN"))
            .collect();
        assert_eq!(findings.len(), statements);
        findings.reverse();
        findings.sort_by(finding_order);
        let lines: Vec<Option<usize>> = findings
            .iter()
            .map(|analyzer::RuleMatch::Analysis(finding)| finding.statement_line_number)
            .collect();
        let written: Vec<Option<usize>> = (1..=statements).map(Some).collect();
        assert_eq!(lines, written);
    }

    // Findings of statements written on one line are put in the order of
    // the line, whatever order they are handed over in.
    #[test]
    fn findings_on_one_line_are_ordered_by_column() {
        let statements = 40;
        let sql: String = (0..statements)
            .map(|n| format!("CREATE STAGE stage_{n:02} UNKNOWN_FUTURE_OPTION = 'value'; "))
            .collect();
        let report = Engine::recognition()
            .analyze_risk(&sql)
            .expect("the script is analysed");
        let mut findings: Vec<analyzer::RuleMatch> = report
            .findings
            .into_iter()
            .filter(|finding| finding.rule_id() == Some("SNW-UNKNOWN"))
            .collect();
        assert_eq!(findings.len(), statements);
        let columns = |findings: &[analyzer::RuleMatch]| -> Vec<Option<usize>> {
            findings
                .iter()
                .flat_map(|analyzer::RuleMatch::Analysis(finding)| &finding.evidence)
                .map(|evidence| match evidence {
                    analyzer::RiskEvidence::RuleMatch { column_number, .. } => *column_number,
                    analyzer::RiskEvidence::TableReference { .. }
                    | analyzer::RiskEvidence::PredicateInfo { .. } => None,
                })
                .collect()
        };
        let written = columns(&findings);
        assert!(
            written.windows(2).all(|pair| pair[0] < pair[1]),
            "{written:?}"
        );
        findings.reverse();
        findings.sort_by(finding_order);
        assert_eq!(columns(&findings), written);
    }
}

#[cfg(test)]
mod built_text_tests {
    use super::*;

    /// A reading of a script that runs nothing, as T-SQL.
    fn reading() -> DynamicBodies {
        let dialect = dialect::mssql();
        let _scope = ir::set_normalization_dialect(dialect.name());
        let tokens = lexer::tokenize_with_dialect("", dialect.as_ref()).tokens;
        let script = parser::try_parse_script_with_dialect("", &tokens, dialect.as_ref())
            .expect("the empty script parses");
        let fold = script_context_fold(&script, "", dialect.as_ref());
        DynamicBodies::read(
            "",
            &fold,
            &dialect,
            &template::WithheldTexts::default(),
            true,
            None,
        )
    }

    fn text(k: usize) -> String {
        format!("DELETE FROM dbo.t{k} WHERE id = __lxg_hole_0__")
    }

    #[test]
    fn each_built_text_is_parsed_once_at_every_level() {
        let top = reading();
        let nested = DynamicBodies::read_at(
            "",
            &ScriptContextFold::default(),
            2,
            top.run.clone(),
            true,
            None,
        );
        let first = top.built(&text(1)).expect("parsed");
        assert!(
            first.single_statement().is_some(),
            "a DELETE is one statement"
        );
        // A held parse is lent to every reader, at any level of the run.
        for reader in [&top, &nested] {
            let again = reader.built(&text(1)).expect("parsed");
            assert!(
                std::rc::Rc::ptr_eq(&first, &again),
                "the text is parsed once"
            );
        }
        let other = nested.built(&text(2)).expect("parsed");
        assert!(!std::rc::Rc::ptr_eq(&first, &other));
        assert!(top.built("  ").is_none(), "blank text is not read");
        let failed = top.built("FROB THE __lxg_hole_0__").expect("read");
        assert!(
            failed.single_statement().is_none(),
            "text that does not parse"
        );
    }

    #[test]
    fn a_built_texts_parse_lives_while_a_reader_holds_it() {
        let run = reading();
        let held = run.built(&text(1)).expect("parsed");
        let again = run.built(&text(1)).expect("parsed");
        assert!(std::rc::Rc::ptr_eq(&held, &again), "a held parse is lent");
        let parse = std::rc::Rc::downgrade(&held);
        drop((held, again));
        assert!(parse.upgrade().is_none(), "no reader holds it: it is freed");
        let read_again = run.built(&text(1)).expect("parsed");
        assert!(read_again.single_statement().is_some());
        assert_eq!(
            run.run.built.held.get(),
            text(1).len(),
            "the text is held once"
        );
    }

    #[test]
    fn the_built_texts_held_grow_with_the_distinct_texts() {
        let held = |n: usize| {
            let run = reading();
            for _ in 0..3 {
                for k in 0..n {
                    run.built(&text(k)).expect("parsed");
                }
            }
            run.run.built.held.get()
        };
        let bytes = |n: usize| (0..n).map(|k| text(k).len()).sum::<usize>();
        for n in [25, 100, 400] {
            assert_eq!(
                held(n),
                bytes(n),
                "{n} texts asked three times are held once"
            );
        }
    }

    #[test]
    fn analysing_a_built_text_is_charged_and_refused_past_the_depth() {
        let top = reading();
        let config = analyzer::AnalysisConfig {
            dialect: Some(dialect::mssql()),
            ..Default::default()
        };
        let built = top.built("DELETE FROM dbo.t").expect("parsed");
        let before = top.run.budget.get().bodies;
        assert!(top
            .analyze_built(&built, &facts::reasoning::RecognitionOnly, &config)
            .is_some());
        assert_eq!(top.run.budget.get().bodies, before - 1, "one body charged");
        let deepest = DynamicBodies::read_at(
            "",
            &ScriptContextFold::default(),
            BodyBudget::MAX_DEPTH,
            top.run.clone(),
            true,
            None,
        );
        let deep = deepest
            .built("DELETE FROM dbo.u")
            .expect("parsed past the depth");
        assert!(deep.single_statement().is_some());
        assert!(deepest
            .analyze_built(&deep, &facts::reasoning::RecognitionOnly, &config)
            .is_none());
        assert_eq!(
            top.run.budget.get().bodies,
            before - 1,
            "nothing charged past the depth"
        );
    }
}

#[cfg(test)]
mod run_body_tests {
    use super::*;

    /// The reading of the Snowflake script `src`, kept for analysis.
    fn reading_of(src: &str) -> DynamicBodies {
        let dialect = dialect::snowflake();
        let _scope = ir::set_normalization_dialect(dialect.name());
        let tokens = lexer::tokenize_with_dialect(src, dialect.as_ref()).tokens;
        let script = parser::try_parse_script_with_dialect(src, &tokens, dialect.as_ref())
            .expect("the script parses");
        let fold = script_context_fold(&script, src, dialect.as_ref());
        DynamicBodies::read(
            src,
            &fold,
            &dialect,
            &template::WithheldTexts::default(),
            true,
            None,
        )
    }

    #[test]
    fn a_literal_run_is_parsed_at_the_reading_and_again_at_its_analysis() {
        let src = "EXECUTE IMMEDIATE 'DELETE FROM t1';\nEXECUTE IMMEDIATE 'DELETE FROM t2';\n";
        let before = body_parses();
        let bodies = reading_of(src);
        assert_eq!(
            body_parses() - before,
            2,
            "each literal parsed as it is read"
        );
        let config = analyzer::AnalysisConfig {
            dialect: Some(dialect::snowflake()),
            ..Default::default()
        };
        let literals: Vec<(u32, u32)> = bodies.read.keys().copied().collect();
        let texts: Vec<String> = literals
            .into_iter()
            .map(|(start, end)| {
                let (_, text, _, _) = bodies
                    .analyze_literal(
                        lexer::token::Span { start, end },
                        &facts::reasoning::RecognitionOnly,
                        &config,
                    )
                    .expect("analysed");
                text.to_string()
            })
            .collect();
        assert_eq!(texts, ["DELETE FROM t1", "DELETE FROM t2"]);
        assert_eq!(
            body_parses() - before,
            4,
            "no parse is held from the reading to the analysis"
        );
    }

    #[test]
    fn the_reading_lexes_each_literal_run_once() {
        let lexed = |n: usize| {
            let src: String = (0..n)
                .map(|k| format!("EXECUTE IMMEDIATE 'DELETE FROM t{k} WHERE id = 1';\n"))
                .collect();
            let before = body_lexings();
            let bodies = reading_of(&src);
            assert_eq!(bodies.read.len(), n, "every literal is read");
            body_lexings() - before
        };
        assert_eq!([lexed(4), lexed(16)], [4, 16]);
    }
}
