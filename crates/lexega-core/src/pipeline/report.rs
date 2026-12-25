// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The report an analysis gives: each finding placed in the analysed text,
//! ordered and folded, the catalog's trust information, and the source and
//! comments as the report quotes them.

use crate::facts::reasoning::ScriptFold;
use crate::{analyzer, facts, ir, lexer, rules, template};
use std::borrow::Cow;

/// Build CatalogInfo from loaded catalog index for trust assessment in reports.
/// Computes staleness warnings and identifies tables not found in catalog.
/// `subjects` are the tables the script names, in the order it names them;
/// `fold` gives the session defaults in effect where it names each, and
/// `relations` the relations the statements before it made.
pub(super) fn build_catalog_info(
    catalog_index: Option<&crate::catalog::CatalogIndex>,
    catalog_path: Option<&str>,
    subjects: &[&analyzer::CatalogSubject],
    fold: &dyn ScriptFold,
    relations: &crate::read_relations::ReadRelations,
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
            // defaults fill the parts it omits, where the statement ran.
            let _reading = subject
                .reading
                .map(|run| crate::facts::reasoning::ReadingScope::open(fold, run));
            let session = fold.session_context_at(subject.at);
            let mut table = subject.table.clone();
            ir::span_extract::apply_session_defaults_to_table_ref(&mut table, &session);
            let in_catalog = subject.in_catalog.or_else(|| {
                (!subject.queried).then(|| {
                    relations.at(subject.at, subject.reading).table_presence(
                        catalog,
                        &subject.table,
                        &session,
                    )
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
pub(super) fn floor_char_boundary(s: &str, index: usize) -> usize {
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
pub(super) struct Placing<'a> {
    /// The analyzed text, and its line index.
    pub(super) text: &'a str,
    pub(super) lines: &'a analyzer::LineIndex,
    /// How the text was rendered from a template, where it was.
    pub(super) source_map: Option<&'a template::SourceMap>,
    pub(super) source_file: Option<&'a str>,
    /// Where `text` writes the text as the analysis reads it, which every
    /// offset is of.
    pub(super) as_read: Option<&'a crate::ast::AsRead>,
}

impl Placing<'_> {
    /// Byte `offset` of the text as the analysis reads it, in `text`.
    fn in_text(&self, offset: usize) -> usize {
        self.as_read.map_or(offset, |read| {
            let at = lexer::token::Span {
                start: offset as u32,
                end: offset as u32,
            };
            read.written(at).start as usize
        })
    }

    /// The template line of byte `offset` of the analyzed text, where a
    /// template was rendered, and its place in the file the user wrote (the
    /// template, else the text). A byte with no place of its own in the
    /// template is placed at the start of the template line its line maps
    /// to.
    pub(super) fn written(&self, offset: usize) -> (Option<usize>, analyzer::TextPosition) {
        self.written_at(self.in_text(offset))
    }

    /// [`Self::written`] of byte `offset` of `text`.
    fn written_at(&self, offset: usize) -> (Option<usize>, analyzer::TextPosition) {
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
    pub(super) fn place(&self, evidence: &mut analyzer::RiskEvidence, offset: usize) {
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
        let offset = self.in_text(offset);
        let (template_line, written) = self.written_at(offset);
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
pub(super) fn rule_finding_to_report_finding(
    raised_on: lexer::token::Span,
    analyzed: &AnalyzedText<'_>,
    finding: rules::Finding,
    placing: Placing<'_>,
    fold: &dyn ScriptFold,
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
        policy_action: None,
        within: None,
        identity: None,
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
        source: Some(finding.rule_origin.into()),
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
pub(super) struct AnalyzedText<'t> {
    text: &'t str,
    shared: std::cell::OnceCell<std::sync::Arc<str>>,
}

impl<'t> AnalyzedText<'t> {
    pub(super) fn new(text: &'t str) -> Self {
        Self {
            text,
            shared: std::cell::OnceCell::new(),
        }
    }

    /// The statements at `spans` of the text, as a report records them.
    pub(super) fn statements(&self, spans: &[lexer::token::Span]) -> Vec<analyzer::StatementAt> {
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

/// A statement that does not parse, at `line_number`, quoted as
/// `statement_prefix`: its skip record, and the limitation that reports it.
/// Findings are not counted per statement: the limitation says `false`.
pub(super) fn unparsed_construct(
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

/// What a report masks of the analysed text and the comments no preview
/// quotes.
pub struct QuotedText {
    /// What the report masks, each run printed as one mask.
    pub(crate) masked_runs: Vec<lexer::token::Span>,
    pub(super) comments: Vec<lexer::token::Span>,
    /// The parameters of the routines the text creates that take a secret
    /// ([`ScriptFold::secret_parameters`]).
    pub(super) secret_parameters: Vec<crate::SecretParameter>,
}

/// The comments a report's previews leave out, in source order, none
/// overlapping another: `script`'s, which the parser read, and `run`'s, those
/// of the SQL text the script runs.
pub(super) fn quoted_comments(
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
pub(crate) fn reported_position(finding: &analyzer::RuleMatch) -> Option<(usize, usize)> {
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
pub(super) fn innermost_holding(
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

/// Fold per-occurrence findings as a report lists them: one finding per
/// rule, each occurrence of a per-statement rule on its own, in report
/// order.
pub(super) fn fold_findings(
    report: &mut analyzer::AnalysisReport,
    per_statement_rules: &std::collections::HashSet<String>,
) {
    report.deduplicate_with_per_statement_rules(per_statement_rules);
    report.findings.sort_by(finding_order);
}

/// The analysed text as a report quotes it: the source with every span the
/// report masks overwritten byte for byte, and the comments the lexer read
/// in it, which no quote reproduces. Every preview, statement prefix and
/// trace preview of a report is cut from it.
#[derive(Clone, Copy)]
pub(super) struct QuotedSource<'a> {
    pub(super) text: &'a str,
    /// In source order, none overlapping another.
    pub(super) comments: &'a [lexer::token::Span],
    /// What `text` overwrites, in source order, none touching another:
    /// each printed as one mask ([`facts::secrets::masked_fixed`]).
    pub(super) masked: &'a [lexer::token::Span],
    /// Each run of `text` standing in for template text, with that text as
    /// written, in source order: quoted as the template's text, unless a
    /// mask overlaps it.
    pub(super) stand_ins: &'a [(lexer::token::Span, String)],
    /// Where `text` writes the text as the analysis reads it, which the
    /// span of every statement is of.
    pub(super) as_read: Option<&'a crate::ast::AsRead>,
}

impl<'a> QuotedSource<'a> {
    /// Where `text` writes the statement at `span`.
    fn written(&self, span: lexer::token::Span) -> lexer::token::Span {
        self.as_read.map_or(span, |read| read.written(span))
    }

    /// The text from `start` to `end`, each comment in it left out with the
    /// whitespace around it, one space standing where it separated two
    /// tokens. `None` where a bound is not a char boundary of the text.
    pub(super) fn text(&self, start: usize, end: usize) -> Option<Cow<'a, str>> {
        let text = self.text;
        let piece = |from: usize, to: usize| -> Option<Cow<'a, str>> {
            text.get(from..to)?;
            let first = self
                .stand_ins
                .partition_point(|(span, _)| (span.start as usize) < from);
            let mut spliced = self.stand_ins[first..]
                .iter()
                .take_while(|(span, _)| (span.start as usize) < to)
                .filter(|(span, _)| {
                    span.end as usize <= to
                        && !self
                            .masked
                            .iter()
                            .any(|mask| mask.start < span.end && span.start < mask.end)
                })
                .peekable();
            if spliced.peek().is_none() {
                return Some(facts::secrets::masked_fixed(text, from, to, self.masked));
            }
            let mut out = String::with_capacity(to - from);
            let mut at = from;
            for (span, written) in spliced {
                let start = span.start as usize;
                out.push_str(&facts::secrets::masked_fixed(text, at, start, self.masked));
                out.push_str(written);
                at = span.end as usize;
            }
            out.push_str(&facts::secrets::masked_fixed(text, at, to, self.masked));
            Some(Cow::Owned(out))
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
    pub(super) fn finding_preview(&self, span: lexer::token::Span) -> Option<String> {
        let span = self.written(span);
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
    pub(super) fn statement_preview(&self, span: lexer::token::Span) -> String {
        const PREVIEW_LEN: usize = 80;
        let span = self.written(span);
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
    pub(super) fn prefix(&self, span: lexer::token::Span, max: usize) -> String {
        let span = self.written(span);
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

#[cfg(test)]
mod finding_order_tests {
    use super::*;
    use crate::Engine;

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
