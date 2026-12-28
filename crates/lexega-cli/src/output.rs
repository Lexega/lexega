// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Report rendering: Markdown summaries and the fact / finding / rule
//! explanation views.

use lexega_core::analyzer;
use lexega_core::analyzer::PlaceholderStats;

use super::color::Palette;

/// `text` as a Markdown table cell holds it: on the row's one line, `|`
/// written `\|` and each line break `<br>`, so the cell keeps the lines the
/// text report prints.
pub(crate) fn markdown_cell(text: &str) -> String {
    text.lines()
        .map(|line| line.replace('|', "\\|"))
        .collect::<Vec<_>>()
        .join("<br>")
}

/// The findings a threshold applies to, and the option that sets it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Thresholded {
    /// The findings `--min-severity` sets the threshold of.
    #[default]
    Findings,
    /// The change findings `--min-change-severity` sets the threshold of.
    ChangeFindings,
}

impl Thresholded {
    /// `count` of the findings, as a report says it.
    fn findings(self, count: usize) -> String {
        let noun = match (self, count) {
            (Thresholded::Findings, 1) => "finding",
            (Thresholded::Findings, _) => "findings",
            (Thresholded::ChangeFindings, 1) => "change finding",
            (Thresholded::ChangeFindings, _) => "change findings",
        };
        format!("{count} {noun}")
    }

    /// `count` context entries of the kind, as a report says it.
    fn context(self, count: usize) -> String {
        let noun = match (self, count) {
            (Thresholded::Findings, 1) => "context entry",
            (Thresholded::Findings, _) => "context entries",
            (Thresholded::ChangeFindings, 1) => "change context entry",
            (Thresholded::ChangeFindings, _) => "change context entries",
        };
        format!("{count} {noun}")
    }

    /// The option that sets the threshold.
    fn option(self) -> &'static str {
        match self {
            Thresholded::Findings => "--min-severity",
            Thresholded::ChangeFindings => "--min-change-severity",
        }
    }
}

/// The findings of one kind a threshold left out of what a run shows:
/// none, or how many and the lowest level among them; and how many of the
/// kind's context entries it left out.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BelowThreshold {
    kind: Thresholded,
    hidden: Option<Hidden>,
    context: usize,
}

/// Findings a threshold left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hidden {
    count: usize,
    lowest: analyzer::RiskLevel,
}

impl BelowThreshold {
    /// None yet of the findings `kind` names.
    fn of(kind: Thresholded) -> Self {
        Self {
            kind,
            hidden: None,
            context: 0,
        }
    }

    /// Count each of `findings` below `threshold`.
    pub fn count<'f>(
        &mut self,
        findings: impl IntoIterator<Item = &'f analyzer::RuleMatch>,
        threshold: analyzer::RiskLevel,
    ) {
        for level in findings
            .into_iter()
            .map(analyzer::RuleMatch::risk_level)
            .filter(|level| *level < threshold)
        {
            self.hidden = Some(match self.hidden {
                Some(Hidden { count, lowest }) => Hidden {
                    count: count + 1,
                    lowest: lowest.min(level),
                },
                None => Hidden {
                    count: 1,
                    lowest: level,
                },
            });
        }
    }

    /// Count each of `entries`, context entries, below `threshold`.
    pub fn count_context<'f>(
        &mut self,
        entries: impl IntoIterator<Item = &'f analyzer::RuleMatch>,
        threshold: analyzer::RiskLevel,
    ) {
        self.context += entries
            .into_iter()
            .filter(|entry| entry.risk_level() < threshold)
            .count();
    }

    /// Whether the threshold left out any finding.
    pub fn hid_any(&self) -> bool {
        self.hidden.is_some()
    }

    /// How many findings `threshold` left out and what lists them, `quote`
    /// around the option; `None` where it left out none.
    fn said(&self, threshold: analyzer::RiskLevel, quote: &str) -> Option<String> {
        let Hidden { count, lowest } = self.hidden?;
        let them = if count == 1 { "it" } else { "them" };
        Some(format!(
            "{} below {} not shown: {quote}{} {}{quote} lists {them}.",
            self.kind.findings(count),
            threshold.as_str(),
            self.kind.option(),
            lowest.as_str(),
        ))
    }

    /// How many context entries the threshold left out and what lists
    /// them, `quote` around the option; `None` where it left out none.
    fn context_said(&self, quote: &str) -> Option<String> {
        let them = match self.context {
            0 => return None,
            1 => "it",
            _ => "them",
        };
        Some(format!(
            "{} not shown: {quote}{} {}{quote} lists {them}.",
            self.kind.context(self.context),
            self.kind.option(),
            analyzer::RiskLevel::Info.as_str(),
        ))
    }

    /// What the threshold left out, a sentence of a text report each: the
    /// findings, then the context entries.
    pub fn sentences(&self, threshold: analyzer::RiskLevel) -> Vec<String> {
        [self.said(threshold, ""), self.context_said("")]
            .into_iter()
            .flatten()
            .collect()
    }

    /// [`sentences`](Self::sentences), as lines of a Markdown report.
    pub fn markdown(&self, threshold: analyzer::RiskLevel) -> Vec<String> {
        [self.said(threshold, "`"), self.context_said("`")]
            .into_iter()
            .flatten()
            .collect()
    }

    /// What a JSON report gives of it under `threshold`, `None` where the
    /// run shows every level.
    pub fn json(&self, threshold: Option<analyzer::RiskLevel>) -> serde_json::Value {
        match threshold {
            Some(threshold) => serde_json::json!({
                "threshold": threshold.as_str(),
                "count": self.hidden.map_or(0, |hidden| hidden.count),
                "lowest": self.hidden.map(|hidden| hidden.lowest.as_str()),
                "context_count": self.context,
            }),
            None => serde_json::Value::Null,
        }
    }
}

/// The levels a review shows findings at: a source's own findings at
/// `--min-severity`, its change findings at `--min-change-severity`, which
/// is `--min-severity`'s where not given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    pub findings: analyzer::RiskLevel,
    pub change: analyzer::RiskLevel,
}

impl Thresholds {
    /// The level `finding` is shown at.
    fn of(&self, finding: &analyzer::RuleMatch) -> analyzer::RiskLevel {
        if finding.is_change() {
            self.change
        } else {
            self.findings
        }
    }

    /// Whether `finding` is shown: at or above the level it is shown at,
    /// or one a policy blocks at a place, whatever its level.
    pub fn shows(&self, finding: &analyzer::RuleMatch) -> bool {
        finding.risk_level() >= self.of(finding) || finding.policy_blocks()
    }
}

/// The findings and the change findings [`Thresholds`] left out of what a
/// run shows, each apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BelowThresholds {
    findings: BelowThreshold,
    change: BelowThreshold,
}

impl Default for BelowThresholds {
    fn default() -> Self {
        Self {
            findings: BelowThreshold::of(Thresholded::Findings),
            change: BelowThreshold::of(Thresholded::ChangeFindings),
        }
    }
}

impl BelowThresholds {
    /// Count each of `report`'s findings and context entries below the
    /// level `thresholds` shows it at.
    /// A finding a policy blocks is shown whatever its level.
    pub fn count(&mut self, report: &analyzer::AnalysisReport, thresholds: Thresholds) {
        let findings = || {
            report
                .findings
                .iter()
                .filter(|finding| !finding.policy_blocks())
        };
        let context = || report.context.iter().filter(|entry| !entry.policy_blocks());
        self.findings.count(
            findings().filter(|finding| !finding.is_change()),
            thresholds.findings,
        );
        self.change.count(
            findings().filter(|finding| finding.is_change()),
            thresholds.change,
        );
        self.findings.count_context(
            context().filter(|entry| !entry.is_change()),
            thresholds.findings,
        );
        self.change.count_context(
            context().filter(|entry| entry.is_change()),
            thresholds.change,
        );
    }

    /// Whether either threshold left out any finding.
    pub fn hid_any(&self) -> bool {
        self.findings.hid_any() || self.change.hid_any()
    }

    /// What each threshold left out, `quote` around the options: the
    /// findings of each kind, then the context entries of each.
    fn said(&self, thresholds: Thresholds, quote: &str) -> Vec<String> {
        [
            self.findings.said(thresholds.findings, quote),
            self.change.said(thresholds.change, quote),
            self.findings.context_said(quote),
            self.change.context_said(quote),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// What each threshold left out, a sentence of a text report each.
    pub fn sentences(&self, thresholds: Thresholds) -> Vec<String> {
        self.said(thresholds, "")
    }

    /// What each threshold left out, a line of a Markdown report each.
    pub fn markdown(&self, thresholds: Thresholds) -> Vec<String> {
        self.said(thresholds, "`")
    }

    /// What a JSON report gives of them: the findings and the context
    /// entries left out in all, under `--min-severity`'s threshold, then
    /// each kind apart.
    pub fn json(&self, thresholds: Thresholds) -> serde_json::Value {
        let hidden = [self.findings.hidden, self.change.hidden];
        serde_json::json!({
            "threshold": thresholds.findings.as_str(),
            "count": hidden.iter().flatten().map(|hidden| hidden.count).sum::<usize>(),
            "lowest": hidden.iter().flatten().map(|hidden| hidden.lowest).min().map(|level| level.as_str()),
            "context_count": self.findings.context + self.change.context,
            "findings": self.findings.json(Some(thresholds.findings)),
            "change_findings": self.change.json(Some(thresholds.change)),
        })
    }
}

/// What a review left out as raised at the range's base too, a sentence of
/// a text or Markdown report each: the findings, then the context entries;
/// none where it left out nothing.
pub(crate) fn already_at_base_sentences(left_out: analyzer::AlreadyAtBase) -> Vec<String> {
    let mut sentences = Vec::new();
    if left_out.findings > 0 {
        let them = if left_out.findings == 1 { "it" } else { "them" };
        sentences.push(format!(
            "{} already at the base not shown: the change did not introduce {them}.",
            Thresholded::Findings.findings(left_out.findings)
        ));
    }
    if left_out.context > 0 {
        sentences.push(format!(
            "{} already at the base not shown.",
            Thresholded::Findings.context(left_out.context)
        ));
    }
    sentences
}

/// The Markdown marker of a level.
/// `findings` entries listed at `places` places, as a total says it: the
/// places named where an entry is listed at more than one.
pub fn findings_and_places(findings: usize, places: usize) -> String {
    match places > findings {
        true => format!("{findings} ({places} places)"),
        false => findings.to_string(),
    }
}

pub fn risk_icon(level: analyzer::RiskLevel) -> &'static str {
    match level {
        analyzer::RiskLevel::Critical => "🔴",
        analyzer::RiskLevel::High => "🟠",
        analyzer::RiskLevel::Medium => "🟡",
        analyzer::RiskLevel::Low => "🟢",
        analyzer::RiskLevel::Info => "ℹ️",
    }
}

/// How many places of each finding a report lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacesListed {
    /// Every place.
    Every,
    /// The first `n`, then how many more there are.
    First(usize),
}

impl PlacesListed {
    /// How many of `count` places are listed.
    pub fn of(self, count: usize) -> usize {
        match self {
            PlacesListed::Every => count,
            PlacesListed::First(n) => n.min(count),
        }
    }
}

/// Text lines for entries: each one's level and message, then the evidence
/// lines `places` lists, previews on one line each.
pub fn write_text_entries(
    out: &mut String,
    entries: &[analyzer::RuleMatch],
    places: PlacesListed,
    palette: &Palette,
) {
    for entry in entries {
        let level = entry.risk_level();
        let tag = palette.severity(level, &format!("[{}]", level.as_str().to_uppercase()));
        out.push_str(&format!("  {} {}\n", tag, entry.message()));
        let evidence = entry.evidence();
        let listed = places.of(evidence.len());
        for ev in evidence.iter().take(listed) {
            let analyzer::RiskEvidence {
                statement_preview,
                rule_id,
                location,
                message,
                ..
            } = ev;
            let mut parts = Vec::new();
            if let Some(line) = source_line(ev) {
                parts.push(palette.dim(&format!("Line {}", line)));
            }
            if !rule_id.is_empty() {
                parts.push(palette.rule_id(&format!("`{}`", rule_id)));
            }
            if let Some(preview) = statement_preview.as_deref().filter(|p| !p.is_empty()) {
                // One physical line per occurrence, so previews do not bury
                // the headlines below them.
                let one_line = preview.split_whitespace().collect::<Vec<_>>().join(" ");
                parts.push(palette.dim(&format!("\"{}\"", one_line)));
            }
            if let Some(loc) = location {
                parts.push(palette.dim(loc));
            }
            if !parts.is_empty() {
                out.push_str(&format!("    {} {}\n", palette.dim("↳"), parts.join(" • ")));
            }
            // A merged finding whose places differ in message: this one's.
            if let Some(own) = message.as_deref() {
                out.push_str(&format!("      {}\n", own));
            }
        }
        if evidence.len() > listed {
            out.push_str(&format!(
                "    {}\n",
                palette.dim(&format!(
                    "↳ (+{} more occurrences)",
                    evidence.len() - listed
                ))
            ));
        }
    }
}

/// How far a report can be trusted, as its head says it.
pub struct Confidence {
    pub level: &'static str,
    /// What the level rests on; empty where nothing the report counts says.
    pub why: String,
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.why.as_str() {
            "" => f.write_str(self.level),
            why => write!(f, "{} ({why})", self.level),
        }
    }
}

impl Confidence {
    pub fn of(report: &analyzer::AnalysisReport) -> Self {
        use analyzer::{ConfidenceLevel, NotReadKind, RenderCompleteness};
        let summary = &report.summary;
        let placeholders = summary.placeholders.as_ref();
        let (high_impact, low_impact) =
            placeholders.map_or((0, 0), |found| (found.high_impact, found.low_impact));
        let count = |n: usize, one: &str, many: &str| match n {
            0 => None,
            1 => Some(format!("1 {one}")),
            n => Some(format!("{n} {many}")),
        };
        let not_read = report.not_read_by_kind();
        let branches = not_read
            .get(&NotReadKind::TemplateBranch)
            .map_or(0, Vec::len);
        let other: usize = not_read.values().map(Vec::len).sum::<usize>() - branches;
        let not_rendered = match summary.render_completeness {
            RenderCompleteness::NotRendered => {
                Some("template could not be rendered; analysis ran on template text".to_string())
            }
            RenderCompleteness::Full
            | RenderCompleteness::PartialLowImpactOnly
            | RenderCompleteness::Partial => None,
        };
        // Each thing that lowers it; the file they are in is one not fully
        // checked too, which is said where nothing else is.
        let mut lowers: Vec<String> = [
            not_rendered,
            (high_impact > 0).then(|| {
                format!("{high_impact} high-impact, {low_impact} low-impact placeholders")
            }),
            count(
                branches,
                "template branch not rendered",
                "template branches not rendered",
            ),
            count(
                other,
                "statement not fully analyzed",
                "statements not fully analyzed",
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
        if lowers.is_empty() {
            lowers.extend(count(
                summary.coverage_gaps.len(),
                "file not fully checked",
                "files not fully checked",
            ));
        }
        let (level, nothing_lowers) = match &summary.analysis_confidence {
            ConfidenceLevel::High if low_impact > 0 => (
                "HIGH",
                format!("partial render, {low_impact} low-impact placeholders only"),
            ),
            ConfidenceLevel::High => ("HIGH", "full render, no placeholders".to_string()),
            ConfidenceLevel::Medium => ("MEDIUM", String::new()),
            ConfidenceLevel::Low => ("LOW", String::new()),
        };
        Self {
            level,
            why: match lowers.is_empty() {
                true => nothing_lowers,
                false => lowers.join("; "),
            },
        }
    }
}

/// The title of the Markdown report's table of the findings at `level`, and
/// how many there are; `None` where they get no table.
fn markdown_section(
    level: analyzer::RiskLevel,
    summary: &analyzer::AnalysisSummary,
) -> Option<(&'static str, usize)> {
    match level {
        analyzer::RiskLevel::Critical => Some(("🔴 Critical", summary.critical_count)),
        analyzer::RiskLevel::High => Some(("🟠 High Risk", summary.high_count)),
        analyzer::RiskLevel::Medium => Some(("🟡 Medium", summary.medium_count)),
        // Told in the details alone where there is worse.
        analyzer::RiskLevel::Low => {
            let worse = summary.critical_count + summary.high_count + summary.medium_count;
            (worse == 0).then_some(("🟢 Low", summary.low_count))
        }
        // Context entries are listed on their own.
        analyzer::RiskLevel::Info => None,
    }
}

pub fn print_analyze_markdown(
    report: &lexega_core::analyzer::AnalysisReport,
    input_path: &str,
    placeholder_stats: &PlaceholderStats,
    depth_note: Option<&str>,
    run_notes: &[String],
) {
    let summary = &report.summary;

    // Header with summary
    let risk_emoji = if summary.critical_count > 0 {
        "🔴"
    } else if summary.high_count > 0 {
        "🟠"
    } else if summary.medium_count > 0 {
        "🟡"
    } else if !run_notes.is_empty()
        || summary.statements_skipped > 0
        || !report.not_read().is_empty()
    {
        // Not all clear: the notes say what was not checked, or a statement
        // was not read whole.
        "⚠️"
    } else {
        "🟢"
    };

    // A run at reduced depth is not titled for the analysis it lacks.
    let title = if depth_note.is_some() {
        "Analysis"
    } else {
        "Semantic Analysis"
    };
    println!("## {} {}: `{}`", risk_emoji, title, input_path);
    println!();
    println!(
        "**{} statements analyzed** | **{} findings**",
        summary.statements_analyzed, summary.total_reported_findings
    );
    println!();

    // Quick confidence indicator
    let confidence = Confidence::of(report);
    let mark = match &summary.analysis_confidence {
        analyzer::ConfidenceLevel::High => "✅",
        analyzer::ConfidenceLevel::Medium => "⚠️",
        analyzer::ConfidenceLevel::Low => "🔴",
    };
    let why = match confidence.why.as_str() {
        "" => String::new(),
        why => format!(" - {why}"),
    };
    println!("**Confidence**: {mark} **{}**{why}", confidence.level);
    println!();
    if let Some(note) = depth_note {
        println!("**Note**: {}", note);
        println!();
    }
    for note in run_notes {
        println!("**Note**: {}", note);
        println!();
    }

    // Collect and sort findings by severity (RiskLevel derives Ord,
    // Info < … < Critical); stable sort keeps report order within a level.
    let mut findings_by_level: Vec<_> = report.findings.iter().collect();
    findings_by_level.sort_by_key(|finding| std::cmp::Reverse(finding.risk_level()));

    for of_level in findings_by_level.chunk_by(|one, other| one.risk_level() == other.risk_level())
    {
        let Some((title, count)) = of_level
            .first()
            .and_then(|finding| markdown_section(finding.risk_level(), summary))
        else {
            continue;
        };
        println!("### {title} ({count})");
        println!();
        println!("| Finding | Location |");
        println!("|--------|----------|");
        for finding in of_level {
            let location = get_finding_location(finding);
            let message = markdown_cell(finding.message());
            println!("| {} | {} |", message, location);
        }
        println!();
    }

    // Context entries (kept only with --min-severity info)
    if !report.context.is_empty() {
        println!(
            "### ℹ️ Context ({})
",
            report.context.len()
        );
        for entry in &report.context {
            print_entry_details(entry);
        }
    }

    // Details section (collapsible) - expanded finding info
    if !report.findings.is_empty() {
        println!("<details>");
        println!("<summary>📋 Finding Details</summary>");
        println!();

        for finding in &findings_by_level {
            print_entry_details(finding);
        }

        println!("</details>");
        println!();
    }

    // Transparency section (collapsible)
    println!("<details>");
    println!("<summary>🔍 Analysis Transparency</summary>");
    println!();
    println!("| Metric | Value |");
    println!("|--------|-------|");
    println!(
        "| SQL Statements Analyzed | {} |",
        summary.statements_analyzed
    );
    // The statements not read whole, by what became of each.
    for line in crate::cmd_analyze::NotReadTally::of(report).lines() {
        let place = match line.places {
            [] => String::new(),
            places => format!(" ({})", places.join("; ")),
        };
        println!(
            "| {} ({}) | {}{} |",
            line.label, line.meaning, line.count, place
        );
    }
    if summary.jinja_blocks > 0 {
        println!(
            "| Template blocks, not SQL statements | {} |",
            summary.jinja_blocks
        );
    }
    if placeholder_stats.total > 0 {
        println!(
            "| Placeholders | {} ({} high-impact, {} low-impact) |",
            placeholder_stats.total, placeholder_stats.high_impact, placeholder_stats.low_impact
        );
    }
    println!("| Tables Read | {} |", summary.tables_read);
    if summary.tables_written > 0 {
        println!("| Tables Written | {} |", summary.tables_written);
    }
    if summary.ddl_operations > 0 {
        println!("| DDL Operations | {} |", summary.ddl_operations);
    }
    if summary.cross_database {
        let dbs: Vec<String> = summary.databases_accessed.iter().cloned().collect();
        println!("| Cross-Database | Yes ({}) |", dbs.join(", "));
    }
    if summary.cross_schema {
        println!("| Cross-Schema | Yes |");
    }
    println!();
    println!("</details>");
}

/// One entry of a Markdown report's details: its message and up to five
/// evidence lines.
fn print_entry_details(finding: &lexega_core::analyzer::RuleMatch) {
    println!(
        "#### {} {}",
        risk_icon(finding.risk_level()),
        finding.message()
    );

    // Show evidence
    let evidence = finding.evidence();
    if !evidence.is_empty() {
        println!();
        for ev in evidence.iter().take(5) {
            let mut parts = Vec::new();
            if let Some(line) = source_line(ev) {
                parts.push(format!("Line {}", line));
            }
            if !ev.rule_id.is_empty() {
                parts.push(format!("`{}`", ev.rule_id));
            }
            if let Some(preview) = &ev.statement_preview {
                if !preview.is_empty() {
                    parts.push(format!("`{}`", preview));
                }
            }
            // Add clickable location link
            if let Some(loc) = &ev.location {
                parts.push(loc.clone());
            }
            if !parts.is_empty() {
                println!("- {}", parts.join(" • "));
            }
            // A merged finding whose places differ in message: this one's.
            if let Some(own) = ev.message.as_deref() {
                println!("  {own}");
            }
        }
        if evidence.len() > 5 {
            println!("- *(+{} more occurrences)*", evidence.len() - 5);
        }
        println!();
    }
}

/// The line an evidence item is shown at: its line in the file the user
/// wrote where it is placed there, else the template line where the render
/// carries one, else its `line_number`.
pub fn source_line(evidence: &analyzer::RiskEvidence) -> Option<usize> {
    let placed = evidence.position.map(|at| at.line);
    placed
        .or(evidence.template_line_number)
        .or(evidence.line_number)
}

/// Extract location string from finding evidence
pub fn get_finding_location(finding: &lexega_core::analyzer::RuleMatch) -> String {
    let evidence = finding.evidence();
    if evidence.is_empty() {
        return "—".to_string();
    }

    // Get first evidence with line number
    for ev in evidence {
        let Some(line) = source_line(ev) else {
            continue;
        };
        if evidence.len() > 1 {
            return format!("Line {} (+{} more)", line, evidence.len() - 1);
        } else {
            return format!("Line {}", line);
        }
    }

    "—".to_string()
}

pub fn print_finding_explanation(report: &analyzer::AnalysisReport, source: &str, format: &str) {
    // Build the line index once. Used to map source spans on
    // `StatementExplanation` entries to 1-indexed line numbers for
    // display.
    let line_index = analyzer::LineIndex::new(source);

    // Per-family evaluators each push one `StatementExplanation` per
    // statement they handled — the same statement can therefore appear
    // multiple times in `report.statement_explanations` with disjoint
    // rule subsets. Merge by source span so the customer sees a single
    // block per statement, with the union of matched rule IDs.
    let mut by_span: std::collections::BTreeMap<(u32, u32), (String, Vec<String>)> =
        std::collections::BTreeMap::new();
    for e in &report.statement_explanations {
        let key = e.source_span.map(|s| (s.start, s.end)).unwrap_or((0, 0));
        let entry = by_span
            .entry(key)
            .or_insert_with(|| (e.statement_preview.clone(), Vec::new()));
        for r in &e.matched_rules {
            if !entry.1.contains(r) {
                entry.1.push(r.clone());
            }
        }
    }
    // A finding raised in SQL a statement runs (an `EXECUTE IMMEDIATE`
    // body) is evaluated apart from the statement's own facts: it stands
    // under the innermost statement whose text holds it.
    for entry in report.entries() {
        let Some(rule) = entry.rule_id() else {
            continue;
        };
        for evidence in entry.evidence() {
            let Some((line, column)) = evidence.analyzed_at() else {
                continue;
            };
            let Some(offset) = line_index.offset_at(source, line, column) else {
                continue;
            };
            let holder = by_span
                .keys()
                .filter(|(start, end)| (*start as usize) <= offset && offset < *end as usize)
                .min_by_key(|(start, end)| end - start)
                .copied();
            if let Some((_, rules)) = holder.and_then(|key| by_span.get_mut(&key)) {
                if !rules.iter().any(|known| known == rule) {
                    rules.push(rule.to_string());
                }
            }
        }
    }
    for (_, rules) in by_span.values_mut() {
        rules.sort();
    }

    if !by_span.is_empty() {
        // Trace mode was enabled - we have per-statement breakdown.
        let line_for = |start: u32, end: u32| -> usize {
            if start == 0 && end == 0 {
                0
            } else {
                line_index.get_line_number(lexega_core::lexer::token::Span { start, end })
            }
        };

        if format == "json" || format == "yaml" {
            let statements: Vec<_> = by_span
                .iter()
                .map(|((start, end), (preview, rules))| {
                    serde_json::json!({
                        "line": line_for(*start, *end),
                        "source_span": { "start": *start, "end": *end },
                        "preview": preview,
                        "matched_rules": rules,
                    })
                })
                .collect();
            print_explanation_document(
                &serde_json::json!({
                    "mode": "statement_explanations",
                    "statements": statements,
                }),
                format == "yaml",
            );
        } else {
            println!("Finding Explanation (by Statement)");
            println!("==================================");
            println!();
            for ((start, end), (preview, rules)) in &by_span {
                println!("Line {}:", line_for(*start, *end));
                println!("  {}", preview);
                println!();
                if rules.is_empty() {
                    println!("  No rules matched");
                } else {
                    println!("  matched rules:");
                    for r in rules {
                        println!("    - {}", r);
                    }
                }
                println!();
            }
        }
    } else {
        // No per-statement data — the explain surface lives entirely
        // in `statement_explanations` (trace-mode populated). Nothing
        // to render outside trace mode.
        if format == "json" || format == "yaml" {
            print_explanation_document(
                &serde_json::json!({
                    "mode": "global_findings",
                    "note": "Run with --trace for per-statement breakdown",
                }),
                format == "yaml",
            );
        } else {
            println!("Finding Explanation (Global View)");
            println!("=================================");
            println!();
            println!("Note: For per-statement breakdown, run with --trace");
        }
    }
}

/// Print an explanation's `document`: as YAML where `yaml`, else as JSON.
fn print_explanation_document(document: &serde_json::Value, yaml: bool) {
    let printed = if yaml {
        super::io::yaml_text(document).map_err(|e| e.to_string())
    } else {
        serde_json::to_string_pretty(document).map_err(|e| e.to_string())
    };
    match printed {
        Ok(text) => println!("{}", text.trim_end()),
        Err(e) => {
            eprintln!("Error serializing explanation: {}", e);
            std::process::exit(1);
        }
    }
}

/// A statement of the facts document.
#[derive(serde::Serialize)]
struct TracedFacts<'a> {
    line: usize,
    statement: &'a str,
    facts: &'a lexega_core::facts::StatementFacts,
    /// A statement of SQL text another one runs: its facts' spans are places
    /// in that text.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    in_sql_text: bool,
}

impl<'a> TracedFacts<'a> {
    fn of(trace: &'a analyzer::StatementTrace) -> Option<Self> {
        Some(TracedFacts {
            line: trace.line_number,
            statement: &trace.statement_preview,
            facts: trace.facts.as_ref()?,
            in_sql_text: trace.in_sql_text,
        })
    }
}

/// Write the facts document over `statements` to `out`, as YAML where `yaml`,
/// else as JSON, a statement at a time: the whole document is many times the
/// size of the script.
fn write_statement_facts(
    mut out: impl std::io::Write,
    statements: &[TracedFacts<'_>],
    yaml: bool,
) -> std::io::Result<()> {
    if yaml {
        writeln!(out, "mode: statement_facts")?;
        writeln!(out, "total_statements: {}", statements.len())?;
        if statements.is_empty() {
            writeln!(out, "statements: []")?;
        } else {
            writeln!(out, "statements:")?;
        }
        for statement in statements {
            // A list of one: its item is written as the document's list's is.
            let item = super::io::yaml_text(std::slice::from_ref(statement))
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            out.write_all(item.as_bytes())?;
        }
    } else {
        #[derive(serde::Serialize)]
        struct Document<'a> {
            mode: &'static str,
            total_statements: usize,
            statements: &'a [TracedFacts<'a>],
        }
        let document = Document {
            mode: "statement_facts",
            total_statements: statements.len(),
            statements,
        };
        serde_json::to_writer_pretty(&mut out, &document)?;
        writeln!(out)?;
    }
    out.flush()
}

/// Render `report.statement_traces[].facts` — the per-statement
/// [`lexega_core::facts::StatementFacts`] tree the rules were evaluated
/// against. Populated only in trace mode. JSON and YAML output serialize
/// `StatementFacts` directly.
///
/// GROUP BY modifiers (`ROLLUP` / `CUBE` / `GROUPING SETS` /
/// `GROUP BY ALL`) are not on `ScopeFacts`, so the display shows the
/// GROUP BY expressions without them.
pub fn print_fact_explanation(report: &analyzer::AnalysisReport, _source: &str, format: &str) {
    use lexega_core::facts::query::{ScopeKind, TableAccessKind};

    // `--explain-facts` turns trace mode on, so an input with no statements
    // (empty, or only comments) is the one that leaves no trace: its
    // document lists none.
    if format == "json" || format == "yaml" {
        // Each `StatementFacts` carrier verbatim, the same document in either
        // format. The schemars-derived shape is the customer contract.
        let statements: Vec<TracedFacts<'_>> = report
            .statement_traces
            .iter()
            .filter_map(TracedFacts::of)
            .collect();
        let out = std::io::BufWriter::new(std::io::stdout().lock());
        if let Err(e) = write_statement_facts(out, &statements, format == "yaml") {
            eprintln!("Error writing explanation: {}", e);
            std::process::exit(1);
        }
        return;
    }

    println!("Statement Facts Explanation");
    println!("===========================");
    println!();

    let mut found_any = false;
    for sig in &report.statement_traces {
        let Some(ref facts) = sig.facts else { continue };
        found_any = true;
        println!("Line {}:", sig.line_number);
        println!("  {}", sig.statement_preview);
        println!();
        println!("  Statement Kind: {:?}", facts.kind);

        // Dynamic-SQL taint facts: the recognized dynamic-SQL surface, the
        // argument shape (literal / concat / format / unknown) that drives the
        // injection rules, its parameterization, and the taint splice positions
        // (position × quoting). Gathered from the statement-level field and from
        // any procedure/function body, so `EXEC`, `sp_executesql`, and
        // `EXECUTE IMMEDIATE` — inline or inside a body — all surface here.
        let mut dyn_calls = Vec::new();
        dyn_calls.extend(facts.dynamic_sql_calls.iter());
        if let Some(ddl) = facts.ddl.as_ref() {
            if let Some(body) = ddl.procedure.as_ref().and_then(|p| p.body.as_ref()) {
                dyn_calls.extend(body.dynamic_sql_calls.iter());
            }
            if let Some(body) = ddl.function.as_ref().and_then(|f| f.body.as_ref()) {
                dyn_calls.extend(body.dynamic_sql_calls.iter());
            }
        }
        if !dyn_calls.is_empty() {
            println!("  Dynamic SQL Calls ({}):", dyn_calls.len());
            for call in &dyn_calls {
                println!(
                    "    - {:?}: argument={:?}, parameterization={:?}",
                    call.surface, call.argument, call.parameterization
                );
                if !call.taint_splices.is_empty() {
                    let splices: Vec<String> = call
                        .taint_splices
                        .iter()
                        .map(|s| format!("{:?}/{:?}", s.position, s.quoting))
                        .collect();
                    println!("      Taint splices: {}", splices.join(", "));
                }
            }
        }

        if let Some(query) = facts.query.as_ref() {
            if !query.reads_table.is_empty() {
                println!(
                    "  Tables Read: {}",
                    query
                        .reads_table
                        .iter()
                        .map(|t| t.table.canonical.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !query.writes_table.is_empty() {
                println!(
                    "  Tables Written: {}",
                    query
                        .writes_table
                        .iter()
                        .map(|t| t.table.canonical.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !query.schemas_touched.is_empty() {
                println!(
                    "  Schemas Touched: {}",
                    query
                        .schemas_touched
                        .iter()
                        .map(|s| s.normalized.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }

            // Top-level query flags.
            if query.has_where {
                println!("  Has WHERE: true");
            }
            if query.has_tautology_where {
                println!("  Has Tautology WHERE: true");
            } else if query.has_non_null_tautology_where {
                println!("  Has Tautology WHERE (but for NULLs): true");
            }
            if query.has_limit {
                println!("  Has LIMIT: true");
            }
            if query.has_qualify {
                println!("  Has QUALIFY: true");
            }
            if query.has_having {
                println!("  Has HAVING: true");
            }
            if query.has_distinct {
                println!("  Has DISTINCT: true");
            }
            if query.has_implicit_cross_join {
                println!("  Has Implicit CROSS JOIN: true");
            }

            // CTEs / Derived tables surfaced by walking the scope list.
            let ctes: Vec<&_> = query
                .scopes
                .iter()
                .filter(|s| matches!(s.kind, ScopeKind::Cte { .. }))
                .collect();
            if !ctes.is_empty() {
                println!("  CTEs Defined ({}):", ctes.len());
                for scope in &ctes {
                    if let ScopeKind::Cte {
                        name, recursive, ..
                    } = &scope.kind
                    {
                        let rec = if *recursive { " (RECURSIVE)" } else { "" };
                        println!("    - {}{}", name.raw, rec);
                        let bases: Vec<String> = scope
                            .tables
                            .iter()
                            .filter(|t| t.access_kind == TableAccessKind::Read)
                            .map(|t| t.table.canonical.clone())
                            .collect();
                        if !bases.is_empty() {
                            println!("      Base tables: {}", bases.join(", "));
                        }
                    }
                }
            }

            let derived: Vec<&_> = query
                .scopes
                .iter()
                .filter(|s| matches!(s.kind, ScopeKind::DerivedTable { .. }))
                .collect();
            if !derived.is_empty() {
                println!("  Derived Tables ({}):", derived.len());
                for scope in &derived {
                    if let ScopeKind::DerivedTable { alias } = &scope.kind {
                        println!("    - {} (subquery)", alias.raw);
                        let bases: Vec<String> = scope
                            .tables
                            .iter()
                            .filter(|t| t.access_kind == TableAccessKind::Read)
                            .map(|t| t.table.canonical.clone())
                            .collect();
                        if !bases.is_empty() {
                            println!("      Base tables: {}", bases.join(", "));
                        }
                    }
                }
            }

            // Per-scope summary — counts and key contents.
            println!("  Scopes ({}):", query.scopes.len());
            for scope in &query.scopes {
                let kind_label = match &scope.kind {
                    ScopeKind::Outer => "outer".to_string(),
                    ScopeKind::Cte { name, .. } => format!("cte:{}", name.raw),
                    ScopeKind::DerivedTable { alias } => format!("derived:{}", alias.raw),
                    ScopeKind::ScalarSubquery => "scalar_subquery".to_string(),
                    ScopeKind::InSubquery => "in_subquery".to_string(),
                    ScopeKind::ExistsSubquery => "exists_subquery".to_string(),
                    ScopeKind::LateralSubquery => "lateral_subquery".to_string(),
                    ScopeKind::QuantifiedSubquery => "quantified_subquery".to_string(),
                    ScopeKind::FunctionInputSubquery => "function_input_subquery".to_string(),
                };
                println!("    - {}:", kind_label);
                if !scope.tables.is_empty() {
                    println!("        tables: {}", scope.tables.len());
                }
                if !scope.joins.is_empty() {
                    println!("        joins: {}", scope.joins.len());
                    for join in &scope.joins {
                        println!(
                            "          - {:?}: {} ⋈ {}",
                            join.kind, join.left.canonical, join.right.canonical
                        );
                    }
                }
                if !scope.where_predicates.is_empty() {
                    println!("        where_predicates: {}", scope.where_predicates.len());
                }
                if !scope.having_predicates.is_empty() {
                    println!(
                        "        having_predicates: {}",
                        scope.having_predicates.len()
                    );
                }
                if !scope.projections.is_empty() {
                    println!("        projections: {}", scope.projections.len());
                }
                if !scope.aggregates.is_empty() {
                    println!("        aggregates ({}):", scope.aggregates.len());
                    for agg in &scope.aggregates {
                        let dist = if agg.distinct { "DISTINCT " } else { "" };
                        let arg_count = agg.args.len();
                        println!(
                            "          - {:?}({}arity={}){}",
                            agg.function,
                            dist,
                            arg_count,
                            if agg.on_nullable_argument {
                                " [nullable arg]"
                            } else {
                                ""
                            }
                        );
                    }
                }
                if !scope.window_functions.is_empty() {
                    println!("        window_functions: {}", scope.window_functions.len());
                }
                if !scope.set_operations.is_empty() {
                    println!("        set_operations ({}):", scope.set_operations.len());
                    for op in &scope.set_operations {
                        println!("          - {:?} ({} branches)", op.kind, op.branch_count);
                    }
                }
                if !scope.star_projections.is_empty() {
                    println!("        star_projections: {}", scope.star_projections.len());
                }
                if !scope.group_by.is_empty() {
                    // GROUP BY modifiers (ROLLUP / CUBE / GROUPING SETS /
                    // ALL) are not on ScopeFacts, so the display shows only
                    // the column count.
                    println!("        group_by: {} expr(s)", scope.group_by.len());
                }
                if !scope.order_by.is_empty() {
                    println!("        order_by ({}):", scope.order_by.len());
                    for ob in &scope.order_by {
                        println!("          - {:?} ({:?})", ob.direction, ob.nulls);
                    }
                }
                if let Some(lim) = scope.limit.as_ref() {
                    let has_offset = lim.offset.is_some();
                    if has_offset {
                        println!("        limit: yes, offset: yes");
                    } else {
                        println!("        limit: yes");
                    }
                }
                if scope.qualify.is_some() {
                    println!("        qualify: yes");
                }
            }
        }

        // Family-specific summaries — just presence + key fields.
        if let Some(ddl) = facts.ddl.as_ref() {
            println!("  DDL: {:?}", ddl.action);
            if let Some(target) = ddl.target.as_ref() {
                println!("    target: {:?} {}", target.kind, target.name.canonical);
            }
        }
        if let Some(priv_facts) = facts.privilege.as_ref() {
            println!("  Privilege: {:?}", priv_facts.kind);
            if let Some(target) = priv_facts.target.as_ref() {
                println!("    target: {:?} {}", target.kind, target.name.canonical);
            }
            for grantee in &priv_facts.grantees {
                println!("    grantee: {:?} {}", grantee.kind, grantee.name.raw);
            }
        }
        if let Some(policy) = facts.policy.as_ref() {
            println!("  Policy: {:?}", policy.kind);
        }
        if let Some(att) = facts.policy_attachment.as_ref() {
            println!(
                "  Policy Attachment: {:?} {:?} on {:?}",
                att.verb, att.target_kind, att.principal_kind
            );
        }
        if let Some(integration) = facts.integration.as_ref() {
            println!("  Integration: {:?}", integration.kind);
        }
        if let Some(use_stmt) = facts.use_stmt.as_ref() {
            println!("  USE: {:?}", use_stmt.target);
        }
        if let Some(comment) = facts.comment.as_ref() {
            println!("  COMMENT ON: {:?}", comment.target_kind);
        }

        println!();
    }

    if report.statement_traces.is_empty() {
        println!("The input holds no statements.");
    } else if !found_any {
        println!("No statement facts extracted.");
        println!("This may indicate that statements were skipped or had no extractable facts.");
    }
}

/// Render `report.statement_explanations` — the v1 rule-engine
/// introspection surface populated when `trace_mode` is on. One block
/// per statement: matched rule IDs, then rejected rule IDs with their
/// path-level rejection reasons (e.g. `kind eq "grant" (actual: "select")`).
///
/// JSON/YAML callers don't invoke this — the
/// `statement_explanations` field serializes automatically via the
/// `AnalysisReport`'s `Serialize` derive. This is for the text /
/// markdown / `--verbose` paths.
pub fn print_rule_explanation(report: &analyzer::AnalysisReport) {
    if report.statement_explanations.is_empty() {
        println!("Rule Evaluation Explanation");
        println!("===========================");
        println!();
        println!("No statement explanations recorded.");
        println!("Run with --trace or --verbose to populate per-statement rule traces.");
        println!();
        return;
    }

    println!("Rule Evaluation Explanation (--verbose)");
    println!("=======================================");
    println!();
    for entry in &report.statement_explanations {
        let header = if entry.statement_preview.is_empty() {
            "Statement:".to_string()
        } else {
            format!("Statement: {}", entry.statement_preview)
        };
        println!("{}", header);

        if let Some(span) = entry.source_span {
            println!("  span: [{}..{}]", span.start, span.end);
        }

        if !entry.matched_rules.is_empty() {
            println!("  matched ({}):", entry.matched_rules.len());
            for rule_id in &entry.matched_rules {
                println!("    + {}", rule_id);
            }
        }

        if !entry.rejected_rules.is_empty() {
            println!("  rejected ({}):", entry.rejected_rules.len());
            for rejected in &entry.rejected_rules {
                println!("    - {}", rejected.rule_id);
                // Surface up to the first 3 unmatched paths per rule
                // so the trace stays scannable; full list is in the
                // serialized JSON / YAML output.
                const MAX_REASONS: usize = 3;
                let reasons = &rejected.explanation.unmatched_paths;
                for reason in reasons.iter().take(MAX_REASONS) {
                    println!("        why: {}", reason);
                }
                if reasons.len() > MAX_REASONS {
                    println!(
                        "        … {} more rejection path(s) (see JSON output for full trace)",
                        reasons.len() - MAX_REASONS
                    );
                }
            }
        }

        if entry.matched_rules.is_empty() && entry.rejected_rules.is_empty() {
            println!("  (no rules evaluated against this statement)");
        }
        println!();
    }
}
