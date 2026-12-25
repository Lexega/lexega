// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The `analyze` command: one source, or a batch of files, analyzed
//! through the build's [`Session`] and written in
//! the requested format.
//! `review` runs the same batch over the files a commit range touches.

use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::Path;
use std::path::PathBuf;
use std::process;

use lexega_core::analyzer::RiskLevel;
use lexega_core::analyzer::{
    self, Coverage, CoverageEntry, CoverageLedger, PartGap, ToolRun, Unread,
};
use lexega_core::template::RenderArtifacts;
use lexega_core::StrictMode;

use super::artifacts::{
    is_artifact_file_path, resolve_report_format, write_optional_report_artifact,
    write_report_artifact, ArtifactKeys, DecisionArtifactFormat, ReportArtifactFormat,
};
use super::artifacts::{DECISION_ARTIFACT_FORMATS, REPORT_ARTIFACT_FORMATS};
use super::cmd_review::REVIEW_OPTIONS;
use super::color::COLORS;
use super::extension::{
    governance_capabilities, BaseAnalysis, BasePairs, BaseVersion, BatchCase, BatchFile, BatchPlan,
    BlockedBy, Capability, ChangeRange, Extension, FileFailure, OrderingHazard, PlannedAnalysis,
    PolicyGate, PolicyOutcome, PolicySetup, PolicyVerdict, ReadAfter, Session, SessionOptions,
    SourceCase,
};
use super::git::FileAtCommitError;
use super::io::parse_custom_rules;
use super::io::{
    collect_embedded_files, collect_sql_files_named, resolve_dialect, strip_bom, FoundFiles,
    LeftOut, SkipReason, SkippedFile,
};
use super::options::{
    fail, refuse, Arg, Choice, Declaration, Fold, Grammar, Missing, ParseError, Parser, ValueSet,
    HELP,
};
use super::output::{
    already_at_base_sentences, markdown_cell, print_analyze_markdown, print_fact_explanation,
    print_finding_explanation, risk_icon, write_text_entries, BelowThresholds, PlacesListed,
};
use super::types::{BatchProcessingConfig, RenderDiagnosticsLevel, RENDER_DIAGNOSTICS};
use super::usage::{print_review_usage, print_risk_usage, print_rule_syntax};
use crate::option_table;

/// `println!` into a `String`.
macro_rules! outln {
    ($dst:expr) => {
        $dst.push('\n')
    };
    ($dst:expr, $($arg:tt)*) => {{
        $dst.push_str(&format!($($arg)*));
        $dst.push('\n');
    }};
}

/// A file's entries in the batch report's per-file sections.
struct FileSection {
    path: String,
    findings: Vec<analyzer::RuleMatch>,
    context: Vec<analyzer::RuleMatch>,
}

/// The occurrences a finding stands for: a rule raised on several
/// statements of a file is one finding, "(N occurrences)", counting each.
fn occurrences(finding: &analyzer::AnalysisFinding) -> usize {
    finding.findings_merged.unwrap_or(1)
}

/// The places of each finding a batch report lists: every one with
/// `--detail`, else the first.
fn places_listed(detail: bool) -> PlacesListed {
    if detail {
        PlacesListed::Every
    } else {
        PlacesListed::First(1)
    }
}

/// A Markdown table of entries: level, message and the evidence summaries
/// `places` lists, each with what `note` says of it. `column` names the
/// entries' kind.
fn write_markdown_entries(
    md: &mut String,
    column: &str,
    entries: &[analyzer::RuleMatch],
    places: PlacesListed,
    note: &dyn Fn(&analyzer::RiskEvidence) -> Option<String>,
) {
    if entries.is_empty() {
        return;
    }
    outln!(md, "| Level | {} | Evidence |", column);
    outln!(md, "|-------|--------|----------|");
    for entry in entries {
        let level = entry.risk_level();
        let evidence = entry.evidence();
        let listed = places.of(evidence.len());
        let mut parts: Vec<String> = evidence
            .iter()
            .take(listed)
            .filter_map(|ev| {
                let analyzer::RiskEvidence::RuleMatch { rule_id, .. } = ev else {
                    return None;
                };
                let mut p = Vec::new();
                if let Some(line) = super::output::source_line(ev) {
                    p.push(format!("Line {}", line));
                }
                if !rule_id.is_empty() {
                    p.push(format!("`{}`", rule_id));
                }
                let place = (!p.is_empty()).then(|| p.join(": "))?;
                Some(match note(ev) {
                    Some(note) => format!("{place}, {note}"),
                    None => place,
                })
            })
            .collect();
        if evidence.len() > listed {
            parts.push(format!("+{} more", evidence.len() - listed));
        }
        outln!(
            md,
            "| {} {} | {} | {} |",
            risk_icon(level),
            level.as_str(),
            markdown_cell(entry.message()),
            parts.join("; ")
        );
    }
    outln!(md);
}

/// The title of the per-file sections: context entries are not findings.
fn sections_title(sections: &[FileSection]) -> &'static str {
    if sections.iter().any(|section| !section.context.is_empty()) {
        "Per-File Details"
    } else {
        "Per-File Finding Details"
    }
}

/// What a run of the analyze driver measures.
pub(crate) enum Scope {
    /// The sources named on the command line, as checked out.
    Snapshot,
    /// The SQL files a commit range touches, read at its head.
    Change(super::git::CommitRange),
}

fn print_usage(program: &str, ext: &dyn Extension, change: bool) {
    if change {
        print_review_usage(program, ext);
    } else {
        print_risk_usage(program, ext);
    }
}

/// Stop on a command line `analyze` or `review` does not take: an unknown
/// or refused option with the usage.
fn refuse_command_line(
    program: &str,
    ext: &dyn Extension,
    change: bool,
    error: &ParseError<'_>,
) -> ! {
    let with_usage = || print_usage(program, ext, change);
    match error {
        ParseError::Unknown(arg) => {
            let command = if change { "review" } else { "analyze" };
            eprintln!("Error: Unknown {command} argument '{arg}'");
            with_usage();
            process::exit(1);
        }
        ParseError::Refused { .. } => {
            eprintln!("Error: {error}");
            with_usage();
            process::exit(1);
        }
        ParseError::Missing { .. } | ParseError::Repeated(_) => refuse(error, with_usage),
    }
}

/// This build's run, as a SARIF or GitLab report describes it.
fn tool_run<'a>(
    ext: &dyn Extension,
    base_path: Option<&'a str>,
    depth_note: Option<&'a str>,
) -> ToolRun<'a> {
    ToolRun {
        name: ext.tool_name(),
        version: env!("CARGO_PKG_VERSION"),
        base_path,
        depth_note,
        unrendered_files: &[],
        skipped_files: &[],
        macro_files: &[],
        run_notes: &[],
    }
}

/// The highest risk level a batch's text summary states: none where it
/// found nothing, and then not as all clear where `run_notes` say what it
/// left undone.
fn highest_risk(
    findings: usize,
    max_level: lexega_core::analyzer::RiskLevel,
    run_notes: &[String],
) -> String {
    match (findings, run_notes.is_empty()) {
        (0, true) => "NONE".to_string(),
        (0, false) => "none found in what was checked (see the notes above)".to_string(),
        _ => max_level.as_str().to_uppercase(),
    }
}

/// What a run left undone that its findings do not show, a sentence each:
/// each dbt project read in a dialect its adapter is not
/// ([`Session::dialect_notes`]), `unrendered` template files analyzed as
/// written, `render_failed` files that did not render and were not
/// analyzed, and, for a `review`, a change `session` does not compare. Each
/// says what the build adds where the session cannot do it.
/// Record in `ledger` the gap of each dbt project `session` read in a
/// dialect nothing named, by its project file as reports name it.
fn record_project_readings(ledger: &mut CoverageLedger, session: &dyn Session) {
    let names = super::io::ReportedPaths::new();
    for (root, reading) in session.project_readings() {
        let project_file = names.name(&root.join(lexega_core::template::PROJECT_FILE));
        if let Some(gap) = super::io::project_reading_gap(project_file, &reading) {
            ledger.record_project_file(gap);
        }
    }
}

pub fn run_notes(
    ext: &dyn Extension,
    session: &dyn Session,
    unrendered: usize,
    render_failed: usize,
    review: bool,
) -> Vec<String> {
    let mut notes: Vec<String> = session
        .project_readings()
        .iter()
        .filter_map(|(root, reading)| super::io::project_reading_run_note(root, reading))
        .collect();
    if render_failed > 0 {
        notes.push(if render_failed == 1 {
            "1 template file did not render and was not analyzed: the skipped files say why."
                .to_string()
        } else {
            format!(
                "{} template files did not render and were not analyzed: the skipped files say why for each.",
                render_failed
            )
        });
    }
    if unrendered > 0 {
        let mut note = if unrendered == 1 {
            "1 template file was analyzed as written, not rendered".to_string()
        } else {
            format!(
                "{} template files were analyzed as written, not rendered",
                unrendered
            )
        };
        note.push_str(": findings that depend on the rendered SQL may be missing.");
        if !session.renders_templates() {
            note.push(' ');
            note.push_str(&ext.rendering_offer());
        }
        notes.push(note);
    }
    if review && !session.compares_changes() {
        notes.push(format!(
            "The change was not compared with its base: no DIFF-* rule ran. {}",
            ext.comparison_offer()
        ));
    }
    notes
}

/// Each sqlcmd command line of `report` that runs what the analysis did not
/// read, as a run's note lists it: its line (after `file`, in a batch),
/// what it does, and the command as the report quotes it.
pub fn unread_sqlcmd_lines(
    file: Option<&str>,
    report: &lexega_core::analyzer::AnalysisReport,
) -> Vec<String> {
    report
        .unread_sqlcmd()
        .map(|(skipped, runs)| {
            let place = match file {
                Some(file) => format!("{} line {}", file, skipped.line_number),
                None => format!("line {}", skipped.line_number),
            };
            format!(
                "{} {} (`{}`)",
                place,
                runs.describe(),
                skipped.statement_prefix
            )
        })
        .collect()
}

/// The statements reports did not read whole, by what became of each
/// ([`analyzer::NotReadKind`]): how many, and where (`line 2`, `lines 2,
/// 7`, after the file in a batch). One tally gives every report writer its
/// coverage lines.
#[derive(Debug, Default)]
pub struct NotReadTally {
    kinds: std::collections::BTreeMap<analyzer::NotReadKind, (usize, Vec<String>)>,
}

/// One coverage line of a [`NotReadTally`].
pub struct NotReadLine<'t> {
    /// What the line counts, as a report names it.
    pub label: String,
    /// What it means, written after the count.
    pub meaning: &'static str,
    pub count: usize,
    /// Where they are: one entry per file.
    pub places: &'t [String],
}

impl NotReadTally {
    /// The tally of one report.
    pub fn of(report: &lexega_core::analyzer::AnalysisReport) -> Self {
        let mut tally = Self::default();
        tally.add(None, report);
        tally
    }

    /// Count `report`'s statements not read whole too, its places after
    /// `file` where one is named.
    pub fn add(&mut self, file: Option<&str>, report: &lexega_core::analyzer::AnalysisReport) {
        for (kind, lines) in report.not_read_by_kind() {
            let (count, places) = self.kinds.entry(kind).or_default();
            *count += lines.len();
            places.extend(place_of(file, lines.into_iter()));
        }
    }

    /// How many statements of `kind` it holds.
    pub fn count(&self, kind: analyzer::NotReadKind) -> usize {
        self.kinds.get(&kind).map_or(0, |(count, _)| *count)
    }

    /// Each kind it holds, in report order.
    pub fn lines(&self) -> impl Iterator<Item = NotReadLine<'_>> {
        self.kinds
            .iter()
            .map(|(kind, (count, places))| NotReadLine {
                label: not_read_label(*kind, *count),
                meaning: not_read_meaning(*kind),
                count: *count,
                places,
            })
    }
}

/// What a coverage line of `count` statements of `kind` is named.
fn not_read_label(kind: analyzer::NotReadKind, count: usize) -> String {
    use analyzer::NotReadKind as K;
    match kind {
        K::Unrecognized => "Unrecognized".to_string(),
        K::TemplateBranch => match count {
            1 => "Template branch not rendered".to_string(),
            _ => "Template branches not rendered".to_string(),
        },
        K::HookNotRead => "dbt hooks and grants not read".to_string(),
        K::JinjaComment => match count {
            1 => "Statement in a Jinja comment".to_string(),
            _ => "Statements in Jinja comments".to_string(),
        },
        K::ReadInPart => "Read in part".to_string(),
        K::NotAnalyzed => "Not analyzed".to_string(),
        K::SqlcmdNotRead => "Not read".to_string(),
    }
}

/// What a coverage line of statements of `kind` means.
fn not_read_meaning(kind: analyzer::NotReadKind) -> &'static str {
    use analyzer::NotReadKind as K;
    match kind {
        K::Unrecognized => "could not parse, no analysis",
        K::TemplateBranch => "chosen by a value the run does not know; not checked",
        K::HookNotRead => "their SQL is not known; not checked",
        K::JinjaComment => "SQL a client that does not read Jinja runs; not checked",
        K::ReadInPart => "rules checked the statement; part of it, or SQL it runs, was not read",
        K::NotAnalyzed => "parsed, but no rule checked it",
        K::SqlcmdNotRead => "sqlcmd commands that run SQL or commands the analysis did not read",
    }
}

/// `line 2`, `lines 2, 7`, with `file` before them where one is named;
/// `None` for no line.
fn place_of(file: Option<&str>, lines: impl Iterator<Item = usize>) -> Option<String> {
    let lines: Vec<String> = lines
        .filter(|line| *line > 0)
        .map(|line| line.to_string())
        .collect();
    let place = match lines.as_slice() {
        [] => return None,
        [one] => format!("line {one}"),
        many => format!("lines {}", many.join(", ")),
    };
    Some(match file {
        Some(file) => format!("{file} {place}"),
        None => place,
    })
}

/// The run's note on its sqlcmd command lines that run what the analysis
/// did not read ([`unread_sqlcmd_lines`]), naming the first ten; `None`
/// where there is none.
pub fn unread_sqlcmd_note(lines: &[String]) -> Option<String> {
    const LISTED: usize = 10;
    let (first, rest) = lines.split_at(lines.len().min(LISTED));
    let mut note = match lines.len() {
        0 => return None,
        1 => "1 sqlcmd command runs what the analysis did not read, and --strict fails on it: "
            .to_string(),
        n => format!(
            "{} sqlcmd commands run what the analysis did not read, and --strict fails on each: ",
            n
        ),
    };
    note.push_str(&first.join("; "));
    if !rest.is_empty() {
        note.push_str(&format!(
            "; and {} more (the JSON report's skipped_details lists each)",
            rest.len()
        ));
    }
    note.push('.');
    Some(note)
}

/// The values `--strict` takes, as `lexega_core::parse_strict_mode` reads
/// them.
pub const STRICT_MODES: ValueSet<StrictMode> = ValueSet::new(
    Fold::TrimAsciiLowercase,
    &[
        (
            StrictMode::Permissive,
            Choice::new("off").aliases(&["", "0", "false", "no"]),
        ),
        (
            StrictMode::Strict,
            Choice::new("strict").aliases(&["on", "1", "true", "yes"]),
        ),
        (
            StrictMode::Pedantic,
            Choice::new("pedantic").aliases(&["full"]),
        ),
    ],
);

/// The strict mode of `--strict` given alone.
pub const STRICT_ALONE: StrictMode = StrictMode::Strict;

/// `--strict`, whose value is taken when it names a strict mode; each
/// command gives its own help.
pub const STRICT: Declaration =
    Declaration::optional("--strict", "[<MODE>]", &STRICT_MODES, "strict").once();

/// The risk levels `--min-severity` takes.
pub const RISK_LEVELS: ValueSet<RiskLevel> = ValueSet::new(
    Fold::Lowercase,
    &[
        (RiskLevel::Info, Choice::new("info")),
        (RiskLevel::Low, Choice::new("low")),
        (RiskLevel::Medium, Choice::new("medium")),
        (RiskLevel::High, Choice::new("high")),
        (RiskLevel::Critical, Choice::new("critical")),
    ],
);

/// The formats `analyze` and `review` write on standard output.
pub const OUTPUT_FORMATS: ValueSet<&str> = ValueSet::new(
    Fold::Exact,
    &[
        ("text", Choice::new("text")),
        ("json", Choice::new("json")),
        ("yaml", Choice::new("yaml")),
        ("sarif", Choice::new("sarif")),
        ("gl-sast", Choice::new("gl-sast")),
        ("markdown", Choice::new("markdown")),
        ("both", Choice::new("both")),
    ],
);

/// How many of the files read after a later one the text report lists.
const READ_AFTER_LISTED: usize = 5;

/// The modes `--mode` takes, by whether each is the runtime mode.
const MODES: ValueSet<bool> = ValueSet::new(
    Fold::Exact,
    &[(false, Choice::new("ci")), (true, Choice::new("runtime"))],
);

/// The values `--builtin-rules` takes.
const BOOLEANS: ValueSet<bool> = ValueSet::new(
    Fold::Lowercase,
    &[
        (true, Choice::new("true").aliases(&["1", "yes"])),
        (false, Choice::new("false").aliases(&["0", "no"])),
    ],
);

/// The error of a `--dialect` given no value.
pub fn missing_dialect() -> String {
    format!(
        "--dialect requires a value ({})",
        super::io::dialect_options()
    )
}

fn dialect_help(_: &dyn Extension) -> Vec<String> {
    let mut names = super::io::DIALECTS.listed();
    let default = names.first().map(|name| format!("{name} (default)"));
    if let (Some(first), Some(default)) = (names.first_mut(), default.as_deref()) {
        *first = default;
    }
    vec![format!("SQL dialect: {}", names.join(", "))]
}

/// `--dialect`, as the commands that read it declare it.
pub const DIALECT: Declaration = Declaration::one_of(
    "--dialect",
    "<DIALECT>",
    &super::io::DIALECTS,
    Missing::Composed(missing_dialect),
)
.help_composed(dialect_help);

/// `--format`, as `analyze` and `review` declare it; each gives its own
/// help.
pub const FORMAT: Declaration = Declaration::one_of(
    "--format",
    "<FORMAT>",
    &OUTPUT_FORMATS,
    Missing::Says("--format requires a value (text|json|yaml|sarif|gl-sast|markdown|both)"),
)
.once();

/// `--min-severity`, as `analyze` and `review` declare it.
pub const MIN_SEVERITY: Declaration = Declaration::one_of(
    "--min-severity",
    "<LEVEL>",
    &RISK_LEVELS,
    Missing::Says("--min-severity requires a risk level (info|low|medium|high|critical)"),
)
.once();

/// The help line of `--min-severity`.
pub const MIN_SEVERITY_HELP: &str =
    "Lowest level shown and counted (info|low|medium|high|critical) [default: high]";

/// The error of a `--provider` given no value.
pub fn missing_provider() -> String {
    format!(
        "--provider requires a value ({})",
        super::io::CATALOG_PROVIDERS.listed().join(", ")
    )
}

fn provider_help(_: &dyn Extension) -> Vec<String> {
    vec![format!(
        "Catalog provider override ({})",
        super::io::CATALOG_PROVIDERS.listed().join("|")
    )]
}

/// An option of `analyze` or `review`, with its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalyzeArg {
    Stdin,
    Recursive,
    Detail,
    CrossScript,
    ScanEmbedded,
    Exclude(String),
    Dialect(String),
    Strict(Option<StrictMode>),
    Format(String),
    Color(String),
    NoColor,
    ReportArtifactFormat(String),
    DecisionArtifactFormat(String),
    ReportOut(String),
    Trace,
    RenderDiagnostics(String),
    MinSeverity(String),
    Policy(String),
    Env(String),
    DecisionOut(String),
    Exceptions(String),
    Mode(String),
    CustomRules(String),
    NoBuiltin,
    BuiltinRules(String),
    RuleSyntax,
    ExplainFindings,
    ExplainFacts,
    Verbose,
    DbtProject(String),
    DbtProfile(String),
    LoadMacros,
    FailOnMissingPackages,
    Var(String),
    VarFile(String),
    SnowsqlConfig(String),
    VarEnv(String),
    VarSyntax(String),
    Catalog(String),
    Provider(String),
    DefaultSchema(String),
    Team(String),
    JobType(String),
    ChangeId(String),
    Repo(String),
    Commit(String),
    RunId(String),
    Quiet,
    Help,
    /// `review` only.
    PrComment,
    /// `review` only.
    Impact,
    /// `review` only.
    MinChangeSeverity(String),
}

option_table! {
    /// The options of `analyze`.
    pub enum AnalyzeOption for AnalyzeArg in ANALYZE_OPTIONS {
        Stdin = Declaration::flag("--stdin")
            .help(&["Read SQL from stdin (auto-detected when piped)"]),
        Recursive = Declaration::flag("--recursive")
            .short("-r")
            .help(&["Analyze all *.sql files in directory"]),
        Detail = Declaration::flag("--detail")
            .help(&["In a batch report, list every place of each finding"]),
        CrossScript = Declaration::flag("--cross-script")
            .help(&["Analyze a non-dbt directory as a connected set (cross-script resolution + ordering hazards)"])
            .offered(Capability::CrossScript),
        ScanEmbedded = Declaration::flag("--scan-embedded")
            .help(&["Also extract SQL from .py and .ipynb files (Spark/Databricks)"]),
        Exclude(text) = Declaration::text(
            "--exclude",
            "<PATH>",
            Missing::Says("--exclude requires a folder or a file"),
        )
        .help(&[
            "Don't check the SQL in this folder or file (repeatable).",
            "Lexega still reads it, so your other files can use what it defines",
        ]),
        Dialect(text) = DIALECT.once(),
        Strict(read STRICT_MODES) = STRICT.help(&[
            "Fail on unparsed/unsupported statements, on a file",
            "whose template did not render (alone or in a",
            "batch), and in a batch on a file it could not read",
            "or analyze and on a symbolic link the scan did not",
            "follow.",
            "MODE: off (default) | strict | pedantic",
            "Bare --strict is equivalent to --strict strict.",
            "Also settable via LEXEGA_STRICT env var.",
        ]),
        Format(text) = FORMAT
            .help(&["Stdout format: text (default), json, yaml, sarif, gl-sast, markdown, both"]),
        Color(text) = Declaration::one_of(
            "--color",
            "<WHEN>",
            &COLORS,
            Missing::Says("--color requires a value (auto|always|never)"),
        )
        .once()
        .help(&["Colorize text output: auto (default), always, never (--no-color = never)"]),
        NoColor = Declaration::flag("--no-color")
            .help(&["Do not colorize text output (= --color never)"]),
        ReportArtifactFormat(text) = Declaration::one_of(
            "--report-artifact-format",
            "<FMT>",
            &REPORT_ARTIFACT_FORMATS,
            Missing::Says("--report-artifact-format requires a value (json|yaml|sarif)"),
        )
        .once()
        .help(&[
            "Report/summary artifact format: json, yaml, sarif; else the",
            "--report-out extension names it, else json (sarif under",
            "--format sarif). It may not contradict the extension.",
        ]),
        DecisionArtifactFormat(text) = Declaration::one_of(
            "--decision-artifact-format",
            "<FMT>",
            &DECISION_ARTIFACT_FORMATS,
            Missing::Says("--decision-artifact-format requires a value (json|yaml)"),
        )
        .once()
        .help(&[
            "Decision artifact format: json (default), yaml",
            "(SARIF has no schema for policy decisions)",
        ])
        .offered(Capability::PolicyGate),
        ReportOut(text) = Declaration::text(
            "--report-out",
            "<URI>",
            Missing::Says("--report-out requires a file path or directory"),
        )
        .once()
        .help(&["Write analysis report (local, s3://, gs://, az://)"]),
        Trace = Declaration::flag("--trace")
            .help(&["Add each statement's facts and rule evaluation to the JSON and YAML report"]),
        RenderDiagnostics(text) = Declaration::one_of(
            "--render-diagnostics",
            "<L>",
            &RENDER_DIAGNOSTICS,
            Missing::Says("--render-diagnostics requires a value (none|summary|impacted|all)"),
        )
        .once()
        .help(&["Placeholder verbosity: none (default), summary, impacted, all"]),
        MinSeverity(text) = MIN_SEVERITY.help_offered(
            Capability::PolicyGate,
            &[MIN_SEVERITY_HELP, "(a policy decides on every finding)"],
            &[MIN_SEVERITY_HELP],
        ),
        Policy(text) = Declaration::text("--policy", "<URI>", Missing::Says("--policy requires a file path"))
            .once()
            .help(&["Evaluate policy bundle (local, s3://, gs://, az://)"])
            .offered(Capability::PolicyGate),
        Env(text) = Declaration::text(
            "--env",
            "<NAME>",
            Missing::Says("--env requires a value (e.g. prod|staging|dev)"),
        )
        .once()
        .help(&["Environment context (required with --policy)"])
        .offered(Capability::PolicyGate),
        DecisionOut(text) = Declaration::text(
            "--decision-out",
            "<URI>",
            Missing::Says("--decision-out requires a file path or directory"),
        )
        .once()
        .help(&[
            "Write the policy's decision artifact (local, s3://, gs://, az://, or - for",
            "standard output; required with --policy, except under --mode runtime)",
            "Tip: use a unique per-run directory/prefix (e.g. .../$GITHUB_RUN_ID/) to avoid overwriting previous runs",
        ])
        .offered(Capability::PolicyGate),
        Exceptions(text) = Declaration::text(
            "--exceptions",
            "<URI>",
            Missing::Says("--exceptions requires a file path"),
        )
        .once()
        .help(&["Optional exception grants file (local, s3://, gs://, az://)"])
        .offered(Capability::PolicyGate),
        Mode(text) = Declaration::one_of(
            "--mode",
            "<MODE>",
            &MODES,
            Missing::Says("--mode requires a value (ci|runtime)"),
        )
        .once()
        .help(&[
            "ci (default), or runtime: one file or stdin, the decision as JSON on stdout",
            "unless --decision-out names a file (requires --policy)",
        ])
        .offered(Capability::PolicyGate),
        CustomRules(text) = Declaration::text(
            "--custom-rules",
            "<URI>",
            Missing::Says("--custom-rules requires a file path"),
        )
        .once()
        .help(&["Load rules from YAML/JSON/TOML (local, s3://, gs://, az://)"]),
        NoBuiltin = Declaration::flag("--no-builtin")
            .help(&["Disable built-in rules (custom rules only)"]),
        BuiltinRules(text) = Declaration::one_of(
            "--builtin-rules",
            "<BOOL>",
            &BOOLEANS,
            Missing::Says("--builtin-rules requires a value (true|false)"),
        )
        .once()
        .help(&["Run the built-in rules: true (default), or false (= --no-builtin)"]),
        RuleSyntax = Declaration::flag("--rule-syntax")
            .former(&["--list-signals"])
            .help(&["Show the custom-rule syntax primer"]),
        ExplainFindings = Declaration::flag("--explain-findings")
            .former(&["--explain-signals"])
            .help(&["Show findings by statement (one file; text, json or yaml)"]),
        ExplainFacts = Declaration::flag("--explain-facts")
            .help(&["Show the facts rules read, by statement (one file; text, json or yaml)"]),
        Verbose = Declaration::flag("--verbose")
            .help(&["Show per-statement rule-evaluation trace (matched + rejection reasons; one file)"]),
        DbtProject(text) = Declaration::text(
            "--dbt-project",
            "<PATH>",
            Missing::Says("--dbt-project requires a directory path"),
        )
        .once()
        .help(&["dbt project to render every file under (default: the one each file is in)"])
        .offered(Capability::TemplateRendering),
        DbtProfile(text) = Declaration::text(
            "--dbt-profile",
            "<NAME>",
            Missing::Says("--dbt-profile requires a profile name"),
        )
        .once()
        .help(&["Use specific dbt profile for rendering"])
        .offered(Capability::TemplateRendering),
        LoadMacros = Declaration::flag("--load-macros")
            .help(&["Accepted: the project's macros and dbt_packages/ always load"])
            .offered(Capability::TemplateRendering),
        FailOnMissingPackages = Declaration::flag("--fail-on-missing-packages")
            .help(&["Fail if required dbt package macros are missing"])
            .offered(Capability::TemplateRendering),
        Var(text) = Declaration::text("--var", "KEY=VALUE", Missing::Says("--var requires KEY=VALUE"))
            .help_offered(
                Capability::TemplateRendering,
                &["Set Jinja variable (repeatable)"],
                &["Set a substitution variable (repeatable)"],
            ),
        VarFile(text) = Declaration::text(
            "--var-file",
            "<FILE>",
            Missing::Says("--var-file requires a file path"),
        )
        .help(&["Load variables from JSON/YAML (repeatable)"]),
        SnowsqlConfig(text) = Declaration::text(
            "--snowsql-config",
            "<FILE>",
            Missing::Says("--snowsql-config requires a file path"),
        )
        .help(&["Load SnowSQL &var values from a config [variables] section (repeatable)"]),
        VarEnv(text) = Declaration::text(
            "--var-env",
            "<NAME>",
            Missing::Says("--var-env requires an environment variable name"),
        )
        .help(&["Read a variable's value from the environment (explicit allowlist; repeatable)"]),
        VarSyntax(text) = Declaration::text(
            "--var-syntax",
            "<SYNTAX>",
            Missing::Says("--var-syntax requires a preset (dollar-brace, dollar-paren) or a marker shape such as '%%NAME%%'"),
        )
        .help(&["Recognize a deployment-variable syntax: dollar-brace (default), dollar-paren, or a marker shape such as '%%NAME%%' (repeatable)"]),
        Catalog(text) = Declaration::text(
            "--catalog",
            "<FILE>",
            Missing::Says("--catalog requires a file path"),
        )
        .once()
        .help(&["Catalog snapshot for metadata-aware analysis"]),
        Provider(text) = Declaration::one_of(
            "--provider",
            "<NAME>",
            &super::io::CATALOG_PROVIDERS,
            Missing::Composed(missing_provider),
        )
        .once()
        .help_composed(provider_help),
        DefaultSchema(text) = Declaration::text(
            "--default-schema",
            "<[DB.]SCHEMA>",
            Missing::Says("--default-schema requires SCHEMA or DATABASE.SCHEMA"),
        )
        .once()
        .help_offered(
            Capability::TemplateRendering,
            &[
                "Where a table named without a schema is looked for, until a USE or",
                "SET search_path in the script (default: .lexega.toml [session]",
                "default_schema, else the dbt profile's, else the dialect's: dbo, public, default)",
            ],
            &[
                "Where a table named without a schema is looked for, until a USE or",
                "SET search_path in the script (default: .lexega.toml [session]",
                "default_schema, else the dialect's: dbo, public, default)",
            ],
        ),
        Team(text) = Declaration::text("--team", "<NAME>", Missing::Says("--team requires a value"))
            .once()
            .help(&["Team name"])
            .offered(Capability::PolicyGate),
        JobType(text) = Declaration::text(
            "--job-type",
            "<TYPE>",
            Missing::Says("--job-type requires a value (e.g. ad_hoc|scheduled)"),
        )
        .once()
        .help(&["Job type (ad_hoc, scheduled)"])
        .offered(Capability::PolicyGate),
        ChangeId(text) = Declaration::text("--change-id", "<ID>", Missing::Says("--change-id requires a value"))
            .once()
            .help(&["CI build/change ID"]),
        Repo(text) = Declaration::text("--repo", "<NAME>", Missing::Says("--repo requires a value"))
            .once()
            .help(&["Repository name"]),
        Commit(text) = Declaration::text("--commit", "<SHA>", Missing::Says("--commit requires a value"))
            .once()
            .help(&["Commit SHA"]),
        RunId(text) = Declaration::text("--run-id", "<ID>", Missing::Says("--run-id requires a value"))
            .once()
            .help(&["CI run identifier"]),
        Quiet = Declaration::flag("--quiet")
            .short("-q")
            .help(&["Suppress progress output (for scripting)"]),
        Help = HELP,
    }
}

/// Whether a path names a scan (a glob or a directory) rather than a file.
fn scans(path: &str) -> bool {
    path.contains('*') || path.contains('?') || Path::new(path).is_dir()
}

/// Handle the `analyze` subcommand.
pub fn handle_risk_command(args: &[String], ext: &dyn Extension) {
    run(args, ext, Scope::Snapshot);
}

/// Parse the options that follow the command — or, for a change scope, the
/// commit range — and run the analysis.
pub(crate) fn run(args: &[String], ext: &dyn Extension, scope: Scope) {
    let program = args[0].as_str();
    let change = matches!(scope, Scope::Change(_));
    // Parse risk-specific arguments
    // The paths named: a change-scoped run's scope, or the files, directories
    // and globs a snapshot reads.
    let mut paths: Vec<String> = Vec::new();
    let mut pr_comment = false;
    let mut use_stdin = false;
    // A change-scoped run reports for a pull request by default.
    let mut output_format = if change { "markdown" } else { "text" };
    let mut report_artifact_format: Option<ReportArtifactFormat> = None;
    let mut decision_artifact_format = DecisionArtifactFormat::Json;
    // Quiet by default: only High and above, unless --min-severity lowers it.
    let mut min_severity: Option<lexega_core::analyzer::RiskLevel> =
        Some(lexega_core::analyzer::RiskLevel::High);
    // A review's change findings are shown at `--min-severity` unless this
    // sets their own level.
    let mut min_change_severity: Option<lexega_core::analyzer::RiskLevel> = None;
    let mut recursive = false;
    let mut exclude: Vec<String> = Vec::new();
    let mut cross_script = false;
    // A review's comparison reports the columns downstream of a removed one.
    let mut impact = false;

    // Policy gate
    let mut policy_path: Option<String> = None;
    let mut policy_env: Option<String> = None;
    let mut exceptions_path: Option<String> = None;
    let mut decision_out: Option<String> = None;
    let mut report_out: Option<String> = None;
    let mut policy_team: Option<String> = None;
    let mut policy_job_type: Option<String> = None;
    let mut policy_change_id: Option<String> = None;
    let mut policy_repo: Option<String> = None;
    let mut policy_commit: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut dbt_profile: Option<String> = None;
    let mut dbt_project_path: Option<String> = None;
    let mut load_macros = false;
    let mut fail_on_missing_packages = false;
    let mut custom_rules_path: Option<String> = None;
    let mut catalog_path: Option<String> = None;
    let mut default_schema_flag: Option<String> = None;
    let mut catalog_provider: Option<String> = None;
    let mut trace_mode = false;
    let mut verbose_mode = false;
    let mut detail_mode = change;
    let mut explain_findings = false;
    let mut explain_facts = false;
    let mut builtin_rules = true; // Default: run built-in rules
    let mut render_diagnostics = RenderDiagnosticsLevel::None; // none|summary|impacted|all
    let mut quiet_mode = false; // Suppress progress output
    let mut runtime_mode = false; // Runtime/agent mode: decision-only JSON to stdout
    let mut color_choice = super::color::ColorChoice::Auto; // text-output color

    // Jinja rendering options
    let mut jinja_vars: Vec<(String, String)> = Vec::new();
    let mut jinja_var_files: Vec<String> = Vec::new();
    let mut snowsql_configs: Vec<String> = Vec::new();

    // Deployment-variable substitution options
    let mut var_env_names: Vec<String> = Vec::new();
    let mut var_syntax_names: Vec<String> = Vec::new();

    // SQL dialect (defaults to Snowflake)
    let mut dialect_name: Option<String> = None;

    // Embedded SQL extraction from Python/notebook files
    let mut scan_embedded = false;

    // Strict-analysis mode: `--strict[=<mode>]`, else LEXEGA_STRICT.
    let mut strict_flag: Option<lexega_core::StrictMode> = None;

    // `review` reads its own options first, then those of `analyze`.
    let find = |arg: &str| {
        let own = if change {
            REVIEW_OPTIONS.find(arg)
        } else {
            None
        };
        own.or_else(|| ANALYZE_OPTIONS.find(arg))
    };
    // After the command, or after the commit range.
    let start = if change { 3 } else { 2 };
    let mut parser = Parser::new(args, start, Grammar::STRICT, find);
    while let Some(arg) = parser.next() {
        let arg = match arg {
            Ok(Arg::Positional(path)) => {
                paths.push(path.to_string());
                continue;
            }
            Ok(Arg::Option(arg)) => arg,
            Err(error) => refuse_command_line(program, ext, change, &error),
        };
        match arg {
            AnalyzeArg::Stdin => use_stdin = true,
            AnalyzeArg::Recursive => recursive = true,
            AnalyzeArg::Exclude(path) => exclude.push(path),
            AnalyzeArg::CrossScript => cross_script = true,
            AnalyzeArg::Impact => impact = true,
            AnalyzeArg::PrComment => pr_comment = true,
            AnalyzeArg::Format(value) => {
                output_format = OUTPUT_FORMATS.read(&value).unwrap_or_else(|| {
                    fail("--format must be text, json, yaml, sarif, gl-sast, markdown, or both")
                });
            }
            AnalyzeArg::Color(value) => {
                color_choice = super::color::ColorChoice::from_cli_arg(&value)
                    .unwrap_or_else(|| fail("--color must be auto, always, or never"));
            }
            AnalyzeArg::NoColor => color_choice = super::color::ColorChoice::Never,
            AnalyzeArg::ReportArtifactFormat(value) => {
                report_artifact_format = Some(
                    ReportArtifactFormat::from_cli_arg(&value).unwrap_or_else(|msg| fail(msg)),
                );
            }
            AnalyzeArg::DecisionArtifactFormat(value) => {
                decision_artifact_format =
                    DecisionArtifactFormat::from_cli_arg(&value).unwrap_or_else(|msg| fail(msg));
            }
            AnalyzeArg::MinSeverity(value) => {
                min_severity = Some(RISK_LEVELS.read(&value).unwrap_or_else(|| {
                    fail("--min-severity must be info, low, medium, high, or critical")
                }));
            }
            AnalyzeArg::MinChangeSeverity(value) => {
                min_change_severity = Some(RISK_LEVELS.read(&value).unwrap_or_else(|| {
                    fail("--min-change-severity must be info, low, medium, high, or critical")
                }));
            }
            AnalyzeArg::Policy(value) => policy_path = Some(value),
            AnalyzeArg::Env(value) => policy_env = Some(value),
            AnalyzeArg::Exceptions(value) => exceptions_path = Some(value),
            AnalyzeArg::DecisionOut(value) => {
                if let Err(e) = super::artifacts::check_output_target("--decision-out", &value) {
                    fail(e);
                }
                decision_out = Some(value);
            }
            AnalyzeArg::ReportOut(value) => {
                if let Err(e) = super::artifacts::check_report_target(&value) {
                    fail(e);
                }
                report_out = Some(value);
            }
            AnalyzeArg::Team(value) => policy_team = Some(value),
            AnalyzeArg::JobType(value) => policy_job_type = Some(value),
            AnalyzeArg::ChangeId(value) => policy_change_id = Some(value),
            AnalyzeArg::Repo(value) => policy_repo = Some(value),
            AnalyzeArg::Commit(value) => policy_commit = Some(value),
            AnalyzeArg::RunId(value) => run_id = Some(value),
            AnalyzeArg::DbtProfile(value) => dbt_profile = Some(value),
            AnalyzeArg::DbtProject(value) => dbt_project_path = Some(value),
            AnalyzeArg::LoadMacros => load_macros = true,
            AnalyzeArg::FailOnMissingPackages => fail_on_missing_packages = true,
            AnalyzeArg::Var(value) => match value.split_once('=') {
                Some((key, value)) => jinja_vars.push((key.to_string(), value.to_string())),
                None => fail("--var requires KEY=VALUE format"),
            },
            AnalyzeArg::VarFile(value) => jinja_var_files.push(value),
            AnalyzeArg::SnowsqlConfig(value) => snowsql_configs.push(value),
            AnalyzeArg::VarEnv(value) => var_env_names.push(value),
            AnalyzeArg::VarSyntax(value) => var_syntax_names.push(value),
            AnalyzeArg::CustomRules(value) => custom_rules_path = Some(value),
            AnalyzeArg::Catalog(value) => catalog_path = Some(value),
            AnalyzeArg::DefaultSchema(value) => default_schema_flag = Some(value),
            AnalyzeArg::Provider(value) => catalog_provider = Some(value),
            // Every evaluated rule, untruncated.
            AnalyzeArg::Trace => trace_mode = true,
            // The rule-evaluation trace of each statement, after the report;
            // it needs the trace.
            AnalyzeArg::Verbose => {
                verbose_mode = true;
                trace_mode = true;
            }
            AnalyzeArg::Detail => detail_mode = true,
            AnalyzeArg::RuleSyntax => {
                print_rule_syntax(program, ext);
                process::exit(0);
            }
            // The rules matched by statement, read from the trace.
            AnalyzeArg::ExplainFindings => {
                explain_findings = true;
                trace_mode = true;
            }
            // The facts of each statement, read from the trace.
            AnalyzeArg::ExplainFacts => {
                explain_facts = true;
                trace_mode = true;
            }
            AnalyzeArg::NoBuiltin => builtin_rules = false,
            AnalyzeArg::RenderDiagnostics(value) => {
                render_diagnostics =
                    RenderDiagnosticsLevel::from_cli_arg(&value).unwrap_or_else(|msg| fail(msg));
            }
            AnalyzeArg::BuiltinRules(value) => {
                builtin_rules = BOOLEANS
                    .read(&value)
                    .unwrap_or_else(|| fail("--builtin-rules must be 'true' or 'false'"));
            }
            AnalyzeArg::Quiet => quiet_mode = true,
            AnalyzeArg::Mode(value) => {
                runtime_mode = MODES
                    .read(&value)
                    .unwrap_or_else(|| fail("--mode must be 'ci' or 'runtime'"));
            }
            AnalyzeArg::Dialect(value) => dialect_name = Some(value),
            AnalyzeArg::ScanEmbedded => scan_embedded = true,
            // The value is taken only when it names a mode, so `--strict
            // query.sql` runs strict on the file.
            AnalyzeArg::Strict(mode) => {
                // A word after a bare `--strict` that is neither a mode nor
                // a path a run reads is a mode misspelled.
                if let Some(next) = parser.peek().filter(|next| {
                    mode.is_none()
                        && !change
                        && !next.starts_with('-')
                        && !next.contains(['*', '?'])
                        && !Path::new(next).exists()
                }) {
                    fail(format!(
                        "'{}' after --strict is not a strict mode (off|strict|pedantic) and no such file exists",
                        next
                    ));
                }
                strict_flag = Some(mode.unwrap_or(STRICT_ALONE));
            }
            AnalyzeArg::Help => {
                print_usage(program, ext, change);
                process::exit(0);
            }
        }
    }
    paths.extend(parser.rest().iter().cloned());

    if use_stdin && !paths.is_empty() {
        eprintln!(
            "Error: --stdin reads standard input and takes no path (given: {})",
            paths.join(", ")
        );
        process::exit(1);
    }

    // An explanation prints one part of the trace; a report written to a file
    // beside it holds the whole.
    let trace_keeps = match (report_out.is_some(), explain_facts, explain_findings) {
        (true, true | false, true | false) | (false, false, false) => {
            analyzer::TraceKeeps::Everything
        }
        (false, true, true | false) => analyzer::TraceKeeps::Facts,
        (false, false, true) => analyzer::TraceKeeps::MatchedRules,
    };

    let one_file_flags = [
        ("--explain-findings", explain_findings),
        ("--explain-facts", explain_facts),
        ("--verbose", verbose_mode),
    ];

    let strict_mode = super::io::strict_mode_or_exit(strict_flag);

    // The `--report-out` artifact's format: one rule for a file and a batch.
    // A target that names no format is SARIF under `--format sarif`, JSON
    // otherwise.
    let default_report_format = if output_format == "sarif" {
        ReportArtifactFormat::Sarif
    } else {
        ReportArtifactFormat::Json
    };
    let report_artifact_format = match report_out.as_deref() {
        Some(target) => {
            resolve_report_format(target, report_artifact_format, default_report_format)
                .unwrap_or_else(|e| {
                    eprintln!("Error: {}", e);
                    process::exit(1);
                })
        }
        None => report_artifact_format.unwrap_or(ReportArtifactFormat::Json),
    };

    // Everything parsed so far is plain analysis unless an option reaches a
    // capability the build has to grant.
    let mut needs = governance_capabilities(
        policy_path.as_deref(),
        exceptions_path.as_deref(),
        decision_out.as_deref(),
    );
    if cross_script {
        needs.push(Capability::CrossScript);
    }
    if impact {
        needs.push(Capability::Impact);
    }
    if runtime_mode {
        needs.push(Capability::RuntimeMode);
    }
    if dbt_profile.is_some()
        || dbt_project_path.is_some()
        || load_macros
        || fail_on_missing_packages
    {
        needs.push(Capability::TemplateRendering);
    }
    ext.authorize(program, &needs);

    // A decision record is a policy's decision.
    if decision_out.is_some() && policy_path.is_none() {
        eprintln!("Error: --decision-out requires --policy");
        print_usage(program, ext, change);
        process::exit(1);
    }
    // Runtime mode prints one decision and nothing else: on standard
    // output unless --decision-out names a file.
    if runtime_mode && policy_path.is_none() {
        eprintln!("Error: --mode runtime requires --policy");
        process::exit(1);
    }
    if runtime_mode && decision_out.is_none() {
        decision_out = Some("-".to_string());
    }

    // CI strict mode: a missing policy is a hard error so the gate can't be
    // silently bypassed.
    super::ci_env::enforce_policy_required_in_ci(
        policy_path.is_some(),
        ext.offers(Capability::PolicyGate),
        &format!(
            "{} analyze <FILE|DIR> --policy policy.json --env <env> --decision-out <path>",
            program
        ),
    );

    // The files that govern the run, each read once: under a commit range,
    // as its base has them.
    let range = match &scope {
        Scope::Change(range) => Some(range),
        Scope::Snapshot => None,
    };
    let super::io::GoverningFiles {
        policy,
        exceptions,
        custom_rules: rules_file,
        changes: governing_changes,
    } = super::io::read_governing_files_or_exit(
        policy_path.as_deref(),
        exceptions_path.as_deref(),
        custom_rules_path.as_deref(),
        range,
    );

    // Load custom rules if provided (MUST be before batch check)
    let user_rules = rules_file
        .as_ref()
        .map(|rules| match parse_custom_rules(rules) {
            Ok(rules) => rules,
            Err(e) => {
                eprintln!("Error loading custom rules from '{}': {}", rules.uri, e);
                process::exit(1);
            }
        });

    // Build the v1 corpus: built-ins (unless --no-builtin) layered
    // with customer rules; customer full-rule entries override built-in
    // entries with the same `id` (last-write-wins), and customer
    // partial-override entries inherit `triggers`/`emission`/`per_statement`
    // from the matching built-in and replace only the fields they set.
    // With neither, the corpus is empty and no rule runs.
    if !builtin_rules && user_rules.is_none() && !quiet_mode {
        eprintln!("Note: built-in rules are off and no --custom-rules is given: no rule runs.");
    }
    let custom_rules: Option<Vec<lexega_core::rules::Rule>> =
        match super::io::rule_corpus(custom_rules_path.as_deref().zip(user_rules), builtin_rules) {
            Ok(merged) => Some(merged),
            Err(e) => {
                eprintln!("Error merging custom rules with built-in corpus: {}", e);
                process::exit(1);
            }
        };

    // Resolve deployment-variable substitution once: .lexega.toml
    // [template.substitution] presets plus --var-syntax; --var-env names.
    let (substitution, env_allowlist) =
        match super::io::resolve_substitution(&var_syntax_names, &var_env_names) {
            Ok(resolved) => resolved,
            Err(e) => {
                eprintln!("Error: {}", e);
                process::exit(1);
            }
        };

    // Where a table named without a database or schema is looked for:
    // --default-schema, else .lexega.toml [session] default_schema.
    let default_schema = match super::io::resolve_default_schema(default_schema_flag.as_deref()) {
        Ok(resolved) => resolved,
        Err(e) => {
            eprintln!("Error: {}", e);
            process::exit(1);
        }
    };

    // Resolve artifact identity once. Stamped on reports/decisions so
    // dashboards can group by repository, run, and change.
    let meta =
        super::ci_env::resolve_run_metadata(run_id, policy_repo, policy_change_id, policy_commit);
    let run_id = meta.run_id;
    let policy_repo = meta.repo;
    let policy_change_id = meta.change_id;
    let policy_commit = meta.commit;
    // Batch analyze (and runtime per-statement evaluation below) always
    // measures checked-out state, never a commit range.
    let snapshot_identity = super::ci_env::RunIdentity {
        scope: lexega_core::analyzer::RunScope::Snapshot {
            commit: policy_commit.clone(),
        },
        repo: policy_repo.clone(),
        run_id: run_id.clone(),
    };

    // Names each file of the run by the path it is reported by.
    let names = super::io::ReportedPaths::new();
    let left_out = super::io::LeftOut::of(&exclude, &names).unwrap_or_else(|e| fail(&e));
    // The files named outright, which a batch must read, by the path the
    // batch reports each file under.
    let named_files: Vec<String> = if change {
        Vec::new()
    } else {
        paths
            .iter()
            .filter(|path| !scans(path))
            .map(|path| names.name(&super::io::absolute(Path::new(path))))
            .collect()
    };

    // The run's one reading of the dbt projects it finds on disk.
    let projects = lexega_core::template::ProjectsOnDisk::default();

    // Batch options, shared by the directory, embedded-file and
    // change-scoped paths below.
    let config = BatchProcessingConfig {
        output_format,
        report_artifact_format,
        decision_artifact_format,
        quiet_mode,
        runtime_mode,
        policy: policy.as_ref(),
        policy_env: policy_env.as_deref(),
        exceptions: exceptions.as_ref(),
        decision_out: decision_out.as_deref(),
        report_out: report_out.as_deref(),
        policy_team: policy_team.as_deref(),
        policy_job_type: policy_job_type.as_deref(),
        policy_change_id: policy_change_id.as_deref(),
        policy_repo: policy_repo.as_deref(),
        policy_commit: policy_commit.as_deref(),
        run_identity: snapshot_identity.clone(),
        catalog_path: catalog_path.as_deref(),
        catalog_provider: catalog_provider.as_deref(),
        default_schema: default_schema.as_ref(),
        custom_rules,
        load_macros,
        dbt_project_path: dbt_project_path.as_deref(),
        dbt_profile: dbt_profile.as_deref(),
        fail_on_missing_packages,
        jinja_vars: &jinja_vars,
        jinja_var_files: &jinja_var_files,
        snowsql_configs: &snowsql_configs,
        env_allowlist: &env_allowlist,
        substitution: &substitution,
        min_severity,
        min_change_severity,
        detail_mode,
        dialect: dialect_name.as_deref(),
        trace_mode,
        trace_keeps,
        verbose_mode,
        render_diagnostics,
        strict: strict_mode,
        cross_script,
        capture_markdown: false,
        named_files: &named_files,
        left_out: &left_out,
        projects: &projects,
    };

    // Change scope: the SQL files the commit range touches, read at its head.
    if let Scope::Change(commits) = &scope {
        let (base, head) = (&commits.base, &commits.head);
        if runtime_mode {
            refuse_runtime_batch();
        }
        refuse_diagnostics_in_batch(&one_file_flags);
        require_batch_policy_outputs(
            policy_path.as_deref(),
            decision_out.as_deref(),
            policy_env.as_deref(),
        );
        // A path that matches nothing at either commit is a mistake, as a
        // file `analyze` cannot find is.
        if let Err(e) = commits.check_paths(&paths) {
            eprintln!("Error: {}", e);
            process::exit(1);
        }
        // Which files are SQL: by name, by the range's `.lexega.toml`, and
        // each file a path argument names.
        let sql_names = super::io::SqlNames::of_range(base, head, &paths).unwrap_or_else(|e| {
            eprintln!("Error: {}", e);
            process::exit(1);
        });
        // No path is the whole repository, from any folder in it.
        let persists =
            |commit: &str, root: &Path, resources: &[_]| ext.persists_docs(commit, root, resources);
        let changed = match super::git::get_changed_files(base, head, &paths, &sql_names, &persists)
        {
            Ok(changed) => changed,
            Err(e) => {
                eprintln!("Error getting changed files: {}", e);
                process::exit(1);
            }
        };
        // `--scan-embedded` reads the Python and notebook files the range
        // changes, at its head, and the magic cells of a `.sql` notebook it
        // changes.
        let embedded_paths: Vec<BatchFile> = if scan_embedded {
            changed
                .embedded
                .iter()
                .chain(&changed.sql.files)
                .map(BatchFile::in_change)
                .collect()
        } else {
            Vec::new()
        };
        // A range that changes no SQL file under the paths is still handed
        // to the session, whose analysis across the batch may add one; the
        // batch says "No SQL files changed" where nothing is left.
        let (embedded_fragments, mut scope_entries) =
            extract_sql_from_paths(&embedded_paths, Some(head.as_str()), quiet_mode);
        // Every other path the range changes: the Python and notebook files
        // a run without `--scan-embedded` does not read are not SQL.
        scope_entries.extend(changed.others);
        if !scan_embedded {
            scope_entries.extend(
                changed
                    .embedded
                    .iter()
                    .map(|path| CoverageEntry::new(path.clone(), Coverage::NotSql)),
            );
        }
        let moved_from = changed.moved_from;
        let changed = changed.sql;
        let config = BatchProcessingConfig {
            run_identity: super::ci_env::RunIdentity {
                scope: lexega_core::analyzer::RunScope::Change {
                    base: Some(base.clone()),
                    head: Some(head.clone()),
                    change_id: policy_change_id.clone(),
                    governing_changes: governing_changes.clone(),
                },
                repo: policy_repo.clone(),
                run_id: run_id.clone(),
            },
            capture_markdown: pr_comment,
            ..config
        };
        let files = changed
            .files
            .into_iter()
            .map(BatchFile::in_change)
            .collect();
        let range = ChangeRange {
            base,
            head,
            renamed_from: &changed.renamed_from,
            paths: &paths,
            impact,
            sql_names: &sql_names,
        };
        let outcome = handle_risk_batch(
            files,
            embedded_fragments,
            changed.skipped,
            scope_entries,
            &config,
            Some(ReviewScope {
                range,
                paths: &paths,
                moved_from: &moved_from,
            }),
            ext,
        );
        if pr_comment {
            if let Some(markdown) = &outcome.markdown {
                post_review_comment(markdown, output_format == "markdown");
            }
        }
        finish(outcome);
        return;
    }

    // Batch mode: several paths, or a directory or glob. Every path named is
    // read, and the run is one batch over all of them. So is a file named
    // that is left out, a batch of none.
    let in_batch = |path: &String| scans(path) || left_out.holds(&names.name(Path::new(path)));
    if paths.len() > 1 || paths.first().is_some_and(in_batch) {
        if runtime_mode {
            refuse_runtime_batch();
        }
        refuse_diagnostics_in_batch(&one_file_flags);
        require_batch_policy_outputs(
            policy_path.as_deref(),
            decision_out.as_deref(),
            policy_env.as_deref(),
        );
        let mut found = FoundFiles::default();
        let mut embedded = FoundFiles::default();
        // A file named that does not exist is unread like any other.
        let mut missing: Vec<CoverageEntry> = Vec::new();
        // Each path read, and whether SQL files are looked for under it.
        let mut read: Vec<(&str, bool)> = Vec::new();
        for path in &paths {
            if !scans(path) && !Path::new(path).is_file() {
                missing.push(super::coverage::unread_entry(
                    names.name(Path::new(path)),
                    Unread::NotFound,
                ));
                continue;
            }
            // A directory named outright that cannot be read is an error,
            // as a named file is; one found under it is listed as skipped.
            if Path::new(path).is_dir() {
                if let Err(e) = fs::read_dir(path) {
                    eprintln!("Error reading directory '{}': {}", path, e);
                    process::exit(1);
                }
            }
            // A file named outright is read as what its extension says: a
            // Python or notebook file's SQL is extracted, with or without
            // `--scan-embedded`, which reaches such files under a directory.
            let named_embedded = !scans(path) && super::io::has_embedded_extension(Path::new(path));
            read.push((path, !named_embedded));
        }
        // Every path is walked before a file of any is sorted as a macro.
        let sql_paths: Vec<&str> = read
            .iter()
            .filter(|(_, sql)| *sql)
            .map(|(path, _)| *path)
            .collect();
        let sql_names = super::io::SqlNames::of_working_tree().unwrap_or_else(|e| {
            eprintln!("Error: {}", e);
            process::exit(1);
        });
        let mut sql_found =
            collect_sql_files_named(&sql_paths, recursive, &projects, &sql_names).into_iter();
        for (path, reads_sql) in read {
            let sql = if reads_sql {
                sql_found.next().unwrap_or_default()
            } else {
                FoundFiles::default()
            };
            let more = if scan_embedded || !reads_sql {
                collect_embedded_files(path, recursive)
            } else {
                FoundFiles::default()
            };
            // Each path must match something of its own.
            if scans(path) && sql.is_empty() && more.is_empty() {
                if scan_embedded {
                    eprintln!("No SQL or Python/notebook files found in '{}'", path);
                } else {
                    eprintln!("No SQL files found in '{}'", path);
                }
                process::exit(1);
            }
            found.files.extend(sql.files);
            found.skipped.extend(sql.skipped);
            embedded.files.extend(more.files);
            embedded.skipped.extend(more.skipped);
        }
        // A file reached twice (named and under a directory) is read once.
        // The batch then names each file by the path it reports it under.
        found.files.sort();
        found.files.dedup();
        embedded.files.sort();
        embedded.files.dedup();
        let files = working_tree_files(&found.files, &names);
        let mut embedded_files = working_tree_files(&embedded.files, &names);
        // A `.sql` notebook's magic cells are read beside its SQL.
        if scan_embedded {
            embedded_files.extend(files.iter().cloned());
        }
        {
            let (embedded_fragments, mut unread_embedded) =
                extract_sql_from_paths(&embedded_files, None, quiet_mode);
            unread_embedded.extend(missing);
            let mut skipped = found.skipped;
            skipped.extend(embedded.skipped);
            for unread in &mut skipped {
                unread.path = PathBuf::from(names.name(&unread.path));
            }
            finish(handle_risk_batch(
                files,
                embedded_fragments,
                skipped,
                unread_embedded,
                &config,
                None,
                ext,
            ));
            return;
        }
    }

    // The one file, where it is read from, and the path its report names
    // it by.
    let input_path: Option<PathBuf> = if change {
        None
    } else {
        paths.first().map(PathBuf::from)
    };
    let input_file: Option<String> = input_path.as_deref().map(|path| names.name(path));
    // A Python or notebook file named outright, read for the SQL it embeds;
    // a `.sql` notebook, for its magic cells beside its SQL, where they hold
    // any.
    let patterns = lexega_core::extract::SqlCallPattern::spark_defaults();
    let embedded_input =
        input_file
            .as_deref()
            .zip(input_path.as_deref())
            .and_then(|(path, read_from)| {
                // A Python or notebook file named outright is read as what its
                // extension says, with or without `--scan-embedded`; a `.sql`
                // notebook's cells only with it.
                if lexega_core::extract::extractor_for_file(read_from).is_some() {
                    return Some((path, read_from, None));
                }
                if !scan_embedded {
                    return None;
                }
                let source = super::io::read_sql_file(read_from).ok()?.text;
                let found = lexega_core::extract::extract_sql_from_file(
                    Path::new(path),
                    &source,
                    &patterns,
                )?
                .ok()?;
                (!found.is_empty()).then_some((path, read_from, Some(found)))
            });
    if let Some((path, file_path, sql_notebook)) = embedded_input {
        // Each fragment is decided apart, as a batch's files are.
        if runtime_mode {
            refuse_runtime_batch();
        }
        refuse_diagnostics_in_batch(&one_file_flags);
        if policy_path.is_some() && decision_out.as_deref().is_some_and(is_artifact_file_path) {
            eprintln!(
                "Error: --decision-out must be a directory for a Python or notebook file: each SQL fragment it holds gets a decision record of its own"
            );
            process::exit(1);
        }
        require_batch_policy_outputs(
            policy_path.as_deref(),
            decision_out.as_deref(),
            policy_env.as_deref(),
        );
        // A `.sql` notebook is analyzed as SQL, beside its magic cells.
        let (files, found) = match sql_notebook {
            Some(found) => (
                working_tree_files(&[file_path.to_path_buf()], &names),
                found,
            ),
            None => {
                let source = super::io::read_sql_file(file_path)
                    .unwrap_or_else(|e| {
                        eprintln!("Error reading file '{}': {}", path, e);
                        process::exit(1);
                    })
                    .text;
                let found = match lexega_core::extract::extract_sql_from_file(
                    Path::new(path),
                    &source,
                    &patterns,
                ) {
                    Some(Ok(found)) if !found.is_empty() => found,
                    Some(Err(e)) => {
                        eprintln!("Error reading file '{}': {}", path, e);
                        process::exit(1);
                    }
                    Some(Ok(_)) | None => {
                        eprintln!("No embedded SQL found in '{}'", path);
                        process::exit(0);
                    }
                };
                (Vec::new(), found)
            }
        };

        eprintln!(
            "Extracted {} SQL fragment(s) from {}",
            found.fragments.len(),
            path
        );

        // Process as batch with extracted fragments
        finish(handle_risk_batch(
            files,
            found.fragments,
            Vec::new(),
            unread_places(&found.unread),
            &config,
            None,
            ext,
        ));
        return;
    }

    // The explanations print the formats they have.
    for (flag, given, formats) in [
        (
            "--explain-findings",
            explain_findings,
            &["text", "json", "yaml"][..],
        ),
        (
            "--explain-facts",
            explain_facts,
            &["text", "json", "yaml"][..],
        ),
    ] {
        if given && !formats.contains(&output_format) {
            eprintln!(
                "Error: {} prints {}: --format {} is none of them",
                flag,
                formats.join(", "),
                output_format
            );
            process::exit(1);
        }
    }

    // Single file mode
    // Auto-detect stdin: if no file provided and stdin is piped (not a TTY), read from stdin
    let use_stdin = use_stdin || (input_file.is_none() && !io::stdin().is_terminal());

    let source = if use_stdin {
        let mut bytes = Vec::new();
        io::stdin().read_to_end(&mut bytes).unwrap_or_else(|e| {
            eprintln!("Error reading from stdin: {}", e);
            process::exit(1);
        });
        lexega_core::extract::decode_source(&bytes).unwrap_or_else(|e| {
            eprintln!("Error reading from stdin: {}", e);
            process::exit(1);
        })
    } else if let (Some(file_path), Some(read_from)) = (&input_file, input_path.as_deref()) {
        super::io::read_sql_file(read_from).unwrap_or_else(|e| {
            eprintln!("Error reading file '{}': {}", file_path, e);
            process::exit(1);
        })
    } else {
        eprintln!("Error: No input provided. Provide a filename or pipe input.");
        print_usage(program, ext, change);
        process::exit(1);
    };
    // Text that is not the source's bytes as written (a mark removed, UTF-16
    // decoded).
    let rewritten = source.encoding != lexega_core::extract::SourceEncoding::Utf8;
    let input = source.text;

    // Policy gate requires env + decision-out when enabled
    let policy_enabled = policy_path.is_some();
    if policy_enabled {
        if policy_env.is_none() {
            eprintln!("Error: --env is required when using --policy");
            process::exit(1);
        }
        if decision_out.is_none() {
            eprintln!("Error: --decision-out is required when using --policy");
            process::exit(1);
        }
    }

    // Strip BOM
    let input = strip_bom(&input);

    // Open the session that renders and analyzes this run's sources.
    let mut session = ext
        .open_session(SessionOptions {
            jinja_vars: &jinja_vars,
            jinja_var_files: &jinja_var_files,
            snowsql_configs: &snowsql_configs,
            env_allowlist: &env_allowlist,
            substitution: &substitution,
            dbt_profile: dbt_profile.as_deref(),
            dbt_project_path: dbt_project_path.as_deref(),
            load_macros,
            fail_on_missing_packages,
            custom_rules: config.custom_rules.clone(),
            trace_mode,
            trace_keeps,
            verbose_mode,
            catalog_path: catalog_path.as_deref(),
            catalog_provider: catalog_provider.as_deref(),
            default_schema: default_schema.as_ref(),
            dialect_name: dialect_name.as_deref(),
            output_format,
            quiet: quiet_mode,
            projects: &projects,
            change: false,
        })
        .unwrap_or_else(|e| {
            eprintln!("{}", e);
            process::exit(1);
        });

    // Set dialect if specified
    if let Some(ref name) = dialect_name {
        match resolve_dialect(name) {
            Some(d) => session.set_dialect(Some(d)),
            None => {
                eprintln!(
                    "Error: Unknown dialect '{}'. Valid options: {}",
                    name,
                    super::io::dialect_options()
                );
                process::exit(1);
            }
        }
    }

    // Render the source if it is a template
    let source_path = if use_stdin {
        None
    } else {
        input_path.as_deref()
    };
    // A file is planned as a batch of one, so the session analyzes it with
    // what it knows across files (the model graph of the dbt project it is
    // in); text read from no file is rendered and analyzed on its own.
    let planned = match (source_path, input_file.as_deref()) {
        (Some(path), Some(name)) => {
            let file = BatchFile {
                path: path.to_path_buf(),
                name: name.to_string(),
            };
            let plan = BatchPlan {
                cross_script: false,
                quiet: quiet_mode,
                change: None,
            };
            let planned = session.plan_batch(std::slice::from_ref(&file), &plan);
            // A lone file follows no other file of its batch: a deferral
            // analyzes it again.
            Some(planned.map(|_| loop {
                match session.analyze_planned(0, &file, input, rewritten) {
                    Ok(PlannedAnalysis::Deferred) => {}
                    Ok(PlannedAnalysis::Analyzed(render, report)) => break Ok((render, report)),
                    Err(failure) => break Err(failure),
                }
            }))
        }
        (Some(_), None) | (None, Some(_)) | (None, None) => None,
    };
    let analyzed = match planned {
        Some(Ok(Ok((render, report)))) => Ok((render, Ok(report))),
        Some(Ok(Err(FileFailure::Render(e)))) => Err(e),
        Some(Ok(Err(FileFailure::Analysis(e)))) => {
            eprintln!("Error analyzing SQL: {}", e);
            process::exit(1);
        }
        Some(Err(e)) => {
            eprintln!("{}", e);
            process::exit(1);
        }
        None => session.render_file(source_path, input).map(|render| {
            let report = session.analyze(&render, input_file.as_deref());
            (render, report)
        }),
    };
    let (render, report) = match analyzed {
        Ok(done) => done,
        Err(e) => {
            if fail_on_missing_packages {
                eprintln!("Error: {}", e);
                process::exit(1);
            }
            // Graceful degradation: fall back to template analysis
            eprintln!("⚠️  {}", e);
            eprintln!("⚠️  Falling back to template analysis (results may be limited)");
            eprintln!(
                "Hint: Template uses runtime-only functions (run_query, adapter.*, exceptions.*)"
            );
            eprintln!("      Risk analysis will work on template structure, not rendered SQL");
            let render = RenderArtifacts::not_rendered(input.to_string(), e);
            let report = session.analyze(&render, input_file.as_deref());
            (render, report)
        }
    };

    // Run risk analysis
    let mut report = match report {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error analyzing SQL: {}", e);
            process::exit(1);
        }
    };

    // Stamp what this run measured before any artifact or decision is
    // derived from the report (decisions inherit the report's identity).
    let identity = if runtime_mode {
        super::ci_env::RunIdentity {
            scope: lexega_core::analyzer::RunScope::Runtime,
            ..snapshot_identity
        }
    } else {
        snapshot_identity
    };
    identity.apply(&mut report);

    // The source's coverage: what its analysis left unchecked, a source
    // whose template did not render analyzed as written among it. Its report
    // lists it, and the strict mode decides on it: a refusal fails the run,
    // whose report stands and is decided, and which exits 1 once it is out.
    let mut ledger = CoverageLedger::default();
    ledger.record(super::coverage::read_entry(
        input_file.as_deref().unwrap_or("<stdin>"),
        &report,
        render.render_error.as_deref(),
        None,
        None,
    ));
    record_project_readings(&mut ledger, session.as_ref());
    let strict_refusals = ledger.strict_refusals(strict_mode);
    super::coverage::print_strict_refusals(&strict_refusals);
    report.record_coverage(ledger.entries().iter().chain(ledger.project_files()));
    let mut strict_exit = if strict_refusals.is_empty() { 0 } else { 1 };

    // Set source file path for the report (use absolute path for easy navigation)
    if let (Some(file_path), Some(read_from)) = (&input_file, input_path.as_deref()) {
        report.source_file_path = dunce::canonicalize(read_from)
            .map(|p| p.display().to_string())
            .ok()
            .or_else(|| Some(file_path.clone()));
    }

    // The policy decides on every finding and context entry, and what it
    // did at each place is kept with the place; --min-severity then filters
    // what the run shows and counts.

    // --report-out holds what the run shows, with a policy or without, and
    // this driver writes it; the gate writes the risk report a decision
    // names beside the decision.
    let sarif_report_out =
        report_out.is_some() && report_artifact_format == ReportArtifactFormat::Sarif;

    // The policy decides before the run prints, so an explained run is
    // decided too.
    let mut policy_blocked = false;
    if let Some(policy) = policy.as_ref() {
        let gate = ext
            .policy_gate(&PolicySetup {
                policy,
                exceptions: exceptions.as_ref(),
                rules: config.custom_rules.as_deref().unwrap_or_default(),
                env: policy_env.as_deref(),
                team: policy_team.as_deref(),
                job_type: policy_job_type.as_deref(),
                change_id: policy_change_id.as_deref(),
                repo: policy_repo.as_deref(),
                commit: policy_commit.as_deref(),
                decision_out: decision_out.as_deref(),
                decision_artifact_format,
                report_out: report_out.as_deref(),
                output_format,
                quiet: quiet_mode,
                runtime_mode,
                batch: false,
            })
            .unwrap_or_else(|e| {
                eprintln!("Error: {}", e);
                process::exit(1);
            });
        let scope_path = if use_stdin {
            None
        } else {
            input_file.as_deref()
        };
        // A decision that refuses SQL it could not check is a failure to
        // analyze, not a policy block: the run exits 1.
        let outcome = gate.decide(&SourceCase {
            sql: &render.sql,
            report: &report,
            scope_path,
            strict: strict_mode,
            unrendered: render.render_error.as_deref(),
            strict_refused: strict_refusals.len(),
        });
        report.set_place_actions(
            outcome
                .places
                .iter()
                .map(|(entry, at, action)| (*entry, *at, action)),
        );
        let verdict = outcome.verdict;
        policy_blocked = match verdict {
            PolicyVerdict::Blocked => true,
            PolicyVerdict::Unanalyzed => {
                strict_exit = 1;
                false
            }
            PolicyVerdict::Allowed => false,
        };
    }
    // A finding the policy blocks is shown whatever its level.
    if let Some(threshold) = min_severity {
        report.retain(|finding| finding.risk_level() >= threshold || finding.policy_blocks());
    }

    // How this run's depth is reported, when it ran at reduced depth.
    let depth_note = report
        .summary
        .analysis_depth
        .as_ref()
        .map(|depth| ext.depth_note(depth));
    // What the run left undone that its findings do not show.
    let mut run_notes = run_notes(
        ext,
        session.as_ref(),
        usize::from(
            report.summary.render_completeness == analyzer::RenderCompleteness::NotRendered,
        ),
        0,
        false,
    );
    let unread_sqlcmd = unread_sqlcmd_lines(None, &report);
    run_notes.extend(unread_sqlcmd_note(&unread_sqlcmd));
    run_notes.extend(super::coverage::run_note(
        &ledger,
        super::coverage::RunPaths::Found,
        ext,
    ));

    // A blocked run exits 2, a strict failure 1.
    let exit_code = if policy_blocked { 2 } else { strict_exit };

    // Write --report-out; an explained run writes it too.
    if report_out.is_some() {
        let git_root = super::git::get_git_repo_root()
            .and_then(|p| p.to_str().map(String::from))
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .and_then(|p| p.to_str().map(String::from))
            });
        let name =
            if output_format == "sarif" && report_artifact_format == ReportArtifactFormat::Sarif {
                "analysis_report"
            } else {
                "risk_report"
            };
        if let Some(path) = write_optional_report_artifact(
            report_artifact_format,
            &report,
            &report,
            report_out.as_deref(),
            name,
            &ToolRun {
                run_notes: &run_notes,
                ..tool_run(ext, git_root.as_deref(), depth_note.as_deref())
            },
        ) {
            eprintln!("Risk report written to: {}", path);
        }
    }

    // Handle --explain-facts mode: show structured facts extracted from policies
    if explain_facts {
        print_fact_explanation(&report, &render.sql, output_format);
        process::exit(exit_code);
    }

    // Handle --explain-findings mode: show only extracted findings by statement
    if explain_findings {
        print_finding_explanation(&report, &render.sql, output_format);
        process::exit(exit_code);
    }

    // Output report (stdout) - suppress in runtime mode
    if !runtime_mode && (output_format == "json" || output_format == "both") {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{}", json),
            Err(e) => {
                eprintln!("Error serializing report to JSON: {}", e);
                process::exit(1);
            }
        }
    }

    if !runtime_mode && output_format == "yaml" {
        match super::io::yaml_text(&report) {
            Ok(yaml) => print!("{}", yaml),
            Err(e) => {
                eprintln!("Error serializing report to YAML: {}", e);
                process::exit(1);
            }
        }
    }

    // A SARIF report is on standard output unless `--report-out` delivers it.
    if !runtime_mode && output_format == "sarif" && !sarif_report_out {
        // Use git repo root for SARIF base path since file paths may be relative to repo root
        let git_root = super::git::get_git_repo_root()
            .and_then(|p| p.to_str().map(String::from))
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .and_then(|p| p.to_str().map(String::from))
            });
        let run = ToolRun {
            run_notes: &run_notes,
            ..tool_run(ext, git_root.as_deref(), depth_note.as_deref())
        };
        match serde_json::to_string_pretty(&analyzer::to_sarif(&report, &run)) {
            Ok(json) => println!("{}", json),
            Err(e) => {
                eprintln!("Error serializing SARIF report: {}", e);
                process::exit(1);
            }
        }
    }

    // GitLab SAST report always goes to stdout — redirect to
    // gl-sast-report.json in CI and declare it as an artifacts.reports.sast
    // path. (--report-out continues to write its own artifact formats.)
    if !runtime_mode && output_format == "gl-sast" {
        let gl_report = analyzer::to_gl_sast(
            &report,
            &ToolRun {
                run_notes: &run_notes,
                ..tool_run(ext, None, depth_note.as_deref())
            },
        );
        match serde_json::to_string_pretty(&gl_report) {
            Ok(json) => println!("{}", json),
            Err(e) => {
                eprintln!("Error serializing GitLab SAST report: {}", e);
                process::exit(1);
            }
        }
    }

    if !runtime_mode && output_format == "markdown" {
        let display_path = if use_stdin {
            "stdin".to_string()
        } else {
            input_file.clone().unwrap_or_else(|| "input".to_string())
        };
        print_analyze_markdown(
            &report,
            &display_path,
            &render.placeholders,
            depth_note.as_deref(),
            &run_notes,
        );
    }

    if !runtime_mode && (output_format == "text" || output_format == "both") {
        if output_format == "both" {
            println!("\n---\n");
        }

        let palette = super::color::Palette::resolve(color_choice);

        // Print text summary
        // A run at reduced depth is not titled for the analysis it lacks.
        println!(
            "{}",
            palette.bold(if depth_note.is_some() {
                "Analysis Report"
            } else {
                "Semantic Analysis Report"
            })
        );
        println!("========================");

        // Confidence first - this is the most important indicator for trust
        let confidence_display = match (
            &report.summary.render_completeness,
            &report.summary.analysis_confidence,
        ) {
            (analyzer::RenderCompleteness::NotRendered, _) => {
                "LOW (template could not be rendered; analysis ran on template text)".to_string()
            }
            (analyzer::RenderCompleteness::Full, analyzer::ConfidenceLevel::High) => {
                "HIGH (full render, no placeholders)".to_string()
            }
            (analyzer::RenderCompleteness::Partial, analyzer::ConfidenceLevel::High) => {
                // Partial but high confidence means low-impact only
                if let Some(ref ph) = report.summary.placeholders {
                    if ph.high_impact == 0 {
                        format!(
                            "HIGH (partial render, {} low-impact placeholders only)",
                            ph.low_impact
                        )
                    } else {
                        format!("MEDIUM ({} high-impact placeholders)", ph.high_impact)
                    }
                } else {
                    "HIGH (partial render, low-impact only)".to_string()
                }
            }
            (analyzer::RenderCompleteness::Partial, analyzer::ConfidenceLevel::Medium) => {
                if let Some(ref ph) = report.summary.placeholders {
                    format!(
                        "MEDIUM ({} high-impact, {} low-impact placeholders)",
                        ph.high_impact, ph.low_impact
                    )
                } else {
                    "MEDIUM (some placeholders in analysis zones)".to_string()
                }
            }
            (analyzer::RenderCompleteness::Partial, analyzer::ConfidenceLevel::Low) => {
                if let Some(ref ph) = report.summary.placeholders {
                    format!(
                        "LOW ({} high-impact placeholders in critical zones)",
                        ph.high_impact
                    )
                } else {
                    "LOW (placeholders in critical zones)".to_string()
                }
            }
            (_, conf) => format!("{:?}", conf).to_uppercase(),
        };
        // A template branch not rendered is why, where there is one.
        let confidence_display =
            match NotReadTally::of(&report).count(analyzer::NotReadKind::TemplateBranch) {
                0 => confidence_display,
                branches => format!(
                    "{} ({branches} template {} not rendered)",
                    format!("{:?}", report.summary.analysis_confidence).to_uppercase(),
                    if branches == 1 { "branch" } else { "branches" }
                ),
            };
        println!("Confidence: {}", confidence_display);
        if let Some(note) = &depth_note {
            println!("Note: {}", note);
        }
        for note in &run_notes {
            println!("Note: {}", note);
        }
        println!();

        // Severity-color non-zero counts; dim the zeros so the real
        // findings stand out at a glance.
        let count_line = |level: analyzer::RiskLevel, label: &str, n: usize| -> String {
            let text = format!("  {}: {}", label, n);
            if n > 0 {
                palette.severity(level, &text)
            } else {
                palette.dim(&text)
            }
        };
        println!("{}", palette.bold("Summary:"));
        println!(
            "  Total findings: {}",
            super::output::findings_and_places(
                report.summary.total_reported_findings,
                report
                    .findings
                    .iter()
                    .map(analyzer::RuleMatch::place_count)
                    .sum(),
            )
        );
        println!(
            "{}",
            count_line(
                analyzer::RiskLevel::Critical,
                "Critical",
                report.summary.critical_count
            )
        );
        println!(
            "{}",
            count_line(analyzer::RiskLevel::High, "High", report.summary.high_count)
        );
        println!(
            "{}",
            count_line(
                analyzer::RiskLevel::Medium,
                "Medium",
                report.summary.medium_count
            )
        );
        println!(
            "{}",
            count_line(analyzer::RiskLevel::Low, "Low", report.summary.low_count)
        );
        println!(
            "{}",
            count_line(
                analyzer::RiskLevel::Info,
                "Context",
                report.summary.info_count
            )
        );
        println!();
        println!("{}", palette.bold("Coverage:"));
        println!(
            "  Analyzed: {} SQL statements",
            report.summary.statements_analyzed
        );
        if report.summary.statements_partial > 0 {
            println!(
                "  Partial: {} (kind recognized, payload incompletely parsed)",
                report.summary.statements_partial
            );
        }
        if report.summary.jinja_blocks > 0 {
            println!(
                "  Template blocks, not SQL statements: {}",
                report.summary.jinja_blocks
            );
        }
        if render_diagnostics != RenderDiagnosticsLevel::None && render.placeholders.total > 0 {
            println!(
                "  Placeholders: {} (high-impact {}, low-impact {})",
                render.placeholders.total,
                render.placeholders.high_impact,
                render.placeholders.low_impact
            );

            if render_diagnostics >= RenderDiagnosticsLevel::All {
                let sources = render.placeholders.top_sources();
                if !sources.is_empty() {
                    println!("  Top placeholder sources:");
                    for (source, count) in sources {
                        println!("    - {} ({})", source, count);
                    }
                }

                let mut kinds: Vec<_> = render.placeholders.by_kind.iter().collect();
                kinds.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
                if !kinds.is_empty() {
                    println!("  Top placeholder kinds:");
                    for (kind, count) in kinds.into_iter().take(5) {
                        println!("    - {} ({})", kind, count);
                    }
                }
            }
        }
        // The statements not read whole, by what became of each.
        for line in NotReadTally::of(&report).lines() {
            println!("  {}: {} ({})", line.label, line.count, line.meaning);
            for place in line.places {
                println!("    on {place}");
            }
        }
        match ledger.gaps().next() {
            Some(entry) => println!("  Not fully checked: {}", entry.reasons().join("; ")),
            None => println!("  Fully checked"),
        }
        println!();
        println!("{}", palette.bold("Data Operations:"));
        println!("  Tables Read: {}", report.summary.tables_read);
        if report.summary.tables_written > 0 {
            println!("  Tables Written (DML): {}", report.summary.tables_written);
        }
        if report.summary.ddl_operations > 0 {
            println!("  DDL Operations: {}", report.summary.ddl_operations);
        }
        if report.summary.cross_database {
            let dbs: Vec<String> = report.summary.databases_accessed.iter().cloned().collect();
            println!("  Cross-Database: Yes ({})", dbs.join(", "));
        } else {
            println!("  Cross-Database: No");
        }
        if report.summary.cross_schema {
            println!("  Cross-Schema (within DB): Yes");
        }
        println!();

        // Findings, then (with --min-severity info) context entries.
        let print_entries = |heading: &str, entries: &[analyzer::RuleMatch]| {
            if entries.is_empty() {
                return;
            }
            println!("{}", palette.bold(heading));
            let mut lines = String::new();
            write_text_entries(&mut lines, entries, PlacesListed::First(3), &palette);
            print!("{}", lines);
            println!();
        };
        print_entries("findings:", &report.findings);
        print_entries("Context:", &report.context);

        // --verbose: append the v1 rule-evaluation explanation surface
        // (`statement_explanations`). Only emitted in text/both
        // output — JSON/YAML callers get the same data automatically
        // via the report's `Serialize` derive.
        if verbose_mode {
            println!();
            super::output::print_rule_explanation(&report);
        }
    }

    if exit_code != 0 {
        process::exit(exit_code);
    }
}

/// Extract SQL fragments from a list of Python, notebook and `.sql` files,
/// each read from the working tree or as of `commit`: a `.sql` file only
/// where it is a Databricks notebook, for its magic cells. Beside them comes
/// the entry of each file: read, whatever it holds; not read, with why; a
/// place of it whose SQL was not read; and for a file `commit` does not
/// hold, one not read as SQL. A `.sql` file is left to the SQL files' own
/// reading, which gives it its entry, where it cannot be read.
fn extract_sql_from_paths(
    paths: &[BatchFile],
    commit: Option<&str>,
    quiet_mode: bool,
) -> (Vec<lexega_core::extract::ExtractedSql>, Vec<CoverageEntry>) {
    let patterns = lexega_core::extract::SqlCallPattern::spark_defaults();
    let mut fragments = Vec::new();
    let mut entries = Vec::new();

    for file in paths {
        let sql_file = file.path.extension().and_then(|ext| ext.to_str()) == Some("sql");
        let source = match read_source(&file.path, commit) {
            Ok(content) => content.text,
            Err(ReadFailure::Removed(_) | ReadFailure::Unreadable(_)) if sql_file => continue,
            Err(ReadFailure::Removed(_)) => {
                entries.push(CoverageEntry::new(file.name.clone(), Coverage::NotSql));
                continue;
            }
            Err(ReadFailure::Unreadable(reason)) => {
                entries.push(super::coverage::unread_entry(file.name.clone(), reason));
                continue;
            }
        };

        // Each fragment is named after the file's reported path.
        match lexega_core::extract::extract_sql_from_file(Path::new(&file.name), &source, &patterns)
        {
            Some(Ok(extracted)) => {
                if !extracted.fragments.is_empty() && !quiet_mode {
                    eprintln!(
                        "  📋 {} - extracted {} SQL fragment(s)",
                        file.name,
                        extracted.fragments.len()
                    );
                }
                entries.push(CoverageEntry::new(file.name.clone(), Coverage::Covered));
                entries.extend(unread_places(&extracted.unread));
                fragments.extend(extracted.fragments);
            }
            Some(Err(e)) => entries.push(super::coverage::unread_entry(
                file.name.clone(),
                Unread::Unreadable {
                    at: None,
                    detail: e.to_string(),
                },
            )),
            None => {}
        }
    }

    (fragments, entries)
}

/// The entries of the files of embedded places whose SQL was not read,
/// each place by its line and column (1-based), with why.
fn unread_places(unread: &[lexega_core::extract::UnreadSql]) -> Vec<CoverageEntry> {
    unread
        .iter()
        .map(|place| {
            CoverageEntry::read(
                place.origin_file.display().to_string(),
                vec![PartGap::EmbeddedNotRead {
                    line: place.at.line,
                    column: place.at.column,
                    cause: place.cause.to_string(),
                }],
                Vec::new(),
            )
        })
        .collect()
}

/// Runtime mode gives one decision for one source; a run of several gives
/// one per file. Exit, saying so, when runtime mode is asked of one.
fn refuse_runtime_batch() -> ! {
    eprintln!(
        "Error: --mode runtime decides one source: name one SQL file or pipe the SQL on stdin"
    );
    process::exit(1);
}

/// The flags that explain the analysis of one source, each with whether it
/// was given. Exit, saying so, when one is asked of a batch.
fn refuse_diagnostics_in_batch(flags: &[(&str, bool)]) {
    if let Some((flag, _)) = flags.iter().find(|(_, given)| *given) {
        eprintln!(
            "Error: {} applies to one file: name a single SQL file or pipe the SQL on stdin",
            flag
        );
        process::exit(1);
    }
}

/// A batch decides each file on its own, so a policy needs a directory for
/// the decision records and an environment to decide in. Exit otherwise.
fn require_batch_policy_outputs(
    policy_path: Option<&str>,
    decision_out: Option<&str>,
    policy_env: Option<&str>,
) {
    if policy_path.is_none() {
        return;
    }
    let out = decision_out.unwrap_or("");
    if out.is_empty() {
        eprintln!("Error: --decision-out is required when using --policy");
        process::exit(1);
    }
    if is_artifact_file_path(out) {
        eprintln!("Error: In batch mode, --decision-out must be a directory (not a file path)");
        process::exit(1);
    }
    if policy_env.is_none() {
        eprintln!("Error: --env is required when using --policy");
        process::exit(1);
    }
}

/// What a batch run produced beyond its output.
pub(crate) struct BatchOutcome {
    /// The Markdown summary, when a surface asked for it.
    pub markdown: Option<String>,
    pub exit_code: i32,
}

/// Exit with the batch's status when it failed.
fn finish(outcome: BatchOutcome) {
    if outcome.exit_code != 0 {
        process::exit(outcome.exit_code);
    }
}

/// Why one file of a batch could not be read.
enum ReadFailure {
    /// The commit read does not hold the file: the change removes it.
    Removed(String),
    /// The file is there and could not be read.
    Unreadable(Unread),
}

/// One file's text, read as its byte-order mark says: from the working
/// tree, or as of `commit`, the head of the change the run reads.
fn read_source(
    path: &Path,
    commit: Option<&str>,
) -> Result<lexega_core::extract::SourceText, ReadFailure> {
    match commit {
        Some(commit) => super::git::read_source_at_commit(commit, &path.display().to_string())
            .map_err(|e| match e {
                FileAtCommitError::Absent(reason) => ReadFailure::Removed(reason),
                FileAtCommitError::Unreadable(reason) => {
                    ReadFailure::Unreadable(reason.unread(None))
                }
            }),
        None => super::io::read_sql_file(&super::io::absolute(path)).map_err(|e| {
            ReadFailure::Unreadable(match e {
                super::io::ReadError::Io(e) => Unread::Unreadable {
                    at: None,
                    detail: format!("Error reading: {e}"),
                },
                super::io::ReadError::NotText(e) => Unread::NotText {
                    at: None,
                    detail: super::io::not_text_reason(&e),
                },
            })
        }),
    }
}

/// The less complete of two renders, in the order `RenderCompleteness`
/// declares them: full, partial with low-impact placeholders only, partial,
/// not rendered.
fn less_complete(
    a: analyzer::RenderCompleteness,
    b: &analyzer::RenderCompleteness,
) -> analyzer::RenderCompleteness {
    fn rank(completeness: &analyzer::RenderCompleteness) -> u8 {
        match completeness {
            analyzer::RenderCompleteness::Full => 0,
            analyzer::RenderCompleteness::PartialLowImpactOnly => 1,
            analyzer::RenderCompleteness::Partial => 2,
            analyzer::RenderCompleteness::NotRendered => 3,
        }
    }
    if rank(b) > rank(&a) {
        b.clone()
    } else {
        a
    }
}

/// List `label` as a file of the batch that was not analyzed, for `reason`.
/// What a batch reads: a file, or a fragment of SQL a file embeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    File,
    Fragment,
}

fn skip(skipped: &mut Vec<(String, String)>, label: String, reason: String, quiet: bool) {
    if !quiet {
        eprintln!("  ✗ {} - {}", label, reason);
    }
    skipped.push((label, reason));
}

/// The files of `skipped` (path, reason) by reason, each reason once in the
/// order first met: a dbt project's macro paths leave every file in them
/// unread for one reason, which a report says once.
fn skips_by_reason(skipped: &[(String, String)]) -> Vec<(&str, Vec<&str>)> {
    let mut grouped: Vec<(&str, Vec<&str>)> = Vec::new();
    for (path, reason) in skipped {
        match grouped
            .iter_mut()
            .find(|(seen, _)| *seen == reason.as_str())
        {
            Some((_, paths)) => paths.push(path),
            None => grouped.push((reason, vec![path])),
        }
    }
    grouped
}

/// List `label` as a file of the batch that could not be analyzed, for
/// `reason`, among the `skipped` files and the `not_analyzed` ones.
fn fail_unanalyzed(
    skipped: &mut Vec<(String, String)>,
    not_analyzed: &mut Vec<(String, String)>,
    label: String,
    reason: String,
    quiet: bool,
) {
    not_analyzed.push((label.clone(), reason.clone()));
    skip(skipped, label, reason, quiet);
}

/// The rows a batch lists among its skipped files for `entry`: a path none
/// of whose SQL was read, and each place of an embedded file whose SQL was
/// not read.
fn skipped_rows(entry: &CoverageEntry) -> Vec<(String, String, Unit)> {
    match &entry.coverage {
        Coverage::NotCovered { reason } => {
            vec![(entry.path.clone(), reason.to_string(), Unit::File)]
        }
        Coverage::PartlyCovered { gaps } => gaps
            .iter()
            .filter_map(|gap| match gap {
                PartGap::EmbeddedNotRead {
                    line,
                    column,
                    cause,
                } => Some((
                    format!("{}:{}:{}", entry.path, line, column),
                    cause.clone(),
                    Unit::Fragment,
                )),
                PartGap::Statement(_)
                | PartGap::AnalyzedAsWritten { .. }
                | PartGap::NotCompared { .. }
                | PartGap::FindingsNotCompared { .. } => None,
            })
            .collect(),
        Coverage::Covered | Coverage::Macros { .. } | Coverage::NotSql => Vec::new(),
    }
}

/// A source the policy blocked, as the pull-request comment lists it.
struct BlockedSource {
    /// The path the source is reported by.
    path: String,
    by: BlockedBy,
    /// For each rule of `by`, in its order, the message of the source's
    /// first finding or context entry the rule raised.
    messages: Vec<Option<String>>,
}

impl BlockedSource {
    /// The source `path`, analyzed into `report`, as `outcome` blocks it;
    /// `None` where the gate says nothing blocked it.
    fn of(path: &str, outcome: &PolicyOutcome, report: &analyzer::AnalysisReport) -> Option<Self> {
        let by = outcome.blocked_by.clone()?;
        let messages = by
            .rules
            .iter()
            .map(|rule| {
                report
                    .findings
                    .iter()
                    .chain(&report.context)
                    .find(|entry| entry.rule_id() == Some(rule.rule_id.as_str()))
                    .map(|entry| entry.message().to_string())
            })
            .collect();
        Some(Self {
            path: path.to_string(),
            by,
            messages,
        })
    }
}

/// Whether `outcome` is the policy blocking its source; one the strict mode
/// refuses is not.
fn policy_blocks(outcome: &PolicyOutcome) -> bool {
    outcome.verdict == PolicyVerdict::Blocked
}

/// The decision of the source `path` lists, beside `own`, what the run
/// knows unchecked of the path apart from it (`known`): each gap is listed
/// and lowers its report's confidence, and the strict mode's refusals of
/// all of it. Gives the count of those refusals.
fn decide_on_gaps(
    report: &mut analyzer::AnalysisReport,
    own: &CoverageEntry,
    known: Option<&CoverageEntry>,
    strict: lexega_core::StrictMode,
) -> usize {
    let mut path = CoverageLedger::default();
    path.record(own.clone());
    if let Some(known) = known {
        path.record(known.clone());
    }
    report.record_coverage(path.entries());
    path.strict_refusals(strict).len()
}

/// The name a batch gives an embedded fragment: its file, and the line and
/// column (1-based) where its SQL begins, so two fragments on one line are
/// two entries and two decision records.
fn fragment_name(fragment: &lexega_core::extract::ExtractedSql) -> String {
    format!(
        "{}:{}:{}",
        fragment.origin_file.display(),
        fragment.origin.line,
        fragment.origin.column
    )
}

/// Place each evidence of `report`, analyzed from `fragment`'s SQL, at its
/// place in the file the fragment came from
/// ([`lexega_core::extract::ExtractedSql::place`]).
fn place_in_origin(
    report: &mut lexega_core::analyzer::AnalysisReport,
    fragment: &lexega_core::extract::ExtractedSql,
) {
    let lines = analyzer::LineIndex::new(&fragment.sql);
    for entry in report.findings.iter_mut().chain(report.context.iter_mut()) {
        let lexega_core::analyzer::RuleMatch::Analysis(finding) = entry;
        for evidence in &mut finding.evidence {
            let lexega_core::analyzer::RiskEvidence::RuleMatch {
                line_number,
                column_number,
                location,
                source_file,
                position,
                ..
            } = evidence
            else {
                continue;
            };
            // The file the fragment's SQL is written in.
            *source_file = Some(fragment.origin_file.display().to_string());
            let Some(position) = position else {
                continue;
            };
            let Some(offset) = lines.offset_at(&fragment.sql, position.line, position.column)
            else {
                continue;
            };
            *position = fragment.place(offset);
            *line_number = Some(position.line);
            *column_number = Some(position.column);
            *location = Some(format!(
                "{}:{}:{}",
                fragment.origin_file.display(),
                position.line,
                position.column
            ));
        }
    }
}

/// Whether the file reported as `name` was named on the command line.
fn is_named(config: &BatchProcessingConfig, name: &str) -> bool {
    config.named_files.iter().any(|file| file == name)
}

/// Say on stderr that the file reported as `name`, named on the command
/// line, could not be read for `reason`: that fails the run.
fn report_named_unread(name: &str, reason: &str) {
    eprintln!(
        "Error: '{}' was named on the command line and could not be read: {}",
        name, reason
    );
}

/// The files of a batch found in the working tree, each named by the path
/// it is reported by.
fn working_tree_files(files: &[PathBuf], names: &super::io::ReportedPaths) -> Vec<BatchFile> {
    files
        .iter()
        .map(|path| BatchFile {
            name: names.name(path),
            path: path.clone(),
        })
        .collect()
}

/// Whether a file discovery left unread for `reason` holds dbt macros.
pub fn unread_is_macro_file(reason: &SkipReason) -> bool {
    match reason {
        SkipReason::MacroDirectory(_) => true,
        SkipReason::SymbolicLink | SkipReason::UnreadableDirectory => false,
    }
}

/// What a report says of a macro file skipped for `reason`: in a change,
/// with the `models` the change renders differently, which were reviewed
/// in its place.
pub fn macro_file_note(reason: &str, models: &[String]) -> String {
    match models {
        [] => reason.to_string(),
        [model] => format!(
            "{}; the change is reviewed through the model it renders differently: {}",
            reason, model
        ),
        models => format!(
            "{}; the change is reviewed through the {} models it renders differently: {}",
            reason,
            models.len(),
            models.join(", ")
        ),
    }
}

/// The note of a run that analyzed no SQL file because each of its
/// `macro_files` SQL files holds macros; `change` for a review.
pub fn analyzed_nothing_note(macro_files: usize, paths: super::coverage::RunPaths) -> String {
    let files = match macro_files {
        1 => "1 file".to_string(),
        n => format!("{} files", n),
    };
    let hold = if macro_files == 1 { "holds" } else { "hold" };
    match paths {
        super::coverage::RunPaths::Changed => format!(
            "No SQL file was analyzed: {} of the change {} dbt macro definitions, not statements, and no model the change renders differently was reviewed. --strict fails on each.",
            files, hold
        ),
        super::coverage::RunPaths::Found => format!(
            "No SQL file was analyzed: {} found {} dbt macro definitions, not statements.",
            files, hold
        ),
    }
}

/// How many template files a batch did not render: `unrendered` analyzed as
/// written and `render_failed` not analyzed. None where it rendered every
/// one.
fn not_rendered_line(unrendered: usize, render_failed: usize) -> Option<String> {
    match (unrendered, render_failed) {
        (0, 0) => None,
        (count, 0) => Some(count.to_string()),
        (unrendered, failed) => Some(format!("{} ({} not analyzed)", unrendered + failed, failed)),
    }
}

/// A file of the batch the session could not render: with
/// `--fail-on-missing-packages` the run stops with exit code 1, and the file
/// is listed as not analyzed otherwise, which leaves the batch's
/// `completeness` not rendered.
fn render_failed(
    config: &BatchProcessingConfig,
    skipped: &mut Vec<(String, String)>,
    not_analyzed: &mut Vec<(String, String)>,
    completeness: &mut analyzer::RenderCompleteness,
    name: &str,
    reason: String,
) {
    if config.fail_on_missing_packages {
        eprintln!("Error: {} (file: {})", reason, name);
        process::exit(1);
    }
    *completeness = analyzer::RenderCompleteness::NotRendered;
    fail_unanalyzed(
        skipped,
        not_analyzed,
        name.to_string(),
        reason,
        config.quiet_mode,
    )
}

/// Post the review as a pull-request comment. Without a detectable pull
/// request the Markdown goes to standard error instead, unless it was
/// already printed: standard output holds the report in the format asked
/// for, and nothing else.
fn post_review_comment(markdown: &str, already_printed: bool) {
    use super::pr_comment::{post_pr_comment, PRContext};
    match PRContext::from_env() {
        Ok(pr) => {
            eprintln!(
                "Detected CI: {:?} (repo: {}, PR: {})",
                pr.platform, pr.repo, pr.pr_number
            );
            if let Err(e) = post_pr_comment(&pr, markdown) {
                eprintln!("⚠️  Failed to post PR comment: {}", e);
            }
        }
        Err(e) => {
            eprintln!("⚠️  Cannot post PR comment: {}", e);
            if !already_printed {
                eprintln!("   The comment follows.");
                eprint!("{}", markdown);
            }
        }
    }
}

/// One file of a batch as the driver hands it to the session.
enum BatchSource {
    /// The file's text, to render and analyze.
    Text(lexega_core::extract::SourceText),
    /// A file the change removes: the session's report on it, and the text
    /// at the range's base that report was made from (empty when the base
    /// holds the file and it cannot be read).
    Removed(Box<(RenderArtifacts, analyzer::AnalysisReport)>),
}

/// The session's report on `path`, which `range` removes, with the text it
/// is read from at the range's base. `None` when the base does not hold the
/// file either.
fn removed(
    session: &mut dyn Session,
    path: &Path,
    range: ChangeRange<'_>,
) -> Result<Option<(RenderArtifacts, analyzer::AnalysisReport)>, String> {
    let base = match super::git::read_file_at_commit(range.base, &path.display().to_string()) {
        Ok(base) => Some(base),
        Err(FileAtCommitError::Unreadable(_)) => None,
        Err(FileAtCommitError::Absent(_)) => return Ok(None),
    };
    let base = base.as_deref().map(strip_bom);
    let file = BatchFile::in_change(path);
    Ok(
        match session.analyze_base(&file, BaseVersion::Removed { text: base })? {
            BaseAnalysis::Removal(report) => Some((
                RenderArtifacts::raw(base.unwrap_or_default().to_string()),
                report,
            )),
            BaseAnalysis::Unreported
            | BaseAnalysis::Absent
            | BaseAnalysis::Findings(..)
            | BaseAnalysis::Unread(_)
            | BaseAnalysis::Uncompared(_) => None,
        },
    )
}

/// What comparing a file of a change the head holds with its base came to.
enum BaseCompared {
    /// The base does not hold the file: every finding is the change's.
    Added,
    /// What the base raises too, left out of the head's report.
    Compared(analyzer::AlreadyAtBase),
    /// The base could not be read, rendered or analyzed, as the reason
    /// says: every finding of the head is shown.
    Unread(String),
    /// The base was read and its findings cannot be compared with the
    /// head's, as the reason says: every finding of the head is shown.
    Uncompared(String),
}

/// Leave out of `report`, the head's report on `file`, what its base in
/// `range` raises too, as `session` reads the base.
fn leave_out_base(
    session: &mut dyn Session,
    file: &BatchFile,
    range: ChangeRange<'_>,
    report: &mut analyzer::AnalysisReport,
) -> BaseCompared {
    let base_path = range
        .renamed_from
        .get(&file.name)
        .map_or(file.name.as_str(), String::as_str);
    let base = BaseVersion::Held {
        commit: range.base,
        path: base_path,
    };
    match session.analyze_base(file, base) {
        Ok(BaseAnalysis::Absent) => BaseCompared::Added,
        Ok(BaseAnalysis::Findings(base, pairs)) => {
            let pairs = match pairs {
                BasePairs::Compared(pairs) => pairs.or_structural(&base, report),
                BasePairs::ByStructure => {
                    lexega_core::analyzer::StatementPairs::structural(&base, report)
                }
            };
            match report.leave_out_raised_by(&base, &pairs) {
                Ok(left_out) => BaseCompared::Compared(left_out),
                Err(not_compared) => BaseCompared::Uncompared(not_compared.to_string()),
            }
        }
        Ok(BaseAnalysis::Uncompared(reason)) => BaseCompared::Uncompared(reason),
        Ok(BaseAnalysis::Unread(reason)) | Err(reason) => BaseCompared::Unread(reason),
        Ok(BaseAnalysis::Unreported | BaseAnalysis::Removal(_)) => {
            BaseCompared::Unread("its base was not read".to_string())
        }
    }
}

/// A change's findings on one file followed by the analysis findings of its
/// head, in `report`, one change finding per change. A change finding the
/// head raises too (the same rule, on a line one of the head's findings or
/// context entries of that rule starts a statement or places evidence on)
/// is the head's, which places it to its column, and is dropped.
fn merge_change_findings(report: &mut analyzer::AnalysisReport) {
    let (change, analysis): (Vec<analyzer::RuleMatch>, Vec<analyzer::RuleMatch>) =
        std::mem::take(&mut report.findings)
            .into_iter()
            .chain(std::mem::take(&mut report.context))
            .partition(analyzer::RuleMatch::is_change);
    let raised: std::collections::BTreeSet<(String, usize)> =
        analysis.iter().flat_map(rule_lines).collect();
    report.findings = change
        .into_iter()
        .filter(|finding| {
            let (rule, line) = statement_rule(finding);
            !line.is_some_and(|line| raised.contains(&(rule, line)))
        })
        .chain(analysis)
        .collect();
    report.separate_context();
}

/// A finding's rule and the line its statement starts on.
fn statement_rule(finding: &analyzer::RuleMatch) -> (String, Option<usize>) {
    let analyzer::RuleMatch::Analysis(analysis) = finding;
    (
        analysis.matched_rule.clone(),
        analysis.statement_line_number,
    )
}

/// A finding's rule with each line it covers: where its statements start,
/// one or many, and where its evidence is.
fn rule_lines(finding: &analyzer::RuleMatch) -> Vec<(String, usize)> {
    let analyzer::RuleMatch::Analysis(analysis) = finding;
    let evidence = analysis
        .evidence
        .iter()
        .filter_map(|evidence| match evidence {
            analyzer::RiskEvidence::RuleMatch { line_number, .. } => *line_number,
            analyzer::RiskEvidence::TableReference { .. }
            | analyzer::RiskEvidence::PredicateInfo { .. } => None,
        });
    analysis
        .statement_line_number
        .into_iter()
        .chain(analysis.statement_lines.iter().flatten().copied())
        .chain(evidence)
        .map(|line| (analysis.matched_rule.clone(), line))
        .collect()
}

/// Which files of the planned batch `planned` are under the run's paths, by
/// planned index: each of `files`, and, in a review, a file the session
/// added where the review's head holds it under its paths. Outside a
/// review, every planned file.
fn planned_under_paths(
    planned: &[BatchFile],
    files: &[BatchFile],
    review: Option<ReviewScope<'_>>,
) -> Vec<bool> {
    let given: std::collections::BTreeSet<&BatchFile> = files.iter().collect();
    let Some(scope) = review else {
        return vec![true; planned.len()];
    };
    if planned.iter().all(|file| given.contains(file)) {
        return vec![true; planned.len()];
    }
    let listed = super::git::files_at_commit_under(
        scope.range.head,
        scope.paths,
        scope.range.sql_names,
        super::git::Listing::Every,
    )
    .unwrap_or_else(|e| {
        eprintln!("Error listing files at {}: {}", scope.range.head, e);
        process::exit(1);
    });
    // Every file the head holds under the paths, SQL or not.
    let under: std::collections::BTreeSet<String> = listed
        .sql
        .files
        .into_iter()
        .chain(listed.embedded)
        .chain(listed.others.into_iter().map(|entry| entry.path))
        .collect();
    planned
        .iter()
        .map(|file| given.contains(file) || under.contains(&file.name))
        .collect()
}

/// What a report says of the files `left_out`, which `given` holds: how
/// many, and by which of the paths given. Of a run over files it found, a
/// path given that holds none of them is said to be one.
fn left_out_note(
    left_out: &std::collections::BTreeSet<String>,
    given: &LeftOut,
    paths: super::coverage::RunPaths,
    quiet: bool,
) -> Option<String> {
    let (holding, idle) = given.split(left_out);
    if paths == super::coverage::RunPaths::Found && !quiet {
        for path in idle {
            eprintln!(
                "Warning: this run reads no SQL files in {path}, so --exclude {path} has no effect."
            );
        }
    }
    let changed = match paths {
        super::coverage::RunPaths::Changed => "changed ",
        super::coverage::RunPaths::Found => "",
    };
    let files = match left_out.len() {
        0 => return None,
        1 => format!("1 {changed}file"),
        many => format!("{many} {changed}files"),
    };
    Some(format!(
        "Not checked: {files} that --exclude leaves out ({}).",
        holding.join(", ")
    ))
}

/// The range a `review` batch covers, and the path arguments it reviews.
#[derive(Clone, Copy)]
pub(crate) struct ReviewScope<'a> {
    pub(crate) range: ChangeRange<'a>,
    pub(crate) paths: &'a [String],
    /// The path at the base of each path the range moves, by its path at
    /// the head.
    pub(crate) moved_from: &'a std::collections::BTreeMap<String, String>,
}

/// Analyze `files` and `embedded_fragments` as one batch. `found_unread` are
/// the files discovery matched and left unread, each by the path it is
/// reported by; they are reported with the files the batch itself fails to
/// read or analyze. `scope` holds the entries of the run's other paths:
/// files and places of embedded files whose SQL was not read, files named
/// that do not exist, and in a change each path not read as SQL. `review`
/// is the range a `review` batch covers; each file is then read at its
/// head, and a file the session adds is analyzed where the head holds it
/// under the review's paths. A review left with nothing to analyze says so
/// and reports nothing. Every path is recorded in the run's coverage
/// ledger, which the reports show and the strict mode decides on, but for
/// the files the run leaves out: those are read, never checked, and counted
/// in its notes.
pub(crate) fn handle_risk_batch(
    files: Vec<BatchFile>,
    embedded_fragments: Vec<lexega_core::extract::ExtractedSql>,
    found_unread: Vec<SkippedFile>,
    scope: Vec<CoverageEntry>,
    config: &BatchProcessingConfig,
    review: Option<ReviewScope<'_>>,
    ext: &dyn Extension,
) -> BatchOutcome {
    let change = review.map(|scope| scope.range);
    let run_paths = match change {
        Some(_) => super::coverage::RunPaths::Changed,
        None => super::coverage::RunPaths::Found,
    };
    // What is left out is neither checked nor a gap: only the planned files
    // of it stay, for the others to be read with.
    let mut left_out = std::collections::BTreeSet::new();
    let mut leaves = |name: String| {
        let leaves = config.left_out.holds(&name);
        if leaves {
            left_out.insert(name);
        }
        leaves
    };
    let mut embedded_fragments = embedded_fragments;
    embedded_fragments.retain(|fragment| !leaves(fragment.origin_file.display().to_string()));
    let mut found_unread = found_unread;
    found_unread.retain(|found| !leaves(found.path.display().to_string()));
    let mut scope = scope;
    scope.retain(|entry| entry.coverage == Coverage::NotSql || !leaves(entry.path.clone()));

    // The run's coverage: every path in scope, analyzed or listed with why.
    let mut ledger = CoverageLedger::default();
    // What the run knows unchecked of a path before analyzing it: a place
    // of an embedded file whose SQL was not read. Each decision on the path
    // lists it.
    let mut known_gaps = CoverageLedger::default();
    for entry in scope.iter().filter(|entry| entry.is_gap()) {
        known_gaps.record(entry.clone());
    }
    // The rows of the files and places of `scope` not read, as the batch
    // lists its skipped files.
    let scope_rows: Vec<(String, String, Unit)> = scope.iter().flat_map(skipped_rows).collect();
    let scope_gaps = scope.iter().any(CoverageEntry::is_gap);

    // Open the session (same as single-file mode)
    let mut session = ext
        .open_session(SessionOptions {
            jinja_vars: config.jinja_vars,
            jinja_var_files: config.jinja_var_files,
            snowsql_configs: config.snowsql_configs,
            env_allowlist: config.env_allowlist,
            substitution: config.substitution,
            dbt_profile: config.dbt_profile,
            dbt_project_path: config.dbt_project_path,
            load_macros: config.load_macros,
            fail_on_missing_packages: config.fail_on_missing_packages,
            custom_rules: config.custom_rules.clone(),
            trace_mode: config.trace_mode,
            trace_keeps: config.trace_keeps,
            verbose_mode: config.verbose_mode,
            catalog_path: config.catalog_path,
            catalog_provider: config.catalog_provider,
            default_schema: config.default_schema,
            dialect_name: config.dialect,
            output_format: config.output_format,
            quiet: config.quiet_mode,
            projects: config.projects,
            change: change.is_some(),
        })
        .unwrap_or_else(|e| {
            eprintln!("{}", e);
            process::exit(1);
        });

    // Set dialect if specified (mirrors single-file path)
    if let Some(name) = config.dialect {
        match resolve_dialect(name) {
            Some(d) => session.set_dialect(Some(d)),
            None => {
                eprintln!(
                    "Error: Unknown dialect '{}'. Valid options: {}",
                    name,
                    super::io::dialect_options()
                );
                process::exit(1);
            }
        }
    }

    // A review with nothing to read under its paths, whose head holds no
    // SQL file under them either, keeps no file the session could add: the
    // batch is not planned. A head that cannot be listed may hold one, so
    // its batch is planned; the files the session adds are listed again
    // below, and only there does a listing error stop the run.
    let nothing_to_plan = match review {
        Some(scope)
            if files.is_empty()
                && embedded_fragments.is_empty()
                && found_unread.is_empty()
                && !scope_gaps =>
        {
            super::git::files_at_commit_under(
                scope.range.head,
                scope.paths,
                scope.range.sql_names,
                super::git::Listing::Read,
            )
            .is_ok_and(|listed| listed.sql.files.is_empty())
        }
        Some(_) | None => false,
    };

    // The session orders the batch, adds what its analysis across the
    // files adds, and prepares that analysis.
    let ordered_files = if nothing_to_plan {
        Vec::new()
    } else {
        session
            .plan_batch(
                &files,
                &BatchPlan {
                    cross_script: config.cross_script,
                    quiet: config.quiet_mode,
                    change,
                },
            )
            .unwrap_or_else(|e| {
                eprintln!("{}", e);
                process::exit(1);
            })
    };
    // Which planned files to analyze: each of `files`, and a file the
    // session adds where the review's head holds it under its paths, but
    // for those left out. A file not analyzed keeps its index in the
    // planned batch, and the session is told so.
    let mut analyzed_files = planned_under_paths(&ordered_files, &files, review);
    for (file, analyzed) in ordered_files.iter().zip(&mut analyzed_files) {
        *analyzed = *analyzed && !leaves(file.name.clone());
    }
    let left_out_note = left_out_note(&left_out, config.left_out, run_paths, config.quiet_mode);
    if analyzed_files.iter().any(|kept| !*kept) {
        session.plan_analyzed(&analyzed_files);
    }
    // A file of a change's batch the range does not change is one the
    // change renders otherwise.
    if change.is_some() {
        for (file, _) in ordered_files
            .iter()
            .zip(&analyzed_files)
            .filter(|(_, analyzed)| **analyzed)
        {
            let changed = files.iter().any(|given| given.name == file.name)
                || scope.iter().any(|entry| entry.path == file.name);
            if !changed {
                ledger.record_rendered_otherwise(&file.name);
            }
        }
    }
    let planned_count = analyzed_files.iter().filter(|kept| **kept).count();

    // Each file and fragment the batch analyzes writes its decision under a
    // key no other one of them has.
    // A path not fully checked that has no report of its own is decided
    // too, under its own key.
    let fragment_names: Vec<String> = embedded_fragments.iter().map(fragment_name).collect();
    // A macro file of a change no model the run analyzed calls is one.
    let unread_names: Vec<String> = found_unread
        .iter()
        .map(|found| found.path.display().to_string())
        .collect();
    let artifact_keys = ArtifactKeys::new(
        ordered_files
            .iter()
            .zip(&analyzed_files)
            .filter(|(_, analyzed)| **analyzed)
            .map(|(file, _)| file.name.as_str())
            .chain(fragment_names.iter().map(String::as_str))
            .chain(
                scope
                    .iter()
                    .filter(|entry| entry.is_gap())
                    .map(|entry| entry.path.as_str()),
            )
            .chain(unread_names.iter().map(String::as_str)),
    );

    // A review left with nothing to analyze says so: a range that changes
    // only paths not read as SQL. The reports and decisions a program reads
    // are still written, holding no file; the text and Markdown reports,
    // and so the pull-request comment, are not. A range that changes a file
    // governing the run, or a path not fully checked, has that to report.
    let nothing_changed = change.is_some()
        && planned_count == 0
        && embedded_fragments.is_empty()
        && found_unread.is_empty()
        && !scope_gaps
        && config.run_identity.scope.governing_changes().is_empty();
    if nothing_changed {
        if let Some(range) = change {
            if !config.quiet_mode {
                let (base, head) = (range.base, range.head);
                match &left_out_note {
                    None => eprintln!("No SQL files changed in {base}..{head}"),
                    Some(note) => eprintln!("No other SQL files changed in {base}..{head}. {note}"),
                }
            }
        }
        if !config.writes_records() {
            return BatchOutcome {
                markdown: None,
                exit_code: 0,
            };
        }
    }

    let to_analyze = planned_count + embedded_fragments.len();
    // Files and the fragments of SQL files embed are counted apart: a file
    // a fragment is in, read or not, is one file.
    let fragment_rows = scope_rows
        .iter()
        .filter(|(_, _, unit)| *unit == Unit::Fragment)
        .count();
    let embedded_hosts: std::collections::BTreeSet<String> = embedded_fragments
        .iter()
        .map(|fragment| fragment.origin_file.display().to_string())
        .chain(
            scope
                .iter()
                .filter(|entry| {
                    skipped_rows(entry)
                        .iter()
                        .any(|(_, _, unit)| *unit == Unit::Fragment)
                })
                .map(|entry| entry.path.clone()),
        )
        .collect();
    let total = planned_count
        + found_unread.len()
        + (scope_rows.len() - fragment_rows)
        + embedded_hosts.len();
    let fragments_total = embedded_fragments.len() + fragment_rows;
    if !config.quiet_mode && !nothing_changed {
        match (planned_count, embedded_fragments.len()) {
            (files, 0) => eprintln!("Analyzing {} file(s)...", files),
            (0, fragments) => eprintln!("Analyzing {} SQL fragment(s)...", fragments),
            (files, fragments) => eprintln!(
                "Analyzing {} file(s) and {} SQL fragment(s)...",
                files, fragments
            ),
        }
    }

    let policy_enabled = config.policy_enabled();

    // Load the policy gate once for the batch.
    let gate: Option<Box<dyn PolicyGate>> = config.policy.map(|policy| {
        ext.policy_gate(&PolicySetup {
            policy,
            exceptions: config.exceptions,
            rules: config.custom_rules.as_deref().unwrap_or_default(),
            env: config.policy_env,
            team: config.policy_team,
            job_type: config.policy_job_type,
            change_id: config.policy_change_id,
            repo: config.policy_repo,
            commit: config.policy_commit,
            decision_out: config.decision_out,
            decision_artifact_format: config.decision_artifact_format,
            report_out: config.report_out,
            output_format: config.output_format,
            quiet: config.quiet_mode,
            runtime_mode: config.runtime_mode,
            batch: true,
        })
        .unwrap_or_else(|e| {
            eprintln!("Error: {}", e);
            process::exit(1);
        })
    });

    if policy_enabled && config.decision_out.is_none() {
        eprintln!("Error: --decision-out is required when using --policy");
        process::exit(1);
    }

    let mut total_findings = 0;
    // The places those findings are listed at.
    let mut total_places = 0;
    let mut max_level = lexega_core::analyzer::RiskLevel::Low;
    let mut files_with_findings = 0;
    // The files whose embedded fragments raised findings.
    let mut hosts_with_findings: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    // The fragments of SQL not read, as `skipped_files` lists files.
    let mut skipped_fragments: Vec<(String, String)> = Vec::new();
    // The files a policy blocks: a Python or notebook file once, however
    // many of its fragments it blocks.
    let mut blocked_files: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // What the --report-out artifact, if any, is written as: it drives both
    // what the batch retains per file and the artifact written at the end, so
    // retention can never disagree with the output.
    let artifact_format = config.report_out.map(|_| config.report_artifact_format);
    // Per-file retention is matched to what the selected outputs actually
    // read. Retaining whole AnalysisReports made batch memory grow with
    // analysis internals (statement groupings, explanations, ledger) far
    // beyond the promised output — multi-GB on large estates.
    let retain_files_json = config.output_format == "json"
        || config.output_format == "both"
        || config.output_format == "yaml";
    let retain_per_file_json = matches!(
        artifact_format,
        Some(ReportArtifactFormat::Json | ReportArtifactFormat::Yaml)
    );
    let retain_all_findings = config.output_format == "sarif"
        || config.output_format == "gl-sast"
        || artifact_format == Some(ReportArtifactFormat::Sarif);
    // The per-file sections only the text and Markdown reports read.
    let retain_sections = config.output_format == "text"
        || config.output_format == "both"
        || config.output_format == "markdown"
        || config.capture_markdown;
    // Pre-built per-file entries for the json/yaml stdout payloads.
    let mut files_json: Vec<serde_json::Value> = Vec::new();
    // Pre-built entries for the batch artifact's `per_file` payload
    // (json/yaml --report-out only; the SARIF artifact never reads it).
    let mut per_file_json: Vec<serde_json::Value> = Vec::new();
    // Per-file sections; only files with a finding or a context entry.
    let mut file_sections: Vec<FileSection> = Vec::new();
    let mut all_findings: Vec<lexega_core::analyzer::RuleMatch> = Vec::new(); // Combined report (SARIF / gl-sast surfaces)
                                                                              // (path, reason)
    let mut skipped_files: Vec<(String, String)> = found_unread
        .iter()
        .map(|skipped| {
            (
                skipped.path.display().to_string(),
                skipped.reason.to_string(),
            )
        })
        .collect();
    if !config.quiet_mode {
        for (reason, paths) in skips_by_reason(&skipped_files) {
            match paths.as_slice() {
                [path] => eprintln!("  - {} - skipped ({})", path, reason),
                several => eprintln!("  - {} files skipped ({})", several.len(), reason),
            }
        }
    }
    // The dbt macro files discovery left unread, each with why.
    let macro_files: Vec<(String, String)> = found_unread
        .iter()
        .filter(|found| unread_is_macro_file(&found.reason))
        .map(|found| (found.path.display().to_string(), found.reason.to_string()))
        .collect();
    // The files and fragments analyzed, and of the files those the session
    // added to the ones given.
    let given: std::collections::BTreeSet<&str> =
        files.iter().map(|file| file.name.as_str()).collect();
    let mut files_analyzed: usize = 0;
    let mut added_analyzed: Vec<String> = Vec::new();
    // The files of the macros each of those rendered through.
    let mut added_macro_files: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();

    // Aggregate data for summary
    let mut critical_count = 0;
    let mut high_count = 0;
    let mut medium_count = 0;
    let mut low_count = 0;
    let mut info_count = 0;
    let mut risky_files: Vec<(String, usize, lexega_core::analyzer::RiskLevel)> = Vec::new(); // (path, count, max_level)
                                                                                              // Track rule occurrences with names: rule_id -> (name, count)
    let mut rule_counts: std::collections::HashMap<String, (String, usize)> =
        std::collections::HashMap::new();

    // Statement-level aggregates
    // These three must always sum to ledger_entries_total
    let mut total_statements_analyzed: usize = 0;
    let mut total_statements_skipped: usize = 0;
    // Of the skipped, the sqlcmd commands that run what was not read, as
    // the run's note lists them.
    let mut unread_sqlcmd: Vec<String> = Vec::new();
    // Every file's statements not read whole, by what became of each.
    let mut not_read = NotReadTally::default();
    let mut total_jinja_blocks: usize = 0;
    let mut total_placeholders: usize = 0;
    let mut files_with_placeholders: usize = 0;

    // Placeholder aggregation by source and kind
    let mut placeholder_source_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut placeholder_kind_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut total_high_impact: usize = 0;
    let mut total_low_impact: usize = 0;
    let mut impacted_files: Vec<(String, usize, usize, usize)> = Vec::new(); // (path, total, high, low)

    // The least complete render of the files analyzed, the lowest confidence
    // among them, and the files analyzed on their template text.
    let mut render_completeness = analyzer::RenderCompleteness::Full;
    let mut analysis_confidence = analyzer::ConfidenceLevel::High;
    let mut unrendered_files: Vec<String> = Vec::new();
    // The files of the batch that did not render and were not analyzed.
    let mut render_failed_files: Vec<String> = Vec::new();
    // The SQL files the batch left unanalyzed, with why.
    let mut not_analyzed_files: Vec<(String, String)> = Vec::new();

    // Whether a file named on the command line could not be read.
    let mut named_files_unread = false;
    // What blocked each file the policy blocked, with the message of the
    // finding of the rule that did.
    let mut blocked_sources: Vec<BlockedSource> = Vec::new();
    // The findings and the change findings each threshold left out, and
    // the lowest level among each.
    let mut hidden = BelowThresholds::default();
    // In a review, the findings and context entries the files' bases raise
    // too, left out of what the run shows and decides on.
    let mut already_at_base = analyzer::AlreadyAtBase::default();
    // The paths a decision was written for.
    let mut paths_decided: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    // The depth note of the first report that carries one; a run evaluates
    // one corpus at one depth.
    let mut analysis_depth: Option<analyzer::AnalysisDepth> = None;

    for found in &found_unread {
        let entry = super::coverage::skipped_entry(found);
        if entry.is_gap() {
            // A link the scan does not follow is named by its own path, not
            // its target's.
            not_analyzed_files.push((found.path.display().to_string(), found.reason.to_string()));
        }
        ledger.record(entry);
    }
    for (label, reason, unit) in scope_rows {
        if is_named(config, &label) {
            report_named_unread(&label, &reason);
            named_files_unread = true;
        }
        not_analyzed_files.push((label.clone(), reason.clone()));
        let skipped = match unit {
            Unit::File => &mut skipped_files,
            Unit::Fragment => &mut skipped_fragments,
        };
        skip(skipped, label, reason, config.quiet_mode);
    }
    for entry in scope {
        ledger.record(entry);
    }

    // The planned files left to analyze, by index, in the order they are
    // analyzed: a file the session defers goes back among them.
    let mut remaining: std::collections::VecDeque<usize> = analyzed_files
        .iter()
        .enumerate()
        .filter(|(_, analyzed)| **analyzed)
        .map(|(idx, _)| idx)
        .collect();
    while let Some(idx) = remaining.pop_front() {
        let Some(file) = ordered_files.get(idx) else {
            continue;
        };
        // Print progress in batch mode so long-running files are discoverable.
        // Use stderr so JSON/YAML stdout remains valid when requested.
        if !config.quiet_mode {
            eprintln!(
                "  [{}/{}] analyzing {}",
                planned_count - remaining.len(),
                to_analyze,
                file.name
            );
        }

        let source = match read_source(&file.path, change.map(|range| range.head)) {
            Ok(content) => BatchSource::Text(content),
            // A file the change removes is reported from its text at the
            // base, when the session reports on removals.
            Err(ReadFailure::Removed(reason)) => {
                match change.map(|range| removed(session.as_mut(), &file.path, range)) {
                    Some(Ok(Some(removed))) => BatchSource::Removed(Box::new(removed)),
                    // The head holds no text of it to analyze, and the
                    // session compares no removal: listed, its removal the
                    // whole of its change.
                    Some(Ok(None)) | None => {
                        ledger.record(CoverageEntry::new(file.name.clone(), Coverage::Covered));
                        let label = file.name.clone();
                        skip(&mut skipped_files, label, reason, config.quiet_mode);
                        continue;
                    }
                    Some(Err(reason)) => {
                        render_failed_files.push(file.name.clone());
                        let base = change.map(|range| analyzer::At::base(range.base));
                        render_failed(
                            config,
                            &mut skipped_files,
                            &mut not_analyzed_files,
                            &mut render_completeness,
                            &file.name,
                            reason.clone(),
                        );
                        ledger.record(super::coverage::unread_entry(
                            file.name.clone(),
                            Unread::NotRendered {
                                at: base,
                                error: reason,
                            },
                        ));
                        continue;
                    }
                }
            }
            Err(ReadFailure::Unreadable(reason)) => {
                let shown = reason.to_string();
                if is_named(config, &file.name) {
                    report_named_unread(&file.name, &shown);
                    named_files_unread = true;
                }
                fail_unanalyzed(
                    &mut skipped_files,
                    &mut not_analyzed_files,
                    file.name.clone(),
                    shown,
                    config.quiet_mode,
                );
                ledger.record(super::coverage::unread_entry(file.name.clone(), reason));
                continue;
            }
        };

        // Whether the change's head holds the file, which its base may too.
        let at_head = match &source {
            BatchSource::Text(_) => true,
            BatchSource::Removed(_) => false,
        };
        // Render and analyze through the session, which applies the
        // analysis across files it planned for this batch.
        let analyzed = match source {
            BatchSource::Text(input) => {
                // Text that is not the file's bytes as written (a mark
                // removed, UTF-16 decoded).
                let had_bom = input.encoding != lexega_core::extract::SourceEncoding::Utf8;
                session.analyze_planned(idx, file, &input.text, had_bom)
            }
            BatchSource::Removed(removed) => {
                let (render, report) = *removed;
                Ok(PlannedAnalysis::Analyzed(render, report))
            }
        };
        let (render, mut report) = match analyzed {
            Ok(PlannedAnalysis::Analyzed(render, report)) => (render, report),
            Ok(PlannedAnalysis::Deferred) => {
                remaining.push_front(idx);
                session.order_remaining(remaining.make_contiguous());
                continue;
            }
            Err(FileFailure::Render(reason)) => {
                render_failed_files.push(file.name.clone());
                render_failed(
                    config,
                    &mut skipped_files,
                    &mut not_analyzed_files,
                    &mut render_completeness,
                    &file.name,
                    reason.clone(),
                );
                ledger.record(super::coverage::unread_entry(
                    file.name.clone(),
                    Unread::NotRendered {
                        at: None,
                        error: reason,
                    },
                ));
                continue;
            }
            Err(FileFailure::Analysis(reason)) => {
                fail_unanalyzed(
                    &mut skipped_files,
                    &mut not_analyzed_files,
                    file.name.clone(),
                    reason.clone(),
                    config.quiet_mode,
                );
                ledger.record(super::coverage::unread_entry(
                    file.name.clone(),
                    Unread::AnalysisFailed {
                        at: None,
                        error: reason,
                    },
                ));
                continue;
            }
        };

        config.run_identity.apply(&mut report);
        files_analyzed += 1;
        if !given.contains(file.name.as_str()) {
            added_analyzed.push(file.name.clone());
            added_macro_files.insert(file.name.clone(), render.macro_files.clone());
        }
        if analysis_depth.is_none() {
            analysis_depth = report.summary.analysis_depth.clone();
        }

        // In a review, the findings the change introduces: those the file's
        // base does not raise too. A base that cannot be compared leaves
        // every finding shown, and the coverage says why, unless the
        // comparison already says the base was not compared.
        let comparison = session.comparison_gaps(&file.name);
        let mut base_gap: Option<PartGap> = None;
        if let Some(range) = change.filter(|_| at_head) {
            let at = Some(analyzer::At::base(range.base));
            match leave_out_base(session.as_mut(), file, range, &mut report) {
                BaseCompared::Added => {}
                BaseCompared::Compared(left_out) => {
                    already_at_base.add(left_out);
                    report.summary.already_at_base = Some(left_out);
                }
                BaseCompared::Unread(reason) => {
                    base_gap = Some(PartGap::NotCompared {
                        at,
                        reason,
                        packages: Vec::new(),
                    });
                }
                BaseCompared::Uncompared(reason) => {
                    base_gap = Some(PartGap::FindingsNotCompared { at, reason });
                }
            }
            let said = comparison
                .iter()
                .flat_map(|compared| &compared.gaps)
                .any(|gap| matches!(gap, PartGap::NotCompared { .. }));
            if said {
                base_gap = None;
            }
        }
        // A change finding the head raises too is the head's.
        if change.is_some() {
            merge_change_findings(&mut report);
        }
        // What the report kept to compare with its base, no output reads.
        report.forget_raised();

        // What the file's analysis, and its comparison with its base, left
        // unchecked: its report lists it and its decision reads it.
        let entry = super::coverage::read_entry(
            &file.name,
            &report,
            render.render_error.as_deref(),
            comparison,
            base_gap,
        );
        let strict_refused = decide_on_gaps(
            &mut report,
            &entry,
            known_gaps.entry(&file.name),
            config.strict,
        );
        ledger.record(entry);

        // Stamp render completeness from this file's render artifacts. For the
        // analyze paths this restates what the core already derived (same
        // stats); for the cross-script arm the report came from the repo pass,
        // which never saw this render, so the stamp is load-bearing.
        if render.placeholders.total > 0 {
            if render.placeholders.high_impact == 0 {
                report.summary.render_completeness =
                    analyzer::RenderCompleteness::PartialLowImpactOnly;
            } else {
                report.summary.render_completeness = analyzer::RenderCompleteness::Partial;
            }
            report.summary.placeholders = Some(analyzer::PlaceholderSummary {
                total: render.placeholders.total,
                statements_impacted: 0,
                high_impact: render.placeholders.high_impact,
                low_impact: render.placeholders.low_impact,
                top_sources: render.placeholders.top_sources(),
                top_kinds: render.placeholders.top_kinds(),
            });
        }
        render_completeness =
            less_complete(render_completeness, &report.summary.render_completeness);

        // Set source file path for the report (use absolute path for easy navigation)
        report.source_file_path = dunce::canonicalize(&file.path)
            .map(|p| p.display().to_string())
            .ok()
            .or_else(|| Some(file.name.clone()));
        analysis_confidence = analysis_confidence.min(report.summary.analysis_confidence.clone());
        if report.summary.render_completeness == analyzer::RenderCompleteness::NotRendered {
            unrendered_files.push(file.name.clone());
        }

        let key = artifact_keys.key(&file.name);

        // The policy decides on every finding and context entry of the file;
        // --min-severity then filters what the batch shows and counts. The
        // report the decision names, beside it, holds what it decided on.
        let mut decision: Option<serde_json::Value> = None;
        if let Some(gate) = &gate {
            let outcome = gate.decide_in_batch(&BatchCase {
                sql: &render.sql,
                report: &report,
                file_path: Path::new(&file.name),
                artifact_key: &key,
                want_record: retain_files_json,
                strict: config.strict,
                strict_refused,
            });
            paths_decided.insert(file.name.clone());
            if policy_blocks(&outcome) {
                blocked_files.insert(file.name.clone());
                blocked_sources.extend(BlockedSource::of(&file.name, &outcome, &report));
            }
            report.set_place_actions(
                outcome
                    .places
                    .iter()
                    .map(|(entry, at, action)| (*entry, *at, action)),
            );
            decision = outcome.record;
        }
        if let Some(thresholds) = config.thresholds() {
            hidden.count(&report, thresholds);
            report.retain(|finding| thresholds.shows(finding));
        }

        let finding_count = report.findings.len();
        total_findings += finding_count;
        total_places += report
            .findings
            .iter()
            .map(analyzer::RuleMatch::place_count)
            .sum::<usize>();
        info_count += report.context.len();
        if finding_count > 0 {
            files_with_findings += 1;
        }

        // Aggregate statement counts (must sum to ledger_entries)
        total_statements_analyzed += report.summary.statements_analyzed;
        total_statements_skipped += report.summary.statements_skipped;
        unread_sqlcmd.extend(unread_sqlcmd_lines(Some(&file.name), &report));
        not_read.add(Some(&file.name), &report);
        total_jinja_blocks += report.summary.jinja_blocks;

        // Aggregate placeholder counts from render stats (has source/kind breakdown)
        // This supplements report.summary.placeholders which only has counts
        if render.placeholders.total > 0 {
            total_placeholders += render.placeholders.total;
            files_with_placeholders += 1;
            total_high_impact += render.placeholders.high_impact;
            total_low_impact += render.placeholders.low_impact;

            impacted_files.push((
                file.name.clone(),
                render.placeholders.total,
                render.placeholders.high_impact,
                render.placeholders.low_impact,
            ));

            // Aggregate by source from render stats
            for (source, count) in &render.placeholders.by_source {
                *placeholder_source_counts.entry(source.clone()).or_insert(0) += count;
            }

            // Aggregate by kind from render stats
            for (kind, count) in &render.placeholders.by_kind {
                *placeholder_kind_counts.entry(kind.clone()).or_insert(0) += count;
            }
        }

        let file_max = report.max_risk_level();
        if file_max > max_level {
            max_level = file_max;
        }

        // Aggregate findings by level and collect for combined report
        for finding in &report.findings {
            match finding.risk_level() {
                lexega_core::analyzer::RiskLevel::Critical => critical_count += 1,
                lexega_core::analyzer::RiskLevel::High => high_count += 1,
                lexega_core::analyzer::RiskLevel::Medium => medium_count += 1,
                lexega_core::analyzer::RiskLevel::Low => low_count += 1,
                // Context entries are not findings; `report.context` counts them.
                lexega_core::analyzer::RiskLevel::Info => {}
            }

            // Track violated rules (only for Policy findings)
            let lexega_core::analyzer::RuleMatch::Analysis(policy_finding) = finding;
            let entry = rule_counts
                .entry(policy_finding.matched_rule.clone())
                .or_insert_with(|| (policy_finding.finding_type.clone(), 0));
            entry.1 += occurrences(policy_finding);

            // Collect finding for the combined report, but only when a
            // combined surface (SARIF / gl-sast) will read it.
            if retain_all_findings {
                all_findings.push(finding.clone());
            }
        }

        // Track risky files
        if finding_count > 0 {
            risky_files.push((file.name.clone(), finding_count, file_max));
        }

        // Retain only what the selected outputs read from this file's
        // report — pre-built JSON fragments and per-file sections — never
        // the report itself.
        if retain_sections && (!report.findings.is_empty() || !report.context.is_empty()) {
            file_sections.push(FileSection {
                path: file.name.clone(),
                findings: report.findings.clone(),
                context: report.context.clone(),
            });
        }
        if retain_files_json {
            let result = match decision {
                Some(decision) => serde_json::json!({"report": report, "decision": decision}),
                None => serde_json::json!({"report": report}),
            };
            files_json.push(serde_json::json!({
                "file": file.name.clone(),
                "result": result,
            }));
        }
        if retain_per_file_json {
            // Each `per_file` entry of the batch artifact has the shape of
            // a single-file `--report-out <file>` report.
            per_file_json.push(serde_json::json!({
                "source_file": file.name.clone(),
                "report": report,
            }));
        }

        // Print summary per file in text mode (when not printing policy allow/block already)
        if !config.quiet_mode
            && !policy_enabled
            && (config.output_format == "text" || config.output_format == "both")
            && finding_count > 0
        {
            eprintln!(
                "  {} - {} finding(s), max: {}",
                file.name,
                finding_count,
                file_max.as_str().to_uppercase()
            );
        }
    }

    // Process embedded SQL fragments (from --scan-embedded), each in the
    // run's dialect, whatever call or cell it came from.
    for (frag_idx, fragment) in embedded_fragments.iter().enumerate() {
        // The report's evidence places the fragment by file and line; the
        // batch names it by file, line and column, so two fragments on one
        // line are two entries and two decision records.
        let source_name = format!(
            "{}:{}",
            fragment.origin_file.display(),
            fragment.origin.line
        );
        let display_name = fragment_name(fragment);
        let batch_idx = planned_count + frag_idx;

        if !config.quiet_mode {
            eprintln!(
                "  [{}/{}] analyzing {} (embedded {:?})",
                batch_idx + 1,
                to_analyze,
                display_name,
                fragment.embedding
            );
        }

        // Analyze the extracted SQL fragment as-is: fragments are never
        // rendered, and must not inherit the previous file's render state.
        // Each driver marker read as SQL, and each value the host fills, is
        // quoted as the host wrote it; a value it fills is not known.
        let fragment_render = RenderArtifacts {
            stand_ins: fragment.stand_ins.clone(),
            placeholder_spans: fragment.placeholders.clone(),
            ..RenderArtifacts::raw(fragment.sql.clone())
        };
        let origin = fragment.origin_file.display().to_string();
        let mut report = match session.analyze(&fragment_render, Some(&source_name)) {
            Ok(r) => r,
            Err(e) => {
                fail_unanalyzed(
                    &mut skipped_fragments,
                    &mut not_analyzed_files,
                    display_name,
                    e.clone(),
                    config.quiet_mode,
                );
                ledger.record(CoverageEntry::read(
                    origin,
                    vec![PartGap::EmbeddedNotRead {
                        line: fragment.origin.line,
                        column: fragment.origin.column,
                        cause: e,
                    }],
                    Vec::new(),
                ));
                continue;
            }
        };
        config.run_identity.apply(&mut report);
        report.forget_raised();
        files_analyzed += 1;
        // The fragment's statements not read whole, each at its line of the
        // file it came from.
        let lines = analyzer::LineIndex::new(&fragment.sql);
        let entry = super::coverage::fragment_entry(&origin, &report, |line| {
            lines
                .offset_at(&fragment.sql, line, 1)
                .map_or(fragment.origin.line, |offset| fragment.place(offset).line)
        });
        place_in_origin(&mut report, fragment);
        if analysis_depth.is_none() {
            analysis_depth = report.summary.analysis_depth.clone();
        }
        let strict_refused = decide_on_gaps(
            &mut report,
            &entry,
            known_gaps.entry(&origin),
            config.strict,
        );
        ledger.record(entry);

        // Each fragment is decided on its own, as a file is.
        let mut decision: Option<serde_json::Value> = None;
        if let Some(gate) = &gate {
            let outcome = gate.decide_in_batch(&BatchCase {
                sql: &fragment.sql,
                report: &report,
                file_path: &fragment.origin_file,
                artifact_key: &artifact_keys.key(&display_name),
                want_record: retain_files_json,
                strict: config.strict,
                strict_refused,
            });
            paths_decided.insert(origin.clone());
            if policy_blocks(&outcome) {
                blocked_files.insert(origin.clone());
                blocked_sources.extend(BlockedSource::of(&display_name, &outcome, &report));
            }
            report.set_place_actions(
                outcome
                    .places
                    .iter()
                    .map(|(entry, at, action)| (*entry, *at, action)),
            );
            decision = outcome.record;
        }
        if let Some(thresholds) = config.thresholds() {
            hidden.count(&report, thresholds);
            report.retain(|finding| thresholds.shows(finding));
        }

        let finding_count = report.findings.len();
        total_findings += finding_count;
        total_places += report
            .findings
            .iter()
            .map(analyzer::RuleMatch::place_count)
            .sum::<usize>();
        info_count += report.context.len();
        total_statements_analyzed += report.summary.statements_analyzed;
        total_statements_skipped += report.summary.statements_skipped;
        unread_sqlcmd.extend(unread_sqlcmd_lines(Some(&display_name), &report));
        not_read.add(Some(&display_name), &report);
        total_jinja_blocks += report.summary.jinja_blocks;

        if finding_count > 0 {
            hosts_with_findings.insert(origin.clone());
        }

        let file_max = report.max_risk_level();
        if file_max > max_level {
            max_level = file_max;
        }

        // Aggregate findings by level
        for finding in &report.findings {
            match finding.risk_level() {
                lexega_core::analyzer::RiskLevel::Critical => critical_count += 1,
                lexega_core::analyzer::RiskLevel::High => high_count += 1,
                lexega_core::analyzer::RiskLevel::Medium => medium_count += 1,
                lexega_core::analyzer::RiskLevel::Low => low_count += 1,
                // Context entries are not findings; `report.context` counts them.
                lexega_core::analyzer::RiskLevel::Info => {}
            }

            let lexega_core::analyzer::RuleMatch::Analysis(policy_finding) = finding;
            let entry = rule_counts
                .entry(policy_finding.matched_rule.clone())
                .or_insert_with(|| (policy_finding.finding_type.clone(), 0));
            entry.1 += occurrences(policy_finding);

            if retain_all_findings {
                all_findings.push(finding.clone());
            }
        }

        if finding_count > 0 {
            risky_files.push((display_name.clone(), finding_count, file_max));
        }

        // Same retention as the file loop above; fragments are marked
        // `embedded` in the json/yaml payload.
        if retain_sections && (!report.findings.is_empty() || !report.context.is_empty()) {
            file_sections.push(FileSection {
                path: display_name.clone(),
                findings: report.findings.clone(),
                context: report.context.clone(),
            });
        }
        if retain_files_json {
            let mut result = serde_json::json!({"report": report, "embedded": true});
            if let Some(decision) = decision {
                result["decision"] = decision;
            }
            files_json.push(serde_json::json!({
                "file": display_name.clone(),
                "result": result,
            }));
        }
        if retain_per_file_json {
            per_file_json.push(serde_json::json!({
                "source_file": report.source_file_path.clone().unwrap_or_else(|| display_name.clone()),
                "report": report,
            }));
        }

        if !config.quiet_mode
            && !policy_enabled
            && (config.output_format == "text" || config.output_format == "both")
            && finding_count > 0
        {
            eprintln!(
                "  {} - {} finding(s), max: {}",
                display_name,
                finding_count,
                file_max.as_str().to_uppercase()
            );
        }
    }

    // How this run's depth is reported, when it ran at reduced depth.
    let depth_note = analysis_depth.as_ref().map(|depth| ext.depth_note(depth));
    // What the run left undone that its findings do not show, so no report
    // reads it as all clear.
    let left_undone = run_notes(
        ext,
        session.as_ref(),
        unrendered_files.len(),
        render_failed_files.len(),
        change.is_some() && !nothing_changed,
    );
    // First, what the range changes of the files that govern the run, then
    // what comparing it found beside its findings.
    let mut run_notes = config.run_identity.scope.governing_notes();
    run_notes.extend(left_out_note);
    run_notes.extend(session.change_notes());
    run_notes.extend(left_undone);
    run_notes.extend(unread_sqlcmd_note(&unread_sqlcmd));
    if let Some(range) = change {
        run_notes.extend(range.sql_names.notes().iter().cloned());
    }
    // The project files outside the change that comparing it needed and
    // could not read, and each dbt project read in a dialect nothing named.
    for entry in session.change_coverage() {
        ledger.record_project_file(entry);
    }
    record_project_readings(&mut ledger, session.as_ref());

    // A run whose SQL files are all macro files analyzed nothing: no report
    // reads it at high confidence.
    if files_analyzed == 0 && !macro_files.is_empty() {
        analysis_confidence = analyzer::ConfidenceLevel::Low;
        run_notes.push(analyzed_nothing_note(macro_files.len(), run_paths));
    }
    // Each macro file is named in every report with why it was skipped and,
    // in a change, the models the session reviewed in its place that call
    // its macros: a changed macro file no model the run analyzed calls is a
    // gap.
    if change.is_some() {
        for model in session.changed_models_reached() {
            if !added_analyzed.contains(&model) {
                added_analyzed.push(model);
            }
        }
    }
    let reviewed_through: Vec<super::coverage::RenderedThrough> = match change {
        Some(_) => {
            // A file is reviewed through the macros its own render called
            // and, a model the change renders differently, those that
            // render it at either commit.
            let rerendered = session.rerendered_macro_files();
            added_analyzed
                .iter()
                .map(|path| {
                    let mut macro_files = rerendered.get(path).cloned().unwrap_or_default();
                    for file in added_macro_files.get(path).into_iter().flatten() {
                        if !macro_files.contains(file) {
                            macro_files.push(file.clone());
                        }
                    }
                    super::coverage::RenderedThrough {
                        path: path.clone(),
                        macro_files,
                    }
                })
                .collect()
        }
        None => Vec::new(),
    };
    if change.is_some() {
        super::coverage::follow_macros(&mut ledger, &reviewed_through);
    }
    if let Some(scope) = review {
        ledger.record_moves(scope.moved_from);
    }
    if ledger.gap_count() > 0 || !ledger.project_files().is_empty() {
        analysis_confidence = analysis_confidence.min(analyzer::ConfidenceLevel::Medium);
    }

    // Each path not fully checked that has no report of its own is decided
    // on what was read of it, nothing, its gap listed. Under a strict mode
    // that refuses it, its decision refuses it as the run fails.
    let strict_refusals = ledger.strict_refusals(config.strict);
    let mut gaps_decided = 0;
    if let Some(gate) = &gate {
        for entry in ledger.gaps() {
            if paths_decided.contains(&entry.path) {
                continue;
            }
            let mut report = analyzer::AnalysisReport::new();
            config.run_identity.apply(&mut report);
            report.record_coverage([entry]);
            not_analyzed_files.extend(
                (!not_analyzed_files
                    .iter()
                    .any(|(path, _)| *path == entry.path))
                .then(|| (entry.path.clone(), entry.reasons().join("; "))),
            );
            let outcome = gate.decide_in_batch(&BatchCase {
                sql: "",
                report: &report,
                file_path: Path::new(&entry.path),
                artifact_key: &artifact_keys.key(&entry.path),
                want_record: retain_files_json,
                strict: config.strict,
                strict_refused: entry.strict_refusals(config.strict).len(),
            });
            gaps_decided += 1;
            if policy_blocks(&outcome) {
                blocked_files.insert(entry.path.clone());
                blocked_sources.extend(BlockedSource::of(&entry.path, &outcome, &report));
            }
            if retain_files_json {
                let mut result = serde_json::json!({"report": report});
                if let Some(decision) = outcome.record {
                    result["decision"] = decision;
                }
                files_json.push(serde_json::json!({
                    "file": entry.path.clone(),
                    "result": result,
                }));
            }
        }
    }

    // A review with nothing decided, no file analyzed and no path left
    // unchecked, is decided once, for the range, on a report with nothing
    // in it, as `diff` decides one; the batch report holds that decision.
    let mut range_decision: Option<PolicyOutcome> = None;
    if planned_count == 0 && embedded_fragments.is_empty() && gaps_decided == 0 {
        if let (Some(gate), Some(range)) = (&gate, change) {
            let mut empty = analyzer::AnalysisReport::new();
            config.run_identity.apply(&mut empty);
            empty.record_coverage(ledger.project_files());
            range_decision = Some(gate.decide(&SourceCase {
                sql: &format!("review:{}..{}", range.base, range.head),
                report: &empty,
                scope_path: None,
                strict: config.strict,
                unrendered: None,
                strict_refused: strict_refusals.len(),
            }));
        }
    }
    let range_blocked = range_decision
        .as_ref()
        .is_some_and(|outcome| outcome.verdict == PolicyVerdict::Blocked);
    let macro_notes: Vec<(String, String)> = macro_files
        .iter()
        .map(|(path, reason)| {
            let calling = super::coverage::models_calling(path, &reviewed_through);
            (path.clone(), macro_file_note(reason, &calling))
        })
        .collect();
    let note_of: std::collections::BTreeMap<&str, &str> = macro_notes
        .iter()
        .map(|(path, note)| (path.as_str(), note.as_str()))
        .collect();
    // A macro file is checked through the models that call it: skipped as
    // statements, never unchecked.
    let reviewed_macros: std::collections::BTreeSet<&str> = macro_files
        .iter()
        .filter(|(path, _)| !super::coverage::models_calling(path, &reviewed_through).is_empty())
        .map(|(path, _)| path.as_str())
        .collect();
    let files_with_findings = files_with_findings + hosts_with_findings.len();
    let not_analyzed_count = skipped_files
        .iter()
        .filter(|(path, _)| !reviewed_macros.contains(path.as_str()))
        .count();
    for (path, reason) in skipped_files.iter_mut() {
        if let Some(note) = note_of.get(path.as_str()) {
            *reason = (*note).to_string();
        }
    }

    // What SARIF and GitLab reports note of the run: its notes, then what
    // it did not fully check.
    let mut tool_notes = run_notes.clone();
    tool_notes.extend(super::coverage::run_note(&ledger, run_paths, ext));
    tool_notes.extend(already_at_base_sentences(already_at_base));

    // Sort risky files by severity (descending), then by count (descending)
    // This must happen before format-specific output so all formats see the same order
    risky_files.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));

    // Map connected-set results (batch indices) to file paths and build the
    // shared JSON view once — reused by every structured output and the text
    // summary. Null when the batch was not analyzed as a connected set.
    let connected = session.connected_set();
    let cs_path = |i: usize| ordered_files.get(i).map(|file| file.name.as_str());
    let cs_paths =
        |idxs: &[usize]| -> Vec<&str> { idxs.iter().filter_map(|&i| cs_path(i)).collect() };
    let cross_script_json: serde_json::Value = match connected {
        Some(set) => {
            let hazards: Vec<serde_json::Value> = set
                .hazards
                .iter()
                .map(|h| match h {
                    OrderingHazard::CircularDependency { files } => serde_json::json!({
                        "kind": "circular_dependency",
                        "files": cs_paths(files),
                    }),
                    OrderingHazard::MultipleWriters { object, files } => serde_json::json!({
                        "kind": "written_by_multiple_files",
                        "object": object,
                        "files": cs_paths(files),
                    }),
                })
                .collect();
            let read_after: Vec<serde_json::Value> = set
                .read_after
                .iter()
                .map(|moved| {
                    serde_json::json!({
                        "file": cs_path(moved.file),
                        "after": cs_path(moved.after),
                        "object": moved.object,
                    })
                })
                .collect();
            serde_json::json!({
                "dependency_order": cs_paths(&set.order),
                "read_after": read_after,
                "hazards": hazards,
            })
        }
        None => serde_json::Value::Null,
    };

    // The text report: written to stdout after any JSON report, whatever
    // -q says (it quiets progress only).
    let mut text = String::new();
    // Where each finding's evidence is listed, how many places: --detail
    // lists every one.
    let places = places_listed(config.detail_mode);
    if !nothing_changed && (config.output_format == "text" || config.output_format == "both") {
        outln!(text);
        // A run at reduced depth is not titled for the analysis it lacks.
        outln!(
            text,
            "{}",
            if depth_note.is_some() {
                "Batch Analysis Summary"
            } else {
                "Batch Semantic Analysis Summary"
            }
        );
        outln!(text, "==================");
        outln!(
            text,
            "Files processed: {}/{}",
            total - skipped_files.len(),
            total
        );
        outln!(text, "Files skipped: {}", skipped_files.len());
        if fragments_total > 0 {
            outln!(
                text,
                "SQL fragments read: {}/{}",
                fragments_total - skipped_fragments.len(),
                fragments_total
            );
        }
        if !skipped_fragments.is_empty() {
            outln!(text, "\nFragments not read:");
            for (reason, places) in skips_by_reason(&skipped_fragments) {
                match places.as_slice() {
                    [place] => outln!(text, "  - {}: {}", place, reason),
                    several if config.detail_mode => {
                        for place in several {
                            outln!(text, "  - {}: {}", place, reason);
                        }
                    }
                    several => outln!(text, "  - {} fragments: {}", several.len(), reason),
                }
            }
        }
        if !skipped_files.is_empty() {
            outln!(text, "\nSkipped files:");
            // A reason several files share is said once; --detail lists each.
            for (reason, paths) in skips_by_reason(&skipped_files) {
                match paths.as_slice() {
                    [path] => outln!(text, "  - {}: {}", path, reason),
                    several if config.detail_mode => {
                        for path in several {
                            outln!(text, "  - {}: {}", path, reason);
                        }
                    }
                    several => outln!(text, "  - {} files: {}", several.len(), reason),
                }
            }
        }
        text.push_str(&super::coverage::text(&ledger, run_paths, ext));
        outln!(text);
        if let Some(set) = connected {
            outln!(
                text,
                "Cross-script: {} scripts analyzed as a connected set, in the order of their paths",
                set.order.len()
            );
            // One file may wait for several; each is listed once.
            let mut moved: Vec<&ReadAfter> = set.read_after.iter().collect();
            moved.dedup_by_key(|moved| moved.file);
            if !moved.is_empty() {
                outln!(
                    text,
                    "  {} file{} read after a later file that creates a table or view it uses:",
                    moved.len(),
                    if moved.len() == 1 { "" } else { "s" }
                );
                for moved in moved.iter().take(READ_AFTER_LISTED) {
                    if let (Some(file), Some(after)) = (cs_path(moved.file), cs_path(moved.after)) {
                        outln!(text, "    {file} after {after} ('{}')", moved.object);
                    }
                }
                if let Some(more @ 1..) = moved.len().checked_sub(READ_AFTER_LISTED) {
                    outln!(text, "    … and {more} more, listed in the JSON report");
                }
            }
            if set.hazards.is_empty() {
                outln!(text, "  no ordering hazards");
            } else {
                for h in &set.hazards {
                    match h {
                        OrderingHazard::CircularDependency { files } => {
                            outln!(
                                text,
                                "  ⚠ circular dependency, read in the order of their paths: {}",
                                cs_paths(files).join(", ")
                            )
                        }
                        OrderingHazard::MultipleWriters { object, files } => {
                            outln!(
                                text,
                                "  ⚠ '{}' written by multiple files: {}",
                                object,
                                cs_paths(files).join(", ")
                            )
                        }
                    }
                }
            }
            outln!(text);
        }
        // Simple, trust-building output
        outln!(
            text,
            "Analyzed: {} SQL statements",
            total_statements_analyzed
        );
        if total_jinja_blocks > 0 {
            outln!(
                text,
                "Template blocks, not SQL statements: {}",
                total_jinja_blocks
            );
        }
        if let Some(line) = not_rendered_line(unrendered_files.len(), render_failed_files.len()) {
            outln!(text, "Templates not rendered: {}", line);
        }
        // Placeholder/taint tracking - show when templates had runtime-dependent values
        if config.render_diagnostics != RenderDiagnosticsLevel::None && total_placeholders > 0 {
            outln!(
                text,
                "Placeholders: {} ({} files) - runtime-dependent values",
                total_placeholders,
                files_with_placeholders
            );
            outln!(
                text,
                "  High-impact: {}, Low-impact: {}",
                total_high_impact,
                total_low_impact
            );

            if config.render_diagnostics >= RenderDiagnosticsLevel::Impacted {
                let mut files_sorted = impacted_files.clone();
                files_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                outln!(text, "  Top impacted files:");
                for (path, total, high, low) in files_sorted.into_iter().take(10) {
                    outln!(
                        text,
                        "    - {}: {} (high {}, low {})",
                        path,
                        total,
                        high,
                        low
                    );
                }
            }

            if config.render_diagnostics >= RenderDiagnosticsLevel::All {
                let mut sources: Vec<_> = placeholder_source_counts.iter().collect();
                sources.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
                if !sources.is_empty() {
                    outln!(text, "  Top placeholder sources:");
                    for (source, count) in sources.into_iter().take(5) {
                        outln!(text, "    - {} ({})", source, count);
                    }
                }

                let mut kinds: Vec<_> = placeholder_kind_counts.iter().collect();
                kinds.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
                if !kinds.is_empty() {
                    outln!(text, "  Top placeholder kinds:");
                    for (kind, count) in kinds.into_iter().take(5) {
                        outln!(text, "    - {} ({})", kind, count);
                    }
                }
            }

            if config.render_diagnostics >= RenderDiagnosticsLevel::Summary {
                outln!(text, "  Note: To reduce placeholders, provide --catalog, --dbt-project, or --var settings.");
            }
        }
        // The statements not read whole, by what became of each.
        for line in not_read.lines() {
            outln!(text, "{}: {} ({})", line.label, line.count, line.meaning);
            for place in line.places {
                outln!(text, "  {}", place);
            }
        }
        if let Some(note) = &depth_note {
            outln!(text, "Note: {}", note);
        }
        for note in &run_notes {
            outln!(text, "Note: {}", note);
        }
        outln!(text, "Files with findings: {}", files_with_findings);
        outln!(
            text,
            "Total findings: {}",
            super::output::findings_and_places(total_findings, total_places)
        );
        for line in config
            .thresholds()
            .map(|thresholds| hidden.sentences(thresholds))
            .unwrap_or_default()
        {
            outln!(text, "{}", line);
        }
        for line in already_at_base_sentences(already_at_base) {
            outln!(text, "{}", line);
        }
        if info_count > 0 {
            outln!(text, "Context: {}", info_count);
        }
        if total_findings > 0 {
            outln!(
                text,
                "  By level: {} CRITICAL, {} HIGH, {} MEDIUM, {} LOW",
                critical_count,
                high_count,
                medium_count,
                low_count
            );
        }
        if files_with_findings > 0 {
            outln!(
                text,
                "Average findings per file: {:.1}",
                total_findings as f64 / files_with_findings as f64
            );
        }
        outln!(
            text,
            "Highest risk level: {}",
            highest_risk(total_findings, max_level, &run_notes)
        );
        if policy_enabled {
            outln!(text, "Files blocked by policy: {}", blocked_files.len());
        }

        // Top 5 risky files (already sorted above)
        if !risky_files.is_empty() {
            outln!(text);
            outln!(text, "Top risky files:");
            for (path, count, level) in risky_files.iter().take(5) {
                outln!(
                    text,
                    "  {} - {} finding(s), max {}",
                    path,
                    count,
                    level.as_str().to_uppercase()
                );
            }
        }

        // Top 5 matched rules
        if !rule_counts.is_empty() {
            let mut rules: Vec<_> = rule_counts.iter().collect();
            rules.sort_by(|a, b| (b.1).1.cmp(&(a.1).1).then_with(|| a.0.cmp(b.0)));
            outln!(text);
            outln!(text, "Top Matched Rules:");
            for (rule, (_, count)) in rules.iter().take(5) {
                outln!(text, "  {} - {} occurrence(s)", rule, count);
            }
        }

        // Each file's findings and context entries.
        if !file_sections.is_empty() {
            let plain = super::color::Palette::resolve(super::color::ColorChoice::Never);
            outln!(text);
            outln!(text, "{}", sections_title(&file_sections));
            outln!(
                text,
                "══════════════════════════════════════════════════════════════"
            );
            for section in &file_sections {
                outln!(text);
                let findings = section.findings.len();
                let context = if section.context.is_empty() {
                    String::new()
                } else {
                    format!(", {} context", section.context.len())
                };
                outln!(
                    text,
                    "── {} ({} finding{}{})",
                    section.path,
                    findings,
                    if findings == 1 { "" } else { "s" },
                    context
                );
                write_text_entries(&mut text, &section.findings, places, &plain);
                if !section.context.is_empty() {
                    outln!(text, "  Context:");
                    write_text_entries(&mut text, &section.context, places, &plain);
                }
            }
        }
    } // end text summary block

    // Accounting invariant: ledger_entries == sql_analyzed + sql_unrecognized + jinja_blocks
    // This must always reconcile perfectly - any mismatch indicates a bug
    let ledger_entries_total =
        total_statements_analyzed + total_statements_skipped + total_jinja_blocks;

    // Build top placeholder sources (sorted by count)
    let top_sources: Vec<_> = {
        let mut sources: Vec<_> = placeholder_source_counts.iter().collect();
        sources.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        sources
            .iter()
            .take(5)
            .map(|(source, count)| serde_json::json!({ "source": source, "count": count }))
            .collect()
    };

    // Build top placeholder kinds (sorted by count)
    let top_kinds: Vec<_> = {
        let mut kinds: Vec<_> = placeholder_kind_counts.iter().collect();
        kinds.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        kinds
            .iter()
            .take(5)
            .map(|(kind, count)| serde_json::json!({ "kind": kind, "count": count }))
            .collect()
    };

    // Guidance message (only when placeholders present and verbosity wants it)
    let placeholder_guidance = if config.render_diagnostics >= RenderDiagnosticsLevel::Summary
        && total_placeholders > 0
    {
        Some("To reduce placeholders, provide --catalog for schema metadata, --dbt-project with --load-macros, or --var settings. Placeholders come from macros requiring database introspection; Lexega runs offline by default.")
    } else {
        None
    };

    // Top impacted files - ALWAYS show when there are placeholders (useful for triage)
    let top_impacted_files: Vec<_> = if total_placeholders > 0 {
        let mut files_sorted = impacted_files.clone();
        files_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        files_sorted
            .into_iter()
            .take(10)
            .map(|(path, total, high, low)| {
                serde_json::json!({
                    "path": path,
                    "total": total,
                    "high_impact": high,
                    "low_impact": low
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    // Built once, shared verbatim by the three batch payload surfaces
    // (report artifact, json stdout, yaml stdout) so their shapes cannot
    // drift apart.
    let top_matched_rules: Vec<serde_json::Value> = {
        let mut rules: Vec<_> = rule_counts.iter().collect();
        rules.sort_by(|a, b| (b.1).1.cmp(&(a.1).1).then_with(|| a.0.cmp(b.0)));
        rules
            .iter()
            .take(5)
            .map(|(rule, (name, count))| {
                serde_json::json!({
                    "rule": rule,
                    "name": name,
                    "count": count
                })
            })
            .collect()
    };
    let skipped_files_json: Vec<serde_json::Value> = skipped_files
        .iter()
        .map(|(path, reason)| serde_json::json!({ "path": path, "reason": reason }))
        .collect();
    let top_risky_files_json: Vec<serde_json::Value> = risky_files
        .iter()
        .take(5)
        .map(|(path, count, level)| {
            serde_json::json!({
                "path": path,
                "finding_count": count,
                "max_risk_level": level.as_str()
            })
        })
        .collect();
    let mut batch_summary = serde_json::json!({
        // === FILE COUNTS ===
        "files_total": total,
        "files_processed": total - skipped_files.len(),
        "files_skipped": skipped_files.len(),
        "files_with_findings": files_with_findings,
        // The fragments of SQL embedded files hold, counted apart.
        "fragments": {
            "total": fragments_total,
            "read": fragments_total - skipped_fragments.len(),
            "not_read": skipped_fragments
                .iter()
                .map(|(place, reason)| serde_json::json!({ "place": place, "reason": reason }))
                .collect::<Vec<_>>(),
        },

        // === STATEMENT LEDGER (accounting invariant: ledger = sql + jinja) ===
        "statements": {
            "ledger_total": ledger_entries_total,
            "sql_total": total_statements_analyzed + total_statements_skipped,
            "sql_analyzed": total_statements_analyzed,
            "sql_unrecognized": total_statements_skipped,
            "jinja_blocks": total_jinja_blocks,
        },

        // === findings ===
        "findings": {
            "total_reported": total_findings,
            "by_level": {
                "critical": critical_count,
                "high": high_count,
                "medium": medium_count,
                "low": low_count
            },
            // None where nothing was found.
            "max_level": (total_findings > 0).then(|| max_level.as_str()),
        },

        // === RENDERING (placeholder taint tracking) ===
        "rendering": {
            "completeness": render_completeness,
            "files_not_rendered": unrendered_files.len() + render_failed_files.len(),
            "files_render_failed": render_failed_files.len(),
            "placeholders_total": total_placeholders,
            "placeholders_high_impact": total_high_impact,
            "placeholders_low_impact": total_low_impact,
            "files_with_placeholders": files_with_placeholders,
            "top_impacted_files": top_impacted_files.clone(),
            "top_sources": if config.render_diagnostics >= RenderDiagnosticsLevel::All { top_sources.clone() } else { Vec::new() },
            "top_kinds": if config.render_diagnostics >= RenderDiagnosticsLevel::All { top_kinds.clone() } else { Vec::new() },
            "guidance": placeholder_guidance,
        },

        // === POLICY ===
        "policy_enabled": policy_enabled,
        "files_blocked": blocked_files.len(),

        // === CROSS-SCRIPT (null unless a non-dbt directory was analyzed as a set) ===
        "cross_script": cross_script_json.clone(),

        // === WHAT THE RUN LEFT UNDONE (unrendered templates, a change not
        // compared) AND WHAT THE CHANGE EDITS OF THE FILES GOVERNING IT ===
        "notes": run_notes.clone(),

        // === EVERY PATH IN SCOPE, ANALYZED OR LISTED WITH WHY ===
        "coverage": super::coverage::json(&ledger),

        // === WHAT --min-severity AND --min-change-severity LEFT OUT ===
        "below_threshold": config
            .thresholds()
            .map_or(serde_json::Value::Null, |thresholds| hidden.json(thresholds)),
    });
    if let Some(depth) = &analysis_depth {
        batch_summary["analysis_depth"] = serde_json::json!(depth);
    }
    // In a review, what the files' bases raise too, left out.
    if change.is_some() {
        batch_summary["already_at_base"] = serde_json::json!(already_at_base);
    }
    // The decision a review that analyzed no file made for its range.
    if let Some(record) = range_decision.and_then(|outcome| outcome.record) {
        batch_summary["range_decision"] = record;
    }
    // Write combined batch report if report_out is provided (like init/review commands)
    if config.report_out.is_some() {
        let summary_data = serde_json::json!({
            "engine_version": env!("CARGO_PKG_VERSION"),
            "run_scope": config.run_identity.scope.clone(),
            "repo": config.run_identity.repo.clone(),
            "run_id": config.run_identity.run_id.clone(),
            "batch_summary": batch_summary.clone(),
            "skipped_files": skipped_files_json.clone(),
            "top_risky_files": top_risky_files_json.clone(),
            "top_matched_rules": top_matched_rules.clone(),
            // Per-file payload: identical shape to what a single-file
            // `--report-out <file>` would produce, packaged into a single
            // batch artifact, so a reader gets a row per file from one
            // batch_summary.json instead of N individual reports. Built in
            // the batch loop; empty for a SARIF artifact, which never reads
            // it.
            "per_file": per_file_json,
        });

        let risk_out = match config.report_out {
            Some(path) => path,
            None => {
                eprintln!("Error: report output path is required for batch summary output");
                process::exit(1);
            }
        };

        // Build combined AnalysisReport for format conversion (like init command)
        let mut combined_report = lexega_core::analyzer::AnalysisReport::new();
        combined_report.summary.total_reported_findings = total_findings;
        combined_report.summary.critical_count = critical_count;
        combined_report.summary.high_count = high_count;
        combined_report.summary.medium_count = medium_count;
        combined_report.summary.low_count = low_count;
        combined_report.summary.info_count = info_count;
        combined_report.summary.statements_analyzed = total_statements_analyzed;
        combined_report.summary.statements_skipped = total_statements_skipped;
        combined_report.summary.jinja_blocks = total_jinja_blocks;
        combined_report.summary.analysis_depth = analysis_depth.clone();
        combined_report.summary.render_completeness = render_completeness.clone();
        combined_report.summary.analysis_confidence = analysis_confidence.clone();
        // Only the SARIF and gl-sast stdout blocks can still read
        // all_findings after this point, so move unless one is active.
        combined_report.findings = if matches!(config.output_format, "sarif" | "gl-sast") {
            all_findings.clone()
        } else {
            std::mem::take(&mut all_findings)
        };

        let effective_format = config.report_artifact_format;
        let git_root = super::git::get_git_repo_root()
            .and_then(|p| p.to_str().map(String::from))
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .and_then(|p| p.to_str().map(String::from))
            });
        let written = write_report_artifact(
            effective_format,
            &combined_report,
            &summary_data,
            risk_out,
            "batch_summary",
            &ToolRun {
                unrendered_files: &unrendered_files,
                skipped_files: &not_analyzed_files,
                macro_files: &macro_notes,
                run_notes: &tool_notes,
                ..tool_run(ext, git_root.as_deref(), depth_note.as_deref())
            },
        );
        eprintln!("\n✓ Batch summary written to {}", written);
    }

    // Batch SARIF / GitLab SAST to stdout, as a single file's: SARIF is on
    // standard output unless `--report-out` delivers it.
    if config.output_format == "sarif" && artifact_format != Some(ReportArtifactFormat::Sarif) {
        let mut combined_report = lexega_core::analyzer::AnalysisReport::new();
        // Last reader of all_findings on this path — move, don't clone.
        combined_report.findings = std::mem::take(&mut all_findings);
        combined_report.summary.render_completeness = render_completeness.clone();
        combined_report.summary.analysis_confidence = analysis_confidence.clone();
        let git_root = super::git::get_git_repo_root()
            .and_then(|p| p.to_str().map(String::from))
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .and_then(|p| p.to_str().map(String::from))
            });
        let sarif_report = lexega_core::analyzer::to_sarif(
            &combined_report,
            &ToolRun {
                unrendered_files: &unrendered_files,
                skipped_files: &not_analyzed_files,
                macro_files: &macro_notes,
                run_notes: &tool_notes,
                ..tool_run(ext, git_root.as_deref(), depth_note.as_deref())
            },
        );
        match serde_json::to_string_pretty(&sarif_report) {
            Ok(json) => println!("{}", json),
            Err(e) => {
                eprintln!("Error serializing SARIF report: {}", e);
                process::exit(1);
            }
        }
    }

    if config.output_format == "gl-sast" {
        let mut combined_report = lexega_core::analyzer::AnalysisReport::new();
        // Last reader of all_findings on this path — move, don't clone.
        combined_report.findings = std::mem::take(&mut all_findings);
        combined_report.summary.render_completeness = render_completeness.clone();
        combined_report.summary.analysis_confidence = analysis_confidence.clone();
        let gl_report = lexega_core::analyzer::to_gl_sast(
            &combined_report,
            &ToolRun {
                unrendered_files: &unrendered_files,
                skipped_files: &not_analyzed_files,
                macro_files: &macro_notes,
                run_notes: &tool_notes,
                ..tool_run(ext, None, depth_note.as_deref())
            },
        );
        match serde_json::to_string_pretty(&gl_report) {
            Ok(json) => println!("{}", json),
            Err(e) => {
                eprintln!("Error serializing GitLab SAST report: {}", e);
                process::exit(1);
            }
        }
    }

    // Markdown batch summary, built for whichever surface reads it: the
    // `markdown` output format and the pull-request comment.
    let markdown: Option<String> = if !nothing_changed
        && (config.output_format == "markdown" || config.capture_markdown)
    {
        let mut md = String::new();
        // Markdown batch summary for PR comments. A run the policy blocked is
        // headed as blocked, whatever the levels shown.
        let policy_blocked = policy_enabled && (!blocked_files.is_empty() || range_blocked);
        let risk_emoji = if policy_blocked {
            "⛔"
        } else if critical_count > 0 {
            "🔴"
        } else if high_count > 0 {
            "🟠"
        } else if medium_count > 0 {
            "🟡"
        } else if !run_notes.is_empty()
            || ledger.gap_count() > 0
            || !ledger.project_files().is_empty()
        {
            // Not all clear: the notes and the coverage say what was not
            // checked.
            "⚠️"
        } else {
            "🟢"
        };

        outln!(md, "## {} Batch Analysis Summary", risk_emoji);
        outln!(md);
        let findings_shown = match config.thresholds().filter(|_| hidden.hid_any()) {
            Some(thresholds) if thresholds.change == thresholds.findings => format!(
                "**{} findings at or above {}**",
                total_findings,
                thresholds.findings.as_str()
            ),
            Some(thresholds) => format!(
                "**{} findings at or above {}, change findings at or above {}**",
                total_findings,
                thresholds.findings.as_str(),
                thresholds.change.as_str()
            ),
            None => format!("**{} total findings**", total_findings),
        };
        outln!(
            md,
            "**{} files analyzed** | **{} with findings** | {}",
            total - skipped_files.len(),
            files_with_findings,
            findings_shown
        );
        outln!(md);
        for line in config
            .thresholds()
            .map(|thresholds| hidden.markdown(thresholds))
            .unwrap_or_default()
            .into_iter()
            .chain(already_at_base_sentences(already_at_base))
        {
            outln!(md, "{}", line);
            outln!(md);
        }
        md.push_str(&super::coverage::markdown(&ledger, run_paths, ext));
        if policy_enabled {
            outln!(md, "**Files blocked by policy: {}**", blocked_files.len());
            outln!(md);
            if !blocked_sources.is_empty() {
                outln!(md, "| Blocked file | Rule | Reason |");
                outln!(md, "|------|------|--------|");
                // A row per rule the file is blocked on; one with no rule
                // where nothing a rule raised blocked it.
                for blocked in &blocked_sources {
                    if blocked.by.rules.is_empty() {
                        outln!(
                            md,
                            "| `{}` | — | {} |",
                            blocked.path,
                            markdown_cell(&blocked.by.reason)
                        );
                    }
                    for (rule, message) in blocked.by.rules.iter().zip(&blocked.messages) {
                        let reason = rule
                            .description
                            .as_deref()
                            .or(message.as_deref())
                            .unwrap_or(&blocked.by.reason);
                        let reason = match rule.exceptions_missed.is_empty() {
                            true => reason.to_string(),
                            false => format!(
                                "{reason} No exception applies: {}.",
                                rule.exceptions_missed.join("; ")
                            ),
                        };
                        outln!(
                            md,
                            "| `{}` | `{}` | {} |",
                            blocked.path,
                            rule.rule_id,
                            markdown_cell(&reason)
                        );
                    }
                }
                outln!(md);
            }
        }
        if not_analyzed_count > 0 {
            outln!(
                md,
                "**{} file(s) not analyzed** — listed under Analysis Transparency.",
                not_analyzed_count
            );
            outln!(md);
        }
        if !skipped_fragments.is_empty() {
            outln!(
                md,
                "**{} SQL fragment(s) not read** — listed under Analysis Transparency.",
                skipped_fragments.len()
            );
            outln!(md);
        }
        if let Some(note) = &depth_note {
            outln!(md, "**Note**: {}", note);
            outln!(md);
        }
        for note in &run_notes {
            outln!(md, "**Note**: {}", note);
            outln!(md);
        }

        // Finding summary
        if total_findings > 0 || info_count > 0 {
            outln!(md, "| Level | Count |");
            outln!(md, "|-------|-------|");
            if critical_count > 0 {
                outln!(md, "| 🔴 Critical | {} |", critical_count);
            }
            if high_count > 0 {
                outln!(md, "| 🟠 High | {} |", high_count);
            }
            if medium_count > 0 {
                outln!(md, "| 🟡 Medium | {} |", medium_count);
            }
            if low_count > 0 {
                outln!(md, "| 🟢 Low | {} |", low_count);
            }
            if info_count > 0 {
                outln!(md, "| ℹ️ Context | {} |", info_count);
            }
            outln!(md);
        }

        // Top risky files
        if !risky_files.is_empty() {
            outln!(md, "### Top Risky Files");
            outln!(md);
            outln!(md, "| File | Findings | Max Level |");
            outln!(md, "|------|---------|-----------|");
            for (path, count, level) in risky_files.iter().take(10) {
                let level_icon = risk_icon(*level);
                outln!(
                    md,
                    "| `{}` | {} | {} {} |",
                    path,
                    count,
                    level_icon,
                    level.as_str()
                );
            }
            outln!(md);
        }

        // Top matched rules
        if !rule_counts.is_empty() {
            outln!(md, "### Top Matched Rules");
            outln!(md);
            outln!(md, "| Rule | Occurrences |");
            outln!(md, "|------|-------------|");
            let mut rules: Vec<_> = rule_counts.iter().collect();
            rules.sort_by(|a, b| (b.1).1.cmp(&(a.1).1).then_with(|| a.0.cmp(b.0)));
            for (rule, (_, count)) in rules.iter().take(5) {
                outln!(md, "| `{}` | {} |", rule, count);
            }
            outln!(md);
        }

        // Transparency section
        outln!(md, "<details>");
        outln!(md, "<summary>🔍 Analysis Transparency</summary>");
        outln!(md);
        outln!(md, "| Metric | Value |");
        outln!(md, "|--------|-------|");
        outln!(
            md,
            "| Files Processed | {}/{} |",
            total - skipped_files.len(),
            total
        );
        outln!(md, "| SQL Statements | {} |", total_statements_analyzed);
        if total_jinja_blocks > 0 {
            outln!(
                md,
                "| Template blocks, not SQL statements | {} |",
                total_jinja_blocks
            );
        }
        if let Some(line) = not_rendered_line(unrendered_files.len(), render_failed_files.len()) {
            outln!(md, "| Templates not rendered | {} |", line);
        }
        for line in not_read.lines() {
            outln!(md, "| {} ({}) | {} |", line.label, line.meaning, line.count);
        }
        if total_placeholders > 0 {
            outln!(
                md,
                "| Placeholders | {} ({} high-impact) |",
                total_placeholders,
                total_high_impact
            );
        }
        outln!(md);

        // --render-diagnostics, at the levels the text summary prints.
        if config.render_diagnostics >= RenderDiagnosticsLevel::Impacted && total_placeholders > 0 {
            let mut files_sorted = impacted_files.clone();
            files_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            outln!(md, "**Top impacted files:**");
            for (path, total, high, low) in files_sorted.into_iter().take(10) {
                outln!(md, "- `{}`: {} (high {}, low {})", path, total, high, low);
            }
            outln!(md);
        }
        if config.render_diagnostics >= RenderDiagnosticsLevel::All && total_placeholders > 0 {
            for (title, counts) in [
                ("Top placeholder sources", &placeholder_source_counts),
                ("Top placeholder kinds", &placeholder_kind_counts),
            ] {
                let mut sorted: Vec<_> = counts.iter().collect();
                sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
                if !sorted.is_empty() {
                    outln!(md, "**{}:**", title);
                    for (name, count) in sorted.into_iter().take(5) {
                        outln!(md, "- {} ({})", name, count);
                    }
                    outln!(md);
                }
            }
        }
        if let Some(guidance) = placeholder_guidance {
            outln!(md, "_{}_", guidance);
            outln!(md);
        }

        if !skipped_files.is_empty() {
            outln!(md, "**Skipped Files ({}):**", skipped_files.len());
            for (path, reason) in skipped_files.iter().take(5) {
                outln!(md, "- `{}`: {}", path, reason);
            }
            if skipped_files.len() > 5 {
                outln!(md, "- *...and {} more*", skipped_files.len() - 5);
            }
            outln!(md);
        }

        outln!(md, "</details>");

        // Each file's findings and context entries; --detail lists every
        // place of each one.
        if !file_sections.is_empty() {
            outln!(md);
            outln!(md, "### {}", sections_title(&file_sections));
            outln!(md);
            let places = places_listed(config.detail_mode);
            for section in &file_sections {
                outln!(md, "#### `{}`", section.path);
                outln!(md);
                let note =
                    |place: &analyzer::RiskEvidence| session.place_note(&section.path, place);
                write_markdown_entries(&mut md, "Finding", &section.findings, places, &note);
                if !section.context.is_empty() {
                    outln!(md, "**ℹ️ Context ({})**", section.context.len());
                    outln!(md);
                    write_markdown_entries(&mut md, "Context", &section.context, places, &note);
                }
            }
        }
        Some(md)
    } else {
        None
    };

    if config.output_format == "json"
        || config.output_format == "both"
        || config.output_format == "yaml"
    {
        // One document, printed as JSON or as YAML.
        let document = serde_json::json!({
            "engine_version": env!("CARGO_PKG_VERSION"),
            "batch_summary": batch_summary.clone(),
            "skipped_files": skipped_files_json.clone(),
            "top_risky_files": top_risky_files_json.clone(),
            "top_matched_rules": top_matched_rules.clone(),
            "files": files_json
        });
        if config.output_format == "yaml" {
            match super::io::yaml_text(&document) {
                Ok(yaml) => print!("{}", yaml),
                Err(e) => {
                    eprintln!("Error serializing batch report to YAML: {}", e);
                    process::exit(1);
                }
            }
        } else {
            let json_output_pretty = serde_json::to_string_pretty(&document).unwrap_or_else(|e| {
                eprintln!("Error serializing batch JSON output: {}", e);
                process::exit(1);
            });
            println!("{}", json_output_pretty);
        }
    } else if config.output_format == "markdown" {
        if let Some(md) = &markdown {
            print!("{}", md);
        }
    }
    if !text.is_empty() {
        if config.output_format == "both" {
            println!("\n---\n");
        }
        print!("{}", text);
    }

    // The strict mode decides on the ledger alone: every refusal is said,
    // and any fails the run.
    super::coverage::print_strict_refusals(&strict_refusals);
    let exit_code = if policy_enabled && (!blocked_files.is_empty() || range_blocked) {
        2
    } else if !strict_refusals.is_empty() || named_files_unread {
        // Strict mode is independent of policy: any file that violated
        // strict analysis fails the batch, and so does a file named on the
        // command line that could not be read.
        1
    } else {
        0
    };
    BatchOutcome {
        markdown,
        exit_code,
    }
}
