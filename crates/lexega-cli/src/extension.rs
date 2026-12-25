// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a build plugs into the command drivers.
//!
//! The drivers own argument parsing, file discovery, output and exit
//! codes. An [`Extension`] supplies everything a run can vary by build:
//! which capabilities it may use, the [`Session`] that renders and
//! analyzes sources, the [`PolicyGate`], the renderer `fmt` uses for
//! templates, and any further commands.

use std::path::{Path, PathBuf};

use lexega_core::analyzer::coverage::{CoverageEntry, PartGap, StatementGap};
use lexega_core::analyzer::{AnalysisDepth, AnalysisReport, RiskEvidence};
use lexega_core::dialect::DialectRef;
use lexega_core::rules::Rule;
use lexega_core::template::profile::ProjectReading;
use lexega_core::template::{ProjectsOnDisk, RenderArtifacts, SubstitutionConfig};

use crate::artifacts::DecisionArtifactFormat;
use crate::io::{GoverningText, SqlNames};

/// Something a run can ask for that not every build provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// Policy evaluation and decision records.
    PolicyGate,
    /// Analysis of a directory as a connected set of scripts.
    CrossScript,
    /// Decision-only evaluation of one statement at execution time.
    RuntimeMode,
    /// Rendering Jinja / dbt templates before analysis or formatting.
    TemplateRendering,
    /// The columns downstream of each column a change removes
    /// (`--impact`).
    Impact,
}

impl Capability {
    /// How the capability reads in a message to the user.
    pub fn label(self) -> &'static str {
        match self {
            Capability::PolicyGate => "policy enforcement and decision records",
            Capability::CrossScript => "cross-script analysis",
            Capability::RuntimeMode => "runtime policy gate for agent-generated SQL",
            Capability::TemplateRendering => "Jinja / dbt template rendering",
            Capability::Impact => "what still needs a removed column or table (--impact)",
        }
    }
}

/// Capabilities implied by the governance options `analyze` and `review`
/// share.
pub fn governance_capabilities(
    policy_path: Option<&str>,
    exceptions_path: Option<&str>,
    decision_out: Option<&str>,
) -> Vec<Capability> {
    let mut needs = Vec::new();
    if policy_path.is_some() || exceptions_path.is_some() || decision_out.is_some() {
        needs.push(Capability::PolicyGate);
    }
    needs
}

/// The options a [`Session`] is opened with.
pub struct SessionOptions<'a> {
    pub jinja_vars: &'a [(String, String)],
    pub jinja_var_files: &'a [String],
    pub snowsql_configs: &'a [String],
    pub env_allowlist: &'a [String],
    pub substitution: &'a SubstitutionConfig,
    pub dbt_profile: Option<&'a str>,
    pub dbt_project_path: Option<&'a str>,
    pub load_macros: bool,
    pub fail_on_missing_packages: bool,
    pub custom_rules: Option<Vec<Rule>>,
    pub trace_mode: bool,
    /// What the trace keeps, with `trace_mode`.
    pub trace_keeps: lexega_core::analyzer::TraceKeeps,
    pub verbose_mode: bool,
    pub catalog_path: Option<&'a str>,
    pub catalog_provider: Option<&'a str>,
    /// The database and schema a table named without them is looked for
    /// in, where the run gives them ([`crate::io::resolve_default_schema`]):
    /// before a dbt profile's, and the dialect's default.
    pub default_schema: Option<&'a lexega_core::ir::SessionContext>,
    pub dialect_name: Option<&'a str>,
    pub output_format: &'a str,
    pub quiet: bool,
    /// The run's reading of the working tree's dbt projects, by which the
    /// scan sorted its files: each project file is read once a run.
    pub projects: &'a ProjectsOnDisk,
    /// Whether the session reviews a commit range of the repository the
    /// working directory is in: naming no project, it then reads none
    /// outside that repository.
    pub change: bool,
}

/// The commit range a change-scoped run reviews.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeRange<'a> {
    pub base: &'a str,
    pub head: &'a str,
    /// The path at `base` of each file the range moves, by its path at
    /// `head`.
    pub renamed_from: &'a std::collections::BTreeMap<String, String>,
    /// The path arguments the run reviews, read as the range's listing of
    /// changed files reads them.
    pub paths: &'a [String],
    /// Whether the comparison reports, for each column a change removes,
    /// the columns downstream that still derive from it (`--impact`).
    pub impact: bool,
    /// Which files the run reads as SQL.
    pub sql_names: &'a SqlNames,
}

/// What a session needs to plan a batch.
pub struct BatchPlan<'a> {
    pub cross_script: bool,
    pub quiet: bool,
    /// The range a `review` batch covers; each file is read at its head.
    /// `None` when the batch reads the working tree.
    pub change: Option<ChangeRange<'a>>,
}

/// One file of a batch: where it is read from, and the path every report,
/// decision and policy exception names it by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BatchFile {
    /// The file in the working tree; for a change, its path from the
    /// repository root, read as of a commit.
    pub path: PathBuf,
    /// The path the file is reported by.
    pub name: String,
}

impl BatchFile {
    /// A file of a change, read and named by its path from the repository
    /// root.
    pub fn in_change(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let name = path.display().to_string();
        Self { path, name }
    }
}

/// What analyzing one file of the planned batch came to.
#[allow(clippy::large_enum_variant)] // returned once per file, never held in bulk
pub enum PlannedAnalysis {
    /// The file's render and report.
    Analyzed(RenderArtifacts, AnalysisReport),
    /// The file reads a file of the batch not analyzed yet: its analysis is
    /// set aside, and it is analyzed again where
    /// [`Session::order_remaining`] places it. A session defers a file a
    /// bounded number of times.
    Deferred,
}

/// Why one file of a batch produced no report.
pub enum FileFailure {
    /// The source could not be rendered.
    Render(String),
    /// The rendered source could not be analyzed.
    Analysis(String),
}

/// A file of a change at the range's base, as the driver hands it to
/// [`Session::analyze_base`].
#[derive(Debug, Clone, Copy)]
pub enum BaseVersion<'a> {
    /// The change removes the file: its text at the base, without a
    /// byte-order mark; `None` where the base holds it and it cannot be
    /// read.
    Removed { text: Option<&'a str> },
    /// The head holds the file: the range's base commit, and the file's path
    /// from the repository root there (where the range moves it, the path it
    /// moves it from), which the commit may not hold.
    Held { commit: &'a str, path: &'a str },
}

/// How the statements of a base a session read are paired with the head's.
pub enum BasePairs {
    /// The session compared the two and paired each statement it found
    /// edited; the driver pairs the statements it left unpaired by their
    /// structure.
    Compared(lexega_core::analyzer::StatementPairs),
    /// The session did not compare them: the driver pairs them by their
    /// structure ([`lexega_core::analyzer::StatementPairs::structural`]).
    ByStructure,
}

/// What a session read of a file of a change at the range's base.
pub enum BaseAnalysis {
    /// Nothing: the session reports no removal.
    Unreported,
    /// The report on the file the change removes, from its base.
    Removal(AnalysisReport),
    /// The range's base does not hold the file the head holds: every finding
    /// of the head is the change's.
    Absent,
    /// The base of a file the head holds, read in the base's environment as
    /// the file was read in the head's: every finding and context entry,
    /// whatever `--min-severity` shows, and how each head statement is
    /// paired with the base statement it is an edit of. The head's findings
    /// it raises too are not the change's.
    Findings(AnalysisReport, BasePairs),
    /// The base of a file the head holds, which could not be read, rendered
    /// or analyzed, as the reason says: the head's findings are all shown.
    Unread(String),
    /// The base of a file the head holds, read, whose findings cannot be
    /// compared with the head's, as the reason says: the head's are all
    /// shown.
    Uncompared(String),
}

/// What comparing one file of a change with its base left unchecked: each
/// side's statements not read whole, the head's then the base's, and a side
/// not compared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComparisonGaps {
    pub gaps: Vec<PartGap>,
    /// Each side's statements read with a limitation of the analysis.
    pub analysis_limited: Vec<StatementGap>,
}

/// A hazard in the order a connected set of scripts must run in. Files
/// are indices into the planned batch.
pub enum OrderingHazard {
    CircularDependency { files: Vec<usize> },
    MultipleWriters { object: String, files: Vec<usize> },
}

/// A file read after a later one, `after`, which creates `object`, a
/// relation the file uses; each an index into the planned batch.
pub struct ReadAfter {
    pub file: usize,
    pub after: usize,
    pub object: String,
}

/// The outcome of analyzing a batch as a connected set.
pub struct ConnectedSet {
    /// The order the files were read in, as indices into the planned batch:
    /// that of their paths, but for those of `read_after`.
    pub order: Vec<usize>,
    pub read_after: Vec<ReadAfter>,
    pub hazards: Vec<OrderingHazard>,
}

/// Renders and analyzes the sources of one run.
pub trait Session {
    /// The dialect sources are parsed in; `None` is the Snowflake default.
    fn dialect(&self) -> Option<DialectRef>;

    fn set_dialect(&mut self, dialect: Option<DialectRef>);

    /// Whether the session renders templates; one it does not is analyzed
    /// as written.
    fn renders_templates(&self) -> bool;

    /// Whether a `review` batch compares each file with its version at the
    /// range's base.
    fn compares_changes(&self) -> bool;

    /// Substitute variables in `input` and render it if it is a template.
    fn render(&self, input: &str) -> Result<RenderArtifacts, String>;

    /// As [`render`](Self::render), for `input` read from the file at
    /// `path` (`None` where it was read from no file), so the session can
    /// render it as the file's location gives.
    fn render_file(&self, _path: Option<&Path>, input: &str) -> Result<RenderArtifacts, String> {
        self.render(input)
    }

    /// Analyze rendered text. `source_file` names it in the report.
    fn analyze(
        &self,
        render: &RenderArtifacts,
        source_file: Option<&str>,
    ) -> Result<AnalysisReport, String>;

    /// The files to analyze, in order: `files` and any file the session's
    /// analysis across the batch adds, after preparing that analysis. An
    /// error stops the run.
    fn plan_batch(
        &mut self,
        files: &[BatchFile],
        _plan: &BatchPlan<'_>,
    ) -> Result<Vec<BatchFile>, String> {
        Ok(files.to_vec())
    }

    /// Render and analyze the `index`-th file of the planned batch.
    /// `input` is its text without a byte-order mark; `had_bom` says
    /// whether one was stripped.
    fn analyze_planned(
        &mut self,
        _index: usize,
        file: &BatchFile,
        input: &str,
        _had_bom: bool,
    ) -> Result<PlannedAnalysis, FileFailure> {
        let render = self
            .render_file(Some(&file.path), input)
            .map_err(FileFailure::Render)?;
        let report = self
            .analyze(&render, Some(&file.name))
            .map_err(FileFailure::Analysis)?;
        Ok(PlannedAnalysis::Analyzed(render, report))
    }

    /// Order `remaining`, the indices into the planned batch of the files
    /// left to analyze, after [`Self::analyze_planned`] deferred the first
    /// of them: each after the files it was deferred behind, the order
    /// otherwise as it was.
    fn order_remaining(&self, _remaining: &mut [usize]) {}

    /// Which files of the planned batch the driver analyzes: the `i`-th
    /// where `analyzed[i]` is true. The driver says so after
    /// [`Self::plan_batch`] and before the first [`Self::analyze_planned`]
    /// where it leaves out a file the session planned; such a file is never
    /// analyzed, and a file that reads it reads it as one the batch does not
    /// analyze. By default the session does nothing with it.
    fn plan_analyzed(&mut self, _analyzed: &[bool]) {}

    /// What comparing the file of the planned change reported as `file`,
    /// already analyzed or removed, with its base left unchecked: each
    /// side's statements not read whole and a side not compared. `None`
    /// where the session did not compare it, or the batch reviews no change.
    fn comparison_gaps(&self, _file: &str) -> Option<ComparisonGaps> {
        None
    }

    /// What the base of `file`, a file of the planned change, gives: read in
    /// the base's environment as the file was read in the head's. The driver
    /// calls it once for each such file, after [`Self::analyze_planned`]
    /// analyzed the file or found it removed.
    ///
    /// For a file the change removes, the report on its removal
    /// ([`BaseAnalysis::Removal`]), or [`BaseAnalysis::Unreported`], which
    /// lists the file, its removal the whole of its change; an error is
    /// handled as a file that failed to render. For a file the head holds,
    /// [`BaseAnalysis::Absent`] where the base does not hold it, else its
    /// base's findings and context entries ([`BaseAnalysis::Findings`]),
    /// why the base could not be read ([`BaseAnalysis::Unread`]), or why its
    /// findings cannot be compared with the head's
    /// ([`BaseAnalysis::Uncompared`]).
    ///
    /// By default a removal is unreported, and a base the head holds is read
    /// at the base commit, then rendered and analyzed as the session renders
    /// and analyzes any source.
    fn analyze_base(
        &mut self,
        file: &BatchFile,
        base: BaseVersion<'_>,
    ) -> Result<BaseAnalysis, String> {
        let BaseVersion::Held { commit, path } = base else {
            return Ok(BaseAnalysis::Unreported);
        };
        let text = match crate::git::read_file_at_commit(commit, path) {
            Ok(text) => text,
            Err(crate::git::FileAtCommitError::Absent(_)) => return Ok(BaseAnalysis::Absent),
            Err(crate::git::FileAtCommitError::Unreadable(reason)) => {
                return Ok(BaseAnalysis::Unread(reason.to_string()))
            }
        };
        let analyzed = self
            .render_file(Some(Path::new(path)), crate::io::strip_bom(&text))
            .and_then(|render| self.analyze(&render, Some(&file.name)));
        Ok(match analyzed {
            Ok(report) => BaseAnalysis::Findings(report, BasePairs::ByStructure),
            Err(reason) => BaseAnalysis::Unread(reason),
        })
    }

    /// The connected-set outcome, when the planned batch was analyzed as
    /// one.
    fn connected_set(&self) -> Option<&ConnectedSet> {
        None
    }

    /// What to say beside the finding at `place`, one of the evidence of a
    /// finding on the file reported as `file`, in a Markdown report: a few
    /// words. `None` where this session has nothing to add.
    fn place_note(&self, file: &str, place: &RiskEvidence) -> Option<String> {
        let _ = (file, place);
        None
    }

    /// What comparing the planned batch's change found that no finding
    /// carries and that is no gap of a path, a sentence each: with
    /// `--impact`, the columns downstream of a removed one. Empty where the
    /// batch reviews no change.
    fn change_notes(&self) -> Vec<String> {
        Vec::new()
    }

    /// Each dbt project the run read, by its root, with the dialect it read
    /// it in, in root order.
    fn project_readings(&self) -> Vec<(PathBuf, ProjectReading)> {
        Vec::new()
    }

    /// The project files outside the changed paths that comparing the
    /// planned change needed and a commit's environment could not read.
    /// Empty where the batch reviews no change.
    fn change_coverage(&self) -> Vec<CoverageEntry> {
        Vec::new()
    }

    /// The changed files of the planned change that a change to the
    /// project's macros or configuration renders differently too: the
    /// change is reviewed through them as through the models the session
    /// adds. Empty where the batch reviews no change.
    fn changed_models_reached(&self) -> Vec<String> {
        Vec::new()
    }

    /// The files of the macros that render each model a change to the
    /// project's macros or configuration renders differently, or name its
    /// relation, at either commit, by the model's path: a changed macro
    /// file is followed into the models that call its macros. Empty where
    /// the batch reviews no change.
    fn rerendered_macro_files(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        std::collections::BTreeMap::new()
    }
}

/// The options a [`PolicyGate`] is loaded with.
pub struct PolicySetup<'a> {
    /// The policy, as the run read it ([`crate::io::read_governing_file`]).
    pub policy: &'a GoverningText,
    /// The policy's exceptions, as the run read them.
    pub exceptions: Option<&'a GoverningText>,
    /// The rules the run evaluates: a policy or an exception names one by
    /// its id or a former id.
    pub rules: &'a [Rule],
    pub env: Option<&'a str>,
    pub team: Option<&'a str>,
    pub job_type: Option<&'a str>,
    pub change_id: Option<&'a str>,
    pub repo: Option<&'a str>,
    pub commit: Option<&'a str>,
    pub decision_out: Option<&'a str>,
    pub decision_artifact_format: DecisionArtifactFormat,
    /// The run's `--report-out`, which the driver writes with what the run
    /// shows; the gate writes the risk report each decision names.
    pub report_out: Option<&'a str>,
    pub output_format: &'a str,
    pub quiet: bool,
    pub runtime_mode: bool,
    /// Whether the run decides many files (`true`) or one source.
    pub batch: bool,
}

/// One analyzed source, for [`PolicyGate::decide`].
pub struct SourceCase<'a> {
    /// The rendered text the reports describe.
    pub sql: &'a str,
    /// Every finding and context entry of the analysis, whatever
    /// `--min-severity` shows: what the policy decides on, and what the
    /// risk report written beside the decision holds, so the decision's
    /// indices resolve in it.
    pub report: &'a AnalysisReport,
    /// The file the source came from, absent for standard input.
    pub scope_path: Option<&'a str>,
    /// The run's strict mode. A runtime decision refuses SQL a strict mode
    /// finds not fully analyzed; any other run fails on its exit code and
    /// leaves the policy's decision as it is.
    pub strict: lexega_core::StrictMode,
    /// Why the source's template did not render, where it did not: a
    /// runtime decision refuses the source.
    pub unrendered: Option<&'a str>,
    /// How many places of the source the run's strict mode refuses: any
    /// other decision than a runtime one refuses the source where there is
    /// one, as the run fails.
    pub strict_refused: usize,
}

/// One file of a batch, for [`PolicyGate::decide_in_batch`].
pub struct BatchCase<'a> {
    /// The rendered text the report describes.
    pub sql: &'a str,
    /// Every finding and context entry of the file's analysis, whatever
    /// `--min-severity` shows.
    pub report: &'a AnalysisReport,
    pub file_path: &'a Path,
    /// File-system-safe name for this file's artifacts.
    pub artifact_key: &'a str,
    /// Whether the caller will use [`PolicyOutcome::record`].
    pub want_record: bool,
    /// The run's strict mode, and how many places of the file it refuses:
    /// the decision refuses the file where there is one, as the run fails.
    pub strict: lexega_core::StrictMode,
    pub strict_refused: usize,
}

/// How the decision on one source came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allowed,
    /// The policy blocked the source.
    Blocked,
    /// The decision refuses the source: its template did not render, or
    /// the policy allowed it and a strict run did not fully analyze it.
    Unanalyzed,
}

impl PolicyVerdict {
    /// Whether the decision lets the source run.
    pub fn allowed(self) -> bool {
        match self {
            Self::Allowed => true,
            Self::Blocked | Self::Unanalyzed => false,
        }
    }
}

/// What a policy decided about one analyzed source.
pub struct PolicyOutcome {
    pub verdict: PolicyVerdict,
    /// What the policy did at each place of the report's entries it
    /// decided: an entry by its index among the findings, then the context
    /// entries; the place by its index among the entry's evidence.
    pub places: Vec<(usize, usize, lexega_core::analyzer::PlaceAction)>,
    /// The decision record as written to its artifact: from
    /// [`PolicyGate::decide`], and from [`PolicyGate::decide_in_batch`]
    /// when the case asks for it.
    pub record: Option<serde_json::Value>,
    /// What blocked the source, where the decision blocks it.
    pub blocked_by: Option<BlockedBy>,
}

/// What blocked a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedBy {
    /// Each rule that raised a finding the decision blocks at, once, in the
    /// decision's order; none where no finding blocked it (a default
    /// action, SQL not read).
    pub rules: Vec<BlockingRule>,
    /// The decision's sentence on what blocked it.
    pub reason: String,
}

/// A rule a decision blocks on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockingRule {
    pub rule_id: String,
    /// The blocking policy entry's description, where it gives one.
    pub description: Option<String>,
    /// Each exception for the rule that lifted none of its findings, as a
    /// sentence saying why.
    pub exceptions_missed: Vec<String>,
}

/// Evaluates a loaded policy against analysis reports, writes the decision
/// artifacts and reports each outcome to the user.
pub trait PolicyGate {
    /// Decide a single analyzed source.
    fn decide(&self, case: &SourceCase<'_>) -> PolicyOutcome;

    /// Decide one file of a batch.
    fn decide_in_batch(&self, case: &BatchCase<'_>) -> PolicyOutcome;
}

/// The options `fmt` renders templates with.
pub struct FormatRenderOptions<'a> {
    pub jinja_vars: &'a [(String, String)],
    pub jinja_var_files: &'a [String],
    pub dbt_project_path: Option<&'a str>,
    pub dbt_profile: Option<&'a str>,
    pub fail_on_missing_packages: bool,
    pub quiet: bool,
    /// The dialect the rendered text is read in.
    pub dialect: &'a DialectRef,
    /// Whether the renderer serves a batch of files or a single source.
    pub batch: bool,
    /// The run's reading of the working tree's dbt projects, by which the
    /// scan sorted its files: each project file is read once a run.
    pub projects: &'a ProjectsOnDisk,
}

/// Renders templates to the SQL text `fmt` formats.
pub trait FormatRenderer {
    /// Render `source`, read from the file at `path` (`None` where it was
    /// read from no file), so the renderer can render it as the file's
    /// location gives.
    fn render(&mut self, path: Option<&Path>, source: &str) -> Result<String, String>;
}

/// A dbt resource a properties file documents, and which of its
/// documentation: its own description or its columns'.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentedResource {
    pub kind: DocumentedKind,
    pub name: String,
    pub part: DocumentedPart,
}

/// A kind of dbt resource whose documentation dbt can write into the
/// warehouse as comments (its `persist_docs` config).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentedKind {
    Model,
    Seed,
    Snapshot,
}

/// Which documentation of a resource: its description (`persist_docs`'
/// `relation`) or its columns' (`columns`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentedPart {
    Relation,
    Columns,
}

/// What a build adds to the command drivers.
pub trait Extension {
    /// The line `--version` prints.
    fn version(&self) -> String;

    /// The name this build's reports give the tool that wrote them.
    fn tool_name(&self) -> &'static str;

    /// Whether this build has `capability` at all. Help lists the options
    /// of a capability only when it does.
    fn offers(&self, capability: Capability) -> bool;

    /// Exit with a message unless this run may use every capability in
    /// `needs`.
    fn authorize(&self, program: &str, needs: &[Capability]);

    /// Open the session that renders and analyzes this run's sources.
    fn open_session(&self, options: SessionOptions<'_>) -> Result<Box<dyn Session>, String>;

    /// Load the policy gate for a run that names a policy.
    fn policy_gate(&self, setup: &PolicySetup<'_>) -> Result<Box<dyn PolicyGate>, String>;

    /// The renderer `fmt` uses for templates.
    fn format_renderer(
        &self,
        options: &FormatRenderOptions<'_>,
    ) -> Result<Box<dyn FormatRenderer>, String>;

    /// Run `command` if this build defines it, taking precedence over the
    /// built-in command of the same name. `false` when it does not.
    fn run_command(&self, command: &str, args: &[String]) -> bool;

    /// For each of `resources`, of the dbt project at `project_root` (a
    /// path from the repository root) as `commit` holds it, whether dbt
    /// writes that documentation into the warehouse as comments; `None`
    /// where this build cannot tell.
    fn persists_docs(
        &self,
        commit: &str,
        project_root: &Path,
        resources: &[DocumentedResource],
    ) -> Vec<Option<bool>>;

    /// Whether `command`, one this build defines, reads `--dialect`.
    fn reads_dialect(&self, _command: &str) -> bool {
        false
    }

    /// The option tables of the commands this build defines, each with its
    /// help.
    fn command_tables(&self) -> Vec<crate::options::CommandTable> {
        Vec::new()
    }

    /// The top-level usage: every command this build offers.
    fn top_help(&self, program: &str) -> String;

    /// Print the top-level usage.
    fn usage(&self, program: &str) {
        eprint!("{}", self.top_help(program));
    }

    /// The sentence shown with a report that ran at reduced depth.
    fn depth_note(&self, depth: &AnalysisDepth) -> String {
        depth.to_string()
    }

    /// What reads SQL text a statement runs that this analysis did not
    /// follow (`cause`), said on the line of each path listed with it;
    /// `None` where this build names nothing.
    fn held_text_note(&self, cause: lexega_core::analyzer::RunUnread) -> Option<String> {
        let _ = cause;
        None
    }

    /// What renders templates, said where a session that renders none
    /// analyzed some as written.
    fn rendering_offer(&self) -> String {
        "The full build renders Jinja and dbt templates: https://lexega.com".to_string()
    }

    /// What compares a change, said where a `review` session compares none.
    fn comparison_offer(&self) -> String {
        "Comparing a change is part of the full build: https://lexega.com".to_string()
    }
}
