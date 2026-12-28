// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a run checked of the paths in its scope: one [`CoverageEntry`] per
//! path, gathered in a [`CoverageLedger`], and the strict modes as a policy
//! over it ([`CoverageLedger::strict_refusals`]).

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::{AnalysisReport, ConfidenceLevel, IncompleteExtent, SkipReason};
use crate::StrictMode;

/// One path of a run's scope and how much of it the run checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "CoverageEntry"))]
pub struct CoverageEntry {
    /// The path as every report names it.
    pub path: String,
    /// The path a change moves it from, where it moves it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_from: Option<String>,
    pub coverage: Coverage,
    /// Statements read with a limitation of the analysis: not a gap, and
    /// refused by `--strict pedantic` only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analysis_limited: Vec<StatementGap>,
}

/// How much of a path the run checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Coverage"))]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Coverage {
    /// Read, every statement analyzed, and for a change both sides
    /// compared (for a removed file, its removal).
    Covered,
    /// A dbt project's macro file: read as macros and followed into the
    /// models that call them, which counts as covered.
    Macros {
        owner: MacroOwner,
        /// The models that call its macros, in their SQL or to name their
        /// relation, and that the change renders differently, reviewed in
        /// its place.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reviewed_through: Vec<String>,
    },
    /// Read, with something in it not checked, for each of these reasons.
    PartlyCovered { gaps: Vec<PartGap> },
    /// In scope, and none of its SQL read.
    NotCovered { reason: Unread },
    /// A path the run does not read as SQL. Listed, never a gap.
    NotSql,
}

/// The dbt project whose path makes a file a macro file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "MacroOwner"))]
pub struct MacroOwner {
    /// The project's `dbt_project.yml`.
    pub project_file: String,
    /// Whether the path is the default macro path of a package the project
    /// installs.
    pub installed_package: bool,
}

impl std::fmt::Display for MacroOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let project_file = &self.project_file;
        if self.installed_package {
            write!(f, "in the macro path of a package {project_file} installs")?;
        } else {
            write!(f, "in a macro path of {project_file}")?;
        }
        f.write_str(": macro definitions, not statements")
    }
}

/// The side of a change something is on, and its commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "At"))]
pub struct At {
    pub commit: String,
    pub side: Side,
}

/// A side of a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Side"))]
#[serde(rename_all = "snake_case")]
pub enum Side {
    /// What the change starts from.
    Base,
    /// What the change runs.
    Head,
}

impl At {
    /// The base side of a change, at `commit`.
    pub fn base(commit: impl Into<String>) -> Self {
        Self {
            commit: commit.into(),
            side: Side::Base,
        }
    }

    /// The head side of a change, at `commit`.
    pub fn head(commit: impl Into<String>) -> Self {
        Self {
            commit: commit.into(),
            side: Side::Head,
        }
    }
}

impl std::fmt::Display for At {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "at {}", self.commit)
    }
}

/// Whether something at `at` is what the run runs: the head of a change, or
/// a file the run reads as it is. A strict mode refuses only what is.
fn runs(at: Option<&At>) -> bool {
    match at {
        Some(At {
            side: Side::Base, ..
        }) => false,
        Some(At {
            side: Side::Head, ..
        })
        | None => true,
    }
}

/// `"at <commit>: "` for something at `at`, nothing for what a run reads as
/// it is.
fn said_at(at: Option<&At>) -> String {
    at.map_or_else(String::new, |at| format!("{at}: "))
}

/// Why part of a path that was read was not checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "PartGap"))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PartGap {
    /// A statement not parsed, read in part, or parsed and not analyzed, or
    /// a sqlcmd line running what was not read.
    Statement(StatementGap),
    /// A place of an embedded file whose SQL was not read or not analyzed.
    EmbeddedNotRead {
        line: usize,
        column: usize,
        cause: String,
    },
    /// A template analyzed as written, not rendered.
    AnalyzedAsWritten { reason: String },
    /// A side of the change not compared with the other: it did not render,
    /// could not be read, or could not be analyzed.
    NotCompared {
        /// The side, where known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<At>,
        reason: String,
        /// The dbt packages whose macros the side calls and the run does not
        /// have.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        packages: Vec<String>,
    },
    /// The findings of the side the run runs, not compared with those of
    /// the other side, which was read: which of them it raises too could not
    /// be told, as the reason says, so each is shown.
    FindingsNotCompared {
        /// The side the findings were not compared with, where known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<At>,
        reason: String,
    },
}

/// A statement the analysis did not read whole. Two are the same statement
/// where their side, line and reading are.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "StatementGap"))]
pub struct StatementGap {
    /// The side it is on, for the base side of a change; absent for the
    /// side the run reads as the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<At>,
    /// Its line (1-indexed; 0 where unknown).
    pub line: usize,
    pub read: StatementRead,
    /// Why it was not read whole, where the analysis says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<super::IncompleteCause>,
    /// What a strict mode quotes after the line, as the report has it.
    #[serde(skip)]
    pub detail: String,
}

impl PartialEq for StatementGap {
    fn eq(&self, other: &Self) -> bool {
        (&self.at, self.line, self.read) == (&other.at, other.line, other.read)
    }
}

impl Eq for StatementGap {}

/// How much of a statement the analysis read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "StatementRead"))]
#[serde(rename_all = "snake_case")]
pub enum StatementRead {
    /// It did not parse.
    NotParsed,
    /// Its statement type is not implemented.
    Unimplemented,
    /// It was skipped for another reason.
    Skipped,
    /// A sqlcmd line that runs what the analysis did not read.
    SqlcmdNotRead,
    /// It parsed, and rules saw part of it.
    ReadInPart,
    /// It parsed, and rules saw none of it.
    NotAnalyzed,
    /// It was read with a limitation of the analysis: not a gap.
    AnalysisLimited,
}

/// Why none of a path's SQL was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Unread"))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Unread {
    /// Its bytes are not text: not UTF-8, or UTF-16 that does not decode.
    NotText {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<At>,
        detail: String,
    },
    /// A symbolic link, which is not followed.
    SymbolicLink {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<At>,
        detail: String,
    },
    /// A submodule entry: its files are not in this repository.
    Submodule,
    /// It could not be read.
    Unreadable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<At>,
        detail: String,
    },
    /// A directory a scan could not list: it may hold SQL.
    UnreadableDirectory,
    /// A file named on the command line that does not exist.
    NotFound,
    /// A template that did not render.
    NotRendered {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<At>,
        error: String,
    },
    /// The rendered text could not be analyzed.
    AnalysisFailed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<At>,
        error: String,
    },
    /// A dbt project file, compared only through the SQL, hooks and grants
    /// of the models it configures.
    DbtConfig {
        /// The `dbt_project.yml` of the project it configures.
        project_file: String,
    },
    /// A changed dbt macro file no model the run analyzed calls.
    MacrosNotFollowed { owner: MacroOwner },
    /// A project file a commit's environment could not read: models
    /// rendered without what it gives.
    ProjectFileUnread {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<At>,
        detail: String,
    },
    /// The project file of a dbt project whose SQL the run read in its
    /// default dialect, `read_as`: the run gave no dialect and none is known
    /// for the project's profile's adapter, `adapter` (`None`: no profile
    /// gives one).
    DialectNotKnown {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter: Option<String>,
        read_as: String,
    },
}

impl Unread {
    /// The side of the change it is on, where it says.
    fn at(&self) -> Option<&At> {
        match self {
            Unread::NotText { at, .. }
            | Unread::SymbolicLink { at, .. }
            | Unread::Unreadable { at, .. }
            | Unread::NotRendered { at, .. }
            | Unread::AnalysisFailed { at, .. }
            | Unread::ProjectFileUnread { at, .. } => at.as_ref(),
            Unread::Submodule
            | Unread::UnreadableDirectory
            | Unread::NotFound
            | Unread::DbtConfig { .. }
            | Unread::MacrosNotFollowed { .. }
            | Unread::DialectNotKnown { .. } => None,
        }
    }
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unread::NotText { at, detail }
            | Unread::SymbolicLink { at, detail }
            | Unread::Unreadable { at, detail } => {
                write!(f, "{}{detail}", said_at(at.as_ref()))
            }
            Unread::Submodule => f.write_str("submodule: its files are not in this repository"),
            Unread::UnreadableDirectory => f.write_str("a directory the scan could not read"),
            Unread::NotFound => f.write_str("no such file"),
            Unread::NotRendered { at, error } | Unread::AnalysisFailed { at, error } => {
                write!(f, "{}{error}", said_at(at.as_ref()))
            }
            Unread::DbtConfig { project_file } => write!(
                f,
                "dbt configuration (project file {project_file}): compared only through the SQL, hooks and grants of the models it configures"
            ),
            Unread::MacrosNotFollowed { owner } => {
                write!(f, "{owner}; no model the run analyzed calls it")
            }
            Unread::ProjectFileUnread { detail, .. } => f.write_str(detail),
            Unread::DialectNotKnown {
                adapter: Some(adapter),
                read_as,
            } => write!(
                f,
                "this dbt project's adapter `{adapter}` matches no dialect, so its SQL was read as {read_as}; --dialect names its dialect"
            ),
            Unread::DialectNotKnown {
                adapter: None,
                read_as,
            } => write!(
                f,
                "no profile names this dbt project's adapter, so its SQL was read as {read_as}; --dialect names its dialect"
            ),
        }
    }
}

impl StatementGap {
    /// Whether it is a gap: every statement not read whole, but one read
    /// with a limitation of the analysis.
    pub fn is_gap(&self) -> bool {
        match self.read {
            StatementRead::AnalysisLimited => false,
            StatementRead::NotParsed
            | StatementRead::Unimplemented
            | StatementRead::Skipped
            | StatementRead::SqlcmdNotRead
            | StatementRead::ReadInPart
            | StatementRead::NotAnalyzed => true,
        }
    }

    /// Whether `mode` refuses it, on whatever side it is.
    pub fn refused_under(&self, mode: StrictMode) -> bool {
        match mode {
            StrictMode::Permissive => false,
            StrictMode::Strict => self.is_gap(),
            StrictMode::Pedantic => true,
        }
    }

    /// The code a strict mode refuses it with.
    pub fn code(&self) -> &'static str {
        match self.read {
            StatementRead::NotParsed => "E_STRICT_OPAQUE",
            StatementRead::Unimplemented => "E_STRICT_UNIMPLEMENTED",
            StatementRead::Skipped => "E_STRICT_SKIPPED",
            StatementRead::SqlcmdNotRead => "E_STRICT_NOT_READ",
            StatementRead::ReadInPart => "E_STRICT_PARTIAL",
            StatementRead::NotAnalyzed => "E_STRICT_UNANALYZED",
            StatementRead::AnalysisLimited => "E_STRICT_INCOMPLETE_ANALYSIS",
        }
    }

    /// What a strict mode says of it.
    pub fn message(&self) -> String {
        let (line, detail) = (self.line, &self.detail);
        match self.read {
            StatementRead::NotParsed => format!("unparsed construct at line {line}: {detail}"),
            StatementRead::Unimplemented => {
                format!("unimplemented statement at line {line}: {detail}")
            }
            StatementRead::Skipped => format!("skipped statement at line {line} ({detail})"),
            StatementRead::SqlcmdNotRead => format!("sqlcmd command at line {line} {detail}"),
            StatementRead::ReadInPart => match self.causes.is_empty() {
                true => format!("statement read in part at line {line}: {detail}"),
                false => format!(
                    "statement read in part at line {line}: {detail} ({})",
                    self.causes
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            },
            StatementRead::NotAnalyzed => {
                format!("statement parsed but not analyzed at line {line}: {detail}")
            }
            StatementRead::AnalysisLimited => {
                format!("incomplete analysis at line {line}: {detail}")
            }
        }
    }

    /// How the statement was read, as a report lists it before its lines.
    fn reading(read: StatementRead, several: bool) -> &'static str {
        match (read, several) {
            (StatementRead::NotParsed, false) => "statement not parsed",
            (StatementRead::NotParsed, true) => "statements not parsed",
            (StatementRead::Unimplemented, false) => "statement of a type not implemented",
            (StatementRead::Unimplemented, true) => "statements of a type not implemented",
            (StatementRead::Skipped, false) => "statement skipped",
            (StatementRead::Skipped, true) => "statements skipped",
            (StatementRead::SqlcmdNotRead, false) => "sqlcmd command running what was not read",
            (StatementRead::SqlcmdNotRead, true) => "sqlcmd commands running what was not read",
            (StatementRead::ReadInPart, false) => "statement read in part",
            (StatementRead::ReadInPart, true) => "statements read in part",
            (StatementRead::NotAnalyzed, false) => "statement parsed and not analyzed",
            (StatementRead::NotAnalyzed, true) => "statements parsed and not analyzed",
            (StatementRead::AnalysisLimited, false) => "statement read with a limitation",
            (StatementRead::AnalysisLimited, true) => "statements read with a limitation",
        }
    }
}

/// The statements of a report its analysis did not read whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatementGaps {
    /// The gaps, in the order the report lists them.
    pub gaps: Vec<StatementGap>,
    /// Those read with a limitation of the analysis, which are no gap.
    pub limited: Vec<StatementGap>,
}

/// The statements of `report` its analysis did not read whole, each on the
/// side `at` names (`None` for the side the run reads as the path).
pub fn statement_gaps(report: &AnalysisReport, at: Option<&At>) -> StatementGaps {
    let gap = |line: usize, read: StatementRead, detail: String| StatementGap {
        at: at.cloned(),
        line,
        read,
        causes: Vec::new(),
        detail,
    };
    let mut gaps: Vec<StatementGap> = report
        .skipped_details
        .iter()
        .map(|skipped| {
            let prefix = skipped.statement_prefix.clone();
            match &skipped.reason {
                SkipReason::UnparsedConstruct => {
                    gap(skipped.line_number, StatementRead::NotParsed, prefix)
                }
                SkipReason::UnimplementedStatementType => {
                    gap(skipped.line_number, StatementRead::Unimplemented, prefix)
                }
                SkipReason::SqlcmdCommand(runs) => gap(
                    skipped.line_number,
                    StatementRead::SqlcmdNotRead,
                    format!("{}: {}", runs.describe(), prefix),
                ),
                SkipReason::TemplateBranch { condition } => gap(
                    skipped.line_number,
                    StatementRead::Skipped,
                    format!(
                        "a template branch not rendered: its choice, `{condition}`, rests on a value the run does not know"
                    ),
                ),
                SkipReason::HookNotRead => gap(
                    skipped.line_number,
                    StatementRead::Skipped,
                    "a dbt hook or grant whose SQL the run does not know".to_string(),
                ),
                SkipReason::JinjaComment => gap(
                    skipped.line_number,
                    StatementRead::Skipped,
                    "a statement in a Jinja comment, which a client that does not read Jinja runs"
                        .to_string(),
                ),
                SkipReason::Other(why) => {
                    gap(skipped.line_number, StatementRead::Skipped, why.clone())
                }
            }
        })
        .collect();
    gaps.extend(report.incomplete.iter().map(|incomplete| {
        let read = match incomplete.extent {
            IncompleteExtent::ReadInPart => StatementRead::ReadInPart,
            IncompleteExtent::NotAnalyzed => StatementRead::NotAnalyzed,
        };
        StatementGap {
            causes: incomplete.causes.clone(),
            ..gap(
                incomplete.line_number,
                read,
                incomplete.statement_prefix.clone(),
            )
        }
    }));
    let limited = report
        .analysis_limitations
        .iter()
        .map(|limitation| {
            gap(
                limitation.line_number,
                StatementRead::AnalysisLimited,
                limitation.limitations.join("; "),
            )
        })
        .collect();
    StatementGaps { gaps, limited }
}

impl CoverageEntry {
    /// The entry of `path` and `coverage`.
    pub fn new(path: impl Into<String>, coverage: Coverage) -> Self {
        Self {
            path: path.into(),
            moved_from: None,
            coverage,
            analysis_limited: Vec::new(),
        }
    }

    /// The entry of a path that was read, from what reading it left
    /// unchecked: covered where `gaps` is empty, partly covered otherwise.
    pub fn read(
        path: impl Into<String>,
        gaps: Vec<PartGap>,
        analysis_limited: Vec<StatementGap>,
    ) -> Self {
        let coverage = if gaps.is_empty() {
            Coverage::Covered
        } else {
            Coverage::PartlyCovered { gaps }
        };
        Self {
            path: path.into(),
            moved_from: None,
            coverage,
            analysis_limited,
        }
    }

    /// Whether the run did not fully check the path.
    pub fn is_gap(&self) -> bool {
        match self.coverage {
            Coverage::PartlyCovered { .. } | Coverage::NotCovered { .. } => true,
            Coverage::Covered | Coverage::Macros { .. } | Coverage::NotSql => false,
        }
    }

    /// Why the run did not fully check the path, a phrase each; none for a
    /// path it checked or does not read.
    pub fn reasons(&self) -> Vec<String> {
        match &self.coverage {
            Coverage::Covered | Coverage::Macros { .. } | Coverage::NotSql => Vec::new(),
            Coverage::NotCovered { reason } => vec![reason.to_string()],
            Coverage::PartlyCovered { gaps } => part_reasons(gaps),
        }
    }

    /// What `mode` refuses of the path: each gap of it on the side the run
    /// runs, and with `--strict pedantic` each statement there read with a
    /// limitation. A gap on the base side of a change is never refused.
    pub fn strict_refusals(&self, mode: StrictMode) -> Vec<StrictRefusal> {
        match mode {
            StrictMode::Permissive => return Vec::new(),
            StrictMode::Strict | StrictMode::Pedantic => {}
        }
        let not_analyzed = |label: &str, reason: String| StrictRefusal {
            label: label.to_string(),
            code: NOT_ANALYZED,
            line: None,
            message: format!("not analyzed: {reason}"),
        };
        let statement = |gap: &StatementGap| StrictRefusal {
            label: self.path.clone(),
            code: gap.code(),
            line: Some(gap.line),
            message: gap.message(),
        };
        let refused = |gap: &&StatementGap| gap.refused_under(mode) && runs(gap.at.as_ref());
        let mut refusals = Vec::new();
        match &self.coverage {
            Coverage::Covered | Coverage::Macros { .. } | Coverage::NotSql => {}
            Coverage::NotCovered { reason } => {
                if runs(reason.at()) {
                    refusals.push(not_analyzed(&self.path, reason.to_string()));
                }
            }
            Coverage::PartlyCovered { gaps } => {
                for gap in gaps {
                    match gap {
                        PartGap::Statement(gap) => {
                            if refused(&gap) {
                                refusals.push(statement(gap));
                            }
                        }
                        PartGap::EmbeddedNotRead {
                            line,
                            column,
                            cause,
                        } => refusals.push(not_analyzed(
                            &format!("{}:{}:{}", self.path, line, column),
                            cause.clone(),
                        )),
                        PartGap::AnalyzedAsWritten { reason } => {
                            refusals.push(not_analyzed(&self.path, reason.clone()))
                        }
                        PartGap::NotCompared { at, reason, .. }
                        | PartGap::FindingsNotCompared { at, reason } => {
                            if runs(at.as_ref()) {
                                refusals.push(not_analyzed(
                                    &self.path,
                                    format!("{}{reason}", said_at(at.as_ref())),
                                ));
                            }
                        }
                    }
                }
            }
        }
        refusals.extend(self.analysis_limited.iter().filter(refused).map(statement));
        refusals
    }
}

/// Why a path read in part was not fully checked, a phrase each: its
/// statements once per side and reading, with their lines, then each other
/// gap.
fn part_reasons(gaps: &[PartGap]) -> Vec<String> {
    let mut reasons: Vec<String> = Vec::new();
    let mut statements: Vec<(Option<&At>, StatementRead, Vec<usize>)> = Vec::new();
    for gap in gaps {
        if let PartGap::Statement(statement) = gap {
            let key = (statement.at.as_ref(), statement.read);
            match statements
                .iter_mut()
                .find(|(at, read, _)| (*at, *read) == key)
            {
                Some((_, _, lines)) => lines.push(statement.line),
                None => statements.push((key.0, key.1, vec![statement.line])),
            }
        }
    }
    for (at, read, mut lines) in statements {
        lines.sort_unstable();
        lines.dedup();
        let known: Vec<String> = lines
            .iter()
            .filter(|line| **line > 0)
            .map(usize::to_string)
            .collect();
        let mut reason = said_at(at);
        reason.push_str(StatementGap::reading(read, lines.len() > 1));
        match known.as_slice() {
            [] => {}
            [one] => {
                let _ = write!(reason, " at line {one}");
            }
            many => {
                let _ = write!(reason, " at lines {}", many.join(", "));
            }
        }
        reasons.push(reason);
    }
    for gap in gaps {
        match gap {
            PartGap::Statement(_) => {}
            PartGap::EmbeddedNotRead {
                line,
                column,
                cause,
            } => reasons.push(format!("SQL at {line}:{column} not read: {cause}")),
            PartGap::AnalyzedAsWritten { reason } => reasons.push(format!(
                "template analyzed as written, not rendered: {reason}"
            )),
            PartGap::NotCompared {
                at,
                reason,
                packages,
            } => {
                let side = at.as_ref().map_or_else(String::new, |at| format!(" {at}"));
                reasons.push(match packages.as_slice() {
                    [] => format!("not compared with its base: a side{side} was not read ({reason})"),
                    [package] => format!(
                        "not compared with its base: the dbt package '{package}' it calls is not installed{side} (run `dbt deps`)"
                    ),
                    several => format!(
                        "not compared with its base: the dbt packages {} it calls are not installed{side} (run `dbt deps`)",
                        several
                            .iter()
                            .map(|package| format!("'{package}'"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                });
            }
            PartGap::FindingsNotCompared { at, reason } => {
                let side = at.as_ref().map_or_else(String::new, |at| format!(" {at}"));
                reasons.push(format!(
                    "findings not compared with its base{side}, so all are shown: {reason}"
                ));
            }
        }
    }
    reasons
}

/// The code a strict mode refuses a path, or a part of one, not analyzed.
const NOT_ANALYZED: &str = "E_STRICT_NOT_ANALYZED";

/// One thing a strict mode refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictRefusal {
    /// The path, or the place in it, it is about.
    pub label: String,
    pub code: &'static str,
    /// The line of a statement refused.
    pub line: Option<usize>,
    pub message: String,
}

impl std::fmt::Display for StrictRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(
                f,
                "{}: [{}] line {}: {}",
                self.label, self.code, line, self.message
            ),
            None => write!(f, "{}: [{}] {}", self.label, self.code, self.message),
        }
    }
}

/// Every path of a run's scope, each with how much of it the run checked,
/// in path order, each path once; and apart from them the project files
/// whose gaps are the run's: one it needed and could not read, or a dbt
/// project's, read in a dialect nothing named.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoverageLedger {
    entries: Vec<CoverageEntry>,
    project_files: Vec<CoverageEntry>,
    /// The paths a change does not change that the run read because the
    /// change renders them otherwise (a model calling a macro it edits).
    rendered_otherwise: std::collections::BTreeSet<String>,
}

/// Record `entry` among `entries`, kept in path order. A path recorded
/// before keeps one entry: the gaps of both, a path not covered staying so,
/// and a path read over one not read as SQL.
fn record_in(entries: &mut Vec<CoverageEntry>, entry: CoverageEntry) {
    match entries.binary_search_by(|kept| kept.path.cmp(&entry.path)) {
        Ok(at) => {
            let kept = &mut entries[at];
            for limited in entry.analysis_limited {
                if !kept.analysis_limited.contains(&limited) {
                    kept.analysis_limited.push(limited);
                }
            }
            if kept.moved_from.is_none() {
                kept.moved_from = entry.moved_from;
            }
            kept.coverage = merged(
                std::mem::replace(&mut kept.coverage, Coverage::NotSql),
                entry.coverage,
            );
        }
        Err(at) => entries.insert(at, entry),
    }
}

impl CoverageLedger {
    /// Record `entry`, a path of the run's scope.
    pub fn record(&mut self, entry: CoverageEntry) {
        record_in(&mut self.entries, entry);
    }

    /// Record `entry`, a project file whose gap is the run's: one the run
    /// needed and could not read, or a dbt project's, read in a dialect
    /// nothing named.
    pub fn record_project_file(&mut self, entry: CoverageEntry) {
        record_in(&mut self.project_files, entry);
    }

    /// Record that the run read `path`, which the change does not change,
    /// because the change renders it otherwise.
    pub fn record_rendered_otherwise(&mut self, path: impl Into<String>) {
        self.rendered_otherwise.insert(path.into());
    }

    /// How many of the run's entries are paths the change renders
    /// otherwise ([`Self::record_rendered_otherwise`]).
    pub fn rendered_otherwise_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| self.rendered_otherwise.contains(&entry.path))
            .count()
    }

    /// Record `entry` in place of the one of its path.
    pub fn replace(&mut self, entry: CoverageEntry) {
        match self
            .entries
            .binary_search_by(|kept| kept.path.cmp(&entry.path))
        {
            Ok(at) => self.entries[at] = entry,
            Err(at) => self.entries.insert(at, entry),
        }
    }

    /// Name on each entry the path the change moves it from, as `moves`
    /// gives it by the path it moves to.
    pub fn record_moves(&mut self, moves: &std::collections::BTreeMap<String, String>) {
        for entry in &mut self.entries {
            if let Some(from) = moves.get(&entry.path) {
                entry.moved_from = Some(from.clone());
            }
        }
    }

    /// Every entry of the run's scope, in path order.
    pub fn entries(&self) -> &[CoverageEntry] {
        &self.entries
    }

    /// The project files whose gaps are the run's, in path order.
    pub fn project_files(&self) -> &[CoverageEntry] {
        &self.project_files
    }

    /// The paths of the run's scope it did not fully check.
    pub fn gaps(&self) -> impl Iterator<Item = &CoverageEntry> {
        self.entries.iter().filter(|entry| entry.is_gap())
    }

    /// How many paths of the run's scope it did not fully check.
    pub fn gap_count(&self) -> usize {
        self.gaps().count()
    }

    /// The paths the run does not read as SQL.
    pub fn not_sql(&self) -> impl Iterator<Item = &CoverageEntry> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.coverage, Coverage::NotSql))
    }

    /// The entry of `path`, where the ledger holds one.
    pub fn entry(&self, path: &str) -> Option<&CoverageEntry> {
        self.entries
            .binary_search_by(|kept| kept.path.as_str().cmp(path))
            .ok()
            .and_then(|at| self.entries.get(at))
    }

    /// What `mode` refuses of the run, path by path, then of the project
    /// files it could not read.
    pub fn strict_refusals(&self, mode: StrictMode) -> Vec<StrictRefusal> {
        self.entries
            .iter()
            .chain(&self.project_files)
            .flat_map(|entry| entry.strict_refusals(mode))
            .collect()
    }
}

/// One coverage of a path recorded twice: the less checked, the gaps of
/// both kept, each once.
fn merged(kept: Coverage, new: Coverage) -> Coverage {
    match (kept, new) {
        (Coverage::NotCovered { reason }, _) | (_, Coverage::NotCovered { reason }) => {
            Coverage::NotCovered { reason }
        }
        (Coverage::PartlyCovered { mut gaps }, Coverage::PartlyCovered { gaps: more }) => {
            for gap in more {
                if !gaps.contains(&gap) {
                    gaps.push(gap);
                }
            }
            Coverage::PartlyCovered { gaps }
        }
        (Coverage::PartlyCovered { gaps }, _) | (_, Coverage::PartlyCovered { gaps }) => {
            Coverage::PartlyCovered { gaps }
        }
        (
            Coverage::Macros {
                owner,
                reviewed_through,
            },
            _,
        )
        | (
            _,
            Coverage::Macros {
                owner,
                reviewed_through,
            },
        ) => Coverage::Macros {
            owner,
            reviewed_through,
        },
        (Coverage::Covered, _) | (_, Coverage::Covered) => Coverage::Covered,
        (Coverage::NotSql, Coverage::NotSql) => Coverage::NotSql,
    }
}

impl AnalysisReport {
    /// Record on the report what the run did not check of the source it is
    /// of: each gap among `entries` is listed in its summary, one entry per
    /// path, and its confidence is at most medium where something was read
    /// and not checked, low where nothing was read.
    pub fn record_coverage<'e>(&mut self, entries: impl IntoIterator<Item = &'e CoverageEntry>) {
        for entry in entries.into_iter().filter(|entry| entry.is_gap()) {
            let most = match entry.coverage {
                Coverage::NotCovered { .. } => ConfidenceLevel::Low,
                Coverage::PartlyCovered { .. }
                | Coverage::Covered
                | Coverage::Macros { .. }
                | Coverage::NotSql => ConfidenceLevel::Medium,
            };
            self.summary.analysis_confidence = self.summary.analysis_confidence.clone().min(most);
            match self
                .summary
                .coverage_gaps
                .iter()
                .position(|kept| kept.path == entry.path)
            {
                Some(_) => {
                    let mut gaps = std::mem::take(&mut self.summary.coverage_gaps);
                    record_in(&mut gaps, entry.clone());
                    self.summary.coverage_gaps = gaps;
                }
                None => self.summary.coverage_gaps.push(entry.clone()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(line: usize, read: StatementRead) -> PartGap {
        PartGap::Statement(StatementGap {
            at: None,
            line,
            read,
            causes: Vec::new(),
            detail: "DELETE FROM t".to_string(),
        })
    }

    fn said(refusals: &[StrictRefusal]) -> Vec<String> {
        refusals.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_path_recorded_twice_keeps_its_gaps_once_and_the_less_checked_coverage() {
        let mut ledger = CoverageLedger::default();
        ledger.record(CoverageEntry::new("b.sql", Coverage::Covered));
        ledger.record(CoverageEntry::new("a.sql", Coverage::NotSql));
        for line in [2, 2] {
            ledger.record(CoverageEntry::read(
                "b.sql",
                vec![statement(line, StatementRead::NotParsed)],
                Vec::new(),
            ));
        }
        ledger.record(CoverageEntry::read(
            "b.sql",
            vec![statement(5, StatementRead::ReadInPart)],
            Vec::new(),
        ));
        let paths: Vec<&str> = ledger.entries().iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["a.sql", "b.sql"]);
        assert_eq!(
            ledger.entry("b.sql").map(CoverageEntry::reasons),
            Some(vec![
                "statement not parsed at line 2".to_string(),
                "statement read in part at line 5".to_string()
            ])
        );
        ledger.record(CoverageEntry::new(
            "b.sql",
            Coverage::NotCovered {
                reason: Unread::Submodule,
            },
        ));
        assert_eq!(ledger.gap_count(), 1);
        assert!(!ledger.entry("a.sql").is_some_and(CoverageEntry::is_gap));
    }

    #[test]
    fn strict_refuses_every_gap_and_pedantic_a_limitation_too() {
        let mut ledger = CoverageLedger::default();
        ledger.record(CoverageEntry::read(
            "a.sql",
            Vec::new(),
            vec![StatementGap {
                at: None,
                line: 3,
                read: StatementRead::AnalysisLimited,
                causes: Vec::new(),
                detail: "opaque".to_string(),
            }],
        ));
        ledger.record(CoverageEntry::new("README.md", Coverage::NotSql));
        assert!(ledger.strict_refusals(StrictMode::Strict).is_empty());
        assert_eq!(
            said(&ledger.strict_refusals(StrictMode::Pedantic)),
            ["a.sql: [E_STRICT_INCOMPLETE_ANALYSIS] line 3: incomplete analysis at line 3: opaque"]
        );
        ledger.record(CoverageEntry::new(
            "vendor/lib",
            Coverage::NotCovered {
                reason: Unread::Submodule,
            },
        ));
        assert_eq!(
            said(&ledger.strict_refusals(StrictMode::Strict)),
            ["vendor/lib: [E_STRICT_NOT_ANALYZED] not analyzed: submodule: its files are not in this repository"]
        );
        assert!(ledger.strict_refusals(StrictMode::Permissive).is_empty());
    }

    // A gap on the base side of a change is listed and never refused; one
    // on the head side is.
    #[test]
    fn strict_refuses_only_what_the_change_runs() {
        let at_base = |read| {
            PartGap::Statement(StatementGap {
                at: Some(At::base("main")),
                line: 4,
                read,
                causes: Vec::new(),
                detail: "SELECT".to_string(),
            })
        };
        let mut ledger = CoverageLedger::default();
        ledger.record(CoverageEntry::read(
            "a.sql",
            vec![
                at_base(StatementRead::NotParsed),
                PartGap::NotCompared {
                    at: Some(At::base("main")),
                    reason: "not UTF-8".to_string(),
                    packages: Vec::new(),
                },
            ],
            Vec::new(),
        ));
        ledger.record_project_file(CoverageEntry::new(
            "models/sources.yml",
            Coverage::NotCovered {
                reason: Unread::ProjectFileUnread {
                    at: Some(At::base("main")),
                    detail: "does not parse".to_string(),
                },
            },
        ));
        assert_eq!(ledger.gap_count(), 1);
        assert!(ledger.strict_refusals(StrictMode::Pedantic).is_empty());
        ledger.record(CoverageEntry::read(
            "a.sql",
            vec![PartGap::NotCompared {
                at: Some(At::head("pr")),
                reason: "did not render".to_string(),
                packages: Vec::new(),
            }],
            Vec::new(),
        ));
        assert_eq!(
            said(&ledger.strict_refusals(StrictMode::Strict)),
            ["a.sql: [E_STRICT_NOT_ANALYZED] not analyzed: at pr: did not render"]
        );
    }

    #[test]
    fn a_macro_file_no_model_calls_is_a_gap_and_a_followed_one_is_not() {
        let owner = MacroOwner {
            project_file: "dbt_project.yml".to_string(),
            installed_package: false,
        };
        let mut ledger = CoverageLedger::default();
        ledger.record(CoverageEntry::new(
            "macros/m.sql",
            Coverage::Macros {
                owner: owner.clone(),
                reviewed_through: vec!["models/a.sql".to_string()],
            },
        ));
        assert!(ledger.strict_refusals(StrictMode::Strict).is_empty());
        ledger.replace(CoverageEntry::new(
            "macros/m.sql",
            Coverage::NotCovered {
                reason: Unread::MacrosNotFollowed { owner },
            },
        ));
        assert_eq!(
            said(&ledger.strict_refusals(StrictMode::Strict)),
            ["macros/m.sql: [E_STRICT_NOT_ANALYZED] not analyzed: in a macro path of dbt_project.yml: macro definitions, not statements; no model the run analyzed calls it"]
        );
    }
}
