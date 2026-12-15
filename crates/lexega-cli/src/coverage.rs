// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A run's coverage ledger ([`CoverageLedger`]): the entries the drivers
//! make of what they read, and the ledger as each output shows it.

use std::fmt::Write as _;

use lexega_core::analyzer::coverage::{
    statement_gaps, Coverage, CoverageEntry, CoverageLedger, PartGap, StatementGap, StrictRefusal,
    Unread,
};
use lexega_core::analyzer::AnalysisReport;

use crate::extension::{ComparisonGaps, Extension};
use crate::io::{macro_owner, SkipReason, SkippedFile};

/// What the paths of a run are, as its reports call them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunPaths {
    /// The paths a commit range changes.
    Changed,
    /// The files a run named or found.
    Found,
}

impl RunPaths {
    /// `count` of the run's files, as a report says it.
    fn files(self, count: usize) -> String {
        let noun = match (self, count) {
            (RunPaths::Changed, 1) => "changed file",
            (RunPaths::Changed, _) => "changed files",
            (RunPaths::Found, 1) => "file",
            (RunPaths::Found, _) => "files",
        };
        format!("{count} {noun}")
    }

    /// `count` of the run's paths not read as SQL, as a report says it.
    fn paths(self, count: usize) -> String {
        let noun = match (self, count) {
            (RunPaths::Changed, 1) => "changed path",
            (RunPaths::Changed, _) => "changed paths",
            (RunPaths::Found, 1) => "path",
            (RunPaths::Found, _) => "paths",
        };
        format!("{count} {noun}")
    }
}

/// The entry of a file a scan or a listing found and left unread for
/// `found.reason`, by the path it is reported by.
pub fn skipped_entry(found: &SkippedFile) -> CoverageEntry {
    let path = found.path.display().to_string();
    let coverage = match &found.reason {
        SkipReason::MacroDirectory(owner) => Coverage::Macros {
            owner: macro_owner(owner),
            reviewed_through: Vec::new(),
        },
        SkipReason::SymbolicLink => Coverage::NotCovered {
            reason: Unread::SymbolicLink {
                at: None,
                detail: found.reason.to_string(),
            },
        },
        SkipReason::UnreadableDirectory => Coverage::NotCovered {
            reason: Unread::UnreadableDirectory,
        },
    };
    CoverageEntry::new(path, coverage)
}

/// The entry of the file reported as `path`, read and analyzed into
/// `report`: what its comparison with its base left unchecked, where the
/// session compared it (each side's statements among it), else the
/// statements of `report` not read whole; and, where its template did not
/// render for a reason no side not compared says, that it was analyzed as
/// written; then `base`, what keeps its findings from being compared with
/// its base's, where something does.
pub(crate) fn read_entry(
    path: &str,
    report: &AnalysisReport,
    render_error: Option<&str>,
    compared: Option<ComparisonGaps>,
    base: Option<PartGap>,
) -> CoverageEntry {
    let (mut gaps, limited) = match compared {
        Some(compared) => (compared.gaps, compared.analysis_limited),
        None => {
            let found = statement_gaps(report, None);
            (
                found.gaps.into_iter().map(PartGap::Statement).collect(),
                found.limited,
            )
        }
    };
    let not_compared = gaps
        .iter()
        .any(|gap| matches!(gap, PartGap::NotCompared { .. }));
    if let Some(reason) = render_error.filter(|_| !not_compared) {
        gaps.push(PartGap::AnalyzedAsWritten {
            reason: reason.to_string(),
        });
    }
    gaps.extend(base);
    CoverageEntry::read(path, gaps, limited)
}

/// The statements of `report`, analyzed from a fragment of the file
/// reported as `path`, not read whole, each placed on the file's line by
/// `place`, which takes a line of the fragment.
pub(crate) fn fragment_entry(
    path: &str,
    report: &AnalysisReport,
    place: impl Fn(usize) -> usize,
) -> CoverageEntry {
    let found = statement_gaps(report, None);
    let placed = |gap: StatementGap| StatementGap {
        line: place(gap.line),
        ..gap
    };
    CoverageEntry::read(
        path,
        found
            .gaps
            .into_iter()
            .map(placed)
            .map(PartGap::Statement)
            .collect(),
        found.limited.into_iter().map(placed).collect(),
    )
}

/// The entry of a path in scope none of whose SQL was read, for `reason`.
pub fn unread_entry(path: impl Into<String>, reason: Unread) -> CoverageEntry {
    CoverageEntry::new(path, Coverage::NotCovered { reason })
}

/// A model a change renders differently, by its path, with the files of
/// the macros that render it or name its relation, by path, at either
/// commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedThrough {
    pub path: String,
    pub macro_files: Vec<String>,
}

/// The paths of the models of `models` whose macros include those of the
/// file `path`.
pub fn models_calling(path: &str, models: &[RenderedThrough]) -> Vec<String> {
    models
        .iter()
        .filter(|model| model.macro_files.iter().any(|file| file == path))
        .map(|model| model.path.clone())
        .collect()
}

/// The ledger's macro files in a change, each with the models it was
/// reviewed through in its place: those of `models` that call its macros.
/// Where those are none, no model the run analyzed calls it, which is a
/// gap.
pub fn follow_macros(ledger: &mut CoverageLedger, models: &[RenderedThrough]) {
    let macros: Vec<CoverageEntry> = ledger
        .entries()
        .iter()
        .filter_map(|entry| match &entry.coverage {
            Coverage::Macros { owner, .. } => {
                let coverage = match models_calling(&entry.path, models).as_slice() {
                    [] => Coverage::NotCovered {
                        reason: Unread::MacrosNotFollowed {
                            owner: owner.clone(),
                        },
                    },
                    calling => Coverage::Macros {
                        owner: owner.clone(),
                        reviewed_through: calling.to_vec(),
                    },
                };
                Some(CoverageEntry {
                    coverage,
                    ..entry.clone()
                })
            }
            Coverage::Covered
            | Coverage::PartlyCovered { .. }
            | Coverage::NotCovered { .. }
            | Coverage::NotSql => None,
        })
        .collect();
    for entry in macros {
        ledger.replace(entry);
    }
}

/// Say on standard error each of `refusals`.
pub fn print_strict_refusals(refusals: &[StrictRefusal]) {
    for refusal in refusals {
        eprintln!("{}", refusal);
    }
}

/// The ledger as JSON reports give it: how many paths it did not fully
/// check, how many it does not read as SQL, every entry, and the project
/// files whose gaps are the run's.
pub fn json(ledger: &CoverageLedger) -> serde_json::Value {
    serde_json::json!({
        "gaps": ledger.gap_count(),
        "not_sql": ledger.not_sql().count(),
        "entries": ledger.entries(),
        "project_files": ledger.project_files(),
    })
}

/// The ledger's headline: how many of its SQL paths the run did not fully
/// check. `None` where it holds none.
pub(crate) fn headline(ledger: &CoverageLedger, paths: RunPaths) -> Option<String> {
    let total = ledger.entries().len() - ledger.not_sql().count();
    // A change's files the change renders otherwise are no changed files.
    let files = match (paths, ledger.rendered_otherwise_count()) {
        (RunPaths::Changed, 0) | (RunPaths::Found, _) => paths.files(total),
        (RunPaths::Changed, otherwise) => format!(
            "{total} files ({} changed, {otherwise} the change renders otherwise)",
            total - otherwise
        ),
    };
    match (total, ledger.gap_count()) {
        (0, _) => None,
        (1, 0) => Some(format!("{files} fully checked")),
        (_, 0) => Some(format!("all {files} fully checked")),
        (_, gaps) => Some(format!("{gaps} of {files} not fully checked")),
    }
}

/// Each gap of `entries` as a report lists it: its path, then why, and
/// what reads each run of it this build did not follow, as `ext` names it.
pub(crate) fn gap_lines<'e>(
    entries: impl IntoIterator<Item = &'e CoverageEntry>,
    ext: &dyn Extension,
) -> Vec<(String, String)> {
    entries
        .into_iter()
        .filter(|entry| entry.is_gap())
        .map(|entry| {
            let mut reasons = entry.reasons();
            for note in run_notes(entry, ext) {
                reasons.push(note);
            }
            (entry.path.clone(), reasons.join("; "))
        })
        .collect()
}

/// What reads each run of `entry` not followed, as `ext` names it, each
/// once.
fn run_notes(entry: &CoverageEntry, ext: &dyn Extension) -> Vec<String> {
    let gaps: &[PartGap] = match &entry.coverage {
        Coverage::PartlyCovered { gaps } => gaps,
        Coverage::Covered
        | Coverage::NotCovered { .. }
        | Coverage::Macros { .. }
        | Coverage::NotSql => &[],
    };
    let mut notes: Vec<String> = Vec::new();
    for gap in gaps {
        let causes = match gap {
            PartGap::Statement(gap) => gap.causes.as_slice(),
            PartGap::EmbeddedNotRead { .. }
            | PartGap::AnalyzedAsWritten { .. }
            | PartGap::NotCompared { .. }
            | PartGap::FindingsNotCompared { .. } => &[],
        };
        for cause in causes {
            let run = match cause {
                lexega_core::analyzer::IncompleteCause::RunNotRead { run } => *run,
                lexega_core::analyzer::IncompleteCause::TemplateChoice { .. }
                | lexega_core::analyzer::IncompleteCause::UnresolvedMacro
                | lexega_core::analyzer::IncompleteCause::NameNotKnown
                | lexega_core::analyzer::IncompleteCause::OwnTextKept => continue,
            };
            if let Some(note) = ext.held_text_note(run) {
                if !notes.contains(&note) {
                    notes.push(note);
                }
            }
        }
    }
    notes
}

/// The headline of the project files whose gaps are the run's: each says
/// its own.
fn project_files_headline(ledger: &CoverageLedger) -> Option<String> {
    match ledger.project_files().len() {
        0 => None,
        1 => Some("1 project file not fully checked".to_string()),
        count => Some(format!("{count} project files not fully checked")),
    }
}

/// The ledger in a text report: its headline, each gap, how many paths it
/// does not read as SQL, and each project file whose gap is the run's.
pub fn text(ledger: &CoverageLedger, paths: RunPaths, ext: &dyn Extension) -> String {
    let mut text = String::new();
    if let Some(headline) = headline(ledger, paths) {
        let _ = writeln!(text, "Coverage: {headline}");
    }
    for (path, reasons) in gap_lines(ledger.entries(), ext) {
        let _ = writeln!(text, "  - {path}: {reasons}");
    }
    let not_sql = ledger.not_sql().count();
    if not_sql > 0 {
        let _ = writeln!(
            text,
            "Not SQL: {}, not read (the JSON report lists them)",
            paths.paths(not_sql)
        );
    }
    if let Some(headline) = project_files_headline(ledger) {
        let _ = writeln!(text, "Project files: {headline}");
        for (path, reasons) in gap_lines(ledger.project_files(), ext) {
            let _ = writeln!(text, "  - {path}: {reasons}");
        }
    }
    text
}

/// The ledger in a Markdown report: its headline, each gap, the paths it
/// does not read as SQL in a collapsed list, and each project file whose
/// gap is the run's.
pub fn markdown(ledger: &CoverageLedger, paths: RunPaths, ext: &dyn Extension) -> String {
    let mut md = String::new();
    if let Some(headline) = headline(ledger, paths) {
        let mark = if ledger.gap_count() > 0 {
            "⚠️ "
        } else {
            ""
        };
        let _ = writeln!(md, "**{mark}Coverage: {headline}**\n");
    }
    let gaps = gap_lines(ledger.entries(), ext);
    for (path, reasons) in &gaps {
        let _ = writeln!(md, "- `{path}`: {reasons}");
    }
    if !gaps.is_empty() {
        md.push('\n');
    }
    if let Some(headline) = project_files_headline(ledger) {
        let _ = writeln!(md, "**⚠️ Project files: {headline}**\n");
        for (path, reasons) in gap_lines(ledger.project_files(), ext) {
            let _ = writeln!(md, "- `{path}`: {reasons}");
        }
        md.push('\n');
    }
    let not_sql: Vec<&CoverageEntry> = ledger.not_sql().collect();
    if !not_sql.is_empty() {
        let _ = writeln!(
            md,
            "<details>\n<summary>{} not read as SQL</summary>\n",
            paths.paths(not_sql.len())
        );
        for entry in not_sql {
            let _ = writeln!(md, "- `{}`", entry.path);
        }
        md.push_str("\n</details>\n\n");
    }
    md
}

/// The run note SARIF and GitLab reports carry of the ledger: its headline
/// and each gap, then each project file whose gap is the run's; `None` where it
/// has none.
pub fn run_note(ledger: &CoverageLedger, paths: RunPaths, ext: &dyn Extension) -> Option<String> {
    let listed = |entries: &[CoverageEntry]| {
        gap_lines(entries, ext)
            .into_iter()
            .map(|(path, reasons)| format!("{path} ({reasons})"))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let mut parts: Vec<String> = Vec::new();
    if ledger.gap_count() > 0 {
        if let Some(headline) = headline(ledger, paths) {
            parts.push(format!("{}: {}", headline, listed(ledger.entries())));
        }
    }
    if let Some(headline) = project_files_headline(ledger) {
        parts.push(format!("{}: {}", headline, listed(ledger.project_files())));
    }
    match parts.is_empty() {
        true => None,
        false => Some(format!("Coverage: {}.", parts.join(". "))),
    }
}
