// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Strict-mode enforcement: the CLI applies [`AnalysisOptions`] to a report
//! after analysis, gating on skipped and opaque statements.

use crate::{analyzer, AnalysisOptions, StrictMode};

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
