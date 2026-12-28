// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Pre-execution risk control and analysis
//!
//! This module provides risk analysis capabilities for SQL queries before execution,
//! enabling blast radius estimation, cost risk detection, and semantic change tracking.

mod config;
pub mod coverage;
mod evidence_utils;
pub mod gl_sast;
mod metrics;
pub mod placeholder_classifier;
pub mod sarif;

pub(crate) use metrics::facts_tableref_to_metadata;

pub use config::{AnalysisConfig, BoundParameter, TraceKeeps};
pub use coverage::{
    statement_gaps, At, Coverage, CoverageEntry, CoverageLedger, MacroOwner, PartGap, Side,
    StatementGap, StatementGaps, StatementRead, StrictRefusal, Unread,
};
pub use evidence_utils::{LineIndex, TextPosition};
pub use gl_sast::{to_gl_sast, GlSastReport};
pub(crate) use metrics::CatalogSubject;
pub use metrics::{MetricsCollector, StatementSubject, SubjectObject, Undertaking};
pub use placeholder_classifier::{
    classify_placeholder, classify_placeholders, compute_placeholder_stats, PlaceholderStats,
};
pub use sarif::{to_sarif, SarifReport, ToolRun};

use chrono::Utc;

use crate::span_order::SpanOrder;
use serde::{Deserialize, Serialize};

/// Source of a policy finding
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingSource {
    /// Built-in analyzer (YAML rules in builtin_rules.yaml)
    BuiltIn,
    /// Custom user-defined rule
    Custom,
}

impl From<crate::rules::RuleOrigin> for FindingSource {
    fn from(origin: crate::rules::RuleOrigin) -> Self {
        match origin {
            crate::rules::RuleOrigin::BuiltIn => FindingSource::BuiltIn,
            crate::rules::RuleOrigin::Custom => FindingSource::Custom,
        }
    }
}

/// Current schema version for risk artifacts
pub const RISK_SCHEMA_VERSION: u32 = 2;

/// Category of skipped statement
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkipReason {
    /// Statement type not yet implemented
    UnimplementedStatementType,
    /// OpaqueContent or other unparsed construct (rare edge case)
    UnparsedConstruct,
    /// A sqlcmd command line that runs what the analysis did not read
    SqlcmdCommand(SqlcmdUnread),
    /// A template branch the render did not take, its choice resting on a
    /// value the run does not know: SQL that may run, not read.
    TemplateBranch {
        /// The condition the choice rests on, as written.
        condition: String,
    },
    /// A dbt hook or grant the model is given whose SQL the render does not
    /// know: SQL that runs beside the model, not read.
    HookNotRead,
    /// A statement a Jinja comment holds, in a template outside a dbt
    /// project: SQL a client that does not read Jinja runs, not read.
    JinjaComment,
    /// Other/unknown reason
    Other(String),
}

/// What a sqlcmd command line runs that the analysis did not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqlcmdUnread {
    /// `:r file`: the file's statements, read into the batch
    IncludedFile,
    /// `:connect server`: the batch, run on another server
    OtherServer,
    /// `!! command`: an operating-system command
    OsCommand,
    /// `:ed`: the batch as the editor leaves it
    EditedBatch,
    /// `:exit(query)`: the query, sent with the batch
    ExitQuery,
}

impl SqlcmdUnread {
    /// The name an analysis limitation records it by.
    pub fn as_snake_case(self) -> &'static str {
        match self {
            SqlcmdUnread::IncludedFile => "included_file",
            SqlcmdUnread::OtherServer => "other_server",
            SqlcmdUnread::OsCommand => "os_command",
            SqlcmdUnread::EditedBatch => "edited_batch",
            SqlcmdUnread::ExitQuery => "exit_query",
        }
    }

    /// What the command does, as a report says it after the line it is on.
    pub fn describe(self) -> &'static str {
        match self {
            SqlcmdUnread::IncludedFile => "includes a file the analysis did not read",
            SqlcmdUnread::OtherServer => {
                "sends the batch to another server, which the analysis did not see"
            }
            SqlcmdUnread::OsCommand => "runs an operating-system command",
            SqlcmdUnread::EditedBatch => {
                "sends the batch as an editor leaves it, which the analysis did not read"
            }
            SqlcmdUnread::ExitQuery => "sends a query the analysis did not read",
        }
    }
}

/// A statement that parsed and that the analysis did not read whole.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncompleteStatement {
    /// Line number (1-indexed)
    pub line_number: usize,
    /// Statement prefix (first 60 chars), masked as a report masks text
    pub statement_prefix: String,
    /// How much of it the analysis read.
    pub extent: IncompleteExtent,
    /// Why, strongest first, each once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<IncompleteCause>,
}

/// Why the analysis did not read all of a statement. Declared strongest
/// first: the order a statement's causes are listed in.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IncompleteCause {
    /// SQL it runs was not read.
    RunNotRead { run: RunUnread },
    /// A template choice in it rests on a value the run does not know.
    TemplateChoice { condition: String },
    /// It holds text a template macro gives that the render did not
    /// resolve.
    UnresolvedMacro,
    /// It names an object with a value the run does not know
    /// (`IDENTIFIER(…)`).
    NameNotKnown,
    /// Part of its own text was kept as written: the parser, or the
    /// analysis of its kind, did not read it.
    OwnTextKept,
}

/// Why SQL a statement runs was not read. Declared strongest first: the
/// causes the text decides, alike for every analysis, then those that
/// depend on how far the analysis follows the text.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunUnread {
    /// A staged file (`EXECUTE IMMEDIATE FROM`).
    StagedFile,
    /// The rows a query returns (`\gexec`).
    QueryRows,
    /// Its argument was not read (`EXEC (…)` that is not one expression).
    ArgumentNotRead,
    /// The routine it runs is named by a value not known
    /// (`EXEC @proc`, `CALL IDENTIFIER(…)`).
    TargetNotKnown,
    /// The routine it calls is one of several the name may mean.
    RoutineNotKnown,
    /// A routine another file defines runs the text it passes.
    RoutineElsewhere,
    /// A routine it calls, or one it creates that no call reaches, runs SQL
    /// text that is not read where the routine runs it.
    RoutineRunsUnread,
    /// Its text is a value read from data or a function's result.
    ValueNotKnown,
    /// A variable holds its text, and this analysis does not follow it.
    HeldTextNotFollowed,
    /// Its text is built from pieces, and this analysis does not build it.
    BuiltTextNotFollowed,
    /// A value that may reach it is neither a literal nor text the
    /// analysis built.
    UnknownBranch,
    /// Text the analysis named and never read.
    NotMet,
    /// Its text does not parse.
    NotParsed,
    /// A literal whose content does not decode.
    NotDecoded,
    /// It parsed, and its analysis failed.
    AnalysisFailed,
    /// It runs inside SQL text at the deepest level read.
    PastDepth,
    /// The run's budget for SQL text it runs is spent.
    PastBudget,
    /// It was read, and a statement of it was not read whole.
    BodyReadInPart,
    /// What a statement of the SQL text it runs does to tables is not
    /// followed by this analysis.
    RelationsNotFollowed,
    /// What a statement of a routine it runs (one it calls, or a trigger
    /// its write fires) does to tables is not followed by this analysis.
    RoutineRelationsNotFollowed,
    /// The limit on following loops and calls again is reached in it, or in
    /// the body it creates: each statement is read, and what repeated loops
    /// and calls do to tables and variables is followed in part.
    LoopsAndCallsInPart,
}

impl std::fmt::Display for RunUnread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RunUnread::StagedFile => "a staged file it runs is not read",
            RunUnread::QueryRows => "the rows of the query it runs are not read",
            RunUnread::ArgumentNotRead => {
                "the text it runs is not one expression the analysis reads"
            }
            RunUnread::TargetNotKnown => "the routine it runs is named by a value not known",
            RunUnread::RoutineNotKnown => {
                "the routine it calls is one of several the name may mean"
            }
            RunUnread::RoutineElsewhere => "a routine another file defines runs the text it passes",
            RunUnread::RoutineRunsUnread => {
                "a routine it calls or creates runs SQL text that is not read where the routine runs it"
            }
            RunUnread::ValueNotKnown => {
                "the text it runs is a value read from data or a function's result"
            }
            RunUnread::HeldTextNotFollowed => {
                "a variable holds the text it runs, and this analysis does not follow it"
            }
            RunUnread::BuiltTextNotFollowed => {
                "the text it runs is built from pieces, and this analysis does not build it"
            }
            RunUnread::UnknownBranch => "a value that may reach the text it runs is not known",
            RunUnread::NotMet => "the text it runs was not read",
            RunUnread::NotParsed => "the text it runs does not parse",
            RunUnread::NotDecoded => "the literal it runs does not decode",
            RunUnread::AnalysisFailed => "the analysis of the text it runs failed",
            RunUnread::PastDepth => "it runs SQL nested deeper than the analysis reads",
            RunUnread::PastBudget => "the analysis's budget for SQL that statements run is spent",
            RunUnread::BodyReadInPart => "a statement of the text it runs was not read whole",
            RunUnread::RelationsNotFollowed => {
                "what the SQL text it runs does to tables is not followed"
            }
            RunUnread::RoutineRelationsNotFollowed => {
                "what a routine it runs does to tables is not followed"
            }
            RunUnread::LoopsAndCallsInPart => {
                "it reaches the limit on following loops and calls again, so what they do is followed in part"
            }
        })
    }
}

impl std::fmt::Display for IncompleteCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IncompleteCause::RunNotRead { run } => run.fmt(f),
            IncompleteCause::TemplateChoice { condition } => {
                write!(f, "a template choice in it rests on `{condition}`")
            }
            IncompleteCause::UnresolvedMacro => {
                f.write_str("it holds text a template macro gives that the render did not resolve")
            }
            IncompleteCause::NameNotKnown => {
                f.write_str("it names an object with a value not known")
            }
            IncompleteCause::OwnTextKept => f.write_str("part of its text was kept as written"),
        }
    }
}

impl IncompleteStatement {
    /// Its causes as a report says them, `; `-separated; `None` with none.
    pub fn causes_said(&self) -> Option<String> {
        (!self.causes.is_empty()).then(|| {
            self.causes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        })
    }
}

impl RunUnread {
    /// Whether another reading of the same text may read it: the budget
    /// spent before it, and which routines the files beside it define,
    /// differ from one reading to the next.
    pub fn depends_on_context(self) -> bool {
        match self {
            RunUnread::PastBudget
            | RunUnread::RoutineElsewhere
            | RunUnread::RoutineRunsUnread
            | RunUnread::RoutineNotKnown
            | RunUnread::RoutineRelationsNotFollowed
            | RunUnread::LoopsAndCallsInPart => true,
            RunUnread::StagedFile
            | RunUnread::QueryRows
            | RunUnread::ArgumentNotRead
            | RunUnread::TargetNotKnown
            | RunUnread::ValueNotKnown
            | RunUnread::HeldTextNotFollowed
            | RunUnread::BuiltTextNotFollowed
            | RunUnread::UnknownBranch
            | RunUnread::NotMet
            | RunUnread::NotParsed
            | RunUnread::NotDecoded
            | RunUnread::AnalysisFailed
            | RunUnread::PastDepth
            | RunUnread::BodyReadInPart
            | RunUnread::RelationsNotFollowed => false,
        }
    }
}

/// How much of a statement that parsed the analysis read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteExtent {
    /// Its kind, and part of its text: an action, a query or a body was
    /// kept as written. Rules saw the part that was read.
    ReadInPart,
    /// None of it: rules saw nothing of it.
    NotAnalyzed,
}

/// What became of a statement a report did not read whole, as its coverage
/// lines count it ([`AnalysisReport::not_read_by_kind`]), in report order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NotReadKind {
    /// It did not parse, its statement type is not implemented, or it was
    /// skipped for another reason.
    Unrecognized,
    /// A template branch the render did not take, its choice resting on a
    /// value the run does not know.
    TemplateBranch,
    /// A dbt hook or grant whose SQL the render does not know.
    HookNotRead,
    /// A statement a Jinja comment holds outside a dbt project.
    JinjaComment,
    /// It parsed, and rules saw part of it.
    ReadInPart,
    /// It parsed, and rules saw none of it.
    NotAnalyzed,
    /// A sqlcmd command line that runs what the analysis did not read.
    SqlcmdNotRead,
}

impl SkipReason {
    /// What a report says of the statement it skipped for this reason.
    pub fn not_read_kind(&self) -> NotReadKind {
        match self {
            SkipReason::UnimplementedStatementType
            | SkipReason::UnparsedConstruct
            | SkipReason::Other(_) => NotReadKind::Unrecognized,
            SkipReason::SqlcmdCommand(_) => NotReadKind::SqlcmdNotRead,
            SkipReason::TemplateBranch { .. } => NotReadKind::TemplateBranch,
            SkipReason::HookNotRead => NotReadKind::HookNotRead,
            SkipReason::JinjaComment => NotReadKind::JinjaComment,
        }
    }
}

impl IncompleteExtent {
    /// What a report says of a statement it read to this extent.
    pub fn not_read_kind(self) -> NotReadKind {
        match self {
            IncompleteExtent::ReadInPart => NotReadKind::ReadInPart,
            IncompleteExtent::NotAnalyzed => NotReadKind::NotAnalyzed,
        }
    }
}

/// A statement a report did not read whole ([`AnalysisReport::not_read`]).
#[derive(Debug, Clone, Copy)]
pub enum NotRead<'r> {
    /// It did not parse.
    Skipped(&'r SkippedStatement),
    /// It parsed, and the analysis read part of it or none of it.
    Incomplete(&'r IncompleteStatement),
}

impl NotRead<'_> {
    /// Its line number (1-indexed).
    pub fn line_number(&self) -> usize {
        match self {
            NotRead::Skipped(skipped) => skipped.line_number,
            NotRead::Incomplete(incomplete) => incomplete.line_number,
        }
    }

    /// The start of its text, masked as a report masks text.
    pub fn statement_prefix(&self) -> &str {
        match self {
            NotRead::Skipped(skipped) => &skipped.statement_prefix,
            NotRead::Incomplete(incomplete) => &incomplete.statement_prefix,
        }
    }
}

/// Details about a skipped statement
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedStatement {
    /// Why it was skipped
    pub reason: SkipReason,
    /// Line number (1-indexed) or 0 if unknown
    pub line_number: usize,
    /// Statement kind/prefix (first 50 chars)
    pub statement_prefix: String,
    /// Best-guess impact category: control, security, ddl, dml, or unknown
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact_category: Option<String>,
}

impl SkippedStatement {
    /// Guess the impact category based on statement text
    pub fn guess_impact_category(statement_text: &str) -> String {
        let upper = statement_text.to_uppercase();

        // Security-related statements
        if upper.contains("POLICY")
            || upper.contains("GRANT")
            || upper.contains("REVOKE")
            || upper.contains("MASKING")
            || upper.contains("ROW ACCESS")
            || upper.contains("SECURITY")
            || upper.contains("AUTHENTICATION")
            || upper.contains("INTEGRATION")
            || upper.contains("NETWORK POLICY")
        {
            return "security".to_string();
        }

        // Control-related statements
        if upper.starts_with("ALTER SESSION")
            || upper.starts_with("SET ")
            || upper.contains("BEGIN")
            || upper.contains("COMMIT")
            || upper.contains("ROLLBACK")
            || upper.contains("TRANSACTION")
        {
            return "control".to_string();
        }

        // DDL statements
        if upper.starts_with("CREATE ")
            || upper.starts_with("ALTER ")
            || upper.starts_with("DROP ")
            || upper.starts_with("TRUNCATE")
            || upper.starts_with("RENAME")
        {
            return "ddl".to_string();
        }

        // DML statements
        if upper.starts_with("SELECT")
            || upper.starts_with("INSERT")
            || upper.starts_with("UPDATE")
            || upper.starts_with("DELETE")
            || upper.starts_with("MERGE")
            || upper.starts_with("WITH ")
        {
            // CTE-based queries
            return "dml".to_string();
        }

        "unknown".to_string()
    }
}

// ============================================================================
// Placeholder Tracking (for Jinja templates requiring runtime introspection)
// ============================================================================

/// Where in the SQL the placeholder appears (impact zone)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ImpactZone {
    /// WHERE clause predicate
    Where,
    /// JOIN condition or join table
    Join,
    /// FROM clause table reference
    From,
    /// SELECT projection
    Select,
    /// GROUP BY clause
    GroupBy,
    /// HAVING clause (filter on aggregates)
    Having,
    /// QUALIFY clause (window function filter)
    Qualify,
    /// ORDER BY clause
    OrderBy,
    /// LIMIT/OFFSET clause
    Limit,
    /// DML target table (INSERT/UPDATE/DELETE/MERGE)
    DmlTarget,
    /// DDL object (CREATE/ALTER/DROP target)
    DdlObject,
    /// Could not determine zone (treated as high-impact for safety)
    Unknown,
    /// Other known but low-impact location
    Other,
}

impl ImpactZone {
    /// Whether this zone is high-impact (affects semantics significantly)
    pub fn is_high_impact(&self) -> bool {
        match self {
            ImpactZone::Where
            | ImpactZone::Join
            | ImpactZone::From
            | ImpactZone::Having
            | ImpactZone::Qualify
            | ImpactZone::DmlTarget
            | ImpactZone::DdlObject => true,
            // Not known: taken for the worst.
            ImpactZone::Unknown => true,
            ImpactZone::Select
            | ImpactZone::GroupBy
            | ImpactZone::OrderBy
            | ImpactZone::Limit
            | ImpactZone::Other => false,
        }
    }
}

/// Aggregated placeholder summary for a file or batch
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "PlaceholderSummary"))]
pub struct PlaceholderSummary {
    /// Total placeholder count
    pub total: usize,
    /// Statements that contain placeholders
    pub statements_impacted: usize,
    /// High-impact placeholders (WHERE, JOIN, FROM, DML_TARGET, DDL_OBJECT)
    pub high_impact: usize,
    /// Low-impact placeholders (SELECT, ORDER_BY, etc.)
    pub low_impact: usize,
    /// Top placeholder sources (macro name -> count)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_sources: Vec<(String, usize)>,
    /// Top placeholder kinds (kind -> count)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_kinds: Vec<(String, usize)>,
}

/// Render completeness level
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
#[cfg_attr(feature = "schema", schemars(rename = "RenderCompleteness"))]
pub enum RenderCompleteness {
    /// No placeholders, full resolution
    #[default]
    Full,
    /// Some placeholders inserted but only in low-impact zones (SELECT, ORDER BY, etc.)
    PartialLowImpactOnly,
    /// Some placeholders inserted including high-impact zones (WHERE, JOIN, FROM, etc.)
    Partial,
    /// A template was present but could not be rendered — analysis ran on the
    /// template text itself, so the rendered shape of the SQL is unknown
    NotRendered,
}

/// Confidence level for analysis results
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
#[cfg_attr(feature = "schema", schemars(rename = "ConfidenceLevel"))]
pub enum ConfidenceLevel {
    /// Low confidence - placeholders in critical zones
    Low,
    /// Medium confidence - some uncertainty
    Medium,
    /// High confidence - full resolution
    #[default]
    High,
}

/// How many of the evaluated rules ran without analysis they use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "AnalysisDepth"))]
pub struct AnalysisDepth {
    /// Rules evaluated in this run.
    pub rules_total: usize,
    /// Rules among them that use analysis this build does not include.
    /// They may stay silent or report less precisely.
    pub rules_limited: usize,
}

impl std::fmt::Display for AnalysisDepth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} of {} rules use analysis this build does not include and may stay silent or report less precisely.",
            self.rules_limited, self.rules_total
        )
    }
}

/// Findings extracted from a single statement (for debugging custom rules)
/// Reason code for rule rejection (machine-readable)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    Disabled,
    NodetypeMismatch,
    ConditionFailed,
    ResolutionLimitHit,
}

/// Structured details for rule rejection
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RejectionDetails {
    NodetypeMismatch {
        expected: Vec<String>,
        actual: String,
    },
    ConditionFailed {
        block_type: String,
        expected_conditions: usize,
        matched_conditions: usize,
    },
    Empty {},
}

/// Information about a rule that was evaluated but didn't trigger
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluatedRule {
    /// Rule ID
    pub rule_id: String,
    /// Rule name for context
    pub rule_name: String,
    /// Machine-readable reason code
    pub reason_code: ReasonCode,
    /// Human-readable explanation
    pub reason: String,
    /// Structured details (machine-actionable)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<RejectionDetails>,
    /// Whether this is a terminal condition (intentional bypass) vs a failed match
    #[serde(skip_serializing_if = "is_false")]
    pub terminal: bool,
}

/// Helper for serde skip_serializing_if
fn is_false(value: &bool) -> bool {
    !*value
}

/// Helper for serde skip_serializing_if on usize fields
fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Resolution warning for column tracking limitations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolutionWarning {
    /// Kind of resolution issue
    pub kind: String,
    /// Column that couldn't be fully resolved
    pub column: String,
    /// Where resolution stopped (cte, derived_table, unknown)
    pub stopped_at: String,
    /// Detailed reason
    pub reason: String,
}

/// Summary of rule evaluation for a statement
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationSummary {
    /// Total rules evaluated
    pub evaluated: usize,
    /// Rules that matched
    pub matched: usize,
    /// Rules that were rejected
    pub rejected: usize,
    /// Whether the rejection list was truncated
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Grouped summary of rejected rules by reason
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedSummary {
    /// Rules rejected due to statement-type mismatch
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub node_type_mismatch: Vec<String>,
    /// Breakdown of other rejections by reason code. `BTreeMap` for
    /// deterministic key order in serialized output.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub other_rejections: std::collections::BTreeMap<String, usize>,
}

/// Simplified view of a rule that almost matched (verbose mode)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlmostMatchedRule {
    /// Rule identifier
    pub rule_id: String,
    /// Human-readable rule name
    pub rule_name: String,
    /// Brief explanation
    pub reason: String,
}

// ─────────────────────────────────────────────────────────────────────
// V1 diagnostic surface — populated by `analyze_risk_core` when
// `trace_mode` is on, using the v1 rules engine's introspection
// (`crate::rules::evaluate_rules_with_explain`).
// ─────────────────────────────────────────────────────────────────────

/// Per-statement explanation of v1 rule evaluation: which rules
/// matched, and for those that didn't, why (path-by-path).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StatementExplanation {
    /// Source span of the statement this explanation describes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_span: Option<crate::lexer::token::Span>,
    /// First 80 chars of the statement source for human navigation.
    pub statement_preview: String,
    /// Rule IDs that fired for this statement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_rules: Vec<String>,
    /// Rule IDs that were evaluated but didn't fire, with the typed
    /// (rendered) rejection explanation for each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_rules: Vec<RejectedRuleExplanation>,
}

/// One rule that was evaluated against a statement and didn't fire,
/// along with the explanation paths the engine recorded.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RejectedRuleExplanation {
    pub rule_id: String,
    pub explanation: crate::rules::RuleExplanation,
}

/// Statement-level finding and rule matching information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatementTrace {
    /// Line number where statement starts
    pub line_number: usize,
    /// First 80 chars of statement
    pub statement_preview: String,
    /// Custom rules that matched this statement (empty if none)
    pub matched_rules: Vec<String>,
    /// Summary of rule evaluation
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluation_summary: Option<EvaluationSummary>,
    /// Rules that were evaluated but didn't match (for debugging)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evaluated_but_not_matched: Vec<EvaluatedRule>,
    /// Rules that almost matched (verbose mode)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub almost_matched: Vec<AlmostMatchedRule>,
    /// Grouped summary of obvious mismatches (trace mode only)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected_summary: Option<RejectedSummary>,
    /// Resolution warnings (column tracking limitations)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolution_warnings: Vec<ResolutionWarning>,
    /// Per-statement IR-native facts (trace mode only). The public
    /// [`crate::facts::StatementFacts`] carrier exposes everything
    /// rules can reason about: tables read/written, scopes, joins,
    /// predicates, aggregates, projections, policy / integration /
    /// privilege sub-trees, etc. Plan types (`RelPlan` and its
    /// siblings) are deliberately not surfaced here — the public
    /// schema is facts-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facts: Option<Box<crate::facts::StatementFacts>>,
    /// The statement is of SQL text another statement runs: its facts' spans
    /// are places in that text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_sql_text: bool,
    /// The whole statement as the report quotes it, its secrets masked and
    /// its comments left out, where the trace keeps it
    /// ([`TraceKeeps::FactsAndText`]). No report prints it.
    #[serde(skip)]
    pub text: Option<String>,
}

/// Explicit details about what analysis could not interpret.
///
/// This is complementary to `skipped_details`:
/// - `skipped_details` => statement types we did not implement (high-level summary).
/// - `analysis_limitations` => per-statement detail for anything we could not fully analyze,
///   including completely skipped statements and opaque inner constructs inside parsed statements.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisLimitation {
    /// Line number where statement starts
    pub line_number: usize,

    /// First 80-ish chars of statement (single-line preview)
    pub statement_preview: String,

    /// Exact limitation markers emitted during semantic extraction.
    ///
    /// These are intentionally human-readable and grep-friendly.
    pub limitations: Vec<String>,
}

/// Metadata about the catalog used for analysis
///
/// Enables trust assessment: was the catalog fresh enough?
/// Are there gaps where referenced tables weren't in the catalog?
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CatalogInfo {
    /// Was a catalog provided?
    pub catalog_loaded: bool,

    /// Path to the catalog file (if loaded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_path: Option<String>,

    /// SHA-256 of the catalog snapshot content. Identifies the exact catalog
    /// state this analysis consulted, independent of path or timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_sha256: Option<String>,

    /// When the catalog was generated (ISO8601 from generated_at field)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<String>,

    /// Age of the catalog in hours (computed from generated_at)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_hours: Option<f64>,

    /// Warning if catalog is stale (>24h old)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_warning: Option<String>,

    /// Warning if tables of the catalog list their columns without
    /// recording their order, with how to record it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_order_warning: Option<String>,

    /// Tables referenced in SQL but not found in catalog
    /// These represent gaps where FK/PK/constraint analysis was not possible
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_tables: Vec<String>,

    /// Count of tables in the catalog
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_table_count: Option<usize>,
}

/// What a run measured. Keeps pre-merge gate history and repository
/// posture history distinguishable to whatever reads the artifacts when
/// both kinds share a storage location.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "RunScope"))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunScope {
    /// Pre-merge evaluation of a commit range (`review`, `diff`).
    Change {
        /// Base ref or commit of the compared range, as given to the CLI.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<String>,
        /// Head ref or commit of the compared range, as given to the CLI.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head: Option<String>,
        /// Stable identifier of the change under review (PR / MR number).
        /// From `--change-id` or detected from the CI environment. Lets
        /// consumers group repeated runs of the same change (each push to
        /// an open PR re-runs the review).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change_id: Option<String>,
        /// The files that govern the run (its policy, the policy's
        /// exceptions, its custom rules) that the range changes. The run
        /// reads each one as the range's base has it, so a change is not
        /// judged by terms it rewrites. A file the base doesn't have is read
        /// as given, as a run of the base would read it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        governing_changes: Vec<GoverningFileChange>,
    },
    /// Evaluation of the repository state as checked out (`analyze`).
    Snapshot {
        /// Commit SHA of the analyzed state, when provided via `--commit`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
    },
    /// Evaluation of a single statement at execution time.
    Runtime,
}

/// The kind of a run, without its details. Policy entries use lists of
/// these (`run_scopes:`) to state which kinds of runs they apply to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "RunScopeKind"))]
#[serde(rename_all = "snake_case")]
pub enum RunScopeKind {
    /// Pre-merge evaluation of a commit range (`review`, `diff`).
    Change,
    /// Evaluation of the repository state as checked out (`analyze`).
    Snapshot,
    /// Evaluation of a single statement at execution time.
    Runtime,
}

impl RunScope {
    pub fn kind(&self) -> RunScopeKind {
        match self {
            RunScope::Change { .. } => RunScopeKind::Change,
            RunScope::Snapshot { .. } => RunScopeKind::Snapshot,
            RunScope::Runtime => RunScopeKind::Runtime,
        }
    }

    /// The governing files the range changes; none for a run over no range.
    pub fn governing_changes(&self) -> &[GoverningFileChange] {
        match self {
            RunScope::Change {
                governing_changes, ..
            } => governing_changes,
            RunScope::Snapshot { .. } | RunScope::Runtime => &[],
        }
    }

    /// The sentence each report says about each governing file the range
    /// changes, in order; none for a run over no range.
    pub fn governing_notes(&self) -> Vec<String> {
        match self {
            RunScope::Change {
                base,
                governing_changes,
                ..
            } => governing_changes
                .iter()
                .map(|change| change.note(base.as_deref()))
                .collect(),
            RunScope::Snapshot { .. } | RunScope::Runtime => Vec::new(),
        }
    }
}

/// A file that governs a run: what it is judged by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "GoverningFile"))]
#[serde(rename_all = "snake_case")]
pub enum GoverningFile {
    /// The policy `--policy` names.
    Policy,
    /// The exceptions file `--exceptions` names.
    Exceptions,
    /// The custom rules file `--custom-rules` names.
    CustomRules,
}

impl GoverningFile {
    /// What the file is called in a sentence.
    pub fn label(self) -> &'static str {
        match self {
            GoverningFile::Policy => "the policy",
            GoverningFile::Exceptions => "the exceptions file",
            GoverningFile::CustomRules => "the custom rules file",
        }
    }
}

/// How a commit range changes a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "FileChange"))]
#[serde(rename_all = "snake_case")]
pub enum FileChange {
    /// The base does not have the file and the head does.
    Added,
    /// Both commits have the file, with different contents.
    Modified,
    /// The base has the file and the head does not.
    Removed,
}

/// A governing file a commit range changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "GoverningFileChange"))]
pub struct GoverningFileChange {
    /// What the file is to the run.
    pub file: GoverningFile,
    /// The file's path from the repository root.
    pub path: String,
    pub change: FileChange,
}

impl GoverningFileChange {
    /// The sentence a report says this in, for a range whose base is
    /// `base`.
    pub fn note(&self, base: Option<&str>) -> String {
        let what = self.file.label();
        let path = &self.path;
        let base = match base {
            Some(commit) => format!("the base commit ({commit})"),
            None => "the base commit".to_string(),
        };
        match self.change {
            FileChange::Modified => format!(
                "This change edits {what} {path}. This run checked the change against {what} in {base}, not the edited version."
            ),
            FileChange::Removed => format!(
                "This change deletes {what} {path}. This run checked the change against {what} in {base}."
            ),
            FileChange::Added => format!(
                "This change adds {what} {path}. The base commit doesn't have it, so this run used the file in the working directory."
            ),
        }
    }
}

/// Semantic Analysis Report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    /// Schema version for forward compatibility
    pub schema_version: u32,

    /// Version of the engine that produced this report
    #[serde(default)]
    pub engine_version: String,

    /// ISO 8601 timestamp when this analysis was performed
    pub timestamp: String,

    /// What this run measured: a commit range, a repository snapshot, or a
    /// single statement at execution time. Absent in reports produced by
    /// older engine versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_scope: Option<RunScope>,

    /// Repository this run analyzed (e.g. `org/repo`). From `--repo`,
    /// the CI environment, or the checkout's `origin` remote. Lets
    /// consumers aggregating several repositories in one storage location
    /// keep them apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,

    /// CI run identifier that produced this report. From `--run-id` or
    /// the CI environment. Groups artifacts written by the same run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,

    /// Full path to the source file that was analyzed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file_path: Option<String>,

    /// High-level summary
    pub summary: AnalysisSummary,

    /// Detailed findings (evidence stored directly in each finding)
    #[serde(alias = "signals")]
    pub findings: Vec<RuleMatch>,

    /// Entries of context-level rules: what the change does, with nothing to
    /// act on. The same entry shape as `findings`; not counted as findings,
    /// and not written as SARIF results, GitLab SAST vulnerabilities or
    /// review comments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<RuleMatch>,

    /// Details about skipped statements (for transparency)
    pub skipped_details: Vec<SkippedStatement>,

    /// Each statement that parsed and that the analysis did not read whole:
    /// one read in part (an action, a query or a body the parser kept as
    /// written; rules saw the part that was read), or one not analyzed
    /// (rules saw nothing of it; also in `analysis_limitations`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<IncompleteStatement>,

    /// Explicit details about what could not be fully analyzed (skipped statements and/or opaque sub-constructs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analysis_limitations: Vec<AnalysisLimitation>,

    /// Per-statement finding breakdown showing which rules matched.
    /// Only includes RELEVANT findings (governance + used by active rules) to reduce noise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(alias = "statement_signals")]
    pub statement_traces: Vec<StatementTrace>,
    /// Indicates which statements are included: "matched_only" (default) or "all" (trace)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(alias = "statement_signals_mode")]
    pub statement_traces_mode: Option<String>,
    /// V1 rule-engine diagnostic surface — populated when `trace_mode`
    /// is on. One entry per statement with matched-rule IDs and typed
    /// rejection explanations for each rule that didn't fire.
    /// Distinct from `statement_traces`. See `StatementExplanation` doc.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statement_explanations: Vec<StatementExplanation>,
    /// Whether trace mode was enabled (affects detail level)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_mode: Option<bool>,

    /// Catalog metadata for trust assessment
    /// Shows catalog freshness, gaps, and whether FK/PK analysis was possible
    #[serde(default)]
    pub catalog_info: CatalogInfo,

    /// Role context for this analysis (parsed from USE ROLE statements).
    /// Contains the last role in the file.
    #[serde(skip)]
    pub assumed_role: Option<String>,

    /// What the text's statements (`USE`, `SET search_path`) leave the
    /// database and schema as after its last statement.
    #[serde(skip)]
    pub namespace_left: NamespaceLeft,

    /// Where the config gives the relations the texts before it leave
    /// (`AnalysisConfig::relations_before`) and a statement of this text
    /// changed a relation: those it leaves for the text after it. `None`
    /// where those it found stand.
    #[serde(skip)]
    pub relations_left: Option<crate::run_scripts::CarriedRelations>,

    /// The dialect the SQL was analyzed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<String>,

    /// What each analyzed statement acts on, in script order.
    #[serde(skip)]
    pub subjects: Vec<StatementSubject>,

    /// The statements the analysis did not read whole, and each statement
    /// holding one, with how much of each is not read: a finding of another
    /// analysis raised on a statement of the same text is not compared with
    /// this report's where it is not read. Not written.
    #[serde(skip)]
    pub unread_statements: Vec<UnreadStatement>,
}

/// A statement the analysis did not read whole ([`AnalysisReport::unread_statements`]).
#[derive(Debug, Clone)]
pub struct UnreadStatement {
    pub at: StatementAt,
    pub extent: UnreadExtent,
}

/// What of a statement was not read, as another analysis of the same text
/// would compare its findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadExtent {
    /// Its own text, or a statement it holds: none of its findings compare.
    OwnText,
    /// Only SQL it runs, not read for a reason another reading of the same
    /// text may not share (the budget spent before it, the batch the run
    /// reads beside it): the findings of SQL it runs do not compare.
    RunOnly,
}

impl UnreadExtent {
    /// The extent of a statement of which `other` was not read either: its own
    /// text not read outweighs its runs alone.
    fn with(self, other: Self) -> Self {
        match (self, other) {
            (Self::OwnText, Self::OwnText | Self::RunOnly) | (Self::RunOnly, Self::OwnText) => {
                Self::OwnText
            }
            (Self::RunOnly, Self::RunOnly) => Self::RunOnly,
        }
    }
}

/// What the statements of a text leave the session's database and schema
/// as after its last statement, each part as the last statement to set it
/// names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamespaceLeft {
    /// The database; `None` where no statement sets one.
    pub database: Option<DatabaseLeft>,
    /// The schema; `None` where no statement sets one.
    pub schema: Option<SchemaLeft>,
}

/// The database a statement leaves the session in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseLeft {
    /// The database, as written.
    Named(String),
    /// Not known: a statement that may not run, or may run again, sets it,
    /// or text the run does not read may.
    Unknown,
}

/// The schema a statement leaves the session in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaLeft {
    /// The schema a name written without one is placed in, as written.
    Named(String),
    /// None: a search path of several schemas, or one reset.
    Unnamed,
    /// Not known, as for [`DatabaseLeft::Unknown`].
    Unknown,
}

impl AnalysisReport {
    /// The sqlcmd command lines skipped for running what the analysis did
    /// not read, each with what it runs. They count among
    /// `statements_skipped`.
    pub fn unread_sqlcmd(&self) -> impl Iterator<Item = (&SkippedStatement, SqlcmdUnread)> {
        self.skipped_details
            .iter()
            .filter_map(|skipped| match skipped.reason {
                SkipReason::SqlcmdCommand(runs) => Some((skipped, runs)),
                SkipReason::UnimplementedStatementType
                | SkipReason::UnparsedConstruct
                | SkipReason::TemplateBranch { .. }
                | SkipReason::HookNotRead
                | SkipReason::JinjaComment
                | SkipReason::Other(_) => None,
            })
    }

    /// The line of every statement the report did not read whole, by what
    /// became of it ([`NotReadKind`]), each kind's in the report's order:
    /// every skipped statement, sqlcmd command lines included, and every
    /// one read in part or not analyzed.
    pub fn not_read_by_kind(&self) -> std::collections::BTreeMap<NotReadKind, Vec<usize>> {
        let mut out: std::collections::BTreeMap<NotReadKind, Vec<usize>> =
            std::collections::BTreeMap::new();
        for skipped in &self.skipped_details {
            out.entry(skipped.reason.not_read_kind())
                .or_default()
                .push(skipped.line_number);
        }
        for incomplete in &self.incomplete {
            out.entry(incomplete.extent.not_read_kind())
                .or_default()
                .push(incomplete.line_number);
        }
        out
    }

    /// The statements the report did not read whole, by line: those that
    /// did not parse (sqlcmd commands apart, [`Self::unread_sqlcmd`]) and
    /// those that parsed and were read in part or not analyzed.
    pub fn not_read(&self) -> Vec<NotRead<'_>> {
        let mut out: Vec<NotRead<'_>> = self
            .skipped_details
            .iter()
            .filter(|skipped| match skipped.reason {
                SkipReason::SqlcmdCommand(_) => false,
                SkipReason::UnimplementedStatementType
                | SkipReason::UnparsedConstruct
                | SkipReason::TemplateBranch { .. }
                | SkipReason::HookNotRead
                | SkipReason::JinjaComment
                | SkipReason::Other(_) => true,
            })
            .map(NotRead::Skipped)
            .chain(self.incomplete.iter().map(NotRead::Incomplete))
            .collect();
        out.sort_by_key(NotRead::line_number);
        out
    }

    /// The statements read in part.
    pub fn read_in_part(&self) -> impl Iterator<Item = &IncompleteStatement> {
        self.incomplete
            .iter()
            .filter(|incomplete| incomplete.extent == IncompleteExtent::ReadInPart)
    }

    /// The statements that parsed and were not analyzed.
    pub fn not_analyzed(&self) -> impl Iterator<Item = &IncompleteStatement> {
        self.incomplete
            .iter()
            .filter(|incomplete| incomplete.extent == IncompleteExtent::NotAnalyzed)
    }

    pub fn new() -> Self {
        Self {
            schema_version: RISK_SCHEMA_VERSION,
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp: Utc::now().to_rfc3339(),
            run_scope: None,
            repo: None,
            run_id: None,
            source_file_path: None,
            summary: AnalysisSummary::default(),
            findings: Vec::new(),
            context: Vec::new(),
            skipped_details: Vec::new(),
            incomplete: Vec::new(),
            analysis_limitations: Vec::new(),
            statement_traces: Vec::new(),
            statement_traces_mode: None,
            statement_explanations: Vec::new(),
            trace_mode: None,
            catalog_info: CatalogInfo::default(),
            assumed_role: None,
            namespace_left: NamespaceLeft::default(),
            relations_left: None,
            dialect: None,
            subjects: Vec::new(),
            unread_statements: Vec::new(),
        }
    }

    /// Get maximum risk level across all findings
    pub fn max_risk_level(&self) -> RiskLevel {
        self.findings
            .iter()
            .map(|f| f.risk_level())
            .max()
            .unwrap_or(RiskLevel::Low)
    }

    /// Add a finding (evidence is already in the finding).
    /// Also updates summary counts incrementally for performance.
    pub fn add_finding(&mut self, finding: RuleMatch) {
        // Increment count by risk level as we add (avoid 4 iterations at the end)
        match finding.risk_level() {
            RiskLevel::Critical => self.summary.critical_count += 1,
            RiskLevel::High => self.summary.high_count += 1,
            RiskLevel::Medium => self.summary.medium_count += 1,
            RiskLevel::Low => self.summary.low_count += 1,
            RiskLevel::Info => self.summary.info_count += 1,
        }
        self.summary.total_reported_findings += 1;
        self.findings.push(finding);
    }

    /// The report's findings, then its context entries.
    pub fn entries(&self) -> impl Iterator<Item = &RuleMatch> {
        self.findings.iter().chain(&self.context)
    }

    /// Move the entries of context-level rules from `findings` into
    /// `context`, then recount the summary.
    pub fn separate_context(&mut self) {
        let (context, findings): (Vec<RuleMatch>, Vec<RuleMatch>) =
            std::mem::take(&mut self.findings)
                .into_iter()
                .partition(|finding| finding.risk_level().is_context());
        self.findings = findings;
        self.context.extend(context);
        self.recount();
    }

    /// Record what a policy did at each place `places` names: an entry by its
    /// index among the findings, then the context entries past the last
    /// finding (as a decision counts them), and the place by its index among
    /// the entry's evidence. A place the report does not hold is passed over.
    pub fn set_place_actions<'p>(
        &mut self,
        places: impl IntoIterator<Item = (usize, usize, &'p PlaceAction)>,
    ) {
        let findings = self.findings.len();
        for (entry, at, action) in places {
            let entry = match entry.checked_sub(findings) {
                None => self.findings.get_mut(entry),
                Some(context) => self.context.get_mut(context),
            };
            let Some(RuleMatch::Analysis(finding)) = entry else {
                continue;
            };
            if let Some(place) = finding.evidence.get_mut(at) {
                place.policy_action = Some(action.clone());
            }
        }
    }

    /// Give each place its `within` and `identity` from the report's
    /// `subjects`: `statement_text` quotes a statement's whole text as the
    /// report quotes it.
    pub fn identify_places(
        &mut self,
        statement_text: impl Fn(crate::lexer::token::Span) -> Option<String>,
    ) {
        let subjects = &self.subjects;
        // Of two at one span, the first answers.
        let holders = SpanOrder::of(
            subjects
                .iter()
                .enumerate()
                .filter(|(_, subject)| !subject.objects.is_empty())
                .map(|(at, subject)| (at, subject.span))
                .rev(),
        );
        for entry in self.findings.iter_mut().chain(self.context.iter_mut()) {
            let RuleMatch::Analysis(finding) = entry;
            for evidence in &mut finding.evidence {
                let Some(statement) = evidence.statement_subject(subjects) else {
                    continue;
                };
                evidence.within = within_of(subjects, &holders, statement);
                let Some(text) = statement_text(statement.span) else {
                    continue;
                };
                let within = evidence.within.as_ref();
                let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
                sha2::Digest::update(
                    &mut hasher,
                    within.map_or("", |object| object.name.as_str()),
                );
                sha2::Digest::update(&mut hasher, [0u8]);
                sha2::Digest::update(&mut hasher, text.as_bytes());
                evidence.identity = Some(format!("{:x}", sha2::Digest::finalize(hasher)));
            }
        }
    }

    /// Keep the findings and context entries at `threshold` or above, then
    /// recount the summary.
    pub fn retain_at_least(&mut self, threshold: RiskLevel) {
        self.retain(|finding| finding.risk_level() >= threshold);
    }

    /// Keep the findings and context entries `keep` holds, then recount the
    /// summary.
    pub fn retain(&mut self, keep: impl Fn(&RuleMatch) -> bool) {
        self.findings.retain(&keep);
        self.context.retain(&keep);
        self.recount();
    }

    /// Recount the summary from `findings` and `context`.
    pub fn recount(&mut self) {
        self.summary.recalculate_from_findings(&self.findings);
        self.summary.info_count = self.context.len();
    }

    /// Merge another report into this one
    pub fn merge(&mut self, other: AnalysisReport) {
        // Simple: just extend everything (evidence is already in findings)
        self.findings.extend(other.findings);
        self.context.extend(other.context);
        self.skipped_details.extend(other.skipped_details);
        self.incomplete.extend(other.incomplete);
        self.analysis_limitations.extend(other.analysis_limitations);
        self.statement_traces.extend(other.statement_traces);
        self.statement_explanations
            .extend(other.statement_explanations);

        // Merge summary counts (since add_finding() updates them incrementally)
        self.summary.total_reported_findings += other.summary.total_reported_findings;
        self.summary.critical_count += other.summary.critical_count;
        self.summary.high_count += other.summary.high_count;
        self.summary.medium_count += other.summary.medium_count;
        self.summary.low_count += other.summary.low_count;
        self.summary.info_count += other.summary.info_count;

        // Merge role context (keep existing if present, otherwise use other's)
        if self.assumed_role.is_none() && other.assumed_role.is_some() {
            self.assumed_role = other.assumed_role;
        }

        self.record_coverage(&other.summary.coverage_gaps);
        self.unread_statements.extend(other.unread_statements);

        // One run evaluates one corpus at one depth, so any report's value
        // describes the whole.
        if self.summary.analysis_depth.is_none() {
            self.summary.analysis_depth = other.summary.analysis_depth;
        }
    }

    /// Validate report invariants and evidence correctness
    ///
    /// Checks that:
    /// - Summary counts match actual findings
    /// - Cross-database boolean matches database set size
    /// - Evidence is valid (line numbers > 0, etc.)
    ///
    /// Returns `Ok(())` if valid, `Err` with all validation errors otherwise.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        // Invariant 1: total_reported_findings == findings.len()
        if self.summary.total_reported_findings != self.findings.len() {
            errors.push(format!(
                "total_reported_findings ({}) doesn't match findings.len() ({})",
                self.summary.total_reported_findings,
                self.findings.len()
            ));
        }

        // Invariant 2: sum of severity counts == total_reported_findings
        let severity_sum = self.summary.critical_count
            + self.summary.high_count
            + self.summary.medium_count
            + self.summary.low_count;
        if severity_sum != self.summary.total_reported_findings {
            errors.push(format!(
                "Sum of severity counts ({}) doesn't match total_reported_findings ({})",
                severity_sum, self.summary.total_reported_findings
            ));
        }

        // Invariant 2b: info_count == context.len(), and no finding is context
        if self.summary.info_count != self.context.len() {
            errors.push(format!(
                "info_count ({}) doesn't match context.len() ({})",
                self.summary.info_count,
                self.context.len()
            ));
        }
        if self
            .findings
            .iter()
            .any(|finding| finding.risk_level().is_context())
        {
            errors.push("A context-level entry is listed under findings".to_string());
        }

        // Invariant 3: cross_database boolean matches database set
        if self.summary.cross_database && self.summary.databases_accessed.len() < 2 {
            errors.push(format!(
                "cross_database is true but databases_accessed has {} database(s)",
                self.summary.databases_accessed.len()
            ));
        }
        if !self.summary.cross_database && self.summary.databases_accessed.len() > 1 {
            errors.push(format!(
                "cross_database is false but databases_accessed has {} databases",
                self.summary.databases_accessed.len()
            ));
        }

        // Invariant 4: Validate evidence in each finding
        for (idx, finding) in self.findings.iter().enumerate() {
            for (ev_idx, evidence) in finding.evidence().iter().enumerate() {
                if let Some(line) = evidence.line_number {
                    // Line numbers should be >= 1 (1-indexed)
                    if line == 0 {
                        errors.push(format!(
                            "Finding #{} evidence #{}: Invalid line number 0",
                            idx, ev_idx
                        ));
                    }

                    // Statement preview should not be empty if present
                    if let Some(preview) = &evidence.statement_preview {
                        if preview.trim().is_empty() {
                            errors.push(format!(
                                "Finding #{} evidence #{}: Empty statement preview",
                                idx, ev_idx
                            ));
                        }
                    }
                }
            }
        }

        // Invariant 5: Schema version should match expected
        if self.schema_version != RISK_SCHEMA_VERSION {
            errors.push(format!(
                "Schema version mismatch: expected {}, got {}",
                RISK_SCHEMA_VERSION, self.schema_version
            ));
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Merge the findings of each rule into one, at the level of its highest
    /// finding, except those whose `id` appears in `per_statement_rules`.
    /// The set is sourced from the rule corpus's `per_statement: true` YAML
    /// flag — see [`crate::rules::engine::Rule::per_statement`]. An empty
    /// set aggregates every rule.
    pub fn deduplicate_with_per_statement_rules(
        &mut self,
        per_statement_rules: &std::collections::HashSet<String>,
    ) {
        use std::collections::HashMap;

        // Group policy findings by (matched_rule, finding_type).
        let mut policy_groups: HashMap<(String, String), Vec<usize>> = HashMap::new();
        let mut other_findings = Vec::new();

        for (idx, finding) in self.findings.iter().enumerate() {
            match finding {
                RuleMatch::Analysis(pf) => {
                    // Per-statement compliance/review rules emit one
                    // finding per occurrence and bypass dedup
                    // aggregation. Declared via `per_statement: true`
                    // in the rule's YAML; the set is built by the
                    // caller from the active rule corpus.
                    if per_statement_rules.contains(&pf.matched_rule) {
                        other_findings.push(idx);
                        continue;
                    }
                    let key = (pf.matched_rule.clone(), pf.finding_type.clone());
                    policy_groups.entry(key).or_default().push(idx);
                }
            }
        }

        // Build deduplicated findings list
        let mut deduped_findings = Vec::new();

        // Add non-policy findings as-is
        for idx in other_findings {
            deduped_findings.push(self.findings[idx].clone());
        }

        // Add aggregated policy findings
        for ((_matched_rule, _finding_type), indices) in policy_groups {
            let group: Vec<&AnalysisFinding> = indices
                .iter()
                .map(|&idx| {
                    let RuleMatch::Analysis(pf) = &self.findings[idx];
                    pf
                })
                .collect();
            if let Some(aggregated) = merge_findings(&group) {
                deduped_findings.push(RuleMatch::Analysis(aggregated));
            }
        }

        // Replace findings with deduplicated list
        self.findings = deduped_findings;

        // Recalculate summary counts using centralized method
        self.summary.recalculate_from_findings(&self.findings);
    }
}

impl Default for AnalysisReport {
    fn default() -> Self {
        Self::new()
    }
}

/// `message` as a report prints it where it merges `merged` findings of a
/// rule into one: ` (N occurrences)` at the end of its last line, before
/// the line breaks that end it.
pub fn with_occurrences(message: &str, merged: usize) -> String {
    let body = message.trim_end_matches(['\n', '\r']);
    format!("{body} ({merged} occurrences){}", &message[body.len()..])
}

/// The findings of one rule in `group`, in report order, merged into one as
/// a report merges them: the fields of the first one at the group's highest
/// level, every place's evidence and table once, the count of places in its
/// message where there are more than one, and each finding it merges as it
/// was raised. `None` for no finding.
fn merge_findings(group: &[&AnalysisFinding]) -> Option<AnalysisFinding> {
    let highest = group.iter().map(|finding| finding.risk_level).max()?;
    let first = group.iter().find(|finding| finding.risk_level == highest)?;
    let mut all_evidence = Vec::new();
    let mut all_affected_tables: Vec<String> = Vec::new();
    // What is already collected, looked up in one step each.
    let mut seen_evidence: std::collections::HashSet<EvidenceKey<'_>> =
        std::collections::HashSet::new();
    let mut seen_tables: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Where the messages differ, each place keeps its own: the merged
    // finding's message is one place's. A finding merged before, of the SQL
    // text a statement runs, has places with messages of their own.
    let messages_differ = group.iter().any(|finding| {
        let own = finding.evidence.iter().filter_map(|ev| ev.message.as_ref());
        std::iter::once(&finding.message)
            .chain(own)
            .any(|message| *message != first.message)
    });
    for finding in group {
        for ev in &finding.evidence {
            if seen_evidence.insert(EvidenceKey(ev)) {
                let mut ev = ev.clone();
                let own = ev.message.take();
                ev.message =
                    messages_differ.then(|| own.unwrap_or_else(|| finding.message.clone()));
                all_evidence.push(ev);
            }
        }
        for table in finding.affected_tables.iter().flatten() {
            if seen_tables.insert(table.as_str()) {
                all_affected_tables.push(table.clone());
            }
        }
    }
    let mut aggregated = (*first).clone();
    aggregated.evidence = all_evidence;
    // Sorted: the order the places came in follows the grouping's.
    if !all_affected_tables.is_empty() {
        all_affected_tables.sort();
        aggregated.affected_tables = Some(all_affected_tables);
    }
    aggregated.findings_merged = Some(group.len());
    aggregated.evidence_count = Some(aggregated.evidence.len());
    if group.len() > 1 {
        aggregated.message = with_occurrences(&first.message, group.len());
    }
    aggregated.merged = group.iter().map(|finding| (*finding).clone()).collect();
    Some(aggregated)
}

/// A finding as raised, as two analyses of a source compare it: its rule,
/// the statements it was raised on, what those do ([`Deeds`]), its message
/// (in folded form, where a rule's template rendered it), and the text it
/// flags.
type RaisedFinding = (
    String,
    Vec<StatementKey>,
    Vec<StatementKey>,
    String,
    Vec<StatementKey>,
);

/// What each statement of a report does, and to what, as two analyses of a
/// source compare it: the objects it and the SQL text it runs change, in the
/// database and schema they are of, and for an act
/// ([`Undertaking::Act`]) its words. The same text does another thing where
/// a `USE` before it is another, and an edited `DROP` drops something else.
struct Deeds<'r> {
    subjects: &'r [StatementSubject],
    dialect: Option<crate::dialect::DialectRef>,
    read: std::collections::HashMap<usize, StatementKey>,
}

impl<'r> Deeds<'r> {
    fn of(subjects: &'r [StatementSubject], dialect: Option<&str>) -> Self {
        Self {
            subjects,
            dialect: dialect.and_then(crate::dialect::dialect_from_name),
            read: std::collections::HashMap::new(),
        }
    }

    /// What the statement `finding`'s evidence is on does.
    fn behind(&mut self, finding: &AnalysisFinding) -> Vec<StatementKey> {
        let mut at: Vec<usize> = finding
            .evidence
            .iter()
            .filter_map(RiskEvidence::subject_index)
            .collect();
        at.sort_unstable();
        at.dedup();
        at.into_iter()
            .filter_map(|index| {
                if let Some(read) = self.read.get(&index) {
                    return Some(*read);
                }
                let subject = self.subjects.get(index)?;
                let text = finding.statements.iter().flatten().next();
                let words = text.and_then(|text| text.elsewhere(subject.span));
                let deed = self.deed(subject, words);
                self.read.insert(index, deed);
                Some(deed)
            })
            .collect()
    }

    /// What `subject`, whose text is `text`, does.
    fn deed(&self, subject: &StatementSubject, text: Option<&str>) -> StatementKey {
        fn changed<'s>(subject: &'s StatementSubject, into: &mut Vec<&'s SubjectObject>) {
            into.extend(&subject.objects);
            subject.runs.iter().for_each(|run| changed(run, into));
        }
        let mut objects = Vec::new();
        changed(subject, &mut objects);
        let mut parts: Vec<String> = objects
            .into_iter()
            .map(|object| format!("{:?} {}", object.kind, object.name))
            .collect();
        parts.sort_unstable();
        parts.dedup();
        match (subject.undertaking, text) {
            (Undertaking::Act, Some(text)) => parts.extend(self.words(text)),
            (Undertaking::Act, None) | (Undertaking::Work, _) => {}
        }
        StatementKey::of_parts(parts.iter().map(String::as_str))
    }

    /// The words of `text` ([`word_of`]).
    fn words(&self, text: &str) -> Vec<String> {
        let dialect = self
            .dialect
            .clone()
            .unwrap_or_else(crate::dialect::snowflake);
        crate::ir::normalize::tokenize_in_force(text, dialect.as_ref())
            .tokens
            .iter()
            .filter_map(|token| word_of(token, text, dialect.name()))
            .collect()
    }
}

/// Words a statement says the same without: `OWNER TO u` and `SET OWNER TO
/// u`, `DROP a` and `DROP COLUMN a`, `TRUNCATE t` and `TRUNCATE TABLE t`.
const OPTIONAL_WORDS: [&str; 5] = ["set", "column", "table", "as", "into"];

/// `token` of `text` as a word of its statement: a name as the dialect
/// called `dialect` folds it, a keyword in lower case, any other token as
/// written; `None` for what says nothing: a comment, the `;` after it, one
/// of `OPTIONAL_WORDS`.
pub fn word_of(token: &crate::lexer::token::Token, text: &str, dialect: &str) -> Option<String> {
    use crate::lexer::token::{Punctuation, TokenKind};
    let written = token.lexeme(text);
    if OPTIONAL_WORDS
        .iter()
        .any(|word| written.eq_ignore_ascii_case(word))
    {
        return None;
    }
    match &token.kind {
        TokenKind::Identifier { .. } => Some(crate::dialect::normalize_name_as_dialect(
            dialect,
            written,
            crate::dialect::NameKind::Column,
        )),
        TokenKind::Keyword(_) => Some(written.to_ascii_lowercase()),
        TokenKind::LineComment
        | TokenKind::BlockComment
        | TokenKind::JinjaComment
        | TokenKind::Eof
        | TokenKind::Punctuation(Punctuation::Semi) => None,
        TokenKind::Literal(_)
        | TokenKind::Operator(_)
        | TokenKind::Punctuation(_)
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
        | TokenKind::Unknown => Some(written.to_string()),
    }
}

/// Each statement of a change's head paired with the statement of its base
/// it is an edit of, by their keys: a comparison of the two sides pairs
/// them. A finding on a paired statement is compared with the base's on the
/// statement it is paired with.
#[derive(Debug, Clone, Default)]
pub struct StatementPairs(std::collections::HashMap<StatementKey, StatementKey>);

impl StatementPairs {
    /// Pair the head's statement whose text is `head` with the base's whose
    /// text is `base`.
    pub fn pair(&mut self, head: &str, base: &str) {
        self.0
            .insert(StatementKey::of(head), StatementKey::of(base));
    }

    /// The key a finding on the head's statement `key` is compared under:
    /// its base statement's, where the two are paired.
    fn compared_as(&self, key: StatementKey) -> StatementKey {
        self.0.get(&key).copied().unwrap_or(key)
    }
}

impl StatementPairs {
    /// These pairs, and for each statement of `head` they leave unpaired
    /// the statement of `base` its structure pairs it with
    /// ([`Self::structural`]), where these pair no head statement with that
    /// base statement.
    pub fn or_structural(mut self, base: &AnalysisReport, head: &AnalysisReport) -> Self {
        let taken: std::collections::HashSet<StatementKey> = self.0.values().copied().collect();
        for (head_key, base_key) in Self::structural(base, head).0 {
            if !self.0.contains_key(&head_key) && !taken.contains(&base_key) {
                self.0.insert(head_key, base_key);
            }
        }
        self
    }

    /// Each statement of `head` paired with the statement of `base` it
    /// stands for, from structure alone: the statements of each side
    /// grouped by kind and by the objects they act on, in written order;
    /// where a group holds as many statements on both sides, the n-th of
    /// the head's is paired with the n-th of the base's. A group of unequal
    /// counts pairs none: those statements stay compared by their text.
    /// Only statements a finding is raised on are paired, by their text.
    pub fn structural(base: &AnalysisReport, head: &AnalysisReport) -> Self {
        type Group = (
            crate::facts::StatementKind,
            Vec<(crate::facts::ObjectKind, String)>,
        );
        let groups = |report: &AnalysisReport| {
            let mut subjects: Vec<&StatementSubject> = report.subjects.iter().collect();
            subjects.sort_by_key(|subject| (subject.span.start, subject.span.end));
            let mut groups: std::collections::HashMap<Group, Vec<(u32, u32)>> =
                std::collections::HashMap::new();
            for subject in subjects {
                let objects = subject
                    .objects
                    .iter()
                    .map(|object| (object.kind, object.name.clone()))
                    .collect();
                groups
                    .entry((subject.kind, objects))
                    .or_default()
                    .push((subject.span.start, subject.span.end));
            }
            groups
        };
        // The text of each statement a finding of `report` is raised on.
        let texts = |report: &AnalysisReport| {
            let mut texts: std::collections::HashMap<(u32, u32), String> =
                std::collections::HashMap::new();
            for entry in report.findings.iter().chain(&report.context) {
                let RuleMatch::Analysis(entry) = entry;
                for finding in raised_findings(entry) {
                    for statement in finding.statements.iter().flatten() {
                        if let Some(text) = statement.text() {
                            texts
                                .entry((statement.start, statement.end))
                                .or_insert_with(|| text.to_string());
                        }
                    }
                }
            }
            texts
        };
        let (base_texts, head_texts) = (texts(base), texts(head));
        let base_groups = groups(base);
        let mut pairs = Self::default();
        for (group, head_spans) in groups(head) {
            let Some(base_spans) = base_groups.get(&group) else {
                continue;
            };
            if base_spans.len() != head_spans.len() {
                continue;
            }
            for (head_at, base_at) in head_spans.iter().zip(base_spans) {
                if let (Some(head_text), Some(base_text)) =
                    (head_texts.get(head_at), base_texts.get(base_at))
                {
                    if head_text != base_text {
                        pairs.pair(head_text, base_text);
                    }
                }
            }
        }
        pairs
    }
}

/// What identifies `finding`, as raised, across two analyses, its
/// statements' keys made by `keys`, each mapped by `pairs` where it is
/// paired, and what they do read from `deeds`, its report's; `None` where
/// the analysis did not record its statements.
fn raised(
    finding: &AnalysisFinding,
    keys: &mut StatementKeys,
    deeds: &mut Deeds<'_>,
    pairs: &StatementPairs,
) -> Option<RaisedFinding> {
    let written = finding
        .statements
        .as_ref()?
        .iter()
        .map(|statement| keys.key(statement))
        .collect::<Option<Vec<StatementKey>>>()?;
    let statements: Vec<StatementKey> = written.iter().map(|key| pairs.compared_as(*key)).collect();
    let message = finding.folded_message.as_ref().map_or(
        finding.message.as_str(),
        crate::rules::FoldedMessage::as_str,
    );
    // A part of its statements is compared by its text. Where the rule
    // flagged none, or the whole of one, it flags each as compared: on a
    // statement paired with its base, the base statement.
    let raised_on = finding.statements.as_deref().unwrap_or_default();
    let flagged = match &finding.flagged {
        Some(part) if !raised_on.iter().any(|at| at.place() == part.place()) => {
            vec![keys.key(part)?]
        }
        Some(_) | None => statements.clone(),
    };
    Some((
        finding.matched_rule.clone(),
        statements,
        deeds.behind(finding),
        message.to_string(),
        flagged,
    ))
}

/// The findings a report entry was merged of, each as raised: those it
/// merged, else the entry itself.
fn raised_findings(entry: &AnalysisFinding) -> Vec<&AnalysisFinding> {
    if entry.merged.is_empty() {
        vec![entry]
    } else {
        entry.merged.iter().collect()
    }
}

impl AnalysisReport {
    /// Drop what the report keeps to compare its findings with another
    /// analysis's ([`Self::leave_out_raised_by`]): each entry's statements
    /// and the findings it merged, and the statements not read whole.
    pub fn forget_raised(&mut self) {
        for entry in self.findings.iter_mut().chain(&mut self.context) {
            let RuleMatch::Analysis(finding) = entry;
            finding.statements = None;
            finding.merged = Vec::new();
        }
        self.unread_statements = Vec::new();
    }

    /// Leave out each finding and context entry `base`, the analysis of the
    /// same source at a commit range's base, raises too: the same rule,
    /// raised on statements of the same text, or on the base's statement a
    /// head statement is an edit of (`pairs`), that do the same to the same
    /// objects (`Deeds`), with the same message, flagging text the same but
    /// for whitespace, each place once (two places at the head and one at the
    /// base leave one).
    /// An entry merged of places keeps those `base` does not raise, merged
    /// again as the analysis merges them. A finding of the change is kept,
    /// and so is one whose statements the analysis did not record. Gives
    /// how many entries lost a place, as a report counts them.
    ///
    /// Where a finding is raised on a statement `base` did not read whole,
    /// nothing is left out, and the error says where.
    pub fn leave_out_raised_by(
        &mut self,
        base: &AnalysisReport,
        pairs: &StatementPairs,
    ) -> Result<AlreadyAtBase, BaseNotCompared> {
        let compared = |entry: &&RuleMatch| !entry.is_change();
        let mut keys = StatementKeys::default();
        let mut base_unread: std::collections::HashMap<StatementKey, UnreadExtent> =
            std::collections::HashMap::new();
        for statement in &base.unread_statements {
            if let Some(key) = keys.key(&statement.at) {
                let kept = base_unread.entry(key).or_insert(statement.extent);
                *kept = kept.with(statement.extent);
            }
        }
        for entry in self.findings.iter().chain(&self.context).filter(compared) {
            let RuleMatch::Analysis(entry) = entry;
            for finding in raised_findings(entry) {
                let unread = finding.statements.iter().flatten().filter_map(|statement| {
                    keys.key(statement)
                        .and_then(|key| base_unread.get(&pairs.compared_as(key)).copied())
                });
                for extent in unread {
                    let line = finding.statement_line_number;
                    match (extent, finding.origin) {
                        (UnreadExtent::OwnText, _) => {
                            return Err(BaseNotCompared::ReadInPart { line })
                        }
                        (UnreadExtent::RunOnly, FindingOrigin::Body) => {
                            return Err(BaseNotCompared::RunNotRead { line })
                        }
                        (UnreadExtent::RunOnly, FindingOrigin::Source | FindingOrigin::Change) => {}
                    }
                }
            }
        }
        let mut at_base: std::collections::HashMap<RaisedFinding, usize> =
            std::collections::HashMap::new();
        let mut base_deeds = Deeds::of(&base.subjects, base.dialect.as_deref());
        for entry in base.findings.iter().chain(&base.context).filter(compared) {
            let RuleMatch::Analysis(entry) = entry;
            let unpaired = StatementPairs::default();
            for found in raised_findings(entry)
                .into_iter()
                .filter_map(|finding| raised(finding, &mut keys, &mut base_deeds, &unpaired))
            {
                *at_base.entry(found).or_default() += 1;
            }
        }
        let mut left_out = AlreadyAtBase::default();
        let mut deeds = Deeds::of(&self.subjects, self.dialect.as_deref());
        let mut leave_out = |entries: Vec<RuleMatch>, counted: &mut usize| -> Vec<RuleMatch> {
            let mut kept = Vec::with_capacity(entries.len());
            for entry in entries {
                if entry.is_change() {
                    kept.push(entry);
                    continue;
                }
                let RuleMatch::Analysis(finding) = &entry;
                let places = raised_findings(finding);
                let staying: Vec<&AnalysisFinding> = places
                    .iter()
                    .copied()
                    .filter(|place| {
                        let Some(found) = raised(place, &mut keys, &mut deeds, pairs) else {
                            return true;
                        };
                        match at_base.get_mut(&found) {
                            Some(count) if *count > 0 => {
                                *count -= 1;
                                false
                            }
                            Some(_) | None => true,
                        }
                    })
                    .collect();
                if staying.len() == places.len() {
                    kept.push(entry);
                    continue;
                }
                *counted += 1;
                if let Some(merged) = merge_findings(&staying) {
                    kept.push(RuleMatch::Analysis(merged));
                }
            }
            kept.sort_by(crate::pipeline::report::finding_order);
            kept
        };
        let findings = std::mem::take(&mut self.findings);
        self.findings = leave_out(findings, &mut left_out.findings);
        let context = std::mem::take(&mut self.context);
        self.context = leave_out(context, &mut left_out.context);
        self.recount();
        Ok(left_out)
    }
}

/// `message` without the count [`with_occurrences`] puts in it, where it
/// holds one.
pub fn without_occurrences(message: &str) -> std::borrow::Cow<'_, str> {
    let body = message.trim_end_matches(['\n', '\r']);
    let Some(rest) = body.strip_suffix(" occurrences)") else {
        return std::borrow::Cow::Borrowed(message);
    };
    match rest.rsplit_once(" (") {
        Some((base, count)) if !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()) => {
            std::borrow::Cow::Owned(format!("{base}{}", &message[body.len()..]))
        }
        Some(_) | None => std::borrow::Cow::Borrowed(message),
    }
}

/// Risk summary statistics
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "AnalysisSummary"))]
pub struct AnalysisSummary {
    #[serde(alias = "total_reported_signals")]
    pub total_reported_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    /// Entries in the report's `context` list, which
    /// `total_reported_findings` does not count.
    pub info_count: usize,
    pub tables_read: usize,
    pub tables_written: usize,

    /// Cross-schema access (different schemas within same database)
    pub cross_schema: bool,

    /// Cross-database access (different databases accessed)
    pub cross_database: bool,

    /// Set of databases accessed (for reporting).
    // Stored as a `BTreeSet` (not `HashSet`) so serialization is
    // deterministically ordered — a `HashSet` iterates in a per-process
    // random order, making JSON/YAML/SARIF output non-reproducible. Kept as a
    // non-doc comment so this implementation rationale does not leak into the
    // public JSON schema generated from the doc comment above.
    pub databases_accessed: std::collections::BTreeSet<String>,

    /// Base tables read across all analyzed statements — the set backing the
    /// `tables_read` count. Internal: lets the dynamic-SQL literal-body pass
    /// union the tables read inside executed literal bodies into the summary
    /// (set semantics dedupe across top-level + bodies). Not serialized; the
    /// public surface stays the count.
    #[serde(skip)]
    pub tables_read_names: std::collections::HashSet<String>,
    /// Base tables written — internal set backing the `tables_written` count.
    #[serde(skip)]
    pub tables_written_names: std::collections::HashSet<String>,

    // Coverage metrics for CI trust
    /// Total SQL statements seen, counted at every depth — top-level plus
    /// those inside procedure / function / block bodies. Equals
    /// `statements_analyzed + statements_skipped + jinja_blocks`.
    pub statements_parsed: usize,
    /// Statements the analyzer recognized and evaluated — reads, writes,
    /// DDL, security, and procedural control flow.
    pub statements_analyzed: usize,
    /// Statements the parser could not recognize, so they were not
    /// analyzed (unsupported or malformed syntax). A non-zero value lowers
    /// analysis confidence.
    pub statements_skipped: usize,
    /// Statements whose kind was recognized but whose payload could not be
    /// fully parsed — e.g. an `ALTER TABLE` action that fell through to
    /// `Unknown`, or a `GRANT`/`REVOKE` that degraded to an unparsed shape.
    /// These are a subset of `statements_analyzed` (the verb and target are
    /// known); a non-zero value lowers analysis confidence so silently-dropped
    /// payloads are visible. Omitted from serialization when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub statements_partial: usize,
    /// Jinja/template blocks that are NOT SQL ({{ config() }}, {% set %}, etc.)
    pub jinja_blocks: usize,

    // Operation counts by classification
    pub ddl_operations: usize,
    pub security_operations: usize,
    pub control_operations: usize,

    // === Procedure/Function Body Analysis ===
    /// Number of procedure/function bodies that were analyzed
    #[serde(default, skip_serializing_if = "is_zero")]
    pub procedure_bodies_analyzed: usize,

    /// Total SQL statements found inside procedure/function bodies
    #[serde(default, skip_serializing_if = "is_zero")]
    pub statements_in_bodies: usize,

    /// Role assumed for analysis (from USE ROLE statement)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assumed_role: Option<String>,

    // === Placeholder/Taint Tracking ===
    /// Render completeness: full (no placeholders) or partial (has placeholders)
    #[serde(default)]
    pub render_completeness: RenderCompleteness,

    /// Aggregated placeholder summary (only present when render_completeness is Partial)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholders: Option<PlaceholderSummary>,

    /// Overall analysis confidence based on placeholder impact
    #[serde(default)]
    pub analysis_confidence: ConfidenceLevel,

    /// Present when this build ran without part of the analysis: how many
    /// of the rules it evaluated are affected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_depth: Option<AnalysisDepth>,

    /// Each path of what the report is of that the run did not fully check,
    /// with why. Absent where it checked all of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_gaps: Vec<CoverageEntry>,

    /// In a review of a commit range, how many of the file's findings and
    /// context entries its version at the range's base raises too: the
    /// change did not introduce them, and the report leaves them out.
    /// Absent outside a review, for a file the base does not hold, and
    /// where the base was not compared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already_at_base: Option<AlreadyAtBase>,
}

impl AnalysisSummary {
    /// Recalculate finding counts from current findings list
    ///
    /// This is the single source of truth for count calculation.
    /// Should be called after any operation that modifies findings
    /// (add_finding, merge, deduplicate).
    pub fn recalculate_from_findings(&mut self, findings: &[RuleMatch]) {
        self.total_reported_findings = findings.len();
        self.critical_count = 0;
        self.high_count = 0;
        self.medium_count = 0;
        self.low_count = 0;
        self.info_count = 0;
        for finding in findings {
            let count = match finding.risk_level() {
                RiskLevel::Critical => &mut self.critical_count,
                RiskLevel::High => &mut self.high_count,
                RiskLevel::Medium => &mut self.medium_count,
                RiskLevel::Low => &mut self.low_count,
                RiskLevel::Info => &mut self.info_count,
            };
            *count += 1;
        }
    }
}

/// A finding in a report
///
/// NOTE: Cost findings are now unified into AnalysisFinding with enrichment fields
/// (scan_type, affected_tables). Cost/performance detection is handled by YAML rules
/// with P0xx IDs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum RuleMatch {
    Analysis(AnalysisFinding),
}

impl RuleMatch {
    pub fn risk_level(&self) -> RiskLevel {
        match self {
            RuleMatch::Analysis(f) => f.risk_level,
        }
    }

    /// Whether it is a change finding: one the comparison of a change with
    /// its base raised.
    pub fn is_change(&self) -> bool {
        match self {
            RuleMatch::Analysis(f) => match f.origin {
                FindingOrigin::Source | FindingOrigin::Body => false,
                FindingOrigin::Change => true,
            },
        }
    }

    /// Get the rule ID that generated this finding.
    /// All findings have a stable rule ID for policy matching.
    pub fn rule_id(&self) -> Option<&str> {
        match self {
            RuleMatch::Analysis(f) => Some(&f.matched_rule),
        }
    }

    pub fn message(&self) -> &str {
        match self {
            RuleMatch::Analysis(f) => &f.message,
        }
    }

    pub fn evidence(&self) -> &[RiskEvidence] {
        match self {
            RuleMatch::Analysis(f) => &f.evidence,
        }
    }

    /// Whether a policy blocks it at one of its places
    /// ([`AnalysisReport::set_place_actions`]).
    pub fn policy_blocks(&self) -> bool {
        self.evidence().iter().any(RiskEvidence::is_blocked)
    }

    /// How many places a report lists the entry at: one per evidence, and
    /// one for an entry with none.
    pub fn place_count(&self) -> usize {
        self.evidence().len().max(1)
    }

    /// Get the finding type as a string (for diff output)
    pub fn finding_type(&self) -> &str {
        match self {
            RuleMatch::Analysis(g) => &g.finding_type,
        }
    }

    /// Get the assumed Snowflake role at the time this finding was generated.
    /// Used for role-based exception matching.
    pub fn assumed_role(&self) -> Option<&str> {
        match self {
            RuleMatch::Analysis(f) => f.assumed_role.as_deref(),
        }
    }

    /// Get the affected tables for this finding.
    pub fn affected_tables(&self) -> Vec<String> {
        match self {
            RuleMatch::Analysis(g) => g.affected_tables.clone().unwrap_or_default(),
        }
    }

    /// Set the source file path on this finding.
    /// Called by CLI when processing files to attach file context.
    pub fn set_source_file(&mut self, path: String) {
        match self {
            RuleMatch::Analysis(f) => {
                // For Analysis findings, source_file is stored in evidence
                for ev in &mut f.evidence {
                    ev.source_file = Some(path.clone());
                }
            }
        }
    }

    /// Get the source file path for this finding.
    /// Returns the source_file from the first evidence item that has one.
    pub fn source_file(&self) -> Option<&str> {
        self.evidence().iter().find_map(|ev| ev.source_file())
    }
}

// NOTE: Blast radius detection is handled by YAML rules DML-WRITE-UNBOUNDED, DML-WRITE-XSCHEMA, DML-WRITE-MULTITBL.
// The AnalysisFinding enrichment fields (unbounded_write, statement_cross_schema, etc.) carry the data.

// NOTE: Cost/performance detection is handled by YAML rules Q-SCAN-NOFILT, Q-JOIN-*, etc.
// The AnalysisFinding enrichment fields (scan_type, affected_tables) carry the data.

/// Policy violation finding
///
/// ## Counting Fields
///
/// - `findings_merged`: Number of raw findings that were grouped/aggregated into this one.
///   For single occurrences this is 1. For aggregated findings (scope = "multi_statement"),
///   this is the count of statements that matched the same rule.
///
/// - `evidence_count`: Number of evidence entries attached to this finding. This may differ
///   from `findings_merged` because:
///   - One finding may have multiple evidence entries (e.g., macro expansion generates multiple)
///   - Evidence entries may be deduplicated if they're identical
///
/// **Important**: Subqueries and CTEs are counted as separate findings when they
/// generate their own semantic extraction warnings.
///
/// ## Evidence
///
/// Policy findings include structured evidence showing:
/// - `RuleMatch`: Finding type, line number, preview, and the specific extraction warning(s) that triggered the rule
/// - Additional context depending on the rule type
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisFinding {
    pub message: String,
    pub risk_level: RiskLevel,
    pub matched_rule: String,
    #[serde(alias = "signal_type")]
    pub finding_type: String,
    /// Number of raw findings merged into this aggregated finding (internal use only, not user-facing)
    #[serde(skip_serializing)]
    #[serde(alias = "signals_merged")]
    pub findings_merged: Option<usize>,
    /// Number of evidence entries
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_count: Option<usize>,
    /// Scope of this finding: "statement" for single occurrence, "multi_statement" for aggregated
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The line of the statement a single-statement finding was raised on.
    /// Not serialized: the evidence carries the lines a report shows.
    #[serde(skip_serializing)]
    pub statement_line_number: Option<usize>,
    /// Line numbers for multi-statement aggregated findings
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_lines: Option<Vec<usize>>,
    /// Source of this finding (BuiltIn or Custom)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<FindingSource>,
    /// Parent context if this finding is from a nested statement (e.g., "PROCEDURE my_proc")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_context: Option<String>,
    pub evidence: Vec<RiskEvidence>,

    // === Cost/Performance enrichment fields (populated unconditionally when data available) ===
    /// Scan type classification (from extraction warnings or semantic analysis)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_type: Option<ScanType>,
    /// Tables read by this statement (canonical names)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected_tables: Option<Vec<String>>,

    // === Blast radius enrichment fields (populated for write statements when data available) ===
    /// Tables modified by this statement (canonical names)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tables_modified: Option<Vec<String>>,
    /// True if statement writes to tables in multiple schemas
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_cross_schema: Option<bool>,
    /// True if statement writes to tables in multiple databases
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_cross_database: Option<bool>,
    /// True if this is a write statement without a WHERE clause (unbounded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unbounded_write: Option<bool>,

    // === Role context ===
    /// Snowflake role assumed when this finding was generated (from USE ROLE in SQL)
    /// Used for role-scoped exception matching
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assumed_role: Option<String>,

    /// What raised this finding. Not written.
    #[serde(skip)]
    pub origin: FindingOrigin,
    /// The message with every name in its folded form, where a rule's
    /// template rendered it ([`crate::rules::FoldedMessage`]): what two
    /// analyses compare the finding by. Not written.
    #[serde(skip)]
    pub folded_message: Option<crate::rules::FoldedMessage>,
    /// The statements the finding was raised on; empty where it was raised
    /// on none, `None` where the analysis did not record them. Not written.
    #[serde(skip)]
    pub statements: Option<Vec<StatementAt>>,
    /// The part of its statement the finding's rule flagged, where the rule
    /// flagged one. Not written.
    #[serde(skip)]
    pub flagged: Option<StatementAt>,
    /// The findings a report merged into this one, each as it was raised;
    /// empty where it merged none. Not written.
    #[serde(skip)]
    pub merged: Vec<AnalysisFinding>,
}

/// A statement as two analyses of a source compare it: the SHA-256 of its
/// text with each run of whitespace read as one space. Two statements of the
/// same text are one statement, wherever each stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatementKey([u8; 32]);

/// A statement of an analyzed text: the text, shared by the analysis's
/// findings, and where the statement stands in it.
#[derive(Clone)]
pub struct StatementAt {
    text: std::sync::Arc<str>,
    start: u32,
    end: u32,
}

impl StatementAt {
    /// The statement at bytes `start..end` of `text`.
    pub fn new(text: std::sync::Arc<str>, start: u32, end: u32) -> Self {
        Self { text, start, end }
    }

    /// The statement's text; `None` where `start..end` is no part of the
    /// text.
    pub fn text(&self) -> Option<&str> {
        self.text.get(self.start as usize..self.end as usize)
    }

    /// The part at `span` of the text the statement is in.
    fn elsewhere(&self, span: crate::lexer::token::Span) -> Option<&str> {
        self.text.get(span.start as usize..span.end as usize)
    }

    /// Which statement of which text it is, for the run of one comparison.
    fn place(&self) -> (usize, u32, u32) {
        (
            std::sync::Arc::as_ptr(&self.text).cast::<u8>() as usize,
            self.start,
            self.end,
        )
    }
}

/// Where the statement stands, never its text.
impl std::fmt::Debug for StatementAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StatementAt({}..{})", self.start, self.end)
    }
}

/// The key of each statement a comparison reads, each made once.
#[derive(Default)]
struct StatementKeys(std::collections::HashMap<(usize, u32, u32), Option<StatementKey>>);

impl StatementKeys {
    /// The key of `statement`; `None` where it has no text.
    fn key(&mut self, statement: &StatementAt) -> Option<StatementKey> {
        *self
            .0
            .entry(statement.place())
            .or_insert_with(|| statement.text().map(StatementKey::of))
    }
}

impl StatementKey {
    /// The key of the statement whose text is `text`.
    pub fn of(text: &str) -> Self {
        Self::of_parts(text.split_whitespace())
    }

    fn of_parts<'p>(parts: impl Iterator<Item = &'p str>) -> Self {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part.as_bytes());
            hasher.update(b"\0");
        }
        Self(hasher.finalize().into())
    }
}

/// How many findings and context entries of a source its version at a
/// commit range's base raises too, as a report counts them: one per rule
/// and file, and one per place of a rule that keeps its findings apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "AlreadyAtBase"))]
pub struct AlreadyAtBase {
    /// Findings, each one the base raises too or merged of places some of
    /// which the base raises too.
    pub findings: usize,
    /// Context entries, counted as findings are.
    pub context: usize,
}

impl AlreadyAtBase {
    /// The two counts added.
    pub fn add(&mut self, other: AlreadyAtBase) {
        self.findings += other.findings;
        self.context += other.context;
    }
}

/// Why a report's findings were not compared with those of its base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseNotCompared {
    /// A finding sits on a statement the base's analysis did not read whole:
    /// the line of that statement in the head, where the finding gives one.
    ReadInPart { line: Option<usize> },
    /// A finding of SQL a statement runs sits on a statement whose SQL the
    /// base's analysis did not read, where the head's did.
    RunNotRead { line: Option<usize> },
}

impl std::fmt::Display for BaseNotCompared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BaseNotCompared::ReadInPart { line: Some(line) } => write!(
                f,
                "a finding at line {line} is on a statement that was not read whole at the base"
            ),
            BaseNotCompared::ReadInPart { line: None } => {
                write!(
                    f,
                    "a finding is on a statement that was not read whole at the base"
                )
            }
            BaseNotCompared::RunNotRead { line: Some(line) } => write!(
                f,
                "a finding at line {line} is in SQL its statement runs, which was not read at the base"
            ),
            BaseNotCompared::RunNotRead { line: None } => write!(
                f,
                "a finding is in SQL a statement runs, which was not read at the base"
            ),
        }
    }
}

/// What raised a finding.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FindingOrigin {
    /// The analysis of a source as it stands.
    #[default]
    Source,
    /// The comparison of a change with its base.
    Change,
    /// The analysis of SQL text a statement of the source runs, placed at
    /// that statement.
    Body,
}

/// A place of a finding: where the rule raised it, and on what. A report
/// writes it with `"type": "RuleMatch"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename = "RuleMatch")]
pub struct RiskEvidence {
    /// Type of finding (table_touched, column_ref, governance)
    #[serde(alias = "signal_type")]
    pub finding_type: String,
    /// Resolution status for column_ref findings: "base_table" (traced), "cte", "derived_table", "unknown" (unresolved)
    /// For non-column findings, this is None
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution_status: Option<String>,
    /// The id of the rule that raised the finding
    #[serde(alias = "signal_value")]
    pub rule_id: String,
    /// Line (1-based) in the file the user wrote: the template of a
    /// rendered model, the file SQL is embedded in; the line `location`
    /// names
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_number: Option<usize>,
    /// Column within `line_number`'s line (1-based), in characters
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_number: Option<usize>,
    /// Line (1-based) in the analyzed text: the rendered SQL of a
    /// template. Not written.
    #[serde(skip)]
    pub rendered_line_number: Option<usize>,
    /// Column within `rendered_line_number`'s line (1-based), in
    /// characters. Not written.
    #[serde(skip)]
    pub rendered_column_number: Option<usize>,
    /// Line in template SQL (pre-Jinja) or call site for generated content
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_line_number: Option<usize>,
    /// True if line was generated by macro/expression
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_generated: Option<bool>,
    /// Name of macro that generated this content
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macro_name: Option<String>,
    /// First ~80 chars of statement
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_preview: Option<String>,
    /// Source file path (for multi-file reports)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// Clickable location in path:line:column format, in the file the
    /// user wrote (the template of a rendered model, the file SQL is
    /// embedded in), the column in characters
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Where `location` points, with its column in each unit a report
    /// gives. Not written: JSON reads `location`.
    #[serde(skip)]
    pub position: Option<TextPosition>,
    /// The statement the finding is about: its place in the report's
    /// `subjects`. Not written.
    #[serde(skip)]
    pub subject: Option<usize>,
    /// Snowflake role active when this evidence was generated (for per-statement role tracking)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assumed_role: Option<String>,
    /// The finding's own message at this place, where a report merged
    /// findings of one rule whose messages differ (each names its own
    /// table or value); absent where every merged finding has the
    /// message the finding gives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// What the run's policy did at this place, where a policy decided
    /// it. Not written: the decision record says it.
    #[serde(skip)]
    pub policy_action: Option<PlaceAction>,
    /// The routine whose body holds the place's statement, where one
    /// does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<WithinObject>,
    /// The place's identity beside its rule and file: a digest of
    /// `within` and the statement's whole text as the report quotes it
    /// (masked, comments left out, whitespace collapsed). A
    /// fingerprint reads it with the rule and the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

/// The routine whose body holds `statement`, one of `subjects`, where it is
/// a statement of a body: the first object of the innermost other statement
/// holding it that names one (the statement that defines the body, not a
/// block or a branch within it), of `holders`, those that do.
fn within_of(
    subjects: &[StatementSubject],
    holders: &SpanOrder,
    statement: &StatementSubject,
) -> Option<WithinObject> {
    if !statement.defined {
        return None;
    }
    let (_, holder) = holders
        .holding(statement.span)
        .find(|(span, _)| *span != statement.span)?;
    let holder = subjects.get(holder)?;
    holder.objects.first().map(|object| WithinObject {
        kind: object.kind,
        name: object.name.clone(),
    })
}

/// The routine whose body holds a statement: the object the statement
/// that defines it creates.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WithinObject {
    pub kind: crate::facts::ObjectKind,
    pub name: String,
}

/// What a policy did at a place of a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaceAction {
    /// A blocking entry blocks there, no exception covering it.
    Blocked,
    /// An entry warns there and none blocks.
    Warned,
    /// An entry allows it and none warns or blocks.
    Allowed,
    /// Every blocking entry there is lifted by an exception: the first.
    Excepted {
        exception_id: String,
        /// The exception's reason, as its grant gives it.
        reason: Option<String>,
    },
}

/// An evidence item as a set member: equal as [`RiskEvidence`] is equal
/// apart from the statement it is on (one place reached twice, as through a
/// loop's dynamic SQL, is one item), hashed by fields that equality
/// compares.
struct EvidenceKey<'e>(&'e RiskEvidence);

impl PartialEq for EvidenceKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        let RiskEvidence {
            finding_type: finding_type_a,
            resolution_status: resolution_status_a,
            rule_id: rule_id_a,
            line_number: line_number_a,
            column_number: column_number_a,
            rendered_line_number: rendered_line_number_a,
            rendered_column_number: rendered_column_number_a,
            template_line_number: template_line_number_a,
            is_generated: is_generated_a,
            macro_name: macro_name_a,
            statement_preview: statement_preview_a,
            source_file: source_file_a,
            location: location_a,
            position: position_a,
            assumed_role: assumed_role_a,
            subject: _,
            message: _,
            policy_action: _,
            within: within_a,
            identity: _,
        } = self.0;
        let RiskEvidence {
            finding_type: finding_type_b,
            resolution_status: resolution_status_b,
            rule_id: rule_id_b,
            line_number: line_number_b,
            column_number: column_number_b,
            rendered_line_number: rendered_line_number_b,
            rendered_column_number: rendered_column_number_b,
            template_line_number: template_line_number_b,
            is_generated: is_generated_b,
            macro_name: macro_name_b,
            statement_preview: statement_preview_b,
            source_file: source_file_b,
            location: location_b,
            position: position_b,
            assumed_role: assumed_role_b,
            subject: _,
            message: _,
            policy_action: _,
            within: within_b,
            identity: _,
        } = other.0;
        finding_type_a == finding_type_b
            && resolution_status_a == resolution_status_b
            && rule_id_a == rule_id_b
            && line_number_a == line_number_b
            && column_number_a == column_number_b
            && rendered_line_number_a == rendered_line_number_b
            && rendered_column_number_a == rendered_column_number_b
            && template_line_number_a == template_line_number_b
            && is_generated_a == is_generated_b
            && macro_name_a == macro_name_b
            && statement_preview_a == statement_preview_b
            && source_file_a == source_file_b
            && location_a == location_b
            && position_a == position_b
            && assumed_role_a == assumed_role_b
            && within_a == within_b
    }
}

impl Eq for EvidenceKey<'_> {}

impl std::hash::Hash for EvidenceKey<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let place = self.0;
        place.rule_id.hash(state);
        place.line_number.hash(state);
        place.column_number.hash(state);
        place.rendered_line_number.hash(state);
        place.rendered_column_number.hash(state);
        place.source_file.hash(state);
    }
}

impl RiskEvidence {
    /// Get the assumed role for this evidence item (for per-evidence role-based exception matching)
    pub fn assumed_role(&self) -> Option<&str> {
        self.assumed_role.as_deref()
    }

    /// Get the source file for this evidence item (for per-evidence path-based exception matching)
    pub fn source_file(&self) -> Option<&str> {
        self.source_file.as_deref()
    }

    /// Whether the run's policy blocks at the place.
    pub fn is_blocked(&self) -> bool {
        match self.policy_action {
            Some(PlaceAction::Blocked) => true,
            Some(PlaceAction::Warned | PlaceAction::Allowed | PlaceAction::Excepted { .. })
            | None => false,
        }
    }

    /// The line (1-based) this evidence is placed at, where it is placed.
    pub fn line_number(&self) -> Option<usize> {
        self.line_number
    }

    /// The line and column (1-based) of the place in the text analyzed,
    /// where it has both.
    pub fn analyzed_at(&self) -> Option<(usize, usize)> {
        self.rendered_line_number.zip(self.rendered_column_number)
    }

    /// The place's identity beside its rule and file, where analysis gave
    /// it one.
    pub fn identity(&self) -> Option<&str> {
        self.identity.as_deref()
    }

    /// The column (1-based) of the place, where the evidence names one.
    pub fn column_number(&self) -> Option<usize> {
        self.column_number
    }

    /// The statement this evidence is on, as `subjects` (the report's)
    /// lists it. `None` where the evidence has no statement.
    pub fn statement_subject<'s>(
        &self,
        subjects: &'s [StatementSubject],
    ) -> Option<&'s StatementSubject> {
        subjects.get(self.subject?)
    }

    /// The place in the report's `subjects` of the statement the evidence
    /// is on.
    pub fn subject_index(&self) -> Option<usize> {
        self.subject
    }

    /// Name the statement the evidence is on, by its place in the report's
    /// `subjects`.
    pub fn set_subject(&mut self, at: Option<usize>) {
        self.subject = at;
    }
}

/// Risk severity levels
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "RiskLevel"))]
pub enum RiskLevel {
    /// Informational - not a risk, just tracking/awareness
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    /// Whether a rule at this level reports context rather than a finding.
    pub(crate) fn is_context(self) -> bool {
        match self {
            RiskLevel::Info => true,
            RiskLevel::Low | RiskLevel::Medium | RiskLevel::High | RiskLevel::Critical => false,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Info => "info",
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
            RiskLevel::Critical => "critical",
        }
    }

    #[allow(clippy::should_implement_trait)] // an unknown level is `None`, not a parse error
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "info" => Some(RiskLevel::Info),
            "low" => Some(RiskLevel::Low),
            "medium" => Some(RiskLevel::Medium),
            "high" => Some(RiskLevel::High),
            "critical" => Some(RiskLevel::Critical),
            _ => None,
        }
    }
}

/// Scan type classification
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ScanType"))]
pub enum ScanType {
    FullTableScan,
    UnboundedScan,
    CartesianProduct,
    ImplicitCrossJoin,
    LeadingWildcard,
    // Subquery patterns
    RepeatedSubquery,
    CorrelatedSubquery,
    // Temporal join patterns
    UnboundedTemporalJoin,
    // Aggregate explosion patterns
    HighCardinalityAggregate,
    ManyDimensionAggregate,
    LargeTableAggregate,
    // Window function patterns
    WindowHighCardinalityPartition,
    WindowRankingNoOrder,
    WindowNoPartitionLargeTable,
    WindowUnboundedFrame,
    WindowMultiplePartitions,
}

/// Error type for risk analysis
#[derive(Debug)]
pub enum RiskError {
    ParseError(crate::error::ParseError),
    AnalysisError(String),
    BaselineError(String),
    IoError(std::io::Error),
    SerializationError(serde_json::Error),
}

impl std::fmt::Display for RiskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RiskError::ParseError(e) => write!(f, "Parse error: {}", e),
            RiskError::AnalysisError(msg) => write!(f, "Analysis error: {}", msg),
            RiskError::BaselineError(msg) => write!(f, "Baseline error: {}", msg),
            RiskError::IoError(e) => write!(f, "IO error: {}", e),
            RiskError::SerializationError(e) => write!(f, "Serialization error: {}", e),
        }
    }
}

impl std::error::Error for RiskError {}

impl From<crate::error::ParseError> for RiskError {
    fn from(e: crate::error::ParseError) -> Self {
        RiskError::ParseError(e)
    }
}

impl From<std::io::Error> for RiskError {
    fn from(e: std::io::Error) -> Self {
        RiskError::IoError(e)
    }
}

impl From<serde_json::Error> for RiskError {
    fn from(e: serde_json::Error) -> Self {
        RiskError::SerializationError(e)
    }
}
