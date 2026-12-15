// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Per-run analysis configuration.

/// Configuration for analyzer behavior and custom rules
#[derive(Debug, Clone, Default)]
pub struct AnalysisConfig {
    /// Pre-merged v1 rule corpus: built-ins (when not suppressed via
    /// `--no-builtin`) layered with any `--custom-rules` entries.
    /// `None` falls back to [`crate::rules::all_builtin_rules`]; `Some`
    /// is the authoritative corpus the analyzer evaluates against
    /// (caller has already honoured `--no-builtin` and override-by-id
    /// semantics via [`crate::rules::build_v1_rule_corpus`]). Shared:
    /// a configuration built per file holds the run's one corpus.
    pub custom_rules: Option<std::sync::Arc<[crate::rules::Rule]>>,

    /// Full trace mode - no truncation of evaluated rules (default: false)
    pub trace_mode: bool,

    /// Verbose mode - show rules that almost matched
    pub verbose_mode: bool,

    /// The database a bare table name resolves in until a `USE` of the
    /// script sets another; `None` leaves it to the script and the catalog.
    pub session_db: Option<String>,

    /// The schema a bare table name resolves in until a `USE` of the
    /// script sets another; `None` leaves it to the script and the catalog.
    pub session_schema: Option<String>,

    /// The parts of the namespace the run starts in that hold a value the
    /// run does not know (each `None` above): until a `USE` of the script
    /// sets it, a name leaving such a part out names no table the run
    /// knows ([`crate::ir::SessionContext::unknown`]).
    pub session_unknown: Vec<crate::ir::SessionPart>,

    /// SQL dialect for tokenization and parsing (defaults to Snowflake)
    pub dialect: Option<crate::dialect::DialectRef>,

    /// The values the caller sends with the text for its parameter markers
    /// (`:name`), as a client sends them to the database: a statement reads
    /// `:name` as its value, and `IDENTIFIER(:name)` as the name a string
    /// value writes. Empty where none are sent.
    pub parameters: Vec<BoundParameter>,

    /// The dialects' function catalogs the analysis reads, each built
    /// once and shared by every clone of this configuration: a run that
    /// builds each file's configuration from one value builds each
    /// catalog once.
    pub function_catalogs: crate::ir::DialectCatalogs,
    /// Where the text is one of a run of texts the same session runs in
    /// order (a gate's calls): the relations the texts before it leave
    /// ([`crate::run_scripts::CarriedRelations`]), which its statements find before they
    /// change them. The report's `relations_left` holds those it leaves.
    pub relations_before: Option<crate::run_scripts::CarriedRelations>,
}

/// A value bound to the parameter marker `:name` of the text analysed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundParameter {
    /// The marker's name, without its `:`.
    pub name: String,
    /// The value as text; `None` binds NULL.
    pub value: Option<String>,
    /// The SQL type the value is bound as (`STRING`, `INT`, `BOOLEAN`,
    /// `DATE`, …); `None` binds it as a string.
    pub type_name: Option<String>,
}
