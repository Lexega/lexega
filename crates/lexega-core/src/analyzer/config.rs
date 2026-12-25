// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Per-run analysis configuration.

/// What a trace ([`AnalysisConfig::trace_mode`]) keeps of each statement. A
/// rejected rule's explanation is large and there is one for each rule, so a
/// caller that reads one part of a trace asks for that part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TraceKeeps {
    /// Its facts, the rules that matched it, and why each other did not.
    #[default]
    Everything,
    /// Its facts.
    Facts,
    /// Its facts, and its whole text as the report quotes it.
    FactsAndText,
    /// The rules that matched it.
    MatchedRules,
}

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

    /// What the trace keeps, with [`Self::trace_mode`].
    pub trace_keeps: TraceKeeps,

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

impl AnalysisConfig {
    /// Whether the report holds each statement's facts.
    pub(crate) fn traces_facts(&self) -> bool {
        self.trace_mode
            && match self.trace_keeps {
                TraceKeeps::Everything | TraceKeeps::Facts | TraceKeeps::FactsAndText => true,
                TraceKeeps::MatchedRules => false,
            }
    }

    /// Whether each statement's trace holds its whole text.
    pub(crate) fn traces_text(&self) -> bool {
        self.trace_mode
            && match self.trace_keeps {
                TraceKeeps::FactsAndText => true,
                TraceKeeps::Everything | TraceKeeps::Facts | TraceKeeps::MatchedRules => false,
            }
    }

    /// Whether each statement's rule evaluation the report holds includes the
    /// rules that did not match; `None` where the report holds none.
    pub(crate) fn traces_rules(&self) -> Option<bool> {
        match (self.trace_mode, self.trace_keeps) {
            (true, TraceKeeps::Everything) => Some(true),
            (true, TraceKeeps::MatchedRules) => Some(false),
            (true, TraceKeeps::Facts | TraceKeeps::FactsAndText)
            | (
                false,
                TraceKeeps::Everything
                | TraceKeeps::Facts
                | TraceKeeps::FactsAndText
                | TraceKeeps::MatchedRules,
            ) => None,
        }
    }
}
