// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! # lexega-core
//!
//! Recognition engine for SQL governance: lowers parsed statements to a
//! relational plan, projects each statement onto a typed fact base, and
//! evaluates a YAML rule corpus against those facts.
//!
//! ## Pipeline
//!
//! `lexega-syntax` (lexer, parser, AST) → [`ir`] (plan and lowering) →
//! [`facts`] (the statement fact base) → [`rules`] (predicate evaluation)
//! → [`analyzer`] (reports, SARIF, GitLab SAST).
//!
//! ## Depth
//!
//! [`Engine`] runs the pipeline against a [`facts::reasoning::Reasoning`]
//! provider. [`Engine::recognition`] uses no provider: every fact a
//! statement's own structure determines is produced, and every fact that
//! needs semantic analysis across scopes, statements or scripts is left
//! at its default, so a rule that reads one stays silent or reports more
//! coarsely. [`facts::reasoning::REASONING_FIELDS`] lists those facts.
//!
//! [`api`] holds function-style entry points over the recognition engine.

pub mod analyzer;
pub mod api;
pub mod catalog;
pub mod catalog_schema;
pub mod context;
pub mod engine;
pub mod extract;
pub mod facts;
pub mod ir;
pub mod rules;
pub mod run_bodies;
pub mod template;

#[doc(hidden)]
#[allow(rustdoc::private_intra_doc_links)] // hidden: its docs link the private items beside them
pub mod context_fold;
#[doc(hidden)]
#[allow(rustdoc::private_intra_doc_links)] // hidden: its docs link the private items beside them
pub mod dynamic_bodies;
#[doc(hidden)]
#[allow(rustdoc::private_intra_doc_links)] // hidden: its docs link the private items beside them
pub mod families;
#[doc(hidden)]
pub mod flatten;
#[doc(hidden)]
#[allow(rustdoc::private_intra_doc_links)] // hidden: its docs link the private items beside them
pub mod pipeline;
mod read_relations;
#[doc(hidden)]
#[allow(rustdoc::private_intra_doc_links)] // hidden: its docs link the private items beside them
pub mod relations;
#[doc(hidden)]
pub mod routines;
#[doc(hidden)]
pub mod run_scripts;
#[doc(hidden)]
pub mod script_reader;
#[doc(hidden)]
pub mod script_state;
#[doc(hidden)]
#[allow(rustdoc::private_intra_doc_links)] // hidden: its docs link the private items beside them
pub mod secrets;
#[doc(hidden)]
pub mod span_order;
#[doc(hidden)]
pub mod statement_coverage;
#[doc(hidden)]
#[allow(rustdoc::private_intra_doc_links)] // hidden: its docs link the private items beside them
pub mod statement_runs;
mod strict;

// Lexing, parsing, AST/CST and formatting live in `lexega-syntax`;
// re-exported here so `crate::ast`, `crate::parser`, … resolve.
pub use lexega_syntax::{ast, cst, dialect, error, formatter, lexer, parser, span_utils, syntax};
pub use lexega_syntax::{
    format_script_with_config, format_sql, format_sql_with_config, parse_sql,
    parse_sql_with_dialect, parse_sql_with_jinja, parse_stmt_from_str, try_parse_script_from_str,
    try_parse_stmt_from_str, verify_copied_spans, verify_formatting_safe,
    verify_formatting_safe_reading, verify_formatting_safe_with_dialect,
};

/// A unit of the open edition and the Business Source License it is made
/// available under.
#[derive(Debug, Clone, Copy)]
pub struct UnitLicense {
    /// The unit, as its license's Licensed Work names it.
    pub unit: &'static str,
    /// The license's text.
    pub text: &'static str,
}

/// The license of each open-edition unit this crate is built from or
/// carries: lexega-syntax, lexega-core and the built-in rule corpus.
pub const OPEN_EDITION_LICENSES: [UnitLicense; 3] = [
    UnitLicense {
        unit: "lexega-syntax",
        text: lexega_syntax::LICENSE,
    },
    UnitLicense {
        unit: "lexega-core",
        text: include_str!("../LICENSE"),
    },
    UnitLicense {
        unit: "Lexega built-in rule corpus",
        text: include_str!("../../../rules/LICENSE"),
    },
];

/// Conditional debug macro for template rendering - only prints in debug builds with LEXEGA_DEBUG env var
#[macro_export]
macro_rules! debug_template {
    ($($arg:tt)*) => {
        #[cfg(debug_assertions)]
        if std::env::var("LEXEGA_DEBUG").is_ok() {
            eprintln!($($arg)*);
        }
    };
}

pub use ast::{AstExpr, AstQuery, AstScript, AstSelect, AstStmt};
pub use catalog::{
    builtin_provider_names as builtin_catalog_provider_names,
    default_provider as default_catalog_provider, enrich_policy_dependencies,
    extract_tables_from_policy_body, provider_by_name as catalog_provider_by_name, CatalogError,
    CatalogIdent, CatalogIndex, CatalogObjectName, CatalogPolicy, CatalogPolicyKind,
    CatalogPolicyReference, CatalogProvider, CatalogSnapshot, UnquotedIdentCase,
    CATALOG_SCHEMA_VERSION,
};
pub use cst::{Cst, TokenId};
pub use dialect::{
    dialect_from_name, BigQueryDialect, DatabricksDialect, Dialect, DialectRef, MsSqlDialect,
    MySqlDialect, PostgresDialect, RedshiftDialect, SnowflakeDialect,
};
pub use error::{ParseError, ParseErrorKind, ParseResult};
pub use formatter::config::{
    ArrayLiteralStyle, BooleanOperatorPosition, CommaStyle, CopyIntoOptionsStyle,
    CreateStageClauseStyle, CteIndentStyle, FlattenStyle, FormatterConfig, IdentifierCase,
    IndentStyle, KeywordCase, LineBreak, MatchRecognizeDefineStyle, MatchRecognizeFormat,
    MatchRecognizeMeasuresStyle, NewlineStyle, ObjectLiteralStyle, ParamListStyle,
    ParenthesizedExprStyle, PipeChainStyle, SubqueryParenStyle, WindowFrameStyle,
};
pub use formatter::Formatter;
pub use parser::core::MIN_PARSE_STACK_BYTES;
// New CST-based formatter (v2)
pub use crate::context::node_metadata::IdentKey;
pub use crate::ir::normalize_identifier;
pub use crate::ir::reset_identifier_case_mode_cache;
pub use crate::ir::set_normalization_dialect;
pub use lexer::token::{
    IdentifierKind, Keyword, LiteralKind, Operator, Punctuation, Span, Token, TokenKind, Trivia,
    TriviaKind,
};
pub use lexer::tokenize;
pub use lexer::Lexer;
pub use parser::{parse_script, parse_select_from_tokens, parse_stmt, Parser};
pub use span_utils::{offset_to_line_col, span_to_line_col, LineCol};

// Strict-analysis plumbing. Re-exported for CLI / external consumers.
pub use engine::Engine;
pub use ir::{AnalysisOptions, OpaqueReason, StrictMode};

pub use context_fold::text_flows::ScriptRun;
pub use context_fold::ScriptPrepass;
pub use dynamic_bodies::{definition_unread, BodyNotRead, BuiltText, DynamicBodies};
pub use facts::secrets::Secrets;
pub use families::query::{LastStatement, ScriptReading};
pub use flatten::{flat_stmts_for_rules, flatten_stmts_for_rules};
pub use pipeline::comparison::{RaisedOn, ScriptAnalysis, StatementFactsAt};
pub use pipeline::hooks::placed_at_hook;
pub use pipeline::prepare::PreparedScript;
pub use pipeline::{builtin_load_failure_to_parse_error, SecretParameter};
pub use read_relations::{ReadRelations, RelationsRead, KEPT_LOWERINGS};
pub use relations::effects::{change_beside_plan, ChangeBesidePlan, ProcedureRename};
pub use routines::{bound_argument, script_synonyms, type_key, BoundArgument, ParameterPlace};
pub use run_scripts::{
    calls_routine_defined_elsewhere, script_routine_names, CarriedRelations, RunPrincipals,
    ScriptRoutineNames,
};
pub use script_reader::{FoldReader, ReadingState, RunsFold, ScriptRequest};
pub use script_state::{
    FoldStart, FunctionCatalogs, RelationInputs, RunColumns, ScriptReasoningInputs, ScriptWalk,
};
pub use secrets::redact_secrets_for_display;
pub use statement_coverage::{coverage_class, CoverageClass};
pub use statement_runs::{
    absence_guard, existence_test, for_each_statement_run, table_guards, Catalogued, ExistenceTest,
    Presence, StatementRun, TableGuard, UnsettledRange,
};
pub use strict::{enforce_strict_mode, parse_strict_mode, strict_mode_from_env, StrictViolation};

/// Parse SQL source with optional dialect override.
///
/// If `dialect` is `Some`, uses dialect-aware tokenization and parsing.
/// If `None`, falls back to the default Snowflake dialect.
pub fn parse_with_optional_dialect(
    src: &str,
    dialect: &Option<dialect::DialectRef>,
    placeholder_spans: &[lexer::token::Span],
) -> ParseResult<AstScript> {
    let dialect = dialect
        .as_deref()
        .unwrap_or(&crate::dialect::SnowflakeDialect);
    parse_to_read(src, dialect, placeholder_spans)
}

/// `src` parsed in `dialect` to be analysed: the script's spans are of its
/// text ([`AstScript::text`]), which is `src` but where a routine's body is
/// written as a string.
pub(crate) fn parse_to_read(
    src: &str,
    dialect: &dyn dialect::Dialect,
    placeholder_spans: &[lexer::token::Span],
) -> ParseResult<AstScript> {
    let tokens = crate::ir::normalize::tokenize_in_force(src, dialect).tokens;
    parser::try_parse_script_with_placeholders(src, &tokens, Some(dialect), placeholder_spans)
}

/// The dialect the current thread analyses under, for as long as this value
/// lives: how names fold, which quotes delimit an identifier, and what the
/// dynamic-SQL recognition reads of the dialect. Dropping it puts back what
/// the thread had before, so scopes nest and no dialect outlives the
/// analysis that adopted it.
///
/// Scopes are dropped innermost first. Dropping a scope while scopes opened
/// inside it are alive ends them too, innermost first, whichever engine
/// opened each: the thread goes back to what it had when the dropped scope
/// was opened, a scope ended that way changes nothing when it is dropped
/// later, and a debug build panics at the first drop. A scope that is
/// never dropped stays open until a scope around it is dropped or its
/// thread ends.
///
/// Keep no scope in a thread-local: dropped out of order by the thread's
/// own teardown, the debug build's panic comes from a destructor and
/// aborts the process.
///
/// A name is folded only inside a scope. A debug build panics on a fold
/// with none open; a release build folds it as Snowflake does.
///
/// The value is a token: what it puts back is kept by the thread that
/// opened it, so it can be neither sent to another thread nor shared with
/// one:
///
/// ```compile_fail
/// fn sent<T: Send>(_: T) {}
/// sent(lexega_core::Engine::recognition().apply_dialect(&None));
/// ```
///
/// ```compile_fail
/// fn shared<T: Sync>(_: &T) {}
/// shared(&lexega_core::Engine::recognition().apply_dialect(&None));
/// ```
#[must_use = "the thread gives the dialect up when this value is dropped"]
pub struct DialectScope {
    /// Its id among the scopes its thread has open.
    id: u64,
    // The thread that opened it keeps what it puts back.
    _thread: std::marker::PhantomData<*const ()>,
}

impl Drop for DialectScope {
    fn drop(&mut self) {
        let ended = ir::normalize::leave_dialect_scope(self.id);
        // Reported once the thread is back; a thread already unwinding is
        // not made to panic again.
        debug_assert!(
            ended <= 1 || std::thread::panicking(),
            "a dialect scope was dropped before a scope opened inside it"
        );
    }
}

/// Adopt `dialect` (Snowflake when none is named) for the current thread
/// until the returned scope is dropped. An entry point holds the scope for
/// the length of its analysis; one that adopts nothing folds names as the
/// scope it runs inside does, and must run inside one.
pub(crate) fn adopt_dialect(
    dialect: Option<&dyn dialect::Dialect>,
    reasoning: &dyn facts::reasoning::Reasoning,
) -> DialectScope {
    let name = dialect.map_or("snowflake", |d| d.name());
    // The scope is open before the provider is asked: a panic in the
    // provider unwinds through it.
    let scope = DialectScope {
        id: ir::normalize::enter_dialect_scope(name),
        _thread: std::marker::PhantomData,
    };
    ir::normalize::hold_in_dialect_scope(scope.id, reasoning.configure_dialect(dialect));
    scope
}
