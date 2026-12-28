// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! IR-side carrier for dynamic-SQL execution call sites.
//!
//! Unifies dynamic-SQL surfaces across dialects under a single typed
//! carrier the DYNSQL-* rule family predicates against. Each carrier
//! exposes three orthogonal axes:
//!
//! - `surface`   — which dialect / statement form is the dynamic-SQL
//!   call (Snowflake/BQ/Databricks `EXECUTE IMMEDIATE`, MSSQL `EXEC`
//!   and `sp_executesql`, PG/MySQL `PREPARE`+`EXECUTE`, PG
//!   `dblink_exec` function call).
//! - `argument` — the structural shape of the SQL-being-executed
//!   expression (literal / variable / `||`-concat / `FORMAT()` /
//!   complex). Only meaningful when the AST exposes the argument
//!   as a typed `AstExpr` — span-only surfaces (MSSQL EXEC args,
//!   `dblink_exec` arg) classify as `Unknown`.
//! - `parameterization` — whether the surface binds runtime values
//!   via a typed parameter mechanism (`USING (a, b)` for Snowflake/
//!   BigQuery, `@params, @p=@x` for `sp_executesql`). When the
//!   surface does not expose parameterization (`EXEC(@sql)`,
//!   `dblink_exec`), the value is `NotApplicable`.
//!
//! All variant sets are **closed enums** — adding a new dynamic-SQL
//! surface or a new arg-shape forces a deliberate variant addition.

use crate::ast::{AstExpr, AstWritten, BinaryOperator, NodeId};
use crate::context::node_metadata::IdentKey;
use crate::dialect::FormatWrites;
use crate::ir::plan::{RelPlan, ResolvedFunc};
use crate::ir::scalar::ScalarExpr;
use crate::ir::visitor::{walk_rel_plan, walk_scalar_expr, RelPlanVisitor};
use crate::lexer::token::Span;

mod values;

pub use values::{
    function_gives_plain_value, gives_one_of_its_values, gives_plain_value, keeps_plain_values,
    with_columns_held, with_no_character_changed, with_plain_values, CallText, KnownText, TextCut,
    ValueOf,
};

/// Structural projection of a single dynamic-SQL call site.
#[derive(Debug, Clone)]
pub struct DynamicSqlCallIr {
    pub surface: DynamicSqlSurfaceIr,
    pub argument: DynamicSqlArgIr,
    /// Where unresolved/untrusted operands land in the assembled
    /// dynamic-SQL string, each tagged by syntactic position and the
    /// quoter wrapping it. Empty for span-only surfaces and surfaces not
    /// yet wired for splice recovery.
    pub splices: Vec<SpliceClass>,
    pub parameterization: DynamicSqlParameterizationIr,
    /// The parameter of the enclosing routine the argument is: written
    /// alone (`@sql`, `:q`, `q`), as the argument writes it, or held by
    /// the variable the argument writes alone, a copy of the caller's
    /// text ([`crate::facts::reasoning::DynamicSqlClassifier::argument_parameter`]).
    pub argument_parameter: Option<String>,
    pub node_id: NodeId,
    /// Span of the entire dynamic-SQL call statement / expression.
    pub source_span: Span,
    /// Span of the SQL-being-executed argument expression — when
    /// available, this is the witness location for DYNSQL-CONCAT /
    /// DYNSQL-NO-PARAM findings. `None` for span-only surfaces
    /// (MSSQL EXEC, `dblink_exec`) where the argument is parsed as
    /// a raw span on the AST and an inner expression node is not
    /// available.
    pub argument_span: Option<Span>,
    /// The server the call sends its SQL to, as its argument writes the
    /// name, with where: `OPENQUERY(srv, …)`'s linked server.
    pub server: Option<(String, Span)>,
    /// Inter-procedural provenance: when this call IS the call site
    /// (not the inner sink), the chain of spans from the caller's
    /// tainting assignment through the call to the callee's sink.
    /// Empty for direct (intra-procedural) findings; populated by
    /// the inter-procedural summary engine when it
    /// synthesizes a finding at an `EXEC <named_proc>` / `CALL` site
    /// whose summary `param_inflow` connects a tainted call-arg to
    /// a body-side sink.
    pub provenance: Vec<TaintWitnessSpan>,
}

/// Structural projection of a Snowflake `EXECUTE IMMEDIATE FROM` statement.
///
/// Distinct from [`DynamicSqlCallIr`]: that carrier models an inline SQL
/// string whose injection risk is its argument shape. `EXECUTE IMMEDIATE
/// FROM` instead executes SQL loaded from a stage file — the recognition
/// surface is *where the code comes from* (stage path vs relative path) and
/// whether it actually runs (`DRY_RUN`), not a string shape.
#[derive(Debug, Clone)]
pub struct ExecuteImmediateFromIr {
    pub location_kind: EifLocationKindIr,
    /// The file-location text: the `@…` stage path, or the dequoted relative
    /// path. Case preserved (paths are case-sensitive; the stage name segment
    /// is what callers may match against), and where it is written.
    pub location: Option<(String, Span)>,
    /// Whether the statement executes (recognition: `DRY_RUN` is not `TRUE`).
    /// `DRY_RUN = TRUE` renders the template without running it.
    pub executes: bool,
    /// `DRY_RUN = { TRUE | FALSE }` value when the clause is present.
    pub dry_run: Option<bool>,
    /// `USING` template-variable key names (lower-cased), in source order.
    pub using_keys: Vec<String>,
    pub node_id: NodeId,
    pub source_span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EifLocationKindIr {
    /// `@[<namespace>.]<stage>/<path>/<file>` absolute stage path.
    StagePath,
    /// Quoted relative path resolved against the executing file's stage.
    RelativePath,
}

/// Whether `s` runs the file it names: `DRY_RUN = TRUE` renders the
/// template without running it; absent or `FALSE`, it runs.
fn staged_file_runs(s: &crate::ast::AstExecuteImmediateFrom) -> bool {
    s.dry_run != Some(true)
}

/// Lower a typed [`crate::ast::AstExecuteImmediateFrom`] into an
/// [`ExecuteImmediateFromIr`].
pub fn lower_execute_immediate_from(
    s: &crate::ast::AstExecuteImmediateFrom,
    source: &str,
) -> ExecuteImmediateFromIr {
    use crate::ast::AstEifLocationKind;
    let location_kind = match s.location_kind {
        AstEifLocationKind::StagePath => EifLocationKindIr::StagePath,
        AstEifLocationKind::RelativePath => EifLocationKindIr::RelativePath,
    };
    let location = crate::ir::utils::slice_span(source, s.location_span).map(|t| {
        // A relative path is a string literal (`'…'` / `$$…$$`); a stage
        // path is bare.
        let text = match location_kind {
            EifLocationKindIr::RelativePath => crate::ir::span_extract::literal_value_or_text(t),
            EifLocationKindIr::StagePath => t.trim().to_string(),
        };
        (text, s.location_span)
    });
    let using_keys = s
        .using_keys
        .iter()
        .filter_map(|sp| crate::ir::utils::slice_span(source, *sp))
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();
    ExecuteImmediateFromIr {
        location_kind,
        location,
        executes: staged_file_runs(s),
        dry_run: s.dry_run,
        using_keys,
        node_id: s.node_id,
        source_span: s.span,
    }
}

/// One link in a taint provenance chain: a source-location witness
/// tagged by its role. Surfaced through the facts projection so YAML
/// rules and report renderers can pull the chain into the finding
/// output.
///
/// **Role sequence patterns** (tested via `assert_provenance_roles`):
/// - Pure intra-procedural (rare on this carrier): `[Sink]` or `[Assignment, Sink]`.
/// - Inter-procedural, no caller-side laundering: `[CallSite, Sink]`.
/// - Inter-procedural, caller-side concat: `[Assignment, CallSite, Sink]`.
/// - Multi-hop call chains: `[Assignment, CallSite, CallSite, …, Sink]`.
#[derive(Debug, Clone, Copy)]
pub struct TaintWitnessSpan {
    pub span: Span,
    pub role: TaintWitnessRole,
}

/// Discriminator for a [`TaintWitnessSpan`]'s position in the
/// provenance chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaintWitnessRole {
    /// The `SET @x = '...' + @input` assignment that introduced
    /// taint.
    Assignment,
    /// The `EXEC outer_proc @x` / `CALL outer(@x)` call site that
    /// crossed a procedure boundary.
    CallSite,
    /// The `EXEC sp_executesql @s` (or equivalent) inside the callee
    /// where dynamic SQL actually runs.
    Sink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicSqlSurfaceIr {
    /// Snowflake / BigQuery / Databricks `EXECUTE IMMEDIATE <expr>
    /// [USING (args)]`.
    ExecuteImmediate,
    /// T-SQL `EXEC(@sql)` (parenthesized dynamic-SQL form).
    MssqlExecDynamic,
    /// T-SQL `EXEC <proc> [args]` where `<proc>` is `sp_executesql`
    /// — parameter-bindable dynamic-SQL surface.
    MssqlSpExecutesql,
    /// PostgreSQL / MySQL `PREPARE <name> FROM <expr>`. The matched
    /// `EXECUTE` runs the prepared statement (not a separate
    /// dynamic-SQL surface, though it does carry parameter binding
    /// via `USING`).
    Prepare,
    /// A function that sends SQL text to another server to run, as the
    /// dialect's table of its routines says (`dblink_exec(<connstr>,
    /// <sql>)`, `OPENQUERY`): it executes in a remote server's auth context.
    DblinkExec,
    /// Synthesized at a T-SQL `EXEC <named_proc> args` call site
    /// when the procedure-summary engine resolves the callee to a
    /// summary with non-empty `param_inflow` — i.e., the callee
    /// body's dynamic-SQL sink is reachable from a parameter, and
    /// the matching caller-side argument is tainted. The actual
    /// dynamic-SQL sink lives inside the callee; this surface
    /// witnesses the call-site that drove the inter-procedural
    /// flow. Provenance carries the call-and-sink chain.
    MssqlExecProcCall,
    /// Dialect-neutral counterpart to [`Self::MssqlExecProcCall`]
    /// for `CALL <proc>(args)` (Snowflake / BigQuery / PostgreSQL /
    /// MySQL / Databricks), and for a function an expression calls.
    CallProcCall,
    /// psql's `\gexec`: each value the query before it returns runs as a
    /// statement, text the script does not hold.
    PsqlGexec,
    /// An argument a routine the dialect defines runs as SQL text in the
    /// session, as the dialect's table of its routines says: T-SQL's
    /// `sp_prepare`, `sp_cursoropen` and `sp_execute_external_script`'s
    /// `@input_data_1`, PostgreSQL's `query_to_xml`.
    RoutineArgument,
    /// SQL text a job runs later, in a session of its own: a SQL Server
    /// Agent job step's T-SQL `@command`.
    JobStep,
    /// An argument a routine the dialect defines runs at once as SQL text
    /// in a session of its own, as the dialect's table of its routines
    /// says: Database Mail's `@query`.
    OwnSessionArgument,
}

impl DynamicSqlSurfaceIr {
    /// Whether the text runs on another server than the statement.
    fn is_on_another_server(self) -> bool {
        match self {
            Self::DblinkExec => true,
            Self::ExecuteImmediate
            | Self::MssqlExecDynamic
            | Self::MssqlSpExecutesql
            | Self::Prepare
            | Self::MssqlExecProcCall
            | Self::CallProcCall
            | Self::PsqlGexec
            | Self::RoutineArgument
            | Self::JobStep
            | Self::OwnSessionArgument => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicSqlArgIr {
    /// Pure string literal: `'CREATE TABLE t (…)'`. No runtime input
    /// flows through this surface.
    Literal,
    /// Single variable reference (`v_sql`, `:stmt`, `@sql`). Runtime
    /// content unknowable at parse time.
    Variable,
    /// String concatenation: `||` (Snowflake/PG), `+` (MSSQL), or
    /// `CONCAT(...)` function call. The canonical SQL-injection
    /// construction vector.
    Concat,
    /// A `||`/`+`/`CONCAT()` concatenation that is BOTH (a) built only
    /// from string literals and dialect-recognized quoting calls
    /// (`quote_ident`/`quote_literal`/`quote_nullable`, `QUOTENAME`,
    /// `QUOTE`, or a clean `FORMAT()`), AND (b) whose assembled skeleton
    /// parses to a single statement. No raw value reaches a slot it can
    /// break out of, and no second statement is smuggled in via a literal
    /// fragment — so it is injection-clean. A single raw/unrecognized
    /// operand, or a multi-statement assembly, demotes the whole tree back
    /// to [`Self::Concat`]. Recognized structurally; the verdict is the
    /// YAML rule's.
    ConcatQuoted,
    /// Argument built via a SQL-template `FORMAT(...)` whose
    /// interpolation is NOT provably quoting — a raw `%s`, a computed
    /// (non-literal) template, or an unrecognized placeholder spec. The
    /// runtime value can break out of its slot.
    Format,
    /// `FORMAT(...)` over a LITERAL template whose every placeholder is
    /// a quoting specifier (`%I`/`%L`). The interpolated value is quoted
    /// into an identifier/literal slot and cannot break out, so no raw
    /// runtime input reaches the statement structure. Recognized
    /// structurally; the risk verdict (info vs critical) belongs to the
    /// YAML rule, not this enum.
    FormatQuoted,
    /// Anything else (subquery scalar, complex expression).
    /// Surfaces both genuinely-unknown shapes and dialect surfaces
    /// where the argument is parsed as a raw span (MSSQL EXEC,
    /// `dblink_exec`) and not lifted to a typed `AstExpr`.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicSqlParameterizationIr {
    /// No `USING` / no `@params` declaration. The argument is
    /// executed as-built.
    None,
    /// Positional `USING (a, b, c)` clause (Snowflake / BigQuery /
    /// Databricks / MySQL `EXECUTE … USING`), or the values T-SQL's
    /// `EXEC ('… ?', a, b) AT srv` binds to the text's `?` markers.
    PositionalUsing,
    /// `sp_executesql @sql, N'@p type', @p = expr` — declared
    /// named parameter list.
    NamedParams,
    /// Surface does not expose a parameter-binding mechanism.
    /// Applies to bare MSSQL `EXEC(@sql)`, with no value after the text,
    /// and `dblink_exec`.
    NotApplicable,
}

/// Sanitizer applied to an unresolved operand at the point it is spliced
/// into a dynamic query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HoleQuoting {
    /// No quoting function — the value is concatenated directly.
    Raw,
    /// An identifier quoter (`QUOTENAME` / `quote_ident` / `%I`).
    IdentQuoter,
    /// A string-literal quoter (`quote_literal` / `QUOTE` / `%L`).
    LitQuoter,
    /// None needed: the value is a number, a date or an id, which breaks out of
    /// no slot.
    Number,
    /// Each `'` of the value written twice (`REPLACE(v, '\'', '\'\'')`), or
    /// twice for each of so many strings one inside the other (four times for
    /// two), under a dialect whose `'…'` strings read no other escape: it
    /// breaks out of no such string, and is raw anywhere else.
    QuotesDoubled(u8),
    /// None needed: whichever of several texts it is, the script itself
    /// writes it.
    OwnText,
}

impl HoleQuoting {
    /// Whether the value stands in the text as it is, no mark written around
    /// it and none in it changed.
    pub fn copies_text(self) -> bool {
        match self {
            Self::Raw | Self::Number | Self::OwnText => true,
            Self::IdentQuoter | Self::LitQuoter | Self::QuotesDoubled(_) => false,
        }
    }

    /// Whether the value is written as it is, with nothing around it.
    pub fn is_raw(self) -> bool {
        match self {
            Self::Raw => true,
            Self::IdentQuoter
            | Self::LitQuoter
            | Self::Number
            | Self::QuotesDoubled(_)
            | Self::OwnText => false,
        }
    }

    /// Whether the value is written as a string literal, its quotes written
    /// with it.
    pub fn writes_a_literal(self) -> bool {
        match self {
            Self::LitQuoter => true,
            Self::Raw
            | Self::IdentQuoter
            | Self::Number
            | Self::QuotesDoubled(_)
            | Self::OwnText => false,
        }
    }

    /// How the start alone of a value written so stands in the text: quoted,
    /// it may lack its closing quote, or the second of two doubled ones.
    fn cut(self) -> Self {
        match self {
            Self::Raw | Self::IdentQuoter | Self::LitQuoter | Self::QuotesDoubled(_) => Self::Raw,
            Self::Number | Self::OwnText => self,
        }
    }
}

/// Which of the two marks around a text written quoted a part of it writes
/// ([`RunPart`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct QuoteMarks {
    pub opens: bool,
    pub closes: bool,
}

impl QuoteMarks {
    /// The part is all of the quoted text.
    pub const BOTH: Self = Self {
        opens: true,
        closes: true,
    };
}

/// Where an unresolved operand lands in the assembled dynamic-SQL string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplicePosition {
    /// Inside a quoted string literal.
    StringLiteral,
    /// A SQL identifier/name slot recovered by fragment-parsing the
    /// skeleton: a table-reference name, a DDL column-definition name, or
    /// an assigned/inserted column name. An identifier quoter is the
    /// correct sanitizer here; a literal quoter is not.
    Identifier,
    /// Outside any string literal and not an identifier slot — a value /
    /// predicate / projection position, or a skeleton that did not
    /// fragment-parse to a single recognized statement. An
    /// expression-position identifier is intentionally left here: a
    /// quoted bare identifier in a value position is a column reference,
    /// not a wrong-context splice, so no mismatch rule applies.
    Bare,
    /// Position could not be determined (the marker was not uniquely
    /// locatable in the assembled skeleton).
    Unknown,
}

/// One recovered splice point: where an operand lands and how it is quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpliceClass {
    pub position: SplicePosition,
    pub quoting: HoleQuoting,
}

/// Decides the shape of a string-building dynamic-SQL argument beyond
/// what its syntax shows: whether a concatenation or `FORMAT` template
/// assembles into a single clean statement.
pub trait ShapeRefiner {
    /// Whether the value `expr`, a `CASE`, gives at `place` is never the one
    /// chosen ([`ChosenValue::Never`]).
    fn never_chosen(&self, _expr: &AstExpr, _place: usize) -> bool {
        false
    }
    /// Shape of what the variable `expr` holds, where that is known.
    fn variable_shape(&self, _expr: &AstExpr, _source: &str) -> Option<DynamicSqlArgIr> {
        None
    }
    /// Shape of a `||` / `+` / `CONCAT(...)` argument.
    fn concat_shape(&self, expr: &AstExpr, source: &str) -> DynamicSqlArgIr;
    /// Shape of a `REPLACE(...)` argument, or one computed from others
    /// ([`ValueOf`]).
    fn computed_shape(&self, _expr: &AstExpr, _source: &str) -> DynamicSqlArgIr {
        DynamicSqlArgIr::Unknown
    }
    /// Shape of a `FORMAT(template, ...)` argument in a dialect whose
    /// `FORMAT` builds SQL.
    fn format_shape(
        &self,
        args: &[Box<crate::ast::AstFunctionArg>],
        source: &str,
    ) -> DynamicSqlArgIr;
    /// [`Self::concat_shape`] over a lowered expression.
    fn scalar_concat_shape(&self, expr: &ScalarExpr) -> DynamicSqlArgIr;
    /// [`Self::format_shape`] over a lowered call's arguments.
    fn scalar_format_shape(&self, args: &[ScalarExpr]) -> DynamicSqlArgIr;
}

/// Syntax alone: every concatenation is [`DynamicSqlArgIr::Concat`] and
/// every SQL-building `FORMAT` is [`DynamicSqlArgIr::Format`].
pub struct SyntacticShapes;

impl ShapeRefiner for SyntacticShapes {
    fn concat_shape(&self, _expr: &AstExpr, _source: &str) -> DynamicSqlArgIr {
        DynamicSqlArgIr::Concat
    }

    fn format_shape(
        &self,
        _args: &[Box<crate::ast::AstFunctionArg>],
        _source: &str,
    ) -> DynamicSqlArgIr {
        DynamicSqlArgIr::Format
    }

    fn scalar_concat_shape(&self, _expr: &ScalarExpr) -> DynamicSqlArgIr {
        DynamicSqlArgIr::Concat
    }

    fn scalar_format_shape(&self, _args: &[ScalarExpr]) -> DynamicSqlArgIr {
        DynamicSqlArgIr::Format
    }
}

/// Join two argument shapes, keeping the more dangerous one.
///
/// Rank, most to least significant: `Concat`, `Format`, `Variable`,
/// `Unknown`, `ConcatQuoted`, `FormatQuoted`, `Literal`. A value undecided
/// on one path is undecided whatever another path shows: `Unknown` ranks
/// above every shape shown clean. The two resolved-clean shapes rank below
/// it (they are proven to quote) but above a pure `Literal` (they still
/// carry runtime input).
pub fn lattice_join(a: DynamicSqlArgIr, b: DynamicSqlArgIr) -> DynamicSqlArgIr {
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

pub fn rank(x: DynamicSqlArgIr) -> u8 {
    match x {
        DynamicSqlArgIr::Concat => 6,
        DynamicSqlArgIr::Format => 5,
        DynamicSqlArgIr::Variable => 4,
        DynamicSqlArgIr::Unknown => 3,
        DynamicSqlArgIr::ConcatQuoted => 2,
        DynamicSqlArgIr::FormatQuoted => 1,
        DynamicSqlArgIr::Literal => 0,
    }
}

/// `shape`, a build of safe parts read as one of parts not known to be.
pub fn raw_shape(shape: DynamicSqlArgIr) -> DynamicSqlArgIr {
    match shape {
        DynamicSqlArgIr::ConcatQuoted => DynamicSqlArgIr::Concat,
        DynamicSqlArgIr::FormatQuoted => DynamicSqlArgIr::Format,
        DynamicSqlArgIr::Literal
        | DynamicSqlArgIr::Variable
        | DynamicSqlArgIr::Concat
        | DynamicSqlArgIr::Format
        | DynamicSqlArgIr::Unknown => shape,
    }
}

/// The shape of a value converted to a type that keeps its text, `shape` the
/// value's own; where the type `cuts` the text short, no build of safe parts
/// is known to be whole.
fn converted_shape(shape: DynamicSqlArgIr, cuts: bool) -> DynamicSqlArgIr {
    if cuts {
        raw_shape(shape)
    } else {
        shape
    }
}

/// Classify the structural shape of an `EXECUTE IMMEDIATE` argument
/// expression. Walks through `Parenthesized` wrappers and conversions that
/// keep the text (`CAST(… AS nvarchar(max))`); recognizes
/// the `||` and `+` concat operators and the `CONCAT` / `CONCAT_WS` /
/// `FORMAT` function call surfaces, as [`text_pieces`] reads them;
/// treats anything more complex as `Unknown` (degrade-gracefully —
/// DYNSQL still fires at the base rule, just not at the
/// severity-distinguishing siblings).
///
/// `FORMAT(...)` maps to [`DynamicSqlArgIr::Format`] only when the
/// dialect of the analysis running on the thread builds SQL with it by
/// template interpolation (PG/Redshift/BigQuery); where it is a
/// value/number formatter (MySQL/T-SQL) the call is opaque and
/// classifies as `Unknown`.
///
/// `source` is the analyzer's full input string — used to read
/// function-name lexemes off the `AstIdentifier` span (the AST
/// stores spans, not interned names).
pub fn classify_execute_immediate_arg(expr: &AstExpr, source: &str) -> DynamicSqlArgIr {
    classify_execute_immediate_arg_with(expr, source, &SyntacticShapes)
}

/// [`classify_execute_immediate_arg`] with the string-building shapes
/// decided by `refine`.
pub fn classify_execute_immediate_arg_with(
    expr: &AstExpr,
    source: &str,
    refine: &dyn ShapeRefiner,
) -> DynamicSqlArgIr {
    let dialect = crate::ir::normalize::dialect_in_force();
    classify_arg_in(expr, source, refine, dialect.as_ref())
}

fn classify_arg_in(
    expr: &AstExpr,
    source: &str,
    refine: &dyn ShapeRefiner,
    dialect: &dyn crate::dialect::Dialect,
) -> DynamicSqlArgIr {
    // An argument nested deeper than the stack lets the analyzer walk is
    // not read: its shape is not known.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return DynamicSqlArgIr::Unknown;
    };
    // What the script writes, in one literal or several, is no build.
    match expr.written() {
        Some(AstWritten::Literal(_)) => return DynamicSqlArgIr::Literal,
        Some(AstWritten::Name(_) | AstWritten::Variable) | None => {}
    }
    // `||` in Snowflake/PostgreSQL/MySQL-non-default and `+` in T-SQL are
    // string concatenation when both operands are string-shaped, classified
    // by operator identity (arithmetic `+` on a dynamic-SQL argument is
    // exceedingly rare), as are `CONCAT(...)` and `CONCAT_WS(...)`. The
    // refiner decides whether a concatenation is injection-clean
    // (`ConcatQuoted`) or the dangerous `Concat`. The value `REPLACE`
    // rewrites, and a sum's, is not known.
    let kind = concatenation_kind(expr.text_node(source), dialect);
    match kind {
        Some(
            ConcatenationKind::Operator | ConcatenationKind::Concat | ConcatenationKind::ConcatWs,
        ) => return refine.concat_shape(expr, source),
        Some(ConcatenationKind::Replace) => return refine.computed_shape(expr, source),
        Some(ConcatenationKind::Typed) => return DynamicSqlArgIr::Unknown,
        Some(ConcatenationKind::Format) | None => {}
    }
    match chosen_node(expr.text_node(source), dialect_catalog(dialect)) {
        TextNode::Converted(value, conversion) => {
            let shape = classify_arg_in(value, source, refine, dialect);
            // A build of safe parts may be none once a character is another.
            if conversion.narrows && raw_shape(shape) != shape {
                return converted_shape(refine.concat_shape(expr, source), conversion.cuts);
            }
            return converted_shape(shape, conversion.cuts);
        }
        TextNode::Call { .. } | TextNode::Other
            if expr
                .value_of(source, &Reading::of(dialect))
                .is_some_and(|of| of.is_computed()) =>
        {
            return refine.computed_shape(expr, source);
        }
        TextNode::String(_)
        | TextNode::Fixed(_)
        | TextNode::Grouped(_)
        | TextNode::Joined { .. }
        | TextNode::Typed(..)
        | TextNode::Call { .. }
        | TextNode::Choice(_)
        | TextNode::Variable { .. }
        | TextNode::Other => {}
    }
    match expr {
        // Returned above.
        AstExpr::Literal { .. } => DynamicSqlArgIr::Literal,
        AstExpr::Placeholder { .. } => DynamicSqlArgIr::Variable,
        AstExpr::Ident { .. } | AstExpr::ScriptingVarRef { .. } | AstExpr::SessionVarRef { .. } => {
            refine
                .variable_shape(expr, source)
                .unwrap_or(DynamicSqlArgIr::Variable)
        }
        // A concatenation, and the prefix `+`, returned above; any other
        // operator.
        AstExpr::BinaryOp { .. } | AstExpr::OperatorChain { .. } => DynamicSqlArgIr::Unknown,
        AstExpr::LogicalChain { .. } => DynamicSqlArgIr::Unknown,
        AstExpr::FunctionCall {
            func_name, args, ..
        } => {
            let name = source
                .get(func_name.span.start as usize..func_name.span.end as usize)
                .unwrap_or("");
            if kind == Some(ConcatenationKind::Format) {
                refine.format_shape(args, source)
            } else {
                // A function whose result is one of its arguments
                // ([`call_evaluation`]: `IF`, `IIF`, `COALESCE`, `DECODE`, …):
                // the executed value can be any of them, so join their shapes
                // — a tainted arm dominates a clean one, mirroring the
                // statement branch merge. A condition, test or search is not
                // returned.
                let value_args =
                    call_evaluation(name, dialect_catalog(dialect)).and_then(|evaluation| {
                        evaluation.chosen(args.iter().map(|arg| positional_argument(arg)).collect())
                    });
                match value_args {
                    Some(exprs) => {
                        let shape = exprs
                            .into_iter()
                            .map(|e| classify_arg_in(e, source, refine, dialect))
                            .reduce(lattice_join)
                            .unwrap_or(DynamicSqlArgIr::Unknown);
                        let raw = raw_shape(shape);
                        let typed = first_argument_typing(&expr.text_node(source), dialect);
                        if typed.is_none() || raw == shape {
                            return shape;
                        }
                        // What holds alone may not in the type of the first.
                        match refine.computed_shape(expr, source) {
                            DynamicSqlArgIr::Literal
                            | DynamicSqlArgIr::ConcatQuoted
                            | DynamicSqlArgIr::FormatQuoted => shape,
                            DynamicSqlArgIr::Variable
                            | DynamicSqlArgIr::Concat
                            | DynamicSqlArgIr::Format
                            | DynamicSqlArgIr::Unknown => raw,
                        }
                    }
                    None => DynamicSqlArgIr::Unknown,
                }
            }
        }
        AstExpr::Case {
            whens, else_expr, ..
        } => {
            // CASE expression: any WHEN result or the ELSE could be the executed
            // value, so join their shapes — a tainted/concat arm dominates a
            // clean one (the conditional-expression analog of the statement
            // branch merge). The operand / WHEN conditions are not part of the
            // executed value.
            whens
                .iter()
                .map(|w| &w.result)
                .chain(else_expr.as_deref())
                .enumerate()
                .filter(|(place, _)| !refine.never_chosen(expr, *place))
                .map(|(_, e)| classify_arg_in(e, source, refine, dialect))
                .reduce(lattice_join)
                .unwrap_or(DynamicSqlArgIr::Unknown)
        }
        AstExpr::Parenthesized { expr: inner, .. } => {
            classify_arg_in(inner, source, refine, dialect)
        }
        // A value whose shape as SQL text is not read.
        AstExpr::JinjaPlaceholder { .. }
        | AstExpr::DbtRef { .. }
        | AstExpr::DbtSource { .. }
        | AstExpr::DbtVar { .. }
        | AstExpr::DbtConfig { .. }
        | AstExpr::DbtThis { .. }
        | AstExpr::PositionRef { .. }
        | AstExpr::InList { .. }
        | AstExpr::InUnnest { .. }
        | AstExpr::GraphMatch { .. }
        | AstExpr::IdentifierName { .. }
        | AstExpr::InSubquery { .. }
        | AstExpr::ExistsSubquery { .. }
        | AstExpr::Spread { .. }
        | AstExpr::Array { .. }
        | AstExpr::Object { .. }
        | AstExpr::WindowFn { .. }
        | AstExpr::WindowExpr { .. }
        | AstExpr::TvfWithSchema { .. }
        | AstExpr::QuantifiedSubquery { .. }
        | AstExpr::QuantifiedArray { .. }
        | AstExpr::QualifiedStar { .. }
        | AstExpr::UnqualifiedStar { .. }
        | AstExpr::Prior { .. }
        | AstExpr::ConnectByRoot { .. }
        | AstExpr::IsNull { .. }
        | AstExpr::IsPredicate { .. }
        | AstExpr::IsDistinctFrom { .. }
        | AstExpr::Like { .. }
        | AstExpr::SimilarTo { .. }
        | AstExpr::Cast { .. }
        | AstExpr::TryCast { .. }
        | AstExpr::SafeCast { .. }
        | AstExpr::TypeCast { .. }
        | AstExpr::Extract { .. }
        | AstExpr::Position { .. }
        | AstExpr::MatchAgainst { .. }
        | AstExpr::FullTextPredicate { .. }
        | AstExpr::Trim { .. }
        | AstExpr::Substring { .. }
        | AstExpr::Collate { .. }
        | AstExpr::Between { .. }
        | AstExpr::ScalarSubquery { .. }
        | AstExpr::SubqueryArg { .. }
        | AstExpr::RowConstructor { .. }
        | AstExpr::ArraySubscript { .. }
        | AstExpr::ArraySlice { .. }
        | AstExpr::ObjectFieldColon { .. }
        | AstExpr::ObjectFieldBracket { .. }
        | AstExpr::ObjectFieldDot { .. }
        | AstExpr::MethodCall { .. }
        | AstExpr::StaticMethodCall { .. }
        | AstExpr::NextValueFor { .. }
        | AstExpr::QualifiedStarFromExpr { .. }
        | AstExpr::JinjaConditional { .. }
        | AstExpr::AtTimeZone { .. }
        | AstExpr::TypedStringLiteral { .. }
        | AstExpr::Error { .. } => DynamicSqlArgIr::Unknown,
    }
}

/// One argument of a call (`AstStmt::MssqlExec`, `AstStmt::Call`): how it
/// is written to its parameter, the shape of the text it builds, and where
/// it is written. The parameter a named argument names and the variable an
/// argument passes are read from the argument's expression
/// ([`crate::ast::AstCallArg`]) by [`variable_key`].
#[derive(Debug, Clone)]
pub struct CallArgIr {
    pub kind: CallArgKind,
    pub shape: DynamicSqlArgIr,
    pub span: Span,
}

/// How a call-site argument is written to its parameter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallArgKind {
    /// By position: the argument's index among the call's arguments.
    Positional(usize),
    /// By the parameter's name (T-SQL `EXEC p @x = @v`, Snowflake keyword
    /// arguments, PostgreSQL `CALL p(arg => v)`).
    Named,
}

/// Each argument of a call as a [`CallArgIr`], in order: how it is
/// written to its parameter, and the shape `refine` gives the text it
/// builds.
pub fn classify_call_args(
    args: &[CallArgument<'_>],
    source: &str,
    refine: &dyn ShapeRefiner,
) -> Vec<CallArgIr> {
    let mut out = Vec::with_capacity(args.len());
    for (idx, (name, value)) in args.iter().enumerate() {
        let kind = match name {
            Some(_) => CallArgKind::Named,
            None => CallArgKind::Positional(idx),
        };
        // One that is no expression (a table, a stage) gives no text.
        let Some(value) = value else {
            continue;
        };
        out.push(CallArgIr {
            kind,
            shape: classify_execute_immediate_arg_with(value, source, refine),
            span: Span {
                start: name.map_or(value.span().start, |name| name.start),
                end: value.span().end,
            },
        });
    }
    out
}

/// Classify the parameterization mode of an `EXECUTE IMMEDIATE`
/// statement. Snowflake / BigQuery / Databricks expose this as a
/// `USING (args)` clause on the AST node.
pub fn classify_execute_immediate_parameterization(
    using_args: &[crate::ast::AstExecuteUsingArg],
    using_span: Option<Span>,
) -> DynamicSqlParameterizationIr {
    if using_span.is_some() || !using_args.is_empty() {
        DynamicSqlParameterizationIr::PositionalUsing
    } else {
        DynamicSqlParameterizationIr::None
    }
}

/// Classify the parameterization mode of a T-SQL `EXEC sp_executesql`
/// call from its structured argument list. The 1-arg form
/// `EXEC sp_executesql @sql;` does not bind any parameters regardless
/// of the surface name; the parameterized form is
/// `EXEC sp_executesql @sql, N'@p type, ...', @p = expr, ...` — the
/// `@params` definition list is the second argument and bound values
/// follow from the third onward.
pub fn classify_sp_executesql_parameterization(
    args: &[crate::ast::AstCallArg],
) -> DynamicSqlParameterizationIr {
    if args.len() >= 2 {
        DynamicSqlParameterizationIr::NamedParams
    } else {
        DynamicSqlParameterizationIr::None
    }
}

/// Classify the parameterization mode of T-SQL's dynamic `EXEC (…)` from
/// its structured argument list: values written after the text (a
/// pass-through command's, `EXEC ('… ?', @v) AT srv`) bind in order to its
/// `?` markers; the text alone binds nothing.
pub fn classify_exec_dynamic_parameterization(
    args: &[crate::ast::AstCallArg],
) -> DynamicSqlParameterizationIr {
    if args.len() >= 2 {
        DynamicSqlParameterizationIr::PositionalUsing
    } else {
        DynamicSqlParameterizationIr::NotApplicable
    }
}

/// Whether the procedure named by the parts `name` ([`crate::ir::lower::routine_name`])
/// is a system procedure that runs its first argument as SQL text
/// (`sp_executesql`), as T-SQL's table of its system routines says
/// ([`crate::dialect::Dialect::system_routine`]). A name qualified by the
/// place the system procedures are (`sys.sp_executesql`,
/// `master.dbo.sp_executesql`, `db..sp_executesql`, a linked server's) and a
/// bracket-quoted one classify as the same surface; one in a schema of the
/// user's (`app.sp_executesql`) is a procedure of the user's.
fn is_sp_executesql(name: &[IdentKey]) -> bool {
    use crate::dialect::Dialect;
    let parts: Vec<&str> = name.iter().map(IdentKey::as_str).collect();
    crate::dialect::MsSqlDialect
        .system_routine(&parts)
        .is_some_and(|routine| routine.name == "sp_executesql")
}

/// A statement that runs SQL ([`sql_run`]): what it runs, and where.
#[derive(Debug, Clone)]
pub struct SqlRun<'a> {
    pub source: RunSource<'a>,
    pub node_id: NodeId,
    pub span: Span,
}

/// What a statement runs as SQL.
#[derive(Debug, Clone)]
pub enum RunSource<'a> {
    /// SQL text the statement itself gives.
    Text(TextRun<'a>),
    /// A staged file (`EXECUTE IMMEDIATE FROM`).
    StagedFile,
}

/// SQL text a statement runs.
#[derive(Debug, Clone)]
pub struct TextRun<'a> {
    /// The statement form that runs the text.
    pub surface: DynamicSqlSurfaceIr,
    pub text: RunText<'a>,
    /// How the statement binds runtime values to the text it runs.
    pub parameterization: DynamicSqlParameterizationIr,
    /// Where the argument is written.
    pub argument_span: Option<Span>,
    /// Where the text runs.
    pub place: RunPlace,
    /// The server named as where it runs: T-SQL `EXEC (…) AT srv`, `AT
    /// DATA_SOURCE name`.
    pub server: Option<Span>,
}

/// Where the SQL text a statement runs runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunPlace {
    /// In the caller's session, in its current database.
    Session,
    /// In the caller's session, in the database a T-SQL system procedure's
    /// name qualifies it with (`beta.sys.sp_executesql`,
    /// `beta..sp_executesql`): the system procedures are found from every
    /// database and run in the one named.
    SessionDatabase(IdentKey),
    /// In another session or on another server: `EXEC (…) AT` a linked
    /// server or an external data source, a system procedure named on a
    /// linked server (`srv.db.sys.sp_executesql`), a job step's command,
    /// Database Mail's query, text sent to another server.
    Elsewhere,
}

/// Where a T-SQL system procedure named by the parts `name`
/// ([`crate::ir::lower::routine_name`]) runs SQL text in the caller's
/// session: the database its name qualifies it with, or the linked server
/// a four-part name names first.
fn system_procedure_place(name: &[IdentKey]) -> RunPlace {
    match name {
        [_, _, _, _, ..] => RunPlace::Elsewhere,
        [database, _, _] if !database.as_str().is_empty() => {
            RunPlace::SessionDatabase(database.clone())
        }
        [_, _, _] | [_, _] | [_] | [] => RunPlace::Session,
    }
}

/// Where the text a statement runs comes from.
#[derive(Debug, Clone, Copy)]
pub enum RunText<'a> {
    /// This expression's value, as written.
    Expr(&'a AstExpr),
    /// This expression's value, which the routine writes into SQL of its own
    /// ([`crate::dialect::ArgumentUse::WritesIntoSql`]): no statement.
    Part(&'a AstExpr),
    /// The statement's argument, not read: a T-SQL `EXEC (…)` whose
    /// argument is not one expression, an `sp_executesql` with none.
    ArgumentNotRead,
    /// Each row of the query before it, run as a statement (`\gexec`).
    QueryRows,
}

impl<'a> TextRun<'a> {
    /// The expression whose value runs, where one is written.
    pub fn expr(&self) -> Option<&'a AstExpr> {
        match self.text {
            RunText::Expr(expr) => Some(expr),
            RunText::Part(_) | RunText::ArgumentNotRead | RunText::QueryRows => None,
        }
    }

    /// The expression whose value reaches the SQL run, whole or as part.
    pub fn given(&self) -> Option<&'a AstExpr> {
        match self.text {
            RunText::Expr(expr) | RunText::Part(expr) => Some(expr),
            RunText::ArgumentNotRead | RunText::QueryRows => None,
        }
    }
}

impl<'a> SqlRun<'a> {
    /// The expression whose value the statement runs, where it runs text
    /// written as one; `None` for a staged file and for text not written as
    /// an expression.
    pub fn expr(&self) -> Option<&'a AstExpr> {
        match &self.source {
            RunSource::Text(text) => text.expr(),
            RunSource::StagedFile => None,
        }
    }
}

/// The SQL `stmt` runs, where it runs some: `EXECUTE IMMEDIATE <expr>`
/// (and PL/pgSQL's `EXECUTE <expr>`), T-SQL's `EXEC (<expr>)`, `EXEC
/// sp_executesql <expr>` and an `EXEC` of another procedure T-SQL defines
/// that runs an argument as SQL text (`sp_add_jobstep … @command = …`,
/// `routine_run`), MySQL's `PREPARE name FROM <expr>`, psql's `\gexec`, and
/// a staged file `EXECUTE IMMEDIATE FROM` runs. `None` for any other
/// statement: an `EXEC` of another procedure is a call, a PostgreSQL
/// `PREPARE name AS <statement>` prepares a statement written in place. A
/// procedure an `EXEC` names is the one a synonym of `synonyms` in force
/// there stands for, where one does.
pub fn sql_run<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
    synonyms: &ScriptSynonyms,
) -> Option<SqlRun<'a>> {
    use crate::ast::AstRun;
    let text = |surface, text: &'a AstExpr, parameterization| {
        RunSource::Text(TextRun {
            surface,
            text: RunText::Expr(text),
            parameterization,
            argument_span: Some(text.span()),
            place: RunPlace::Session,
            server: None,
        })
    };
    let run = |source| {
        Some(SqlRun {
            source,
            node_id: stmt.node_id(),
            span: stmt.span(),
        })
    };
    match stmt.run()? {
        AstRun::Text(run_text) => run(text(
            DynamicSqlSurfaceIr::ExecuteImmediate,
            run_text.text,
            classify_execute_immediate_parameterization(run_text.using, run_text.using_span),
        )),
        AstRun::Prepare(prepare) => run(text(
            DynamicSqlSurfaceIr::Prepare,
            prepare.from_expr.as_deref()?,
            DynamicSqlParameterizationIr::NotApplicable,
        )),
        AstRun::QueryRows(_) => run(RunSource::Text(TextRun {
            surface: DynamicSqlSurfaceIr::PsqlGexec,
            text: RunText::QueryRows,
            parameterization: DynamicSqlParameterizationIr::NotApplicable,
            argument_span: None,
            place: RunPlace::Session,
            server: None,
        })),
        AstRun::File(file) => match staged_file_runs(file) {
            true => run(RunSource::StagedFile),
            false => None,
        },
        AstRun::Exec(exec) => mssql_exec_runs(exec, exec_called(exec, source, synonyms), source)
            .into_iter()
            .find(runs_its_own_text),
        // A routine's body, and a statement read where it was prepared.
        AstRun::Call(_) | AstRun::Prepared(_) => None,
    }
}

/// Whether what `run` runs is text of its own, not a part of a routine's
/// ([`RunText::Part`]).
fn runs_its_own_text(run: &SqlRun<'_>) -> bool {
    match &run.source {
        RunSource::Text(text) => match text.text {
            RunText::Expr(_) | RunText::ArgumentNotRead | RunText::QueryRows => true,
            RunText::Part(_) => false,
        },
        RunSource::StagedFile => true,
    }
}

/// The procedure `e` names, through a synonym of `synonyms` in force there.
fn exec_called(
    e: &crate::ast::AstMssqlExec,
    source: &str,
    synonyms: &ScriptSynonyms,
) -> Option<Vec<IdentKey>> {
    e.called_name_span().map(|name| {
        let written = crate::ir::lower::routine_name(
            source
                .get(name.start as usize..name.end as usize)
                .unwrap_or(""),
        );
        synonyms.called(written, e.span.start)
    })
}

/// Each text `stmt` runs, and each part it gives of SQL a routine runs: that of
/// [`sql_run`], and for a call of a T-SQL procedure that takes several, each.
/// Of an `EXEC` of a procedure a variable names, what each of those `named`
/// says the variable may name runs ([`sql_runs_named`]).
pub fn sql_runs<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
    synonyms: &ScriptSynonyms,
    named: impl FnOnce(Span) -> crate::facts::reasoning::ProceduresNamed,
) -> Vec<SqlRun<'a>> {
    use crate::ast::{AstExecTarget, AstRun};
    let exec = match stmt.run() {
        Some(AstRun::Exec(exec)) => exec,
        Some(
            AstRun::Text(_)
            | AstRun::Call(_)
            | AstRun::Prepare(_)
            | AstRun::Prepared(_)
            | AstRun::QueryRows(_)
            | AstRun::File(_),
        )
        | None => return sql_run(stmt, source, synonyms).into_iter().collect(),
    };
    match exec.target {
        AstExecTarget::Variable { span } => {
            let names = named(span).names.into_iter();
            names
                .flat_map(|name| sql_runs_named(exec, name, source, synonyms))
                .collect()
        }
        AstExecTarget::Text | AstExecTarget::Procedure { .. } => {
            mssql_exec_runs(exec, exec_called(exec, source, synonyms), source)
        }
    }
}

/// The SQL T-SQL's `EXEC` `exec` runs where it calls a procedure a value
/// names (`EXEC @p …`) and that value names `name`
/// ([`crate::ir::lower::routine_name`]): what the same call runs written
/// with that name ([`sql_run`]), through a synonym of `synonyms` in force
/// there. `None` for an `EXEC` of text or of a procedure named as written.
pub fn sql_run_named<'a>(
    exec: &'a crate::ast::AstMssqlExec,
    name: Vec<IdentKey>,
    source: &str,
    synonyms: &ScriptSynonyms,
) -> Option<SqlRun<'a>> {
    sql_runs_named(exec, name, source, synonyms)
        .into_iter()
        .find(runs_its_own_text)
}

/// [`sql_run_named`], each text and part ([`sql_runs`]).
pub fn sql_runs_named<'a>(
    exec: &'a crate::ast::AstMssqlExec,
    name: Vec<IdentKey>,
    source: &str,
    synonyms: &ScriptSynonyms,
) -> Vec<SqlRun<'a>> {
    match exec.target {
        crate::ast::AstExecTarget::Variable { .. } => {
            let called = synonyms.called(name, exec.span.start);
            mssql_exec_runs(exec, Some(called), source)
        }
        crate::ast::AstExecTarget::Text | crate::ast::AstExecTarget::Procedure { .. } => Vec::new(),
    }
}

/// The SQL T-SQL's `EXEC` `e` runs, where it calls the procedure named
/// `called` (`None` for `EXEC (…)`, which runs its own text): text it runs
/// itself, `sp_executesql`'s, or each argument another procedure T-SQL
/// defines runs ([`routine_runs`]).
fn mssql_exec_runs<'a>(
    e: &'a crate::ast::AstMssqlExec,
    called: Option<Vec<IdentKey>>,
    source: &str,
) -> Vec<SqlRun<'a>> {
    // Text not read has no typed argument: the SQL it runs is unknown.
    let args = e.args.as_deref().unwrap_or_default();
    let (surface, parameterization, place) = match called {
        // Text run `AT` a linked server or a data source runs there.
        None => (
            DynamicSqlSurfaceIr::MssqlExecDynamic,
            classify_exec_dynamic_parameterization(args),
            match e.at_linked_server_span.or(e.at_data_source_span) {
                Some(_) => RunPlace::Elsewhere,
                None => RunPlace::Session,
            },
        ),
        Some(called) if is_sp_executesql(&called) => (
            DynamicSqlSurfaceIr::MssqlSpExecutesql,
            classify_sp_executesql_parameterization(args),
            system_procedure_place(&called),
        ),
        Some(called) => {
            return routine_runs(
                &crate::dialect::MsSqlDialect,
                &called,
                args,
                source,
                e.node_id,
                e.span,
            )
        }
    };
    vec![SqlRun {
        source: RunSource::Text(TextRun {
            surface,
            text: match args.first() {
                Some(arg) => RunText::Expr(&arg.value),
                None => RunText::ArgumentNotRead,
            },
            parameterization,
            argument_span: e.args_span,
            place,
            server: e.at_linked_server_span.or(e.at_data_source_span),
        }),
        node_id: e.node_id,
        span: e.span,
    }]
}

/// The SQL a call of a routine `dialect` defines, named by the parts `name`
/// ([`crate::ir::lower::routine_name`]), with `args`, runs: each argument the
/// forms the call fits run as SQL text, or write into SQL they run, as the
/// dialect's table of its routines says. None for a routine it does not
/// define, or a call it runs no argument of.
fn routine_runs<'a>(
    dialect: &dyn crate::dialect::Dialect,
    name: &[IdentKey],
    args: &'a [crate::ast::AstCallArg],
    source: &str,
    node_id: NodeId,
    span: Span,
) -> Vec<SqlRun<'a>> {
    use crate::dialect::{ArgumentUse, WrittenArgument, WrittenValue};
    let text_at = |at: Span| source.get(at.start as usize..at.end as usize);
    let parts: Vec<&str> = name.iter().map(IdentKey::as_str).collect();
    let Some(routine) = dialect.system_routine(&parts) else {
        return Vec::new();
    };
    let texts: Vec<Option<String>> = args
        .iter()
        .map(|arg| {
            text_at(arg.value.span()).and_then(crate::ir::span_extract::string_literal_value)
        })
        .collect();
    let written: Vec<WrittenArgument<'_>> = args
        .iter()
        .zip(&texts)
        .map(|(arg, text)| WrittenArgument {
            name: arg.name.as_ref().and_then(|name| text_at(name.span)),
            value: WrittenValue::of(&arg.value),
            text: text.as_deref(),
        })
        .collect();
    let uses = routine.argument_uses(&written);
    let server = uses
        .iter()
        .position(|used| *used == Some(ArgumentUse::Server))
        .and_then(|at| args.get(at))
        .map(|arg| arg.value.span());
    let run = |(arg, reads): (&'a crate::ast::AstCallArg, Option<ArgumentUse>)| {
        let sql = &arg.value;
        let (surface, place, text) = match reads? {
            ArgumentUse::RunsSql => (
                DynamicSqlSurfaceIr::RoutineArgument,
                system_procedure_place(name),
                RunText::Expr(sql),
            ),
            ArgumentUse::WritesIntoSql => (
                DynamicSqlSurfaceIr::RoutineArgument,
                system_procedure_place(name),
                RunText::Part(sql),
            ),
            ArgumentUse::RunsSqlInJob => (
                DynamicSqlSurfaceIr::JobStep,
                RunPlace::Elsewhere,
                RunText::Expr(sql),
            ),
            ArgumentUse::RunsSqlInOwnSession => (
                DynamicSqlSurfaceIr::OwnSessionArgument,
                RunPlace::Elsewhere,
                RunText::Expr(sql),
            ),
            ArgumentUse::RunsSqlRemotely => (
                DynamicSqlSurfaceIr::DblinkExec,
                RunPlace::Elsewhere,
                RunText::Expr(sql),
            ),
            ArgumentUse::Value
            | ArgumentUse::Server
            | ArgumentUse::Name
            | ArgumentUse::Flag
            | ArgumentUse::Command
            | ArgumentUse::Credential
            | ArgumentUse::ConnectionString => return None,
        };
        Some(SqlRun {
            source: RunSource::Text(TextRun {
                surface,
                text,
                parameterization: DynamicSqlParameterizationIr::NotApplicable,
                argument_span: Some(sql.span()),
                place,
                server,
            }),
            node_id,
            span,
        })
    };
    args.iter().zip(uses).filter_map(run).collect()
}

/// Whether each value in the text `sql` builds is a name written quoted, a
/// number or the script's own text, and it holds one.
fn writes_names_quoted(sql: &AstExpr, source: &str) -> bool {
    let dialect = crate::ir::normalize::dialect_in_force();
    let held = |quoting: HoleQuoting| match quoting {
        HoleQuoting::IdentQuoter | HoleQuoting::Number | HoleQuoting::OwnText => true,
        HoleQuoting::Raw | HoleQuoting::LitQuoter | HoleQuoting::QuotesDoubled(_) => false,
    };
    let values: Vec<bool> = text_pieces(unparenthesized(sql), source, dialect.as_ref())
        .iter()
        .filter_map(|piece| match piece {
            TextPiece::Variable { quoting, .. } | TextPiece::Value { quoting, .. } => {
                Some(held(*quoting))
            }
            TextPiece::Rewritten { .. } | TextPiece::Choice { .. } | TextPiece::Break => {
                Some(false)
            }
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::QuotedName(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Character { .. } => None,
        })
        .collect();
    !values.is_empty() && values.iter().all(|held| *held)
}

/// The dynamic-SQL call of the statement `node_id` at `span` that runs
/// `run`, its argument classified by `classifier`; `parameters` are those
/// of the routine whose body makes it.
pub(crate) fn dynamic_sql_call(
    run: &TextRun<'_>,
    node_id: NodeId,
    span: Span,
    classifier: &dyn crate::facts::reasoning::DynamicSqlClassifier,
    source: &str,
    parameters: &[IdentKey],
) -> DynamicSqlCallIr {
    let (argument, splices, argument_parameter) = match run.given() {
        // No statement to judge the names in.
        Some(sql) if matches!(run.text, RunText::Part(_)) && writes_names_quoted(sql, source) => {
            (DynamicSqlArgIr::ConcatQuoted, Vec::new(), None)
        }
        Some(sql) => (
            classifier.classify_arg(sql, source),
            classifier.classify_arg_splices(sql, source),
            classifier.argument_parameter(sql, source, parameters),
        ),
        None => (DynamicSqlArgIr::Unknown, Vec::new(), None),
    };
    DynamicSqlCallIr {
        surface: run.surface,
        argument,
        splices,
        parameterization: run.parameterization,
        argument_parameter,
        node_id,
        source_span: span,
        argument_span: run.argument_span,
        server: run.server.map(|at| {
            let written = source.get(at.start as usize..at.end as usize).unwrap_or("");
            (written.trim().to_string(), at)
        }),
        provenance: Vec::new(),
    }
}

/// The dynamic-SQL call `run` is ([`dynamic_sql_call`]); `None` for a staged
/// file, which makes no call: its own facts say what it runs.
pub(crate) fn sql_run_call(
    run: &SqlRun<'_>,
    classifier: &dyn crate::facts::reasoning::DynamicSqlClassifier,
    source: &str,
    parameters: &[IdentKey],
) -> Option<DynamicSqlCallIr> {
    match &run.source {
        RunSource::Text(text) => Some(dynamic_sql_call(
            text,
            run.node_id,
            run.span,
            classifier,
            source,
            parameters,
        )),
        RunSource::StagedFile => None,
    }
}

/// Push the dynamic-SQL calls `stmt` makes onto `calls`, where it runs SQL
/// text ([`sql_runs`], with `synonyms`); `parameters` are those of the
/// routine whose body holds `stmt`.
pub(crate) fn push_sql_run(
    stmt: &crate::ast::AstStmt,
    calls: &mut Vec<DynamicSqlCallIr>,
    classifier: &dyn crate::facts::reasoning::DynamicSqlClassifier,
    source: &str,
    synonyms: &ScriptSynonyms,
    parameters: &[IdentKey],
) {
    let named = |variable| classifier.procedures_named(variable, source);
    let runs = sql_runs(stmt, source, synonyms, named);
    calls.extend(
        runs.iter()
            .filter_map(|run| sql_run_call(run, classifier, source, parameters)),
    );
}

/// Push the dynamic-SQL calls of the statements the values `stmt` assigns
/// hold ([`assigned_values`]) onto `calls` (Snowflake `DECLARE res
/// RESULTSET DEFAULT (EXECUTE IMMEDIATE :q)`).
pub(crate) fn push_sql_runs_held_in_values(
    stmt: &crate::ast::AstStmt,
    calls: &mut Vec<DynamicSqlCallIr>,
    classifier: &dyn crate::facts::reasoning::DynamicSqlClassifier,
    source: &str,
    synonyms: &ScriptSynonyms,
    parameters: &[IdentKey],
) {
    for inner in sql_runs_held_in_values(stmt, source) {
        push_sql_run(inner, calls, classifier, source, synonyms, parameters);
    }
}

/// The statements the values `stmt` assigns hold, however many times it
/// assigns each ([`assigned_values`]): each a dynamic-SQL call where it
/// runs SQL text.
pub fn sql_runs_held_in_values<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
) -> Vec<&'a crate::ast::AstStmt> {
    let mut sites = ExprSites::default();
    statement_sites(stmt, false, &mut sites);
    statement_writes(stmt, source)
        .named
        .into_iter()
        .flat_map(|(_, value)| value.exprs())
        .chain(sites.assignments.into_iter().map(|found| found.value))
        .flat_map(collect_inner_stmts_from_expr)
        .collect()
}

/// The parameter of `parameters` that `expr` is, written alone (`@sql`,
/// `:q`, `q`), as written; `None` for any other expression. A Snowflake
/// session variable `$q` is no parameter.
pub fn expr_parameter(expr: &AstExpr, source: &str, parameters: &[IdentKey]) -> Option<String> {
    if parameters.is_empty() {
        return None;
    }
    first_written_variable(
        expr,
        source,
        &mut |written| match parameter_at(written, parameters) {
            Some(parameter) => Some(parameter.as_str().to_string()),
            None => parameters
                .contains(&variable_key(written))
                .then(|| written.to_string()),
        },
    )
}

/// The parameter of `parameters`, those of a routine in order
/// ([`parameter_keys`]), that `written` names by its place (`$2`).
pub fn parameter_at<'p>(written: &str, parameters: &'p [IdentKey]) -> Option<&'p IdentKey> {
    let place: usize = written.trim().strip_prefix('$')?.parse().ok()?;
    let parameter = parameters.get(place.checked_sub(1)?)?;
    (!parameter.as_str().is_empty()).then_some(parameter)
}

/// What `found` gives of the first variable written in `expr` it gives
/// something of, the variable's name as written: `expr` itself, or one
/// written in it through parentheses, the operands of a concatenation, a
/// conversion, each value a choice may be and the arguments of the
/// functions it calls, whose text a value built so carries
/// (`TextExpr::text_node`). The one reading of where a value's text comes
/// from, whether a statement runs the value or a variable holds it first.
/// A Snowflake session variable `$q` is no variable of a routine's.
pub fn first_written_variable<T>(
    expr: &AstExpr,
    source: &str,
    found: &mut dyn FnMut(&str) -> Option<T>,
) -> Option<T> {
    // An expression nested deeper than the stack lets the analyzer walk is
    // not read.
    let _frame = crate::ir::lower::enter_nested()?;
    // Read with no dialect at hand: a function whose value is one of its
    // arguments under any dialect gives those.
    let catalog = crate::ir::FunctionCatalog::dialect_defined(crate::ir::CatalogDialect::Default);
    match chosen_node(expr.text_node(source), catalog) {
        TextNode::Variable {
            name: Some(name),
            session: false,
        } => found(source.get(name.start as usize..name.end as usize)?),
        TextNode::Grouped(inner) | TextNode::Converted(inner, _) => {
            first_written_variable(inner, source, found)
        }
        TextNode::Joined { operands, .. } => {
            operands.into_iter().find_map(|operand| match operand {
                Part::One(operand) => first_written_variable(operand, source, found),
                Part::String(_) | Part::Sum(_) => None,
            })
        }
        TextNode::Call { values, .. } => values
            .into_iter()
            .find_map(|value| first_written_variable(value, source, found)),
        TextNode::Choice(choices) => choices
            .into_iter()
            .find_map(|choice| first_written_variable(choice, source, found)),
        TextNode::String(_)
        | TextNode::Fixed(_)
        | TextNode::Variable { name: None, .. }
        | TextNode::Variable { session: true, .. }
        | TextNode::Typed(..)
        | TextNode::Other => None,
    }
}

/// The key of each of `params`, the parameters of a routine written in
/// `source`, in order, as a variable naming it is keyed ([`variable_key`]): of
/// its name, or, of one with none, of its place (`$2`) where a body reads its
/// parameters by theirs ([`crate::dialect::DollarNumber::Parameter`]); empty
/// where it does not.
pub fn parameter_keys(
    params: &[crate::ast::AstProcedureParam],
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<IdentKey> {
    use crate::dialect::DollarNumber;
    let by_place = match dialect.dollar_number() {
        DollarNumber::Parameter => true,
        DollarNumber::PositionalColumn | DollarNumber::Money => false,
    };
    let written = |span: Span| source.get(span.start as usize..span.end as usize);
    params
        .iter()
        .enumerate()
        .map(|(at, param)| match param.name_span.and_then(written) {
            Some(name) => variable_key(name),
            None if by_place => variable_key(&format!("${}", at + 1)),
            None => IdentKey::from_normalized(String::new()),
        })
        .collect()
}

/// `expr` with the parentheses around it removed.
#[doc(hidden)]
pub fn unparenthesized(mut expr: &AstExpr) -> &AstExpr {
    while let AstExpr::Parenthesized { expr: inner, .. } = expr {
        expr = inner;
    }
    expr
}

/// One node of an expression tree, as [`text_pieces`] reads the text it
/// builds. Both the parsed and the lowered form of an expression are read
/// through it ([`TextExpr`]).
enum TextNode<'a, E: ?Sized> {
    /// A string literal at the span.
    String(Span),
    /// A number, boolean or NULL literal at the span.
    Fixed(Span),
    /// An expression in parentheses.
    Grouped(&'a E),
    /// `||` or `+` (T-SQL's concatenation) joining text: the operands, in
    /// order. A run of operators that starts with operators joining no text
    /// (`a - b + c`) is that start's value, at `head`, then the operands
    /// joined to it.
    Joined {
        head: Option<Span>,
        operands: Vec<Part<'a, E>>,
    },
    /// A value whose type says how its text is written, at the span: a number
    /// (a `+` run that adds numbers, a product, a value converted to a number's
    /// type), or a name written quoted where it has to be (`x::regclass`).
    Typed(Span, HoleQuoting),
    /// A call of the function `name`, at `span`: its arguments in order,
    /// `None` for one not written by position; `values` the value of every
    /// argument, however written.
    Call {
        name: &'a str,
        args: Vec<Option<&'a E>>,
        values: Vec<&'a E>,
        span: Span,
    },
    /// A value that is one of these expressions: each result of a `CASE`,
    /// its `ELSE` too, or, read under a dialect ([`chosen_node`]), each
    /// argument a function whose value is one of its arguments may give.
    Choice(Vec<&'a E>),
    /// A value converted to another type (`CAST`, `::`, `COLLATE`): its
    /// text is the operand's but for what the conversion does to it.
    Converted(&'a E, Conversion),
    /// A variable, `name` the span naming it where the expression names
    /// one; `session` for a Snowflake session variable `$q`.
    Variable { name: Option<Span>, session: bool },
    /// Any other expression.
    Other,
}

/// An operand of joined text ([`TextNode::Joined`]).
enum Part<'a, E: ?Sized> {
    One(&'a E),
    /// The string literal at the span, one of several written one after another.
    String(Span),
    /// The sum written at the span.
    Sum(Span),
}

/// What the text an expression builds is read with ([`text_pieces_with`]).
#[derive(Clone, Copy)]
pub struct Reading<'r> {
    pub dialect: &'r dyn crate::dialect::Dialect,
    /// The string literals the variable named at the span may hold where it
    /// holds nothing else, `true` for a session variable: each may be the
    /// template of a `FORMAT` call given the variable. None for any other.
    pub templates: &'r dyn Fn(Span, bool) -> Vec<Span>,
    /// Of an expression whose value is one of several, what the conditions the
    /// one at the place given is chosen under say of it.
    pub chosen: &'r dyn Fn(&AstExpr, usize) -> ChosenValue,
    /// What converting a text to the type of the expression does to it.
    pub converts: &'r dyn Fn(&AstExpr) -> Conversion,
}

/// What the conditions one of several values is chosen under say of it
/// ([`Reading::chosen`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChosenValue {
    NotKnown,
    /// It is one of these string literals.
    Literals(Vec<Span>),
    /// It is never the one chosen: `CASE WHEN @p IS NULL THEN @a ELSE @b END`
    /// where `@p` is NULL.
    Never,
}

impl<'r> Reading<'r> {
    /// Read as `dialect` reads it, no variable's text known.
    pub fn of(dialect: &'r dyn crate::dialect::Dialect) -> Self {
        Self {
            dialect,
            templates: &|_, _| Vec::new(),
            chosen: &|_, _| ChosenValue::NotKnown,
            converts: &|_| Conversion::default(),
        }
    }
}

/// An expression tree [`text_pieces`] reads.
trait TextExpr {
    /// This node, its function names read from `source` where the tree
    /// does not hold them.
    fn text_node<'a>(&'a self, source: &'a str) -> TextNode<'a, Self>;

    /// This node where it is a literal or an expression in parentheses.
    fn leaf(&self) -> Option<TextNode<'_, Self>>;

    /// Where the expression is written.
    fn text_span(&self) -> Span;

    /// What the text of its value is computed from ([`ValueOf`]).
    fn value_of(&self, source: &str, reading: &Reading<'_>) -> Option<ValueOf>;
    /// Whether what the expression is, its operands apart, says it gives a plain
    /// value ([`ValueOf::Plain`]).
    fn gives_plain_text(&self, _source: &str, _reading: &Reading<'_>) -> bool {
        false
    }

    /// What is known of the value it chooses at `place` ([`Reading::chosen`]).
    fn chosen(&self, place: usize, reading: &Reading<'_>) -> ChosenValue;

    /// What converting a text to its type does ([`Reading::converts`]).
    fn converts(&self, reading: &Reading<'_>) -> Conversion;
}

impl TextExpr for AstExpr {
    fn text_span(&self) -> Span {
        self.span()
    }

    fn value_of(&self, source: &str, reading: &Reading<'_>) -> Option<ValueOf> {
        values::value_of(self, source, reading)
    }

    fn gives_plain_text(&self, source: &str, reading: &Reading<'_>) -> bool {
        values::gives_plain_text(self, source, reading.dialect)
    }

    fn chosen(&self, place: usize, reading: &Reading<'_>) -> ChosenValue {
        (reading.chosen)(self, place)
    }

    fn converts(&self, reading: &Reading<'_>) -> Conversion {
        (reading.converts)(self)
    }

    fn leaf(&self) -> Option<TextNode<'_, Self>> {
        if let AstExpr::Literal { literal, .. } = self {
            Some(literal_node(literal))
        } else if let AstExpr::Parenthesized { expr, .. } = self {
            Some(TextNode::Grouped(expr))
        } else {
            None
        }
    }

    fn text_node<'a>(&'a self, source: &'a str) -> TextNode<'a, Self> {
        match self {
            AstExpr::Literal { literal, .. } => literal_node(literal),
            AstExpr::Parenthesized { expr, .. } => TextNode::Grouped(expr),
            AstExpr::BinaryOp {
                left,
                operator,
                right,
                span,
                ..
            } => match Makes::of(*operator) {
                makes @ (Makes::Text | Makes::TextOrSum) => {
                    run_text_node(vec![left, right], [makes.joining()].into_iter(), *span)
                }
                Makes::Operand => TextNode::Converted(right, Conversion::default()),
                Makes::Plain => TextNode::Typed(*span, HoleQuoting::Number),
                Makes::Difference | Makes::Other => TextNode::Other,
            },
            // A run's value is what its last operator makes.
            AstExpr::OperatorChain {
                operators, span, ..
            } if operators
                .last()
                .is_some_and(|last| Makes::of(last.operator).is_plain()) =>
            {
                TextNode::Typed(*span, HoleQuoting::Number)
            }
            AstExpr::OperatorChain {
                operands,
                operators,
                span,
                ..
            } => run_text_node(
                operands.iter().map(AsRef::as_ref).collect(),
                operators
                    .iter()
                    .map(|operator| Makes::of(operator.operator).joining()),
                *span,
            ),
            AstExpr::FunctionCall {
                func_name, args, ..
            } => {
                let name = builtin_name(
                    source
                        .get(func_name.span.start as usize..func_name.span.end as usize)
                        .unwrap_or(""),
                );
                match converting_call(name, args, source) {
                    Some((value, None)) => TextNode::Converted(value, Conversion::default()),
                    Some((value, Some(written))) => converted(value, self.span(), written),
                    None => TextNode::Call {
                        name,
                        args: args.iter().map(|arg| positional_argument(arg)).collect(),
                        values: args.iter().filter_map(|arg| argument_value(arg)).collect(),
                        span: self.span(),
                    },
                }
            }
            // A truth value, a number, a date.
            AstExpr::LogicalChain { .. }
            | AstExpr::ExistsSubquery { .. }
            | AstExpr::InSubquery { .. }
            | AstExpr::QuantifiedSubquery { .. }
            | AstExpr::QuantifiedArray { .. }
            | AstExpr::MatchAgainst { .. }
            | AstExpr::FullTextPredicate { .. }
            | AstExpr::InList { .. }
            | AstExpr::InUnnest { .. }
            | AstExpr::Between { .. }
            | AstExpr::IsNull { .. }
            | AstExpr::IsPredicate { .. }
            | AstExpr::IsDistinctFrom { .. }
            | AstExpr::Like { .. }
            | AstExpr::SimilarTo { .. }
            | AstExpr::Extract { .. }
            | AstExpr::Position { .. }
            | AstExpr::NextValueFor { .. }
            | AstExpr::AtTimeZone { .. } => TextNode::Typed(self.span(), HoleQuoting::Number),
            AstExpr::Case {
                whens, else_expr, ..
            } => TextNode::Choice(
                whens
                    .iter()
                    .map(|when| &when.result)
                    .chain(else_expr.as_deref())
                    .collect(),
            ),
            AstExpr::Cast {
                expr, target_type, ..
            }
            | AstExpr::TryCast {
                expr, target_type, ..
            }
            | AstExpr::SafeCast {
                expr, target_type, ..
            }
            | AstExpr::TypeCast {
                expr, target_type, ..
            } => converted(expr, self.span(), type_written(target_type, source)),
            AstExpr::Collate { expr, .. } => TextNode::Converted(expr, Conversion::default()),
            // An element of an array, or a part of it.
            AstExpr::ArraySubscript { base, .. } | AstExpr::ArraySlice { base, .. } => {
                TextNode::Converted(base, Conversion::default())
            }
            AstExpr::Trim {
                source: trimmed,
                chars,
                ..
            } => TextNode::Call {
                name: "TRIM",
                args: std::iter::once(Some(&**trimmed))
                    .chain(chars.as_deref().map(Some))
                    .collect(),
                values: vec![trimmed],
                span: self.span(),
            },
            // `$1` names the first parameter of the routine it is in.
            AstExpr::Placeholder { span, .. } => TextNode::Variable {
                name: Some(*span),
                session: false,
            },
            // `:q` names `q`.
            AstExpr::ScriptingVarRef { name_span, .. } => TextNode::Variable {
                name: Some(*name_span),
                session: false,
            },
            // A Snowflake session variable `$q` names `q`.
            AstExpr::SessionVarRef { name_span, .. } => TextNode::Variable {
                name: Some(*name_span),
                session: true,
            },
            // A bare name (T-SQL's `@s` too); a qualified one is a column.
            AstExpr::Ident { column_ref, .. } if column_ref.qualifier.is_none() => {
                TextNode::Variable {
                    name: Some(column_ref.name.span),
                    session: false,
                }
            }
            // A query reading no table that selects one value yields it, of a
            // set operation one of those its queries select.
            AstExpr::ScalarSubquery { subquery, .. } => match selected_values(subquery) {
                Some(values) => TextNode::Choice(values),
                None => TextNode::Other,
            },
            AstExpr::Ident { .. }
            | AstExpr::SubqueryArg { .. }
            | AstExpr::Spread { .. }
            | AstExpr::Array { .. }
            | AstExpr::RowConstructor { .. }
            | AstExpr::JinjaPlaceholder { .. }
            | AstExpr::JinjaConditional { .. }
            | AstExpr::DbtRef { .. }
            | AstExpr::DbtSource { .. }
            | AstExpr::DbtVar { .. }
            | AstExpr::DbtConfig { .. }
            | AstExpr::DbtThis { .. }
            | AstExpr::PositionRef { .. }
            | AstExpr::GraphMatch { .. }
            | AstExpr::IdentifierName { .. }
            | AstExpr::Object { .. }
            | AstExpr::WindowFn { .. }
            | AstExpr::WindowExpr { .. }
            | AstExpr::TvfWithSchema { .. }
            | AstExpr::QualifiedStar { .. }
            | AstExpr::UnqualifiedStar { .. }
            | AstExpr::QualifiedStarFromExpr { .. }
            | AstExpr::Prior { .. }
            | AstExpr::ConnectByRoot { .. }
            | AstExpr::Substring { .. }
            | AstExpr::ObjectFieldColon { .. }
            | AstExpr::ObjectFieldBracket { .. }
            | AstExpr::ObjectFieldDot { .. }
            | AstExpr::MethodCall { .. }
            | AstExpr::StaticMethodCall { .. }
            | AstExpr::TypedStringLiteral { .. }
            | AstExpr::Error { .. } => TextNode::Other,
        }
    }
}

fn literal_node(literal: &crate::ast::AstLiteral) -> TextNode<'_, AstExpr> {
    match literal {
        // What a template writes in it is there before the script runs.
        crate::ast::AstLiteral::String { span }
        | crate::ast::AstLiteral::StringWithJinja { span } => TextNode::String(*span),
        crate::ast::AstLiteral::Adjacent { parts } => TextNode::Joined {
            head: None,
            operands: parts.iter().copied().map(Part::String).collect(),
        },
        // An interval is a value written as text, no string.
        crate::ast::AstLiteral::Number { .. }
        | crate::ast::AstLiteral::Money { .. }
        | crate::ast::AstLiteral::Boolean { .. }
        | crate::ast::AstLiteral::Null { .. }
        | crate::ast::AstLiteral::Interval { .. } => TextNode::Fixed(literal.span()),
    }
}

/// The values the one column of `query` is one of where it reads no table
/// (`SELECT 'x'`, `SELECT 'x' UNION SELECT @v`); `None` where it reads one,
/// or its lists do not write the column.
fn selected_values(query: &crate::ast::AstStmt) -> Option<Vec<&AstExpr>> {
    use crate::ast::{AstRowList, AstStmt};
    let AstStmt::Query(query) = query else {
        return None;
    };
    query
        .row_lists()
        .iter()
        .map(|list| {
            let reads_a_table = match list {
                AstRowList::Select(select) => !select.from.is_empty(),
                AstRowList::Values(_) | AstRowList::NotByPlace => false,
            };
            match list.values().filter(|_| !reads_a_table)?.as_slice() {
                [value] => Some(*value),
                [] | [_, _, ..] => None,
            }
        })
        .collect()
}

impl TextExpr for ScalarExpr {
    /// A lowered expression holds its function names: `source` is not read.
    fn text_node<'a>(&'a self, _source: &'a str) -> TextNode<'a, Self> {
        scalar_text_node(self)
    }

    fn leaf(&self) -> Option<TextNode<'_, Self>> {
        if let ScalarExpr::Lit { value, span } = self {
            Some(lit_node(value, *span))
        } else {
            None
        }
    }

    fn text_span(&self) -> Span {
        scalar_expr_span(self)
    }

    fn chosen(&self, _place: usize, _reading: &Reading<'_>) -> ChosenValue {
        ChosenValue::NotKnown
    }

    fn converts(&self, _reading: &Reading<'_>) -> Conversion {
        Conversion::default()
    }

    fn value_of(&self, _source: &str, _reading: &Reading<'_>) -> Option<ValueOf> {
        match self {
            ScalarExpr::Column { span, .. } => Some(ValueOf::Column {
                name: *span,
                cut: false,
                narrowed: false,
            }),
            // What a value is computed from is read of the expressions the
            // script writes; of a lowered one it is not known.
            ScalarExpr::OuterRef { .. }
            | ScalarExpr::Lit { .. }
            | ScalarExpr::BinOp { .. }
            | ScalarExpr::LogicalChain { .. }
            | ScalarExpr::OperatorChain { .. }
            | ScalarExpr::UnaryOp { .. }
            | ScalarExpr::FuncCall { .. }
            | ScalarExpr::Row { .. }
            | ScalarExpr::Case { .. }
            | ScalarExpr::Cast { .. }
            | ScalarExpr::InList { .. }
            | ScalarExpr::Between { .. }
            | ScalarExpr::Like { .. }
            | ScalarExpr::Exists { .. }
            | ScalarExpr::ScalarSubquery { .. }
            | ScalarExpr::QuantifiedCmp { .. }
            | ScalarExpr::RowCmp { .. }
            | ScalarExpr::WindowFn { .. }
            | ScalarExpr::FieldAccess { .. }
            | ScalarExpr::Lambda { .. }
            | ScalarExpr::PatternVarRef { .. }
            | ScalarExpr::Opaque { .. } => None,
        }
    }
}

fn lit_node(value: &super::scalar::Lit, span: Span) -> TextNode<'_, ScalarExpr> {
    use crate::ir::scalar::Lit;
    match value {
        Lit::Str(_) | Lit::Interval { .. } => TextNode::String(span),
        Lit::Integer(_) | Lit::Float(_) | Lit::Bool(_) | Lit::Null => TextNode::Fixed(span),
        Lit::Default
        | Lit::Bytes { .. }
        | Lit::Typed { .. }
        | Lit::Variant(_)
        | Lit::Variable { .. } => TextNode::Other,
    }
}

fn scalar_text_node(expr: &ScalarExpr) -> TextNode<'_, ScalarExpr> {
    match expr {
        ScalarExpr::Lit { value, span } => lit_node(value, *span),
        ScalarExpr::BinOp {
            op, left, right, ..
        } => match Makes::lowered(*op) {
            makes @ (Makes::Text | Makes::TextOrSum) => run_text_node(
                vec![left, right],
                [makes.joining()].into_iter(),
                scalar_expr_span(expr),
            ),
            Makes::Operand => TextNode::Converted(right, Conversion::default()),
            Makes::Plain => TextNode::Typed(scalar_expr_span(expr), HoleQuoting::Number),
            Makes::Difference | Makes::Other => TextNode::Other,
        },
        ScalarExpr::OperatorChain {
            operators, span, ..
        } if operators
            .last()
            .is_some_and(|last| Makes::lowered(*last).is_plain()) =>
        {
            TextNode::Typed(*span, HoleQuoting::Number)
        }
        ScalarExpr::OperatorChain {
            operands,
            operators,
            span,
        } => run_text_node(
            operands.iter().collect(),
            operators.iter().map(|op| Makes::lowered(*op).joining()),
            *span,
        ),
        ScalarExpr::FuncCall {
            func, args, span, ..
        } => match called_name(func) {
            Some(name) => TextNode::Call {
                name,
                args: args.iter().map(Some).collect(),
                values: args.iter().collect(),
                span: *span,
            },
            None => TextNode::Other,
        },
        ScalarExpr::Case {
            branches, else_, ..
        } => TextNode::Choice(
            branches
                .iter()
                .map(|(_, result)| result)
                .chain(else_.as_deref())
                .collect(),
        ),
        ScalarExpr::Cast {
            expr,
            target_type,
            span,
            ..
        } => {
            let written = format!("{}{}", target_type.repr, target_type.params);
            converted(expr, *span, &written)
        }
        // A column of a query is a value the statement reads.
        ScalarExpr::Column { .. } | ScalarExpr::OuterRef { .. } => TextNode::Variable {
            name: None,
            session: false,
        },
        // A truth value.
        ScalarExpr::LogicalChain { .. }
        | ScalarExpr::InList { .. }
        | ScalarExpr::Between { .. }
        | ScalarExpr::Like { .. }
        | ScalarExpr::Exists { .. }
        | ScalarExpr::QuantifiedCmp { .. }
        | ScalarExpr::RowCmp { .. } => TextNode::Typed(scalar_expr_span(expr), HoleQuoting::Number),
        ScalarExpr::Row { .. }
        | ScalarExpr::UnaryOp { .. }
        | ScalarExpr::ScalarSubquery { .. }
        | ScalarExpr::WindowFn { .. }
        | ScalarExpr::FieldAccess { .. }
        | ScalarExpr::Lambda { .. }
        | ScalarExpr::PatternVarRef { .. }
        | ScalarExpr::Opaque { .. } => TextNode::Other,
    }
}

/// The length a character type must have for a value quoted as a name
/// ([`HoleQuoting::IdentQuoter`]) to be kept whole in it: T-SQL's `QUOTENAME`
/// gives an `nvarchar(258)`, a name of 128 characters each written twice
/// between two brackets.
const QUOTED_NAME_LENGTH: u32 = 258;

/// `expr` converted at `span` to the type `written`, as the dialect in force
/// reads it: a number where it is a number's type, a quoted name where it is
/// a name's, else its text, or only the start of it where the type is too
/// short for a quoted name.
fn converted<'a, E: TextExpr + ?Sized>(expr: &'a E, span: Span, written: &str) -> TextNode<'a, E> {
    let dialect = crate::ir::normalize::dialect_in_force();
    if is_numeric_type(written, dialect.as_ref()) {
        return TextNode::Typed(span, HoleQuoting::Number);
    }
    // A name the script writes is known as written.
    if is_quoted_name_type(written, dialect.as_ref()) && written_as(expr) != WrittenAs::String {
        return TextNode::Typed(span, HoleQuoting::IdentQuoter);
    }
    let conversion = Conversion {
        cuts: cuts_text(written, dialect.as_ref()),
        narrows: is_code_page_type(written, dialect.as_ref()),
    };
    TextNode::Converted(expr, conversion)
}

/// Whether the character type `written` is too short for a quoted name.
fn cuts_text(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    let length = written
        .split_once('(')
        .map(|(_, rest)| rest.trim_end().trim_end_matches(')').trim());
    match length {
        // `nvarchar(max)` holds any text.
        Some(length) => length
            .parse::<u32>()
            .is_ok_and(|length| length < QUOTED_NAME_LENGTH),
        None => dialect.conversion_cuts_text_of_no_length(),
    }
}

/// Whether the character type `written`, a variable's, is shorter than a name
/// may be, so that a quoted one assigned to it may lose its closing quote.
pub fn cuts_a_quoted_name(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    const NAME_LENGTH: u32 = 128;
    let (name, length) = match written.trim().split_once('(') {
        Some((name, rest)) => (name, Some(rest.trim_end().trim_end_matches(')').trim())),
        None => (written.trim(), None),
    };
    let name = crate::routines::plain_type(name, dialect);
    let characters = ["char", "nchar", "varchar", "nvarchar"]
        .iter()
        .any(|one| name.trim().eq_ignore_ascii_case(one));
    let short = match length {
        Some(length) => length
            .parse::<u32>()
            .is_ok_and(|length| length < NAME_LENGTH),
        // One character.
        None => true,
    };
    dialect.assignment_cuts_text() && characters && short
}

/// Whether every value of the type `written` is a number, a date, a time, an
/// id or another whose text holds no quote
/// ([`crate::dialect::Dialect::plain_types`]).
pub fn is_plain_type(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    let named = type_named(written);
    let name = crate::routines::plain_type(named, dialect);
    is_numeric_type(named, dialect)
        || array_element(named).is_some_and(|element| is_numeric_type(element, dialect))
        || crate::ir::catalog::is_temporal_data_type(named)
        || names_type(named, dialect.plain_types(), dialect)
        || ["uniqueidentifier", "uuid", "boolean", "bool"]
            .iter()
            .any(|id| name.eq_ignore_ascii_case(id))
}

/// The type of the elements of the array type `written` with brackets after
/// it: `int` of `int[]` and of `int[3][3]`.
fn array_element(written: &str) -> Option<&str> {
    let mut element = written.trim_end();
    while let Some(open) = element.strip_suffix(']').map(|bounds| {
        bounds.trim_end_matches(|c: char| c.is_ascii_digit() || c.is_ascii_whitespace())
    }) {
        element = open.strip_suffix('[')?.trim_end();
    }
    (element.len() < written.trim_end().len() && !element.is_empty()).then_some(element)
}

/// Whether the text of every value of the type `written` is the name of an
/// object, quoted where it has to be
/// ([`crate::dialect::Dialect::quoted_name_types`]).
pub fn is_quoted_name_type(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    let name = crate::routines::plain_type(written.trim(), dialect);
    dialect
        .quoted_name_types()
        .iter()
        .any(|one| name.trim().eq_ignore_ascii_case(one))
}

/// Whether `written`, a type as a conversion or a declaration writes it (T-SQL's
/// `AS` before it), is a number's ([`crate::dialect::Dialect::numeric_types`]).
pub fn is_numeric_type(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    let written = written.trim();
    let named = match written.split_once(char::is_whitespace) {
        Some((word, named)) if word.eq_ignore_ascii_case("as") => named.trim_start(),
        Some(_) | None => written,
    };
    let mut depth = 0usize;
    let outside: String = crate::routines::plain_type(named, dialect)
        .chars()
        .filter(|c| {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    return false;
                }
                _ => {}
            }
            depth == 0
        })
        .collect();
    let folded = outside.to_ascii_lowercase();
    let words: Vec<&str> = folded.split_whitespace().collect();
    dialect.numeric_types().contains(&words.join(" ").as_str())
}

/// The type `data_type` as `source` writes it.
fn type_written<'a>(data_type: &crate::ast::AstDataType, source: &'a str) -> &'a str {
    let at = data_type.span();
    source.get(at.start as usize..at.end as usize).unwrap_or("")
}

/// The value the call of `name` gives where it is one of `args` converted,
/// with the type written for it: T-SQL's `CONVERT(type, value)`. No type
/// where the call only takes blanks off its ends (`RTRIM(value)`): what is
/// written quoted holds none there.
fn converting_call<'a>(
    name: &str,
    args: &'a [Box<crate::ast::AstFunctionArg>],
    source: &'a str,
) -> Option<(&'a AstExpr, Option<&'a str>)> {
    use crate::ast::AstFunctionArg;
    let named = |names: &[&str]| names.iter().any(|known| name.eq_ignore_ascii_case(known));
    match args {
        [only] if named(&["RTRIM", "LTRIM", "TRIM"]) => {
            positional_argument(only).map(|value| (value, None))
        }
        [first, value, rest @ ..] if named(&["CONVERT", "TRY_CONVERT"]) => {
            let AstFunctionArg::DataType { data_type, .. } = first.as_ref() else {
                return None;
            };
            // The text of a binary value is its digits: what it is converted
            // from says which ([`ValueOf::Digits`]).
            if !is_numeric_type(
                type_written(data_type, source),
                crate::ir::normalize::dialect_in_force().as_ref(),
            ) && writes_digits(rest, source)
            {
                return None;
            }
            positional_argument(value).map(|value| (value, Some(type_written(data_type, source))))
        }
        [..] => None,
    }
}

/// Whether `style`, what a `CONVERT` writes after its value, writes a binary
/// value's digits ([`crate::dialect::Dialect::binary_digit_styles`]).
fn writes_digits(style: &[Box<crate::ast::AstFunctionArg>], source: &str) -> bool {
    let [style] = style else {
        return false;
    };
    let dialect = crate::ir::normalize::dialect_in_force();
    positional_argument(style).is_some_and(|style| {
        let at = unparenthesized(style).span();
        source
            .get(at.start as usize..at.end as usize)
            .is_some_and(|style| dialect.binary_digit_styles().contains(&style.trim()))
    })
}

/// Whether every value of the type `written` is binary
/// ([`crate::dialect::Dialect::binary_types`]).
pub fn is_binary_type(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    names_type(written, dialect.binary_types(), dialect)
}

/// Whether the type `written` holds the characters of one code page alone
/// ([`crate::dialect::Dialect::code_page_types`]).
pub fn is_code_page_type(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    names_type(written, dialect.code_page_types(), dialect)
}

/// Whether the type `written` holds any character as it is
/// ([`crate::dialect::Dialect::unicode_types`]).
pub fn is_unicode_type(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    names_type(written, dialect.unicode_types(), dialect)
}

/// The type of `written`, as a conversion or a declaration writes it: without
/// the `AS` T-SQL may write before it.
pub fn type_named(written: &str) -> &str {
    let written = written.trim();
    match written.split_once(char::is_whitespace) {
        Some((word, named)) if word.eq_ignore_ascii_case("as") => named.trim_start(),
        Some(_) | None => written,
    }
}

/// Whether `written`, a type as a conversion or a declaration writes it (a
/// length after it), is one of `types`, by any name the dialect gives it.
fn names_type(written: &str, types: &[&str], dialect: &dyn crate::dialect::Dialect) -> bool {
    if types.is_empty() {
        return false;
    }
    let name = crate::routines::plain_type(type_named(written), dialect);
    let name = name.split('(').next().unwrap_or("");
    let words: Vec<String> = name
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    let name = words.join(" ");
    let own = dialect.type_name(&name);
    types.iter().any(|one| *one == name || Some(*one) == own)
}

/// What an operator makes of its sides.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Makes {
    /// Text joined (`||`).
    Text,
    /// `+`: text joined (T-SQL's concatenation), or a sum.
    TextOrSum,
    /// The value of its one side (the prefix `+`, MySQL's `BINARY`), or of
    /// its right one (`:=`).
    Operand,
    /// A number, a truth value or bits: no text of a side's.
    Plain,
    /// `-`: a number, a date or an interval, or a JSON value without a key
    /// ([`crate::dialect::Dialect::minus_gives_a_plain_value`]).
    Difference,
    /// A value that may hold text of a side's: a JSON value's field, or one
    /// without a key (`#-`); that of an operator known by its name alone.
    Other,
}

impl Makes {
    fn of(operator: BinaryOperator) -> Self {
        use BinaryOperator as O;
        match operator {
            O::Concat => Makes::Text,
            O::Plus => Makes::TextOrSum,
            O::Positive | O::BinaryCast | O::Assign => Makes::Operand,
            O::Multiply
            | O::Divide
            | O::Modulo
            | O::IntegerDivide
            | O::Exponent
            | O::SquareRoot
            | O::AbsoluteValue
            | O::Distance
            | O::LeftShift
            | O::RightShift
            | O::BitwiseXor
            | O::BitwiseXorPg
            | O::BitwiseAnd
            | O::BitwiseOr
            | O::BitwiseNot
            | O::Equal
            | O::NotEqual
            | O::LessThan
            | O::LessThanOrEqual
            | O::GreaterThan
            | O::GreaterThanOrEqual
            | O::NullSafeEqual
            | O::And
            | O::Or
            | O::Not
            | O::LogicalAnd
            | O::LogicalOr
            | O::Xor
            | O::Like
            | O::ILike
            | O::RLike
            | O::SoundsLike
            | O::MemberOf
            | O::StartsWith
            | O::Overlaps
            | O::QueryMatch
            | O::RegexMatch
            | O::RegexMatchI
            | O::RegexNotMatch
            | O::RegexNotMatchI
            | O::ArrayContains
            | O::ArrayContainedBy
            | O::ArrayOverlap
            | O::JsonContains
            | O::JsonExists
            | O::JsonExistsAny
            | O::JsonExistsAll => Makes::Plain,
            O::Minus => Makes::Difference,
            O::JsonField
            | O::JsonFieldText
            | O::JsonPath
            | O::JsonPathText
            | O::JsonDeletePath
            | O::Other(_)
            | O::OtherPrefix(_) => Makes::Other,
        }
    }

    /// [`Self::of`] an operator of a lowered expression.
    fn lowered(operator: super::scalar::BinOpKind) -> Self {
        use super::scalar::BinOpKind as O;
        match operator {
            O::Concat => Makes::Text,
            O::Add => Makes::TextOrSum,
            O::Mul
            | O::Div
            | O::Mod
            | O::IntDiv
            | O::Exponent
            | O::Distance
            | O::Shl
            | O::Shr
            | O::BitXor
            | O::BitXorPg
            | O::BitAnd
            | O::BitOr
            | O::Cmp(_)
            | O::IsDistinctFrom
            | O::IsNotDistinctFrom
            | O::And
            | O::Or
            | O::Xor
            | O::LogicalOr
            | O::SoundsLike
            | O::MemberOf
            | O::StartsWith
            | O::Overlaps
            | O::QueryMatch
            | O::RegexMatch
            | O::RegexMatchI
            | O::RegexNotMatch
            | O::RegexNotMatchI
            | O::ArrayContains
            | O::ArrayContainedBy
            | O::ArrayOverlap
            | O::JsonContains
            | O::JsonExists
            | O::JsonExistsAny
            | O::JsonExistsAll
            | O::AtTimeZone => Makes::Plain,
            O::Sub => Makes::Difference,
            O::JsonField
            | O::JsonFieldText
            | O::JsonPath
            | O::JsonPathText
            | O::JsonDeletePath
            | O::Other(_) => Makes::Other,
        }
    }

    /// What it is in a run of operators ([`run_text_node`]).
    fn joining(self) -> Joining {
        match self {
            Makes::Text => Joining::Text,
            Makes::TextOrSum => Joining::Added,
            Makes::Operand | Makes::Plain | Makes::Difference | Makes::Other => Joining::Other,
        }
    }

    /// Whether it is what `-` makes.
    fn is_a_difference(self) -> bool {
        match self {
            Makes::Difference => true,
            Makes::Plain | Makes::Text | Makes::TextOrSum | Makes::Operand | Makes::Other => false,
        }
    }

    /// Whether it is plain whatever the dialect.
    fn is_plain(self) -> bool {
        match self {
            Makes::Plain => true,
            Makes::Text | Makes::TextOrSum | Makes::Operand | Makes::Difference | Makes::Other => {
                false
            }
        }
    }
}

/// How an operator of a run joins its two sides.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Joining {
    /// `||`: text.
    Text,
    /// `+`: text (T-SQL's concatenation), or a sum.
    Added,
    /// A `+` that is a sum.
    Sum,
    /// Any other: a value that is no text.
    Other,
}

/// What an operand is written as, parentheses around it aside.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WrittenAs {
    String,
    /// A number, a boolean or `NULL`.
    Fixed,
    Other,
}

fn written_as<E: TextExpr + ?Sized>(mut expr: &E) -> WrittenAs {
    loop {
        match expr.leaf() {
            Some(TextNode::Grouped(inner)) => expr = inner,
            Some(TextNode::String(_)) => return WrittenAs::String,
            Some(TextNode::Fixed(_)) => return WrittenAs::Fixed,
            Some(
                TextNode::Joined { .. }
                | TextNode::Typed(..)
                | TextNode::Call { .. }
                | TextNode::Choice(_)
                | TextNode::Converted(..)
                | TextNode::Variable { .. }
                | TextNode::Other,
            )
            | None => return WrittenAs::Other,
        }
    }
}

/// What each operator of a run makes of its sides. A stretch of `+` that adds
/// a number and no string is a sum; any other joins text.
fn joined_in_run<E: TextExpr + ?Sized>(
    operands: &[&E],
    operators: impl Iterator<Item = Joining>,
) -> Vec<Joining> {
    let mut operators: Vec<Joining> = operators.collect();
    let mut at = 0;
    for stretch in operators.chunk_by_mut(|one, next| one == next) {
        let end = at + stretch.len();
        if stretch.first() == Some(&Joining::Added) {
            let added = operands.get(at..=end).unwrap_or_default();
            let adds = |what: WrittenAs| added.iter().any(|e| written_as(*e) == what);
            stretch.fill(match adds(WrittenAs::Fixed) && !adds(WrittenAs::String) {
                true => Joining::Sum,
                false => Joining::Text,
            });
        }
        at = end;
    }
    operators
}

/// The text node of a run of operators: `operands`, `operators` what each
/// makes of its sides, the run written at `span`. The run is joined text
/// where its last operator joins: the operands after the last operator that
/// does not, joined to the value of the run up to it. A sum is one operand.
fn run_text_node<'a, E: TextExpr + ?Sized>(
    operands: Vec<&'a E>,
    operators: impl Iterator<Item = Joining>,
    span: Span,
) -> TextNode<'a, E> {
    let joined = joined_in_run(&operands, operators);
    let mut head = None;
    let mut parts: Vec<Part<'a, E>> = Vec::with_capacity(operands.len());
    let mut operands = operands.into_iter();
    parts.extend(operands.next().map(Part::One));
    for (joining, operand) in joined.into_iter().zip(operands) {
        match (joining, parts.pop()) {
            (Joining::Sum, Some(first)) => {
                let first = match first {
                    Part::One(first) => first.text_span(),
                    Part::String(at) | Part::Sum(at) => at,
                };
                parts.push(Part::Sum(Span {
                    start: first.start,
                    end: operand.text_span().end,
                }));
            }
            (Joining::Text | Joining::Added, last) => {
                parts.extend(last);
                parts.push(Part::One(operand));
            }
            // The value of the run up to `operand`.
            (Joining::Sum, None) | (Joining::Other, _) => {
                parts.clear();
                head = Some(Span {
                    start: span.start,
                    end: operand.text_span().end,
                });
            }
        }
    }
    match (head, parts.as_slice()) {
        (Some(_), []) => TextNode::Other,
        (None, [Part::Sum(sum)]) => TextNode::Typed(*sum, HoleQuoting::Number),
        (_, _) => TextNode::Joined {
            head,
            operands: parts,
        },
    }
}

/// How an expression builds text out of operands ([`concatenation_operands`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConcatenationKind {
    /// `||`, or `+` (T-SQL's concatenation).
    Operator,
    /// `CONCAT(…)`.
    Concat,
    /// `CONCAT_WS(separator, …)`.
    ConcatWs,
    /// `FORMAT(template, …)` where the dialect's `FORMAT` builds SQL.
    Format,
    /// `REPLACE(template, pattern, replacement)`.
    Replace,
    /// A value its type writes ([`TextNode::Typed`]).
    Typed,
}

/// One operand of a concatenation, in the order its text is written.
enum Operand<'a, E: ?Sized> {
    /// An expression whose value is written here as `quoting` writes it;
    /// `at` is where it is written: the quoting call, or the expression.
    Expr {
        expr: &'a E,
        quoting: HoleQuoting,
        at: Option<Span>,
    },
    /// The text of a `FORMAT` template literal between two placeholders:
    /// `within` is that part of the literal's source, `text` its value.
    TemplateText {
        literal: Span,
        within: Span,
        text: Option<String>,
    },
    /// A call that rewrites the text of its operands (`REPLACE`), at `span`,
    /// its value written as `quoting` says.
    Rewritten {
        span: Span,
        quoting: HoleQuoting,
        operands: Vec<Operand<'a, E>>,
        /// The text it replaces, where it is written, and what it writes for
        /// it: the operands are then the text rewritten, a break, and that.
        fill: Option<(String, &'a E)>,
    },
    /// The value of the start of a run of operators that joins no text,
    /// written at the span.
    Value(Span),
    /// The value written at the span, as its type writes it.
    Typed(Span, HoleQuoting),
    /// The string literal at the span.
    Literal(Span),
    /// The text written at the span, which is one of several.
    Alternatives {
        at: Span,
        texts: Vec<Vec<Operand<'a, E>>>,
    },
    /// Text not written here: the operands on its two sides do not join.
    Break,
}

/// The call `name` names, as [`concatenation_operands`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextCall {
    Concatenation(ConcatenationKind),
    /// One of `dialect`'s literal quoters (`quote_literal`,
    /// `quote_nullable`, MySQL's `QUOTE`).
    LiteralQuoter,
    /// One of `dialect`'s identifier quoters (`quote_ident`, `QUOTENAME`).
    IdentifierQuoter,
    Other,
}

fn text_call(name: &str, dialect: &dyn crate::dialect::Dialect) -> TextCall {
    let named = |quoters: &[&str]| quoters.iter().any(|q| name.eq_ignore_ascii_case(q));
    if name.eq_ignore_ascii_case("CONCAT") {
        TextCall::Concatenation(ConcatenationKind::Concat)
    } else if name.eq_ignore_ascii_case("CONCAT_WS") {
        TextCall::Concatenation(ConcatenationKind::ConcatWs)
    } else if name.eq_ignore_ascii_case("FORMAT") && dialect.format_function_builds_sql() {
        TextCall::Concatenation(ConcatenationKind::Format)
    } else if name.eq_ignore_ascii_case("REPLACE") {
        TextCall::Concatenation(ConcatenationKind::Replace)
    } else if named(dialect.dynamic_sql_literal_quoting_functions()) {
        TextCall::LiteralQuoter
    } else if named(dialect.dynamic_sql_identifier_quoting_functions()) {
        TextCall::IdentifierQuoter
    } else {
        TextCall::Other
    }
}

/// How the expression `node` is builds text out of operands, when it does
/// ([`concatenation_operands`]), its operands not read.
fn concatenation_kind<E: ?Sized>(
    node: TextNode<'_, E>,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<ConcatenationKind> {
    match node {
        TextNode::Joined { .. } => Some(ConcatenationKind::Operator),
        TextNode::Typed(..) => Some(ConcatenationKind::Typed),
        TextNode::Call { name, args, .. } => match text_call(name, dialect) {
            TextCall::Concatenation(kind) => match kind {
                ConcatenationKind::Concat => Some(kind),
                // They are read from their first argument.
                ConcatenationKind::ConcatWs
                | ConcatenationKind::Format
                | ConcatenationKind::Replace => args.first().map(|_| kind),
                // No call's.
                ConcatenationKind::Operator | ConcatenationKind::Typed => None,
            },
            TextCall::LiteralQuoter | TextCall::IdentifierQuoter | TextCall::Other => None,
        },
        TextNode::String(_)
        | TextNode::Fixed(_)
        | TextNode::Grouped(_)
        | TextNode::Choice(_)
        | TextNode::Converted(..)
        | TextNode::Variable { .. }
        | TextNode::Other => None,
    }
}

/// The operands of `expr` when it builds text out of others, in the order
/// their text is written: the two sides of `||` or `+` (T-SQL's
/// concatenation); the positional arguments of `CONCAT(…)`; those of
/// `CONCAT_WS(…)` after the first, the separator written between each two;
/// the text of a `FORMAT` template literal with each placeholder's argument
/// in its place (each argument apart where the template is no literal);
/// the template and the replacement of `REPLACE(…)`, apart, the call's
/// value written in its place; and the value of a sum. `None` for any other
/// expression.
fn concatenation_operands<'a, E: TextExpr + ?Sized>(
    expr: &'a E,
    source: &'a str,
    reading: &Reading<'_>,
) -> Option<Vec<Operand<'a, E>>> {
    let (name, args, span) = match expr.text_node(source) {
        TextNode::Joined { head, operands } => {
            return Some(
                head.map(Operand::Value)
                    .into_iter()
                    .chain(operands.into_iter().map(|part| match part {
                        Part::One(e) => operand(e, source, reading.dialect),
                        Part::String(literal) => Operand::Literal(literal),
                        Part::Sum(sum) => Operand::Typed(sum, HoleQuoting::Number),
                    }))
                    .collect(),
            );
        }
        TextNode::Typed(at, quoting) => return Some(vec![Operand::Typed(at, quoting)]),
        TextNode::Call {
            name, args, span, ..
        } => (name, args, span),
        TextNode::String(_)
        | TextNode::Fixed(_)
        | TextNode::Grouped(_)
        | TextNode::Choice(_)
        | TextNode::Converted(..)
        | TextNode::Variable { .. }
        | TextNode::Other => return None,
    };
    let TextCall::Concatenation(kind) = text_call(name, reading.dialect) else {
        return None;
    };
    // An argument not written by position writes text not read here.
    let written = |arg: Option<&'a E>| match arg {
        Some(value) => operand(value, source, reading.dialect),
        None => Operand::Break,
    };
    let operands = match kind {
        ConcatenationKind::Operator | ConcatenationKind::Typed | ConcatenationKind::Concat => {
            args.into_iter().map(written).collect()
        }
        ConcatenationKind::ConcatWs => {
            let (separator, values) = args.split_first()?;
            let mut operands = Vec::with_capacity(values.len() * 2);
            for (k, value) in values.iter().enumerate() {
                if k > 0 {
                    operands.push(written(*separator));
                }
                operands.push(written(*value));
            }
            operands
        }
        ConcatenationKind::Format => format_operands(&args, source, reading)?,
        ConcatenationKind::Replace => {
            let mut operands = vec![written(*args.first()?)];
            // Where in the template the replacement lands is not read: it
            // is written as a quoted value, which may be inside a string.
            // With none written, what it removes is not read either.
            match args.get(2).copied() {
                Some(Some(replacement)) => operands.extend([
                    Operand::Break,
                    Operand::Expr {
                        expr: replacement,
                        quoting: HoleQuoting::LitQuoter,
                        at: None,
                    },
                ]),
                Some(None) | None => operands.push(Operand::Break),
            }
            let quoting = match doubles_quotes(&args, source, reading.dialect) {
                Some(strings) => HoleQuoting::QuotesDoubled(strings),
                None => HoleQuoting::Raw,
            };
            let fill = match args.as_slice() {
                [Some(_), Some(found), Some(replacement)] => {
                    written_text(*found, source, reading.dialect).map(|found| (found, *replacement))
                }
                [..] => None,
            };
            vec![Operand::Rewritten {
                span,
                quoting,
                operands,
                fill,
            }]
        }
    };
    Some(operands)
}

/// The operands a `FORMAT` call with the arguments `args` builds text out
/// of: the text of its template literal, each placeholder's argument
/// written in its place; each argument apart where the template is no
/// literal, nor a variable that holds only literals. `None` without a
/// template.
fn format_operands<'a, E: TextExpr + ?Sized>(
    args: &[Option<&'a E>],
    source: &'a str,
    reading: &Reading<'_>,
) -> Option<Vec<Operand<'a, E>>> {
    let (template, values) = args.split_first()?;
    let literals = template.map_or(Vec::new(), |t| template_literals(t, source, reading));
    let mut texts = literals
        .iter()
        .map(|literal| filled_template(*literal, values, source, reading.dialect));
    Some(match (literals.as_slice(), template) {
        ([_], _) => texts.next()?,
        ([_, ..], Some(template)) => vec![Operand::Alternatives {
            at: template.text_span(),
            texts: texts.collect(),
        }],
        ([], _) | (_, None) => std::iter::once(*template)
            .chain(values.iter().copied())
            .flat_map(|value| {
                let written = match value {
                    Some(value) => operand(value, source, reading.dialect),
                    None => Operand::Break,
                };
                [written, Operand::Break]
            })
            .collect(),
    })
}

/// The string literals the `FORMAT` template `expr` may be: itself, or those
/// of the variable it is ([`Reading::templates`]).
fn template_literals<E: TextExpr + ?Sized>(
    expr: &E,
    source: &str,
    reading: &Reading<'_>,
) -> Vec<Span> {
    if let Some(literal) = string_literal_span(expr, source) {
        return vec![literal];
    }
    if let TextNode::Variable {
        name: Some(name),
        session,
    } = unparenthesized_text(expr, source).text_node(source)
    {
        return (reading.templates)(name, session);
    }
    Vec::new()
}

/// The text of the `FORMAT` template at `literal`, each placeholder's value
/// of `values` written in its place.
fn filled_template<'a, E: TextExpr + ?Sized>(
    literal: Span,
    values: &[Option<&'a E>],
    source: &'a str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<Operand<'a, E>> {
    // The template decoded once: each part of its text is cut from it.
    let decoded = source
        .get(literal.start as usize..literal.end as usize)
        .and_then(|raw| {
            crate::ir::span_extract::decode_string_literal_text_with_map_in(raw, dialect)
        });
    let text = |within: Span| {
        decoded.as_ref().map(|(decoded, map)| {
            let (from, to) = decoded_range(decoded, map, literal.start, within);
            decoded[from..to].replace("%%", "%")
        })
    };
    // A number the script writes is known as written.
    let as_written = |quoting: HoleQuoting, value: &E| {
        quoting.is_raw() || quoting == HoleQuoting::Number && written_as(value) == WrittenAs::Fixed
    };
    format_template(literal, source, dialect)
        .into_iter()
        .map(|piece| match piece {
            TemplatePiece::Text(within) => Operand::TemplateText {
                literal,
                within,
                text: text(within),
            },
            TemplatePiece::Value { argument, quoting } => {
                match values.get(argument).copied().flatten() {
                    Some(value) if as_written(quoting, value) => operand(value, source, dialect),
                    Some(value) => Operand::Expr {
                        expr: value,
                        quoting,
                        at: None,
                    },
                    None => Operand::Break,
                }
            }
            TemplatePiece::Unread => Operand::Break,
        })
        .collect()
}

/// The range of `decoded`, the value of the literal at `literal_start`
/// (`map` the offset in the literal of the source of each decoded byte),
/// whose source is `within`, each end at a character's start.
pub(crate) fn decoded_range(
    decoded: &str,
    map: &[u32],
    literal_start: u32,
    within: Span,
) -> (usize, usize) {
    // The first byte at a character's start whose source is at `source` or
    // after (`map` rises with the decoded text).
    let at = |source: u32| {
        let mut k = map.partition_point(|&m| literal_start + m < source);
        while k < decoded.len() && !decoded.is_char_boundary(k) {
            k += 1;
        }
        k.min(decoded.len())
    };
    let from = at(within.start);
    (from, at(within.end).max(from))
}

/// A string literal's text placed in text built from pieces: where it starts
/// there, and the source offset each of its bytes came from, with one more
/// for the offset just past it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiteralPlace {
    pub at: usize,
    pub sources: Vec<u32>,
}

impl LiteralPlace {
    /// The source span this literal writes its part of the built text's
    /// `start..end` in; `None` where it writes none of it.
    #[doc(hidden)]
    pub fn written(&self, start: usize, end: usize) -> Option<Span> {
        let len = self.sources.len().checked_sub(1)?;
        let from = start.max(self.at);
        let to = end.min(self.at + len);
        (from < to).then(|| Span {
            start: self.sources[from - self.at],
            end: self.sources[to - self.at],
        })
    }
}

/// Where the string literals of text built from pieces are placed in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiteralPlaces {
    /// Those of the pieces themselves, in text order, none overlapping.
    pub own: Vec<LiteralPlace>,
    /// Those of text spliced in from elsewhere (a variable's), in any order.
    pub spliced: Vec<LiteralPlace>,
}

impl LiteralPlaces {
    /// The places of text that is one literal's alone: the literal at
    /// `literal`, `map` the offset in it of the source of each byte of its
    /// text, and of its end.
    pub fn literal(literal: Span, map: &[u32]) -> Self {
        Self {
            own: vec![LiteralPlace {
                at: 0,
                sources: map.iter().map(|at| literal.start + at).collect(),
            }],
            spliced: Vec::new(),
        }
    }

    /// Place what `from` places in the bytes `range` of a text, which are
    /// written at the offset `at` of this one.
    pub fn place_part(&mut self, from: &Self, range: std::ops::Range<usize>, at: usize) {
        let part = |place: &LiteralPlace| {
            let length = place.sources.len().checked_sub(1)?;
            let start = range.start.max(place.at);
            let end = range.end.min(place.at + length);
            (start < end).then(|| LiteralPlace {
                at: at + (start - range.start),
                sources: place.sources[start - place.at..=end - place.at].to_vec(),
            })
        };
        self.own.extend(from.own.iter().filter_map(part));
        self.spliced.extend(from.spliced.iter().filter_map(part));
    }

    /// Append the bytes `range` of `decoded`, the value of the literal at
    /// `literal` (`map` the offset in the literal of the source of each
    /// decoded byte, and of its end), to `into`, placed as one of its own.
    pub fn push_literal(
        &mut self,
        into: &mut String,
        literal: Span,
        decoded: &str,
        map: &[u32],
        range: std::ops::Range<usize>,
    ) {
        self.own.push(LiteralPlace {
            at: into.len(),
            sources: map[range.start..=range.end]
                .iter()
                .map(|at| literal.start + at)
                .collect(),
        });
        into.push_str(&decoded[range]);
    }

    /// Push onto `into` the source span each placed literal writes its part
    /// of `span`, a span of the built text, in: the pieces' own first, in
    /// order, then those spliced in.
    pub fn map_back(&self, span: Span, into: &mut Vec<Span>) {
        let (start, end) = (span.start as usize, span.end as usize);
        // The own places the span falls in, from the first that ends after
        // its start.
        let first = self
            .own
            .partition_point(|place| place.at + place.sources.len().saturating_sub(1) <= start);
        into.extend(
            self.own[first..]
                .iter()
                .take_while(|place| place.at < end)
                .chain(&self.spliced)
                .filter_map(|place| place.written(start, end)),
        );
    }

    /// The source offset of the byte at `offset` of the built text, where
    /// one of the pieces' own literals holds it.
    pub fn source_offset(&self, offset: usize) -> Option<u32> {
        self.own.iter().find_map(|place| {
            let within = offset.checked_sub(place.at)?;
            // The last entry is the end of the content, no byte of it.
            (within + 1 < place.sources.len()).then(|| place.sources[within])
        })
    }
}

/// `expr` as an operand of a concatenation: the argument of a call that
/// quotes it is that argument, written as the call quotes it
/// ([`quoted_argument`]); any other expression is itself, written raw.
fn operand<'a, E: TextExpr + ?Sized>(
    expr: &'a E,
    source: &'a str,
    dialect: &dyn crate::dialect::Dialect,
) -> Operand<'a, E> {
    let call = unparenthesized_text(expr, source);
    match quoted_argument(call, source, dialect) {
        Some((argument, quoting, at)) => Operand::Expr {
            expr: argument,
            quoting,
            at: Some(at),
        },
        None => Operand::Expr {
            expr,
            quoting: HoleQuoting::Raw,
            at: None,
        },
    }
}

/// `expr` with the parentheses around it removed.
fn unparenthesized_text<'a, E: TextExpr + ?Sized>(mut expr: &'a E, source: &'a str) -> &'a E {
    while let TextNode::Grouped(inner) = expr.text_node(source) {
        expr = inner;
    }
    expr
}

/// The argument `expr` quotes when it is a call of one of the dialect's
/// quoters, with how it is written and where the call is: as a quoted
/// literal by a literal quoter, or by the identifier quoter given `'` as
/// the quote character (T-SQL's `QUOTENAME(x, '''')`); as a quoted
/// identifier by any other call of an identifier quoter.
fn quoted_argument<'a, E: TextExpr + ?Sized>(
    expr: &'a E,
    source: &'a str,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<(&'a E, HoleQuoting, Span)> {
    let TextNode::Call {
        name, args, span, ..
    } = expr.text_node(source)
    else {
        return None;
    };
    let quote = args
        .get(1)
        .copied()
        .flatten()
        .and_then(|quote| string_literal_span(quote, source))
        .and_then(|quote| source.get(quote.start as usize..quote.end as usize));
    let quoting = call_quoting(name, quote, dialect)?;
    Some((args.first().copied().flatten()?, quoting, span))
}

/// How a call of `name` writes its first argument, where it is one of the
/// dialect's quoters; `quote` is the literal it is given as the quote
/// character, where it is.
pub fn call_quoting(
    name: &str,
    quote: Option<&str>,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<HoleQuoting> {
    match text_call(name, dialect) {
        TextCall::LiteralQuoter => Some(HoleQuoting::LitQuoter),
        TextCall::IdentifierQuoter => {
            let quote = quote.and_then(crate::ir::span_extract::string_literal_value);
            match quote.as_deref() {
                Some("'") => Some(HoleQuoting::LitQuoter),
                Some("[" | "]" | "\"" | "") | None => Some(HoleQuoting::IdentQuoter),
                // `(…)`, `{…}`, `<…>`: no name.
                Some(_) => None,
            }
        }
        TextCall::Concatenation(_) | TextCall::Other => None,
    }
}

/// What a call of `name` gives where arguments are NULL, as the catalog of
/// `dialect` says; a quoter of names gives NULL for NULL.
pub fn call_null_behavior(
    name: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> crate::ir::catalog::NullBehavior {
    use crate::ir::catalog::NullBehavior;
    match text_call(name, dialect) {
        TextCall::IdentifierQuoter => return NullBehavior::Strict,
        // Each says its own: `quote_literal` gives NULL, `quote_nullable` the
        // word.
        TextCall::LiteralQuoter | TextCall::Concatenation(_) | TextCall::Other => {}
    }
    let catalog = dialect_catalog(dialect);
    call_name(name)
        .and_then(|name| catalog.lookup(name.as_str()))
        .and_then(|id| catalog.signature(id))
        .map_or(NullBehavior::Unknown, |signature| signature.null_behavior)
}

/// Whether the call `name` joins its arguments' texts and writes nothing
/// between them.
pub fn joins_its_arguments(name: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    text_call(name, dialect) == TextCall::Concatenation(ConcatenationKind::Concat)
}

/// Whether a conversion to `written` keeps a quoted name whole: a type of text
/// long enough for one.
pub fn keeps_a_quoted_name(written: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    let name = crate::routines::plain_type(written.trim(), dialect);
    let name = name.split('(').next().unwrap_or_default().trim();
    ["character varying", "nvarchar", "string", "text", "varchar"]
        .iter()
        .any(|one| name.eq_ignore_ascii_case(one))
        && !cuts_text(written, dialect)
}

/// Whether the call `name` fills the template it is given first with the
/// others as the dialect's `FORMAT` does.
pub fn fills_a_template(name: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
    text_call(name, dialect) == TextCall::Concatenation(ConcatenationKind::Format)
}

/// What a `FORMAT` template writes, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplatePart<'a> {
    /// Its own text, as the literal writes it.
    Text(&'a str),
    /// The argument at this place, 0 the first after the template, written as
    /// `quoting` says.
    Value {
        argument: usize,
        quoting: HoleQuoting,
    },
    /// An argument not known.
    Unread,
}

/// The parts of the `FORMAT` template the literal `written` is, its own quotes
/// left out; `None` for a literal of another form than `'…'`.
pub fn template_parts<'a>(
    written: &'a str,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<Vec<TemplatePart<'a>>> {
    let text = written.strip_prefix('\'')?.strip_suffix('\'')?;
    let whole = Span {
        start: 0,
        end: text.len() as u32,
    };
    let part = |piece| match piece {
        TemplatePiece::Text(at) => text
            .get(at.start as usize..at.end as usize)
            .map(TemplatePart::Text),
        TemplatePiece::Value { argument, quoting } => {
            Some(TemplatePart::Value { argument, quoting })
        }
        TemplatePiece::Unread => Some(TemplatePart::Unread),
    };
    let pieces = format_template(whole, text, dialect);
    pieces.into_iter().map(part).collect()
}

/// The span of the string literal `expr` is, parentheses around it removed.
fn string_literal_span<E: TextExpr + ?Sized>(expr: &E, source: &str) -> Option<Span> {
    match unparenthesized_text(expr, source).text_node(source) {
        TextNode::String(span) => Some(span),
        TextNode::Fixed(_)
        | TextNode::Grouped(_)
        | TextNode::Choice(_)
        | TextNode::Converted(..)
        | TextNode::Joined { .. }
        | TextNode::Typed(..)
        | TextNode::Call { .. }
        | TextNode::Variable { .. }
        | TextNode::Other => None,
    }
}

/// A part of a `FORMAT` template ([`format_template`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TemplatePiece {
    /// Text of the template, whose source is the span.
    Text(Span),
    /// A placeholder: the argument written in its place (0 for the first
    /// after the template), written raw (`%s`), as a quoted identifier
    /// (`%I`), as a quoted literal (`%L`) or as a number (`%d`).
    Value {
        argument: usize,
        quoting: HoleQuoting,
    },
    /// A placeholder whose argument is not known (a `*` width).
    Unread,
}

/// The `FORMAT` template literal at `literal`, in order: its text, and its
/// placeholders `%[n$][-][width]<conversion>`, each taking the argument it
/// names by position or the one after the last taken, written as `dialect`
/// writes the conversion's; `%%` is text.
fn format_template(
    literal: Span,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<TemplatePiece> {
    let Some(raw) = source.get(literal.start as usize..literal.end as usize) else {
        return Vec::new();
    };
    let bytes = raw.as_bytes();
    let mut pieces = Vec::new();
    let mut from = 0usize;
    let mut next_argument = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        if bytes.get(i + 1) == Some(&b'%') {
            i += 2;
            continue;
        }
        let mut end = i + 1;
        // Position, flags, width and precision (`%2$-10.3t`, `%+d`, `%#x`).
        while end < bytes.len()
            && (matches!(
                bytes[end],
                b'0'..=b'9' | b'$' | b'-' | b'*' | b'.' | b'+' | b'#'
            ) || dialect.format_flags().contains(&bytes[end]))
        {
            end += 1;
        }
        let quoting = match bytes.get(end) {
            Some(c) if c.is_ascii_alphabetic() => match dialect.format_writes(*c) {
                FormatWrites::Text => HoleQuoting::Raw,
                FormatWrites::QuotedName => HoleQuoting::IdentQuoter,
                FormatWrites::QuotedLiteral => HoleQuoting::LitQuoter,
                FormatWrites::Number => HoleQuoting::Number,
            },
            Some(_) | None => {
                i += 1;
                continue;
            }
        };
        pieces.push(TemplatePiece::Text(Span {
            start: literal.start + from as u32,
            end: literal.start + i as u32,
        }));
        let spec = &raw[i + 1..end];
        let position = spec
            .split_once('$')
            .and_then(|(n, _)| n.parse::<usize>().ok())
            .filter(|&n| n > 0);
        pieces.push(if spec.contains('*') {
            TemplatePiece::Unread
        } else {
            let argument = position.map_or(next_argument, |n| n - 1);
            next_argument = argument + 1;
            TemplatePiece::Value { argument, quoting }
        });
        i = end + 1;
        from = i;
    }
    pieces.push(TemplatePiece::Text(Span {
        start: literal.start + from as u32,
        end: literal.end,
    }));
    pieces
}

/// A string literal a statement runs as SQL: the whole text it runs, or
/// the literal text of a run of operands of a concatenation that builds
/// that text, each joined to the one before.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ExecutedLiteral {
    Whole(Span),
    Run(Vec<RunPart>),
}

/// A literal operand of a run ([`ExecutedLiteral::Run`]): the literal at
/// `literal`, its text whole, or the part of it whose source is `within`;
/// or, `quoted`, the literal as written, its quotes included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct RunPart {
    #[doc(hidden)]
    pub literal: Span,
    #[doc(hidden)]
    pub within: Option<Span>,
    #[doc(hidden)]
    pub quoting: HoleQuoting,
    #[doc(hidden)]
    pub marks: QuoteMarks,
}

/// The start of a [`hole_marker`].
pub const HOLE_MARKER_PREFIX: &str = "__lxg_hole_";

/// The word written for the `index`th value of built SQL text whose text is
/// not known, so the text stays parseable and the value's place can be
/// found: one identifier, findable inside a string literal's text too.
pub fn hole_marker(index: usize) -> String {
    format!("{HOLE_MARKER_PREFIX}{index}__")
}

/// What a call that rewrites a text writes in it ([`TextPiece::Rewritten`]):
/// `REPLACE('SELECT 1 FROM {t}', '{t}', QUOTENAME(@t))`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TextFill {
    /// How many of its pieces, from the first, are the text it rewrites.
    pub template: usize,
    /// The text it replaces, each time that text holds it.
    pub found: String,
    /// The pieces of the text it writes for it.
    pub written: Vec<TextPiece>,
}

/// A piece of the text an expression builds ([`text_pieces`]), in the
/// order its text is written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TextPiece {
    /// The text of the string literal at the span.
    Literal(Span),
    /// The string literal at the span written as a quoted literal, its
    /// quotes included: `quote_literal('x')`, `FORMAT`'s `%L` of a literal.
    QuotedLiteral(Span),
    /// The text of the string literal at the span written as a quoted
    /// identifier: `QUOTENAME('x')`, `quote_ident('x')`, `FORMAT`'s `%I` of a
    /// literal ([`quoted_name`]).
    QuotedName(Span),
    /// The part `within` of the `FORMAT` template literal at `literal`:
    /// `text` is the text it writes (`%%` writes `%`), where the literal
    /// decodes. Of a call that repeats a text (`REPLICATE('A', 10)`), both
    /// spans are the call's.
    TemplateText {
        literal: Span,
        within: Span,
        text: Option<String>,
    },
    /// The number, boolean or NULL literal at the span, written as the
    /// source writes it.
    Verbatim(Span),
    /// The character the call at `at` gives, whose code is written
    /// (`NCHAR(10)`, `CHR(39)`).
    Character { at: Span, character: char },
    /// The value of a variable written here: `name` is the span naming it
    /// (`q` of `:q` and of `$q`, `@s`), `at` the expression written here
    /// (the variable, or the call that quotes it), `quoting` how its value
    /// is written.
    Variable {
        name: Span,
        at: Span,
        quoting: HoleQuoting,
        /// A Snowflake session variable `$q`, which `SET q = …` sets.
        session: bool,
        /// Whether only the start of its value may be written: a conversion
        /// to a short type cuts it.
        cut: bool,
        narrowed: Narrowed,
    },
    /// A value written here whose text is not known: the expression at
    /// `at` (or the call that quotes it), written as `quoting` writes it;
    /// `of` is what the text is computed from, where the expression says so.
    Value {
        at: Span,
        quoting: HoleQuoting,
        of: Option<Box<ValueOf>>,
    },
    /// The value of the call at `at` that rewrites the text of `pieces`
    /// (`REPLACE`), written here as `quoting` says: its text is not known,
    /// and `pieces` are its template and its replacement, apart.
    Rewritten {
        at: Span,
        quoting: HoleQuoting,
        pieces: Vec<TextPiece>,
        /// How it fills the text it rewrites, where the text it replaces is
        /// written.
        fill: Option<Box<TextFill>>,
        /// Whether what it writes is converted so ([`Conversion::narrows`]).
        narrowed: bool,
    },
    /// The value at `at` that is one of several texts, each of `choices`
    /// (a `CASE`'s results, `COALESCE`'s arguments), written here.
    Choice {
        at: Span,
        choices: Vec<Vec<TextPiece>>,
    },
    /// Text not written here: the pieces on its two sides do not join.
    Break,
}

impl TextPiece {
    /// Whether it is a value whose text is not known.
    pub fn is_value(&self) -> bool {
        match self {
            TextPiece::Value { .. } => true,
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::QuotedName(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Character { .. }
            | TextPiece::Variable { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => false,
        }
    }
}

/// The pieces of the text `expr` builds, in the order written: the literal
/// it is (parentheses removed), the variable or other value it is, or the
/// operands of the concatenation it is, at any nesting, read as `dialect`
/// reads its calls (which `FORMAT` builds SQL, which calls quote).
pub fn text_pieces(
    expr: &AstExpr,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<TextPiece> {
    text_pieces_with(expr, source, &Reading::of(dialect))
}

/// [`text_pieces`] read as `reading` says.
pub fn text_pieces_with(expr: &AstExpr, source: &str, reading: &Reading<'_>) -> Vec<TextPiece> {
    pieces_of(expr, source, reading)
}

/// [`text_pieces`] of a lowered expression; `source` is the text it was
/// lowered from, which its spans index.
pub fn scalar_text_pieces(
    expr: &ScalarExpr,
    source: &str,
    reading: &Reading<'_>,
) -> Vec<TextPiece> {
    pieces_of(expr, source, reading)
}

/// The pieces of the text a `FORMAT` call with the arguments `args` builds
/// where the dialect's `FORMAT` builds SQL ([`text_pieces`]); none where
/// it has no template or does not build SQL.
pub fn format_text_pieces(
    args: &[Box<crate::ast::AstFunctionArg>],
    source: &str,
    reading: &Reading<'_>,
) -> Vec<TextPiece> {
    let args: Vec<Option<&AstExpr>> = args.iter().map(|arg| positional_argument(arg)).collect();
    format_pieces(&args, source, reading)
}

/// [`format_text_pieces`] of a lowered call's arguments; `source` is the
/// text they were lowered from.
pub fn scalar_format_text_pieces(
    args: &[ScalarExpr],
    source: &str,
    reading: &Reading<'_>,
) -> Vec<TextPiece> {
    let args: Vec<Option<&ScalarExpr>> = args.iter().map(Some).collect();
    format_pieces(&args, source, reading)
}

fn format_pieces<E: TextExpr + ?Sized>(
    args: &[Option<&E>],
    source: &str,
    reading: &Reading<'_>,
) -> Vec<TextPiece> {
    if !reading.dialect.format_function_builds_sql() {
        return Vec::new();
    }
    format_operands(args, source, reading)
        .map(|operands| read_pieces(operands, source, reading, Around::default()))
        .unwrap_or_default()
}

/// The expression an argument is written as by position.
pub fn positional_argument(arg: &crate::ast::AstFunctionArg) -> Option<&AstExpr> {
    match arg {
        crate::ast::AstFunctionArg::Positional(e) => Some(e.as_ref()),
        crate::ast::AstFunctionArg::Named { .. }
        | crate::ast::AstFunctionArg::Lambda { .. }
        | crate::ast::AstFunctionArg::AliasedArg { .. }
        | crate::ast::AstFunctionArg::BulkArg { .. }
        | crate::ast::AstFunctionArg::Unparsed { .. }
        | crate::ast::AstFunctionArg::Table { .. }
        | crate::ast::AstFunctionArg::DataType { .. }
        | crate::ast::AstFunctionArg::NonValue { .. }
        | crate::ast::AstFunctionArg::Stage { .. }
        | crate::ast::AstFunctionArg::Introduced { .. } => None,
    }
}

/// The value an argument writes, however written; `None` for one that
/// writes no value (a type, a table, text no reader parsed).
fn argument_value(arg: &crate::ast::AstFunctionArg) -> Option<&AstExpr> {
    use crate::ast::{AstFunctionArg as A, AstIntroducedValue};
    match arg {
        A::Positional(value)
        | A::Named { value, .. }
        | A::AliasedArg { value, .. }
        | A::Lambda { body: value, .. }
        | A::BulkArg { value, .. }
        | A::Introduced {
            value: AstIntroducedValue::Expr(value),
            ..
        } => Some(value),
        A::Unparsed { .. }
        | A::Table { .. }
        | A::DataType { .. }
        | A::NonValue { .. }
        | A::Stage { .. }
        | A::Introduced {
            value: AstIntroducedValue::DataType { .. } | AstIntroducedValue::Name(_),
            ..
        } => None,
    }
}

fn pieces_of<E: TextExpr + ?Sized>(
    expr: &E,
    source: &str,
    reading: &Reading<'_>,
) -> Vec<TextPiece> {
    read_pieces(
        vec![operand(expr, source, reading.dialect)],
        source,
        reading,
        Around::default(),
    )
}

/// What a conversion to another type does to the text of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Conversion {
    /// It may keep only the start: the type is short.
    pub cuts: bool,
    /// It may write a character as another
    /// ([`crate::dialect::Dialect::code_page_types`]).
    pub narrows: bool,
}

/// Where a value is converted to a type that may write a character of it as
/// another ([`Conversion::narrows`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Narrowed {
    #[default]
    Nowhere,
    /// Before it is written quoted: what is quoted has no such character left.
    Before,
    /// As it is written here, the quotes a quoter writes around it with it.
    Written,
}

impl Narrowed {
    /// Whether it is, before or as it is written.
    fn anywhere(self) -> bool {
        match self {
            Narrowed::Before | Narrowed::Written => true,
            Narrowed::Nowhere => false,
        }
    }

    /// Whether it is as it is written, any quotes around it with it.
    fn as_written(self) -> bool {
        match self {
            Narrowed::Written => true,
            Narrowed::Before | Narrowed::Nowhere => false,
        }
    }
}

/// How many `'…'` strings, one inside the other, hold the text of the `REPLACE`
/// of `args`: each `'` of it is written twice for each of them, under a dialect
/// where that holds a text in a string
/// ([`crate::dialect::Dialect::quote_doubling_escapes_strings`]). `None` where
/// it holds in none.
fn doubles_quotes<E: TextExpr + ?Sized>(
    args: &[Option<&E>],
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<u8> {
    let [Some(_), Some(found), Some(replacement)] = args else {
        return None;
    };
    if !dialect.quote_doubling_escapes_strings()
        || written_text(*found, source, dialect).as_deref() != Some("'")
    {
        return None;
    }
    let written = written_text(*replacement, source, dialect)?;
    if written.is_empty() || !written.bytes().all(|byte| byte == b'\'') {
        return None;
    }
    u8::try_from(written.len().trailing_zeros())
        .ok()
        .filter(|strings| *strings > 0)
}

/// The text `expr` writes where it is a string, a character written by its
/// code, one of those repeated, or a concatenation of those.
fn written_text<E: TextExpr + ?Sized>(
    expr: &E,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<String> {
    let one = |expr: &E| {
        let expr = unparenthesized_text(expr, source);
        if let TextNode::String(at) = expr.text_node(source) {
            let written = source.get(at.start as usize..at.end as usize)?;
            return Some(
                crate::ir::span_extract::decode_string_literal_text_with_map_in(written, dialect)?
                    .0,
            );
        }
        known_character(expr, source).map(String::from).or_else(|| {
            // An expression nested deeper than the stack lets the analyzer walk
            // is not read.
            let _frame = crate::ir::lower::enter_nested()?;
            match repeated_text(expr, expr.text_span(), source, dialect)? {
                TextPiece::TemplateText { text, .. } => text,
                TextPiece::Literal(_)
                | TextPiece::QuotedLiteral(_)
                | TextPiece::QuotedName(_)
                | TextPiece::Verbatim(_)
                | TextPiece::Character { .. }
                | TextPiece::Variable { .. }
                | TextPiece::Value { .. }
                | TextPiece::Rewritten { .. }
                | TextPiece::Choice { .. }
                | TextPiece::Break => None,
            }
        })
    };
    if let TextNode::Joined {
        head: None,
        operands,
    } = unparenthesized_text(expr, source).text_node(source)
    {
        return operands
            .into_iter()
            .map(|operand| match operand {
                Part::One(operand) => one(operand),
                Part::String(_) | Part::Sum(_) => None,
            })
            .collect();
    }
    one(expr)
}

/// The character `expr` gives where it is a call for the one of a code
/// written as a number: `CHAR(13)`, `NCHAR(10)`, `CHR(39)`. A code past ASCII
/// gives another character under another code page, and is not read.
fn known_character<E: TextExpr + ?Sized>(expr: &E, source: &str) -> Option<char> {
    let TextNode::Call { name, args, .. } = expr.text_node(source) else {
        return None;
    };
    let gives_one = ["CHAR", "NCHAR", "CHR"]
        .iter()
        .any(|function| name.eq_ignore_ascii_case(function));
    let [Some(code)] = args.as_slice() else {
        return None;
    };
    let TextNode::Fixed(code) = unparenthesized_text(*code, source).text_node(source) else {
        return None;
    };
    let code = source.get(code.start as usize..code.end as usize)?;
    let code: u8 = code.trim().parse().ok()?;
    (gives_one && code.is_ascii() && code != 0).then_some(char::from(code))
}

/// The longest text a call repeats that is written out.
const REPEATED_TEXT_CAP: usize = 8 * 1024;

/// The text `expr`, at `at`, gives where it is a call that repeats a text the
/// script writes: `REPLICATE('A', 10)`, `REPEAT(' ', 4)`, `SPACE(4)`. Where
/// the number of times is not written, or gives more than is kept, the text
/// once or not at all, if that reads as any number of them does.
fn repeated_text<E: TextExpr + ?Sized>(
    expr: &E,
    at: Span,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<TextPiece> {
    let TextNode::Call { name, args, .. } = expr.text_node(source) else {
        return None;
    };
    let is = |names: &[&str]| names.iter().any(|one| name.eq_ignore_ascii_case(one));
    let (text, times) = match args.as_slice() {
        [Some(text), Some(times)] if is(&["REPLICATE", "REPEAT"]) => {
            (written_text(*text, source, dialect)?, *times)
        }
        [Some(times)] if is(&["SPACE"]) => (" ".to_string(), *times),
        [..] => return None,
    };
    let written_times = match unparenthesized_text(times, source).text_node(source) {
        TextNode::Fixed(times) => source
            .get(times.start as usize..times.end as usize)
            .and_then(|times| times.trim().parse::<usize>().ok()),
        TextNode::String(_)
        | TextNode::Grouped(_)
        | TextNode::Joined { .. }
        | TextNode::Typed(..)
        | TextNode::Call { .. }
        | TextNode::Choice(_)
        | TextNode::Converted(..)
        | TextNode::Variable { .. }
        | TextNode::Other => None,
    };
    let given = |text: String| TextPiece::TemplateText {
        literal: at,
        within: at,
        text: Some(text),
    };
    match written_times {
        Some(times) if text.len().saturating_mul(times) <= REPEATED_TEXT_CAP => {
            Some(given(text.repeat(times)))
        }
        Some(_) | None => text
            .chars()
            .all(|c| c.is_alphanumeric() || c.is_whitespace() || c == '_')
            .then(|| TextPiece::Choice {
                at,
                choices: vec![vec![given(text)], vec![given(String::new())]],
            }),
    }
}

/// What the conversions around a text do to it.
#[derive(Debug, Clone, Copy, Default)]
struct Around {
    /// Those of what is written here ([`Conversion`]).
    written: Conversion,
    /// Whether one inside the quoter that writes it narrows it.
    before: bool,
}

impl Around {
    /// These, with `conversion` inside them, of a value that is written `quoted`
    /// after it or not.
    fn with(self, conversion: Conversion, quoted: bool) -> Self {
        Self {
            written: Conversion {
                cuts: self.written.cuts || conversion.cuts && !quoted,
                narrows: self.written.narrows || conversion.narrows && !quoted,
            },
            before: self.before || conversion.narrows && quoted,
        }
    }

    fn narrowed(self) -> Narrowed {
        match (self.before, self.written.narrows) {
            (true, _) => Narrowed::Before,
            (false, true) => Narrowed::Written,
            (false, false) => Narrowed::Nowhere,
        }
    }
}

/// The pieces of the text `operands` write, in order, as the conversions
/// `around` it leave it.
fn read_pieces<E: TextExpr + ?Sized>(
    operands: Vec<Operand<'_, E>>,
    source: &str,
    reading: &Reading<'_>,
    around: Around,
) -> Vec<TextPiece> {
    enum Work<'a, E: ?Sized> {
        /// An operand, and the conversions around its text.
        Read(Operand<'a, E>, Around),
        /// The pieces read since the matching `Rewritten` began are its own,
        /// and whether what it writes is narrowed.
        EndRewritten(Span, HoleQuoting, Option<(String, &'a E)>, bool),
    }
    // The pieces of each `Rewritten` being read, innermost last.
    let mut out: Vec<Vec<TextPiece>> = vec![Vec::new()];
    let mut pending: Vec<Work<'_, E>> = operands
        .into_iter()
        .rev()
        .map(|operand| Work::Read(operand, around))
        .collect();
    while let Some(work) = pending.pop() {
        let (next, around) = match work {
            Work::Read(next, around) => (next, around),
            Work::EndRewritten(at, quoting, fill, narrowed) => {
                let pieces = out.pop().unwrap_or_default();
                // A call nested deeper than the stack lets the analyzer walk
                // is read as one value.
                let fill = fill.and_then(|(found, replacement)| {
                    let _frame = crate::ir::lower::enter_nested()?;
                    let written = vec![operand(replacement, source, reading.dialect)];
                    Some(Box::new(TextFill {
                        // A break and the text written, as one value, follow.
                        template: pieces.len().checked_sub(2)?,
                        found,
                        written: read_pieces(written, source, reading, Around::default()),
                    }))
                });
                if let Some(outer) = out.last_mut() {
                    outer.push(TextPiece::Rewritten {
                        at,
                        quoting,
                        pieces,
                        fill,
                        narrowed,
                    });
                }
                continue;
            }
        };
        let cut = around.written.cuts;
        let piece = match next {
            Operand::TemplateText {
                literal,
                within,
                text,
            } => TextPiece::TemplateText {
                literal,
                within,
                text,
            },
            Operand::Break => TextPiece::Break,
            Operand::Value(at) => TextPiece::Value {
                at,
                quoting: HoleQuoting::Raw,
                of: None,
            },
            Operand::Typed(at, quoting) => TextPiece::Value {
                at,
                quoting,
                of: None,
            },
            Operand::Literal(at) => TextPiece::Literal(at),
            // A template nested deeper than the stack lets the analyzer walk is
            // read as one value.
            Operand::Alternatives { at, texts } => match crate::ir::lower::enter_nested() {
                Some(_frame) => TextPiece::Choice {
                    at,
                    choices: texts
                        .into_iter()
                        .map(|text| read_pieces(text, source, reading, around))
                        .collect(),
                },
                None => TextPiece::Value {
                    at,
                    quoting: HoleQuoting::Raw,
                    of: None,
                },
            },
            Operand::Rewritten {
                span,
                quoting,
                operands,
                fill,
            } => {
                out.push(Vec::new());
                let (quoting, fill) = if cut {
                    (HoleQuoting::Raw, None)
                } else {
                    (quoting, fill)
                };
                pending.push(Work::EndRewritten(
                    span,
                    quoting,
                    fill,
                    around.written.narrows,
                ));
                // What is rewritten is narrowed once it is.
                let inside = Around {
                    written: Conversion {
                        narrows: false,
                        ..around.written
                    },
                    ..around
                };
                pending.extend(
                    operands
                        .into_iter()
                        .rev()
                        .map(|read| Work::Read(read, inside)),
                );
                continue;
            }
            Operand::Expr { expr, quoting, at } => {
                let expr = unparenthesized_text(expr, source);
                let at = at.unwrap_or_else(|| expr.text_span());
                if quoting.is_raw() {
                    if let Some(operands) = concatenation_operands(expr, source, reading) {
                        pending.extend(
                            operands
                                .into_iter()
                                .rev()
                                .map(|read| Work::Read(read, around)),
                        );
                        continue;
                    }
                }
                let node = expr.text_node(source);
                let typed_by = first_argument_typing(&node, reading.dialect);
                match chosen_node(node, dialect_catalog(reading.dialect)) {
                    // A converted value writes its operand's text.
                    TextNode::Converted(inner, conversion) => {
                        // What a quoter writes around the start of a value is
                        // whole.
                        let quoted_around = !quoting.is_raw();
                        let (expr, quoting) = match quoted_argument(
                            unparenthesized_text(inner, source),
                            source,
                            reading.dialect,
                        ) {
                            Some((argument, by_call, _)) if quoting.is_raw() => (argument, by_call),
                            Some(_) | None => (inner, quoting),
                        };
                        let inner = Operand::Expr {
                            expr,
                            quoting,
                            at: Some(at),
                        };
                        pending.push(Work::Read(inner, around.with(conversion, quoted_around)));
                        continue;
                    }
                    TextNode::Choice(choices) => {
                        // Any but the first is converted to the first's type.
                        let converts = typed_by.map(|first| first.converts(reading));
                        let quoted = !quoting.is_raw();
                        let around_other = around.with(converts.unwrap_or_default(), quoted);
                        let piece = match crate::ir::lower::enter_nested() {
                            Some(_frame) => TextPiece::Choice {
                                at,
                                choices: choices
                                    .into_iter()
                                    .enumerate()
                                    .flat_map(|(place, choice)| {
                                        match (expr.chosen(place, reading), quoting) {
                                            (ChosenValue::Never, _) => return Vec::new(),
                                            (ChosenValue::Literals(literals), HoleQuoting::Raw) => {
                                                return literals
                                                    .into_iter()
                                                    .map(|at| vec![TextPiece::Literal(at)])
                                                    .collect();
                                            }
                                            (ChosenValue::Literals(_), _)
                                            | (ChosenValue::NotKnown, _) => {}
                                        }
                                        let choice = match quoting {
                                            HoleQuoting::Raw => {
                                                operand(choice, source, reading.dialect)
                                            }
                                            HoleQuoting::IdentQuoter
                                            | HoleQuoting::LitQuoter
                                            | HoleQuoting::Number
                                            | HoleQuoting::QuotesDoubled(_)
                                            | HoleQuoting::OwnText => Operand::Expr {
                                                expr: choice,
                                                quoting,
                                                at: None,
                                            },
                                        };
                                        let around = match place {
                                            0 => around,
                                            1.. => around_other,
                                        };
                                        vec![read_pieces(vec![choice], source, reading, around)]
                                    })
                                    .collect(),
                            },
                            None => TextPiece::Value {
                                at,
                                quoting,
                                of: None,
                            },
                        };
                        if let Some(pieces) = out.last_mut() {
                            pieces.push(piece);
                        }
                        continue;
                    }
                    TextNode::String(_)
                    | TextNode::Fixed(_)
                    | TextNode::Grouped(_)
                    | TextNode::Joined { .. }
                    | TextNode::Typed(..)
                    | TextNode::Call { .. }
                    | TextNode::Variable { .. }
                    | TextNode::Other => {}
                }
                if quoting.is_raw() {
                    if let Some(character) = known_character(expr, source) {
                        if let Some(pieces) = out.last_mut() {
                            pieces.push(TextPiece::Character { at, character });
                        }
                        continue;
                    }
                    if let Some(repeated) = repeated_text(expr, at, source, reading.dialect) {
                        if let Some(pieces) = out.last_mut() {
                            pieces.push(repeated);
                        }
                        continue;
                    }
                }
                match (expr.text_node(source), quoting) {
                    (TextNode::String(literal), HoleQuoting::Raw) => TextPiece::Literal(literal),
                    (TextNode::String(literal), HoleQuoting::LitQuoter) => {
                        TextPiece::QuotedLiteral(literal)
                    }
                    (TextNode::String(literal), HoleQuoting::IdentQuoter) => {
                        TextPiece::QuotedName(literal)
                    }
                    (
                        TextNode::String(_),
                        quoting @ (HoleQuoting::Number
                        | HoleQuoting::QuotesDoubled(_)
                        | HoleQuoting::OwnText),
                    ) => TextPiece::Value {
                        at,
                        quoting,
                        of: None,
                    },
                    (TextNode::Fixed(literal), HoleQuoting::Raw) => TextPiece::Verbatim(literal),
                    (
                        TextNode::Variable {
                            name: Some(name),
                            session,
                        },
                        quoting,
                    ) => TextPiece::Variable {
                        name,
                        at,
                        quoting,
                        session,
                        cut,
                        narrowed: around.narrowed(),
                    },
                    (
                        TextNode::Fixed(_)
                        | TextNode::Grouped(_)
                        | TextNode::Joined { .. }
                        | TextNode::Typed(..)
                        | TextNode::Call { .. }
                        | TextNode::Choice(_)
                        | TextNode::Converted(..)
                        | TextNode::Variable { name: None, .. }
                        | TextNode::Other,
                        quoting,
                    ) => TextPiece::Value {
                        at,
                        quoting,
                        of: match quoting {
                            HoleQuoting::Raw => expr
                                .value_of(source, reading)
                                .map(|of| match cut {
                                    true => of.start(at),
                                    false => of,
                                })
                                .map(|of| match around.written.narrows {
                                    true => of.narrowed(at),
                                    false => of,
                                })
                                .map(Box::new),
                            HoleQuoting::IdentQuoter | HoleQuoting::LitQuoter => {
                                quoted_value(expr, source, reading, around).map(Box::new)
                            }
                            HoleQuoting::Number
                            | HoleQuoting::QuotesDoubled(_)
                            | HoleQuoting::OwnText => None,
                        },
                    },
                }
            }
        };
        let piece = match piece {
            TextPiece::Value { at, quoting, of } => TextPiece::Value {
                at,
                quoting: match cut {
                    true => quoting.cut(),
                    false => quoting,
                },
                of,
            },
            // A variable says itself that it is cut; the others hold text the
            // script writes.
            TextPiece::Variable { .. }
            | TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::QuotedName(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Character { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => piece,
        };
        if let Some(pieces) = out.last_mut() {
            pieces.push(piece);
        }
    }
    out.pop().unwrap_or_default()
}

/// What the value `expr`, written quoted, holds, `around` the conversions around
/// it: `None` where it is nested deeper than the stack lets the analyzer walk.
fn quoted_value<E: TextExpr + ?Sized>(
    expr: &E,
    source: &str,
    reading: &Reading<'_>,
    around: Around,
) -> Option<ValueOf> {
    if expr.gives_plain_text(source, reading) {
        return Some(ValueOf::Plain);
    }
    let _frame = crate::ir::lower::enter_nested()?;
    let written = vec![operand(expr, source, reading.dialect)];
    let inside = Around {
        written: Conversion {
            cuts: false,
            narrows: around.before,
        },
        before: false,
    };
    Some(ValueOf::Quoted {
        pieces: read_pieces(written, source, reading, inside),
        narrowed: around.written.narrows,
    })
}

/// Whether `pieces` name a variable, at any depth.
pub fn names_variable(pieces: &[TextPiece]) -> bool {
    flattened(pieces).into_iter().any(|piece| match piece {
        TextPiece::Variable { .. } => true,
        TextPiece::Literal(_)
        | TextPiece::QuotedLiteral(_)
        | TextPiece::QuotedName(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Character { .. }
        | TextPiece::Value { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Choice { .. }
        | TextPiece::Break => false,
    })
}

/// The variable `pieces` run whole, written raw and alone: the span naming
/// it, and whether it is a session variable (`$q`).
#[doc(hidden)]
pub fn whole_variable<P: std::borrow::Borrow<TextPiece>>(pieces: &[P]) -> Option<(Span, bool)> {
    let [piece] = pieces else {
        return None;
    };
    match piece.borrow() {
        TextPiece::Variable {
            name,
            quoting: HoleQuoting::Raw,
            session,
            ..
        } => Some((*name, *session)),
        TextPiece::Variable { .. }
        | TextPiece::Literal(_)
        | TextPiece::QuotedLiteral(_)
        | TextPiece::QuotedName(_)
        | TextPiece::TemplateText { .. }
        | TextPiece::Verbatim(_)
        | TextPiece::Character { .. }
        | TextPiece::Value { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Choice { .. }
        | TextPiece::Break => None,
    }
}

/// `pieces` with the pieces of each [`TextPiece::Rewritten`] in its place,
/// at any nesting: the pieces a reader of the literals a text holds reads.
#[doc(hidden)]
pub fn flattened(pieces: &[TextPiece]) -> Vec<&TextPiece> {
    // The text of one choice does not join another's or what is around it.
    static APART: TextPiece = TextPiece::Break;
    let mut out = Vec::with_capacity(pieces.len());
    let mut pending: Vec<std::slice::Iter<'_, TextPiece>> = vec![pieces.iter()];
    let mut choices: Vec<std::slice::Iter<'_, Vec<TextPiece>>> = Vec::new();
    // Per open iterator, whether it reads one choice.
    let mut of_choice: Vec<bool> = vec![false];
    while let Some(top) = pending.last_mut() {
        match top.next() {
            Some(TextPiece::Rewritten { pieces, .. }) => {
                pending.push(pieces.iter());
                of_choice.push(false);
            }
            Some(TextPiece::Choice { choices: each, .. }) => {
                out.push(&APART);
                choices.push(each.iter());
                if let Some(first) = choices.last_mut().and_then(Iterator::next) {
                    pending.push(first.iter());
                    of_choice.push(true);
                } else {
                    choices.pop();
                }
            }
            Some(
                piece @ (TextPiece::Literal(_)
                | TextPiece::QuotedLiteral(_)
                | TextPiece::QuotedName(_)
                | TextPiece::TemplateText { .. }
                | TextPiece::Verbatim(_)
                | TextPiece::Character { .. }
                | TextPiece::Variable { .. }
                | TextPiece::Value { .. }
                | TextPiece::Break),
            ) => out.push(piece),
            None => {
                pending.pop();
                if of_choice.pop() == Some(true) {
                    out.push(&APART);
                    match choices.last_mut().and_then(Iterator::next) {
                        Some(next) => {
                            pending.push(next.iter());
                            of_choice.push(true);
                        }
                        None => {
                            choices.pop();
                        }
                    }
                }
            }
        }
    }
    out
}

/// The texts `pieces` may each be where they are one choice of several
/// ([`TextPiece::Choice`]) written alone, at any nesting; `pieces` alone
/// otherwise.
#[doc(hidden)]
pub fn alternatives(pieces: &[TextPiece]) -> Vec<&[TextPiece]> {
    let mut out = Vec::new();
    let mut pending = vec![pieces];
    while let Some(pieces) = pending.pop() {
        match pieces {
            [TextPiece::Choice { choices, .. }] => {
                pending.extend(choices.iter().rev().map(Vec::as_slice));
            }
            [..] => out.push(pieces),
        }
    }
    out
}

/// The text of the string literal at `literal`, of `source`, written as a
/// quoted identifier of `dialect`; `None` where the literal does not decode.
#[doc(hidden)]
pub fn quoted_name(
    literal: Span,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<String> {
    let name = crate::ir::span_extract::decode_string_literal_text_with_map_in(
        crate::ir::utils::slice_span(source, literal)?,
        dialect,
    )?
    .0;
    Some(crate::dialect::NormalizationConfig::from_dialect(dialect.name()).quoted(&name))
}

/// The literal operand of a run a piece is ([`RunPart`]), where it is one.
#[doc(hidden)]
pub fn run_part(piece: &TextPiece) -> Option<RunPart> {
    match piece {
        TextPiece::Literal(literal) => Some(RunPart {
            literal: *literal,
            within: None,
            quoting: HoleQuoting::Raw,
            marks: QuoteMarks::BOTH,
        }),
        TextPiece::QuotedLiteral(literal) => Some(RunPart {
            literal: *literal,
            within: None,
            quoting: HoleQuoting::LitQuoter,
            marks: QuoteMarks::BOTH,
        }),
        TextPiece::QuotedName(literal) => Some(RunPart {
            literal: *literal,
            within: None,
            quoting: HoleQuoting::IdentQuoter,
            marks: QuoteMarks::BOTH,
        }),
        TextPiece::TemplateText {
            literal, within, ..
        } => Some(RunPart {
            literal: *literal,
            within: Some(*within),
            quoting: HoleQuoting::Raw,
            marks: QuoteMarks::BOTH,
        }),
        TextPiece::Verbatim(_)
        | TextPiece::Character { .. }
        | TextPiece::Variable { .. }
        | TextPiece::Value { .. }
        | TextPiece::Rewritten { .. }
        | TextPiece::Choice { .. }
        | TextPiece::Break => None,
    }
}

/// The key the variable written `written` is known by: its name as the
/// dialect of the analysis running on the thread folds it, the `:` of a
/// bind reference (`:q` names `q`) no part of it. A variable written
/// `IDENTIFIER('r')` (Databricks) is the one its text names.
pub fn variable_key(written: &str) -> IdentKey {
    let written = written.trim();
    let named = crate::ir::utils::identifier_string_name(written);
    let written = named.as_deref().unwrap_or(written);
    IdentKey::new_as(
        written.strip_prefix(':').unwrap_or(written),
        crate::dialect::NameKind::Column,
    )
}

/// The literal text `pieces` write, run as SQL: the literal itself where
/// they are one literal written whole; else their runs of literals, a run
/// ending where a piece that is no literal is written.
pub(crate) fn executed_literals(pieces: &[TextPiece]) -> Vec<ExecutedLiteral> {
    alternatives(pieces)
        .into_iter()
        .flat_map(alternative_literals)
        .collect()
}

/// [`executed_literals`] of one text a value may be.
fn alternative_literals(pieces: &[TextPiece]) -> Vec<ExecutedLiteral> {
    if let [TextPiece::Literal(literal)] = pieces {
        return vec![ExecutedLiteral::Whole(*literal)];
    }
    let mut runs = Vec::new();
    let mut run: Vec<RunPart> = Vec::new();
    for piece in flattened(pieces) {
        if let Some(part) = run_part(piece) {
            run.push(part);
        } else if !run.is_empty() {
            runs.push(ExecutedLiteral::Run(std::mem::take(&mut run)));
        }
    }
    if !run.is_empty() {
        runs.push(ExecutedLiteral::Run(run));
    }
    runs
}

/// The variables `pieces` write, each as executed `whole` or as an operand,
/// with whether its value is written as a quoted literal.
fn written_variables(pieces: &[TextPiece], whole: bool) -> Vec<ExecutedVariable> {
    flattened(pieces)
        .into_iter()
        .filter_map(|piece| match piece {
            TextPiece::Variable {
                name,
                quoting,
                session,
                ..
            } => Some(ExecutedVariable {
                name: *name,
                whole,
                quoted: quoting.writes_a_literal(),
                session: *session,
            }),
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::QuotedName(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Character { .. }
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => None,
        })
        .collect()
}

/// A variable a dynamic-SQL statement executes: the span naming it,
/// whether it is the whole text run or an operand of a concatenation that
/// builds it, whether that operand's value is written as a quoted
/// literal (`quote_literal(p)`, `format('%L', p)`), and whether the syntax
/// tree marks it a session variable ([`TextPiece::Variable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutedVariable {
    pub name: Span,
    pub whole: bool,
    pub quoted: bool,
    pub session: bool,
}

/// Which of a dialect's variables outlive the routine or batch that sets
/// them: every statement of the script reads them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SessionVariables {
    /// None the syntax tree tells from a local one.
    #[default]
    Unmarked,
    /// MySQL's user variables, written `@name` (`@@name` is a system
    /// variable).
    AtNamed,
    /// Snowflake's: set by `SET name = …`, read as `$name`.
    SetAndDollar,
}

impl SessionVariables {
    /// The session variables of the dialect that reports `dialect`.
    pub fn of(dialect: &dyn crate::dialect::Dialect) -> Self {
        use crate::ir::CatalogDialect as D;
        match D::from_dialect_name(dialect.name()) {
            D::MySql => Self::AtNamed,
            D::Snowflake => Self::SetAndDollar,
            D::Default | D::BigQuery | D::PostgreSql | D::Databricks | D::MsSql | D::Redshift => {
                Self::Unmarked
            }
        }
    }

    /// The name of the session variable `written` reads where it is a
    /// Snowflake reference to one (`$name` reads `name`); `$1` is a column
    /// by position.
    pub fn session_reference(self, written: &str) -> Option<&str> {
        match self {
            Self::SetAndDollar => written
                .strip_prefix('$')
                .filter(|name| !name.is_empty() && !name.bytes().all(|b| b.is_ascii_digit())),
            Self::Unmarked | Self::AtNamed => None,
        }
    }

    /// Whether a function's call may set them. Snowflake's are set by
    /// `SET`, which a function cannot run (a UDF runs queries only): only a
    /// procedure's call may. MySQL's are read as set by any call.
    pub fn set_by_functions(self) -> bool {
        match self {
            Self::AtNamed => true,
            Self::Unmarked | Self::SetAndDollar => false,
        }
    }

    /// Whether the variable written `written` outlives its routine or
    /// batch, `marked` where the syntax tree says so (`$name`).
    pub fn names_session(self, written: &str, marked: bool) -> bool {
        marked
            || match self {
                Self::AtNamed => written
                    .strip_prefix('@')
                    .is_some_and(|name| !name.starts_with('@')),
                Self::Unmarked | Self::SetAndDollar => false,
            }
    }

    /// Where the variable written `written` lives in a statement whose own
    /// scope is `own`, `marked` as [`Self::names_session`] says; `declared`
    /// is where the innermost declaration of the name around it puts it. A
    /// T-SQL variable is its batch's or its routine's wherever in it a block
    /// declares it.
    pub fn scope(
        self,
        written: &str,
        marked: bool,
        own: crate::ir::variable::VariableScope,
        declared: impl FnOnce() -> Option<crate::ir::variable::VariableScope>,
    ) -> crate::ir::variable::VariableScope {
        if self.names_session(written, marked) {
            return crate::ir::variable::VariableScope::Session;
        }
        match written.starts_with('@') {
            true => own,
            false => declared().unwrap_or(own),
        }
    }

    /// Whether the syntax tree marks each variable `stmt` assigns a session
    /// variable: Snowflake's `SET v = …`.
    pub fn marks_assigned(self, stmt: &crate::ast::AstStmt) -> bool {
        self == Self::SetAndDollar && matches!(stmt, crate::ast::AstStmt::SetVariable { .. })
    }
}

/// The variables the text of `pieces` a dynamic-SQL statement executes
/// (`executed_pieces`) writes: the one it executes when written as one,
/// `EXECUTE IMMEDIATE :q` or `q` (and PL/pgSQL's `EXECUTE q`), `$q`,
/// T-SQL's `EXEC (@s)` and `EXEC sp_executesql @s`, and MySQL's `PREPARE
/// name FROM @s`; and each variable operand of the concatenation it
/// executes (`EXEC (@a + @b)`).
pub fn executed_variables(pieces: &[TextPiece]) -> Vec<ExecutedVariable> {
    alternatives(pieces)
        .into_iter()
        .flat_map(|pieces| {
            let whole = matches!(
                pieces,
                [TextPiece::Variable {
                    quoting: HoleQuoting::Raw,
                    ..
                }]
            );
            written_variables(pieces, whole)
        })
        .collect()
}

/// A text a statement assigns to a variable ([`assigned_texts`]).
#[derive(Debug)]
pub(crate) struct AssignedText {
    /// The span naming the variable.
    pub(crate) name: Span,
    /// Whether the syntax tree marks the variable a session variable
    /// (Snowflake's `SET v = …`).
    pub(crate) session: bool,
    /// The pieces of the text ([`text_pieces`]).
    pub(crate) pieces: Vec<TextPiece>,
    /// Whether the text is one of several the value may be
    /// ([`value_choices`]), each assigned beside the others.
    pub(crate) choice: bool,
    /// On the first text of a value that is one of several, the pieces of
    /// the whole value ([`text_pieces`]): their choice.
    pub(crate) whole: Option<Vec<TextPiece>>,
    /// Where the value comes from where the statement does not write its
    /// text: a row of data, a routine called, part of the variable.
    pub(crate) read: Option<ValueRead>,
    /// Whether a `SELECT` gives the value from its row: a bare name in it
    /// that no statement assigns is the row's column.
    pub(crate) selected: bool,
    /// How many times the statement assigns it.
    pub(crate) rows: SelectedRows,
    /// On the first text of a value, what the whole value is made of.
    pub(crate) made_of: ValueParts,
    /// On the first text of a value, its place in the row of the query that
    /// gives it ([`SelectedValue::place`]).
    pub(crate) place: Option<usize>,
}

/// What a value is made of ([`value_parts`]).
#[derive(Debug, Default)]
pub(crate) struct ValueParts {
    /// The string literals it is, joins or may be.
    pub(crate) literals: Vec<Span>,
    /// The variables it is computed from, each by its name, with whether it is
    /// a session variable.
    pub(crate) variables: Vec<(Span, bool)>,
}

/// What `value`, of `source` read under `dialect`, is made of, at any depth: a
/// function's value is made of its argument where it has one (`UPPER(@v)`);
/// of several, they say how it is computed (`REPLACE(@v, 'a', 'b')`).
fn value_parts(value: &AstExpr, source: &str, dialect: &dyn crate::dialect::Dialect) -> ValueParts {
    let catalog = dialect_catalog(dialect);
    let mut out = ValueParts::default();
    let mut pending = vec![value];
    while let Some(expr) = pending.pop() {
        match chosen_node(expr.text_node(source), catalog) {
            TextNode::String(literal) => out.literals.push(literal),
            TextNode::Grouped(inner) | TextNode::Converted(inner, _) => pending.push(inner),
            TextNode::Joined { operands, .. } => {
                pending.extend(operands.into_iter().filter_map(|operand| match operand {
                    Part::One(operand) => Some(operand),
                    Part::String(_) | Part::Sum(_) => None,
                }));
            }
            TextNode::Choice(each) => pending.extend(each),
            TextNode::Call { values, .. } => {
                if let [argument] = values.as_slice() {
                    pending.push(argument);
                }
            }
            TextNode::Variable {
                name: Some(name),
                session,
            } => out.variables.push((name, session)),
            TextNode::Fixed(_)
            | TextNode::Typed(..)
            | TextNode::Variable { name: None, .. }
            | TextNode::Other => {}
        }
    }
    out
}

/// How a call of the function `name`, as written, evaluates its arguments
/// under `catalog`, where it names bare a function whose value is one of
/// them ([`crate::ir::catalog::FunctionCatalog::evaluation`]).
pub(crate) fn call_evaluation(
    name: &str,
    catalog: &crate::ir::FunctionCatalog,
) -> Option<crate::ir::catalog::ArgumentEvaluation> {
    catalog.evaluation(&call_name(name)?)
}

/// `written`, the function a call names, without the schema of the dialect's own
/// functions where it is named with it: `pg_catalog.format` is `format`.
fn builtin_name(written: &str) -> &str {
    crate::ir::normalize::dialect_in_force()
        .builtin_function_schema()
        .and_then(|schema| {
            let (named, function) = written.split_once('.')?;
            named
                .trim()
                .eq_ignore_ascii_case(schema)
                .then(|| function.trim())
        })
        .unwrap_or(written)
}

/// The one name `written`, the function a call names, is; `None` for one
/// named with a schema.
fn call_name(written: &str) -> Option<IdentKey> {
    <[IdentKey; 1]>::try_from(crate::ir::lower::routine_name(builtin_name(written)))
        .ok()
        .map(|[name]| name)
}

/// The catalog of the functions `dialect` defines.
fn dialect_catalog(dialect: &dyn crate::dialect::Dialect) -> &'static crate::ir::FunctionCatalog {
    crate::ir::FunctionCatalog::dialect_defined(crate::ir::CatalogDialect::from_dialect_name(
        dialect.name(),
    ))
}

/// `node`, read as the choice among the arguments a call of a function
/// whose value is one of them may give under `catalog`
/// ([`call_evaluation`]); any other node as it is.
fn chosen_node<'a, E: ?Sized>(
    node: TextNode<'a, E>,
    catalog: &crate::ir::FunctionCatalog,
) -> TextNode<'a, E> {
    match node {
        TextNode::Call {
            name,
            args,
            values,
            span,
        } => match call_evaluation(name, catalog)
            .and_then(|evaluation| evaluation.chosen(args.clone()))
        {
            Some(chosen) => TextNode::Choice(chosen),
            None => TextNode::Call {
                name,
                args,
                values,
                span,
            },
        },
        node @ (TextNode::String(_)
        | TextNode::Fixed(_)
        | TextNode::Grouped(_)
        | TextNode::Joined { .. }
        | TextNode::Typed(..)
        | TextNode::Choice(_)
        | TextNode::Converted(..)
        | TextNode::Variable { .. }
        | TextNode::Other) => node,
    }
}

/// The first argument of the call `node`, where that says the type of its value
/// ([`crate::dialect::Dialect::first_argument_typed_functions`]).
fn first_argument_typing<'a, E: ?Sized>(
    node: &TextNode<'a, E>,
    dialect: &dyn crate::dialect::Dialect,
) -> Option<&'a E> {
    let functions = dialect.first_argument_typed_functions();
    let TextNode::Call { name, args, .. } = node else {
        return None;
    };
    if functions.is_empty() {
        return None;
    }
    let name = call_name(name)?;
    let is_one = functions
        .iter()
        .any(|one| name.as_str().eq_ignore_ascii_case(one));
    args.first().copied().flatten().filter(|_| is_one)
}

/// The expressions whose types say that of `expr`: the first argument alone of
/// a function typed by it, else each value it is one of ([`value_choices`]), at
/// any depth.
pub fn type_sources<'a>(
    expr: &'a AstExpr,
    source: &'a str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<&'a AstExpr> {
    let mut out = Vec::new();
    let mut pending = vec![expr];
    while let Some(expr) = pending.pop() {
        let expr = unparenthesized(expr);
        let node = expr.text_node(source);
        if let Some(first) = first_argument_typing(&node, dialect) {
            pending.push(first);
        } else if let TextNode::Choice(choices) = chosen_node(node, dialect_catalog(dialect)) {
            pending.extend(choices);
        } else {
            out.push(expr);
        }
    }
    out
}

/// The expressions the value of `expr` is one of: each result of a `CASE`
/// (its `ELSE` too), and each argument a function whose value is one of its
/// arguments under `dialect` may give (`COALESCE`, `IIF`, `IF`, …;
/// `call_evaluation`), at any depth; `expr` alone where it chooses none.
pub fn value_choices<'a>(
    expr: &'a AstExpr,
    source: &'a str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<&'a AstExpr> {
    let choices = converted_choices(expr, source, dialect);
    choices.into_iter().map(|(choice, _)| choice).collect()
}

/// [`value_choices`], each with the expressions to whose types it is converted.
pub fn converted_choices<'a>(
    expr: &'a AstExpr,
    source: &'a str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<(&'a AstExpr, Vec<&'a AstExpr>)> {
    let catalog = dialect_catalog(dialect);
    let mut out = Vec::new();
    let mut pending = vec![(expr, Vec::new())];
    while let Some((expr, types)) = pending.pop() {
        let expr = unparenthesized(expr);
        let node = expr.text_node(source);
        let typed_by = first_argument_typing(&node, dialect);
        match chosen_node(node, catalog) {
            TextNode::Choice(choices) => {
                let each = choices.into_iter().enumerate().map(|(place, choice)| {
                    let own = typed_by.filter(|_| place > 0);
                    (choice, types.iter().copied().chain(own).collect::<Vec<_>>())
                });
                let each: Vec<_> = each.collect();
                pending.extend(each.into_iter().rev());
            }
            TextNode::String(_)
            | TextNode::Fixed(_)
            | TextNode::Grouped(_)
            | TextNode::Joined { .. }
            | TextNode::Typed(..)
            | TextNode::Call { .. }
            | TextNode::Converted(..)
            | TextNode::Variable { .. }
            | TextNode::Other => out.push((expr, types)),
        }
    }
    out
}

/// The string literals of the texts `assigned` ([`assigned_texts`]), each
/// with the text it is of: the whole value, or a run of the concatenation
/// the value is.
pub(crate) fn assigned_string_literals(
    assigned: &[AssignedText],
) -> Vec<(&AssignedText, ExecutedLiteral)> {
    assigned
        .iter()
        .flat_map(|text| {
            executed_literals(&text.pieces)
                .into_iter()
                .map(move |literal| (text, literal))
        })
        .collect()
}

/// The text `stmt` assigns to each variable it assigns one: a
/// `DECLARE` default (`DEFAULT '…'`, `:= '…'`, T-SQL's `= '…'`),
/// Snowflake's `LET v := '…'`, an assignment `v := '…'`, `SET v = '…'`
/// (T-SQL's and MySQL's `SET @v = '…'` too), and a `SELECT` that assigns
/// one. A variable given a value not known here ([`assigned_values`]) is
/// assigned one [`TextPiece::Value`]. A variable is marked a session
/// variable where the statement makes one so (Snowflake's `SET v = …`).
pub(crate) fn assigned_texts(
    stmt: &crate::ast::AstStmt,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<AssignedText> {
    let set_is_session = SessionVariables::of(dialect).marks_assigned(stmt);
    assigned_values(stmt, source, dialect)
        .named
        .into_iter()
        .flat_map(|(name, value)| {
            let exprs = value.exprs();
            let choices: Vec<&AstExpr> = exprs
                .iter()
                .flat_map(|value| value_choices(value, source, dialect))
                .collect();
            let choice = choices.len() > 1;
            let mut whole = match (choice, exprs.as_slice()) {
                (false, _) | (true, []) => None,
                (true, [value]) => Some(text_pieces(value, source, dialect)),
                (true, [first, .., last]) => Some(vec![TextPiece::Choice {
                    at: Span {
                        start: first.span().start,
                        end: last.span().end,
                    },
                    choices: exprs
                        .iter()
                        .map(|value| text_pieces(value, source, dialect))
                        .collect(),
                }]),
            };
            let mut place = match &value {
                AssignedValue::Selected(value) => value.place,
                AssignedValue::Written(_) | AssignedValue::Read(_) => None,
            };
            let mut made_of = ValueParts::default();
            for value in &exprs {
                let parts = value_parts(value, source, dialect);
                made_of.literals.extend(parts.literals);
                made_of.variables.extend(parts.variables);
            }
            // A value not known here holds nothing written in the statement.
            let texts: Vec<Vec<TextPiece>> = match exprs.is_empty() {
                false => choices
                    .into_iter()
                    .map(|value| text_pieces(value, source, dialect))
                    .collect(),
                true => vec![vec![TextPiece::Value {
                    at: name,
                    quoting: HoleQuoting::Raw,
                    of: None,
                }]],
            };
            texts.into_iter().map(move |pieces| {
                // A value whose text is not known that a query's row gives.
                let unknown = match pieces.as_slice() {
                    [piece] => piece.is_value(),
                    [] | [_, _, ..] => false,
                };
                let read = match &value {
                    AssignedValue::Read(read) => Some(*read),
                    AssignedValue::Selected(..) => unknown.then_some(ValueRead::Data),
                    // A value the text of which is not known that holds a
                    // query is what the query returns.
                    AssignedValue::Written(expr) => (unknown
                        && !collect_inner_stmts_from_expr(expr).is_empty())
                    .then_some(ValueRead::Data),
                };
                AssignedText {
                    name,
                    session: set_is_session,
                    pieces,
                    choice,
                    whole: whole.take(),
                    made_of: std::mem::take(&mut made_of),
                    place: place.take(),
                    read,
                    selected: match &value {
                        AssignedValue::Selected(..) => true,
                        AssignedValue::Written(_) | AssignedValue::Read(_) => false,
                    },
                    rows: match &value {
                        AssignedValue::Selected(value) => value.rows,
                        AssignedValue::Written(_) | AssignedValue::Read(_) => SelectedRows::One,
                    },
                }
            })
        })
        .collect()
}

/// The pieces of the text a dynamic-SQL statement executes: `EXECUTE
/// IMMEDIATE …` (and PL/pgSQL's `EXECUTE …`), T-SQL's `EXEC (…)` and `EXEC
/// sp_executesql …`, and MySQL's `PREPARE name FROM …`; a variable executed
/// whole a piece of its own.
#[doc(hidden)]
pub fn executed_pieces(
    stmt: &crate::ast::AstStmt,
    source: &str,
    synonyms: &ScriptSynonyms,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<TextPiece> {
    sql_run(stmt, source, synonyms)
        .map(|run| run_pieces(&run, source, dialect))
        .unwrap_or_default()
}

/// The synonyms a script creates (T-SQL `CREATE SYNONYM`), each with the
/// text where it is in force.
#[derive(Debug, Clone, Default)]
pub struct ScriptSynonyms {
    synonyms: Vec<Synonym>,
}

/// A synonym of [`ScriptSynonyms`].
#[derive(Debug, Clone)]
pub struct Synonym {
    /// Its name's parts ([`crate::ir::lower::routine_name`]).
    pub name: Vec<IdentKey>,
    /// The parts of the name of the object it stands for.
    pub target: Vec<IdentKey>,
    /// That name as written.
    pub target_written: String,
    /// The text where it is in force, from `from` to `to`: from the end of
    /// its `CREATE` until a `DROP SYNONYM` of it, or the end of the
    /// routine body that holds it.
    pub from: u32,
    pub to: u32,
}

impl ScriptSynonyms {
    pub fn new(synonyms: Vec<Synonym>) -> Self {
        Self { synonyms }
    }

    /// No synonym.
    pub const fn none() -> Self {
        Self {
            synonyms: Vec::new(),
        }
    }

    /// The parts of the routine a call of `name` at `at` calls: those of what
    /// `name` stands for where it is a synonym in force there.
    pub fn called(&self, name: Vec<IdentKey>, at: u32) -> Vec<IdentKey> {
        match self.resolve(&name, at) {
            Some(synonym) => synonym.target.clone(),
            None => name,
        }
    }

    /// The synonyms in force at `at`, each in force over all of a text a
    /// statement there runs.
    pub fn in_force_at(&self, at: u32) -> ScriptSynonyms {
        ScriptSynonyms {
            synonyms: self
                .synonyms
                .iter()
                .filter(|synonym| synonym.from <= at && at < synonym.to)
                .map(|synonym| Synonym {
                    from: 0,
                    to: u32::MAX,
                    ..synonym.clone()
                })
                .collect(),
        }
    }

    /// These synonyms, then `own`: one of `own` a name names is found
    /// before one of these.
    pub fn and(mut self, own: ScriptSynonyms) -> ScriptSynonyms {
        self.synonyms.extend(own.synonyms);
        self
    }

    /// The synonym in force at `at` that the name `name` names, then the
    /// one its target names in turn, to the last; `None` where `name`
    /// names none. A chain is followed no further than the record is long.
    pub fn resolve(&self, name: &[IdentKey], at: u32) -> Option<&Synonym> {
        let mut found: Option<&Synonym> = None;
        for _ in 0..self.synonyms.len() {
            let looking = found.map_or(name, |synonym| synonym.target.as_slice());
            let next = self.synonyms.iter().rev().find(|synonym| {
                synonym.from <= at
                    && at < synonym.to
                    && crate::ir::lower::routine_names_agree(&synonym.name, looking)
            });
            match next {
                Some(next) => found = Some(next),
                None => break,
            }
        }
        found
    }
}

/// The pieces of the text `run` executes, where it is written as one
/// expression ([`SqlRun::expr`]); none for any other run.
pub(crate) fn run_pieces(
    run: &SqlRun<'_>,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<TextPiece> {
    run.expr()
        .map(|expr| text_pieces(unparenthesized(expr), source, dialect))
        .unwrap_or_default()
}

/// A routine a statement creates: the span of its name, and the span of
/// each parameter's name in order, `None` for a parameter with none.
#[doc(hidden)]
pub fn created_routine(stmt: &crate::ast::AstStmt) -> Option<(Span, Vec<Option<Span>>)> {
    let created = created_routine_parts(stmt)?;
    Some((
        created.name,
        created.params.iter().map(|param| param.name_span).collect(),
    ))
}

/// A routine a statement creates ([`created_routine_parts`]).
#[doc(hidden)]
pub struct CreatedRoutine<'a> {
    /// The span of its name.
    pub(crate) name: Span,
    /// Its parameters, in order.
    #[doc(hidden)]
    pub params: &'a [crate::ast::AstProcedureParam],
    /// The statement defining it.
    pub(crate) verb: crate::ast::AstDefinitionVerb,
    /// Its `OR <word>` clause, where written.
    pub(crate) or_clause: Option<&'a crate::ast::AstOrClause>,
}

/// The routine a statement creates, where another statement may call it.
#[doc(hidden)]
pub fn created_routine_parts(stmt: &crate::ast::AstStmt) -> Option<CreatedRoutine<'_>> {
    use crate::ast::AstRoutineForm as Form;
    let routine = stmt.routine()?;
    match routine.form {
        Form::Procedure(_)
        | Form::Function(_)
        | Form::TableFunction(_)
        | Form::ExternalFunction(_)
        // It writes no parameter: MySQL names a function by its name alone.
        | Form::LoadableFunction(_) => Some(CreatedRoutine {
            name: routine.name,
            params: routine.params,
            verb: routine.verb,
            or_clause: routine.or_clause,
        }),
        // Snowflake runs it on the tables it is attached to; no statement
        // calls a trigger.
        Form::MetricFunction(_) | Form::MssqlTrigger(_) | Form::MysqlTrigger(_) => None,
    }
}

/// An argument of a call: the span of the parameter name it is written to,
/// where written by name, and its value, where it is an expression.
pub type CallArgument<'a> = (Option<Span>, Option<&'a AstExpr>);

/// A call of a named routine ([`routine_calls`]).
#[doc(hidden)]
pub struct RoutineCall<'a> {
    /// The node of the call: the statement, or the function call.
    #[doc(hidden)]
    pub node: NodeId,
    /// The span of the name called.
    #[doc(hidden)]
    pub name: Span,
    /// Each argument in order.
    #[doc(hidden)]
    pub arguments: Vec<CallArgument<'a>>,
    /// Whether a `FROM` reads the call as a table.
    #[doc(hidden)]
    pub table: bool,
    /// The call's span: the statement's, for its own `CALL` or `EXEC`. A
    /// call's arguments hold the calls whose spans its span holds.
    #[doc(hidden)]
    pub span: Span,
    /// How many times it runs in one run of the statement.
    pub(crate) runs: crate::statement_runs::SiteRuns,
    /// How it evaluates its arguments, where it calls a function of the
    /// dialect's whose value is one of them ([`call_evaluation`]).
    evaluation: Option<crate::ir::catalog::ArgumentEvaluation>,
}

impl RoutineCall<'_> {
    /// Whether the call, one an expression of `source` makes, is of a function
    /// `dialect` defines, whatever routine of that name a script defines: its
    /// name is written in the schema of the dialect's own, or bare where the
    /// dialect's function hides a script's of the same argument types
    /// ([`crate::dialect::BuiltinNamesake`]).
    pub fn names_builtin(&self, source: &str, dialect: &dyn crate::dialect::Dialect) -> bool {
        let name = crate::ir::utils::slice_span(source, self.name).unwrap_or_default();
        let name = crate::ir::lower::routine_name(name);
        let bare_is_its_own = match dialect.builtin_namesake() {
            crate::dialect::BuiltinNamesake::ByArgumentTypes => true,
            crate::dialect::BuiltinNamesake::Routine => false,
        };
        (name.len() > 1 || bare_is_its_own)
            && crate::ir::catalog::names_builtin_function(&name, dialect)
    }
}

/// How many times a site of a statement's expressions runs in one run of
/// the statement, held in no call: any number of times in a query the
/// statement holds or for each row its `SELECT` gives, once where it
/// evaluates the expression once (`once`), and at most that where the
/// expression may not be evaluated, or is an operand `dialect` may not
/// evaluate ([`crate::dialect::Dialect::operand_evaluation`]).
fn site_runs(
    nested: bool,
    rows: Option<SelectedRows>,
    conditional: bool,
    operand: bool,
    once: bool,
    dialect: &dyn crate::dialect::Dialect,
) -> crate::statement_runs::SiteRuns {
    use crate::statement_runs::SiteRuns;
    let runs = match (nested, rows) {
        (true, _) => SiteRuns::PerRow,
        (false, _) if once => SiteRuns::Once,
        (false, Some(SelectedRows::One)) => SiteRuns::Once,
        (false, Some(SelectedRows::Each) | None) => SiteRuns::PerRow,
    };
    let skipped = match dialect.operand_evaluation() {
        crate::dialect::OperandEvaluation::AnyMaySkip
        | crate::dialect::OperandEvaluation::NotStated => operand,
    };
    match conditional || skipped {
        true => runs.max(SiteRuns::MayNotRun),
        false => runs,
    }
}

/// `runs`, how many times a site at `span` runs held in no call, with the
/// calls of `holders` whose span holds its: it runs as often as each, and
/// as often as each evaluates the argument it sits in
/// ([`crate::ir::catalog::ArgumentEvaluation::runs`]).
fn held_runs<'b, 'a: 'b>(
    span: Span,
    runs: crate::statement_runs::SiteRuns,
    holders: impl IntoIterator<Item = &'b RoutineCall<'a>>,
) -> crate::statement_runs::SiteRuns {
    use crate::statement_runs::SiteRuns;
    let holds = |outer: Span, inner: Span| outer.start <= inner.start && inner.end <= outer.end;
    holders
        .into_iter()
        .filter(|outer| holds(outer.span, span))
        .fold(runs, |runs, outer| {
            let position = outer
                .arguments
                .iter()
                .position(|(_, value)| value.is_some_and(|value| holds(value.span(), span)));
            let evaluated = match position.zip(outer.evaluation) {
                Some((position, evaluation)) => match evaluation.runs(position) {
                    crate::ir::catalog::ArgumentRuns::Once => SiteRuns::Once,
                    crate::ir::catalog::ArgumentRuns::AtMostOnce => SiteRuns::MayNotRun,
                    crate::ir::catalog::ArgumentRuns::AnyTimes => SiteRuns::PerRow,
                },
                None => SiteRuns::Once,
            };
            runs.max(outer.runs).max(evaluated)
        })
}

/// The function calls of `calls`, a statement's ([`statement_sites`]),
/// each with how many times it runs held in no call (`once` the spans of
/// the expressions the statement evaluates once) and how it evaluates its
/// arguments under `dialect`.
fn expression_calls<'a>(
    calls: Vec<FoundCall<'a>>,
    once: &[Span],
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<RoutineCall<'a>> {
    use crate::ast::AstFunctionArg;
    let holds = |outer: Span, inner: Span| outer.start <= inner.start && inner.end <= outer.end;
    let catalog = dialect_catalog(dialect);
    calls
        .into_iter()
        .filter_map(|found| {
            let FunctionCall {
                expr,
                name: named,
                args,
            } = found.call;
            let name = crate::ir::utils::slice_span(source, named);
            if name.is_some_and(|name| crate::ir::lower::makes_array_of_rows(name, args, dialect)) {
                return None;
            }
            let span = expr.span();
            Some(RoutineCall {
                node: expr.node_id(),
                name: named,
                table: found.table,
                span,
                runs: site_runs(
                    found.nested,
                    found.rows,
                    found.conditional,
                    found.operand,
                    once.iter().any(|within| holds(*within, span)),
                    dialect,
                ),
                evaluation: name.and_then(|name| call_evaluation(name, catalog)),
                arguments: args
                    .iter()
                    .map(|arg| match arg.as_ref() {
                        AstFunctionArg::Positional(value) => (None, Some(value.as_ref())),
                        AstFunctionArg::Named { name, value, .. } => {
                            (Some(name.span), Some(value.as_ref()))
                        }
                        AstFunctionArg::Lambda { .. }
                        | AstFunctionArg::AliasedArg { .. }
                        | AstFunctionArg::BulkArg { .. }
                        | AstFunctionArg::Unparsed { .. }
                        | AstFunctionArg::Table { .. }
                        | AstFunctionArg::DataType { .. }
                        | AstFunctionArg::NonValue { .. }
                        | AstFunctionArg::Stage { .. }
                        | AstFunctionArg::Introduced { .. } => (None, None),
                    })
                    .collect(),
            })
        })
        .collect()
}

/// `calls`, in written order, each with how many times it runs held in the
/// calls whose span holds its ([`held_runs`]). Spans nest, so those are the
/// calls open at its start, taken by start with the wider first.
fn with_held_runs(mut calls: Vec<RoutineCall<'_>>) -> Vec<RoutineCall<'_>> {
    let mut order: Vec<usize> = (0..calls.len()).collect();
    order.sort_by_key(|&at| {
        let span = calls[at].span;
        (span.start, std::cmp::Reverse(span.end), at)
    });
    let mut open: Vec<usize> = Vec::new();
    for at in order {
        let span = calls[at].span;
        while let Some(&last) = open.last() {
            let outer = calls[last].span;
            if outer.start <= span.start && span.end <= outer.end {
                break;
            }
            open.pop();
        }
        let runs = held_runs(
            span,
            calls[at].runs,
            open.iter().map(|&outer| &calls[outer]),
        );
        calls[at].runs = runs;
        open.push(at);
    }
    calls
}

/// The calls of a named routine `stmt` makes: T-SQL's `EXEC p …` (not one
/// that runs SQL text, [`sql_run`]), `CALL p(…)`, and every function call
/// in the expressions it evaluates, at any depth ([`statement_sites`]),
/// each with how many times it runs under `dialect`.
#[doc(hidden)]
pub fn routine_calls<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
    synonyms: &ScriptSynonyms,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<RoutineCall<'a>> {
    // The `EXEC` the statement runs: itself, or the one whose rows a T-SQL
    // `INSERT … EXEC` inserts.
    let exec = stmt.insert_exec().unwrap_or(stmt);
    let mut out: Vec<RoutineCall<'a>> = own_call(exec, source, synonyms)
        .map(|made| RoutineCall {
            node: stmt.node_id(),
            ..made.call
        })
        .into_iter()
        .collect();
    // The expressions the statement evaluates once: its own call's
    // arguments, a value it assigns once as a statement.
    let mut once: Vec<Span> = out
        .iter()
        .flat_map(|call| {
            call.arguments
                .iter()
                .filter_map(|(_, value)| value.map(AstExpr::span))
        })
        .collect();
    once.extend(
        statement_writes(stmt, source)
            .named
            .iter()
            .flat_map(|(_, value)| value.evaluated_once())
            .map(AstExpr::span),
    );
    let mut sites = ExprSites::default();
    statement_sites(stmt, false, &mut sites);
    out.extend(expression_calls(sites.calls, &once, source, dialect));
    with_held_runs(out)
}

/// A call a statement makes itself ([`calls_of`]).
pub struct StatementCall<'a> {
    pub call: RoutineCall<'a>,
    pub kind: crate::facts::reasoning::CallSiteKind,
    /// The span of its argument list.
    pub args_span: Option<Span>,
    /// The `EXEC`, where the call's name is that of the variable whose value
    /// names the procedure (`EXEC @p …`).
    pub by_variable: Option<&'a crate::ast::AstMssqlExec>,
}

impl<'a> StatementCall<'a> {
    /// This call, made by the statement at `statement`, as a site whose callee
    /// may run an argument: of the routine it names, or of `callee` where a
    /// variable names it. `parameters` are those of the routine whose body
    /// holds the statement.
    pub fn site<'c>(
        &'c self,
        statement: Span,
        callee: Option<&'c [IdentKey]>,
        parameters: &'c [IdentKey],
    ) -> crate::facts::reasoning::CallSite<'c> {
        crate::facts::reasoning::CallSite {
            statement,
            span: self.call.span,
            callee_name_span: self.call.name,
            callee,
            args_span: self.args_span,
            args: &self.call.arguments,
            node_id: self.call.node,
            kind: self.kind,
            parameters,
        }
    }
}

/// The call `stmt` is: T-SQL's `EXEC p …` (not one that runs SQL text,
/// [`sql_run`]) or `CALL p(…)`.
pub fn own_call<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
    synonyms: &ScriptSynonyms,
) -> Option<StatementCall<'a>> {
    use crate::ast::{AstExecTarget, AstRun};
    use crate::facts::reasoning::CallSiteKind;
    let call = |name, args: &'a Result<Vec<crate::ast::AstCallArg>, crate::ast::UnreadText>| {
        RoutineCall {
            node: stmt.node_id(),
            name,
            // An argument list not read has no typed argument.
            arguments: args
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|arg| (arg.name.as_ref().map(|name| name.span), Some(&arg.value)))
                .collect(),
            table: false,
            span: stmt.span(),
            runs: crate::statement_runs::SiteRuns::Once,
            evaluation: None,
        }
    };
    match stmt.run()? {
        AstRun::Exec(exec) => {
            let name = exec.called_name_span()?;
            if sql_run(stmt, source, synonyms).is_some() {
                return None;
            }
            Some(StatementCall {
                call: call(name, &exec.args),
                kind: CallSiteKind::MssqlExec,
                args_span: exec.args_span,
                by_variable: match exec.target {
                    AstExecTarget::Variable { .. } => Some(exec),
                    AstExecTarget::Procedure { .. } | AstExecTarget::Text => None,
                },
            })
        }
        AstRun::Call(made) => Some(StatementCall {
            call: call(made.name, made.args),
            kind: CallSiteKind::Call,
            args_span: made.args_span,
            by_variable: None,
        }),
        AstRun::Text(_)
        | AstRun::Prepare(_)
        | AstRun::Prepared(_)
        | AstRun::QueryRows(_)
        | AstRun::File(_) => None,
    }
}

/// The calls of functions `stmt`'s expressions make that a routine of a script
/// may answer ([`RoutineCall::names_builtin`]). What a statement
/// in it calls (`crate::flatten::statements_in`) is that statement's.
pub fn function_calls<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
    synonyms: &ScriptSynonyms,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<StatementCall<'a>> {
    let parts: Vec<Span> = crate::flatten::statements_in(stmt)
        .into_iter()
        .map(crate::ast::AstStmt::span)
        .collect();
    let of_a_part = |inner: Span| {
        let holds = |part: &Span| part.start <= inner.start && inner.end <= part.end;
        parts.iter().any(holds)
    };
    routine_calls(stmt, source, synonyms, dialect)
        .into_iter()
        .filter(|call| {
            let own = call.node == stmt.node_id();
            !own && !of_a_part(call.span) && !call.names_builtin(source, dialect)
        })
        .map(|call| StatementCall {
            args_span: Some(Span {
                start: call.name.end,
                end: call.span.end,
            }),
            call,
            kind: crate::facts::reasoning::CallSiteKind::Function,
            by_variable: None,
        })
        .collect()
}

/// The calls of routines `stmt` makes itself: the one it is ([`own_call`]) and
/// those of its expressions ([`function_calls`]).
pub fn calls_of<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
    synonyms: &ScriptSynonyms,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<StatementCall<'a>> {
    own_call(stmt, source, synonyms)
        .into_iter()
        .chain(function_calls(stmt, source, synonyms, dialect))
        .collect()
}

/// The session variables ([`SessionVariables`]) of `dialect`'s that
/// `stmts`, of `source`, assign, by key ([`variable_key`]).
pub fn session_variables_assigned<'a>(
    stmts: impl IntoIterator<Item = &'a crate::ast::AstStmt>,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<IdentKey> {
    let session = SessionVariables::of(dialect);
    let mut out: Vec<IdentKey> = Vec::new();
    for stmt in stmts {
        let marked = session.marks_assigned(stmt);
        for (written, _) in assigned_values(stmt, source, dialect).named {
            let written = crate::ir::utils::slice_span(source, written).unwrap_or_default();
            let key = variable_key(written);
            if session.names_session(written, marked) && !out.contains(&key) {
                out.push(key);
            }
        }
    }
    out
}

/// The session variables ([`SessionVariables`]) of `dialect`'s that the
/// calls `stmt` makes may set, by key ([`variable_key`]): a procedure's
/// (the statement's own, or a table call the dialect may run one by), or a
/// function's where the dialect's functions may set one
/// (`routine_calls`), what `writes` says the routine named so, as
/// written, sets (none for a routine nothing the run reads defines). A
/// routine whose name the statement computes where it runs is none its
/// written name names: the script's paths resolve it.
pub fn session_variables_called(
    stmt: &crate::ast::AstStmt,
    sql: &str,
    synonyms: &ScriptSynonyms,
    dialect: &dyn crate::dialect::Dialect,
    writes: &dyn Fn(&str) -> Vec<IdentKey>,
) -> Vec<IdentKey> {
    let set_by_functions = SessionVariables::of(dialect).set_by_functions();
    let computed = called_by_value(stmt).is_some();
    let mut set: Vec<IdentKey> = Vec::new();
    for call in routine_calls(stmt, sql, synonyms, dialect) {
        let own = call.node == stmt.node_id();
        let by_form =
            own || (call.table && dialect.table_calls_may_run_procedures()) || set_by_functions;
        if !by_form || (own && computed) {
            continue;
        }
        let name = crate::ir::utils::slice_span(sql, call.name).unwrap_or_default();
        for key in writes(name) {
            if !set.contains(&key) {
                set.push(key);
            }
        }
    }
    set
}

/// The value a statement gives a variable ([`assigned_values`]).
#[derive(Debug, Clone)]
pub enum AssignedValue<'a> {
    /// Written in the statement.
    Written(&'a AstExpr),
    /// A value a query gives the variable from the row it returns, for
    /// each row it returns.
    Selected(SelectedValue<'a>),
    /// Not written in the statement.
    Read(ValueRead),
}

/// The value a query gives a variable from a row it returns.
#[derive(Debug, Clone)]
pub struct SelectedValue<'a> {
    /// Its place in the row; `None` where it is no column of it (MySQL's
    /// `@v := …` in an expression).
    pub place: Option<usize>,
    /// The expressions it is one of, each with how many times the query
    /// evaluates it: one, or that of each list the rows are given from
    /// ([`crate::ast::AstQuery::row_lists`]).
    pub one_of: Vec<(&'a AstExpr, SelectedRows)>,
    /// How many times the variable is assigned.
    pub rows: SelectedRows,
}

impl<'a> AssignedValue<'a> {
    /// The expressions the statement writes that the value is one of; none
    /// where it writes none.
    pub fn exprs(&self) -> Vec<&'a AstExpr> {
        match self {
            AssignedValue::Written(expr) => vec![expr],
            AssignedValue::Selected(value) => value.one_of.iter().map(|(expr, _)| *expr).collect(),
            AssignedValue::Read(_) => Vec::new(),
        }
    }

    /// The expressions of the value the statement evaluates once.
    fn evaluated_once(&self) -> Vec<&'a AstExpr> {
        match self {
            AssignedValue::Written(expr) => vec![expr],
            AssignedValue::Selected(value) => value
                .one_of
                .iter()
                .filter(|(_, rows)| *rows == SelectedRows::One)
                .map(|(expr, _)| *expr)
                .collect(),
            AssignedValue::Read(_) => Vec::new(),
        }
    }
}

/// How many times a query assigns a value of its row to a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedRows {
    /// Once: it gives a row whatever its sources hold
    /// ([`SelectedRows::of_query`]).
    One,
    /// Once for each row its `FROM` gives, in turn: none, one or many. Where
    /// it gives none, the variable keeps the value it had.
    Each,
}

/// Whether `select`, of `source` read as `dialect` reads it, gives one row
/// whatever its source gives: its list aggregates every row of that.
pub fn aggregates_to_one_row(
    select: &crate::ast::AstSelect,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> bool {
    use crate::ast::{AstProjectionKind, ProjectionItemKind};
    let AstProjectionKind::Columns(items) = &select.projection.kind else {
        return false;
    };
    let catalog = dialect_catalog(dialect);
    let aggregates = |item: &crate::ast::ProjectionItem| {
        let ProjectionItemKind::SelectItem(item) = &item.kind else {
            return false;
        };
        let (mut found, mut windowed) = (false, false);
        walk_expr_parts(&item.expr, &mut |part| match part {
            ExprPart::Call(call) => {
                found |= source
                    .get(call.name.start as usize..call.name.end as usize)
                    .and_then(call_name)
                    .and_then(|name| catalog.lookup(name.as_str()))
                    .is_some_and(|id| catalog.is_aggregate_shape(id));
            }
            ExprPart::Windowed => windowed = true,
            ExprPart::Statement(_)
            | ExprPart::Column(_)
            | ExprPart::Unread(_)
            | ExprPart::Identifier(_)
            | ExprPart::Conditional(_)
            | ExprPart::Operand(_)
            | ExprPart::Assigned { .. } => {}
        });
        found && !windowed
    };
    SelectedRows::once_from_a_row(select) && items.iter().any(|item| aggregates(item))
}

impl SelectedRows {
    /// How many times `select` gives a row, evaluating its list: once where
    /// it has no clause that could leave it no row (`SELECT f() LIMIT 0`)
    /// or many: a source, a filter, a grouping or a limit.
    pub fn of(select: &crate::ast::AstSelect) -> Self {
        let one_row = select.from.is_empty()
            && select.where_clause.is_none()
            && Self::once_from_a_row(select);
        match one_row {
            true => SelectedRows::One,
            false => SelectedRows::Each,
        }
    }

    /// How many times `query` gives what its `INTO` names a value: once where
    /// one `SELECT` or `VALUES` of it surely gives a row and no operator or
    /// limit of the whole may leave that out.
    pub fn of_query(query: &crate::ast::AstQuery) -> Self {
        use crate::ast::{AstQuery, AstSetOpKind};
        let sure = match query {
            AstQuery::Select(select) => return Self::of(select),
            AstQuery::Values(values) => {
                values.limit.is_none()
                    && values.offset.is_none()
                    && values.fetch_clause_span.is_none()
            }
            AstQuery::Set(set) => {
                set.limit.is_none()
                    && set.offset.is_none()
                    && set.fetch_clause_span.is_none()
                    && set.rest.iter().all(|branch| match branch.op {
                        AstSetOpKind::Union => true,
                        AstSetOpKind::Intersect | AstSetOpKind::Except | AstSetOpKind::Minus => {
                            false
                        }
                    })
                    && set
                        .queries()
                        .any(|query| Self::of_query(query) == SelectedRows::One)
            }
            AstQuery::Pipe(_) => false,
        };
        match sure {
            true => SelectedRows::One,
            false => SelectedRows::Each,
        }
    }

    /// Whether `select` gives a row of its list for each it reads: no grouping,
    /// no limit and no later filter is written.
    fn once_from_a_row(select: &crate::ast::AstSelect) -> bool {
        select.group_by.is_none()
            && select.having.is_none()
            && select.qualify.is_none()
            && select.connect_by.is_none()
            && select.top.is_none()
            && select.limit.is_none()
            && select.offset.is_none()
            && select.fetch_clause_span.is_none()
            && select.outer_tail.is_none()
    }
}

/// Where a value a statement gives a variable comes from where it does not
/// write it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueRead {
    /// A row a query returns: `FETCH … INTO`, `EXECUTE … INTO`, a loop's
    /// variable, `SET (a, b) = …`, a value a `SELECT` gives from its row,
    /// T-SQL's `UPDATE … SET @v = …`, PL/pgSQL's `RETURNING … INTO v`.
    Data,
    /// What a routine called gives back: an `EXEC` argument passed
    /// `OUTPUT`, the variable of `EXEC @rc = p`, a variable passed to
    /// `CALL`, which an `OUT` or `INOUT` parameter writes, the variable of
    /// Snowflake's `CALL … INTO :v`. `marked`: the call marks the variable
    /// as one it gives back (T-SQL's `OUTPUT`, `EXEC @rc = p`).
    Routine { marked: bool },
    /// An element of the variable, assigned: the rest is not known.
    Element,
    /// What the server gives of its own state: `GET DIAGNOSTICS`, the name
    /// of the portal PL/pgSQL's `OPEN c FOR …` opens.
    Status,
}

/// What a statement writes of the variables ([`assigned_values`]): each
/// it names. Text of it the parser did not read writes none.
#[derive(Debug, Clone)]
pub struct VariableWrites<'a> {
    /// Each variable it writes, by the span of its name, with its value.
    pub named: Vec<(Span, AssignedValue<'a>)>,
    /// Whose child job the statement its value holds runs as (`ASYNC
    /// (…)`), which `AWAIT` waits for.
    pub child_job: Option<ChildJob>,
}

/// Whose child job a statement Snowflake's `ASYNC (…)` holds runs as
/// ([`VariableWrites::child_job`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildJob {
    /// The `RESULTSET` named at this span, assigned the `ASYNC` value.
    Held(Span),
    /// None: `ASYNC (…)` written as a statement, which only `AWAIT ALL`
    /// waits for.
    Unheld,
}

impl<'a> VariableWrites<'a> {
    /// The writes `named`.
    fn named(named: Vec<(Span, AssignedValue<'a>)>) -> Self {
        Self {
            named,
            child_job: None,
        }
    }

    /// These writes, the value of the variable named at `name` run as a
    /// child job where `async_span` is written.
    fn job(self, name: Span, async_span: Option<Span>) -> Self {
        Self {
            child_job: async_span.map(|_| ChildJob::Held(name)).or(self.child_job),
            ..self
        }
    }
}

/// What `stmt` writes of the variables it can name ([`VariableWrites`]):
/// each variable it assigns, by the span of its name, with its value,
/// written in a `DECLARE` default (`DEFAULT …`, `:= …`, `= …`),
/// Snowflake's `LET v := …`, an assignment `v := …`, `SET v = …` (T-SQL's
/// and MySQL's `SET @v = …`, and MySQL's local `SET v = …`, too); given by
/// a `SELECT` that assigns one; or read from where the statement does not
/// write it ([`ValueRead`]): each one `FETCH … INTO`, `EXECUTE … INTO`,
/// `SELECT … INTO` or PL/pgSQL's `RETURNING … INTO` writes a row into,
/// T-SQL's `UPDATE … SET @v = …` and `MERGE`'s, a T-SQL `EXEC` argument
/// passed `OUTPUT` and the variable of `EXEC @rc = p`, a variable passed to
/// `CALL`, a `FOR` or `FOREACH` loop's variable, each variable `SET (a, b)
/// = …` sets from one value, a variable an element of which is assigned,
/// each `GET DIAGNOSTICS` target and the cursor variable of PL/pgSQL's
/// `OPEN c FOR …`. Text the parser did not read (a statement not read,
/// arguments not read, T-SQL's `EXECUTE AS … WITH COOKIE INTO @v`) writes
/// none.
pub fn assigned_values<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> VariableWrites<'a> {
    let mut writes = statement_writes(stmt, source);
    let mut sites = ExprSites::default();
    statement_sites(stmt, false, &mut sites);
    let assigned = expressions_assign(sites, &writes.named, source, dialect);
    writes.named.extend(assigned);
    writes
}

/// The variables the expressions of `stmt` assign ([`assigned_values`]),
/// whatever the statement: MySQL's `@v := value`.
pub fn assigned_in_expressions<'a>(
    stmt: &'a crate::ast::AstStmt,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<(Span, AssignedValue<'a>)> {
    let mut sites = ExprSites::default();
    statement_sites(stmt, false, &mut sites);
    if sites.assignments.is_empty() {
        return Vec::new();
    }
    let own = statement_writes(stmt, source).named;
    expressions_assign(sites, &own, source, dialect)
}

/// The assignments of `sites`, a statement's that itself writes `own`. An
/// expression assigns its variable each time it is evaluated: once where the
/// statement evaluates it once, else none, once or many times ([`site_runs`],
/// [`held_runs`]).
fn expressions_assign<'a>(
    sites: ExprSites<'a>,
    own: &[(Span, AssignedValue<'a>)],
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<(Span, AssignedValue<'a>)> {
    use crate::statement_runs::SiteRuns;
    if sites.assignments.is_empty() {
        return Vec::new();
    }
    let once: Vec<Span> = own
        .iter()
        .flat_map(|(_, value)| value.evaluated_once())
        .map(AstExpr::span)
        .collect();
    let holds = |outer: Span, inner: Span| outer.start <= inner.start && inner.end <= outer.end;
    let calls = with_held_runs(expression_calls(sites.calls, &once, source, dialect));
    sites
        .assignments
        .into_iter()
        .filter_map(|found| {
            let name = named_variable(found.target, source)?;
            let span = found.target.span();
            let own = site_runs(
                found.nested,
                found.rows,
                found.conditional,
                found.operand,
                once.iter().any(|within| holds(*within, span)),
                dialect,
            );
            Some((
                name,
                match held_runs(span, own, &calls) {
                    SiteRuns::Once => AssignedValue::Written(found.value),
                    SiteRuns::MayNotRun | SiteRuns::PerRow => {
                        AssignedValue::Selected(SelectedValue {
                            place: None,
                            one_of: vec![(found.value, SelectedRows::Each)],
                            rows: SelectedRows::Each,
                        })
                    }
                },
            ))
        })
        .collect()
}

/// Whose child job the statement `stmt`'s value holds runs as
/// ([`VariableWrites::child_job`]), read without walking its expressions.
pub(crate) fn child_job(stmt: &crate::ast::AstStmt, source: &str) -> Option<ChildJob> {
    statement_writes(stmt, source).child_job
}

/// The variables `stmt` writes as a statement ([`assigned_values`]).
fn statement_writes<'a>(stmt: &'a crate::ast::AstStmt, source: &str) -> VariableWrites<'a> {
    use crate::ast::AstStmt;
    match stmt {
        AstStmt::Declare { variables, .. } => variables.iter().fold(
            VariableWrites::named(
                variables
                    .iter()
                    .filter_map(|variable| {
                        Some((
                            variable.name.span,
                            AssignedValue::Written(variable.default_expr.as_deref()?),
                        ))
                    })
                    .collect(),
            ),
            |writes, variable| writes.job(variable.name.span, variable.async_span),
        ),
        AstStmt::Let {
            name,
            expr,
            async_span,
            ..
        } => VariableWrites::named(vec![(name.span, AssignedValue::Written(expr))])
            .job(name.span, *async_span),
        AstStmt::Assign {
            name_span,
            subscript_span,
            expr,
            async_span,
            ..
        } => {
            // An element assigned leaves the variable a value not known here.
            let value = match subscript_span {
                None => AssignedValue::Written(expr),
                Some(_) => AssignedValue::Read(ValueRead::Element),
            };
            VariableWrites::named(vec![(*name_span, value)]).job(*name_span, *async_span)
        }
        AstStmt::Async { .. } => VariableWrites {
            named: Vec::new(),
            child_job: Some(ChildJob::Unheld),
        },
        AstStmt::SetVariable {
            variable_names,
            values,
            ..
        } => VariableWrites::named(match variable_names.len() == values.len() {
            true => variable_names
                .iter()
                .zip(values)
                .map(|(name, value)| (name.span, AssignedValue::Written(value)))
                .collect(),
            false => variable_names
                .iter()
                .map(|name| (name.span, AssignedValue::Read(ValueRead::Data)))
                .collect(),
        }),
        AstStmt::Query(query) => VariableWrites::named(query_assigned_values(query)),
        // T-SQL `RECEIVE`'s `@v = expression`: a value of the message it
        // takes.
        AstStmt::MssqlReceive(receive) => VariableWrites::named(projection_assigned_values(
            &receive.columns,
            SelectedRows::Each,
        )),
        // The `INTO` targets read.
        AstStmt::FetchCursor { into_targets, .. } => VariableWrites::named(
            into_targets
                .iter()
                .map(|target| (target.span, AssignedValue::Read(ValueRead::Data)))
                .collect(),
        ),
        AstStmt::ExecuteImmediate { into_vars, .. } => VariableWrites::named(
            into_vars
                .iter()
                .map(|target| (*target, AssignedValue::Read(ValueRead::Data)))
                .collect(),
        ),
        AstStmt::MssqlExec(exec) => {
            // An argument written with a modifier after its value (`OUTPUT`,
            // `OUT`; `READONLY` passes a table, never text) holds a variable
            // the procedure may write. Arguments not read pass none.
            let args: &[crate::ast::AstCallArg] = exec.args.as_deref().unwrap_or_default();
            VariableWrites::named(
                exec.return_var_span
                    .into_iter()
                    .chain(args.iter().filter_map(|arg| {
                        if !arg.is_passed_back() {
                            return None;
                        }
                        named_variable(&arg.value, source)
                    }))
                    .map(|name| {
                        (
                            name,
                            AssignedValue::Read(ValueRead::Routine { marked: true }),
                        )
                    })
                    .collect(),
            )
        }
        // Any variable passed may be an `OUT` or `INOUT` parameter's;
        // arguments not read pass none. The `INTO` variable takes the
        // return value.
        AstStmt::Call { args, into, .. } => VariableWrites::named(
            args.as_deref()
                .unwrap_or_default()
                .iter()
                .filter_map(|arg| named_variable(&arg.value, source))
                .chain(into.map(|into| into.variable))
                .map(|name| {
                    (
                        name,
                        AssignedValue::Read(ValueRead::Routine { marked: false }),
                    )
                })
                .collect(),
        ),
        AstStmt::For(stmt) => VariableWrites::named(
            stmt.loop_var_span
                .iter()
                .chain(&stmt.more_targets)
                .map(|&span| (span, AssignedValue::Read(ValueRead::Data)))
                .collect(),
        ),
        AstStmt::ForEach(stmt) => VariableWrites::named(vec![(
            stmt.loop_var_span,
            AssignedValue::Read(ValueRead::Data),
        )]),
        AstStmt::MysqlSet(set) => {
            use crate::ast::{AstMysqlSetKind, AstMysqlSetTarget};
            VariableWrites::named(match &set.kind {
                AstMysqlSetKind::Assignments(assignments) => assignments
                    .iter()
                    .filter_map(|assignment| match assignment.target {
                        // A user variable, or a local one (a system variable
                        // written without a scope is spelt the same; no
                        // statement runs its text).
                        AstMysqlSetTarget::UserVar { name_span }
                        | AstMysqlSetTarget::System {
                            scope_span: None,
                            name_span,
                        } => Some((name_span, AssignedValue::Written(assignment.value.as_ref()))),
                        AstMysqlSetTarget::SystemAtAt { .. }
                        | AstMysqlSetTarget::System {
                            scope_span: Some(_),
                            ..
                        } => None,
                    })
                    .collect(),
                // Assign no variable.
                AstMysqlSetKind::Names(_)
                | AstMysqlSetKind::CharacterSet(_)
                | AstMysqlSetKind::Password(_)
                | AstMysqlSetKind::Role(_)
                | AstMysqlSetKind::DefaultRole(_)
                | AstMysqlSetKind::Transaction(_) => Vec::new(),
            })
        }
        AstStmt::Update(update) => VariableWrites::named(
            set_variables(&update.set_assignments)
                .chain(returned_into(update.returning.as_ref()))
                .collect(),
        ),
        AstStmt::Insert(insert) => {
            VariableWrites::named(returned_into(insert.returning.as_ref()).collect())
        }
        AstStmt::Delete(delete) => {
            VariableWrites::named(returned_into(delete.returning.as_ref()).collect())
        }
        AstStmt::Merge(merge) => VariableWrites::named(
            merge
                .clauses
                .iter()
                .flat_map(|clause| match &clause.action {
                    crate::ast::AstMergeActionKind::UpdateSet { assignments, .. } => {
                        set_variables(assignments).collect()
                    }
                    crate::ast::AstMergeActionKind::DoNothing { .. }
                    | crate::ast::AstMergeActionKind::UpdateAllByName { .. }
                    | crate::ast::AstMergeActionKind::UpdateSetStar { .. }
                    | crate::ast::AstMergeActionKind::Delete { .. }
                    | crate::ast::AstMergeActionKind::InsertAllByName { .. }
                    | crate::ast::AstMergeActionKind::InsertStar { .. }
                    | crate::ast::AstMergeActionKind::InsertRow { .. }
                    | crate::ast::AstMergeActionKind::InsertDefaultValues { .. }
                    | crate::ast::AstMergeActionKind::InsertValues { .. }
                    | crate::ast::AstMergeActionKind::Unread(_) => Vec::new(),
                })
                .chain(returned_into(merge.returning.as_ref()))
                .collect(),
        ),
        AstStmt::GetDiagnostics { targets, .. } => VariableWrites::named(
            targets
                .iter()
                .map(|target| (*target, AssignedValue::Read(ValueRead::Status)))
                .collect(),
        ),
        // `OPEN c FOR …` names, where `c` holds no name yet, the portal it
        // opens in `c`.
        AstStmt::OpenCursor {
            cursor_name_span,
            for_span,
            ..
        } => VariableWrites::named(
            for_span
                .map(|_| (*cursor_name_span, AssignedValue::Read(ValueRead::Status)))
                .into_iter()
                .collect(),
        ),
        // `WITH COOKIE INTO @v` is kept as text not read, which writes
        // nothing; `WITH NO REVERT` writes none.
        AstStmt::MssqlExecuteAs(_) => VariableWrites::named(Vec::new()),
        // Text not read writes nothing.
        AstStmt::OpaqueContent { .. }
        | AstStmt::Error { .. }
        | AstStmt::ClauseFragment { .. }
        | AstStmt::JinjaPlaceholder { .. }
        | AstStmt::JinjaConditionalStmt(_) => VariableWrites::named(Vec::new()),
        // Write no variable of the scope they stand in: a body's statements
        // are read on their own, a routine's variables are its own, and
        // MySQL's `DO @v := …` writes a user variable, never a local one.
        AstStmt::Use(_)
        | AstStmt::PgSet(_)
        | AstStmt::Perform(_)
        | AstStmt::MssqlRevert { .. }
        | AstStmt::MssqlSetuser(_)
        | AstStmt::PgDiscard(_)
        | AstStmt::GoBatchSeparator { .. }
        | AstStmt::SqlcmdCommand { .. }
        | AstStmt::Reconfigure { .. }
        | AstStmt::MssqlServerCommand { .. }
        | AstStmt::MssqlAuditDdl(_)
        | AstStmt::MssqlEventDdl(_)
        | AstStmt::MssqlSecurityObjectDdl(_)
        | AstStmt::MssqlTryCatch(_)
        | AstStmt::MssqlIf(_)
        | AstStmt::MssqlWhile(_)
        | AstStmt::MssqlPrint(_)
        | AstStmt::MssqlThrow(_)
        | AstStmt::MssqlRaiserror(_)
        | AstStmt::MssqlSetOption(_)
        | AstStmt::MysqlUnlockTables(_)
        | AstStmt::MssqlWaitfor(_)
        | AstStmt::MssqlGoto(_)
        | AstStmt::MssqlLabel(_)
        | AstStmt::CreateMssqlTrigger(_)
        | AstStmt::DropTrigger(_)
        | AstStmt::MssqlTriggerState(_)
        | AstStmt::Savepoint(_)
        | AstStmt::MssqlBulkInsert(_)
        | AstStmt::MssqlCreateExternalModel(_)
        | AstStmt::MssqlCreateExternalDataSource(_)
        | AstStmt::MssqlAlterExternalDataSource(_)
        | AstStmt::CreateForeignServer(_)
        | AstStmt::AlterForeignServer(_)
        | AstStmt::MssqlAlterServerConfiguration(_)
        | AstStmt::CreateUserMapping(_)
        | AstStmt::AlterUserMapping(_)
        | AstStmt::DropUserMapping(_)
        | AstStmt::CreateForeignTable(_)
        | AstStmt::ImportForeignSchema(_)
        | AstStmt::MssqlAlterExternalModel(_)
        | AstStmt::MssqlDropExternalModel(_)
        | AstStmt::MssqlCreateVectorIndex(_)
        | AstStmt::CreateTable(_)
        | AstStmt::CreateView(_)
        | AstStmt::CreateDynamicTable(_)
        | AstStmt::CreateTask(_)
        | AstStmt::CreateStage(_)
        | AstStmt::CreateRowAccessPolicy(_)
        | AstStmt::CreateMaskingPolicy(_)
        | AstStmt::CreateNetworkPolicy(_)
        | AstStmt::CreateSessionPolicy(_)
        | AstStmt::CreateAuthenticationPolicy(_)
        | AstStmt::CreateApiIntegration(_)
        | AstStmt::CreateNotificationIntegration(_)
        | AstStmt::CreatePasswordPolicy(_)
        | AstStmt::CreateAggregationPolicy(_)
        | AstStmt::CreateProjectionPolicy(_)
        | AstStmt::CreateStorageIntegration(_)
        | AstStmt::AlterRowAccessPolicy(_)
        | AstStmt::AlterMaskingPolicy(_)
        | AstStmt::AlterNetworkPolicy(_)
        | AstStmt::AlterSessionPolicy(_)
        | AstStmt::AlterSession(_)
        | AstStmt::AlterAuthenticationPolicy(_)
        | AstStmt::AlterUser(_)
        | AstStmt::AlterAccount(_)
        | AstStmt::AlterApiIntegration(_)
        | AstStmt::AlterNotificationIntegration(_)
        | AstStmt::CreateShare(_)
        | AstStmt::AlterShare(_)
        | AstStmt::CreateDatashare(_)
        | AstStmt::AlterDatashare(_)
        | AstStmt::CreateSecurityIntegration(_)
        | AstStmt::AlterSecurityIntegration(_)
        | AstStmt::CreateCatalogIntegration(_)
        | AstStmt::AlterCatalogIntegration(_)
        | AstStmt::CreateMcpServer(_)
        | AstStmt::CreateExternalMcpServer(_)
        | AstStmt::AlterReplicationGroup(_)
        | AstStmt::AlterFailoverGroup(_)
        | AstStmt::AlterPasswordPolicy(_)
        | AstStmt::AlterAggregationPolicy(_)
        | AstStmt::AlterProjectionPolicy(_)
        | AstStmt::AlterStorageIntegration(_)
        | AstStmt::AlterTable(_)
        | AstStmt::AlterView(_)
        | AstStmt::AlterMaterializedView(_)
        | AstStmt::AlterDynamicTable(_)
        | AstStmt::AlterFunction(_)
        | AstStmt::AlterProcedure(_)
        | AstStmt::AlterStage(_)
        | AstStmt::AlterTask(_)
        | AstStmt::Show(_)
        | AstStmt::Describe(_)
        | AstStmt::Truncate(_)
        | AstStmt::Drop(_)
        | AstStmt::DropRowAccessPolicy(_)
        | AstStmt::DropAllRowAccessPolicies(_)
        | AstStmt::DropMaskingPolicy(_)
        | AstStmt::DropNetworkPolicy(_)
        | AstStmt::DropSessionPolicy(_)
        | AstStmt::DropAuthenticationPolicy(_)
        | AstStmt::DropApiIntegration(_)
        | AstStmt::DropNotificationIntegration(_)
        | AstStmt::DropPasswordPolicy(_)
        | AstStmt::DropAggregationPolicy(_)
        | AstStmt::DropProjectionPolicy(_)
        | AstStmt::DropStorageIntegration(_)
        | AstStmt::DropTask(_)
        | AstStmt::CreateWarehouse(_)
        | AstStmt::AlterWarehouse(_)
        | AstStmt::DropWarehouse(_)
        | AstStmt::CreatePipe(_)
        | AstStmt::AlterPipe(_)
        | AstStmt::DropPipe(_)
        | AstStmt::CreateTag(_)
        | AstStmt::AlterTag(_)
        | AstStmt::UndropTag(_)
        | AstStmt::CreateFileFormat(_)
        | AstStmt::AlterFileFormat(_)
        | AstStmt::CreateSecret(_)
        | AstStmt::AlterSecret(_)
        | AstStmt::CreateNetworkRule(_)
        | AstStmt::AlterNetworkRule(_)
        | AstStmt::CreateResourceMonitor(_)
        | AstStmt::AlterResourceMonitor(_)
        | AstStmt::CreateComputePool(_)
        | AstStmt::AlterComputePool(_)
        | AstStmt::CreateGitRepository(_)
        | AstStmt::AlterGitRepository(_)
        | AstStmt::CreateImageRepository(_)
        | AstStmt::AlterImageRepository(_)
        | AstStmt::CreateStreamlit(_)
        | AstStmt::AlterStreamlit(_)
        | AstStmt::CreateService(_)
        | AstStmt::AlterService(_)
        | AstStmt::CreateNotebook(_)
        | AstStmt::CreateSnapshot(_)
        | AstStmt::CreateClassInstance(_)
        | AstStmt::AlterSnapshot(_)
        | AstStmt::CreateContact(_)
        | AstStmt::AlterContact(_)
        | AstStmt::AlterNotebook(_)
        | AstStmt::CreateSemanticView(_)
        | AstStmt::AlterSemanticView(_)
        | AstStmt::CreateCortexSearchService(_)
        | AstStmt::AlterCortexSearchService(_)
        | AstStmt::CreateApplication(_)
        | AstStmt::AlterApplication(_)
        | AstStmt::CreateApplicationPackage(_)
        | AstStmt::AlterApplicationPackage(_)
        | AstStmt::CreateListing(_)
        | AstStmt::AlterListing(_)
        | AstStmt::CreateManagedAccount(_)
        | AstStmt::CreateAccount(_)
        | AstStmt::StageFileCommand(_)
        | AstStmt::CreateAlert(_)
        | AstStmt::AlterAlert(_)
        | AstStmt::CreateJoinPolicy(_)
        | AstStmt::AlterJoinPolicy(_)
        | AstStmt::DropJoinPolicy(_)
        | AstStmt::CreateDataMetricFunction(_)
        | AstStmt::CreateReplicationFailoverGroup(_)
        | AstStmt::CreateExternalAccessIntegration(_)
        | AstStmt::AlterExternalAccessIntegration(_)
        | AstStmt::DropExternalAccessIntegration(_)
        | AstStmt::CreateStream(_)
        | AstStmt::AlterStream(_)
        | AstStmt::DropStream(_)
        | AstStmt::CreateDatabase(_)
        | AstStmt::AlterDatabase(_)
        | AstStmt::DropDatabase(_)
        | AstStmt::UndropDatabase(_)
        | AstStmt::CreateSchema(_)
        | AstStmt::AlterSchema(_)
        | AstStmt::DropSchema(_)
        | AstStmt::UndropSchema(_)
        | AstStmt::UndropTable(_)
        | AstStmt::UndropType(_)
        | AstStmt::ReplaceInto(_)
        | AstStmt::MultiInsert(_)
        | AstStmt::Explain(_)
        | AstStmt::PsqlGexec(_)
        | AstStmt::MysqlDo(_)
        | AstStmt::ExecuteTask(_)
        | AstStmt::MysqlCreateLoadableFunction(_)
        | AstStmt::MysqlAdmin(_)
        | AstStmt::CreateIndex(_)
        | AstStmt::CreateSynonym(_)
        | AstStmt::CommentOn(_)
        | AstStmt::DoBlock(_)
        | AstStmt::Vacuum(_)
        | AstStmt::AnalyzeStmt(_)
        | AstStmt::UpdateStatistics(_)
        | AstStmt::CreateStatistics(_)
        | AstStmt::DropStatistics(_)
        | AstStmt::AlterStatistics(_)
        | AstStmt::CreateType(_)
        | AstStmt::AlterType(_)
        | AstStmt::CreateExtension(_)
        | AstStmt::CreateSequence(_)
        | AstStmt::AlterSequence(_)
        | AstStmt::CreatePgTrigger(_)
        | AstStmt::PgCreateEventTrigger(_)
        | AstStmt::PgAlterEventTrigger(_)
        | AstStmt::AlterPgTrigger(_)
        | AstStmt::CreateDomain(_)
        | AstStmt::AlterDomain(_)
        | AstStmt::DropDomain(_)
        | AstStmt::CreatePgPolicy(_)
        | AstStmt::AlterPgPolicy(_)
        | AstStmt::DropPgPolicy(_)
        | AstStmt::AlterIndex(_)
        | AstStmt::Reindex(_)
        | AstStmt::PgPrepare(_)
        | AstStmt::PgExecute(_)
        | AstStmt::PgDeallocate(_)
        | AstStmt::PgCopy(_)
        | AstStmt::Refresh(_)
        | AstStmt::PgListen(_)
        | AstStmt::PgNotify(_)
        | AstStmt::PgUnlisten(_)
        | AstStmt::PgLockTable(_)
        | AstStmt::PgCreateRule(_)
        | AstStmt::MssqlCreateRule(_)
        | AstStmt::PgCreateAggregate(_)
        | AstStmt::PgCreateOperator(_)
        | AstStmt::PgAlterSystem(_)
        | AstStmt::PgAlterTablespace(_)
        | AstStmt::PgDropOwned(_)
        | AstStmt::PgReassignOwned(_)
        | AstStmt::PgCluster(_)
        | AstStmt::PgPublication(_)
        | AstStmt::PgSubscription(_)
        | AstStmt::CreatePrincipal(_)
        | AstStmt::AlterPrincipal(_)
        | AstStmt::DropPrincipal(_)
        | AstStmt::PgDropExtension(_)
        | AstStmt::PgAlterExtension(_)
        | AstStmt::PgAlterRule(_)
        | AstStmt::PgDropRule(_)
        | AstStmt::PgAlterTableTriggerState(_)
        | AstStmt::PgDropSequence(_)
        | AstStmt::PgDropType(_)
        | AstStmt::PgDropIndex(_)
        | AstStmt::PgCreateTablespace(_)
        | AstStmt::PgDropTablespace(_)
        | AstStmt::BqExportData(_)
        | AstStmt::DbxCommand(_)
        | AstStmt::BqLoadData(_)
        | AstStmt::MysqlLoadData(_)
        | AstStmt::MysqlRenameTable(_)
        | AstStmt::CreateEvent(_)
        | AstStmt::AlterEvent(_)
        | AstStmt::CreateMysqlTrigger(_)
        | AstStmt::BqAssert(_)
        | AstStmt::BqCreateSnapshotTable(_)
        | AstStmt::BqDropSnapshotTable(_)
        | AstStmt::BqCreateSearchIndex(_)
        | AstStmt::BqDropSearchIndex(_)
        | AstStmt::BqCreateVectorIndex(_)
        | AstStmt::BqDropVectorIndex(_)
        | AstStmt::BqAlterVectorIndex(_)
        | AstStmt::BqCreateModel(_)
        | AstStmt::BqAlterModel(_)
        | AstStmt::BqExportModel(_)
        | AstStmt::BqDropModel(_)
        | AstStmt::Optimize(_)
        | AstStmt::DescribeHistory(_)
        | AstStmt::Restore(_)
        | AstStmt::MssqlBackup(_)
        | AstStmt::MssqlRestore(_)
        | AstStmt::MssqlDbcc(_)
        | AstStmt::MssqlKeyManagement(_)
        | AstStmt::MssqlSecurityPolicy(_)
        | AstStmt::MssqlKeyBackup(_)
        | AstStmt::MssqlAssembly(_)
        | AstStmt::MssqlAddSignature(_)
        | AstStmt::MssqlAlterServiceMasterKey(_)
        | AstStmt::PgAlterDefaultPrivileges(_)
        | AstStmt::CacheTable(_)
        | AstStmt::UncacheTable(_)
        | AstStmt::RepairTable(_)
        | AstStmt::CreateCatalog(_)
        | AstStmt::AlterCatalog(_)
        | AstStmt::DropCatalog(_)
        | AstStmt::CreateVolume(_)
        | AstStmt::AlterVolume(_)
        | AstStmt::DropVolume(_)
        | AstStmt::CreateExternalLocation(_)
        | AstStmt::AlterExternalLocation(_)
        | AstStmt::DropExternalLocation(_)
        | AstStmt::CreateStorageCredential(_)
        | AstStmt::AlterStorageCredential(_)
        | AstStmt::DropStorageCredential(_)
        | AstStmt::CreateConnection(_)
        | AstStmt::AlterConnection(_)
        | AstStmt::DropConnection(_)
        | AstStmt::CreateFlow(_)
        | AstStmt::CreateExternalTable(_)
        | AstStmt::CreateExternalSchema(_)
        | AstStmt::PipeChain { .. }
        | AstStmt::Block(_)
        | AstStmt::If(_)
        | AstStmt::CaseStmt(_)
        | AstStmt::DeclareTable { .. }
        | AstStmt::DeclareCursor { .. }
        | AstStmt::LetCursor { .. }
        | AstStmt::Return { .. }
        | AstStmt::Raise { .. }
        | AstStmt::Signal { .. }
        | AstStmt::Resignal { .. }
        | AstStmt::DeclareCondition { .. }
        | AstStmt::DeclareHandler(_)
        | AstStmt::While(_)
        | AstStmt::Repeat(_)
        | AstStmt::Loop(_)
        | AstStmt::Await { .. }
        | AstStmt::Cancel { .. }
        | AstStmt::Break { .. }
        | AstStmt::Continue { .. }
        | AstStmt::Null { .. }
        | AstStmt::CloseCursor { .. }
        | AstStmt::CreateProcedure(_)
        | AstStmt::CreateFunction(_)
        | AstStmt::CreateTableFunction(_)
        | AstStmt::ExecuteImmediateFrom(_)
        | AstStmt::CreateExternalFunction(_)
        | AstStmt::BeginTransaction { .. }
        | AstStmt::Commit { .. }
        | AstStmt::Rollback { .. }
        | AstStmt::CopyIntoTable { .. }
        | AstStmt::CopyIntoLocation { .. }
        | AstStmt::Unload { .. }
        | AstStmt::RedshiftCopy { .. }
        | AstStmt::Grant(_)
        | AstStmt::Revoke(_)
        | AstStmt::Deny(_)
        | AstStmt::AlterAuthorization(_) => VariableWrites::named(Vec::new()),
    }
}

/// The variable `expr` is, written alone (`@v`, `:v`, `v`), by the span of
/// its name; `None` for any other expression and a session variable.
/// The span of the variable `expr`, of `source`, is, where it is one.
pub fn named_variable(expr: &AstExpr, source: &str) -> Option<Span> {
    match expr.text_node(source) {
        TextNode::Variable {
            name: Some(name),
            session: false,
        } => Some(name),
        TextNode::String(_)
        | TextNode::Fixed(_)
        | TextNode::Grouped(_)
        | TextNode::Choice(_)
        | TextNode::Converted(..)
        | TextNode::Joined { .. }
        | TextNode::Typed(..)
        | TextNode::Call { .. }
        | TextNode::Variable { name: None, .. }
        | TextNode::Variable { session: true, .. }
        | TextNode::Other => None,
    }
}

/// The variable `expr`, of `source`, is written alone (`$v`, `:v`, `@v`,
/// `v`), by the span of its name, with whether it is a session variable;
/// `None` for any other expression.
pub(crate) fn written_variable(expr: &AstExpr, source: &str) -> Option<(Span, bool)> {
    match expr.text_node(source) {
        TextNode::Variable {
            name: Some(name),
            session,
        } => Some((name, session)),
        TextNode::String(_)
        | TextNode::Fixed(_)
        | TextNode::Grouped(_)
        | TextNode::Choice(_)
        | TextNode::Converted(..)
        | TextNode::Joined { .. }
        | TextNode::Typed(..)
        | TextNode::Call { .. }
        | TextNode::Variable { name: None, .. }
        | TextNode::Other => None,
    }
}

/// Each variable the assignments write a row's value to: T-SQL's `SET @v =
/// …` and `SET @v = column = …`.
fn set_variables<'a>(
    assignments: &'a [crate::ast::AstSetAssignment],
) -> impl Iterator<Item = (Span, AssignedValue<'a>)> + 'a {
    assignments.iter().flat_map(|assignment| {
        set_assignment_variables(assignment)
            .into_iter()
            .map(|name| (name, AssignedValue::Read(ValueRead::Data)))
    })
}

/// Each variable a `SET` assignment of an `UPDATE` or `MERGE` writes, by
/// the span of its name: T-SQL's `SET @v = …` and `SET @v = column = …`.
/// None where it writes only a column.
pub fn set_assignment_variables(assignment: &crate::ast::AstSetAssignment) -> Vec<Span> {
    let mut written = Vec::new();
    expr_column_reads(&assignment.column, &mut |column| match column.name.kind {
        crate::ast::AstIdentifierKind::Variable => written.push(column.name.span),
        crate::ast::AstIdentifierKind::Name | crate::ast::AstIdentifierKind::Default => {}
    });
    written
}

/// Each variable PL/pgSQL's `RETURNING … INTO` writes the row returned to.
fn returned_into<'a>(
    returning: Option<&'a crate::ast::AstReturning>,
) -> impl Iterator<Item = (Span, AssignedValue<'a>)> + 'a {
    returning
        .and_then(|returning| returning.into.as_ref())
        .into_iter()
        .flat_map(|into| into.targets.iter())
        .map(|target| (*target, AssignedValue::Read(ValueRead::Data)))
}

/// The values a query assigns to variables: T-SQL's `SELECT @v = …`, and the
/// value at the place of each `INTO` target in the lists its rows are given
/// from (`SELECT … INTO :v`, PL/pgSQL's `SELECT … INTO [STRICT] v`). A target
/// no written value pairs with (`SELECT * INTO v`) is given the row's.
fn query_assigned_values(query: &crate::ast::AstQuery) -> Vec<(Span, AssignedValue<'_>)> {
    use crate::ast::{AstRowList, AstSelectIntoTarget};
    let lists = query.row_lists();
    let mut out = Vec::new();
    for list in &lists {
        match list {
            AstRowList::Select(select) => out.extend(projection_assigned_values(
                &select.projection,
                SelectedRows::of(select),
            )),
            AstRowList::Values(_) | AstRowList::NotByPlace => {}
        }
    }
    let targets: &[Span] = match query.into_target() {
        Some(AstSelectIntoTarget::ScriptingVars { vars, .. }) => vars,
        Some(AstSelectIntoTarget::NewTable(_) | AstSelectIntoTarget::OutFile(_)) | None => &[],
    };
    if targets.is_empty() {
        return out;
    }
    let paired = into_values(&lists, targets.len());
    // Of several lists, how many rows each gives is not read.
    let evaluated = match query {
        crate::ast::AstQuery::Select(select) => SelectedRows::of(select),
        crate::ast::AstQuery::Set(_)
        | crate::ast::AstQuery::Values(_)
        | crate::ast::AstQuery::Pipe(_) => SelectedRows::Each,
    };
    out.extend(targets.iter().enumerate().map(|(place, target)| {
        let value = match &paired {
            Some(rows) => AssignedValue::Selected(SelectedValue {
                place: Some(place),
                one_of: rows
                    .iter()
                    .filter_map(|row| Some((*row.get(place)?, evaluated)))
                    .collect(),
                rows: SelectedRows::of_query(query),
            }),
            None => AssignedValue::Read(ValueRead::Data),
        };
        (*target, value)
    }));
    out
}

/// What each of `targets` variables an `INTO` names is given by the lists
/// `lists`, one row of values for each; `None` where one of them does not
/// write as many by place.
pub fn into_values<'a>(
    lists: &[crate::ast::AstRowList<'a>],
    targets: usize,
) -> Option<Vec<Vec<&'a AstExpr>>> {
    lists
        .iter()
        .map(|list| list.values().filter(|row| row.len() == targets))
        .collect()
}

/// The items of a select list, `None` for a template block; none for `*`.
pub fn projection_items(
    projection: &crate::ast::AstProjection,
) -> Vec<Option<&crate::ast::AstSelectItem>> {
    use crate::ast::{AstProjectionKind, ProjectionItemKind};
    match &projection.kind {
        AstProjectionKind::Columns(items) => items
            .iter()
            .map(|item| match &item.kind {
                ProjectionItemKind::SelectItem(si) => Some(si),
                ProjectionItemKind::JinjaBlock(_) => None,
            })
            .collect(),
        AstProjectionKind::Star(_) => Vec::new(),
    }
}

/// Each variable a select list assigns, T-SQL's `@v = expression` (a
/// `SELECT`'s, a `RECEIVE`'s), by the span of its name, with the value
/// selected from the row.
fn projection_assigned_values(
    projection: &crate::ast::AstProjection,
    rows: SelectedRows,
) -> Vec<(Span, AssignedValue<'_>)> {
    projection_items(projection)
        .into_iter()
        .enumerate()
        .filter_map(|(place, si)| {
            let si = si?;
            Some((
                si.assign_target.as_ref()?.target.span,
                AssignedValue::Selected(SelectedValue {
                    place: Some(place),
                    one_of: vec![(&si.expr, rows)],
                    rows,
                }),
            ))
        })
        .collect()
}

/// Walk an [`AstExpr`] collecting any embedded statement-position
/// nodes reachable via the parenthesized / subquery family.
///
/// Used by procedure/function body walkers to surface Snowflake-style
/// RESULTSET assignments — `rs := (EXECUTE IMMEDIATE :stmt USING (a,
/// b));` — where the inner EXECUTE IMMEDIATE rides as
/// [`AstExpr::ScalarSubquery`] inside the RHS expression and otherwise
/// stays invisible to the statement-level walker.
///
/// Module-independent: returns the inner statements as a `Vec<&AstStmt>`
/// so each caller's per-module body walker can iterate and recurse with
/// its own typed `*BodyStatementKindIr`.
pub fn collect_inner_stmts_from_expr<'a>(expr: &'a AstExpr) -> Vec<&'a crate::ast::AstStmt> {
    let mut out: Vec<&'a crate::ast::AstStmt> = Vec::new();
    walk_expr_parts(expr, &mut |part| match part {
        ExprPart::Statement(stmt) => out.push(stmt),
        ExprPart::Call(_)
        | ExprPart::Column(_)
        | ExprPart::Unread(_)
        | ExprPart::Identifier(_)
        | ExprPart::Conditional(_)
        | ExprPart::Operand(_)
        | ExprPart::Windowed
        | ExprPart::Assigned { .. } => {}
    });
    out
}

/// The values `stmt` evaluates when it runs, outside any query it runs (what
/// a condition tests, a loop counts between, a call passes, a message says),
/// where one of them holds a query or calls a function; none where they read
/// nothing beside variables and literals.
pub(crate) fn values_that_read(stmt: &crate::ast::AstStmt) -> Vec<&AstExpr> {
    let mut values: Vec<&AstExpr> = Vec::new();
    statement_parts(StatementRef::Statement(stmt), &mut |part| match part {
        StatementPart::Expr(value) => values.push(value),
        StatementPart::Table(_) | StatementPart::Query(_) | StatementPart::Rows(_) => {}
    });
    // `FOR r IN c(1)` opens the cursor `c`, no function: its arguments are
    // the values.
    if let (crate::ast::AstStmt::For(_), [AstExpr::FunctionCall { args, .. }]) =
        (stmt, values.as_slice())
    {
        values = args
            .iter()
            .filter_map(|arg| positional_argument(arg))
            .collect();
    }
    let mut reads = false;
    for value in &values {
        walk_expr_parts(value, &mut |part| match part {
            ExprPart::Statement(_) | ExprPart::Call(_) => reads = true,
            ExprPart::Column(_)
            | ExprPart::Unread(_)
            | ExprPart::Identifier(_)
            | ExprPart::Conditional(_)
            | ExprPart::Operand(_)
            | ExprPart::Windowed
            | ExprPart::Assigned { .. } => {}
        });
    }
    match reads {
        true => values,
        false => Vec::new(),
    }
}

/// Every column `expr` reads by name, in written order, the columns the
/// queries it holds read by name included.
pub(crate) fn expr_column_reads<'a>(
    expr: &'a AstExpr,
    meet: &mut dyn FnMut(&'a crate::ast::AstColumnRef),
) {
    walk_expr_parts(expr, &mut |part| match part {
        ExprPart::Column(column) => meet(column),
        ExprPart::Statement(stmt) => statement_column_reads(stmt, &mut *meet),
        ExprPart::Call(_)
        | ExprPart::Unread(_)
        | ExprPart::Identifier(_)
        | ExprPart::Conditional(_)
        | ExprPart::Operand(_)
        | ExprPart::Windowed
        | ExprPart::Assigned { .. } => {}
    });
}

/// The text of each expression of `stmt`, and of the queries it runs, the
/// analysis does not read, in written order, with why: the parser could
/// not read it ([`AstExpr::Error`]), or it names an object with a value not
/// known at the statement (`IDENTIFIER(…)`). The statements of a body
/// answer for their own.
pub(crate) fn statement_unread_expressions<'a>(
    stmt: impl Into<StatementRef<'a>>,
    source: &str,
    values: &dyn Fn() -> crate::ir::statement_values::StatementValues,
    out: &mut Vec<(crate::lexer::token::Span, crate::analyzer::IncompleteCause)>,
) {
    // A query nested deeper than the stack lets the analyzer walk is not
    // read, and the statement is reported for that on its own.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    statement_parts(stmt.into(), &mut |part| match part {
        StatementPart::Expr(expr) | StatementPart::Table(expr) => {
            walk_expr_parts(expr, &mut |part| match part {
                ExprPart::Unread(span) => {
                    out.push((span, crate::analyzer::IncompleteCause::OwnTextKept))
                }
                ExprPart::Statement(query) => {
                    statement_unread_expressions(query, source, values, &mut *out)
                }
                // A name written with `IDENTIFIER(…)` whose text is not
                // known at the statement is not read.
                ExprPart::Identifier(name) => {
                    let _values = values();
                    if crate::ir::utils::identifier_name_parts(source, name).is_none() {
                        out.extend(name.parts.iter().filter_map(|part| match part {
                            crate::ast::AstWrittenPart::Identifier { span, .. } => {
                                Some((*span, crate::analyzer::IncompleteCause::NameNotKnown))
                            }
                            crate::ast::AstWrittenPart::Name(_) => None,
                        }));
                    }
                }
                // A call of a function whose name, written with
                // `IDENTIFIER(…)`, is not known at the statement.
                ExprPart::Call(call) => {
                    let named = crate::ir::utils::slice_span(source, call.name)
                        .filter(|named| crate::ir::utils::written_with_identifier(named));
                    if let Some(named) = named {
                        let _values = values();
                        if crate::ir::utils::written_at_run_time(named) {
                            out.push((call.name, crate::analyzer::IncompleteCause::NameNotKnown));
                        }
                    }
                }
                ExprPart::Column(_)
                | ExprPart::Conditional(_)
                | ExprPart::Operand(_)
                | ExprPart::Windowed
                | ExprPart::Assigned { .. } => {}
            })
        }
        StatementPart::Query(query) => {
            statement_unread_expressions(query, source, values, &mut *out)
        }
        StatementPart::Rows(_) => {}
    });
}

/// Every column the expressions of `stmt` and of the queries it runs read
/// by name, in written order.
pub(crate) fn statement_column_reads<'a>(
    stmt: impl Into<StatementRef<'a>>,
    meet: &mut dyn FnMut(&'a crate::ast::AstColumnRef),
) {
    // A query nested deeper than the stack lets the analyzer walk is not
    // read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    statement_parts(stmt.into(), &mut |part| match part {
        StatementPart::Expr(expr) | StatementPart::Table(expr) => {
            expr_column_reads(expr, &mut *meet)
        }
        StatementPart::Query(query) => statement_column_reads(query, &mut *meet),
        StatementPart::Rows(_) => {}
    });
}

/// What [`walk_expr_parts`] meets in an expression.
enum ExprPart<'a> {
    /// A call of a named function; its arguments are walked.
    Call(FunctionCall<'a>),
    /// A column the expression reads by name ([`AstExpr::Ident`]).
    Column(&'a crate::ast::AstColumnRef),
    /// A statement the expression holds: a subquery, or a statement
    /// written as an argument (`TABLE(EXECUTE IMMEDIATE …)`). Not walked.
    Statement(&'a crate::ast::AstStmt),
    /// Text the parser could not read as an expression
    /// ([`AstExpr::Error`]).
    Unread(crate::lexer::token::Span),
    /// A name one or more of whose parts is `IDENTIFIER(…)`
    /// ([`AstExpr::IdentifierName`]); its calls' arguments are walked.
    Identifier(&'a crate::ast::AstIdentifierName),
    /// The span of an expression that may not be evaluated, met before its
    /// parts: a `CASE`'s later conditions and its results, an `AND` or `OR`
    /// after its first operand, an `IN` list's items, a call with a
    /// `FILTER`.
    Conditional(Span),
    /// The span of an operand an expression may not evaluate where the
    /// dialect's evaluation of operands says any may be skipped
    /// ([`crate::dialect::OperandEvaluation`]), met before its parts: an
    /// `AND`'s or `OR`'s first operand, a `BETWEEN`'s bounds.
    Operand(Span),
    /// A call over a window whose function is met as a part of it, met before
    /// its parts.
    Windowed,
    /// MySQL's `@v := value`, which assigns `@v` as it is evaluated; its
    /// operands are walked.
    Assigned {
        target: &'a AstExpr,
        value: &'a AstExpr,
    },
}

/// Every [`ExprPart`] of `expr`, its sub-expressions at any depth
/// included, in written order. Closed-enum exhaustive over [`AstExpr`].
fn walk_expr_parts<'a>(expr: &'a AstExpr, meet: &mut dyn FnMut(ExprPart<'a>)) {
    use crate::ast::AstExpr as E;
    // An expression nested deeper than the stack lets the analyzer walk is
    // not read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    match expr {
        E::ScalarSubquery { subquery, .. }
        | E::SubqueryArg { subquery, .. }
        | E::ExistsSubquery { subquery, .. } => meet(ExprPart::Statement(subquery)),
        E::InSubquery { expr, subquery, .. } => {
            walk_expr_parts(expr, meet);
            meet(ExprPart::Statement(subquery));
        }
        E::QuantifiedSubquery { left, subquery, .. } => {
            walk_expr_parts(left, meet);
            meet(ExprPart::Statement(subquery));
        }
        E::QuantifiedArray { left, array, .. }
        | E::InUnnest {
            expr: left, array, ..
        } => {
            walk_expr_parts(left, meet);
            walk_expr_parts(array, meet);
        }
        E::FunctionCall {
            func_name,
            args,
            inline_order_by,
            within_group,
            filter,
            span,
            ..
        } => {
            // A row its filter drops evaluates none of it.
            if filter.is_some() {
                meet(ExprPart::Conditional(*span));
            }
            meet(ExprPart::Call(FunctionCall {
                expr,
                name: func_name.span,
                args,
            }));
            walk_function_args(args, meet);
            for item in inline_order_by.iter().flatten() {
                walk_expr_parts(&item.expr, meet);
            }
            if let Some(within) = within_group {
                for item in &within.order_by {
                    walk_expr_parts(&item.expr, meet);
                }
            }
            if let Some(filter) = filter {
                walk_expr_parts(&filter.expr, meet);
            }
        }
        E::WindowFn {
            args,
            within_group,
            filter,
            window,
            span,
            ..
        } => {
            if filter.is_some() {
                meet(ExprPart::Conditional(*span));
            }
            walk_function_args(args, meet);
            if let Some(within) = within_group {
                for item in &within.order_by {
                    walk_expr_parts(&item.expr, meet);
                }
            }
            if let Some(filter) = filter {
                walk_expr_parts(&filter.expr, meet);
            }
            walk_window_spec(window, meet);
        }
        E::WindowExpr { base, window, .. } => {
            meet(ExprPart::Windowed);
            walk_expr_parts(base, meet);
            walk_window_spec(window, meet);
        }
        E::FullTextPredicate {
            columns,
            search,
            language,
            ..
        } => {
            if let crate::ast::AstFullTextColumns::Listed(listed) = columns {
                for column in listed {
                    walk_expr_parts(column, meet);
                }
            }
            walk_expr_parts(search, meet);
            if let Some(language) = language {
                walk_expr_parts(language, meet);
            }
        }
        E::MatchAgainst {
            match_call, search, ..
        } => {
            walk_expr_parts(match_call, meet);
            walk_expr_parts(search, meet);
        }
        E::Parenthesized { expr, .. }
        | E::Spread { expr, .. }
        | E::Prior { expr, .. }
        | E::ConnectByRoot { expr, .. }
        | E::IsNull { expr, .. }
        | E::IsPredicate { expr, .. }
        | E::Cast { expr, .. }
        | E::TryCast { expr, .. }
        | E::SafeCast { expr, .. }
        | E::TypeCast { expr, .. }
        | E::Extract { expr, .. }
        | E::Collate { expr, .. } => walk_expr_parts(expr, meet),
        E::IdentifierName { name, .. } => {
            meet(ExprPart::Identifier(name));
            for part in &name.parts {
                match part {
                    crate::ast::AstWrittenPart::Identifier {
                        argument: Some(argument),
                        ..
                    } => walk_expr_parts(argument, meet),
                    crate::ast::AstWrittenPart::Identifier { argument: None, .. }
                    | crate::ast::AstWrittenPart::Name(_) => {}
                }
            }
        }
        E::TvfWithSchema { func_call, .. } => walk_expr_parts(func_call, meet),
        E::ObjectFieldColon { base, .. }
        | E::ObjectFieldDot { base, .. }
        | E::QualifiedStarFromExpr { base, .. } => walk_expr_parts(base, meet),
        E::BinaryOp {
            left,
            operator,
            right,
            ..
        } => {
            // A connective may settle on its first operand.
            let connective = match crate::ir::lower::classify_binary_operator(*operator) {
                crate::ir::lower::BinOpClass::Kind(kind) => kind.as_logical_op().is_some(),
                crate::ir::lower::BinOpClass::AssignedValue => {
                    meet(ExprPart::Assigned {
                        target: left,
                        value: right,
                    });
                    false
                }
                crate::ir::lower::BinOpClass::Like(_)
                | crate::ir::lower::BinOpClass::PrefixNot
                | crate::ir::lower::BinOpClass::Prefix(_)
                | crate::ir::lower::BinOpClass::PrefixCastToBinary => false,
            };
            if connective {
                meet(ExprPart::Operand(left.span()));
            }
            walk_expr_parts(left, meet);
            if connective {
                meet(ExprPart::Conditional(right.span()));
            }
            walk_expr_parts(right, meet);
        }
        E::IsDistinctFrom { left, right, .. } => {
            walk_expr_parts(left, meet);
            walk_expr_parts(right, meet);
        }
        E::ArraySubscript { base, index, .. } => {
            walk_expr_parts(base, meet);
            walk_expr_parts(index, meet);
        }
        E::ArraySlice {
            base, lower, upper, ..
        } => {
            walk_expr_parts(base, meet);
            for bound in lower.iter().chain(upper) {
                walk_expr_parts(bound, meet);
            }
        }
        E::ObjectFieldBracket { base, field, .. } => {
            walk_expr_parts(base, meet);
            walk_expr_parts(field, meet);
        }
        E::StaticMethodCall { args, .. } => {
            for arg in args {
                walk_expr_parts(arg, meet);
            }
        }
        E::MethodCall { base, args, .. } => {
            walk_expr_parts(base, meet);
            for arg in args {
                walk_expr_parts(arg, meet);
            }
        }
        E::LogicalChain { operands, .. } => {
            for (n, operand) in operands.iter().enumerate() {
                match n {
                    0 => meet(ExprPart::Operand(operand.span())),
                    _ => meet(ExprPart::Conditional(operand.span())),
                }
                walk_expr_parts(operand, meet);
            }
        }
        E::OperatorChain { operands, .. } => {
            for operand in operands {
                walk_expr_parts(operand, meet);
            }
        }
        E::Case {
            operand,
            whens,
            else_expr,
            ..
        } => {
            if let Some(operand) = operand {
                walk_expr_parts(operand, meet);
            }
            for (n, when) in whens.iter().enumerate() {
                if n > 0 {
                    meet(ExprPart::Conditional(when.cond.span()));
                }
                walk_expr_parts(&when.cond, meet);
                meet(ExprPart::Conditional(when.result.span()));
                walk_expr_parts(&when.result, meet);
            }
            if let Some(else_expr) = else_expr {
                meet(ExprPart::Conditional(else_expr.span()));
                walk_expr_parts(else_expr, meet);
            }
        }
        E::InList { expr, list, .. } => {
            walk_expr_parts(expr, meet);
            for item in list {
                meet(ExprPart::Conditional(item.span()));
                walk_expr_parts(item, meet);
            }
        }
        // Read as `lower <= expr AND expr <= upper`: `expr` is compared at
        // least once.
        E::Between {
            expr, lower, upper, ..
        } => {
            walk_expr_parts(expr, meet);
            meet(ExprPart::Operand(lower.span()));
            walk_expr_parts(lower, meet);
            meet(ExprPart::Operand(upper.span()));
            walk_expr_parts(upper, meet);
        }
        E::Like {
            expr,
            pattern,
            escape_clause,
            ..
        }
        | E::SimilarTo {
            expr,
            pattern,
            escape_clause,
            ..
        } => {
            walk_expr_parts(expr, meet);
            walk_expr_parts(pattern, meet);
            if let Some(escape) = escape_clause {
                walk_expr_parts(escape, meet);
            }
        }
        E::Position {
            needle, haystack, ..
        } => {
            walk_expr_parts(needle, meet);
            walk_expr_parts(haystack, meet);
        }
        E::Trim { chars, source, .. } => {
            if let Some(chars) = chars {
                walk_expr_parts(chars, meet);
            }
            walk_expr_parts(source, meet);
        }
        E::Substring {
            source,
            from,
            for_len,
            ..
        } => {
            walk_expr_parts(source, meet);
            for part in [from, for_len].into_iter().flatten() {
                walk_expr_parts(part, meet);
            }
        }
        E::AtTimeZone { expr, zone, .. } => {
            walk_expr_parts(expr, meet);
            if let Some(zone) = zone {
                walk_expr_parts(zone, meet);
            }
        }
        E::Array { elements, .. } | E::RowConstructor { elements, .. } => {
            for element in elements {
                walk_expr_parts(element, meet);
            }
        }
        E::Object { entries, .. } => {
            for (key, value) in entries {
                walk_expr_parts(key, meet);
                walk_expr_parts(value, meet);
            }
        }
        E::QualifiedStar { replace, .. } | E::UnqualifiedStar { replace, .. } => {
            for item in replace.iter().flat_map(|replace| &replace.items) {
                walk_expr_parts(&item.expr, meet);
            }
        }
        E::Ident { column_ref, .. } => meet(ExprPart::Column(column_ref)),
        // Leaves: no expression or statement inside.
        E::Literal { .. }
        | E::NextValueFor { .. }
        | E::Placeholder { .. }
        | E::JinjaPlaceholder { .. }
        | E::JinjaConditional { .. }
        | E::DbtRef { .. }
        | E::DbtSource { .. }
        | E::DbtVar { .. }
        | E::DbtConfig { .. }
        | E::DbtThis { .. }
        | E::PositionRef { .. }
        | E::GraphMatch { .. }
        | E::ScriptingVarRef { .. }
        | E::SessionVarRef { .. }
        | E::TypedStringLiteral { .. } => {}
        E::Error { span, .. } => meet(ExprPart::Unread(*span)),
    }
}

/// The parts of a call's arguments ([`walk_expr_parts`]).
fn walk_function_args<'a>(
    args: &'a [Box<crate::ast::AstFunctionArg>],
    meet: &mut dyn FnMut(ExprPart<'a>),
) {
    use crate::ast::AstFunctionArg as A;
    for arg in args {
        match arg.as_ref() {
            A::Positional(value)
            | A::Named { value, .. }
            | A::Lambda { body: value, .. }
            | A::AliasedArg { value, .. }
            | A::BulkArg { value, .. }
            | A::Introduced {
                value: crate::ast::AstIntroducedValue::Expr(value),
                ..
            } => walk_expr_parts(value, meet),
            A::Table {
                partition_by,
                order_by,
                ..
            } => {
                for expr in partition_by {
                    walk_expr_parts(expr, meet);
                }
                for item in order_by {
                    walk_expr_parts(&item.expr, meet);
                }
            }
            A::Unparsed { .. }
            | A::DataType { .. }
            | A::NonValue { .. }
            | A::Stage { .. }
            | A::Introduced {
                value:
                    crate::ast::AstIntroducedValue::DataType { .. }
                    | crate::ast::AstIntroducedValue::Name(_),
                ..
            } => {}
        }
    }
}

/// The parts of a window's `PARTITION BY`, `ORDER BY` and frame bounds
/// ([`walk_expr_parts`]).
fn walk_window_spec<'a>(spec: &'a crate::ast::AstWindowSpec, meet: &mut dyn FnMut(ExprPart<'a>)) {
    for expr in &spec.partition_by {
        walk_expr_parts(expr, meet);
    }
    for item in &spec.order_by {
        walk_expr_parts(&item.expr, meet);
    }
    if let Some(frame) = &spec.frame {
        for bound in std::iter::once(&frame.start).chain(&frame.end) {
            if let Some(value) = &bound.value {
                walk_expr_parts(value, meet);
            }
        }
    }
}

/// A statement read where it stands: one of its own, or a query that is a
/// part of another (a branch of a set operation).
#[derive(Clone, Copy)]
pub(crate) enum StatementRef<'a> {
    Statement(&'a crate::ast::AstStmt),
    Query(&'a crate::ast::AstQuery),
}

impl<'a> From<&'a crate::ast::AstStmt> for StatementRef<'a> {
    fn from(stmt: &'a crate::ast::AstStmt) -> Self {
        Self::Statement(stmt)
    }
}

impl<'a> From<&'a Box<crate::ast::AstStmt>> for StatementRef<'a> {
    fn from(stmt: &'a Box<crate::ast::AstStmt>) -> Self {
        Self::Statement(stmt)
    }
}

impl<'a> From<&'a crate::ast::AstQuery> for StatementRef<'a> {
    fn from(query: &'a crate::ast::AstQuery) -> Self {
        Self::Query(query)
    }
}

impl<'a> From<&'a Box<crate::ast::AstQuery>> for StatementRef<'a> {
    fn from(query: &'a Box<crate::ast::AstQuery>) -> Self {
        Self::Query(query)
    }
}

impl<'a> StatementPart<'a> {
    fn query(query: impl Into<StatementRef<'a>>) -> Self {
        Self::Query(query.into())
    }
}

/// What [`statement_parts`] meets in a statement.
enum StatementPart<'a> {
    /// An expression the statement evaluates when it runs.
    Expr(&'a AstExpr),
    /// A function call the statement reads as a table: `FROM TABLE(f(…))`,
    /// `FROM f(…)`.
    Table(&'a AstExpr),
    /// A query the statement runs: a common table expression, a branch
    /// of a set operation, a derived table, an `INSERT`'s query.
    Query(StatementRef<'a>),
    /// How many times the expressions after it are evaluated in one run of
    /// the statement, up to the next: for each row a `SELECT` gives, once for
    /// the values of a scripting statement.
    Rows(SelectedRows),
}

/// Every [`StatementPart`] of `stmt` in written order: the expressions of
/// each clause of a query or a DML statement, of the tables its `FROM`
/// reads and joins, the conditions and values of a scripting statement,
/// the query a statement runs or writes out, and what a definition holds.
/// The statements of a body are statements of their own. Closed-enum
/// exhaustive over [`crate::ast::AstStmt`].
fn statement_parts<'a>(stmt: StatementRef<'a>, meet: &mut dyn FnMut(StatementPart<'a>)) {
    use crate::ast::{
        AstCursorSource, AstFetchOrientation, AstForIterable, AstMysqlSetKind, AstStmt as S,
    };
    let stmt = match stmt {
        StatementRef::Query(query) => return parts_of_query(query, meet),
        StatementRef::Statement(stmt) => stmt,
    };
    match stmt {
        S::Query(query) => parts_of_query(query, meet),
        // The query's parts are the statement's own.
        S::Perform(perform) => parts_of_query(&perform.query, meet),
        // T-SQL `RECEIVE`: its count, its column specifiers, its
        // conversation and how long it waits.
        S::MssqlReceive(receive) => {
            if let Some(top) = &receive.top {
                meet(StatementPart::Expr(&top.expr));
            }
            projection_parts(&receive.columns, meet);
            for expr in receive.where_clause.iter().chain(&receive.timeout) {
                meet(StatementPart::Expr(expr));
            }
        }
        S::Insert(insert) => {
            with_parts(insert.with_clause.as_ref(), meet);
            if let Some(top) = &insert.top {
                meet(StatementPart::Expr(&top.expr));
            }
            match &insert.replace {
                Some(
                    crate::ast::AstInsertReplace::Where { condition, .. }
                    | crate::ast::AstInsertReplace::On { condition, .. },
                ) => meet(StatementPart::Expr(condition)),
                Some(crate::ast::AstInsertReplace::Deleting {
                    using, condition, ..
                }) => {
                    if let Some(using) = using {
                        meet(StatementPart::query(&using.query));
                    }
                    meet(StatementPart::Expr(condition));
                }
                Some(crate::ast::AstInsertReplace::Using { columns, .. }) => {
                    for column in columns {
                        meet(StatementPart::Expr(column));
                    }
                }
                None => {}
            }
            for expr in insert.values_rows.iter().flatten() {
                meet(StatementPart::Expr(expr));
            }
            if let Some(query) = &insert.query {
                meet(StatementPart::query(query));
            }
            for (_, value) in &insert.set_assignments {
                meet(StatementPart::Expr(value));
            }
            if let Some(conflict) = &insert.on_conflict {
                match &conflict.action {
                    crate::ast::AstConflictAction::DoUpdate {
                        set_items,
                        where_clause,
                        ..
                    } => {
                        for assignment in set_items {
                            meet(StatementPart::Expr(&assignment.value));
                        }
                        if let Some(condition) = where_clause {
                            meet(StatementPart::Expr(condition));
                        }
                    }
                    crate::ast::AstConflictAction::DoNothing(_) => {}
                }
            }
            for (_, value) in insert
                .on_duplicate_key_update
                .iter()
                .flat_map(|update| &update.assignments)
            {
                meet(StatementPart::Expr(value));
            }
            returning_parts(insert.returning.as_ref(), meet);
        }
        S::ReplaceInto(replace) => {
            for expr in replace.values_rows.iter().flatten() {
                meet(StatementPart::Expr(expr));
            }
            if let Some(query) = &replace.query {
                meet(StatementPart::query(query));
            }
            for (_, value) in &replace.set_assignments {
                meet(StatementPart::Expr(value));
            }
        }
        S::MultiInsert(insert) => {
            for when in &insert.when_clauses {
                meet(StatementPart::Expr(&when.condition));
            }
            let branches = insert.when_clauses.iter().map(|when| &when.into_clauses);
            let clauses = [&insert.into_clauses, &insert.else_into_clauses];
            for into in clauses.into_iter().chain(branches).flatten() {
                for value in into.values_rows.iter().flatten() {
                    meet(StatementPart::Expr(value));
                }
            }
            if let Some(query) = &insert.subquery {
                meet(StatementPart::query(query));
            }
        }
        S::Update(update) => {
            with_parts(update.with_clause.as_ref(), meet);
            if let Some(top) = &update.top {
                meet(StatementPart::Expr(&top.expr));
            }
            if let Some(target) = &update.target_table {
                table_ref_parts(target, meet);
            }
            for assignment in &update.set_assignments {
                meet(StatementPart::Expr(&assignment.value));
            }
            for table in &update.from {
                table_ref_parts(table, meet);
            }
            if let Some(condition) = &update.where_clause {
                meet(StatementPart::Expr(condition));
            }
            order_by_parts(update.order_by.as_deref(), meet);
            if let Some(limit) = &update.limit {
                meet(StatementPart::Expr(limit));
            }
            returning_parts(update.returning.as_ref(), meet);
        }
        S::Delete(delete) => {
            with_parts(delete.with_clause.as_ref(), meet);
            if let Some(top) = &delete.top {
                meet(StatementPart::Expr(&top.expr));
            }
            for table in delete
                .target_table
                .iter()
                .chain(&delete.targets)
                .chain(&delete.using)
            {
                table_ref_parts(table, meet);
            }
            if let Some(condition) = &delete.where_clause {
                meet(StatementPart::Expr(condition));
            }
            order_by_parts(delete.order_by.as_deref(), meet);
            if let Some(limit) = &delete.limit {
                meet(StatementPart::Expr(limit));
            }
            returning_parts(delete.returning.as_ref(), meet);
        }
        S::Merge(merge) => {
            with_parts(merge.with_clause.as_ref(), meet);
            if let Some(table) = &merge.using_table_ref {
                table_ref_parts(table, meet);
            }
            if let Some(query) = &merge.using_subquery {
                meet(StatementPart::query(query));
            }
            if let Some(condition) = &merge.on_condition {
                meet(StatementPart::Expr(condition));
            }
            for clause in &merge.clauses {
                if let Some(condition) = &clause.and_condition {
                    meet(StatementPart::Expr(condition));
                }
                match &clause.action {
                    crate::ast::AstMergeActionKind::UpdateSet { assignments, .. } => {
                        for assignment in assignments {
                            meet(StatementPart::Expr(&assignment.value));
                        }
                    }
                    crate::ast::AstMergeActionKind::InsertValues { values, .. } => {
                        for value in values {
                            meet(StatementPart::Expr(value));
                        }
                    }
                    crate::ast::AstMergeActionKind::UpdateAllByName { .. }
                    | crate::ast::AstMergeActionKind::UpdateSetStar { .. }
                    | crate::ast::AstMergeActionKind::Delete { .. }
                    | crate::ast::AstMergeActionKind::DoNothing { .. }
                    | crate::ast::AstMergeActionKind::InsertAllByName { .. }
                    | crate::ast::AstMergeActionKind::InsertStar { .. }
                    | crate::ast::AstMergeActionKind::InsertRow { .. }
                    | crate::ast::AstMergeActionKind::InsertDefaultValues { .. }
                    | crate::ast::AstMergeActionKind::Unread(_) => {}
                }
            }
            returning_parts(merge.returning.as_ref(), meet);
        }
        S::Assign { expr, .. } | S::Let { expr, .. } | S::Async { job: expr, .. } => {
            meet(StatementPart::Rows(SelectedRows::One));
            meet(StatementPart::Expr(expr))
        }
        S::SetVariable { values, .. } => {
            meet(StatementPart::Rows(SelectedRows::One));
            for value in values {
                meet(StatementPart::Expr(value));
            }
        }
        S::MysqlSet(set) => match &set.kind {
            AstMysqlSetKind::Assignments(assignments) => {
                meet(StatementPart::Rows(SelectedRows::One));
                for assignment in assignments {
                    meet(StatementPart::Expr(&assignment.value));
                }
            }
            AstMysqlSetKind::Names(_)
            | AstMysqlSetKind::CharacterSet(_)
            | AstMysqlSetKind::Password(_)
            | AstMysqlSetKind::Role(_)
            | AstMysqlSetKind::DefaultRole(_)
            | AstMysqlSetKind::Transaction(_) => {}
        },
        S::Declare { variables, .. } => {
            meet(StatementPart::Rows(SelectedRows::One));
            for value in variables.iter().filter_map(|v| v.default_expr.as_deref()) {
                meet(StatementPart::Expr(value));
            }
        }
        S::Return { expr, .. } => {
            if let Some(expr) = expr {
                meet(StatementPart::Rows(SelectedRows::One));
                meet(StatementPart::Expr(expr));
            }
        }
        S::Raise {
            message_expr,
            message_args,
            using_options,
            ..
        } => {
            meet(StatementPart::Rows(SelectedRows::One));
            for expr in message_expr.as_deref().into_iter().chain(message_args) {
                meet(StatementPart::Expr(expr));
            }
            for option in using_options {
                meet(StatementPart::Expr(&option.value));
            }
        }
        // A condition after the first is tested where those before it fail.
        S::If(stmt) => {
            meet(StatementPart::Rows(SelectedRows::One));
            for branch in &stmt.branches {
                meet(StatementPart::Expr(&branch.condition));
                meet(StatementPart::Rows(SelectedRows::Each));
            }
        }
        S::CaseStmt(stmt) => {
            meet(StatementPart::Rows(SelectedRows::One));
            if let Some(operand) = &stmt.operand {
                meet(StatementPart::Expr(operand));
            }
            for branch in &stmt.branches {
                meet(StatementPart::Expr(&branch.condition));
                meet(StatementPart::Rows(SelectedRows::Each));
                for value in &branch.more_values {
                    meet(StatementPart::Expr(value));
                }
            }
        }
        S::While(stmt) => meet(StatementPart::Expr(&stmt.condition)),
        S::MssqlIf(stmt) => {
            meet(StatementPart::Rows(SelectedRows::One));
            meet(StatementPart::Expr(&stmt.condition));
        }
        S::MssqlWhile(stmt) => meet(StatementPart::Expr(&stmt.condition)),
        // A rule's commands are a body; its condition is read here.
        S::PgCreateRule(rule) => {
            if let Some(condition) = &rule.condition {
                meet(StatementPart::Expr(condition));
            }
        }
        S::MssqlCreateRule(rule) => meet(StatementPart::Expr(&rule.condition)),
        S::ExecuteTask(_) | S::MysqlCreateLoadableFunction(_) | S::MysqlAdmin(_) => {}
        S::MysqlLoadData(load) => {
            for assignment in &load.set {
                if let Some(value) = &assignment.value {
                    meet(StatementPart::Expr(value));
                }
            }
        }
        S::MysqlDo(mysql_do) => {
            meet(StatementPart::Rows(SelectedRows::One));
            for expr in &mysql_do.exprs {
                meet(StatementPart::Expr(expr));
            }
        }
        S::Repeat(stmt) => meet(StatementPart::Expr(&stmt.until_condition)),
        // The query a FOR loop iterates is a statement of its own.
        S::For(stmt) => match &stmt.iterates {
            AstForIterable::Range {
                low, high, step, ..
            } => {
                meet(StatementPart::Rows(SelectedRows::One));
                meet(StatementPart::Expr(low));
                meet(StatementPart::Expr(high));
                if let Some(step) = step {
                    meet(StatementPart::Expr(step));
                }
            }
            AstForIterable::Expr(expr) => meet(StatementPart::Expr(expr)),
            AstForIterable::Query(_) => {}
        },
        // Text not read holds no expression.
        S::Call { args, .. } => {
            meet(StatementPart::Rows(SelectedRows::One));
            for arg in args.as_deref().unwrap_or_default() {
                meet(StatementPart::Expr(&arg.value));
            }
        }
        S::MssqlExec(exec) => {
            meet(StatementPart::Rows(SelectedRows::One));
            for arg in exec.args.as_deref().unwrap_or_default() {
                meet(StatementPart::Expr(&arg.value));
            }
        }
        S::ExecuteImmediate {
            sql_expr,
            using_args,
            ..
        } => {
            meet(StatementPart::Rows(SelectedRows::One));
            meet(StatementPart::Expr(sql_expr));
            for arg in using_args {
                meet(StatementPart::Expr(&arg.expr));
            }
        }
        S::DeclareCursor {
            source: AstCursorSource::Query(query),
            ..
        }
        | S::LetCursor {
            source: Ok(AstCursorSource::Query(query)),
            ..
        } => meet(StatementPart::query(query)),
        S::DeclareCursor {
            source: AstCursorSource::ResultSet(_),
            ..
        }
        | S::LetCursor {
            source: Ok(AstCursorSource::ResultSet(_)) | Err(_),
            ..
        } => {}
        S::CreateTable(create) => create_table_parts(create, meet),
        S::AlterTable(alter) => {
            for action in &alter.actions {
                alter_table_action_parts(&action.kind, meet);
            }
        }
        S::ForEach(stmt) => meet(StatementPart::Expr(&stmt.array_expr)),
        S::FetchCursor { orientation, .. } => match orientation {
            Some(
                AstFetchOrientation::Absolute(expr)
                | AstFetchOrientation::Relative(expr)
                | AstFetchOrientation::Forward(Some(crate::ast::AstFetchCount::Count(expr)))
                | AstFetchOrientation::Backward(Some(crate::ast::AstFetchCount::Count(expr))),
            ) => meet(StatementPart::Expr(expr)),
            Some(
                AstFetchOrientation::Next
                | AstFetchOrientation::Prior
                | AstFetchOrientation::First
                | AstFetchOrientation::Last
                | AstFetchOrientation::All
                | AstFetchOrientation::Forward(None | Some(crate::ast::AstFetchCount::All))
                | AstFetchOrientation::Backward(None | Some(crate::ast::AstFetchCount::All)),
            )
            | None => {}
        },
        S::BqAssert(assert) => {
            meet(StatementPart::Expr(&assert.expression));
            if let Some(message) = &assert.message {
                meet(StatementPart::Expr(message));
            }
        }
        // The statement explained, which `EXPLAIN ANALYZE` runs.
        S::Explain(explain) => meet(StatementPart::query(&explain.inner_stmt)),
        S::Break { condition, .. } | S::Continue { condition, .. } => {
            if let Some(condition) = condition {
                meet(StatementPart::Expr(condition));
            }
        }
        S::PsqlGexec(gexec) => meet(StatementPart::query(&gexec.query)),
        S::PgCopy(copy) => match &copy.subject {
            crate::ast::PgCopySubject::Query(_, query) => meet(StatementPart::query(query)),
            crate::ast::PgCopySubject::Table(_) => {}
        },
        S::CopyIntoLocation { source, .. } => match source {
            Ok(crate::ast::AstUnloadSource::Subquery(query)) => meet(StatementPart::query(query)),
            Ok(crate::ast::AstUnloadSource::Table { .. }) | Err(_) => {}
        },
        S::BqExportData(export) => meet(StatementPart::query(&export.query)),
        // The query a Databricks command runs is a body.
        S::DbxCommand(command) => {
            use crate::ast::AstDbxCommandKind as K;
            match &command.kind {
                K::Reorg { predicate, .. } => expr_parts(predicate.as_deref(), meet),
                K::Tag { .. }
                | K::CreateWidget { .. }
                | K::RemoveWidget { .. }
                | K::CacheSelect { .. }
                | K::ClearCache
                | K::InsertDirectory { .. }
                | K::ConvertToDelta { .. }
                | K::Sync { .. }
                | K::Generate { .. }
                | K::CreateBloomFilterIndex { .. }
                | K::DropBloomFilterIndex { .. }
                | K::CreateRecipient { .. }
                | K::AlterRecipient { .. }
                | K::AlterProvider { .. }
                | K::Analyze { .. }
                | K::FsckRepair { .. }
                | K::RepairPrivileges { .. }
                | K::LoadData { .. }
                | K::CreatePolicy(_)
                | K::DropPolicy { .. }
                | K::ListResources { .. }
                | K::AddResource { .. } => {}
            }
        }
        S::CreateStatistics(create) => {
            for expr in create.items.iter().chain(&create.filter) {
                meet(StatementPart::Expr(expr));
            }
        }
        S::PgExecute(execute) => {
            for value in execute.args.iter().flatten() {
                meet(StatementPart::Expr(value));
            }
        }
        // The query a cursor is opened for is a statement of its own.
        S::OpenCursor { args, .. } => argument_parts(args, meet),
        S::CreateClassInstance(create) => argument_parts(&create.args, meet),
        S::DeclareTable {
            columns,
            constraints,
            ..
        } => {
            for column in columns {
                column_parts(column, meet);
            }
            for constraint in constraints {
                table_constraint_parts(constraint, meet);
            }
        }
        S::Refresh(refresh) => {
            let predicate = refresh.predicate.as_ref();
            expr_parts(predicate.map(|predicate| &*predicate.expr), meet);
        }
        S::CreateFlow(flow) => flow_parts(flow, meet),
        S::BqCreateModel(model) => {
            if let Some(query) = &model.query {
                meet(StatementPart::query(query));
            }
        }
        S::CacheTable(cache) => {
            if let Some(query) = &cache.query {
                meet(StatementPart::query(query));
            }
        }
        S::Optimize(optimize) => {
            if let Some(condition) = &optimize.where_predicate {
                meet(StatementPart::Expr(condition));
            }
        }
        S::Restore(restore) => meet(StatementPart::Expr(&restore.time_travel.value)),
        S::CreateDatabase(create) => match &create.variant {
            crate::ast::AstCreateDatabaseVariant::Clone { time_travel, .. } => {
                if let Some(clause) = time_travel.as_deref() {
                    time_travel_parts(clause, meet);
                }
            }
            crate::ast::AstCreateDatabaseVariant::Standard
            | crate::ast::AstCreateDatabaseVariant::Attach { .. }
            | crate::ast::AstCreateDatabaseVariant::Snapshot { .. }
            | crate::ast::AstCreateDatabaseVariant::Copy { .. }
            | crate::ast::AstCreateDatabaseVariant::FromDatashare { .. }
            | crate::ast::AstCreateDatabaseVariant::FromShare { .. }
            | crate::ast::AstCreateDatabaseVariant::FromListing { .. }
            | crate::ast::AstCreateDatabaseVariant::AsReplica { .. }
            | crate::ast::AstCreateDatabaseVariant::FromBackup { .. } => {}
        },
        S::CreateSchema(create) => match &create.variant {
            crate::ast::AstCreateSchemaVariant::Clone { time_travel, .. } => {
                if let Some(clause) = time_travel.as_deref() {
                    time_travel_parts(clause, meet);
                }
            }
            crate::ast::AstCreateSchemaVariant::Standard => {}
        },
        // A task's body is a statement of its own.
        S::CreateTask(create) => expr_parts(
            create
                .when
                .as_ref()
                .and_then(|condition| condition.as_deref().ok()),
            meet,
        ),
        S::PipeChain { stmts, .. } => {
            for stmt in stmts {
                meet(StatementPart::query(stmt));
            }
        }
        S::JinjaConditionalStmt(block) => {
            for stmt in block
                .then_stmts
                .iter()
                .chain(block.elif_branches.iter().flat_map(|branch| &branch.stmts))
                .chain(block.else_branch.iter().flat_map(|branch| &branch.stmts))
            {
                meet(StatementPart::query(stmt));
            }
        }
        S::ClauseFragment { fragment, .. } => {
            for item in fragment.from_items.iter().flatten() {
                match &item.kind {
                    crate::ast::FromItemKind::TableRef(table) => table_ref_parts(table, meet),
                    crate::ast::FromItemKind::JinjaBlock(_)
                    | crate::ast::FromItemKind::JinjaTableName(_) => {}
                }
            }
            for join in &fragment.joins {
                join_parts(join, meet);
            }
            if let Some(clause) = &fragment.where_clause {
                condition_parts(clause, meet);
            }
            if let Some(group_by) = &fragment.group_by {
                group_by_parts(group_by, meet);
            }
            if let Some(clause) = &fragment.having_clause {
                condition_parts(clause, meet);
            }
        }
        // What a definition holds runs when what it defines does: a view's
        // query when it is read (a materialized view's and a dynamic table's
        // when created too), a policy's body when it applies, a default when
        // it is taken, an index's predicate on each row it indexes, an
        // alert's or a task's statement when it fires.
        S::CreateView(create) => {
            if let Some(query) = &create.query {
                query_parts(query.as_deref(), meet);
            }
        }
        S::CreateDynamicTable(create) => {
            if let Some(query) = &create.query {
                query_parts(query.as_deref(), meet);
            }
            if let Some(clause) = &create.clone_time_travel {
                time_travel_parts(clause, meet);
            }
        }
        S::PgPrepare(prepare) => {
            meet(StatementPart::query(&prepare.body));
            if let Some(text) = &prepare.from_expr {
                meet(StatementPart::Expr(text));
            }
        }
        S::CreateFunction(create) => param_default_parts(create.params(), meet),
        S::CreateProcedure(create) => param_default_parts(&create.params, meet),
        S::CreateTableFunction(create) => param_default_parts(&create.params, meet),
        S::CreateIndex(create) => {
            for key in &create.column_exprs {
                meet(StatementPart::Expr(key));
            }
            if let Some(condition) = &create.where_predicate {
                meet(StatementPart::Expr(condition));
            }
        }
        S::CreateDomain(create) => {
            if let Some(default) = &create.default_expr {
                meet(StatementPart::Expr(default));
            }
            for constraint in &create.constraints {
                domain_constraint_parts(constraint, meet);
            }
        }
        S::AlterDomain(alter) => match &alter.action {
            crate::ast::AlterDomainAction::SetDefault { expression, .. } => {
                meet(StatementPart::Expr(expression))
            }
            crate::ast::AlterDomainAction::AddConstraint { constraint, .. } => {
                domain_constraint_parts(constraint, meet)
            }
            crate::ast::AlterDomainAction::DropDefault { .. }
            | crate::ast::AlterDomainAction::SetNotNull { .. }
            | crate::ast::AlterDomainAction::DropNotNull { .. }
            | crate::ast::AlterDomainAction::DropConstraint { .. }
            | crate::ast::AlterDomainAction::RenameConstraint { .. }
            | crate::ast::AlterDomainAction::ValidateConstraint { .. }
            | crate::ast::AlterDomainAction::OwnerTo { .. }
            | crate::ast::AlterDomainAction::RenameTo { .. }
            | crate::ast::AlterDomainAction::SetSchema { .. } => {}
        },
        S::CreatePgPolicy(create) => {
            expr_parts(create.using_expr.as_deref(), meet);
            expr_parts(create.check_expr.as_deref(), meet);
        }
        S::AlterPgPolicy(alter) => match &alter.action {
            crate::ast::AlterPgPolicyAction::Modify {
                using_expr,
                check_expr,
                ..
            } => {
                expr_parts(using_expr.as_deref(), meet);
                expr_parts(check_expr.as_deref(), meet);
            }
            crate::ast::AlterPgPolicyAction::Rename { .. } => {}
        },
        S::CreateRowAccessPolicy(create) => {
            for expr in [&create.filter_expr, &create.body].into_iter().flatten() {
                meet(StatementPart::Expr(expr));
            }
        }
        S::AlterRowAccessPolicy(alter) => {
            use crate::ast::AstAlterRowAccessPolicyActionKind as K;
            match &alter.action.kind {
                K::SetBody { body, .. } => meet(StatementPart::Expr(body)),
                K::RenameTo { .. }
                | K::SetTag { .. }
                | K::UnsetTag { .. }
                | K::SetComment { .. }
                | K::UnsetComment { .. } => {}
            }
        }
        S::CreateMaskingPolicy(create) => meet(StatementPart::Expr(&create.body)),
        S::AlterMaskingPolicy(alter) => {
            use crate::ast::AstAlterMaskingPolicyActionKind as K;
            match &alter.action.kind {
                K::SetBody { body, .. } => meet(StatementPart::Expr(body)),
                K::RenameTo { .. }
                | K::SetTag { .. }
                | K::UnsetTag { .. }
                | K::SetComment { .. }
                | K::UnsetComment { .. } => {}
            }
        }
        S::CreateAggregationPolicy(create) => {
            if let Some(body) = &create.body {
                meet(StatementPart::Expr(body));
            }
        }
        S::AlterAggregationPolicy(alter) => {
            use crate::ast::AstAlterAggregationPolicyActionKind as K;
            for action in &alter.actions {
                match &action.kind {
                    K::SetBody { expression, .. } => {
                        if let Some(body) = expression {
                            meet(StatementPart::Expr(body));
                        }
                    }
                    K::RenameTo { .. }
                    | K::SetComment { .. }
                    | K::UnsetComment { .. }
                    | K::SetTag { .. }
                    | K::UnsetTag { .. } => {}
                }
            }
        }
        S::CreateProjectionPolicy(create) => {
            if let Some(body) = &create.body_expr {
                meet(StatementPart::Expr(body));
            }
        }
        S::AlterProjectionPolicy(alter) => {
            use crate::ast::AstAlterProjectionPolicyActionKind as K;
            match &alter.action.kind {
                K::SetBody { body_expr, .. } => {
                    if let Some(body) = body_expr {
                        meet(StatementPart::Expr(body));
                    }
                }
                K::RenameTo { .. }
                | K::SetTag { .. }
                | K::UnsetTag { .. }
                | K::SetComment { .. }
                | K::UnsetComment { .. } => {}
            }
        }
        S::CreateJoinPolicy(create) => {
            if let Some(body) = &create.body_expr {
                meet(StatementPart::Expr(body));
            }
        }
        S::AlterJoinPolicy(alter) => {
            use crate::ast::AstAlterJoinPolicyActionKind as K;
            match &alter.action.kind {
                K::SetBody { body_expr, .. } => {
                    if let Some(body) = body_expr {
                        meet(StatementPart::Expr(body));
                    }
                }
                K::RenameTo { .. }
                | K::SetComment { .. }
                | K::UnsetComment
                | K::SetTag { .. }
                | K::UnsetTag { .. } => {}
            }
        }
        S::CreateAlert(create) => {
            if let Some(condition) = &create.condition {
                query_parts(condition.as_deref(), meet);
            }
            if let Some(action) = &create.action {
                query_parts(action.as_deref(), meet);
            }
        }
        S::AlterAlert(alter) => {
            use crate::ast::AstAlterAlertActionKind as K;
            match &alter.action.kind {
                K::ModifyCondition { condition, .. } => query_parts(condition.as_deref(), meet),
                K::ModifyAction { body, .. } => query_parts(body.as_deref(), meet),
                K::Resume { .. } | K::Suspend { .. } | K::Set { .. } | K::Unset { .. } => {}
            }
        }
        S::CreatePgTrigger(create) => expr_parts(create.when_expr.as_deref(), meet),
        S::AlterTask(alter) => {
            use crate::ast::AstAlterTaskActionKind as K;
            match &alter.action.kind {
                K::ModifyAs { body, .. } => query_parts(body.as_deref(), meet),
                K::ModifyWhen { condition, .. } => expr_parts(condition.as_deref().ok(), meet),
                K::Unknown { .. } => {}
                K::Resume { .. }
                | K::Suspend { .. }
                | K::AddAfter { .. }
                | K::RemoveAfter { .. }
                | K::Set { .. }
                | K::SetTag { .. }
                | K::SetFinalize { .. }
                | K::Unset { .. }
                | K::UnsetTag { .. }
                | K::UnsetFinalize { .. }
                | K::RemoveWhen { .. } => {}
            }
        }
        // A statement with no expression or statement it runs beside the
        // statements of its bodies, which are statements of their own; one
        // whose expressions name objects only (`IDENTIFIER(…)` takes a
        // literal or a variable) or are built-in clustering keys; one whose
        // clauses are held as text only; or one of the template's.
        S::OpaqueContent { .. }
        | S::JinjaPlaceholder { .. }
        | S::Error { .. }
        | S::GoBatchSeparator { .. }
        | S::SqlcmdCommand { .. }
        | S::AlterAccount(_)
        | S::AlterApiIntegration(_)
        | S::AlterNotificationIntegration(_)
        | S::CreateShare(_)
        | S::AlterShare(_)
        | S::CreateDatashare(_)
        | S::AlterDatashare(_)
        | S::CreateSecurityIntegration(_)
        | S::AlterSecurityIntegration(_)
        | S::CreateCatalogIntegration(_)
        | S::AlterCatalogIntegration(_)
        | S::CreateMcpServer(_)
        | S::CreateExternalMcpServer(_)
        | S::AlterReplicationGroup(_)
        | S::AlterFailoverGroup(_)
        | S::AlterAuthenticationPolicy(_)
        | S::AlterCatalog(_)
        | S::AlterConnection(_)
        | S::AlterDatabase(_)
        | S::AlterDynamicTable(_)
        | S::AlterExternalAccessIntegration(_)
        | S::AlterExternalLocation(_)
        | S::AlterFunction(_)
        | S::AlterIndex(_)
        | S::AlterMaterializedView(_)
        | S::AlterNetworkPolicy(_)
        | S::AlterPasswordPolicy(_)
        | S::AlterPgTrigger(_)
        | S::PgCreateEventTrigger(_)
        | S::PgAlterEventTrigger(_)
        | S::AlterPipe(_)
        | S::AlterProcedure(_)
        | S::AlterSchema(_)
        | S::AlterSequence(_)
        | S::AlterSessionPolicy(_)
        | S::AlterSession(_)
        | S::AlterStage(_)
        | S::AlterStorageCredential(_)
        | S::AlterStorageIntegration(_)
        | S::AlterStream(_)
        | S::AlterType(_)
        | S::AlterUser(_)
        | S::AlterView(_)
        | S::AlterVolume(_)
        | S::AlterWarehouse(_)
        | S::AnalyzeStmt(_)
        | S::UpdateStatistics(_)
        | S::DropStatistics(_)
        | S::AlterStatistics(_)
        | S::Await { .. }
        | S::BeginTransaction { .. }
        | S::Block(_)
        | S::BqAlterModel(_)
        | S::BqAlterVectorIndex(_)
        | S::BqCreateSearchIndex(_)
        | S::BqCreateSnapshotTable(_)
        | S::BqCreateVectorIndex(_)
        | S::BqDropModel(_)
        | S::BqDropSearchIndex(_)
        | S::BqDropSnapshotTable(_)
        | S::BqDropVectorIndex(_)
        | S::BqExportModel(_)
        | S::BqLoadData(_)
        | S::MysqlRenameTable(_)
        | S::CreateEvent(_)
        | S::AlterEvent(_)
        | S::CreateMysqlTrigger(_)
        | S::Cancel { .. }
        | S::CloseCursor { .. }
        | S::CommentOn(_)
        | S::Commit { .. }
        | S::Unload { .. }
        | S::RedshiftCopy { .. }
        | S::CopyIntoTable { .. }
        | S::CreateApiIntegration(_)
        | S::CreateNotificationIntegration(_)
        | S::CreateAuthenticationPolicy(_)
        | S::CreateCatalog(_)
        | S::AlterUserMapping(_)
        | S::DropUserMapping(_)
        | S::CreateUserMapping(_)
        | S::CreateForeignTable(_)
        | S::ImportForeignSchema(_)
        | S::CreateForeignServer(_)
        | S::AlterForeignServer(_)
        | S::MssqlAlterServerConfiguration(_)
        | S::MssqlCreateExternalDataSource(_)
        | S::MssqlAlterExternalDataSource(_)
        | S::CreateConnection(_)
        | S::CreateExtension(_)
        | S::CreateExternalAccessIntegration(_)
        | S::CreateExternalLocation(_)
        | S::CreateExternalTable(_)
        | S::CreateExternalSchema(_)
        | S::CreateSynonym(_)
        | S::CreateMssqlTrigger(_)
        | S::CreateNetworkPolicy(_)
        | S::CreatePasswordPolicy(_)
        | S::CreatePipe(_)
        | S::CreateSequence(_)
        | S::CreateSessionPolicy(_)
        | S::CreateStage(_)
        | S::CreateStorageCredential(_)
        | S::CreateStorageIntegration(_)
        | S::CreateStream(_)
        | S::CreateType(_)
        | S::CreateVolume(_)
        | S::CreateWarehouse(_)
        | S::DeclareCondition { .. }
        | S::DeclareHandler(_)
        | S::Deny(_)
        | S::AlterAuthorization(_)
        | S::MssqlExecuteAs(_)
        | S::MssqlRevert { .. }
        | S::MssqlAuditDdl(_)
        | S::MssqlEventDdl(_)
        | S::MssqlSecurityObjectDdl(_)
        | S::Describe(_)
        | S::DescribeHistory(_)
        | S::MssqlBackup(_)
        | S::MssqlRestore(_)
        | S::MssqlDbcc(_)
        | S::MssqlKeyManagement(_)
        | S::MssqlSecurityPolicy(_)
        | S::MssqlKeyBackup(_)
        | S::MssqlAssembly(_)
        | S::MssqlAddSignature(_)
        | S::MssqlSetuser(_)
        | S::MssqlAlterServiceMasterKey(_)
        | S::PgAlterDefaultPrivileges(_)
        | S::DoBlock(_)
        | S::Drop(_)
        | S::DropAggregationPolicy(_)
        | S::DropAllRowAccessPolicies(_)
        | S::DropApiIntegration(_)
        | S::DropNotificationIntegration(_)
        | S::DropAuthenticationPolicy(_)
        | S::DropCatalog(_)
        | S::DropConnection(_)
        | S::DropDatabase(_)
        | S::DropDomain(_)
        | S::DropExternalAccessIntegration(_)
        | S::DropExternalLocation(_)
        | S::DropMaskingPolicy(_)
        | S::DropTrigger(_)
        | S::MssqlTriggerState(_)
        | S::DropNetworkPolicy(_)
        | S::DropPasswordPolicy(_)
        | S::DropPgPolicy(_)
        | S::DropPipe(_)
        | S::DropProjectionPolicy(_)
        | S::DropJoinPolicy(_)
        | S::DropRowAccessPolicy(_)
        | S::DropSchema(_)
        | S::DropSessionPolicy(_)
        | S::DropStorageCredential(_)
        | S::DropStorageIntegration(_)
        | S::DropStream(_)
        | S::DropTask(_)
        | S::DropVolume(_)
        | S::DropWarehouse(_)
        | S::ExecuteImmediateFrom(_)
        | S::GetDiagnostics { .. }
        | S::Grant(_)
        | S::Loop(_)
        | S::MssqlAlterExternalModel(_)
        | S::MssqlBulkInsert(_)
        | S::MssqlCreateExternalModel(_)
        | S::MssqlCreateVectorIndex(_)
        | S::MssqlDropExternalModel(_)
        | S::MssqlGoto(_)
        | S::MssqlLabel(_)
        | S::MssqlPrint(_)
        | S::MssqlRaiserror(_)
        | S::MssqlSetOption(_)
        | S::MysqlUnlockTables(_)
        | S::MssqlThrow(_)
        | S::MssqlTryCatch(_)
        | S::MssqlWaitfor(_)
        | S::Null { .. }
        | S::AlterPrincipal(_)
        | S::PgAlterRule(_)
        | S::PgAlterSystem(_)
        | S::PgAlterTableTriggerState(_)
        | S::PgAlterTablespace(_)
        | S::PgCluster(_)
        | S::PgCreateAggregate(_)
        | S::PgCreateOperator(_)
        | S::CreatePrincipal(_)
        | S::PgCreateTablespace(_)
        | S::PgDeallocate(_)
        | S::PgDiscard(_)
        | S::PgDropExtension(_)
        | S::PgAlterExtension(_)
        | S::PgDropIndex(_)
        | S::PgDropOwned(_)
        | S::DropPrincipal(_)
        | S::PgDropRule(_)
        | S::PgDropSequence(_)
        | S::PgDropTablespace(_)
        | S::PgDropType(_)
        | S::PgListen(_)
        | S::PgLockTable(_)
        | S::PgNotify(_)
        | S::PgPublication(_)
        | S::PgReassignOwned(_)
        | S::PgSet(_)
        | S::PgSubscription(_)
        | S::PgUnlisten(_)
        | S::Reconfigure { .. }
        | S::MssqlServerCommand { .. }
        | S::Reindex(_)
        | S::RepairTable(_)
        | S::Resignal { .. }
        | S::Revoke(_)
        | S::Rollback { .. }
        | S::Savepoint(_)
        | S::Show(_)
        | S::Signal { .. }
        | S::Truncate(_)
        | S::UncacheTable(_)
        | S::UndropDatabase(_)
        | S::UndropSchema(_)
        | S::UndropTable(_)
        | S::UndropType(_)
        | S::CreateTag(_)
        | S::AlterTag(_)
        | S::CreateFileFormat(_)
        | S::AlterFileFormat(_)
        | S::UndropTag(_)
        | S::CreateSecret(_)
        | S::AlterSecret(_)
        | S::CreateNetworkRule(_)
        | S::AlterNetworkRule(_)
        | S::CreateResourceMonitor(_)
        | S::AlterResourceMonitor(_)
        | S::CreateComputePool(_)
        | S::AlterComputePool(_)
        | S::CreateGitRepository(_)
        | S::CreateExternalFunction(_)
        | S::AlterGitRepository(_)
        | S::CreateImageRepository(_)
        | S::AlterImageRepository(_)
        | S::CreateStreamlit(_)
        | S::AlterStreamlit(_)
        | S::CreateService(_)
        | S::AlterService(_)
        | S::CreateNotebook(_)
        | S::CreateSnapshot(_)
        | S::AlterSnapshot(_)
        | S::CreateContact(_)
        | S::AlterContact(_)
        | S::AlterNotebook(_)
        | S::CreateSemanticView(_)
        | S::AlterSemanticView(_)
        | S::CreateCortexSearchService(_)
        | S::AlterCortexSearchService(_)
        | S::CreateApplication(_)
        | S::AlterApplication(_)
        | S::CreateApplicationPackage(_)
        | S::AlterApplicationPackage(_)
        | S::CreateListing(_)
        | S::AlterListing(_)
        | S::CreateManagedAccount(_)
        | S::CreateAccount(_)
        | S::StageFileCommand(_)
        | S::CreateDataMetricFunction(_)
        | S::CreateReplicationFailoverGroup(_)
        | S::Use(_)
        | S::Vacuum(_) => {}
    }
}

/// What a `CREATE TABLE` holds ([`statement_parts`]): the query of a
/// `CREATE TABLE … AS`, the point a clone reads at, the clustering keys,
/// and, as their text, each column's default, generated expression and
/// constraints, each table constraint no reader parsed, and the partition
/// key.
fn create_table_parts<'a>(
    create: &'a crate::ast::AstCreateTable,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    if let Some(Ok(query)) = &create.ctas_query {
        meet(StatementPart::query(query));
    }
    if let Some(clause) = create.time_travel.as_deref() {
        time_travel_parts(clause, meet);
    }
    for key in create.cluster_by_exprs.iter().flatten() {
        meet(StatementPart::Expr(key));
    }
    for column in &create.columns {
        column_parts(column, meet);
    }
    for constraint in &create.constraints {
        table_constraint_parts(constraint, meet);
    }
}

/// What a column definition holds ([`statement_parts`]): its default, its
/// generated expression and what its own constraints hold, each where it is
/// read.
fn column_parts<'a>(
    column: &'a crate::ast::AstCreateTableColumn,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for expr in [&column.default_expr, &column.virtual_expr] {
        expr_parts(expr.as_deref(), meet);
    }
    use crate::ast::AstConstraintKind as Kind;
    for own in &column.constraints {
        let exprs = match &own.kind {
            // The column's own default, met above.
            Kind::Default { .. } => continue,
            Kind::PrimaryKey { .. }
            | Kind::Unique { .. }
            | Kind::ForeignKey { .. }
            | Kind::Check { .. }
            | Kind::Exclude { .. }
            | Kind::NotNull { .. }
            | Kind::Connection { .. }
            | Kind::Expect { .. } => own.kind.exprs(),
        };
        for expr in exprs {
            meet(StatementPart::Expr(expr));
        }
    }
}

/// What a table's constraint holds ([`statement_parts`]): each expression it
/// holds that is read.
fn table_constraint_parts<'a>(
    constraint: &'a crate::ast::AstCreateTableConstraint,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    let details = constraint.details.iter();
    for expr in details.flat_map(|details| details.kind.exprs()) {
        meet(StatementPart::Expr(expr));
    }
}

/// What a constraint an `ALTER TABLE` adds holds ([`statement_parts`]): each
/// expression it holds where every one is read.
fn constraint_parts<'a>(
    expressions: Option<&'a [AstExpr]>,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for expr in expressions.into_iter().flatten() {
        meet(StatementPart::Expr(expr));
    }
}

/// The value of each of `args`, where they are read.
fn argument_parts<'a>(
    args: &'a Result<Vec<crate::ast::AstCallArg>, crate::ast::UnreadText>,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for arg in args.iter().flatten() {
        meet(StatementPart::Expr(&arg.value));
    }
}

/// What a flow of a pipeline holds ([`statement_parts`]): the call that reads
/// its source, and which changes delete a row, empty the table or come later.
/// The queries it runs are its bodies.
fn flow_parts<'a>(flow: &'a crate::ast::AstCreateFlow, meet: &mut dyn FnMut(StatementPart<'a>)) {
    use crate::ast::{AstFlowMode, AstFlowSource};
    let changes = match &flow.mode {
        AstFlowMode::AutoCdc { changes, .. } | AstFlowMode::ApplyChanges(changes) => changes,
        AstFlowMode::Insert(_) => return,
    };
    match &changes.source {
        AstFlowSource::StreamCall(call) => meet(StatementPart::Table(call)),
        AstFlowSource::Relation(_) | AstFlowSource::Snapshot { .. } => {}
    }
    let options = &changes.options;
    for expr in [
        &options.apply_as_delete,
        &options.apply_as_truncate,
        &options.sequence_by,
        &options.system_sequence_by,
    ] {
        expr_parts(expr.as_deref(), meet);
    }
}

/// What an `ALTER TABLE` action holds ([`statement_parts`]): the clustering
/// keys, the expressions of a column it adds, a default and a constraint it
/// writes, and, as its text, each it holds that no reader parsed: a column
/// it changes, a partition's bound, an action no reader classified.
fn alter_table_action_parts<'a>(
    action: &'a crate::ast::AstAlterTableActionKind,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    use crate::ast::{AstAlterTableActionKind as K, AstNamedTableAction as N};
    match action {
        K::ChangeColumn { .. } | K::AlterColumn { .. } | K::AlterColumnList { .. } => {}
        K::AddColumn { columns, .. } => {
            for definition in columns
                .iter()
                .filter_map(|column| column.definition.as_deref())
            {
                column_parts(definition, meet);
            }
        }
        K::AddConstraint { expressions, .. } => constraint_parts(expressions.as_deref(), meet),
        K::ClusterBy { exprs, .. } => {
            for key in exprs.iter().flatten() {
                meet(StatementPart::Expr(key));
            }
        }

        K::AlterColumnSetDefault { expr, .. } => expr_parts(expr.as_deref(), meet),
        K::AttachPartition { .. }
        | K::TriggerState { .. }
        | K::GovernanceSpan { .. }
        | K::Unknown { .. } => {}
        K::NamedAction { kind, .. } => match kind {
            N::AddCheck
            | N::AddDefault
            | N::AddPartition
            | N::AddPeriod
            | N::AlterConstraint
            | N::PartitionMaintenance => {}
            N::DropConstraint
            | N::DropIndex
            | N::DropForeignKey
            | N::DropCheck
            | N::DropPartition
            | N::DropPeriod
            | N::DropSystemVersioning
            | N::AddPrivacyPolicy
            | N::DropPrivacyPolicy
            | N::IdentifierFields
            | N::DropSnapshotName
            | N::AddPrimaryKey
            | N::AddUnique
            | N::AddIndex
            | N::CheckConstraint
            | N::NocheckConstraint
            | N::EnableTrigger
            | N::DisableTrigger
            | N::ChangeTracking
            | N::FiletableNamespace
            | N::Rebuild
            | N::RenameIndex
            | N::RenameConstraint
            | N::AlterIndex
            | N::ValidateConstraint
            | N::TableOption
            | N::Inherit
            | N::NoInherit
            | N::ReplicaIdentity
            | N::Distribution
            | N::RuleState
            | N::SearchOptimization
            | N::DropUnique
            | N::ResetOptions
            | N::RowLevelSecurity
            | N::KeysState
            | N::DropFeature { .. }
            | N::SetLocation
            | N::ReplaceColumns
            | N::RefreshSchedule
            | N::RefreshFiles
            | N::Refresh
            | N::SuspendRefresh
            | N::ResumeRefresh
            | N::AddFiles
            | N::RemoveFiles
            | N::AppendFrom
            | N::PredictiveOptimization => {}
        },
        // An option list the parser reads as names and values, a secret's
        // value recorded where its name takes one.
        K::SetOptions { .. }
        | K::AlterColumnSetOptions { .. }
        | K::RenameTo { .. }
        | K::RenameColumn { .. }
        | K::SwapWith { .. }
        | K::DropColumn { .. }
        | K::DropConstraint { .. }
        | K::DropClusteringKey { .. }
        | K::SuspendRecluster { .. }
        | K::ResumeRecluster { .. }
        | K::Set { .. }
        | K::Unset { .. }
        | K::AddRowAccessPolicy(_)
        | K::DropRowAccessPolicy { .. }
        | K::DropAllRowAccessPolicies { .. }
        | K::SetRowFilter { .. }
        | K::DropRowFilter { .. }
        | K::SetAggregationPolicy { .. }
        | K::UnsetAggregationPolicy { .. }
        | K::SetJoinPolicy { .. }
        | K::UnsetJoinPolicy { .. }
        | K::SetColumnMaskingPolicy(_)
        | K::UnsetColumnMaskingPolicy { .. }
        | K::SetColumnMask { .. }
        | K::AddColumnMasked { .. }
        | K::DropColumnMask { .. }
        | K::SetColumnProjectionPolicy(_)
        | K::UnsetColumnProjectionPolicy { .. }
        | K::SetTag { .. }
        | K::UnsetTag { .. }
        | K::SetColumnTag { .. }
        | K::UnsetColumnTag { .. }
        | K::AddSearchOptimization { .. }
        | K::DropSearchOptimization { .. }
        | K::SetDataMetricSchedule { .. }
        | K::UnsetDataMetricSchedule { .. }
        | K::AddDataMetricFunction { .. }
        | K::DropDataMetricFunction { .. }
        | K::AddStorageLifecyclePolicy { .. }
        | K::DropStorageLifecyclePolicy { .. }
        | K::SetDefaultCollate { .. }
        | K::DropPrimaryKey { .. }
        | K::AlterColumnDropNotNull { .. }
        | K::AlterColumnSetDataType { .. }
        | K::AlterColumnDropDefault { .. }
        | K::SetTblProperties { .. }
        | K::UnsetTblProperties { .. }
        | K::RowLevelSecurity { .. }
        | K::OwnerTo { .. }
        | K::SetSchema { .. }
        | K::DetachPartition { .. }
        | K::SwitchTo { .. } => {}
    }
}

/// The expression `expr` of a statement, where it was read
/// ([`statement_parts`]).
fn expr_parts<'a>(expr: Option<&'a AstExpr>, meet: &mut dyn FnMut(StatementPart<'a>)) {
    if let Some(expr) = expr {
        meet(StatementPart::Expr(expr));
    }
}

/// The query a statement runs, where it was read ([`statement_parts`]).
fn query_parts<'a>(
    query: Result<&'a crate::ast::AstStmt, &crate::ast::UnreadText>,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    if let Ok(query) = query {
        meet(StatementPart::query(query));
    }
}

/// The defaults of a routine's parameters ([`statement_parts`]).
fn param_default_parts<'a>(
    params: &'a [crate::ast::AstProcedureParam],
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for param in params {
        expr_parts(param.default_expr.as_deref(), meet);
    }
}

/// The condition of a domain's `CHECK` ([`statement_parts`]).
fn domain_constraint_parts<'a>(
    constraint: &'a crate::ast::DomainConstraint,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    use crate::ast::DomainConstraintKind;
    match &constraint.kind {
        DomainConstraintKind::Check { expression, .. } => meet(StatementPart::Expr(expression)),
        DomainConstraintKind::NotNull { .. } | DomainConstraintKind::Null { .. } => {}
    }
}

/// The expressions of a select list: each item's, and a star's
/// replacements.
fn projection_parts<'a>(
    projection: &'a crate::ast::AstProjection,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    use crate::ast::AstProjectionKind;
    match &projection.kind {
        AstProjectionKind::Columns(items) => {
            projection_item_parts(items.iter().map(|item| item.as_ref()), meet)
        }
        AstProjectionKind::Star(star) => {
            for item in star.replace.iter().flat_map(|replace| &replace.items) {
                meet(StatementPart::Expr(&item.expr));
            }
        }
    }
}

/// The parts of a `SELECT` ([`statement_parts`]).
fn select_parts<'a>(select: &'a crate::ast::AstSelect, meet: &mut dyn FnMut(StatementPart<'a>)) {
    meet(StatementPart::Rows(SelectedRows::of(select)));
    match select.set_quantifier.as_deref() {
        Some(crate::ast::AstSetQuantifier::DistinctOn { exprs, .. }) => {
            for expr in exprs {
                meet(StatementPart::Expr(expr));
            }
        }
        Some(crate::ast::AstSetQuantifier::All | crate::ast::AstSetQuantifier::Distinct) | None => {
        }
    }
    if let Some(top) = &select.top {
        meet(StatementPart::Expr(&top.expr));
    }
    projection_parts(&select.projection, meet);
    for item in &select.from {
        match &item.kind {
            crate::ast::FromItemKind::TableRef(table) => table_ref_parts(table, meet),
            crate::ast::FromItemKind::JinjaBlock(_)
            | crate::ast::FromItemKind::JinjaTableName(_) => {}
        }
    }
    for clause in [&select.where_clause, &select.having, &select.qualify]
        .into_iter()
        .flatten()
    {
        condition_parts(clause, meet);
    }
    if let Some(group_by) = &select.group_by {
        group_by_parts(group_by, meet);
    }
    if let Some(connect_by) = &select.connect_by {
        for expr in connect_by
            .start_with_condition
            .iter()
            .chain(&connect_by.conditions)
        {
            meet(StatementPart::Expr(expr));
        }
        order_by_parts(connect_by.order_siblings_by.as_ref(), meet);
    }
    order_by_parts(select.order_by.as_deref(), meet);
    for expr in [&select.limit, &select.offset].into_iter().flatten() {
        meet(StatementPart::Expr(expr));
    }
    window_clause_parts(select.window_clause.as_deref(), meet);
}

/// The parts of the items of a select list ([`statement_parts`]).
fn projection_item_parts<'a>(
    items: impl Iterator<Item = &'a crate::ast::ProjectionItem>,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    use crate::ast::ProjectionItemKind;
    for item in items {
        match &item.kind {
            ProjectionItemKind::SelectItem(item) => meet(StatementPart::Expr(&item.expr)),
            ProjectionItemKind::JinjaBlock(_) => {}
        }
    }
}

/// The parts of the window definitions of a `WINDOW` clause
/// ([`statement_parts`]).
fn window_clause_parts<'a>(
    clause: Option<&'a crate::ast::AstWindowClause>,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for definition in clause.iter().flat_map(|clause| &clause.definitions) {
        let spec = &definition.window_spec;
        for expr in &spec.partition_by {
            meet(StatementPart::Expr(expr));
        }
        for item in &spec.order_by {
            meet(StatementPart::Expr(&item.expr));
        }
        if let Some(frame) = &spec.frame {
            for bound in std::iter::once(&frame.start).chain(&frame.end) {
                if let Some(value) = &bound.value {
                    meet(StatementPart::Expr(value));
                }
            }
        }
    }
}

/// The parts of a `WHERE`, `HAVING` or `QUALIFY` clause ([`statement_parts`]).
fn condition_parts<'a>(
    clause: &'a crate::ast::ConditionClause,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    meet(StatementPart::Expr(&clause.expr));
    for (_, expr) in &clause.continuation_fragments {
        meet(StatementPart::Expr(expr));
    }
}

/// The expressions a `GROUP BY` groups by ([`statement_parts`]).
fn group_by_parts<'a>(
    group_by: &'a crate::ast::AstGroupBy,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    use crate::ast::{AstGroupByVariant, AstGroupElementKind};
    let items: Vec<&crate::ast::AstGroupItem> = match &group_by.variant {
        AstGroupByVariant::Standard(items) => items.iter().collect(),
        AstGroupByVariant::Elements(elements) => elements
            .iter()
            .flat_map(|element| match &element.kind {
                AstGroupElementKind::Expr(item) => vec![item],
                AstGroupElementKind::Cube { items, .. }
                | AstGroupElementKind::Rollup { items, .. } => items.iter().collect(),
                AstGroupElementKind::GroupingSets { sets, .. } => {
                    sets.iter().flat_map(|set| &set.items).collect()
                }
                AstGroupElementKind::EmptySet => Vec::new(),
            })
            .collect(),
        AstGroupByVariant::All | AstGroupByVariant::JinjaPlaceholder(_) => Vec::new(),
    };
    for item in items {
        meet(StatementPart::Expr(&item.expr));
    }
}

/// The parts of a table a `FROM` reads and of the tables joined to it
/// ([`statement_parts`]).
fn table_ref_parts<'a>(
    table: &'a crate::ast::AstTableRef,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    // Joins nested deeper than the stack lets the analyzer walk are not
    // read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    match &table.source {
        crate::ast::AstTableSource::Subquery(subquery) => {
            meet(StatementPart::query(&subquery.query));
        }
        crate::ast::AstTableSource::Values(values) => {
            for expr in values.values.rows.iter().flatten() {
                meet(StatementPart::Expr(expr));
            }
        }
        crate::ast::AstTableSource::TableFunction(function) => {
            // A call in `TABLE(…)` the parser read no call of is held as
            // its text.
            if let Some(call) = &function.call {
                meet(StatementPart::Table(call));
            }
        }
        crate::ast::AstTableSource::RowsFrom(rows_from) => {
            for function in &rows_from.rows_from.functions {
                meet(StatementPart::Table(&function.call));
            }
        }
        crate::ast::AstTableSource::Named(_) | crate::ast::AstTableSource::Stage(_) => {}
        crate::ast::AstTableSource::Joined(joined) => table_ref_parts(&joined.table, meet),
        crate::ast::AstTableSource::SemanticView(semantic) => {
            let items = semantic
                .metrics
                .iter()
                .chain(&semantic.facts)
                .chain(&semantic.dimensions);
            for item in items {
                meet(StatementPart::Expr(&item.expr));
            }
            if let Some(filter) = &semantic.filter {
                meet(StatementPart::Expr(filter));
            }
            for variable in &semantic.variables {
                meet(StatementPart::Expr(&variable.value));
            }
        }
    }
    if let Some(clause) = table.time_travel.as_deref() {
        time_travel_parts(clause, meet);
    }
    if let Some(changes) = &table.changes {
        meet(StatementPart::Expr(time_travel_point(
            &changes.at_before.kind,
        )));
        if let Some(end) = &changes.end {
            meet(StatementPart::Expr(time_travel_point(&end.kind)));
        }
    }
    if let Some(sample) = &table.sample {
        sample_parts(sample, meet);
    }
    if let Some(pivot) = &table.pivot {
        pivot_parts(pivot, meet);
    }
    if let Some(recognize) = &table.match_recognize {
        match_recognize_parts(recognize, meet);
    }
    for join in table.joins.iter() {
        join_parts(join, meet);
    }
}

/// The parts of a sample clause ([`statement_parts`]).
fn sample_parts<'a>(
    sample: &'a crate::ast::AstSampleClause,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    use crate::ast::AstSampleSize;
    match &sample.size {
        AstSampleSize::Probability(expr) | AstSampleSize::Rows(expr) => {
            meet(StatementPart::Expr(expr))
        }
        AstSampleSize::Bucket { bucket, buckets } => {
            meet(StatementPart::Expr(bucket));
            meet(StatementPart::Expr(buckets));
        }
    }
    if let Some(seed) = &sample.seed {
        meet(StatementPart::Expr(seed));
    }
}

/// The parts of a `PIVOT` clause ([`statement_parts`]).
fn pivot_parts<'a>(pivot: &'a crate::ast::AstPivotClause, meet: &mut dyn FnMut(StatementPart<'a>)) {
    use crate::ast::AstPivotInValues;
    for aggregate in &pivot.aggregates {
        meet(StatementPart::Expr(&aggregate.expr));
    }
    meet(StatementPart::Expr(&pivot.for_column));
    match &pivot.in_values {
        AstPivotInValues::ValueList(values) => {
            for value in values {
                meet(StatementPart::Expr(&value.value));
            }
        }
        AstPivotInValues::Any(order) => {
            for item in order.iter().flatten() {
                meet(StatementPart::Expr(&item.expr));
            }
        }
        AstPivotInValues::Subquery(query) => meet(StatementPart::query(query)),
        AstPivotInValues::OpaqueList(_) => {}
    }
    if let Some(default) = &pivot.default_on_null {
        meet(StatementPart::Expr(default));
    }
}

/// The parts of a `MATCH_RECOGNIZE` clause ([`statement_parts`]).
fn match_recognize_parts<'a>(
    recognize: &'a crate::ast::AstMatchRecognize,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for expr in recognize.partition_by.iter().flatten() {
        meet(StatementPart::Expr(expr));
    }
    order_by_parts(recognize.order_by.as_ref(), meet);
    for measure in &recognize.measures {
        meet(StatementPart::Expr(&measure.expr));
    }
    for symbol in &recognize.define {
        meet(StatementPart::Expr(&symbol.expr));
    }
}

/// The parts of a query: its `WITH`, then those of its own, in written order
/// ([`statement_parts`]).
fn parts_of_query<'a>(query: &'a crate::ast::AstQuery, meet: &mut dyn FnMut(StatementPart<'a>)) {
    use crate::ast::AstQuery;
    with_parts(query.with_clause(), meet);
    match query {
        AstQuery::Select(select) => select_parts(select, meet),
        AstQuery::Set(set) => {
            for query in set.queries() {
                meet(StatementPart::query(query));
            }
            order_by_parts(set.order_by.as_deref(), meet);
            for expr in [&set.limit, &set.offset].into_iter().flatten() {
                meet(StatementPart::Expr(expr));
            }
        }
        AstQuery::Values(values) => {
            for expr in values.values.rows.iter().flatten() {
                meet(StatementPart::Expr(expr));
            }
            order_by_parts(values.order_by.as_deref(), meet);
            for expr in [&values.limit, &values.offset].into_iter().flatten() {
                meet(StatementPart::Expr(expr));
            }
        }
        AstQuery::Pipe(pipe) => pipe_parts(pipe, meet),
    }
}

/// The parts of a pipe query but its first `WITH`: its input, and what each
/// operator evaluates or reads, in written order ([`parts_of_query`]).
fn pipe_parts<'a>(pipe: &'a crate::ast::AstPipeQuery, meet: &mut dyn FnMut(StatementPart<'a>)) {
    use crate::ast::{AstPipeGrouping, AstPipeInput, AstPipeLimit, AstPipeOperatorKind};
    match &pipe.input {
        AstPipeInput::From { items, .. } => {
            for item in items {
                match &item.kind {
                    crate::ast::FromItemKind::TableRef(table) => table_ref_parts(table, meet),
                    crate::ast::FromItemKind::JinjaBlock(_)
                    | crate::ast::FromItemKind::JinjaTableName(_) => {}
                }
            }
        }
        AstPipeInput::Query(query) => meet(StatementPart::query(query)),
    }
    let grouping_parts = |grouping: Option<&'a AstPipeGrouping>,
                          meet: &mut dyn FnMut(StatementPart<'a>)| {
        match grouping {
            Some(AstPipeGrouping::Keys { keys, .. }) => {
                for key in keys {
                    meet(StatementPart::Expr(&key.expr));
                }
            }
            Some(AstPipeGrouping::Shared { group_by, .. }) => group_by_parts(group_by, meet),
            None => {}
        }
    };
    for operator in &pipe.operators {
        match &operator.kind {
            AstPipeOperatorKind::Select(select) => {
                projection_item_parts(select.items.iter(), meet);
                grouping_parts(select.group_by.as_ref(), meet);
                window_clause_parts(select.window.as_ref(), meet);
            }
            AstPipeOperatorKind::Extend(extend) => {
                projection_item_parts(extend.items.iter(), meet);
                window_clause_parts(extend.window.as_ref(), meet);
            }
            AstPipeOperatorKind::Set { assignments, .. } => {
                for assignment in assignments {
                    meet(StatementPart::Expr(&assignment.value));
                }
            }
            AstPipeOperatorKind::Drop { .. }
            | AstPipeOperatorKind::Rename { .. }
            | AstPipeOperatorKind::As { .. }
            | AstPipeOperatorKind::Distinct { .. } => {}
            AstPipeOperatorKind::Where { predicate, .. } => meet(StatementPart::Expr(predicate)),
            AstPipeOperatorKind::Limit(AstPipeLimit::Limit { count, offset, .. }) => {
                meet(StatementPart::Expr(count));
                if let Some(offset) = offset {
                    meet(StatementPart::Expr(&offset.skip));
                }
            }
            AstPipeOperatorKind::Limit(AstPipeLimit::Offset(offset)) => {
                meet(StatementPart::Expr(&offset.skip));
            }
            AstPipeOperatorKind::Aggregate(aggregate) => {
                for item in &aggregate.items {
                    meet(StatementPart::Expr(&item.expr));
                }
                grouping_parts(aggregate.grouping.as_ref(), meet);
            }
            AstPipeOperatorKind::OrderBy(order_by) => order_by_parts(Some(order_by), meet),
            AstPipeOperatorKind::Join(joins) => {
                for join in joins {
                    join_parts(join, meet);
                }
            }
            AstPipeOperatorKind::SetOperation(set) => {
                for query in &set.queries {
                    meet(StatementPart::query(query));
                }
            }
            AstPipeOperatorKind::Call { call, .. } => meet(StatementPart::Table(call)),
            AstPipeOperatorKind::TableSample(sample) => sample_parts(sample, meet),
            AstPipeOperatorKind::With(with) => with_parts(Some(with), meet),
            AstPipeOperatorKind::Pivot { pivot, .. } => pivot_parts(pivot, meet),
            AstPipeOperatorKind::Unpivot { .. } => {}
            AstPipeOperatorKind::MatchRecognize(recognize) => {
                match_recognize_parts(recognize, meet)
            }
        }
    }
}

/// The parts of a joined table and of its join condition
/// ([`statement_parts`]).
fn join_parts<'a>(join: &'a crate::ast::AstJoin, meet: &mut dyn FnMut(StatementPart<'a>)) {
    use crate::ast::AstJoinConstraint;
    table_ref_parts(&join.right, meet);
    if let Some(condition) = &join.match_condition {
        meet(StatementPart::Expr(&condition.condition));
    }
    match &join.constraint {
        AstJoinConstraint::On(condition) => meet(StatementPart::Expr(condition)),
        AstJoinConstraint::Using(_) | AstJoinConstraint::None => {}
    }
}

/// The point in time a time-travel clause reads at ([`statement_parts`]).
fn time_travel_parts<'a>(
    clause: &'a crate::ast::AstTimeTravelClause,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    use crate::ast::AstTimeTravelClause;
    match clause {
        AstTimeTravelClause::SnowflakeAtBefore(at) => {
            meet(StatementPart::Expr(time_travel_point(&at.kind)))
        }
        AstTimeTravelClause::ForSystemTime(system_time) => match &system_time.range {
            crate::ast::AstSystemTimeRange::AsOf(expr) => meet(StatementPart::Expr(expr)),
            crate::ast::AstSystemTimeRange::FromTo(start, end)
            | crate::ast::AstSystemTimeRange::Between(start, end)
            | crate::ast::AstSystemTimeRange::ContainedIn(start, end) => {
                meet(StatementPart::Expr(start));
                meet(StatementPart::Expr(end));
            }
            crate::ast::AstSystemTimeRange::All => {}
        },
        AstTimeTravelClause::DatabricksAsOf(as_of) => meet(StatementPart::Expr(&as_of.expr)),
        AstTimeTravelClause::AsOfTimestamp(as_of) => meet(StatementPart::Expr(&as_of.expr)),
    }
}

/// The expression of a Snowflake `AT` / `BEFORE` point.
fn time_travel_point(kind: &crate::ast::AstTimeTravelKind) -> &AstExpr {
    use crate::ast::AstTimeTravelKind;
    match kind {
        AstTimeTravelKind::Timestamp(expr)
        | AstTimeTravelKind::Offset(expr)
        | AstTimeTravelKind::Statement(expr)
        | AstTimeTravelKind::Stream(expr)
        | AstTimeTravelKind::Version(expr)
        | AstTimeTravelKind::VersionTag(expr)
        | AstTimeTravelKind::VersionRef(expr) => expr,
    }
}

/// The queries of a `WITH` clause ([`statement_parts`]).
fn with_parts<'a>(
    with: Option<&'a crate::ast::AstWithClause>,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for item in with.iter().flat_map(|with| &with.ctes) {
        match item {
            crate::ast::CteItem::Cte(cte) => meet(StatementPart::query(&cte.query)),
            crate::ast::CteItem::JinjaBlock(_) => {}
        }
    }
}

/// The expressions an `ORDER BY` sorts by ([`statement_parts`]).
fn order_by_parts<'a>(
    order_by: Option<&'a crate::ast::AstOrderBy>,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for item in order_by.iter().flat_map(|order_by| &order_by.items) {
        meet(StatementPart::Expr(&item.expr));
    }
}

/// The expressions a `RETURNING` list returns ([`statement_parts`]).
fn returning_parts<'a>(
    returning: Option<&'a crate::ast::AstReturning>,
    meet: &mut dyn FnMut(StatementPart<'a>),
) {
    for item in returning.iter().flat_map(|returning| &returning.items) {
        meet(StatementPart::Expr(&item.expr));
    }
}

/// A call of a named function an expression makes
/// ([`AstExpr::FunctionCall`]).
#[derive(Clone, Copy)]
pub(crate) struct FunctionCall<'a> {
    pub(crate) expr: &'a AstExpr,
    /// The function's name.
    pub(crate) name: Span,
    pub(crate) args: &'a [Box<crate::ast::AstFunctionArg>],
}

/// A function call a statement makes ([`statement_sites`]), with where it
/// sits.
pub(crate) struct FoundCall<'a> {
    pub(crate) call: FunctionCall<'a>,
    /// Whether a `FROM` reads the call as a table.
    pub(crate) table: bool,
    /// It sits in a query the statement holds, which may run it any
    /// number of times.
    pub(crate) nested: bool,
    /// How many rows the `SELECT` whose part it is gives; `None` where it
    /// is a part of no `SELECT`'s.
    pub(crate) rows: Option<SelectedRows>,
    /// It sits in an expression that may not be evaluated.
    pub(crate) conditional: bool,
    /// It sits in an operand a dialect whose evaluation of operands may
    /// skip any may not evaluate ([`ExprPart::Operand`]).
    pub(crate) operand: bool,
}

/// MySQL's `@v := value` in an expression of a statement
/// ([`statement_sites`]), with where it sits.
pub(crate) struct FoundAssignment<'a> {
    pub(crate) target: &'a AstExpr,
    pub(crate) value: &'a AstExpr,
    /// It sits in a query the statement holds.
    pub(crate) nested: bool,
    /// How many rows the `SELECT` whose part it is gives.
    pub(crate) rows: Option<SelectedRows>,
    /// It sits in an expression that may not be evaluated.
    pub(crate) conditional: bool,
    /// It sits in an operand ([`FoundCall::operand`]).
    pub(crate) operand: bool,
}

/// The function calls and the assignments in the expressions of a
/// statement and of the queries it holds ([`statement_sites`]).
#[derive(Default)]
pub(crate) struct ExprSites<'a> {
    pub(crate) calls: Vec<FoundCall<'a>>,
    pub(crate) assignments: Vec<FoundAssignment<'a>>,
}

/// Every function call `stmt` makes, and every assignment its expressions
/// make, at any depth, in written order: in each part of it
/// ([`statement_parts`]) and in the queries those hold, those of a query
/// `stmt` is held in `nested`.
pub(crate) fn statement_sites<'a>(
    stmt: impl Into<StatementRef<'a>>,
    nested: bool,
    sites: &mut ExprSites<'a>,
) {
    // A query nested deeper than the stack lets the analyzer walk is not
    // read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return;
    };
    let mut rows = None;
    statement_parts(stmt.into(), &mut |part| {
        let (expr, table) = match part {
            StatementPart::Expr(expr) => (expr, None),
            StatementPart::Table(expr) => (expr, Some(expr.node_id())),
            StatementPart::Query(query) => return statement_sites(query, true, sites),
            StatementPart::Rows(given) => {
                rows = Some(given);
                return;
            }
        };
        // The conditional and operand spans that hold where the walk is:
        // what a span holds is met right after it.
        let mut conditional: Vec<Span> = Vec::new();
        let mut operands: Vec<Span> = Vec::new();
        walk_expr_parts(expr, &mut |part| match part {
            ExprPart::Call(call) => sites.calls.push(FoundCall {
                call,
                table: table == Some(call.expr.node_id()),
                nested,
                rows,
                conditional: open_over(&mut conditional, call.expr.span()),
                operand: open_over(&mut operands, call.expr.span()),
            }),
            ExprPart::Assigned { target, value } => sites.assignments.push(FoundAssignment {
                target,
                value,
                nested,
                rows,
                conditional: open_over(&mut conditional, target.span()),
                operand: open_over(&mut operands, target.span()),
            }),
            ExprPart::Statement(inner) => statement_sites(inner, true, sites),
            ExprPart::Conditional(span) => {
                open_over(&mut conditional, span);
                conditional.push(span);
            }
            ExprPart::Operand(span) => {
                open_over(&mut operands, span);
                operands.push(span);
            }
            ExprPart::Column(_)
            | ExprPart::Unread(_)
            | ExprPart::Identifier(_)
            | ExprPart::Windowed => {}
        })
    });
}

/// Whether a span of `open`, each within the one before it, holds `span`,
/// met after them in a walk in written order. A span that does not hold it
/// is dropped: nothing the walk meets later lies in it.
fn open_over(open: &mut Vec<Span>, span: Span) -> bool {
    while let Some(last) = open.last() {
        if last.start <= span.start && span.end <= last.end {
            return true;
        }
        open.pop();
    }
    false
}

/// Walk a [`RelPlan`] for function calls that run an argument as SQL text,
/// as the dialect's table of its routines says (`function_run`):
/// `dblink_exec` and `OPENQUERY` on another server (`DblinkExec`),
/// PostgreSQL's `query_to_xml` in the session (`RoutineArgument`). Each
/// produces a [`DynamicSqlCallIr`]. Used by lib-level dispatch for
/// top-level query statements (SELECT / INSERT / UPDATE / DELETE / MERGE)
/// where the dynamic-SQL surface is an expression, not a dedicated
/// statement type. `stmt` is the statement of `plan`: an argument it writes is
/// read as one a statement runs is (`dynamic_sql_call`). `parameters` are
/// those of the routine whose body holds it.
pub fn collect_function_dynamic_sql_calls(
    plan: &RelPlan,
    stmt: &crate::ast::AstStmt,
    classifier: &dyn crate::facts::reasoning::DynamicSqlClassifier,
    source: &str,
    parameters: &[IdentKey],
) -> Vec<DynamicSqlCallIr> {
    let mut collector = CrossServerCallCollector {
        out: Vec::new(),
        stmt,
        written: std::cell::OnceCell::new(),
        classifier,
        source,
        parameters,
    };
    collector.visit_rel_plan(plan);
    collector.out
}

/// Whether an expression of `stmt` calls a function `dialect` defines that
/// runs an argument as SQL, or writes one into SQL it runs.
pub fn calls_a_runner(
    stmt: &crate::ast::AstStmt,
    source: &str,
    dialect: &dyn crate::dialect::Dialect,
) -> bool {
    let runs = |routine: &crate::dialect::SystemRoutine| routine.reaches_sql();
    let own = [dialect.system_routines(), dialect.builtin_routines()];
    if !own.into_iter().flatten().any(runs) {
        return false;
    }
    let mut sites = ExprSites::default();
    statement_sites(stmt, false, &mut sites);
    sites.calls.iter().any(|found| {
        let name = crate::ir::utils::slice_span(source, found.call.name).unwrap_or("");
        let name = crate::ir::lower::routine_name(name);
        let parts: Vec<&str> = name.iter().map(IdentKey::as_str).collect();
        dialect.system_routine(&parts).is_some_and(runs)
    })
}

struct CrossServerCallCollector<'c> {
    out: Vec<DynamicSqlCallIr>,
    stmt: &'c crate::ast::AstStmt,
    /// Each argument the statement writes in a function call, by its span.
    written: std::cell::OnceCell<std::collections::HashMap<(u32, u32), &'c AstExpr>>,
    classifier: &'c dyn crate::facts::reasoning::DynamicSqlClassifier,
    source: &'c str,
    parameters: &'c [IdentKey],
}

impl<'c> CrossServerCallCollector<'c> {
    /// The call at `span` that runs `run`, on `server`.
    fn call(&self, run: FunctionRun<'_>, server: Option<Span>, span: Span) -> DynamicSqlCallIr {
        let FunctionRun {
            surface,
            argument,
            part,
        } = run;
        // No `NodeId` on `ScalarExpr::FuncCall` — use a sentinel zero.
        // Finding-emission witnesses use the span (the call site) for
        // line/col.
        let node = NodeId::new(0);
        let written = argument.and_then(|arg| self.as_written(arg));
        let text = TextRun {
            surface,
            text: match written {
                Some(sql) if part => RunText::Part(sql),
                Some(sql) => RunText::Expr(sql),
                None => RunText::ArgumentNotRead,
            },
            parameterization: DynamicSqlParameterizationIr::NotApplicable,
            argument_span: argument.map(scalar_expr_span),
            place: RunPlace::Elsewhere,
            server,
        };
        let call = dynamic_sql_call(
            &text,
            node,
            span,
            self.classifier,
            self.source,
            self.parameters,
        );
        match (written, argument) {
            // An argument the plan makes, which the statement writes nowhere.
            (None, Some(made)) => DynamicSqlCallIr {
                argument: self.classifier.classify_scalar_arg(made),
                ..call
            },
            (Some(_), _) | (None, None) => call,
        }
    }

    /// `arg`, an argument of a call of the plan, as the statement writes it.
    fn as_written(&self, arg: &ScalarExpr) -> Option<&'c AstExpr> {
        use crate::ast::AstFunctionArg;
        let written = self.written.get_or_init(|| {
            let mut sites = ExprSites::default();
            statement_sites(self.stmt, false, &mut sites);
            let calls = sites.calls.iter();
            calls
                .flat_map(|found| found.call.args)
                .filter_map(|arg| match arg.as_ref() {
                    AstFunctionArg::Positional(value) | AstFunctionArg::Named { value, .. } => {
                        Some(value.as_ref())
                    }
                    AstFunctionArg::Lambda { .. }
                    | AstFunctionArg::AliasedArg { .. }
                    | AstFunctionArg::BulkArg { .. }
                    | AstFunctionArg::Unparsed { .. }
                    | AstFunctionArg::Table { .. }
                    | AstFunctionArg::DataType { .. }
                    | AstFunctionArg::NonValue { .. }
                    | AstFunctionArg::Stage { .. }
                    | AstFunctionArg::Introduced { .. } => None,
                })
                .map(|value| ((value.span().start, value.span().end), value))
                .collect()
        });
        let at = scalar_expr_span(arg);
        written.get(&(at.start, at.end)).copied()
    }
}

impl<'a> RelPlanVisitor<'a> for CrossServerCallCollector<'_> {
    fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
        walk_rel_plan(self, plan);
    }

    fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
        if let ScalarExpr::FuncCall {
            func,
            args,
            named_args,
            span,
            ..
        } = expr
        {
            let name = called_name(func).unwrap_or_default();
            let FunctionRuns { runs, server } = function_runs(name, args, named_args);
            let server = server.map(scalar_expr_span);
            for run in runs {
                let call = self.call(run, server, *span);
                self.out.push(call);
            }
        }
        walk_scalar_expr(self, expr);
    }
}

/// The table a write through `call` writes, where `call` runs a query on
/// another server (T-SQL `OPENQUERY(srv, 'q')`): named by the function, on
/// the server the call names, its cause [`UnknownName::RemoteQuery`].
///
/// [`UnknownName::RemoteQuery`]: crate::context::node_metadata::UnknownName::RemoteQuery
pub(crate) fn remote_query_table(
    call: &ScalarExpr,
    source: &str,
) -> Option<crate::context::node_metadata::TableRef> {
    let ScalarExpr::FuncCall {
        func,
        args,
        named_args,
        span,
        ..
    } = call
    else {
        return None;
    };
    let name = called_name(func)?;
    let FunctionRuns { runs, server } = function_runs(name, args, named_args);
    let remote = |run: &FunctionRun<'_>| run.surface.is_on_another_server();
    if !runs.iter().any(remote) {
        return None;
    }
    let mut table = crate::context::node_metadata::TableRef::new(name.to_string());
    table.server = server.map(|server| {
        let at = scalar_expr_span(server);
        source
            .get(at.start as usize..at.end as usize)
            .unwrap_or("")
            .trim()
            .to_string()
    });
    table.span = Some(*span);
    table.unknown = Some(crate::context::node_metadata::UnknownName::RemoteQuery);
    Some(table)
}

/// The name of the function `func` is, under the dialect in force.
fn called_name(func: &ResolvedFunc) -> Option<&str> {
    let dialect = crate::ir::normalize::dialect_in_force();
    func.name(dialect_catalog(dialect.as_ref()))
}

/// An argument a function call runs as SQL.
struct FunctionRun<'e> {
    surface: DynamicSqlSurfaceIr,
    /// `None` where the call does not decide which argument it is.
    argument: Option<&'e ScalarExpr>,
    /// Whether the function writes it into SQL of its own ([`RunText::Part`]).
    part: bool,
}

/// What a function call runs as SQL ([`function_runs`]).
#[derive(Default)]
struct FunctionRuns<'e> {
    runs: Vec<FunctionRun<'e>>,
    /// The server it runs on, where the call names one.
    server: Option<&'e ScalarExpr>,
}

/// What `expr`, an argument, is written as: text where it is a string, joins
/// one, or is a call that builds text (`format(…)`), through parentheses, a
/// conversion and each value it may be.
fn written_value(
    expr: &ScalarExpr,
    dialect: &dyn crate::dialect::Dialect,
) -> crate::dialect::WrittenValue {
    use crate::dialect::WrittenValue;
    // An expression nested deeper than the stack lets the analyzer walk is not
    // read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return WrittenValue::Other;
    };
    if let ScalarExpr::Lit {
        value: crate::ir::scalar::Lit::Bool(_),
        ..
    } = expr
    {
        return WrittenValue::Flag;
    }
    if let ScalarExpr::Cast { target_type, .. } = expr {
        let to = target_type.repr.trim();
        if to.eq_ignore_ascii_case("boolean") || to.eq_ignore_ascii_case("bool") {
            return WrittenValue::Flag;
        }
    }
    match scalar_text_node(expr) {
        TextNode::String(_) | TextNode::Joined { .. } => WrittenValue::Text,
        TextNode::Grouped(inner) | TextNode::Converted(inner, _) => written_value(inner, dialect),
        // One type for them all: a flag beside one, else text beside one.
        TextNode::Choice(values) => {
            let values: Vec<_> = values
                .iter()
                .map(|one| written_value(one, dialect))
                .collect();
            let any = |what: WrittenValue| values.contains(&what);
            match (any(WrittenValue::Flag), any(WrittenValue::Text)) {
                (true, _) => WrittenValue::Flag,
                (false, true) => WrittenValue::Text,
                (false, false) => WrittenValue::Other,
            }
        }
        node @ TextNode::Call { .. } => match concatenation_kind(node, dialect) {
            Some(_) => WrittenValue::Text,
            None => WrittenValue::Other,
        },
        TextNode::Fixed(_) | TextNode::Typed(..) | TextNode::Variable { .. } | TextNode::Other => {
            WrittenValue::Other
        }
    }
}

/// What a call of the function named `raw_name` with `args` and then
/// `named_args`, those written by name, runs as SQL: the call names a routine
/// of the dialect in force and fits a form of it that runs an argument, or
/// writes one into SQL it runs ([`crate::dialect::Dialect::system_routine`]).
fn function_runs<'e>(
    raw_name: &str,
    args: &'e [ScalarExpr],
    named_args: &'e [(IdentKey, ScalarExpr)],
) -> FunctionRuns<'e> {
    use crate::dialect::{ArgumentUse, WrittenArgument};
    let dialect = crate::ir::normalize::dialect_in_force();
    let name = crate::ir::lower::routine_name(raw_name);
    let parts: Vec<&str> = name.iter().map(IdentKey::as_str).collect();
    let Some(routine) = dialect
        .system_routine(&parts)
        .filter(|routine| routine.reaches_sql())
    else {
        return FunctionRuns::default();
    };
    let given: Vec<(Option<&str>, &ScalarExpr)> = args
        .iter()
        .map(|arg| (None, arg))
        .chain(
            named_args
                .iter()
                .map(|(name, arg)| (Some(name.as_str()), arg)),
        )
        .collect();
    let written: Vec<WrittenArgument<'_>> = given
        .iter()
        .map(|&(name, arg)| WrittenArgument {
            name,
            // No function's use of an argument is chosen by another's text.
            text: None,
            value: written_value(arg, dialect.as_ref()),
        })
        .collect();
    let surface = |reads: ArgumentUse| match reads {
        ArgumentUse::RunsSqlRemotely => Some(DynamicSqlSurfaceIr::DblinkExec),
        ArgumentUse::RunsSql | ArgumentUse::WritesIntoSql => {
            Some(DynamicSqlSurfaceIr::RoutineArgument)
        }
        ArgumentUse::RunsSqlInJob => Some(DynamicSqlSurfaceIr::JobStep),
        ArgumentUse::RunsSqlInOwnSession => Some(DynamicSqlSurfaceIr::OwnSessionArgument),
        ArgumentUse::Value
        | ArgumentUse::Server
        | ArgumentUse::Name
        | ArgumentUse::Flag
        | ArgumentUse::Command
        | ArgumentUse::Credential
        | ArgumentUse::ConnectionString => None,
    };
    let uses = routine.argument_uses(&written);
    let used = || {
        uses.iter()
            .zip(&given)
            .map(|(used, (_, arg))| (*used, *arg))
    };
    let mut runs: Vec<_> = used()
        .filter_map(|(used, arg)| {
            let used = used?;
            Some(FunctionRun {
                surface: surface(used)?,
                argument: Some(arg),
                part: used == ArgumentUse::WritesIntoSql,
            })
        })
        .collect();
    if runs.is_empty() {
        // Forms the call fits run an argument each its own way. A call that
        // fits none is another form of the routine: `OPENROWSET(BULK
        // '<file>', …)` reads a file.
        let undecided = [
            ArgumentUse::RunsSqlRemotely,
            ArgumentUse::RunsSql,
            ArgumentUse::RunsSqlInJob,
        ]
        .into_iter()
        .find(|reads| routine.fits_reading(&written, *reads));
        runs.extend(undecided.and_then(surface).map(|surface| FunctionRun {
            surface,
            argument: None,
            part: false,
        }));
    }
    let server = used().find(|(used, _)| *used == Some(ArgumentUse::Server));
    FunctionRuns {
        runs,
        server: server.map(|(_, arg)| arg),
    }
}

/// Walk a [`RelPlan`] for T-SQL `OPENROWSET(...)` call sites and
/// project each one's literal string arguments. Used for the
/// MSSQL-OPENROWSET-INLINE-CRED rule family — the rule pattern-matches
/// the connection-string argument (typically positional argument 2)
/// against known credential shapes (`Server=...;PWD=...`).
///
/// Non-literal arguments (variables, expressions, subqueries) are
/// silently dropped — the rule fires on literals only, since that's
/// where the security-review concern lives.
pub fn collect_openrowset_calls(plan: &RelPlan) -> Vec<Vec<RemoteSourceArg>> {
    collect_remote_source_calls(plan, "OPENROWSET")
}

/// Collect the string-literal arguments of each `OPENDATASOURCE(...)`
/// call (T-SQL ad-hoc remote-source access, `OPENDATASOURCE('provider',
/// 'connstr').db.schema.table`). The connection string carries inline
/// credentials in the same shapes as `OPENROWSET`. See
/// [`collect_openrowset_calls`].
pub fn collect_opendatasource_calls(plan: &RelPlan) -> Vec<Vec<RemoteSourceArg>> {
    collect_remote_source_calls(plan, "OPENDATASOURCE")
}

/// Collect the string-literal arguments of each call to the named
/// remote-source table function (`OPENROWSET` / `OPENDATASOURCE`).
/// Non-literal arguments are dropped — the security concern lives in the
/// literal connection string.
fn collect_remote_source_calls(plan: &RelPlan, func_name: &str) -> Vec<Vec<RemoteSourceArg>> {
    let mut collector = RemoteSourceCallCollector {
        target: crate::ir::normalize::normalize_identifier_as(
            func_name,
            crate::dialect::NameKind::Routine,
        ),
        out: Vec::new(),
    };
    collector.visit_rel_plan(plan);
    collector.out
}

/// An argument of a remote-source call that may hold a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteSourceArg {
    /// A string literal.
    String {
        /// The literal as written, quotes included.
        written: String,
        /// Where it is written.
        span: Span,
    },
    /// An argument kept as its text, such as `OPENROWSET`'s
    /// `'data source';'user';'password'` run.
    Text {
        /// Where it is written.
        span: Span,
    },
}

struct RemoteSourceCallCollector {
    target: String,
    out: Vec<Vec<RemoteSourceArg>>,
}

impl<'a> RelPlanVisitor<'a> for RemoteSourceCallCollector {
    fn visit_rel_plan(&mut self, plan: &'a RelPlan) {
        walk_rel_plan(self, plan);
    }

    fn visit_scalar_expr(&mut self, expr: &'a ScalarExpr) {
        if let ScalarExpr::FuncCall { func, args, .. } = expr {
            // Route through the centralized identifier-normalization
            // helper rather than ad-hoc quote stripping: it handles
            // each dialect's quote chars and case-folding rules.
            if crate::ir::normalize::normalize_identifier_as(
                called_name(func).unwrap_or_default(),
                crate::dialect::NameKind::Routine,
            ) == self.target
            {
                let string_args = args
                    .iter()
                    .filter_map(|a| match a {
                        ScalarExpr::Lit {
                            value: crate::ir::scalar::Lit::Str(s),
                            span,
                        } => Some(RemoteSourceArg::String {
                            written: s.clone(),
                            span: *span,
                        }),
                        ScalarExpr::Opaque { span, .. } => {
                            Some(RemoteSourceArg::Text { span: *span })
                        }
                        // The one dialect with these functions takes only
                        // strings there.
                        ScalarExpr::Column { .. }
                        | ScalarExpr::OuterRef { .. }
                        | ScalarExpr::Lit { .. }
                        | ScalarExpr::BinOp { .. }
                        | ScalarExpr::LogicalChain { .. }
                        | ScalarExpr::OperatorChain { .. }
                        | ScalarExpr::UnaryOp { .. }
                        | ScalarExpr::FuncCall { .. }
                        | ScalarExpr::Row { .. }
                        | ScalarExpr::Case { .. }
                        | ScalarExpr::Cast { .. }
                        | ScalarExpr::InList { .. }
                        | ScalarExpr::Between { .. }
                        | ScalarExpr::Like { .. }
                        | ScalarExpr::Exists { .. }
                        | ScalarExpr::ScalarSubquery { .. }
                        | ScalarExpr::QuantifiedCmp { .. }
                        | ScalarExpr::RowCmp { .. }
                        | ScalarExpr::WindowFn { .. }
                        | ScalarExpr::FieldAccess { .. }
                        | ScalarExpr::Lambda { .. }
                        | ScalarExpr::PatternVarRef { .. } => None,
                    })
                    .collect();
                self.out.push(string_args);
            }
        }
        walk_scalar_expr(self, expr);
    }
}

pub fn scalar_expr_span(expr: &ScalarExpr) -> Span {
    match expr {
        ScalarExpr::Column { span, .. } => *span,
        ScalarExpr::OuterRef { span, .. } => *span,
        ScalarExpr::Lit { span, .. } => *span,
        ScalarExpr::BinOp { span, .. } => *span,
        ScalarExpr::LogicalChain { span, .. } => *span,
        ScalarExpr::OperatorChain { span, .. } => *span,
        ScalarExpr::Like { span, .. } => *span,
        ScalarExpr::UnaryOp { span, .. } => *span,
        ScalarExpr::Row { span, .. } => *span,
        ScalarExpr::FuncCall { span, .. } => *span,
        ScalarExpr::Case { span, .. } => *span,
        ScalarExpr::Cast { span, .. } => *span,
        ScalarExpr::InList { span, .. } => *span,
        ScalarExpr::Between { span, .. } => *span,
        ScalarExpr::Exists { span, .. } => *span,
        ScalarExpr::ScalarSubquery { span, .. } => *span,
        ScalarExpr::QuantifiedCmp { span, .. } => *span,
        ScalarExpr::RowCmp { span, .. } => *span,
        ScalarExpr::WindowFn { span, .. } => *span,
        ScalarExpr::FieldAccess { span, .. } => *span,
        ScalarExpr::Lambda { span, .. } => *span,
        ScalarExpr::PatternVarRef { span, .. } => *span,
        ScalarExpr::Opaque { span, .. } => *span,
    }
}

/// Shape of a lowered dynamic-SQL string argument, with string-building
/// shapes decided by `refine`.
pub fn classify_scalar_expr_argument(
    expr: &ScalarExpr,
    refine: &dyn ShapeRefiner,
) -> DynamicSqlArgIr {
    // `||` concat and `+` are SQL string-building. MySQL `||` is logical-OR
    // — the parser lowers it to a logical OR per the dialect, so it is no
    // concatenation here.
    let dialect = crate::ir::normalize::dialect_in_force();
    match concatenation_kind(scalar_text_node(expr), dialect.as_ref()) {
        Some(
            ConcatenationKind::Operator | ConcatenationKind::Concat | ConcatenationKind::ConcatWs,
        ) => return refine.scalar_concat_shape(expr),
        Some(ConcatenationKind::Format) => {
            if let ScalarExpr::FuncCall { args, .. } = expr {
                return refine.scalar_format_shape(args);
            }
        }
        Some(ConcatenationKind::Replace | ConcatenationKind::Typed) | None => {}
    }
    if let ScalarExpr::Lit { value, .. } = expr {
        // A variable's value is a column of its own, not text of the script's.
        return match value {
            crate::ir::scalar::Lit::Variable { .. } => DynamicSqlArgIr::Variable,
            crate::ir::scalar::Lit::Null
            | crate::ir::scalar::Lit::Default
            | crate::ir::scalar::Lit::Bool(_)
            | crate::ir::scalar::Lit::Integer(_)
            | crate::ir::scalar::Lit::Float(_)
            | crate::ir::scalar::Lit::Str(_)
            | crate::ir::scalar::Lit::Interval { .. }
            | crate::ir::scalar::Lit::Bytes { .. }
            | crate::ir::scalar::Lit::Typed { .. }
            | crate::ir::scalar::Lit::Variant(_) => DynamicSqlArgIr::Literal,
        };
    }
    // An argument nested deeper than the stack lets the analyzer walk is
    // not read.
    let Some(_frame) = crate::ir::lower::enter_nested() else {
        return DynamicSqlArgIr::Unknown;
    };
    match chosen_node(scalar_text_node(expr), dialect_catalog(dialect.as_ref())) {
        TextNode::Variable { .. } => DynamicSqlArgIr::Variable,
        TextNode::Grouped(inner) => classify_scalar_expr_argument(inner, refine),
        TextNode::Converted(value, conversion) => converted_shape(
            classify_scalar_expr_argument(value, refine),
            conversion.cuts,
        ),
        TextNode::Choice(choices) => choices
            .into_iter()
            .map(|choice| classify_scalar_expr_argument(choice, refine))
            .reduce(lattice_join)
            .unwrap_or(DynamicSqlArgIr::Unknown),
        TextNode::String(_)
        | TextNode::Fixed(_)
        | TextNode::Joined { .. }
        | TextNode::Typed(..)
        | TextNode::Call { .. }
        | TextNode::Other => DynamicSqlArgIr::Unknown,
    }
}

/// What names the routine `stmt` calls where a value may: the variable of
/// `EXEC @proc`, or the `IDENTIFIER(…)` name of `CALL IDENTIFIER(…)`;
/// `None` for a routine named as written.
pub(crate) fn called_by_value(stmt: &crate::ast::AstStmt) -> Option<CalledByValue<'_>> {
    use crate::ast::{AstExecTarget, AstRun};
    match stmt.run()? {
        AstRun::Exec(exec) => match exec.target {
            AstExecTarget::Variable { span } => Some(CalledByValue::Variable { exec, span }),
            AstExecTarget::Text | AstExecTarget::Procedure { .. } => None,
        },
        AstRun::Call(call) => call
            .identifier
            .map(|name| CalledByValue::Identifier(call.name, name)),
        AstRun::Text(_)
        | AstRun::Prepare(_)
        | AstRun::Prepared(_)
        | AstRun::QueryRows(_)
        | AstRun::File(_) => None,
    }
}

/// What names a routine a statement calls ([`called_by_value`]).
pub(crate) enum CalledByValue<'s> {
    /// A variable, at this span, in T-SQL's `EXEC @p …`.
    Variable {
        exec: &'s crate::ast::AstMssqlExec,
        span: Span,
    },
    /// A name written with `IDENTIFIER(…)`, at this span, as the parser
    /// read its parts.
    Identifier(Span, &'s crate::ast::AstIdentifierName),
}
