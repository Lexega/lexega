// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! Seam between recognition and reasoning.
//!
//! Fact extraction recognises what each statement structurally is. The
//! semantic analyses that refine those facts — nullability, lineage,
//! taint, uniqueness, constraint propagation, dynamic-SQL argument
//! resolution, cross-statement schema state — are reached only through
//! the traits in this module, so the extraction walk never names an
//! analysis directly. [`RecognitionOnly`] answers every query with "no
//! information": a run against it yields recognition facts alone, with
//! every reasoning-derived field left at its default.

use std::collections::BTreeSet;

use crate::ast::{AstExpr, AstProcedureParam, AstScript, AstStmt, NodeId};
use crate::context::node_metadata::IdentKey;
use crate::ir::catalog_context::{IndexedCatalogContext, TagRef};
use crate::ir::column::{BindingTable, ColumnId};
use crate::ir::constraint_types::IrColumnConstraints;
use crate::ir::dynamic_sql::{
    classify_execute_immediate_arg, classify_scalar_expr_argument, DynamicSqlArgIr,
    DynamicSqlCallIr, SpliceClass, SyntacticShapes,
};
use crate::ir::model_catalog::ModelCatalog;
use crate::ir::plan::RelPlan;
use crate::ir::FunctionCatalog;
use crate::lexer::token::Span;

use super::catalog::{LineageHopKind, Nullability, TaintLabel, ValueExposure};
use super::ddl::ExportedColumn;
use super::privilege::{ObjectGrantImpactFacts, RoleGrantImpactFacts};
use super::query::{
    ColumnConstraintEvent, OrTautologyEvent, PredicateCrossScopeEffect, QueryFacts,
    RepeatedSubqueryEvent, TemporalJoinTable,
};
use super::statement::StatementFacts;

/// Everything a reasoning handle needs about one statement's plan.
pub struct QueryInputs<'a> {
    pub plan: &'a RelPlan,
    pub bindings: &'a BindingTable,
    /// The attached catalog, when the caller resolved one.
    pub catalog: Option<&'a IndexedCatalogContext>,
    pub function_catalog: &'a FunctionCatalog,
    pub source: &'a str,
}

/// Everything a reasoning handle needs about one script.
pub struct ScriptInputs<'a> {
    pub script: &'a AstScript,
    pub source: &'a str,
    pub dialect_name: &'a str,
    /// The fold the script was read with.
    pub fold: &'a dyn ScriptFold,
    pub catalog: Option<&'a crate::catalog::CatalogIndex>,
    pub model_catalog: Option<&'a ModelCatalog>,
    /// The SQL text the script runs, as the engine read it for the run:
    /// the texts the script builds are parsed through it, each parse shared
    /// by the readers that hold it ([`crate::dynamic_bodies::DynamicBodies::built`]).
    pub bodies: &'a crate::dynamic_bodies::DynamicBodies,
    /// The function catalog in force at each statement of the script, as
    /// the engine lowers it.
    pub functions: &'a crate::ir::ScriptFunctions,
    /// What the scripts run before this one, in order, left dropped or
    /// renamed away ([`EarlierRemovals`]); none for a script read on its
    /// own.
    pub earlier: &'a EarlierRemovals,
    /// Of SQL text, what the script running it holds removed there
    /// ([`ScriptReasoning::removed_at`]).
    pub removed_here: Option<&'a crate::script_reader::ReadingState>,
    /// What each of the script's statements that drops a table drops, by
    /// the statement's span.
    pub table_drops: &'a std::collections::HashMap<crate::lexer::Span, TableDrop>,
}

/// What a statement that drops a table drops, wherever it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableDrop {
    /// A temporary table, on every path into it.
    pub temporary: bool,
    /// Where it drops a temporary table, a table of its name may stand
    /// behind that one: the name then names what it named before the
    /// temporary table was made.
    pub behind: bool,
}

/// A table's name as a script's schema changes name it: each part
/// normalized, its database and schema where the statement or the session
/// gave them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TableIdentity {
    pub database: Option<IdentKey>,
    pub schema: Option<IdentKey>,
    pub name: IdentKey,
}

impl TableIdentity {
    /// The identity of `table` by the parts it is named by.
    pub fn of(table: &crate::context::node_metadata::TableRef) -> Self {
        Self::from_components(table.db.as_deref(), table.schema.as_deref(), &table.name)
    }

    /// The identity of the parts written, each normalized.
    pub fn from_components(database: Option<&str>, schema: Option<&str>, name: &str) -> Self {
        Self {
            database: database.map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
            schema: schema.map(|s| IdentKey::new_as(s, crate::dialect::NameKind::Relation)),
            name: IdentKey::new_as(name, crate::dialect::NameKind::Relation),
        }
    }

    /// Whether `other` may name the same table: the name is the same, and
    /// the schema and the database each are where both give it and may be
    /// where either omits it. `analytics.foo` and `staging.foo` are not.
    pub fn partial_match(&self, other: &Self) -> bool {
        fn compatible(a: &Option<IdentKey>, b: &Option<IdentKey>) -> bool {
            match (a, b) {
                (Some(a), Some(b)) => a == b,
                (Some(_), None) | (None, Some(_)) | (None, None) => true,
            }
        }
        self.name == other.name
            && compatible(&self.schema, &other.schema)
            && compatible(&self.database, &other.database)
    }
}

/// Where the tables a statement names are, as its session finds them
/// ([`ScriptReasoning::attach_stale_references`]).
pub trait TablePlaces {
    /// The table `table`, a name as the statement writes it, names: a
    /// name the session leaves to its search path is in the first schema
    /// of the path that holds it, else in the path's first; any other as
    /// written. Each part normalized.
    fn place_of(&self, table: &super::identity::TableRef) -> TableIdentity;
}

/// What the scripts run before a script, in order, left removed, as their
/// statements outside a routine's body did it: each table or view dropped
/// or renamed away and not made again on every path after, and each column
/// dropped from a table and not added again nor the table made again.
/// Nothing a statement did to a temporary table, which its session holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EarlierRemovals {
    pub tables: Vec<RemovedTable>,
    pub columns: Vec<RemovedColumn>,
}

/// A table or view a script run before dropped or renamed away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedTable {
    pub table: TableIdentity,
    pub removal: TableRemoval,
    pub at: EarlierStatement,
}

/// How a table was removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableRemoval {
    Dropped(super::query::DroppedObjectKind),
    /// Renamed to the name written.
    RenamedTo(String),
}

/// A column a script run before dropped from a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedColumn {
    pub table: TableIdentity,
    pub column: IdentKey,
    pub at: EarlierStatement,
}

/// Where in a script run before a statement is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlierStatement {
    /// The 0-indexed position, among that script's top-level statements,
    /// of the statement or of the one holding it.
    pub index: u32,
    /// That script's file, where it is named.
    pub file: Option<String>,
}

/// Where a routine call site sits, for inter-procedural dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallSiteKind {
    /// T-SQL `EXEC proc [args]`.
    MssqlExec,
    /// `CALL proc(args)`.
    Call,
    /// `f(args)` in an expression of a statement.
    Function,
}

impl CallSiteKind {
    /// Whether the call is a statement of its own, not a function's in an
    /// expression ([`crate::dialect::ParameterBinding::place`]).
    pub fn is_statement(self) -> bool {
        match self {
            CallSiteKind::MssqlExec | CallSiteKind::Call => true,
            CallSiteKind::Function => false,
        }
    }
}

/// A routine call site whose callee may reach a dynamic-SQL sink.
pub struct CallSite<'a> {
    /// The statement that makes the call.
    pub statement: Span,
    pub span: Span,
    pub callee_name_span: Span,
    /// The routine, by the parts of its name, where a variable written at
    /// `callee_name_span` names it (`EXEC @p …`).
    pub callee: Option<&'a [IdentKey]>,
    pub args_span: Option<Span>,
    pub args: &'a [crate::ir::dynamic_sql::CallArgument<'a>],
    pub node_id: NodeId,
    pub kind: CallSiteKind,
    /// The keys of the parameters of the procedure or function whose body
    /// holds the call; none at the top level.
    pub parameters: &'a [IdentKey],
}

/// The procedures the variable an `EXEC` calls its procedure by may name
/// ([`DynamicSqlClassifier::procedures_named`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProceduresNamed {
    /// Each by the parts of its name, once.
    pub names: Vec<Vec<IdentKey>>,
    /// Whether its value may be one not known.
    pub others: bool,
}

impl ProceduresNamed {
    /// Those of a value not known.
    pub fn not_known() -> Self {
        Self {
            names: Vec::new(),
            others: true,
        }
    }
}

/// A definition, in another script of the run, of a routine a call names
/// ([`Reasoning::routines_elsewhere`]): each of its parameters in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutineRun {
    pub parameters: Vec<ParameterRun>,
    /// Whether what it runs is not established
    /// ([`crate::dynamic_bodies::definition_unread`]): it may run any argument it is called
    /// with.
    pub unread: bool,
}

/// A parameter of a routine another script of the run defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParameterRun {
    /// Its name, as a variable of the routine's body is known; `None` for
    /// one with no name.
    pub name: Option<IdentKey>,
    /// How the routine runs the text of the argument written to it; `None`
    /// where it runs none of it.
    pub run: Option<ArgumentRun>,
    /// How what the routine writes the argument into, or passes it on to,
    /// names a secret, by the evidence a reading of its own script finds: an
    /// argument bound to it is that secret.
    pub secret: lexega_syntax::secrets::Naming,
    /// Whether the routine runs it, whole, as an operating-system command.
    pub command: bool,
    /// How its mode takes a call's argument in the dialect
    /// ([`crate::dialect::Dialect::parameter_binding`]).
    pub binding: crate::dialect::ParameterBinding,
}

/// A column whose values a script reads back and runs as SQL text:
/// the table it is of, as the script names it,
/// and its name as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunColumn {
    pub table: crate::context::node_metadata::TableRef,
    pub column: String,
}

/// How a routine runs the text of an argument it is called with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentRun {
    /// As the whole text of a statement it runs.
    Whole,
    /// Written into the text it builds and runs.
    WrittenInto,
}

/// A column reference inside a filter predicate together with what the
/// predicate does to NULLs in that column. `nullability` is the
/// column's classification at the predicate site, every proof applied.
pub struct PredicateNullWitness {
    pub predicate_span: Span,
    pub column: ColumnId,
    pub column_ref_span: Option<Span>,
    pub nullability: Nullability,
    pub drops_null_row: bool,
    pub null_addressed: bool,
    pub drops_padded_row: bool,
    pub aggregate_derived: bool,
    pub inequality_compared: bool,
    /// The operators that compare the column with a literal `NULL`, each
    /// once, in the order the predicate writes them.
    pub null_literal_operators: Vec<crate::ir::scalar::ComparisonOp>,
    pub inner_join_key_protected: bool,
}

/// A column of an earlier outer join's padded row that a join drops or
/// is not shown to keep, with its nullability where the join reads it.
pub struct DroppedPaddedColumn {
    pub column: ColumnId,
    /// Where the join's condition, or its lateral right operand, first
    /// reads the column; `None` where the join names no reference to it
    /// (a `USING` or `NATURAL` join).
    pub column_ref_span: Option<Span>,
    pub nullability: Nullability,
}

/// Where a column is read: a plan node and where in it.
#[derive(Clone, Copy)]
pub struct ReadSite<'a> {
    pub node: &'a RelPlan,
    pub at: ReadAt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAt {
    /// What the node's inputs left.
    Context,
    /// A DML node's context after one definition group's predicate.
    Selected(usize),
    /// After the node's own definitions.
    Defined,
    /// The node's output.
    Output,
    /// A join's `ON` column, for the rule that asks about join keys.
    JoinKey,
}

/// Reach of a privilege grant through the catalog's role hierarchy.
#[derive(Default)]
pub struct GrantImpacts {
    /// One for each role the statement gives a role.
    pub roles: Vec<RoleGrantImpactFacts>,
    pub object: Option<ObjectGrantImpactFacts>,
}

/// What analysing the SQL text a script runs gave, placed in the script
/// ([`crate::run_bodies::analyze_run_bodies`]).
pub struct DynamicBodyOutcome {
    /// Each finding, with the span of the statement that runs the body.
    pub(crate) findings: Vec<(crate::lexer::token::Span, crate::analyzer::RuleMatch)>,
    pub(crate) tables_read: std::collections::HashSet<String>,
    pub(crate) tables_written: std::collections::HashSet<String>,
    /// What each statement of a body acts on, with the span of the
    /// statement that runs the body.
    pub(crate) subjects: Vec<(crate::lexer::token::Span, crate::analyzer::StatementSubject)>,
    /// The span in the script's text of each secret a body's analysis found
    /// in the text the script writes it from: every report of the script
    /// masks it (`crate::facts::secrets::Secrets`).
    pub(crate) secrets: Vec<crate::lexer::token::Span>,
    /// The span in the script's text of each variable or parameter whose
    /// value a body's text takes where one of its statements takes a
    /// secret: what it holds is the secret.
    pub(crate) secret_references: Vec<lexega_syntax::secrets::SecretPlace>,
    /// Why SQL each statement runs was not read, by the statement's span.
    pub(crate) runs_not_read:
        std::collections::BTreeMap<(u32, u32), Vec<crate::analyzer::RunUnread>>,
    /// Each statement of a body with its facts, where the run keeps them.
    pub(crate) traces: Vec<crate::analyzer::StatementTrace>,
}

impl DynamicBodyOutcome {
    pub(crate) fn empty() -> Self {
        Self {
            findings: Vec::new(),
            tables_read: std::collections::HashSet::new(),
            tables_written: std::collections::HashSet::new(),
            subjects: Vec::new(),
            secrets: Vec::new(),
            secret_references: Vec::new(),
            runs_not_read: std::collections::BTreeMap::new(),
            traces: Vec::new(),
        }
    }
}

/// Fact fields a [`Reasoning`] provider supplies or refines, as
/// `(enclosing key, field)`. `*` matches any enclosing key. Array
/// positions do not count as keys, so a field of every element of
/// `aggregates` is enclosed by `aggregates`.
///
/// Under [`RecognitionOnly`] each of these holds its default, so a rule
/// that reads one sees less than a provider would show it.
///
/// What an `EXEC @p` calls is no field here: every `EXEC` that names its
/// procedure reads the same without a provider, and only one that leaves
/// the name to a variable needs its value
/// ([`DynamicSqlClassifier::procedures_named`]).
pub const REASONING_FIELDS: &[(&str, &str)] = &[
    // How the run read a routine call: its body run where it is called.
    ("routine_calls", "reading"),
    // Nullability of a column at its use site.
    ("*", "nullability"),
    ("*", "nullability_from"),
    ("aggregates", "on_nullable_argument"),
    ("*", "null_effects"),
    ("joins", "dropped_padded_columns"),
    ("*", "cross_scope_effects"),
    // Constraint propagation over predicates.
    ("*", "column_constraints"),
    ("*", "or_tautologies"),
    // A predicate that keeps every row only because a column is proven
    // non-null.
    ("*", "has_tautology_where"),
    ("*", "has_non_null_tautology_where"),
    // Uniqueness and key relationships of join columns.
    ("on_columns", "unique_key_backing_known"),
    ("on_columns", "unique_key_backed"),
    ("on_columns", "fk_relationship"),
    // Cardinality.
    ("scopes", "has_high_cardinality_group_by"),
    ("scopes", "high_cardinality_group_by_columns"),
    ("window_functions", "partition_high_cardinality"),
    // Volatility along lineage.
    ("aggregates", "deterministic"),
    ("window_functions", "deterministic"),
    // Temporal columns of the scans a statement joins.
    ("*", "temporal_gating_expressions"),
    ("*", "temporal_join_tables"),
    // What analysis shows of each column of the relation a statement
    // returns or makes.
    ("output_columns", "nullable"),
    ("output_columns", "sources"),
    ("output_columns", "taint_tags"),
    ("output_columns", "constraints"),
    // Taint.
    ("projections", "taint_labels"),
    ("projections", "value_exposure"),
    ("written_columns", "value_taint_labels"),
    ("written_columns", "value_exposure"),
    // Where a column comes from.
    ("projections", "sources"),
    ("written_columns", "sources"),
    ("projections", "direct_sources"),
    ("written_columns", "direct_sources"),
    ("projections", "complete"),
    ("written_columns", "complete"),
    ("*", "lineage"),
    ("stage", "exported_columns"),
    // Dynamic-SQL argument resolution.
    ("dynamic_sql_calls", "argument"),
    ("dynamic_sql_calls", "argument_parameter"),
    ("dynamic_sql_calls", "taint_splices"),
    // Cross-statement schema state.
    ("*", "stale_table_refs"),
    ("*", "stale_column_refs"),
    // Repeated subqueries.
    ("*", "repeated_subqueries"),
    // Access a grant opens up, read from the catalog's grant graph.
    ("privilege", "role_grant_impact"),
    ("privilege", "role_grant_impacts"),
    ("privilege", "object_grant_impact"),
];

/// Fact fields a build that reads a script along its paths supplies or
/// refines ([`Reasoning::fold_reader`]): what the statements before a
/// statement make or leave in force, and what a call runs. `*` matches any
/// enclosing key, as in [`REASONING_FIELDS`]. A build that reads in plain
/// order fills each from the statement alone and the catalog, so a rule
/// that reads one sees less there.
pub const PATH_FIELDS: &[(&str, &str)] = &[
    // What each call runs: the definition in force on the paths to it.
    ("script_context", "routine_calls"),
    // What the relations the script's statements make say: the columns a
    // statement writes, a star expanded over one, a table temporary or
    // known to the run.
    ("query", "written_columns"),
    ("query", "references_column"),
    ("scopes", "projections"),
    ("star_projections", "expanded_count"),
    ("writes_table", "temporary"),
    ("reads_table", "temporary"),
    ("tables_used", "temporary"),
    ("tables", "temporary"),
    ("table", "temporary"),
    ("*", "in_catalog"),
    ("*", "column_count"),
    ("*", "table_kind"),
    ("*", "searched_as"),
    // The type a table's `CREATE` or `ALTER` gives a column, and how the
    // types of two joined columns compare.
    ("*", "data_type"),
    ("*", "data_type_from"),
    ("on_columns", "type_compatibility"),
    // What the statements before leave in force on an object: a table's
    // properties, a network rule's mode, whether a grantee written by name
    // alone is a user or a role.
    ("script_context", "target_properties"),
    ("network_rule", "mode_in_effect"),
    ("grantees", "kind"),
];

/// Whether `field`, directly under the key `enclosing`, is one of
/// [`PATH_FIELDS`].
pub fn is_path_field(enclosing: &str, field: &str) -> bool {
    PATH_FIELDS
        .iter()
        .any(|(e, f)| *f == field && (*e == "*" || *e == enclosing))
}

/// Whether `field`, directly under the key `enclosing`, is one of
/// [`REASONING_FIELDS`].
pub fn is_reasoning_field(enclosing: &str, field: &str) -> bool {
    REASONING_FIELDS
        .iter()
        .any(|(parent, name)| *name == field && (*parent == "*" || *parent == enclosing))
}

/// A provider's hold on the dialect it adopted for a thread. Dropping it
/// puts back whatever the thread had before the adoption.
///
/// The thread keeps the hold with the scope it was adopted for and drops
/// it when that scope ends. A scope still open when its thread ends has
/// its hold dropped as the thread's own state is torn down: a hold whose
/// `Drop` reads a thread-local reads it with `try_with` and does nothing
/// where it is gone.
///
/// When a scope ends, its hold is dropped after the thread's folding and
/// `FORMAT` flag are put back: a name the hold's `Drop` folds is folded
/// as the thread folded when the scope was opened. Where no scope is left
/// open as the hold drops (its scope was the outermost, or a scope around
/// it was dropped first and ended both), a debug build refuses that fold
/// and a release build still folds as the thread folded when the scope was
/// opened: as Snowflake does where that was outside every scope.
///
/// What a provider must not do, since each leaves its own state wrong:
///
/// - Leave open a dialect scope it opened while it adopted the dialect,
///   or keep one in the hold it returns. That scope ends with the scope
///   it was opened in, but the provider's state is then put back in the
///   wrong order and stays at the inner dialect.
/// - End a dialect scope from the hold's `Drop`. The thread's folding
///   goes back to where the ended scope found it; what the provider's
///   state goes back to is the provider's to get right.
/// - Panic in the hold's `Drop`. The scopes still to be ended are ended
///   and the panic goes on; a second hold that panics among them aborts
///   the process, as does one dropped while the thread is unwinding or
///   ending.
pub trait DialectHold {}

/// A provider that keeps no dialect state holds nothing.
impl DialectHold for () {}

/// Factory for the per-plan and per-script reasoning handles.
pub trait Reasoning {
    /// Whether this provider performs semantic analysis. One that does
    /// not leaves every fact in [`REASONING_FIELDS`] at its default, and
    /// the report counts the rules that read them.
    fn provides_analysis(&self) -> bool;

    /// The reader this provider's build reads a script's statements with
    /// along its paths, each body in each context that runs it and each
    /// call followed; `None` reads them in plain order, the session a `USE`
    /// or `SET` gives carried to the statements after it.
    fn fold_reader(&self) -> Option<&'static dyn crate::script_reader::FoldReader>;

    fn for_query<'a>(&'a self, inputs: QueryInputs<'a>) -> Box<dyn QueryReasoning + 'a>;

    fn for_script<'a>(&'a self, inputs: ScriptInputs<'a>) -> Box<dyn ScriptReasoning + 'a>;

    /// The reasoning the SQL text a script runs is analysed with: a body is
    /// analysed as a script of its own.
    fn for_body(&self) -> Box<dyn Reasoning>;

    /// Reach of a privilege grant through the attached catalog's role
    /// hierarchy.
    fn grant_impacts(&self, plan: &crate::ir::PrivilegePlan, source: &str) -> GrantImpacts;

    /// Adopt the analysis dialect for the current thread before lowering
    /// begins; `None` is the Snowflake default. The thread keeps it for as
    /// long as the returned hold lives.
    fn configure_dialect(
        &self,
        dialect: Option<&dyn crate::dialect::Dialect>,
    ) -> Box<dyn DialectHold>;

    /// Render a Jinja / dbt template to the SQL to analyse, with the
    /// provenance the report needs. `file_path` locates the project the
    /// template belongs to, the working directory's where it is `None`;
    /// `dialect` (Snowflake where `None`) reads a source outside any
    /// project, which is a template only where it holds a Jinja delimiter
    /// outside its SQL comments ([`crate::parser::jinja_expr::writes_jinja`]). A
    /// source that could not be rendered comes back as its template text,
    /// marked not rendered.
    fn render_template(
        &self,
        source: &str,
        file_path: Option<&std::path::Path>,
        dialect: Option<&crate::dialect::DialectRef>,
    ) -> crate::template::RenderArtifacts;

    /// Each definition another script of the run holds of the routine whose
    /// name's parts are `name`, each part folded as the dialect folds an
    /// identifier; none where the provider reads no other script. A report
    /// masks what a call's argument holds as each definition runs it, and
    /// every literal a call statement passes to a routine the run holds no
    /// definition of.
    fn routines_elsewhere(&self, name: &[IdentKey]) -> Vec<RoutineRun>;

    /// Each column whose values another script of the run reads back and
    /// runs as SQL text; none where the provider reads no other script. A
    /// string a statement stores there is SQL text the run runs.
    fn columns_run_elsewhere(&self) -> Vec<RunColumn>;

    /// What the rows of either of two relations meet in a column, the
    /// rows of the one meeting `first` there and those of the other
    /// `second`: no constraint where reasoning has no answer.
    fn rows_of_either(
        &self,
        first: &IrColumnConstraints,
        second: &IrColumnConstraints,
    ) -> IrColumnConstraints;
}

/// The column another column is, unchanged, and the queries of the statement
/// it was read through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnIdentity {
    /// The column of a table, a model or the statement's target.
    pub end: ColumnId,
    /// The queries it was read through, the outermost first.
    pub hops: Vec<IdentityHop>,
}

/// A query a column was read through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityHop {
    pub kind: LineageHopKind,
    /// Its name as a lookup compares it, and where the statement writes it.
    /// `None` for a derived table with no alias.
    pub name: Option<(IdentKey, Span)>,
}

/// Reasoning over one relational plan, consulted by the facts walk.
pub trait QueryReasoning {
    /// The reasoning of the scope rooted at `root`, a plan nested in this
    /// one's.
    fn nested<'b>(&'b self, root: &'b RelPlan) -> Box<dyn QueryReasoning + 'b>;

    /// Nullability of the column where `site` reads it. `Unknown` where
    /// reasoning has no answer.
    fn nullability(&self, site: ReadSite<'_>, col: ColumnId) -> Nullability;

    /// Base-source columns the column's value is drawn from, through
    /// every CTE / derived-table / set-op pass-through.
    fn lineage_roots(&self, col: ColumnId) -> Option<&BTreeSet<ColumnId>>;

    /// The column a select item of output `col` gives the rows of the
    /// statement: the set operation's column where the item is a branch's,
    /// `col` where no set operation reads it.
    fn result_column(&self, col: ColumnId) -> ColumnId;

    /// The columns the column's value is drawn from: those
    /// [`Self::lineage_roots`] gives, a `VALUES` list's and a table function's
    /// by what they are computed from, and each column on the way whose own
    /// source is not known. `None` where reasoning has no answer.
    fn column_sources(&self, col: ColumnId) -> Option<Vec<ColumnId>>;

    /// Whether the column's value is made from one the script does not show
    /// ([`crate::ir::ScalarExpr::is_a_value_not_shown`]) or from what a
    /// user's function returns: those [`Self::column_sources`] gives may lack
    /// some. One that only picks
    /// rows does not count. False where reasoning has no answer.
    fn made_from_value_not_shown(&self, col: ColumnId) -> bool;

    /// The columns that pick which of the statement's rows there are: those
    /// its predicates read. A value taken from one row of it is drawn from
    /// them too. Empty where reasoning has no answer.
    fn row_sources(&self) -> Vec<ColumnId>;

    /// The one column the column is, unchanged. `None` where it is computed
    /// or holds one of several columns, and where reasoning has no answer.
    fn column_identity(&self, col: ColumnId) -> Option<ColumnIdentity>;

    /// The source columns the column's value is made from: those
    /// [`Self::lineage_roots`] gives, but for the clauses that only pick or
    /// order the rows a call is computed over (a window call's `PARTITION
    /// BY`, `ORDER BY` and frame offsets; an aggregate's `FILTER`, `WITHIN
    /// GROUP` and the ordering of its arguments; the values a pivot cell is
    /// picked by). A column of a table, a model or a table function is
    /// made from itself, and so is one lowering could not attribute.
    /// `None` where reasoning has no answer.
    fn value_sources(&self, col: ColumnId) -> Option<BTreeSet<ColumnId>>;

    /// Whether the columns of `on` (those the join's `ON` equates) that
    /// the input of `join` carrying `column` carries hold a key of that
    /// input's rows. `None` where uniqueness is not analysed or neither
    /// input carries the column.
    fn key_backed(&self, join: &RelPlan, column: ColumnId, on: &[ColumnId]) -> Option<bool>;

    /// The columns of an earlier outer join's padded row that `join`
    /// drops or is not shown to keep. Empty where reasoning has no answer.
    fn dropped_padded_columns(&self, join: &RelPlan) -> Vec<DroppedPaddedColumn>;

    /// Columns whose value reaches a volatile function along their lineage.
    fn volatile_columns(&self) -> &BTreeSet<ColumnId>;

    /// Taint labels flowing into the output column `column`.
    fn output_taint_labels(&self, column: ColumnId) -> Vec<TaintLabel>;

    /// How much of a tainted value the output column `column` exposes.
    fn output_value_exposure(&self, column: ColumnId) -> ValueExposure;

    /// The catalog tags whose value reaches the output column `column`,
    /// each once, as the catalog states it, whatever the exposure: what a
    /// relation made from the plan carries in that column. Empty where
    /// reasoning has no answer.
    fn output_catalog_tags(&self, column: ColumnId) -> Vec<TagRef>;

    /// The constraints the rows of `relation`, a plan in this one, meet
    /// in its output column `column`. Empty where reasoning has no answer.
    fn output_constraints(&self, relation: &RelPlan, column: ColumnId) -> IrColumnConstraints;

    /// Whether no two rows of `relation`, a plan in this one, hold the
    /// same value in its output column `column`. `false` where reasoning
    /// has no answer.
    fn output_unique(&self, relation: &RelPlan, column: ColumnId) -> bool;

    /// Whether the column is high-cardinality (name pattern plus any
    /// catalog row-count evidence).
    fn is_high_cardinality_column(&self, col: ColumnId) -> bool;

    /// Per-column constraint atoms aggregated across the plan's
    /// predicates, with lattice anomalies attached.
    fn column_constraint_events(&self) -> Vec<ColumnConstraintEvent>;

    /// `OR` branches that make a predicate always true for a column.
    fn or_tautology_events(&self) -> Vec<OrTautologyEvent>;

    /// Null-handling witnesses for every column referenced at a
    /// `WHERE` / `QUALIFY` filter site.
    fn predicate_null_witnesses(&self) -> Vec<PredicateNullWitness>;

    /// Constraint relationships between a predicate and the upstream
    /// scope it filters, keyed by predicate span.
    fn cross_scope_effects(&self) -> Vec<(Span, PredicateCrossScopeEffect)>;

    /// Scans that declare temporal columns.
    fn temporal_join_tables(&self) -> Vec<TemporalJoinTable>;

    /// Whether a column reference holds a temporal column of one of those
    /// scans: the column itself, or read through a CTE, a subquery or an
    /// alias, or a column a filter computes from one before its predicate.
    fn is_temporal_gating_column(&self, col: ColumnId) -> bool;

    /// Structurally identical subqueries that occur more than once.
    fn repeated_subqueries(&self) -> Vec<RepeatedSubqueryEvent>;
}

/// Reasoning over one script: state folded across its statements.
pub trait ScriptReasoning {
    /// Dynamic-SQL argument classifier of the script's top level: each
    /// call reads its variables as the script has assigned them where it
    /// runs.
    fn dynamic_sql(&self) -> &dyn DynamicSqlClassifier;

    /// The reasoning the SQL text the script runs is analysed with, where the
    /// script gives it more than [`Reasoning::for_body`] does: what the
    /// routines that text may call do.
    fn for_run_text(&self) -> Option<Box<dyn Reasoning>> {
        None
    }

    /// Classifier of one routine body: each call reads its variables as the
    /// body has assigned them where it runs, a parameter the caller's value
    /// until the body assigns it.
    fn dynamic_sql_for_body<'b>(&'b self, body: &'b AstStmt) -> Box<dyn DynamicSqlClassifier + 'b>;

    /// Every text that may reach the text of `run` where it runs: each
    /// string literal, for the engine to read; each text built from pieces,
    /// for [`Self::read_relay`]; and why any other value that may is not
    /// read. Asked only of a run whose text a variable holds or pieces
    /// build: a literal the run writes itself is the engine's to read.
    fn run_answer(
        &self,
        run: &crate::run_bodies::RunAt<'_>,
        config: &crate::analyzer::AnalysisConfig,
    ) -> crate::run_bodies::RunAnswer;

    /// The text `relay` names ([`Self::run_answer`]), analysed under
    /// `config` and placed in the script's text at the statement that runs
    /// it; why not, where it was not read. `run` is where it runs, `config`
    /// started in the session there, and `beside` what the script holds
    /// there.
    fn read_relay(
        &self,
        relay: crate::run_bodies::RelayHandle,
        run: crate::script_reader::TextRun,
        config: &crate::analyzer::AnalysisConfig,
        beside: crate::run_bodies::Beside<'_>,
    ) -> Result<crate::run_bodies::BodyRead, crate::dynamic_bodies::BodyNotRead>;

    /// Dynamic-SQL sinks reached inside routines that `body` calls, each
    /// argument read as [`Self::dynamic_sql_for_body`] reads it.
    fn inter_procedural_calls(
        &self,
        body: &AstStmt,
        parameters: &[AstProcedureParam],
    ) -> Vec<DynamicSqlCallIr>;

    /// The SQL text the body of `stmt`, a routine written in another language,
    /// runs through its interface to the database: a call for each, where the
    /// body writes it.
    fn runs_in_another_language(&self, _stmt: &AstStmt) -> Vec<DynamicSqlCallIr> {
        Vec::new()
    }

    /// Attach references to tables and columns that DDL which may run
    /// before the statement dropped or renamed. `position` is the
    /// statement's index in the order [`crate::flatten::flatten_stmts_for_rules`]
    /// gives the script's statements: every statement at every depth.
    /// `places` says where each table the statement names is.
    fn attach_stale_references(
        &mut self,
        facts: &mut StatementFacts,
        position: usize,
        plan: &RelPlan,
        bindings: &BindingTable,
        catalog: Option<&IndexedCatalogContext>,
        places: &dyn TablePlaces,
    );

    /// Columns an unload exports, from `query`, the facts of the query it
    /// reads: each classified by the taint reaching it.
    fn exported_columns(&self, query: &QueryFacts) -> Vec<ExportedColumn>;

    /// The statements of the script, by span, at which reading its loops and
    /// calls reached a limit
    /// ([`crate::analyzer::RunUnread::LoopsAndCallsInPart`]).
    fn cut_short(&self) -> std::collections::BTreeSet<(u32, u32)>;

    /// What the script leaves the next script of a run to find removed, the
    /// script being the file `file`; `None` where the reasoning reads none.
    fn removals_left(&self, file: Option<&str>) -> Option<EarlierRemovals>;

    /// What SQL text the statement at `runner` runs finds removed, as this
    /// reasoning keeps it for the text's own
    /// ([`ScriptInputs::removed_here`]): what the statements before left so,
    /// on the paths that reach it. `None` where they left nothing.
    fn removed_at(&self, runner: Span) -> Option<crate::script_reader::ReadingState>;
}

/// Classifies the SQL-string argument of a dynamic-SQL call.
pub trait DynamicSqlClassifier {
    /// The argument's shape, resolving variables through whatever
    /// assignments the classifier has seen.
    fn classify_arg(&self, expr: &AstExpr, source: &str) -> DynamicSqlArgIr;

    /// Positions at which runtime values splice into the argument.
    fn classify_arg_splices(&self, expr: &AstExpr, source: &str) -> Vec<SpliceClass>;

    /// The argument's shape when it is a lowered expression (a
    /// dynamic-SQL function call inside a query).
    fn classify_scalar_arg(&self, expr: &crate::ir::scalar::ScalarExpr) -> DynamicSqlArgIr;

    /// Dynamic-SQL sinks a call site reaches inside its callee, one per
    /// argument that flows into the callee's sink, each argument read as
    /// the classifier reads variables.
    fn call_site_calls(&self, site: &CallSite<'_>) -> Vec<DynamicSqlCallIr>;

    /// Whether the run defines a routine a call names, its name written at
    /// `callee`: [`Self::call_site_calls`] gives nothing for any other.
    fn routine_known(&self, callee: Span) -> bool;

    /// The procedures the variable written at `variable`, which an `EXEC`
    /// calls its procedure by, may name, as the classifier reads variables.
    fn procedures_named(&self, _variable: Span, _source: &str) -> ProceduresNamed {
        ProceduresNamed::not_known()
    }

    /// The parameter of `parameters`, those of the routine whose body
    /// runs the argument, that the argument is: written alone, or, read as
    /// the classifier reads variables, a variable holding the caller's
    /// text of it.
    fn argument_parameter(
        &self,
        expr: &AstExpr,
        source: &str,
        parameters: &[IdentKey],
    ) -> Option<String> {
        crate::ir::dynamic_sql::expr_parameter(expr, source, parameters)
    }
}

/// Argument classification from the expression's own shape, with variables left
/// unresolved and no splice recovery.
pub struct SyntacticClassifier;

impl DynamicSqlClassifier for SyntacticClassifier {
    fn classify_arg(&self, expr: &AstExpr, source: &str) -> DynamicSqlArgIr {
        classify_execute_immediate_arg(expr, source)
    }

    fn classify_arg_splices(&self, _expr: &AstExpr, _source: &str) -> Vec<SpliceClass> {
        Vec::new()
    }

    fn classify_scalar_arg(&self, expr: &crate::ir::scalar::ScalarExpr) -> DynamicSqlArgIr {
        classify_scalar_expr_argument(expr, &SyntacticShapes)
    }

    fn call_site_calls(&self, _site: &CallSite<'_>) -> Vec<DynamicSqlCallIr> {
        Vec::new()
    }

    fn routine_known(&self, _callee: Span) -> bool {
        false
    }
}

/// What a script's statements are read with from the statements around
/// them, each asked at a byte offset of the script's text or at a statement's
/// span: the session in force, the values variables hold, the contexts that
/// run a statement, and what earlier statements put in force. Masking's own
/// inputs (the literals a variable holds, a secret's parameters, a prepared
/// statement's executions) are asked here too, from the script as written.
pub trait ScriptFold {
    /// The fold itself, for the reading that made it to read back.
    fn as_any(&self) -> &dyn std::any::Any;

    /// The session in force at `position`, for qualifying a bare name:
    /// a search path the dialect searches by default included.
    fn session_context_at(&self, position: u32) -> crate::ir::SessionContext;
    /// The session in force at `position` as the script states it, with no
    /// default search path.
    fn stated_session_at(&self, position: u32) -> crate::ir::SessionContext;
    /// The database and schema a bare name resolves under at `position`.
    fn namespace_at(
        &self,
        position: u32,
    ) -> (
        Option<&crate::facts::IdentName>,
        Option<&crate::facts::IdentName>,
    );
    /// The role active at `position`.
    fn role_at(&self, position: u32) -> Option<&crate::facts::IdentName>;
    /// The role the script leaves active.
    fn last_role(&self) -> Option<&crate::facts::IdentName>;
    /// What the script leaves the database and schema as.
    fn namespace_left(&self) -> crate::analyzer::NamespaceLeft;
    /// The script context overlaid on the facts of the statement at `span`.
    fn context_for(&self, span: Span) -> crate::facts::ScriptContext;
    /// The bodies that hold what the body of the statement at `span` runs,
    /// outermost first: those that hold the statement, then its own.
    fn bodies_of(&self, span: Span) -> Vec<crate::facts::EnclosingKind>;
    /// The values the script's variables hold at the statement starting at
    /// `position`, in force while the guard lives.
    fn enter_statement(&self, position: u32) -> crate::ir::statement_values::StatementValues;
    /// The readings of the statement at `span`: each context that runs it
    /// apart from where it is written; none where it is read where written.
    fn readings_of(&self, span: Span) -> Vec<Reading>;
    /// Read the statement at `span` in each context that runs it, else where
    /// it is written: `read` is called with each reading open, `true` at the
    /// first.
    fn read_in_each(&self, span: Span, read: &mut dyn FnMut(bool));
    /// The reading open now ([`ReadingScope`]); `None` reads each statement
    /// where it is written.
    fn reading(&self) -> Option<Reading>;
    /// Open `reading`, or none.
    fn set_reading(&self, reading: Option<Reading>);
    /// Whether statements are read where they are written: no reading is
    /// open.
    fn reads_where_written(&self) -> bool {
        self.reading().is_none()
    }
    /// Whether the statement at `span` is read in part: a path's state cut
    /// what it says.
    fn is_cut(&self, span: Span) -> bool;
    /// The principal a statement created before `at` under `name`, written at
    /// `name` of `sql`, in `namespace`.
    fn created_principal_at(
        &self,
        sql: &str,
        name: Span,
        at: u32,
        namespace: crate::ir::privilege_plan::PrincipalNamespace,
    ) -> Option<crate::ir::privilege_plan::CreatedPrincipal>;
    /// Whether the mode of the network rule `plan`, at `statement`, alters,
    /// is known there.
    fn network_rule_mode(
        &self,
        plan: &crate::ir::NetworkRulePlan,
        statement: Span,
    ) -> crate::ir::NetworkRuleModeKnown;
    /// The names declared where `position` stands.
    fn declared_at(&self, position: u32) -> crate::ir::lower::DeclaredNames;
    /// The tables declared in the batch at `at`, with their columns.
    fn declared_tables_at(&self, at: u32) -> Vec<(IdentKey, Vec<String>)>;
    /// The functions the script's top-level statements define.
    fn declared_functions(&self) -> &[(u32, String, crate::ast::AstFunctionReturns)];
    /// The parameters of the routine whose body holds `span`.
    fn parameters_at(&self, span: Span) -> &[IdentKey];
    /// The place of the routine whose body holds `span`.
    fn routine_holding(&self, span: Span) -> Option<usize>;
    /// The synonyms the script defines.
    fn synonyms(&self) -> &crate::ir::dynamic_sql::ScriptSynonyms;
    /// The literals the variable written at `reference` of `sql` holds there.
    fn literals_held_at(
        &self,
        sql: &str,
        dialect: &dyn crate::dialect::Dialect,
        reference: Span,
    ) -> Vec<Span>;
    /// The passwords the operating-system commands the script runs write.
    fn command_passwords(&self) -> &crate::secrets::CommandPasswords;
    /// The routine parameters the references at `places` read that take a
    /// secret, and those run as operating-system commands.
    fn secret_parameters(
        &self,
        sql: &str,
        places: &[lexega_syntax::secrets::SecretPlace],
    ) -> Vec<crate::SecretParameter>;
    /// The literals of the arguments bound to parameters that take a secret.
    fn secret_parameter_arguments(
        &self,
        sql: &str,
        dialect: &dyn crate::dialect::Dialect,
    ) -> Vec<Span>;
    /// The values each execution of the statement prepared from the text at
    /// `text` binds.
    fn executions_of(&self, text: Span) -> Vec<Vec<(Option<IdentKey>, Span)>>;
    /// The session the SQL text the statement at `owner` runs starts in;
    /// `None` where it runs elsewhere or runs none.
    fn text_session_at(&self, owner: Span) -> Option<crate::ir::SessionContext>;
}

/// A context that runs a statement apart from where it is written
/// ([`ScriptFold::readings_of`]), as the provider numbers its contexts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Reading(u32);

impl Reading {
    /// The reading the provider numbers `index`.
    pub fn new(index: u32) -> Self {
        Reading(index)
    }

    /// Its number.
    pub fn index(self) -> u32 {
        self.0
    }
}

/// A reading of statements in a context that runs them
/// ([`ScriptFold::readings_of`]); the reading before it is back in force
/// when it ends.
pub struct ReadingScope<'f> {
    fold: &'f dyn ScriptFold,
    before: Option<Reading>,
}

impl<'f> ReadingScope<'f> {
    /// Read statements in `reading` until the scope ends.
    pub fn open(fold: &'f dyn ScriptFold, reading: Reading) -> Self {
        let before = fold.reading();
        fold.set_reading(Some(reading));
        ReadingScope { fold, before }
    }
}

impl Drop for ReadingScope<'_> {
    fn drop(&mut self) {
        self.fold.set_reading(self.before);
    }
}

/// The provider that performs no reasoning.
pub struct RecognitionOnly;

impl Reasoning for RecognitionOnly {
    fn provides_analysis(&self) -> bool {
        false
    }

    fn fold_reader(&self) -> Option<&'static dyn crate::script_reader::FoldReader> {
        None
    }

    fn for_query<'a>(&'a self, _inputs: QueryInputs<'a>) -> Box<dyn QueryReasoning + 'a> {
        Box::new(NoQueryReasoning {
            empty: BTreeSet::new(),
        })
    }

    fn for_script<'a>(&'a self, _inputs: ScriptInputs<'a>) -> Box<dyn ScriptReasoning + 'a> {
        Box::new(NoScriptReasoning {
            classifier: SyntacticClassifier,
        })
    }

    fn for_body(&self) -> Box<dyn Reasoning> {
        Box::new(RecognitionOnly)
    }

    fn grant_impacts(&self, _plan: &crate::ir::PrivilegePlan, _source: &str) -> GrantImpacts {
        GrantImpacts::default()
    }

    fn configure_dialect(
        &self,
        _dialect: Option<&dyn crate::dialect::Dialect>,
    ) -> Box<dyn DialectHold> {
        Box::new(())
    }

    fn render_template(
        &self,
        source: &str,
        file_path: Option<&std::path::Path>,
        dialect: Option<&crate::dialect::DialectRef>,
    ) -> crate::template::RenderArtifacts {
        // In a dbt project, the file's or else the working directory's,
        // every Jinja delimiter makes a template, one in a SQL comment too.
        let start = file_path
            .and_then(std::path::Path::parent)
            .map(std::path::Path::to_path_buf)
            .or_else(|| std::env::current_dir().ok());
        let in_project = start.is_some_and(|start| {
            crate::template::project_root_above(&start, &crate::template::ProjectsOnDisk::default())
                .is_some()
        });
        let reading = dialect.cloned().unwrap_or_else(crate::dialect::snowflake);
        if !in_project && !crate::parser::jinja_expr::writes_jinja(source, reading.as_ref()) {
            return crate::template::RenderArtifacts::raw(source.to_string());
        }
        crate::template::RenderArtifacts::not_rendered(
            source.to_string(),
            "template rendering is not available in this build".to_string(),
        )
    }

    fn routines_elsewhere(&self, _name: &[IdentKey]) -> Vec<RoutineRun> {
        Vec::new()
    }

    fn columns_run_elsewhere(&self) -> Vec<RunColumn> {
        Vec::new()
    }

    fn rows_of_either(
        &self,
        _first: &IrColumnConstraints,
        _second: &IrColumnConstraints,
    ) -> IrColumnConstraints {
        IrColumnConstraints::default()
    }
}

struct NoQueryReasoning {
    empty: BTreeSet<ColumnId>,
}

impl QueryReasoning for NoQueryReasoning {
    fn nested<'b>(&'b self, _root: &'b RelPlan) -> Box<dyn QueryReasoning + 'b> {
        Box::new(NoQueryReasoning {
            empty: BTreeSet::new(),
        })
    }

    fn nullability(&self, _site: ReadSite<'_>, _col: ColumnId) -> Nullability {
        Nullability::Unknown
    }

    fn lineage_roots(&self, _col: ColumnId) -> Option<&BTreeSet<ColumnId>> {
        None
    }

    fn result_column(&self, col: ColumnId) -> ColumnId {
        col
    }

    fn column_sources(&self, _col: ColumnId) -> Option<Vec<ColumnId>> {
        None
    }

    fn made_from_value_not_shown(&self, _col: ColumnId) -> bool {
        false
    }

    fn row_sources(&self) -> Vec<ColumnId> {
        Vec::new()
    }

    fn column_identity(&self, _col: ColumnId) -> Option<ColumnIdentity> {
        None
    }

    fn value_sources(&self, _col: ColumnId) -> Option<BTreeSet<ColumnId>> {
        None
    }

    fn key_backed(&self, _join: &RelPlan, _column: ColumnId, _on: &[ColumnId]) -> Option<bool> {
        None
    }

    fn dropped_padded_columns(&self, _join: &RelPlan) -> Vec<DroppedPaddedColumn> {
        Vec::new()
    }

    fn volatile_columns(&self) -> &BTreeSet<ColumnId> {
        &self.empty
    }

    fn output_taint_labels(&self, _column: ColumnId) -> Vec<TaintLabel> {
        Vec::new()
    }

    fn output_value_exposure(&self, _column: ColumnId) -> ValueExposure {
        ValueExposure::Value
    }

    fn output_catalog_tags(&self, _column: ColumnId) -> Vec<TagRef> {
        Vec::new()
    }

    fn output_constraints(&self, _relation: &RelPlan, _column: ColumnId) -> IrColumnConstraints {
        IrColumnConstraints::default()
    }

    fn output_unique(&self, _relation: &RelPlan, _column: ColumnId) -> bool {
        false
    }

    fn is_high_cardinality_column(&self, _col: ColumnId) -> bool {
        false
    }

    fn column_constraint_events(&self) -> Vec<ColumnConstraintEvent> {
        Vec::new()
    }

    fn or_tautology_events(&self) -> Vec<OrTautologyEvent> {
        Vec::new()
    }

    fn predicate_null_witnesses(&self) -> Vec<PredicateNullWitness> {
        Vec::new()
    }

    fn cross_scope_effects(&self) -> Vec<(Span, PredicateCrossScopeEffect)> {
        Vec::new()
    }

    fn temporal_join_tables(&self) -> Vec<TemporalJoinTable> {
        Vec::new()
    }

    fn is_temporal_gating_column(&self, _col: ColumnId) -> bool {
        false
    }

    fn repeated_subqueries(&self) -> Vec<RepeatedSubqueryEvent> {
        Vec::new()
    }
}

pub(crate) struct NoScriptReasoning {
    pub(crate) classifier: SyntacticClassifier,
}

impl ScriptReasoning for NoScriptReasoning {
    fn cut_short(&self) -> std::collections::BTreeSet<(u32, u32)> {
        std::collections::BTreeSet::new()
    }

    fn removals_left(&self, _file: Option<&str>) -> Option<EarlierRemovals> {
        None
    }

    fn removed_at(&self, _runner: Span) -> Option<crate::script_reader::ReadingState> {
        None
    }

    fn dynamic_sql(&self) -> &dyn DynamicSqlClassifier {
        &self.classifier
    }

    fn dynamic_sql_for_body<'b>(
        &'b self,
        _body: &'b AstStmt,
    ) -> Box<dyn DynamicSqlClassifier + 'b> {
        Box::new(SyntacticClassifier)
    }

    fn inter_procedural_calls(
        &self,
        _body: &AstStmt,
        _parameters: &[AstProcedureParam],
    ) -> Vec<DynamicSqlCallIr> {
        Vec::new()
    }

    fn run_answer(
        &self,
        run: &crate::run_bodies::RunAt<'_>,
        _config: &crate::analyzer::AnalysisConfig,
    ) -> crate::run_bodies::RunAnswer {
        // Text a variable holds, or pieces build, is not followed.
        crate::run_bodies::RunAnswer {
            literals: Vec::new(),
            relays: Vec::new(),
            rest: Some(crate::run_bodies::not_followed(run.pieces)),
        }
    }

    fn read_relay(
        &self,
        _relay: crate::run_bodies::RelayHandle,
        _run: crate::script_reader::TextRun,
        _config: &crate::analyzer::AnalysisConfig,
        _beside: crate::run_bodies::Beside<'_>,
    ) -> Result<crate::run_bodies::BodyRead, crate::dynamic_bodies::BodyNotRead> {
        // It gives no relay to read.
        Err(crate::dynamic_bodies::BodyNotRead::NotMet)
    }

    fn attach_stale_references(
        &mut self,
        _facts: &mut StatementFacts,
        _position: usize,
        _plan: &RelPlan,
        _bindings: &BindingTable,
        _catalog: Option<&IndexedCatalogContext>,
        _places: &dyn TablePlaces,
    ) {
    }

    fn exported_columns(&self, _query: &QueryFacts) -> Vec<ExportedColumn> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognition_answers_unknown_at_every_site() {
        let node = RelPlan::Opaque {
            stmt_node_id: NodeId::new(0),
            reason: crate::ir::strict::OpaqueReason::NonSelectTopLevel,
            hints: Vec::new(),
            span: Span { start: 0, end: 1 },
        };
        let reasoning = NoQueryReasoning {
            empty: BTreeSet::new(),
        };
        for at in [
            ReadAt::Context,
            ReadAt::Selected(0),
            ReadAt::Defined,
            ReadAt::Output,
            ReadAt::JoinKey,
        ] {
            let site = ReadSite { node: &node, at };
            assert_eq!(
                reasoning.nullability(site, ColumnId::new(0)),
                Nullability::Unknown,
                "{at:?}"
            );
        }
    }
}
