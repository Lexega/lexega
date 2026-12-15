// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The script-context fold: the session, names and values in force at each
//! statement of a script ([`ScriptContextFold`]), and how they are read along
//! the script's paths.

mod bodies;
mod domain;
pub(crate) mod held_texts;
mod hooks;
mod in_force;
mod keys;
pub(crate) mod namespace;
pub(crate) mod objects;
pub(crate) mod path_state;
pub(crate) mod read;
mod settle;
pub(crate) mod steps;
pub(crate) mod text_effects;
pub(crate) mod text_flows;
mod touches;
mod variables;

use crate::context_fold::domain::ContextDomain;
use crate::context_fold::held_texts::{held_string, held_text_pieces, HeldId};
pub(crate) use crate::context_fold::in_force::RoutinePlace;
use crate::context_fold::in_force::{LaterRoutines, RoutineChange};
use crate::context_fold::keys::{
    rule_key, PathKeys, PrincipalId, RuleId, StaticKeys, TableId, TableKey, TextSets, TextsId,
    VarId,
};
use crate::context_fold::namespace::{OwnSchema, PartSet, RoutineNamespace};
use crate::context_fold::objects::{
    network_rule_identity, principal_key, DeclaredTable, NetworkRuleLeft, PreparedStatement,
};
use crate::context_fold::path_state::{
    one_text, part_unknown, CallReadings, CallerCalls, PathContext, PathSession, PathTexts,
    PathsRead,
};
use crate::context_fold::read::budget_scope_in;
use crate::context_fold::steps::{CallReach, StatementStep, StepParameter, TextPlace, TextSteps};
use crate::context_fold::text_effects::TextStart;
use crate::context_fold::text_flows::{BoundArguments, BoundRun, ScriptRun, ScriptRunText};
pub use crate::context_fold::touches::CarriedRoutines;
use crate::context_fold::touches::{RoutineTouches, ScriptTouches};
use crate::context_fold::variables::{
    bound_value, DeclaredScope, FlowVariable, VariableNames, VariableScope,
};
use crate::dynamic_bodies::{BudgetScope, DecodedLiterals};
use crate::run_scripts::RunPrincipals;
use crate::secrets::literals_written;
use crate::{analyzer, ast, dialect, driver, facts, ir, lexer, IdentKey};

/// The functions a trigger's function name may name where the trigger is
/// created, by their places: the trigger holds the function object, so a
/// write it fires runs that object, through renames and `CREATE OR
/// REPLACE` of it ([`ScriptContextFold::function_binding`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FunctionBinding {
    objects: std::collections::BTreeSet<RoutinePlace>,
}

impl FunctionBinding {
    /// Whether the name named a function of the run where the trigger was
    /// created: where none of them is in force later, a `DROP FUNCTION`
    /// that succeeded took the trigger with it (`CASCADE`; without it the
    /// drop fails), so the trigger runs nothing.
    pub(crate) fn holds_object(&self) -> bool {
        !self.objects.is_empty()
    }

    /// The functions either of two bindings holds.
    pub(super) fn joined(&self, other: &Self) -> Self {
        FunctionBinding {
            objects: self.objects.union(&other.objects).copied().collect(),
        }
    }

    /// The routines a write it runs at where the paths hold `live` runs:
    /// the definitions in force there of the objects it holds, under
    /// whatever identity a rename moved them to.
    pub(super) fn bound(&self, live: &PathContext) -> Vec<RoutinePlace> {
        let mut places: Vec<RoutinePlace> = live
            .routines
            .values()
            .filter(|entry| entry.holds_any(&self.objects))
            .flat_map(|entry| entry.routines.iter().copied())
            .collect();
        places.sort_unstable();
        places.dedup();
        places
    }
}

/// A routine a statement's own call may run, as the call gives back to its
/// arguments ([`ScriptContextFold::call_gives_back`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalledBack {
    /// The name its definition writes it under, each part normalized,
    /// joined by `.`; `None` where it is not read.
    pub name: Option<String>,
    /// The span of the script's statement that defines it; `None` for one
    /// SQL text defines or a script run before leaves.
    pub defined_at: Option<lexer::token::Span>,
    /// By each argument's place, whether a parameter gives it back, or
    /// which does is not known.
    pub gives: Vec<bool>,
}

/// What a call a statement makes may run, as the script's paths resolve it
/// ([`ScriptContextFold::call_places`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CallPlaces {
    /// No routine: a function the dialect builds in that no routine of the
    /// run answers.
    NoRoutine,
    /// The routines it may run, by their places: none where none of its
    /// name is in force on any path to it.
    Places(std::collections::BTreeSet<RoutinePlace>),
    /// A statement the fold did not read: what it runs is not read, and
    /// changes nothing.
    NotRead,
}

/// Script-level session context. Overlaid onto each statement's
/// `ScriptContext` before rule evaluation, and used to qualify bare table
/// references at lowering. Holds, along the script's paths, the active
/// session role, the database / schema namespace, the texts variables
/// hold, network rules, principals, table properties and triggers in
/// force (`ContextDomain`); and the string literals the script runs as
/// dynamic SQL.
#[derive(Debug, Clone, Default)]
pub struct ScriptContextFold {
    /// The session the run starts the script in.
    pub(crate) start: ir::SessionContext,
    /// What each statement, by its place in the flatten order, does to the
    /// state its paths carry ([`ContextDomain`]).
    pub(crate) steps: std::sync::Arc<Vec<StatementStep>>,
    /// The statements of each literal a statement runs, and of each text
    /// built of pieces a statement may run as a call binds it, whose
    /// statements the walk reads ([`ContextDomain::text_statement`]).
    pub(crate) text_steps: std::sync::Arc<Vec<TextSteps>>,
    /// Where this fold is of SQL text a script runs: the definition the
    /// paths of that script find for each call of each statement of the
    /// text, by its step ([`Self::text_calls_at`]).
    pub(crate) caller_calls: Option<std::sync::Arc<CallerCalls>>,
    /// What each routine the script creates may change where it runs.
    pub(crate) touches: std::sync::Arc<ScriptTouches>,
    /// The variables and principal names the statements name, each once.
    pub(crate) static_keys: std::sync::Arc<StaticKeys>,
    /// The dialect the script was read in.
    pub(crate) dialect: Option<dialect::DialectRef>,
    /// The script and its text, where the fold keeps them: a later start
    /// reads its paths again ([`Self::starting_under`]).
    pub(crate) source: Option<std::sync::Arc<FoldSource>>,
    /// The state each statement's paths carry ([`Self::walk_paths`]).
    pub(crate) paths: Option<std::sync::Arc<PathsRead>>,
    /// The state at the script's start.
    pub(crate) entry: PathContext,
    /// The bodies of routines a `SET search_path` clause of their own runs
    /// under that path, each by the range of the script it covers and the
    /// schemas it lists.
    pub(crate) routine_search_paths: Vec<(std::ops::Range<u32>, Vec<facts::IdentName>)>,
    /// The bodies of routines that run in the routine's own namespace, each
    /// by the range of the script it covers and the parts its name gives.
    pub(crate) routine_namespaces: Vec<(std::ops::Range<u32>, RoutineNamespace)>,
    /// The schema elements of each T-SQL `CREATE SCHEMA`, by the range of
    /// the script they cover: a name written without a schema there is one
    /// of the new schema, whatever the session's is.
    pub(crate) schema_element_scopes: Vec<(std::ops::Range<u32>, facts::IdentName)>,
    /// The schemas the dialect looks for a name written without one in,
    /// where the script sets none; empty where the connection decides.
    pub(crate) default_search_path: &'static [&'static str],
    /// The spans (start, end) of the statements, at any depth, the parser
    /// read only up to a token it does not bind.
    pub(crate) cut_statements: std::collections::BTreeSet<(u32, u32)>,
    /// The synonyms the script creates, each where it is in force.
    pub(crate) synonyms: ir::dynamic_sql::ScriptSynonyms,
    /// The variables and routine parameters the script declares, each
    /// with the stretch of the script whose statements read it.
    pub(crate) declared: Vec<DeclaredScope>,
    /// The functions the script's top-level statements define, in order:
    /// where the statement starts, the name as written, what a call returns.
    pub(crate) declared_functions: Vec<(u32, String, ast::AstFunctionReturns)>,
    /// Each run of SQL text the script's statements make, in statement
    /// order: those of `runs_read`, and those of `bound_runs` the paths
    /// read ([`Self::place_bound_runs`]).
    pub(crate) runs: Vec<ScriptRun>,
    /// The runs the statements make but for those of `bound_runs`.
    pub(crate) runs_read: Vec<ScriptRun>,
    /// Each run of an argument only routines the script defines run.
    pub(crate) bound_runs: Vec<BoundRun>,
    /// Each call of a routine the script creates, as its paths resolve it
    /// ([`Self::called_routines`]).
    pub(crate) routine_calls: Vec<(lexer::token::Span, lexer::token::Span)>,
    /// The span of each routine the script creates, by its place.
    pub(crate) routine_spans: Vec<lexer::token::Span>,
    /// Every statement at every depth, in the order
    /// [`flatten_stmts_for_rules`] gives them.
    pub(crate) statements: Vec<FoldStatement>,
    /// The index in `statements` of the statement written at each span.
    pub(crate) statement_at: std::collections::BTreeMap<(u32, u32), usize>,
    /// Where each batch after the first starts.
    pub(crate) batch_starts: Vec<u32>,
    /// Each string literal assigned to each variable, with where its
    /// statement starts.
    pub(crate) held_literals:
        std::collections::BTreeMap<FlowVariable, Vec<(u32, ir::dynamic_sql::ExecutedLiteral)>>,
    /// Where each argument a call of the script binds to a routine's
    /// parameter is written.
    pub(crate) parameter_arguments: BoundArguments,
    /// Which of the dialect's variables every statement reads.
    pub(crate) session_variables: ir::dynamic_sql::SessionVariables,
    /// The statements the script prepares, with the values each execution
    /// of them binds.
    pub(crate) prepared: Vec<PreparedStatement>,
    /// Each value a `SELECT` reads into a variable whose text a statement
    /// runs: the span of the `SELECT` and the value's place in its select
    /// list.
    pub(crate) run_reads: Vec<(lexer::token::Span, usize)>,
    /// Each table variable the script declares.
    pub(crate) declared_tables: Vec<DeclaredTable>,
    /// The table each statement that maintains one acts on, by the
    /// statement's span.
    pub(crate) maintained: std::collections::BTreeMap<(u32, u32), ir::TableTarget>,
    /// The statements, by span, that run SQL text in the caller's session,
    /// with the session the text starts in.
    pub(crate) text_starts: std::collections::BTreeMap<(u32, u32), TextStart>,
    /// The principals the run's scripts create ([`Self::knowing_principals`]).
    pub(crate) run_principals: RunPrincipals,
    /// The values the caller binds to the text's parameter markers, by
    /// their key ([`Self::binding`]).
    pub(crate) bound: std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue>,
    /// Whether a call of a script routine runs its body where it is called.
    pub(crate) calls: CallDepth,
    /// The routines the scripts run before leave in force where the fold
    /// starts, where it carries routines from one script to the next
    /// ([`Self::routines_left`]).
    pub(crate) carried: Option<std::sync::Arc<CarriedRoutines>>,
}

/// Whether the walk runs a called routine's body at its call
/// ([`ScriptContextFold::calls`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum CallDepth {
    /// It does: each routine a call may run is walked from the caller's
    /// state, and its end is the state after the call.
    Walked,
    /// It does not: what the routine may change is not known after it.
    #[default]
    Summarised,
}

impl CallDepth {
    /// The depth a run whose reasoning is `elsewhere` reads calls at:
    /// walked where it provides analysis.
    pub(crate) fn of(elsewhere: &dyn facts::reasoning::Reasoning) -> Self {
        match elsewhere.provides_analysis() {
            true => CallDepth::Walked,
            false => CallDepth::Summarised,
        }
    }
}

impl ScriptContextFold {
    /// What the variable written at `reference` of `sql`, the script read
    /// under `dialect`, holds there: the text of each string literal
    /// assigned to it before the statement that writes it, and, for a
    /// routine's parameter, each literal of the argument a call of the
    /// script binds to it ([`literals_written`]), or what the variable that
    /// argument names holds; for a placeholder of a statement the script
    /// prepares, each value an execution of it binds, read as an argument
    /// is. None for a reference in no statement of the script.
    pub(crate) fn literals_held_at(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        reference: lexer::token::Span,
    ) -> Vec<lexer::token::Span> {
        self.literals_held(sql, dialect, reference, true)
    }

    /// The variable the reference written at `reference` of `sql` reads, as
    /// the innermost statement of the script holding it scopes it, with
    /// where that statement starts. None for a reference in no statement of
    /// the script.
    fn variable_at(&self, sql: &str, reference: lexer::token::Span) -> Option<(u32, FlowVariable)> {
        // The innermost statement holding the reference: the last to start
        // at or before it that ends at or after it, the shortest of those
        // starting together.
        let mut holding: Option<((u32, u32), usize)> = None;
        for (&(start, end), &index) in self
            .statement_at
            .range(..=(reference.start, u32::MAX))
            .rev()
        {
            if holding.is_some_and(|((held, _), _)| start < held) {
                break;
            }
            if end >= reference.end {
                holding = Some(((start, end), index));
            }
        }
        let ((start, _), index) = holding?;
        let names = VariableNames {
            sql,
            session_variables: self.session_variables,
        };
        let variable = names.referenced(self.statements.get(index)?.scope, &reference)?;
        Some((start, variable))
    }

    /// The columns, in order, of each table variable declared before `at`
    /// in the batch holding it, by its name; the last declaration of a name
    /// stands.
    pub(crate) fn declared_tables_at(&self, at: u32) -> Vec<(IdentKey, Vec<String>)> {
        let batch = self
            .batch_starts
            .iter()
            .filter(|start| **start <= at)
            .count();
        let mut out: Vec<(IdentKey, Vec<String>)> = Vec::new();
        for table in self
            .declared_tables
            .iter()
            .filter(|table| table.batch == batch && table.at < at)
        {
            out.retain(|(name, _)| *name != table.name);
            out.push((table.name.clone(), table.columns.clone()));
        }
        out
    }

    /// The parameter of a procedure or function the script creates that the
    /// reference written at `reference` of `sql` reads: the span of the
    /// statement creating the routine, and the parameter's key.
    fn parameter_at(
        &self,
        sql: &str,
        reference: lexer::token::Span,
    ) -> Option<(lexer::token::Span, IdentKey)> {
        let (_, (scope, key)) = self.variable_at(sql, reference)?;
        let routine = match scope {
            VariableScope::Routine(id) => *self.routine_spans.get(id)?,
            VariableScope::Session | VariableScope::Batch(_) => return None,
        };
        let created = self
            .statement_at
            .get(&(routine.start, routine.end))
            .and_then(|&at| self.statements.get(at))?;
        created.parameters.contains(&key).then_some((routine, key))
    }

    /// [`Self::literals_held_at`], following an argument that names a
    /// variable to what it holds where `follow`.
    fn literals_held(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        reference: lexer::token::Span,
        follow: bool,
    ) -> Vec<lexer::token::Span> {
        let bound: Vec<lexer::token::Span> = self
            .prepared
            .iter()
            .filter_map(|prepared| prepared.bound_at(sql, dialect, reference))
            .flatten()
            .collect();
        if !bound.is_empty() {
            let mut out = Vec::new();
            for value in bound {
                out.extend(literals_written(sql, dialect, value));
                if follow {
                    out.extend(self.literals_held(sql, dialect, value, false));
                }
            }
            return out;
        }
        let Some((start, variable)) = self.variable_at(sql, reference) else {
            return Vec::new();
        };
        let content = |span: lexer::token::Span| {
            lexega_syntax::secrets::string_literal_content(span, sql, dialect)
        };
        let mut out: Vec<lexer::token::Span> = self
            .held_literals
            .get(&variable)
            .into_iter()
            .flatten()
            .filter(|(at, _)| *at < start)
            .flat_map(|(_, literal)| match literal {
                ir::dynamic_sql::ExecutedLiteral::Whole(span) => vec![content(*span)],
                ir::dynamic_sql::ExecutedLiteral::Run(parts) => parts
                    .iter()
                    .map(|part| part.within.unwrap_or_else(|| content(part.literal)))
                    .collect(),
            })
            .collect();
        for argument in self
            .parameter_arguments
            .parameters
            .get(&variable)
            .into_iter()
            .flatten()
        {
            out.extend(literals_written(sql, dialect, *argument));
            if follow {
                out.extend(self.literals_held(sql, dialect, *argument, false));
            }
        }
        out
    }

    /// The values each execution of the statement the script prepares from
    /// the text at `text` binds ([`bound_values`]).
    pub(crate) fn executions_of(
        &self,
        text: lexer::token::Span,
    ) -> Vec<Vec<(Option<IdentKey>, lexer::token::Span)>> {
        self.prepared
            .iter()
            .filter(|prepared| prepared.text == text)
            .flat_map(|prepared| prepared.executions.iter().cloned())
            .collect()
    }

    /// Each literal of each argument a call of the script binds to a
    /// parameter whose name says secret, of a routine this script or
    /// another of the run defines ([`literals_written`]), or what the
    /// variable that argument names holds.
    pub(crate) fn secret_parameter_arguments(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
    ) -> Vec<lexer::token::Span> {
        self.secret_bound_arguments()
            .flat_map(|argument| {
                let mut held = literals_written(sql, dialect, *argument);
                held.extend(self.literals_held(sql, dialect, *argument, false));
                held
            })
            .collect()
    }

    /// Where each argument a call of the script binds to a parameter that
    /// takes a secret is written: one whose name says secret, of a routine
    /// this script or another of the run defines, or one another script's
    /// routine writes in a secret's place.
    fn secret_bound_arguments(&self) -> impl Iterator<Item = &lexer::token::Span> {
        let bound = &self.parameter_arguments;
        bound
            .parameters
            .iter()
            .filter(|((_, key), _)| lexega_syntax::secrets::is_secret_name(key.as_str()))
            .flat_map(|(_, arguments)| arguments)
            .chain(&bound.secret_elsewhere)
    }

    /// The parameters of the procedures and functions the script creates
    /// that the references written at `places` of `sql` read, each a place
    /// a secret's value goes, and those passed to a parameter that takes a
    /// secret: each the span of the statement creating its routine, and its
    /// key.
    pub(crate) fn secret_parameters(
        &self,
        sql: &str,
        places: &[lexer::token::Span],
    ) -> Vec<(lexer::token::Span, IdentKey)> {
        let mut out: Vec<(lexer::token::Span, IdentKey)> = places
            .iter()
            .chain(self.secret_bound_arguments())
            .filter_map(|place| self.parameter_at(sql, *place))
            .collect();
        out.sort_by(|(a, a_key), (b, b_key)| {
            (a.start, a.end, a_key.as_str()).cmp(&(b.start, b.end, b_key.as_str()))
        });
        out.dedup();
        out
    }

    /// The texts the script's variables are known to hold at the statement
    /// that starts at `position`, in force while the guard lives: a name
    /// written `IDENTIFIER($v)` or `IDENTIFIER(:v)` in a statement lowered
    /// then is the name its variable holds, on every path reaching it. A
    /// parameter marker `:p` reads the value bound to it
    /// ([`Self::binding`]) where no variable of the statement's scope is
    /// declared or set under its name; a string bound so is also the name
    /// `IDENTIFIER(:p)` names. A statement of a routine's body reads what
    /// its definition context holds there (`Self::path_state`).
    pub fn enter_statement(&self, position: u32) -> ir::statement_values::StatementValues {
        let (values, bound) = self.values_in(self.path_state(position), position, |id| {
            let paths = self.paths.as_ref()?;
            paths
                .texts
                .get(usize::try_from(id.0).ok()?)
                .cloned()
                .flatten()
        });
        ir::statement_values::StatementValues::enter(values, bound)
    }

    /// What the statement starting at `position` reads of the variables
    /// where they hold what `live` says, each text read by `text_of`: the
    /// text of each variable of its scope, and of each session variable,
    /// that holds one text on every path; and the values bound to markers
    /// no variable of its scope is declared or set under.
    fn values_in(
        &self,
        live: &PathContext,
        position: u32,
        text_of: impl Fn(TextsId) -> Option<String>,
    ) -> (
        std::collections::BTreeMap<ir::statement_values::ReadVariable, String>,
        std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue>,
    ) {
        let local = self.scope_at(position);
        let one_text = |texts: &PathTexts| match texts {
            PathTexts::Held(id) => text_of(*id),
            PathTexts::Unknown => None,
        };
        let variables = &self.static_keys.variables;
        let mut values: std::collections::BTreeMap<_, _> = live
            .variables
            .iter()
            .filter_map(|(id, texts)| {
                let (scope, key) = variables.key(id.0)?;
                let session = *scope == VariableScope::Session;
                if !session && *scope != local {
                    return None;
                }
                Some(((session, key.clone()), one_text(texts)?))
            })
            .collect();
        let mut bound = std::collections::BTreeMap::new();
        for (key, value) in &self.bound {
            let declared = self.declared.iter().any(|scope| {
                (scope.from..scope.to).contains(&position) && scope.names.contains(key)
            });
            let set = variables
                .id(&(local, key.clone()))
                .is_some_and(|id| live.variables.contains_key(&VarId(id)));
            if declared || set {
                continue;
            }
            if let ir::statement_values::BoundValue::Text(text) = value {
                values
                    .entry((false, key.clone()))
                    .or_insert_with(|| text.clone());
            }
            bound.insert(key.clone(), value.clone());
        }
        (values, bound)
    }

    /// The fold with `parameters` bound to the text's parameter markers
    /// (`:name`), as the caller sends them with the text
    /// ([`Self::enter_statement`]). A value is read as the type it is bound
    /// as; one that is not a value of that type is bound to nothing. Only a
    /// fold [`build_script_context_fold`](crate::build_script_context_fold) made keeps its script and reads
    /// its paths again; to bind markers otherwise, read the script with
    /// [`ScriptState::read`](crate::ScriptState::read) and [`FoldStart::Under`](crate::FoldStart::Under).
    pub fn binding(mut self, parameters: &[analyzer::BoundParameter]) -> Self {
        self.bind(parameters);
        self.walk_kept();
        self
    }

    pub(crate) fn bind(&mut self, parameters: &[analyzer::BoundParameter]) {
        self.bound = parameters
            .iter()
            .filter_map(|parameter| {
                let value = bound_value(parameter)?;
                Some((ir::dynamic_sql::variable_key(&parameter.name), value))
            })
            .collect();
    }

    /// The paths of the script the fold keeps read again
    /// ([`Self::walk_paths`]); none where it keeps none.
    fn walk_kept(&mut self) {
        if let Some(source) = self.source.clone() {
            self.walk_paths(&source.script, &source.sql);
        }
    }

    /// The state each statement of `script`, the script of `sql` the fold
    /// read, begins and ends in on its paths, from the session the fold
    /// starts in ([`ContextDomain`]).
    pub(crate) fn walk_paths(&mut self, script: &ast::AstScript, sql: &str) {
        self.read_paths(script, sql, &std::collections::BTreeMap::new());
    }

    /// [`Self::walk_paths`], reading the SQL text each statement of `runs`,
    /// by its step, runs through a variable, its pieces given: the texts it
    /// runs over every path that reaches it, each variable written in it
    /// read as each text it holds there; none where a path holds one not
    /// known.
    fn read_paths(
        &mut self,
        script: &ast::AstScript,
        sql: &str,
        runs: &std::collections::BTreeMap<usize, Vec<ir::dynamic_sql::TextPiece>>,
    ) -> std::collections::BTreeMap<usize, Option<Vec<Vec<ir::dynamic_sql::TextPiece>>>> {
        let Some(dialect) = self.dialect.clone() else {
            return std::collections::BTreeMap::new();
        };
        let entry = PathContext {
            session: std::sync::Arc::new(PathSession::starting(&self.start)),
            routines: self
                .carried
                .as_deref()
                .map(CarriedRoutines::in_force)
                .unwrap_or_default(),
            ..PathContext::default()
        };
        let flow = dialect.script_flow();
        let read = {
            // A call in a body read where it is defined may run what the
            // walk shows put in force on a path that ran the definition.
            // The states where statements run do not depend on how such
            // calls resolve, so what the first walk shows the second shows
            // too: the paths are walked again only where it adds a routine
            // to such a call.
            let mut later: Option<std::sync::Arc<LaterRoutines>> = None;
            // The first of the text's statements each text's address finds.
            let mut texts_at: std::collections::HashMap<usize, usize> =
                std::collections::HashMap::new();
            for (at, text) in self.text_steps.iter().enumerate() {
                texts_at
                    .entry(text.body.text.as_ptr() as usize)
                    .or_insert(at);
            }
            let (mut domain, tree, states) = loop {
                let mut domain = ContextDomain {
                    fold: self,
                    sql,
                    dialect: dialect.as_ref(),
                    names: VariableNames {
                        sql,
                        session_variables: self.session_variables,
                    },
                    entry: entry.clone(),
                    rollback: flow.session_rollback,
                    trigger_names: flow.trigger_names,
                    scheduled: flow.scheduled_bodies,
                    run_session: flow.run_session,
                    keys: PathKeys::default(),
                    sets: TextSets::default(),
                    held: Vec::new(),
                    interned: std::collections::HashMap::new(),
                    runs,
                    run_texts: std::collections::BTreeMap::new(),
                    resolved: std::collections::BTreeMap::new(),
                    callee_resolved: std::collections::BTreeMap::new(),
                    holder: None,
                    began: std::collections::HashMap::new(),
                    unwalked: std::collections::HashMap::new(),
                    readings: std::collections::BTreeMap::new(),
                    bindings: std::collections::HashMap::new(),
                    later: later.clone().unwrap_or_default(),
                    unseen: Vec::new(),
                    put_in_force: std::collections::HashMap::new(),
                    text_carried: std::collections::HashMap::new(),
                    text_resolved: std::collections::HashMap::new(),
                    definition_events: std::cell::RefCell::new(std::collections::HashMap::new()),
                    text_fired: std::collections::BTreeMap::new(),
                    texts_at: texts_at.clone(),
                    hooks_possible: false,
                    read_in_part: std::collections::BTreeSet::new(),
                    hook_sites: std::cell::RefCell::new(std::collections::HashMap::new()),
                };
                // The triggers, rules and links the scripts before left in
                // force, under the ids this walk gives them.
                if let Some(carried) = self.carried.as_deref() {
                    carried.put_hooks(&mut domain.entry, &mut domain.keys);
                }
                domain.hooks_possible = !domain.entry.hooks.is_empty()
                    || !domain.entry.text_bodies.is_empty()
                    || self
                        .carried
                        .as_deref()
                        .is_some_and(CarriedRoutines::puts_bodies)
                    || self
                        .steps
                        .iter()
                        .chain(self.text_steps.iter().flat_map(|text| text.steps.iter()))
                        .any(|step| {
                            step.bodies()
                                .iter()
                                .any(crate::context_fold::bodies::BodyChange::puts_in_force)
                        });
                let input = driver::Script {
                    ast: script,
                    text: sql,
                    dialect: dialect.as_ref(),
                };
                let mut tree = driver::ContextTree::new();
                let states = driver::run(&mut domain, &input, &mut tree, &[]);
                match later {
                    Some(_) => break (domain, tree, states),
                    None => {
                        let shown = std::sync::Arc::new(LaterRoutines::of(&states));
                        // Again where a call ran before the walk read the
                        // definition of the routine it runs.
                        let again = domain.later_adds(&shown);
                        later = Some(std::sync::Arc::clone(&shown));
                        if !again {
                            domain.later = shown;
                            break (domain, tree, states);
                        }
                    }
                }
            };
            let entered = domain.entry.clone();
            let read_in_part = std::mem::take(&mut domain.read_in_part);
            let text_calls = domain.text_calls(&tree, &states);
            let readings = domain.call_readings(&tree, &states);
            let index = driver::PathIndex::new(script, &tree);
            let mut decoded = DecodedLiterals::new();
            let held: Vec<Option<String>> = (0..domain.held.len())
                .map(|id| {
                    held_string(
                        &domain.held,
                        HeldId(id),
                        sql,
                        dialect.as_ref(),
                        &mut decoded,
                    )
                })
                .collect();
            let texts = domain
                .sets
                .0
                .borrow()
                .list
                .iter()
                .map(|set| one_text(set.iter().map(|id| held.get(id.0).cloned().flatten())))
                .collect();
            let run_texts: path_state::RunTexts = domain
                .run_texts
                .iter()
                .map(|(step, texts)| {
                    let read = match texts {
                        PathTexts::Held(ids) => domain
                            .sets
                            .texts(*ids)
                            .into_iter()
                            .map(|id| {
                                held_text_pieces(
                                    &domain.held,
                                    id,
                                    sql,
                                    dialect.as_ref(),
                                    &mut decoded,
                                )
                            })
                            .collect(),
                        PathTexts::Unknown => None,
                    };
                    (*step, read)
                })
                .collect();
            (
                PathsRead {
                    states,
                    index,
                    texts,
                    keys: domain.keys,
                    calls: domain.resolved,
                    text_calls,
                    readings,
                    run_texts: run_texts.clone(),
                    text_fired: domain.text_fired,
                },
                run_texts,
                entered,
                read_in_part,
            )
        };
        let (read, run_texts, entered, read_in_part) = read;
        let cut: Vec<(u32, u32)> = self
            .statement_at
            .keys()
            .filter(|(start, _)| read_in_part.contains(start))
            .copied()
            .collect();
        self.cut_statements.extend(cut);
        self.entry = entered;
        self.paths = Some(std::sync::Arc::new(read));
        self.routine_calls = self.called_routines();
        self.place_bound_runs();
        run_texts
    }

    /// Each call of a routine the script creates, as the paths resolve it:
    /// the span of the statement making the call, and of the statement
    /// creating the routine.
    fn called_routines(&self) -> Vec<(lexer::token::Span, lexer::token::Span)> {
        let Some(paths) = self.paths.as_deref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (&(start, end), at) in &self.statement_at {
            let called: std::collections::BTreeSet<usize> = paths
                .calls
                .get(at)
                .into_iter()
                .flatten()
                .flat_map(|resolution| resolution.routines.iter())
                .filter_map(|place| place.script())
                .collect();
            out.extend(
                called
                    .into_iter()
                    .filter_map(|routine| self.routine_spans.get(routine))
                    .map(|created| (lexer::token::Span { start, end }, *created)),
            );
        }
        out
    }

    /// The routines the calls of the statement at `at`, by its step, run:
    /// of the script, those the paths resolve them to (those of their names
    /// where the fold read no paths); of SQL text it runs, those of their
    /// names.
    fn routines_called(&self, at: usize) -> std::collections::BTreeSet<RoutinePlace> {
        let Some(step) = self.steps.get(at) else {
            return std::collections::BTreeSet::new();
        };
        let resolved = self.paths.as_deref().map(|paths| paths.calls.get(&at));
        let mut out = std::collections::BTreeSet::new();
        for (n, call) in step.routine_calls.iter().enumerate() {
            match resolved {
                Some(resolved) => out.extend(
                    resolved
                        .and_then(|calls| calls.get(n))
                        .into_iter()
                        .flat_map(|resolution| resolution.routines.iter().copied()),
                ),
                None => out.extend(call.named.iter().copied()),
            }
        }
        out
    }

    /// Whether the script's routine at `place` has a body the run does not
    /// read (one in a language Lexega does not read).
    pub(super) fn body_unread(&self, place: RoutinePlace) -> bool {
        place
            .script()
            .and_then(|routine| self.routine_spans.get(routine))
            .and_then(|span| self.statement_at.get(&(span.start, span.end)))
            .and_then(|at| self.steps.get(*at))
            .is_some_and(|step| step.body_unread)
    }

    /// Whether the definition of the script's routine at `place` writes a
    /// `SET search_path` clause, which gives its caller's path back at its
    /// return.
    pub(super) fn sets_path_clause(&self, place: RoutinePlace) -> bool {
        place
            .script()
            .and_then(|routine| self.routine_spans.get(routine))
            .and_then(|span| self.statement_at.get(&(span.start, span.end)))
            .and_then(|at| self.steps.get(*at))
            .is_some_and(|step| step.path_clause.is_some())
    }

    /// The place of the script's routine the statement at `created`
    /// defines.
    pub(crate) fn routine_defined_by(&self, created: lexer::token::Span) -> Option<RoutinePlace> {
        self.routine_spans
            .iter()
            .position(|span| *span == created)
            .map(RoutinePlace::Script)
    }

    /// The functions `name`, written in a statement that starts at
    /// `position`, may name there: those in force under each identity it
    /// may be.
    pub(crate) fn function_binding(
        &self,
        position: u32,
        name: &facts::reasoning::TableIdentity,
    ) -> FunctionBinding {
        self.binding_in(self.path_state(position), name, position)
    }

    /// [`Self::function_binding`] where the paths hold `before`.
    pub(super) fn binding_in(
        &self,
        before: &PathContext,
        name: &facts::reasoning::TableIdentity,
        position: u32,
    ) -> FunctionBinding {
        let (named, _) = self.routine_named_in(before, name, position);
        FunctionBinding {
            objects: before
                .routines
                .iter()
                .filter(|(key, _)| key.may_be(&named, None))
                .flat_map(|(_, entry)| entry.routines.iter().copied())
                .collect(),
        }
    }

    /// What a call the statement at `stmt` makes may run: the call at
    /// `call`, its span, or, where `None`, the statement's own (`CALL`,
    /// `EXEC`). Its places are those the paths resolve it to, on every way
    /// they reach it, with those of SQL text the script runs; of its name
    /// wherever the script and the scripts before define one, where no path
    /// reaches the statement or the fold read none.
    pub(crate) fn call_places(
        &self,
        stmt: lexer::token::Span,
        call: Option<lexer::token::Span>,
    ) -> CallPlaces {
        let Some(at) = self.statement_at.get(&(stmt.start, stmt.end)).copied() else {
            return CallPlaces::NotRead;
        };
        let Some(step) = self.steps.get(at) else {
            return CallPlaces::NotRead;
        };
        let found = step
            .routine_calls
            .iter()
            .enumerate()
            .find(|(_, routine)| match call {
                Some(span) => routine.span == span,
                None => routine.statement,
            });
        let Some((n, routine)) = found else {
            return CallPlaces::NoRoutine;
        };
        let resolved = self
            .paths
            .as_deref()
            .and_then(|paths| paths.calls.get(&at))
            .and_then(|calls| calls.get(n));
        let places: std::collections::BTreeSet<RoutinePlace> = match resolved {
            Some(resolution) => resolution.routines.clone(),
            None => routine.named.iter().copied().collect(),
        };
        CallPlaces::Places(places)
    }

    /// Each call of a routine the statement at `at`, by its step, makes,
    /// with where the run found the definition it runs: a statement of the
    /// script in force on a path to it (of its name, where the fold read no
    /// paths), else SQL text the script runs, else nowhere the run reads. A
    /// statement of SQL text a script runs answers as that script's paths
    /// find it, where they read it ([`Self::caller_calls`]).
    fn calls_at(&self, at: usize) -> Vec<facts::RoutineCallFacts> {
        let Some(step) = self.steps.get(at) else {
            return Vec::new();
        };
        let resolved = self.paths.as_deref().map(|paths| paths.calls.get(&at));
        let readings = self
            .paths
            .as_deref()
            .and_then(|paths| paths.readings.get(&at));
        let caller = self
            .caller_calls
            .as_deref()
            .and_then(|calls| calls.get(&at));
        step.routine_calls
            .iter()
            .enumerate()
            .filter_map(|(n, call)| {
                let from_caller = caller.and_then(|calls| calls.get(n));
                let definition = match from_caller {
                    Some((definition, _)) => *definition,
                    None => {
                        // A fold that read no paths knows no routine's place
                        // in force: any of the call's name may be.
                        let places: Vec<RoutinePlace> = match resolved {
                            Some(resolved) => resolved
                                .and_then(|calls| calls.get(n))
                                .map(|resolution| resolution.routines.iter().copied().collect())
                                .unwrap_or_default(),
                            None => call.named.clone(),
                        };
                        self.definition_of(places, false)
                    }
                };
                // A call of a name the dialect builds in that no routine of
                // the run answers is its function's: no routine call.
                if call.builtin && definition == facts::RoutineDefinition::NotFound {
                    return None;
                }
                Some(facts::RoutineCallFacts {
                    name: call.written.clone(),
                    definition,
                    reading: from_caller
                        .map(|(_, reading)| reading)
                        .or_else(|| readings.and_then(|readings| readings.get(n)))
                        .map(|reading| reading.iter().copied().collect())
                        .unwrap_or_default(),
                })
            })
            .collect()
    }

    /// The function a trigger the statement at `at`, starting at `start`,
    /// creates runs, as a call of it: where the trigger binds it. Bound to
    /// none, the trigger runs nothing the run reads, and where calls are
    /// walked it also reads `not_found`; one bound is read where the
    /// trigger fires.
    fn bound_function_call(&self, at: usize, start: u32) -> Option<facts::RoutineCallFacts> {
        let function = self.steps.get(at)?.bound_function.as_deref()?;
        let binding = self.function_binding(start, &function.name);
        let reading = match (binding.holds_object(), self.calls) {
            (false, CallDepth::Walked) => vec![facts::CallReading::NotFound],
            (true, CallDepth::Walked | CallDepth::Summarised) | (false, CallDepth::Summarised) => {
                Vec::new()
            }
        };
        Some(facts::RoutineCallFacts {
            name: function.written.clone(),
            definition: self.definition_of(binding.objects, false),
            reading,
        })
    }

    /// Where the definition of a routine at one of `places` is: a statement
    /// of the script for one of its own, else of another script of the run
    /// for one carried, else SQL text it runs for one that text defines, or
    /// where `in_text`, else nowhere the run reads.
    fn definition_of(
        &self,
        places: impl IntoIterator<Item = RoutinePlace>,
        in_text: bool,
    ) -> facts::RoutineDefinition {
        let (mut script, mut carried, mut text) = (false, false, in_text);
        for place in places {
            match place {
                RoutinePlace::Script(_) => script = true,
                RoutinePlace::Carried(_) => carried = true,
                RoutinePlace::Text(_) => text = true,
            }
        }
        match (script, carried, text) {
            (true, _, _) => facts::RoutineDefinition::ThisFile,
            (false, true, _) => facts::RoutineDefinition::AnotherFile,
            (false, false, true) => facts::RoutineDefinition::ReadText,
            (false, false, false) => facts::RoutineDefinition::NotFound,
        }
    }

    /// Where the paths find the definition each call of each statement of
    /// the literal at `literal`, run by the statement at `runner`, runs, by
    /// the statement's step in the literal's fold; `None` where the walk
    /// read none of the literal's statements there.
    pub(crate) fn text_calls_at(
        &self,
        runner: lexer::token::Span,
        literal: lexer::token::Span,
    ) -> Option<std::sync::Arc<CallerCalls>> {
        let paths = self.paths.as_deref()?;
        let holder = *self.statement_at.get(&(runner.start, runner.end))?;
        let calls = paths
            .text_calls
            .get(&(holder, TextPlace::Literal((literal.start, literal.end))))?;
        // Where calls are walked, a call in the text is summarised where it
        // may run a routine, and not found where it may run none.
        let full = match self.calls {
            CallDepth::Walked => true,
            CallDepth::Summarised => false,
        };
        Some(std::sync::Arc::new(
            calls
                .iter()
                .map(|(at, resolved)| {
                    let definitions = resolved
                        .iter()
                        .map(|resolution| {
                            let mut reading = CallReadings::new();
                            if full && resolution.absent {
                                reading.insert(facts::CallReading::NotFound);
                            }
                            for place in resolution.routines.iter().filter(|_| full) {
                                reading.insert(match self.body_unread(*place) {
                                    true => facts::CallReading::BodyNotRead,
                                    false => facts::CallReading::Summarised,
                                });
                            }
                            (
                                self.definition_of(resolution.routines.iter().copied(), false),
                                reading,
                            )
                        })
                        .collect();
                    (*at, definitions)
                })
                .collect(),
        ))
    }

    /// The routines the triggers and rules SQL text put in force run at the
    /// statement at `span`: at its own writes and at those of SQL text it
    /// runs, as the walk fired them.
    pub(crate) fn text_fired_at(
        &self,
        span: lexer::token::Span,
    ) -> std::collections::BTreeSet<RoutinePlace> {
        self.paths
            .as_deref()
            .zip(self.statement_at.get(&(span.start, span.end)))
            .and_then(|(paths, at)| paths.text_fired.get(at))
            .cloned()
            .unwrap_or_default()
    }

    /// The triggers, rules and table links in force over the run of the
    /// statement at `span`, each on one table ([`crate::catalog::HookView`]):
    /// those its paths hold where it begins and where it ends (one a body it
    /// runs puts in force runs at that body's writes after it; one it drops
    /// or disables still runs at those before). The one store of the hooks
    /// in force, as the walk moves and ends them; none where none is.
    pub(crate) fn hooks_at(
        &self,
        span: lexer::token::Span,
    ) -> std::sync::Arc<crate::catalog::HookViews> {
        let in_force = |live: &&PathContext| {
            !(live.hooks.is_empty() && live.text_bodies.is_empty() && live.links.is_empty())
        };
        let at = self
            .paths
            .as_deref()
            .and_then(|paths| Some((paths, paths.index.innermost(span)?)));
        let (before, after) = match at {
            Some((paths, at)) => (
                paths.states.before(at).and_then(|state| state.0.as_ref()),
                paths.states.after(at).and_then(|state| state.0.as_ref()),
            ),
            None => (Some(self.path_state(span.start)), None),
        };
        let order = match (
            self.dialect
                .as_deref()
                .map(|dialect| dialect.trigger_order()),
            self.paths.as_deref(),
        ) {
            (Some(order), Some(paths)) => hooks::HookOrder::of(order, &paths.keys.bodies),
            (Some(_) | None, Some(_) | None) => hooks::HookOrder::NotStated,
        };
        // A statement that leaves the hooks, the bodies they run and the
        // links as they were has the views of the state before it alone.
        let alike = |a: &PathContext, b: &PathContext| {
            a.hooks == b.hooks
                && a.running == b.running
                && a.text_bodies == b.text_bodies
                && a.links == b.links
        };
        let (before, after) = (before.filter(in_force), after.filter(in_force));
        let after = match (before, after) {
            (Some(before), Some(after)) if alike(before, after) => None,
            (_, after) => after,
        };
        // One state's views, each once; those of the state after it that
        // it does not hold.
        let mut views = before
            .or(after)
            .map(|live| hooks::hook_views(live, |_| false, order))
            .unwrap_or_default();
        if let (Some(_), Some(after)) = (before, after) {
            for view in hooks::hook_views(after, |_| false, order) {
                if !views.contains(&view) {
                    views.push(view);
                }
            }
        }
        std::sync::Arc::new(crate::catalog::HookViews::new(views))
    }

    /// The writes into tables the statement at `span` makes, each as the
    /// read of the statement found it ([`StatementStep::writes`]); none for
    /// a statement the fold did not read.
    pub(crate) fn writes_at(
        &self,
        span: lexer::token::Span,
    ) -> &[crate::relations::writes::TableWrite] {
        self.statement_at
            .get(&(span.start, span.end))
            .and_then(|at| self.steps.get(*at))
            .map_or(&[][..], |step| step.writes.as_slice())
    }

    /// The statements, as their texts' own folds read them, of each text the
    /// statement at `runner`, of the script `sql`, may run whose statements
    /// the walk reads: those it reads at the statement, and each text the
    /// paths splice for it, as each text a variable holds there.
    pub(crate) fn texts_read(&self, runner: lexer::token::Span, sql: &str) -> Vec<&TextSteps> {
        let Some((at, step)) = self
            .statement_at
            .get(&(runner.start, runner.end))
            .and_then(|at| Some((*at, self.steps.get(*at)?)))
        else {
            return Vec::new();
        };
        let mut out: Vec<&TextSteps> = step
            .walks
            .iter()
            .flatten()
            .filter_map(|walk| {
                self.text_steps
                    .iter()
                    .find(|text| std::sync::Arc::ptr_eq(&text.body, walk))
            })
            .collect();
        let spliced = self
            .paths
            .as_deref()
            .and_then(|paths| paths.run_texts.get(&at))
            .into_iter()
            .flatten()
            .flatten();
        if let Some(dialect) = self.dialect.as_deref() {
            for pieces in spliced {
                let place =
                    crate::dynamic_bodies::run_text_place(runner.start, pieces, sql, dialect);
                let found =
                    place.and_then(|place| self.text_steps.iter().find(|text| text.place == place));
                if let Some(found) = found {
                    if !out.iter().any(|seen| std::ptr::eq(*seen, found)) {
                        out.push(found);
                    }
                }
            }
        }
        out
    }

    /// The routines the calls of the statements of `text`, run by the
    /// statement at `runner`, may run, as the walk resolved each where it
    /// read the text.
    pub(crate) fn text_call_places(
        &self,
        runner: lexer::token::Span,
        text: &TextSteps,
    ) -> std::collections::BTreeSet<RoutinePlace> {
        let Some(paths) = self.paths.as_deref() else {
            return std::collections::BTreeSet::new();
        };
        let Some(holder) = self.statement_at.get(&(runner.start, runner.end)) else {
            return std::collections::BTreeSet::new();
        };
        paths
            .text_calls
            .get(&(*holder, text.place.clone()))
            .into_iter()
            .flat_map(|calls| calls.values())
            .flatten()
            .flat_map(|resolution| resolution.routines.iter().copied())
            .collect()
    }

    /// The literals the statement at `runner` runs as the walk reaches it:
    /// on every path, each text it runs is one literal written whole.
    /// `None` where a path holds a text not known or built of pieces, or
    /// the walk did not read its text along the paths.
    pub(crate) fn walked_literals(
        &self,
        runner: lexer::token::Span,
    ) -> Option<Vec<lexer::token::Span>> {
        let paths = self.paths.as_deref()?;
        let at = self.statement_at.get(&(runner.start, runner.end))?;
        let texts = paths.run_texts.get(at)?.as_ref()?;
        let mut literals: Vec<lexer::token::Span> = texts
            .iter()
            .map(|text| held_texts::whole_literal(text))
            .collect::<Option<_>>()?;
        literals.sort_by_key(|literal| (literal.start, literal.end));
        literals.dedup();
        Some(literals)
    }

    /// The state the statement holding `position` begins in, in the context
    /// where it is written: the script for a top-level statement, a
    /// routine's definition for a statement of its body, a `DO` block's
    /// run for one of its. A statement whose body is read in several
    /// contexts answers for the one it is written in. An offset no
    /// statement holds reads the state after the last top-level statement
    /// before it; a statement no path reaches, the innermost holder one
    /// reaches.
    fn path_state(&self, position: u32) -> &PathContext {
        let Some(paths) = self.paths.as_deref() else {
            return &self.entry;
        };
        let span = lexer::token::Span {
            start: position,
            end: position.saturating_add(1),
        };
        let holding = paths
            .index
            .holders(span)
            .into_iter()
            .rev()
            .find_map(|at| paths.states.before(at).and_then(|state| state.0.as_ref()));
        if let Some(live) = holding {
            return live;
        }
        paths
            .index
            .preceding(position)
            .and_then(|at| paths.states.after(at))
            .and_then(|state| state.0.as_ref())
            .unwrap_or(&self.entry)
    }

    /// The routines in force where the script's completed run ends
    /// ([`Self::left_state`]), carried to the script run after it; none
    /// where the fold carries none.
    pub(crate) fn routines_left(&self) -> CarriedRoutines {
        let parameters =
            |place: RoutinePlace| self.parameters_of(place).map(<[StepParameter]>::to_vec);
        match self.carried.is_some() {
            true => CarriedRoutines::left_by(
                self.left_state(),
                &self.touches,
                &self.static_keys,
                self.paths.as_deref().map(|paths| &paths.keys.bodies),
                &parameters,
                &self.steps,
                &|at| self.under_branch(at),
                &|place| self.routine_effect(place),
            ),
            false => CarriedRoutines::default(),
        }
    }

    /// The statement creating the script's routine at `place`; `None` for
    /// one SQL text defines or carried.
    pub(super) fn created_at(&self, place: RoutinePlace) -> Option<driver::Position> {
        let span = self.routine_spans.get(place.script()?)?;
        let index = *self.statement_at.get(&(span.start, span.end))?;
        Some(driver::Position {
            context: driver::ContextId::ROOT,
            index,
        })
    }

    /// What the body of the routine at `place` does to the transaction, as
    /// the run read it ([`driver::PathStates::routine_effect`]), or as the
    /// script it was carried from did; `None` for one SQL text defines.
    fn routine_effect(&self, place: RoutinePlace) -> Option<driver::BodyEffect> {
        match place {
            RoutinePlace::Script(_) => {
                let holder = self.created_at(place)?;
                self.paths.as_deref()?.states.routine_effect(holder)
            }
            RoutinePlace::Carried(at) => self.carried.as_deref()?.effect(at),
            RoutinePlace::Text(_) => None,
        }
    }

    /// What the statement at `span`'s own call (`CALL`, `EXEC`) may give
    /// back to the arguments it passes, as the script's paths resolve the
    /// call: for each routine it may run, the name its definition writes it
    /// under and, by each argument's place, whether a parameter of it gives
    /// that argument back (or which does is not known). Empty where the
    /// call runs no routine the run reads, which gives none back; `None`
    /// where the fold did not read the statement or its own call.
    pub fn call_gives_back(&self, span: lexer::token::Span) -> Option<Vec<CalledBack>> {
        let at = *self.statement_at.get(&(span.start, span.end))?;
        let step = self.steps.get(at)?;
        let (n, call) = step
            .routine_calls
            .iter()
            .enumerate()
            .find(|(_, call)| call.statement)?;
        let places: Vec<RoutinePlace> = match self.paths.as_deref() {
            Some(paths) => paths
                .calls
                .get(&at)
                .and_then(|calls| calls.get(n))
                .map(|resolution| resolution.routines.iter().copied().collect())
                .unwrap_or_default(),
            None => call.named.clone(),
        };
        Some(
            places
                .into_iter()
                .map(|place| {
                    let gives = match self.parameters_of(place) {
                        Some(parameters) => (0..call.arguments.len())
                            .map(|argument| match call.passes_back(parameters, argument) {
                                steps::PassedBack::From(_) | steps::PassedBack::NotKnown => true,
                                steps::PassedBack::No => false,
                            })
                            .collect(),
                        None => vec![true; call.arguments.len()],
                    };
                    CalledBack {
                        name: self.defined_name(place),
                        defined_at: place
                            .script()
                            .and_then(|at| self.routine_spans.get(at))
                            .copied(),
                        gives,
                    }
                })
                .collect(),
        )
    }

    /// The name the definition of the routine at `place` writes it under,
    /// each part normalized and joined by `.`; `None` where it is not read.
    fn defined_name(&self, place: RoutinePlace) -> Option<String> {
        let written = |step: &StatementStep| match step.routine_change.as_deref() {
            Some(RoutineChange::Define { written, .. }) => Some(
                [&written.database, &written.schema]
                    .into_iter()
                    .flatten()
                    .chain(std::iter::once(&written.name))
                    .map(IdentKey::as_str)
                    .collect::<Vec<&str>>()
                    .join("."),
            ),
            Some(
                RoutineChange::Drop(_)
                | RoutineChange::Rename { .. }
                | RoutineChange::MoveAny
                | RoutineChange::Rights { .. },
            )
            | None => None,
        };
        match place {
            RoutinePlace::Script(at) => {
                let span = self.routine_spans.get(at)?;
                written(
                    self.steps
                        .get(*self.statement_at.get(&(span.start, span.end))?)?,
                )
            }
            RoutinePlace::Text(at) => {
                let origin = self.touches.origins.get(at)?;
                self.text_steps
                    .iter()
                    .filter(|text| std::sync::Arc::ptr_eq(&text.keys, &origin.keys))
                    .flat_map(|text| text.steps.iter())
                    .find(|step| step.routine == Some(origin.place))
                    .and_then(written)
            }
            RoutinePlace::Carried(at) => self
                .carried
                .as_deref()?
                .names(at)?
                .iter()
                .next()
                .map(|name| name.as_str().to_string()),
        }
    }

    /// The parameters, in order, of the routine at `place`, as its
    /// definition writes them: the script's, one SQL text the script runs
    /// defines, or one a script run before leaves; `None` where its
    /// definition is not read.
    fn parameters_of(&self, place: RoutinePlace) -> Option<&[StepParameter]> {
        match place {
            RoutinePlace::Script(at) => {
                let span = self.routine_spans.get(at)?;
                let step = self.statement_at.get(&(span.start, span.end))?;
                Some(self.steps.get(*step)?.parameters.as_slice())
            }
            RoutinePlace::Text(at) => {
                let origin = self.touches.origins.get(at)?;
                self.text_steps
                    .iter()
                    .filter(|text| std::sync::Arc::ptr_eq(&text.keys, &origin.keys))
                    .flat_map(|text| text.steps.iter())
                    .find(|step| step.routine == Some(origin.place))
                    .map(|step| step.parameters.as_slice())
            }
            RoutinePlace::Carried(at) => self.carried.as_deref()?.parameters(at),
        }
    }

    /// The state the script leaves: its end joined with its batch-level
    /// exits, on the paths that ran to its end.
    fn left_state(&self) -> &PathContext {
        self.paths
            .as_deref()
            .and_then(|paths| paths.states.completed())
            .and_then(|state| state.0.as_ref())
            .unwrap_or(&self.entry)
    }

    /// The scope a statement that starts at `position` reads its own
    /// variables in: the innermost routine whose body holds it, else its
    /// batch.
    fn scope_at(&self, position: u32) -> VariableScope {
        let routine = self
            .routine_spans
            .iter()
            .enumerate()
            .filter(|(_, span)| span.start < position && position < span.end)
            .max_by_key(|(_, span)| span.start);
        match routine {
            Some((id, _)) => VariableScope::Routine(id),
            None => VariableScope::Batch(
                self.batch_starts
                    .iter()
                    .filter(|start| **start <= position)
                    .count(),
            ),
        }
    }

    /// The statements that hold the statement at `span`, innermost first.
    fn holders(&self, span: lexer::token::Span) -> impl Iterator<Item = &FoldStatement> {
        let first = self
            .statement_at
            .get(&(span.start, span.end))
            .and_then(|&at| self.statements.get(at))
            .and_then(|statement| statement.parent);
        std::iter::successors(first.and_then(|at| self.statements.get(at)), |holder| {
            holder.parent.and_then(|at| self.statements.get(at))
        })
    }

    /// The place, in the order [`flatten_stmts_for_rules`] gives the
    /// script's statements, of the innermost procedure, function or trigger
    /// whose body holds the statement at `span`.
    pub(crate) fn routine_holding(&self, span: lexer::token::Span) -> Option<usize> {
        let mut at = self
            .statement_at
            .get(&(span.start, span.end))
            .and_then(|&at| self.statements.get(at))
            .and_then(|statement| statement.parent);
        while let Some(place) = at {
            let holder = self.statements.get(place)?;
            if matches!(
                holder.body,
                Some(
                    facts::EnclosingKind::Procedure { .. }
                        | facts::EnclosingKind::Function { .. }
                        | facts::EnclosingKind::Trigger { .. }
                )
            ) {
                return Some(place);
            }
            at = holder.parent;
        }
        None
    }

    /// Where the outermost statement starts whose routine body, read where
    /// it is defined, holds the statement at step `at`: the definition a
    /// path ran before any statement of that body runs.
    pub(super) fn outermost_definition(&self, at: usize) -> Option<u32> {
        let mut outermost = None;
        let mut holder = self
            .statements
            .get(at)
            .and_then(|statement| statement.parent);
        while let Some(place) = holder {
            let step = self.steps.get(place);
            let definition = step.and_then(|step| match step.opens {
                Some(driver::ContextKind::Definition) => step.routine,
                Some(
                    driver::ContextKind::Call
                    | driver::ContextKind::Trigger
                    | driver::ContextKind::Rule
                    | driver::ContextKind::Dynamic
                    | driver::ContextKind::Prepared
                    | driver::ContextKind::Anonymous,
                )
                | None => None,
            });
            if let Some(span) = definition.and_then(|routine| self.routine_spans.get(routine)) {
                outermost = Some(span.start);
            }
            holder = self
                .statements
                .get(place)
                .and_then(|statement| statement.parent);
        }
        outermost
    }

    /// The synonyms in force over the script, each where it is in force.
    pub fn synonyms(&self) -> &ir::dynamic_sql::ScriptSynonyms {
        &self.synonyms
    }

    /// Each run of SQL text the script's statements make, in statement
    /// order.
    pub(crate) fn runs(&self) -> &[ScriptRun] {
        &self.runs
    }

    /// The runs the statements make: those of `runs_read`, and each of
    /// `bound_runs` that a path to its call finds one of its routines in
    /// force for (each, where the fold read no paths), in statement order:
    /// a statement before those it holds, its own run before its calls'
    /// arguments.
    fn place_bound_runs(&mut self) {
        let mut runs = self.runs_read.clone();
        for bound in &self.bound_runs {
            let at = self
                .statement_at
                .get(&(bound.run.owner.start, bound.run.owner.end));
            // The routines the call may run on the paths to it; any of its
            // name where the fold read no paths.
            let called = match (&self.paths, at) {
                (None, _) => None,
                (Some(_), Some(at)) => Some(self.routines_called(*at)),
                (Some(_), None) => continue,
            };
            let may_run = |routine: &usize| match &called {
                Some(called) => called.contains(&RoutinePlace::Script(*routine)),
                None => true,
            };
            if !bound.routines.iter().any(may_run) {
                continue;
            }
            let other = bound.among.as_ref().is_some_and(|among| {
                among
                    .iter()
                    .any(|routine| !bound.routines.contains(routine) && may_run(routine))
            });
            runs.push(match other {
                false => bound.run.clone(),
                true => ScriptRun {
                    owner: bound.run.owner,
                    text: ScriptRunText::NotRead(analyzer::RunUnread::RoutineNotKnown),
                },
            });
        }
        runs.sort_by_key(|run| (run.owner.start, std::cmp::Reverse(run.owner.end)));
        self.runs = runs;
    }

    /// The session the SQL text the statement at `owner` runs starts in:
    /// the one in force there, in the database a system procedure's name
    /// names where it does, where the text runs in the caller's session;
    /// `None` where it runs elsewhere or the statement runs none.
    pub(crate) fn text_session_at(&self, owner: lexer::token::Span) -> Option<ir::SessionContext> {
        let start = self.text_starts.get(&(owner.start, owner.end))?;
        let session = self.session_context_at(owner.start);
        Some(match start {
            TextStart::Caller => session,
            TextStart::Database(database) => ir::SessionContext {
                db: Some(database.as_str().to_string()),
                unknown: session
                    .unknown
                    .into_iter()
                    .filter(|part| *part != ir::SessionPart::Database)
                    .collect(),
                ..session
            },
        })
    }

    /// Each call of a routine the script creates: the span of the statement
    /// making the call, and of the statement creating the routine.
    pub(crate) fn routine_calls(&self) -> &[(lexer::token::Span, lexer::token::Span)] {
        &self.routine_calls
    }

    /// The span of the statement creating the procedure or function whose
    /// body the statement at `span` stands in, which its callers run
    /// ([`Self::in_called_body`]).
    pub(crate) fn called_body_of(&self, span: lexer::token::Span) -> Option<lexer::token::Span> {
        if !self.in_called_body(span) {
            return None;
        }
        self.routine_spans
            .iter()
            .filter(|routine| routine.start <= span.start && span.end <= routine.end)
            .min_by_key(|routine| routine.end - routine.start)
            .copied()
    }

    /// Whether the statement at `span` stands in a procedure's or a
    /// function's body, which its callers run: a trigger's body, an
    /// anonymous block and the script itself are run where they stand.
    pub(crate) fn in_called_body(&self, span: lexer::token::Span) -> bool {
        self.routine_holding(span)
            .and_then(|place| self.statements.get(place))
            .is_some_and(|holder| match &holder.body {
                Some(
                    facts::EnclosingKind::Procedure { .. } | facts::EnclosingKind::Function { .. },
                ) => true,
                Some(
                    facts::EnclosingKind::Trigger { .. }
                    | facts::EnclosingKind::Event { .. }
                    | facts::EnclosingKind::Task { .. }
                    | facts::EnclosingKind::Pipe { .. }
                    | facts::EnclosingKind::Rule { .. }
                    | facts::EnclosingKind::Block
                    | facts::EnclosingKind::Handler
                    | facts::EnclosingKind::ControlFlow { .. },
                )
                | None => false,
            })
    }

    /// The parameters of the innermost procedure or function whose body
    /// holds the statement at `span`; none in a trigger's.
    pub(crate) fn parameters_at(&self, span: lexer::token::Span) -> &[IdentKey] {
        self.routine_holding(span)
            .and_then(|place| self.statements.get(place))
            .map_or(&[], |routine| routine.parameters.as_slice())
    }

    /// The bodies that hold the statement at `span`, outermost first.
    fn bodies_holding(&self, span: lexer::token::Span) -> Vec<facts::EnclosingKind> {
        let mut out: Vec<facts::EnclosingKind> = self
            .holders(span)
            .filter_map(|holder| holder.body.clone())
            .collect();
        out.reverse();
        out
    }

    /// The functions the script's top-level statements define, in order.
    pub(crate) fn declared_functions(&self) -> &[(u32, String, ast::AstFunctionReturns)] {
        &self.declared_functions
    }

    /// The variables and routine parameters declared around the
    /// statement that starts at `position`.
    pub(crate) fn declared_at(&self, position: u32) -> ir::lower::DeclaredNames {
        ir::lower::DeclaredNames::new(
            self.declared
                .iter()
                .filter(|scope| (scope.from..scope.to).contains(&position))
                .flat_map(|scope| scope.names.iter().cloned())
                .collect(),
        )
    }

    /// Whether the statement at `span` was read only up to a token the
    /// parser does not bind.
    pub(crate) fn is_cut(&self, span: lexer::token::Span) -> bool {
        self.cut_statements.contains(&(span.start, span.end))
    }

    /// The fold with `session` as the namespace in force from the start
    /// of the script: each part it names holds until a `USE` sets that
    /// part, so [`Self::session_context_at`] answers a part no `USE`
    /// before a position has set with `session`'s, a part `session` does
    /// not know included. Only a fold [`build_script_context_fold`](crate::build_script_context_fold) made
    /// keeps its script and reads its paths again; to start one otherwise,
    /// read the script with [`ScriptState::read`](crate::ScriptState::read) and [`FoldStart`](crate::FoldStart).
    pub fn starting_under(mut self, session: &ir::SessionContext) -> Self {
        self.start = session.clone();
        self.walk_kept();
        self
    }

    /// The parts of `session`, the session at `position` with the sessions
    /// at the routines created before in `owners`, whose value the run does
    /// not know. In the body of a routine that runs in its own namespace,
    /// each part its name writes, else the session's where it is created.
    fn unknown_in(
        &self,
        session: &PathSession,
        owners: &im::OrdMap<u32, std::sync::Arc<PathSession>>,
        position: u32,
    ) -> Vec<ir::SessionPart> {
        let own = self.routine_namespace_at(position);
        [ir::SessionPart::Database, ir::SessionPart::Schema]
            .into_iter()
            .filter(|part| {
                if let Some(own) = own {
                    let written = match part {
                        ir::SessionPart::Database => own.db.as_ref(),
                        ir::SessionPart::Schema => own.schema.as_ref(),
                    };
                    return match written {
                        Some(written) => written.known().is_none(),
                        None => {
                            let created = owners
                                .get(&own.created_at)
                                .map_or(session, |created| &**created);
                            let from = match (part, own.schema_from) {
                                (ir::SessionPart::Schema, OwnSchema::Running) => session,
                                (ir::SessionPart::Schema, OwnSchema::Created)
                                | (
                                    ir::SessionPart::Database,
                                    OwnSchema::Created | OwnSchema::Running,
                                ) => created,
                            };
                            self.unknown_in(from, owners, own.created_at).contains(part)
                        }
                    };
                }
                match part {
                    ir::SessionPart::Database => part_unknown(&session.db),
                    ir::SessionPart::Schema => part_unknown(&session.schema),
                }
            })
            .collect()
    }

    /// What the script's statements leave the database and schema as after
    /// its last statement, on every path to it: each part a statement sets.
    pub fn namespace_left(&self) -> analyzer::NamespaceLeft {
        let session = &self.left_state().session;
        analyzer::NamespaceLeft {
            database: session
                .db
                .as_ref()
                .filter(|_| session.db_set)
                .map(|db| match db {
                    PartSet::To(db) => analyzer::DatabaseLeft::Named(db.raw.clone()),
                    PartSet::Unknown => analyzer::DatabaseLeft::Unknown,
                }),
            schema: session.schema.as_ref().filter(|_| session.schema_set).map(
                |schema| match schema {
                    PartSet::To(Some(schema)) => analyzer::SchemaLeft::Named(schema.raw.clone()),
                    PartSet::To(None) => analyzer::SchemaLeft::Unnamed,
                    PartSet::Unknown => analyzer::SchemaLeft::Unknown,
                },
            ),
        }
    }

    /// The role active at a byte position, on every path to it.
    pub(crate) fn role_at(&self, position: u32) -> Option<&facts::IdentName> {
        self.path_state(position).session.role.as_ref()
    }

    /// The role the script leaves active, on every path to its end.
    pub(crate) fn last_role(&self) -> Option<&facts::IdentName> {
        self.left_state().session.role.as_ref()
    }

    /// The session namespace (database / schema) in effect at `position`,
    /// for qualifying bare table references during lowering. The `raw`
    /// spelling is used so a session-filled ref reads the same as an
    /// explicitly-qualified one; canonicalization happens downstream.
    pub fn session_context_at(&self, position: u32) -> ir::SessionContext {
        self.session_in(self.path_state(position), position, true)
    }

    /// [`Self::session_context_at`] as the run states it: where no schema
    /// or search path is set, no path, though the dialect has its own, so
    /// a name written without a schema may be one of any schema.
    pub(crate) fn stated_session_at(&self, position: u32) -> ir::SessionContext {
        self.session_in(self.path_state(position), position, false)
    }

    /// The session at `position` where the paths hold `live` there, the
    /// dialect's own path taken where the run sets none and `dialect_path`
    /// holds, with the parts it holds that the run does not know. A schema
    /// the statement's own scope sets (a `CREATE SCHEMA`'s elements, a
    /// routine's path) is known there.
    fn session_in(
        &self,
        live: &PathContext,
        position: u32,
        dialect_path: bool,
    ) -> ir::SessionContext {
        let mut session =
            self.session_named_in(&live.session, &live.owners, position, dialect_path);
        let own_schema = self.schema_of_elements_at(position).is_some()
            || self.routine_search_path_at(position).is_some();
        session.unknown = self
            .unknown_in(&live.session, &live.owners, position)
            .into_iter()
            .filter(|part| match part {
                ir::SessionPart::Database => true,
                ir::SessionPart::Schema => !own_schema,
            })
            .collect();
        // A part the run does not know names nothing; no path places a
        // name in a schema it does not know.
        if session.unknown.contains(&ir::SessionPart::Database) {
            session.db = None;
        }
        if session.unknown.contains(&ir::SessionPart::Schema) {
            session.schema = None;
            session.search_path.clear();
        }
        session
    }

    /// The parts `session`, the session at `position`, names
    /// ([`Self::session_in`]).
    fn session_named_in(
        &self,
        session: &PathSession,
        owners: &im::OrdMap<u32, std::sync::Arc<PathSession>>,
        position: u32,
        dialect_path: bool,
    ) -> ir::SessionContext {
        // A routine's own namespace, in its body: each part its name
        // writes, else the session's where it is created.
        if let Some(own) = self.routine_namespace_at(position) {
            let created_session = owners
                .get(&own.created_at)
                .map_or(session, |created| &**created);
            let created =
                self.session_named_in(created_session, owners, own.created_at, dialect_path);
            let db = match &own.db {
                Some(db) => db.known().map(|d| d.raw.clone()),
                None => created.db,
            };
            return match &own.schema {
                Some(schema) => ir::SessionContext {
                    db,
                    schema: schema.known().map(|s| s.raw.clone()),
                    search_path: Vec::new(),
                    unknown: Vec::new(),
                },
                None => match own.schema_from {
                    OwnSchema::Created => ir::SessionContext { db, ..created },
                    OwnSchema::Running => ir::SessionContext {
                        db,
                        ..self.session_named_in(session, owners, own.created_at, dialect_path)
                    },
                },
            };
        }
        let db = session
            .db
            .as_ref()
            .and_then(PartSet::known)
            .map(|d| d.raw.clone());
        if let Some(schema) = self.schema_of_elements_at(position) {
            return ir::SessionContext {
                db,
                schema: Some(schema.raw.clone()),
                search_path: Vec::new(),
                unknown: Vec::new(),
            };
        }
        // A path naming the session's user places a bare name in a schema
        // the run does not know: as the run states it, none.
        let names_user = session.user_path.is_some_and(|user| user);
        if names_user && !dialect_path && self.routine_search_path_at(position).is_none() {
            return ir::SessionContext {
                db,
                schema: None,
                search_path: Vec::new(),
                unknown: Vec::new(),
            };
        }
        // A routine's own path, in its body.
        if let Some(listed) = self.routine_search_path_at(position) {
            return match listed {
                [schema] => ir::SessionContext {
                    db,
                    schema: Some(schema.raw.clone()),
                    search_path: Vec::new(),
                    unknown: Vec::new(),
                },
                [] | [_, _, ..] => ir::SessionContext {
                    db,
                    schema: None,
                    search_path: listed.iter().map(|s| s.raw.clone()).collect(),
                    unknown: Vec::new(),
                },
            };
        }
        let schema = session
            .schema
            .as_ref()
            .and_then(PartSet::known)
            .and_then(Option::as_ref)
            .map(|s| s.raw.clone());
        // Where no schema is set, the path a `SET search_path` lists, else
        // the dialect's own.
        let search_path = match (&schema, &session.search_path) {
            (Some(_), _) => Vec::new(),
            (None, Some(listed)) if !listed.is_empty() => {
                listed.iter().map(|s| s.raw.clone()).collect()
            }
            (None, Some(_) | None) if dialect_path => self
                .default_search_path
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            (None, Some(_) | None) => Vec::new(),
        };
        ir::SessionContext {
            db,
            schema,
            search_path,
            unknown: Vec::new(),
        }
    }

    /// The path the `SET search_path` clause of the innermost routine
    /// whose body holds `position` lists, where it writes one.
    fn routine_search_path_at(&self, position: u32) -> Option<&[facts::IdentName]> {
        self.routine_search_paths
            .iter()
            .rev()
            .find(|(range, _)| range.contains(&position))
            .map(|(_, listed)| listed.as_slice())
    }

    /// The namespace of the innermost routine whose body holds `position`,
    /// where the body runs in the routine's own.
    fn routine_namespace_at(&self, position: u32) -> Option<&RoutineNamespace> {
        self.routine_namespaces
            .iter()
            .rev()
            .find(|(range, _)| range.contains(&position))
            .map(|(_, own)| own)
    }

    /// The schema whose `CREATE SCHEMA` holds `position` among its
    /// schema elements.
    fn schema_of_elements_at(&self, position: u32) -> Option<&facts::IdentName> {
        self.schema_element_scopes
            .iter()
            .find(|(covered, _)| covered.contains(&position))
            .map(|(_, schema)| schema)
    }

    /// The database and schema a bare name resolves under at `position`.
    pub(crate) fn namespace_at(
        &self,
        position: u32,
    ) -> (Option<&facts::IdentName>, Option<&facts::IdentName>) {
        let live = self.path_state(position);
        self.namespace_in(&live.session, &live.owners, position)
    }

    /// The database and schema a bare name resolves under at `position`,
    /// where the session there is `session` ([`Self::unknown_in`]).
    fn namespace_in<'s>(
        &'s self,
        session: &'s PathSession,
        owners: &'s im::OrdMap<u32, std::sync::Arc<PathSession>>,
        position: u32,
    ) -> (Option<&'s facts::IdentName>, Option<&'s facts::IdentName>) {
        // A routine's own namespace, in its body: each part its name
        // writes, else the session's where it is created.
        if let Some(own) = self.routine_namespace_at(position) {
            let created = owners
                .get(&own.created_at)
                .map_or(session, |created| &**created);
            let (db, schema) = self.namespace_in(created, owners, own.created_at);
            let schema = match own.schema_from {
                OwnSchema::Created => schema,
                OwnSchema::Running => self.namespace_in(session, owners, own.created_at).1,
            };
            return (
                own.db.as_ref().map_or(db, PartSet::known),
                own.schema.as_ref().map_or(schema, PartSet::known),
            );
        }
        let schema = match (
            self.schema_of_elements_at(position),
            self.routine_search_path_at(position),
        ) {
            (Some(schema), _) | (None, Some([schema])) => Some(schema),
            (None, Some([] | [_, _, ..])) => None,
            (None, None) => session
                .schema
                .as_ref()
                .and_then(PartSet::known)
                .and_then(Option::as_ref),
        };
        // A part the run does not know at `position` names nothing.
        let unknown = self.unknown_in(session, owners, position);
        let db = session
            .db
            .as_ref()
            .and_then(PartSet::known)
            .filter(|_| !unknown.contains(&ir::SessionPart::Database));
        let schema = schema.filter(|_| {
            !unknown.contains(&ir::SessionPart::Schema)
                || self.schema_of_elements_at(position).is_some()
                || self.routine_search_path_at(position).is_some()
        });
        (db, schema)
    }

    /// `name` with the database and schema it leaves out given by the
    /// session at `position`, where the paths hold `live` there.
    fn qualified_in(
        &self,
        live: &PathContext,
        name: &facts::reasoning::TableIdentity,
        position: u32,
    ) -> facts::reasoning::TableIdentity {
        let (database, schema) = self.namespace_in(&live.session, &live.owners, position);
        facts::reasoning::TableIdentity {
            database: name.database.clone().or_else(|| {
                database.map(|database| {
                    IdentKey::new_as(&database.raw, crate::dialect::NameKind::Relation)
                })
            }),
            schema: name.schema.clone().or_else(|| {
                schema
                    .map(|schema| IdentKey::new_as(&schema.raw, crate::dialect::NameKind::Relation))
            }),
            name: name.name.clone(),
        }
    }

    /// Where the `MODE` of the network rule `plan`, the statement at
    /// `statement`, acts on is known from: the statement, where it gives
    /// one; else the statement before it on every path to it that made
    /// the rule or gave it a `MODE`, naming it alike once the session fills
    /// the parts each leaves out. A statement on a path to it that may name
    /// the rule and may not leaves the mode unknown, as paths that leave it
    /// unlike do.
    pub(crate) fn network_rule_mode(
        &self,
        plan: &ir::NetworkRulePlan,
        statement: lexer::token::Span,
    ) -> ir::NetworkRuleModeKnown {
        use ir::NetworkRuleModeKnown as Known;
        if let Some(given) = plan.mode_given() {
            return Known::Given(given);
        }
        let Some(name) = plan.target.as_ref().and_then(network_rule_identity) else {
            return Known::Unknown;
        };
        let live = self.path_state(statement.start);
        let target = self.qualified_in(live, &name, statement.start);
        let id = self
            .paths
            .as_deref()
            .and_then(|paths| paths.keys.rules.id(&rule_key(&target)));
        match id.and_then(|id| live.network_rules.get(&RuleId(id))) {
            Some(NetworkRuleLeft::Mode(mode)) => Known::Earlier(mode.clone()),
            Some(
                NetworkRuleLeft::IfAbsent(_)
                | NetworkRuleLeft::Dropped
                | NetworkRuleLeft::Unsettled,
            )
            | None => Known::Unknown,
        }
    }

    /// The principal of `namespace` the name written at `name` of `sql`
    /// stands for at `at`: the one the statements before `at` leave it, on
    /// every path to it; where none of them names it, the one the dialect
    /// in force has built in, else the one the run's scripts create
    /// ([`Self::knowing_principals`]). None where they drop it, make it
    /// only where it does not stand, or leave it unlike on two paths, and
    /// where neither the dialect nor the run knows it.
    pub(crate) fn created_principal_at(
        &self,
        sql: &str,
        name: lexer::token::Span,
        at: u32,
        namespace: ir::privilege_plan::PrincipalNamespace,
    ) -> Option<ir::privilege_plan::CreatedPrincipal> {
        use dialect::BuiltinPrincipalKind as Builtin;
        use ir::privilege_plan::CreatedPrincipal as Created;
        let key = principal_key(sql, name)?;
        let live = self.path_state(at);
        let id = self.static_keys.principals.id(&(namespace, key.clone()));
        if let Some(left) = id.and_then(|id| live.principals.get(&PrincipalId(id))) {
            return *left;
        }
        let builtin = ir::normalize::dialect_in_force()
            .builtin_principals()
            .iter()
            .find_map(|principal| {
                let created = match principal.kind {
                    Builtin::User => Created::User,
                    Builtin::DatabaseRole => Created::Role,
                    Builtin::ServerRole => Created::ServerRole,
                };
                (created.namespace() == namespace
                    && IdentKey::new_as(principal.name, dialect::NameKind::Principal) == key)
                    .then_some(created)
            });
        // In a routine's body read where it is defined too, what the run's
        // other scripts left stands: no statement seen drops it.
        builtin.or_else(|| self.run_principals.principal(namespace, &key))
    }

    /// The fold, `run` the principals the run's scripts create, which a
    /// name no statement of this script makes or drops before it stands
    /// for (`Self::created_principal_at`).
    pub fn knowing_principals(mut self, run: &RunPrincipals) -> Self {
        self.run_principals = run.clone();
        self
    }

    /// The `ScriptContext` to overlay onto the statement at `span`: its
    /// folded session context. Default (no overlay) when no session
    /// state is in effect — the common no-`USE ROLE` case.
    pub(crate) fn context_for(&self, span: lexer::token::Span) -> facts::ScriptContext {
        let active_role = self.role_at(span.start).cloned();
        facts::ScriptContext {
            session: active_role.map(|r| facts::SessionContextFacts {
                active_role: Some(r),
            }),
            enclosing: self.bodies_holding(span),
            target_properties: self.target_properties_at(span),
            routine_calls: self
                .statement_at
                .get(&(span.start, span.end))
                .map(|at| {
                    let mut calls = self.calls_at(*at);
                    calls.extend(self.bound_function_call(*at, span.start));
                    calls
                })
                .unwrap_or_default(),
            ..facts::ScriptContext::default()
        }
    }

    /// The table `table`, written in a statement at `position` where the
    /// paths hold `live`, names: each part it leaves out is the session's
    /// there.
    fn table_key_in(&self, live: &PathContext, table: &ir::TableTarget, position: u32) -> TableKey {
        let session = self.session_in(live, position, true);
        let part = |written: &Option<String>, session: Option<String>| {
            written
                .clone()
                .or(session)
                .map(|part| IdentKey::new_as(&part, crate::dialect::NameKind::Relation))
        };
        TableKey {
            db: part(&table.db, session.db),
            schema: part(&table.schema, session.schema),
            name: IdentKey::new_as(&table.name, crate::dialect::NameKind::Relation),
        }
    }

    /// The properties the statements before the statement at `span` set on
    /// the table it maintains, on every path to it, the last value of each
    /// key ([`facts::ScriptContext::target_properties`]).
    fn target_properties_at(&self, span: lexer::token::Span) -> Vec<facts::SettingFacts> {
        let Some(target) = self.maintained.get(&(span.start, span.end)) else {
            return Vec::new();
        };
        let live = self.path_state(span.start);
        let key = self.table_key_in(live, target, span.start);
        self.paths
            .as_deref()
            .and_then(|paths| paths.keys.tables.id(&key))
            .and_then(|id| live.properties.get(&TableId(id)))
            .map(|properties| properties.to_vec())
            .unwrap_or_default()
    }
}

/// A statement of a script at any depth ([`ScriptContextFold`]): the
/// statement that holds it, the body it holds statements in, and the keys
/// of the parameters of the procedure or function it creates.
#[derive(Debug, Clone)]
pub(crate) struct FoldStatement {
    parent: Option<usize>,
    /// The body of its holder that holds it may not run it
    /// ([`held_may_skip`]).
    may_skip: bool,
    body: Option<facts::EnclosingKind>,
    parameters: Vec<IdentKey>,
    /// Where the variables it names live.
    scope: VariableScope,
}

impl ScriptContextFold {
    /// Whether the statement at step `at` of a routine's body is under a
    /// block of the body that may not run it: a branch, a loop, a handler,
    /// a `CATCH` block between it and the body ([`held_may_skip`]).
    pub(super) fn under_branch(&self, at: usize) -> bool {
        let mut at = at;
        loop {
            let Some(statement) = self.statements.get(at) else {
                return false;
            };
            if statement.may_skip {
                return true;
            }
            let Some(holder) = statement.parent else {
                return false;
            };
            // The routine's own statement: its body runs whole.
            let step = self.steps.get(holder);
            let anonymous =
                step.is_some_and(|step| step.opens == Some(driver::ContextKind::Anonymous));
            if !anonymous && step.is_some_and(|step| step.routine.is_some()) {
                return false;
            }
            at = holder;
        }
    }
}

/// Whether `stmt`, a statement of a body `holder` holds, may not run where
/// `holder` runs: a branch or an `ELSE`, a loop's body, a handler's, a
/// `CATCH` block's. A block's own statements, a `TRY` block's, a `DO`
/// block's and the statements a statement runs as part of itself run.
pub(super) fn held_may_skip(holder: &ast::AstStmt, stmt: &ast::AstStmt) -> bool {
    holder
        .bodies()
        .iter()
        .find(|body| body.stmts.iter().any(|held| std::ptr::eq(held, stmt)))
        .is_some_and(|body| body_may_skip(body.role))
}

/// Whether a body of the role `role` may not run where its holder runs
/// ([`held_may_skip`]).
pub(super) fn body_may_skip(role: ast::BodyRole) -> bool {
    match role {
        ast::BodyRole::Branch
        | ast::BodyRole::Else
        | ast::BodyRole::Loop
        | ast::BodyRole::Catch
        | ast::BodyRole::ExceptionHandler
        | ast::BodyRole::HandlerAction => true,
        ast::BodyRole::Declarations
        | ast::BodyRole::Block
        | ast::BodyRole::Pipe
        | ast::BodyRole::LoopQuery
        | ast::BodyRole::Routine
        | ast::BodyRole::InsertExec
        | ast::BodyRole::Query => false,
    }
}

/// A script a fold keeps with its text ([`ScriptContextFold::starting_under`]).
pub(crate) struct FoldSource {
    script: ast::AstScript,
    sql: String,
}

impl std::fmt::Debug for FoldSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FoldSource").finish_non_exhaustive()
    }
}

impl ScriptContextFold {
    /// Whose text budget the statement at `span` of the fold's script
    /// spends ([`BudgetScope`]).
    pub(crate) fn budget_scope(&self, span: lexer::token::Span) -> BudgetScope {
        budget_scope_in(&self.routine_spans, span)
    }

    /// The session variables the routines the statement at `span` of the
    /// fold's script calls may set, each by its key: what their bodies set,
    /// with the routines they call and the SQL text they run, a routine
    /// SQL text the script runs defines among them, and those of the names
    /// SQL text the statement runs calls. A routine nothing the run reads
    /// defines, and one a name not known calls, set none. `None` where the
    /// statement is none of the script's.
    pub fn session_variables_called(&self, span: lexer::token::Span) -> Option<Vec<IdentKey>> {
        let at = *self.statement_at.get(&(span.start, span.end))?;
        let step = self.steps.get(at)?;
        // Each routine's run, under its rights in force at the statement.
        let live = self.path_state(span.start);
        // Those of the SQL text it runs, as the walk resolved its calls.
        let text: Vec<RoutinePlace> = match &step.calls {
            CallReach::Routines => Vec::new(),
            CallReach::Text => self
                .paths
                .as_deref()
                .map(|paths| {
                    paths
                        .text_calls
                        .iter()
                        .filter(|((holder, _), _)| *holder == at)
                        .flat_map(|(_, calls)| calls.values().flatten())
                        .flat_map(|resolution| resolution.routines.iter().copied())
                        .collect()
                })
                .unwrap_or_default(),
        };
        let touched: Vec<std::borrow::Cow<'_, RoutineTouches>> = self
            .routines_called(at)
            .into_iter()
            .chain(text)
            .filter_map(|routine| self.touches.run_of(Some(live), routine))
            .collect();
        let mut set: Vec<IdentKey> = touched
            .iter()
            .flat_map(|touches| touches.session.iter())
            .filter_map(|id| self.static_keys.variables.key(id.0))
            .map(|(_, key)| key.clone())
            .collect();
        set.sort();
        set.dedup();
        Some(set)
    }

    /// The session variables each routine the script creates may set, by
    /// the span of the statement that creates it, keyed
    /// ([`ir::dynamic_sql::variable_key`]): those its body assigns, those
    /// the SQL text it runs assigns, as this fold read it, and those of the
    /// routines it calls.
    pub fn routine_session_writes(&self) -> Vec<(lexer::token::Span, Vec<IdentKey>)> {
        self.routine_spans
            .iter()
            .enumerate()
            .filter_map(|(routine, span)| {
                Some((
                    span,
                    self.touches.run_of(None, RoutinePlace::Script(routine))?,
                ))
            })
            .map(|(span, touches)| {
                let keys = touches
                    .session
                    .iter()
                    .filter_map(|id| self.static_keys.variables.key(id.0))
                    .map(|(_, key)| key.clone())
                    .collect();
                (*span, keys)
            })
            .collect()
    }

    /// What the routine the statement at `span` of the fold's script
    /// creates may change where it runs ([`RoutineTouches`]); `None` where
    /// the statement creates none.
    fn routine_touches(&self, span: lexer::token::Span) -> Option<(usize, RoutineTouches)> {
        let at = self
            .routine_spans
            .iter()
            .position(|created| *created == span)?;
        Some((at, self.touches.of(RoutinePlace::Script(at))?.clone()))
    }
}
