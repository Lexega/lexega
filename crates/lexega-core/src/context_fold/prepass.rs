// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a script's statements say each on its own, read before any path is
//! walked, and the answers that read only that: the declarations and
//! routines around a statement, the synonyms, and the literals a variable
//! holds where a secret's value goes.

use crate::context_fold::keys::{StaticKeys, VarId};
use crate::context_fold::namespace::RoutineNamespace;
use crate::context_fold::objects::{DeclaredTable, PreparedStatement};
use crate::context_fold::read::budget_scope_in;
use crate::context_fold::steps::{StatementStep, TextReadings};
use crate::context_fold::text_effects::TextStart;
use crate::context_fold::text_flows::{BoundArguments, BoundRun, ScriptRun};
use crate::context_fold::touches::{RoutineTouches, ScriptTouches};
use crate::context_fold::variables::{DeclaredScopes, FlowVariable, VariableNames, VariableScope};
use crate::context_fold::{namespace, FoldStatement, RoutinePlace};
use crate::dynamic_bodies::BudgetScope;
use crate::secrets::{literals_written, CommandPasswords};
use crate::span_order::{InRanges, SpanOrder};
use crate::{ast, dialect, facts, ir, lexer, IdentKey};
use lexega_syntax::secrets::{Naming, SecretPlace};

/// A value an assignment gives a variable ([`ScriptPrepass::values`]).
#[derive(Debug, Clone)]
pub(crate) struct VariableValue {
    /// Where the statement that gives it starts.
    pub(crate) at: u32,
    /// The string literals it is made of, each as written.
    pub(crate) literals: Vec<lexer::token::Span>,
    pub(crate) variables: Vec<FlowVariable>,
}

/// What a script's statements say each on its own, read before any path is
/// walked: what each does to the state its paths carry, the texts they run,
/// the names and routines they declare, and what masking reads of them.
#[derive(Debug, Clone, Default)]
pub struct ScriptPrepass {
    /// What each statement, by its place in the flatten order, does to the
    /// state its paths carry.
    pub steps: std::sync::Arc<Vec<StatementStep>>,
    /// The statements of each literal a statement runs, and of each text
    /// built of pieces a statement may run as a call binds it, whose
    /// statements a reading along the paths reads.
    pub text_steps: std::sync::Arc<TextReadings>,
    /// What each routine the script creates may change where it runs.
    pub touches: std::sync::Arc<ScriptTouches>,
    /// The variables and principal names the statements name, each once.
    pub static_keys: std::sync::Arc<StaticKeys>,
    /// The dialect the script was read in.
    pub dialect: Option<dialect::DialectRef>,
    /// Where the script is SQL text another runs, the bodies that hold the
    /// statement running it, outermost first.
    pub(crate) within: Vec<facts::EnclosingKind>,
    /// The bodies of routines a `SET search_path` clause of their own runs
    /// under that path, each by the range of the script it covers and the
    /// schemas it lists.
    pub(crate) routine_search_paths: InRanges<Vec<facts::IdentName>>,
    /// The bodies of routines that run in the routine's own namespace, each
    /// by the range of the script it covers and the parts its name gives.
    pub(crate) routine_namespaces: InRanges<(RoutineNamespace, namespace::OwnNamespaceBy)>,
    /// Where the dialect looks for a query's names in the schema of the
    /// routine whose body holds it, the statements of bodies that name theirs
    /// in the caller's: each by the range of the script it covers, in order.
    pub(crate) named_in_callers_schema: Vec<std::ops::Range<u32>>,
    /// The schema elements of each T-SQL `CREATE SCHEMA`, by the range of
    /// the script they cover: a name written without a schema there is one
    /// of the new schema, whatever the session's is.
    pub(crate) schema_element_scopes: InRanges<facts::IdentName>,
    /// The schemas the dialect looks for a name written without one in,
    /// where the script sets none; empty where the connection decides.
    pub(crate) default_search_path: &'static [&'static str],
    /// The synonyms the script creates, each where it is in force.
    pub(crate) synonyms: ir::dynamic_sql::ScriptSynonyms,
    /// The variables and routine parameters the script declares, each
    /// with the stretch of the script whose statements read it.
    pub declared: std::sync::Arc<DeclaredScopes>,
    /// The functions the script's top-level statements define, in order:
    /// where the statement starts, the name as written, what a call returns.
    pub(crate) declared_functions: Vec<(u32, String, ast::AstFunctionReturns)>,
    /// The runs the statements make but for those of `bound_runs`.
    pub runs_read: Vec<ScriptRun>,
    /// Each run of an argument only routines the script defines run.
    pub bound_runs: Vec<BoundRun>,
    /// The span of each routine the script creates, by its place.
    pub routine_spans: Vec<lexer::token::Span>,
    /// `routine_spans`, looked up by position.
    pub routine_order: SpanOrder,
    /// Every statement at every depth, in the order
    /// [`flatten_stmts_for_rules`](crate::flatten_stmts_for_rules) gives them.
    pub statements: Vec<FoldStatement>,
    /// The index in `statements` of the statement written at each span.
    pub statement_at: std::collections::BTreeMap<(u32, u32), usize>,
    /// `statement_at`, looked up by position.
    pub(crate) span_order: SpanOrder,
    /// Where each batch after the first starts.
    pub(crate) batch_starts: Vec<u32>,
    /// Each string literal assigned to each variable, with where its
    /// statement starts.
    pub(crate) held_literals:
        std::collections::BTreeMap<FlowVariable, Vec<(u32, ir::dynamic_sql::ExecutedLiteral)>>,
    /// What each value assigned to each variable is made of; none of a
    /// variable whose text the script runs, whole, as SQL: that is read for the
    /// secrets it writes.
    pub(crate) values: std::collections::BTreeMap<FlowVariable, Vec<VariableValue>>,
    /// Each variable a value given to a variable named for a secret is made
    /// of, with where the statement that gives it starts and how that name
    /// names one.
    pub(crate) given_to_secrets: Vec<(u32, FlowVariable, Naming)>,
    /// Where each argument a call of the script binds to a routine's
    /// parameter is written.
    pub(crate) parameter_arguments: BoundArguments,
    /// The passwords each argument a call runs as an operating-system command
    /// writes.
    pub command_passwords: CommandPasswords,
    /// The parameters of the script's routines that are run, whole, as
    /// operating-system commands.
    pub(crate) command_parameters: Vec<FlowVariable>,
    /// Which of the dialect's variables every statement reads.
    pub session_variables: ir::dynamic_sql::SessionVariables,
    /// The statements the script prepares, with the values each execution
    /// of them binds.
    pub(crate) prepared: Vec<PreparedStatement>,
    /// Each value a `SELECT` reads into a variable whose text a statement
    /// runs: the span of the `SELECT` and the value's place in its select
    /// list.
    pub run_reads: Vec<(lexer::token::Span, usize)>,
    /// Each table variable the script declares.
    pub(crate) declared_tables: Vec<DeclaredTable>,
    /// The table each statement that maintains one acts on, by the
    /// statement's span.
    pub maintained: std::collections::BTreeMap<(u32, u32), ir::TableTarget>,
    /// The statements, by span, that run SQL text in the caller's session,
    /// with the session the text starts in.
    pub text_starts: std::collections::BTreeMap<(u32, u32), TextStart>,
}

/// What one statement reads of the variables, as
/// [`ScriptPrepass::values_at`] gives it, each variable looked up by its name
/// where it is asked for.
pub struct ValuesAt {
    position: u32,
    /// The statement's own scope.
    own: VariableScope,
    session_variables: ir::dynamic_sql::SessionVariables,
    declared: std::sync::Arc<DeclaredScopes>,
    keys: std::sync::Arc<StaticKeys>,
    /// The one text a variable holds.
    text: Box<dyn Fn(VarId) -> Option<String>>,
    /// The strings bound to markers no variable takes the name of.
    marked: std::collections::BTreeMap<ir::statement_values::ReadVariable, String>,
    bound: std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue>,
}

impl std::fmt::Debug for ValuesAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValuesAt")
            .field("position", &self.position)
            .field("own", &self.own)
            .field("bound", &self.bound)
            .finish_non_exhaustive()
    }
}

impl ir::statement_values::ValuesHeld for ValuesAt {
    fn text(&self, variable: &ir::statement_values::ReadVariable) -> Option<String> {
        let (session, key) = variable;
        let scope = match session {
            true => VariableScope::Session,
            false => self
                .session_variables
                .scope(key.as_str(), false, self.own, || {
                    self.declared.scope_at(key, self.position)
                }),
        };
        // A session variable is read by its own form alone.
        let held = match *session == (scope == VariableScope::Session) {
            true => self
                .keys
                .variables
                .id(&(scope, key.clone()))
                .and_then(|id| (self.text)(VarId(id))),
            false => None,
        };
        held.or_else(|| self.marked.get(variable).cloned())
    }

    fn bound(&self, marker: &IdentKey) -> Option<ir::statement_values::BoundValue> {
        self.bound.get(marker).cloned()
    }
}

impl ScriptPrepass {
    /// Each call of a routine the script creates, `called` giving the
    /// routines the calls of the statement at each step run: the span of
    /// the statement making the call, and of the statement creating the
    /// routine.
    pub fn calls_into(
        &self,
        called: impl Fn(usize) -> Vec<RoutinePlace>,
    ) -> Vec<(lexer::token::Span, lexer::token::Span)> {
        let mut out = Vec::new();
        for (&(start, end), &at) in &self.statement_at {
            let routines: std::collections::BTreeSet<usize> = called(at)
                .into_iter()
                .filter_map(RoutinePlace::script)
                .collect();
            out.extend(
                routines
                    .into_iter()
                    .filter_map(|routine| self.routine_spans.get(routine))
                    .map(|created| (lexer::token::Span { start, end }, *created)),
            );
        }
        out
    }

    /// What the statement starting at `position` reads of the variables,
    /// `text` giving the one text a variable set before it holds there
    /// (`None` where it holds none known), `set` whether one is set: the
    /// text of each variable it reads by its name, its scope's or a block's
    /// around it, and of each session variable, that holds one; and the
    /// values of `bound`, those the caller binds to markers, it reads.
    pub fn values_at(
        &self,
        position: u32,
        text: impl Fn(VarId) -> Option<String>,
        set: impl Fn(VarId) -> bool,
        bound: &std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue>,
    ) -> (
        std::collections::BTreeMap<ir::statement_values::ReadVariable, String>,
        std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue>,
    ) {
        let local = self.scope_at(position);
        let scope_of = |key: &IdentKey| self.scope_read_at(key, position, local);
        let variables = &self.static_keys.variables;
        let mut values: std::collections::BTreeMap<_, _> = self
            .scopes_around(position)
            .into_iter()
            .flat_map(|scope| variables.in_scope(scope).map(move |held| (scope, held)))
            .filter_map(|(scope, (id, key))| {
                let session = scope == VariableScope::Session;
                if !session && scope != scope_of(key) {
                    return None;
                }
                Some(((session, key.clone()), text(id)?))
            })
            .collect();
        let is_set = |key: &IdentKey| {
            variables
                .id(&(scope_of(key), key.clone()))
                .is_some_and(|id| set(VarId(id)))
        };
        let read = self.markers_at(bound, position, is_set, &mut values);
        (values, read)
    }

    /// The scopes whose variables the statement starting at `position` may
    /// read: the session's, its batch's, and each routine's and block's
    /// around it.
    fn scopes_around(&self, position: u32) -> std::collections::BTreeSet<VariableScope> {
        let routines = self.routine_order.around(position);
        [
            VariableScope::Session,
            VariableScope::Batch(self.batch_at(position)),
        ]
        .into_iter()
        .chain(routines.map(|(routine, _)| VariableScope::Routine(routine.start)))
        .chain(self.declared.blocks_around(position))
        .collect()
    }

    /// Where the variable the statement starting at `position`, whose own
    /// scope is `own`, reads by the name `key` lives.
    fn scope_read_at(&self, key: &IdentKey, position: u32, own: VariableScope) -> VariableScope {
        self.session_variables.scope(key.as_str(), false, own, || {
            self.declared.scope_at(key, position)
        })
    }

    /// The variable the statement starting at `position` reads by `name`;
    /// `None` where no statement names it.
    pub fn variable_read_at(
        &self,
        (session, key): &ir::statement_values::ReadVariable,
        position: u32,
    ) -> Option<VarId> {
        let scope = match session {
            true => VariableScope::Session,
            false => self.scope_read_at(key, position, self.scope_at(position)),
        };
        let id = self.static_keys.variables.id(&(scope, key.clone()))?;
        Some(VarId(id))
    }

    /// [`Self::values_at`], each text looked up where it is asked for: `text`
    /// and `set` answer for as long as the values live.
    pub fn values_asked_at(
        &self,
        position: u32,
        text: impl Fn(VarId) -> Option<String> + 'static,
        set: impl Fn(VarId) -> bool,
        bound: &std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue>,
    ) -> ValuesAt {
        let own = self.scope_at(position);
        let is_set = |key: &IdentKey| {
            let scope = self.scope_read_at(key, position, own);
            self.static_keys
                .variables
                .id(&(scope, key.clone()))
                .is_some_and(|id| set(VarId(id)))
        };
        let mut marked = std::collections::BTreeMap::new();
        let bound = self.markers_at(bound, position, is_set, &mut marked);
        ValuesAt {
            position,
            own,
            session_variables: self.session_variables,
            declared: std::sync::Arc::clone(&self.declared),
            keys: std::sync::Arc::clone(&self.static_keys),
            text: Box::new(text),
            marked,
            bound,
        }
    }

    /// The values of `bound`, those the caller binds to markers, that the
    /// statement starting at `position` reads: each a marker no variable of
    /// its scope is declared under there, or `set` says the paths set. A
    /// string bound so is also the text its name holds, in `values`.
    fn markers_at(
        &self,
        bound: &std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue>,
        position: u32,
        set: impl Fn(&IdentKey) -> bool,
        values: &mut std::collections::BTreeMap<ir::statement_values::ReadVariable, String>,
    ) -> std::collections::BTreeMap<IdentKey, ir::statement_values::BoundValue> {
        let mut read = std::collections::BTreeMap::new();
        for (key, value) in bound {
            if self.declared.declares(key, position) || set(key) {
                continue;
            }
            if let ir::statement_values::BoundValue::Text(text) = value {
                values
                    .entry((false, key.clone()))
                    .or_insert_with(|| text.clone());
            }
            read.insert(key.clone(), value.clone());
        }
        read
    }

    /// The session the SQL text the statement at `owner` runs starts in,
    /// `session` the one in force there: that session, in the database a
    /// system procedure's name names where it does, where the text runs in
    /// the caller's session; `None` where it runs elsewhere or the statement
    /// runs none.
    pub fn text_session(
        &self,
        owner: lexer::token::Span,
        session: ir::SessionContext,
    ) -> Option<ir::SessionContext> {
        let start = self.text_starts.get(&(owner.start, owner.end))?;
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

    /// The innermost statement holding `span`, with its span and its index
    /// among the statements.
    pub fn statement_holding(&self, span: lexer::token::Span) -> Option<((u32, u32), usize)> {
        let (holder, index) = self.span_order.holding(span).next()?;
        Some(((holder.start, holder.end), index))
    }

    /// The step of the `PREPARE` whose statement `stmt`, an `EXECUTE` of
    /// `sql`, runs: the last of its name written before it. `None` for any
    /// other statement, and where the script prepares none of the name.
    pub fn prepared_for(&self, stmt: &ast::AstStmt, sql: &str) -> Option<usize> {
        let ast::AstStmt::PgExecute(execute) = stmt else {
            return None;
        };
        let name = crate::context_fold::variables::variable_key(&execute.name, sql)?;
        let prepared = self
            .prepared
            .iter()
            .rev()
            .find(|prepared| prepared.name == name && prepared.statement.end <= execute.span.start)?
            .statement;
        self.statement_at
            .get(&(prepared.start, prepared.end))
            .copied()
    }

    /// The bodies that hold the statement at `span`, outermost first:
    /// those around the text, then the text's own.
    pub fn bodies_holding(&self, span: lexer::token::Span) -> Vec<facts::EnclosingKind> {
        let mut own: Vec<facts::EnclosingKind> = self
            .holders(span)
            .filter_map(|holder| holder.body.clone())
            .collect();
        own.reverse();
        let mut out = self.within.clone();
        out.append(&mut own);
        out
    }

    /// The bodies that hold what the body of the statement at `span` runs,
    /// outermost first: those that hold the statement, then its own.
    pub fn bodies_of(&self, span: lexer::token::Span) -> Vec<facts::EnclosingKind> {
        let own = self
            .statement_at
            .get(&(span.start, span.end))
            .and_then(|&at| self.statements.get(at))
            .and_then(|statement| statement.body.clone());
        let mut out = self.bodies_holding(span);
        out.extend(own);
        out
    }

    /// The prepass of SQL text run by a statement the bodies `within` hold,
    /// outermost first.
    pub fn run_within(&self, within: Vec<facts::EnclosingKind>) -> Self {
        Self {
            within,
            ..self.clone()
        }
    }
    /// Whose text budget the statement at `span` of the fold's script
    /// spends ([`BudgetScope`]).
    pub(crate) fn budget_scope(&self, span: lexer::token::Span) -> BudgetScope {
        budget_scope_in(&self.routine_order, span)
    }
    /// The span of the statement creating the procedure or function whose
    /// body the statement at `span` stands in, which its callers run
    /// ([`Self::in_called_body`]).
    pub(crate) fn called_body_of(&self, span: lexer::token::Span) -> Option<lexer::token::Span> {
        if !self.in_called_body(span) {
            return None;
        }
        let (routine, _) = self.routine_order.holding(span).next()?;
        Some(routine)
    }
    /// The variables and routine parameters declared around the
    /// statement that starts at `position`.
    pub fn declared_at(&self, position: u32) -> ir::lower::DeclaredNames {
        self.declared
            .names_at(position, self.scope_at(position), self.session_variables)
    }
    /// The functions the script's top-level statements define, in order.
    pub fn declared_functions(&self) -> &[(u32, String, ast::AstFunctionReturns)] {
        &self.declared_functions
    }
    /// The columns, in order, of each table variable declared before `at`
    /// in the batch holding it, by its name; the last declaration of a name
    /// stands.
    pub fn declared_tables_at(&self, at: u32) -> Vec<(IdentKey, Vec<String>)> {
        let batch = self.batch_at(at);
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
    /// The values each execution of the statement the script prepares from
    /// the text at `text` binds ([`bound_values`](crate::dynamic_bodies::bound_values)).
    pub fn executions_of(
        &self,
        text: lexer::token::Span,
    ) -> Vec<Vec<(Option<IdentKey>, lexer::token::Span)>> {
        self.prepared
            .iter()
            .filter(|prepared| prepared.text == text)
            .flat_map(|prepared| prepared.executions.iter().cloned())
            .collect()
    }
    /// The statements that hold the statement at `span`, innermost first.
    pub(crate) fn holders(&self, span: lexer::token::Span) -> impl Iterator<Item = &FoldStatement> {
        let first = self
            .statement_at
            .get(&(span.start, span.end))
            .and_then(|&at| self.statements.get(at))
            .and_then(|statement| statement.parent);
        std::iter::successors(first.and_then(|at| self.statements.get(at)), |holder| {
            holder.parent.and_then(|at| self.statements.get(at))
        })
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
    /// [`Self::literals_held_at`], following an argument that names a
    /// variable to what it holds where `follow`.
    pub(crate) fn literals_held(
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
        self.made_of(start, variable)
            .into_iter()
            .flat_map(|(before, variable)| {
                self.literals_given(sql, dialect, &variable, before, follow)
            })
            .collect()
    }
    /// The variables the value `variable` holds before the statement at
    /// `before` is made of, itself first, each with the place it holds that
    /// value before: those its assignments write, and those they do in turn, at
    /// most [`Self::MADE_OF`] of them.
    fn made_of(&self, before: u32, variable: FlowVariable) -> Vec<(u32, FlowVariable)> {
        let mut out = vec![(before, variable)];
        let mut next = 0;
        while let Some((before, variable)) = out.get(next).cloned() {
            next += 1;
            for value in self.values.get(&variable).into_iter().flatten() {
                if value.at >= before {
                    continue;
                }
                for from in &value.variables {
                    // A statement that declares both gives one the other's.
                    let at = value.at + 1;
                    let known = out.iter().any(|(met, known)| known == from && *met >= at);
                    if !known && out.len() < Self::MADE_OF {
                        out.push((at, from.clone()));
                    }
                }
            }
        }
        out
    }
    /// The most variables one value is followed through ([`Self::made_of`]).
    const MADE_OF: usize = 32;
    /// The literals the statements before the one at `before` give `variable`,
    /// and a call its parameter; `follow` as [`Self::literals_held`] does.
    fn literals_given(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        variable: &FlowVariable,
        before: u32,
        follow: bool,
    ) -> Vec<lexer::token::Span> {
        let content = |span: lexer::token::Span| {
            lexega_syntax::secrets::string_literal_content(span, sql, dialect)
        };
        let mut out: Vec<lexer::token::Span> = self
            .held_literals
            .get(variable)
            .into_iter()
            .flatten()
            .filter(|(at, _)| *at < before)
            .flat_map(|(_, literal)| match literal {
                ir::dynamic_sql::ExecutedLiteral::Whole(span) => vec![content(*span)],
                ir::dynamic_sql::ExecutedLiteral::Run(parts) => parts
                    .iter()
                    .map(|part| part.within.unwrap_or_else(|| content(part.literal)))
                    .collect(),
            })
            .collect();
        out.extend(
            self.values
                .get(variable)
                .into_iter()
                .flatten()
                .filter(|value| value.at < before)
                .flat_map(|value| &value.literals)
                .map(|literal| content(*literal)),
        );
        for argument in self
            .parameter_arguments
            .parameters
            .get(variable)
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
    /// What the variable written at `reference` of `sql`, the script read
    /// under `dialect`, holds there: the text of each string literal
    /// assigned to it before the statement that writes it, and, for a
    /// routine's parameter, each literal of the argument a call of the
    /// script binds to it ([`literals_written`]), or what the variable that
    /// argument names holds; for a placeholder of a statement the script
    /// prepares, each value an execution of it binds, read as an argument
    /// is. None for a reference in no statement of the script.
    pub fn literals_held_at(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        reference: lexer::token::Span,
    ) -> Vec<lexer::token::Span> {
        self.literals_held(sql, dialect, reference, true)
    }
    /// The parameter of a procedure or function the script creates that
    /// `variable` is, where it is one: the span of the statement creating the
    /// routine, and the parameter's key.
    fn parameter(&self, (scope, key): FlowVariable) -> Option<(lexer::token::Span, IdentKey)> {
        let routine = match scope {
            VariableScope::Routine(start) => *self.routine_spans.get(self.routine_from(start)?)?,
            VariableScope::Session | VariableScope::Batch(_) | VariableScope::Block(_) => {
                return None
            }
        };
        let created = self
            .statement_at
            .get(&(routine.start, routine.end))
            .and_then(|&at| self.statements.get(at))?;
        created.parameters.contains(&key).then_some((routine, key))
    }
    /// The parameters of the innermost procedure or function whose body
    /// holds the statement at `span`; none in a trigger's.
    pub fn parameters_at(&self, span: lexer::token::Span) -> &[IdentKey] {
        self.routine_holding(span)
            .and_then(|place| self.statements.get(place))
            .map_or(&[], |routine| routine.parameters.as_slice())
    }
    /// The place, in the order [`flatten_stmts_for_rules`](crate::flatten_stmts_for_rules) gives the
    /// script's statements, of the innermost procedure, function or trigger
    /// whose body holds the statement at `span`.
    pub fn routine_holding(&self, span: lexer::token::Span) -> Option<usize> {
        let mut at = self
            .statement_at
            .get(&(span.start, span.end))
            .and_then(|&at| self.statements.get(at))
            .and_then(|statement| statement.parent);
        while let Some(place) = at {
            let holder = self.statements.get(place)?;
            if holder
                .body
                .as_ref()
                .is_some_and(|body| body.is_a_routines())
            {
                return Some(place);
            }
            at = holder.parent;
        }
        None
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
                    self.touches.defined_run(RoutinePlace::Script(routine))?,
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
    pub(super) fn routine_touches(
        &self,
        span: lexer::token::Span,
    ) -> Option<(usize, RoutineTouches)> {
        let at = self.routine_created_by(span)?;
        Some((at, self.touches.of(RoutinePlace::Script(at))?.clone()))
    }
    /// The scope a statement that starts at `position` reads its own
    /// variables in: the innermost routine whose body holds it, else its
    /// batch.
    pub fn scope_at(&self, position: u32) -> VariableScope {
        let mut around = self.routine_order.around(position);
        match around.find(|(routine, _)| routine.start < position) {
            Some((routine, _)) => VariableScope::Routine(routine.start),
            None => VariableScope::Batch(self.batch_at(position)),
        }
    }
    /// Where the batch a statement that starts at `position` is in starts.
    fn batch_at(&self, position: u32) -> u32 {
        let before = self
            .batch_starts
            .partition_point(|start| *start <= position);
        before
            .checked_sub(1)
            .and_then(|last| self.batch_starts.get(last))
            .copied()
            .unwrap_or(0)
    }
    /// The routine whose creating statement starts at `start`, by its place
    /// among the script's.
    pub fn routine_from(&self, start: u32) -> Option<usize> {
        let (_, place) = self.routine_order.starting_at(start)?;
        Some(place)
    }
    /// The routine the statement at `span` creates, by its place among the
    /// script's.
    pub fn routine_created_by(&self, span: lexer::token::Span) -> Option<usize> {
        let (created, place) = self.routine_order.holding(span).next()?;
        (created == span).then_some(place)
    }
    /// The scope of the variables of the script's routine at `place` among
    /// its routines.
    pub fn routine_scope(&self, place: usize) -> Option<VariableScope> {
        let span = self.routine_spans.get(place)?;
        Some(VariableScope::Routine(span.start))
    }
    /// Where each argument a call of the script binds to a parameter that
    /// takes a secret is written: one whose name says secret, of a routine
    /// this script or another of the run defines, or one another script's
    /// routine writes in a secret's place.
    pub(crate) fn secret_bound_arguments(&self) -> impl Iterator<Item = SecretPlace> + '_ {
        let bound = &self.parameter_arguments;
        bound
            .parameters
            .iter()
            .map(|((_, key), arguments)| (Naming::of(key.as_str()), arguments))
            .filter(|(naming, _)| *naming != Naming::Plain)
            .flat_map(|(naming, arguments)| {
                arguments
                    .iter()
                    .map(move |at| SecretPlace { at: *at, naming })
            })
            .chain(bound.secret_elsewhere.iter().copied())
    }
    /// Each literal of each argument a call of the script binds to a
    /// parameter whose name says secret, of a routine this script or
    /// another of the run defines ([`literals_written`]), or what the
    /// variable that argument names holds; and what each variable a variable
    /// so named is given holds.
    pub fn secret_parameter_arguments(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
    ) -> Vec<lexer::token::Span> {
        self.secret_bound_arguments()
            .flat_map(|argument| {
                let mut held = literals_written(sql, dialect, argument.at);
                held.extend(self.literals_held(sql, dialect, argument.at, false));
                held.retain(|literal| facts::secrets::holds_secret(argument.naming, sql, *literal));
                held
            })
            .chain(self.given_to_secrets.iter().flat_map(|(at, from, naming)| {
                let mut held: Vec<lexer::token::Span> = self
                    .made_of(at + 1, from.clone())
                    .into_iter()
                    .flat_map(|(before, variable)| {
                        self.literals_given(sql, dialect, &variable, before, true)
                    })
                    .collect();
                held.retain(|literal| facts::secrets::holds_secret(*naming, sql, *literal));
                held
            }))
            .collect()
    }
    /// The parameters of the procedures and functions the script creates
    /// that the references written at `places` of `sql` read, each a place
    /// a secret's value goes, and those passed to a parameter that takes a
    /// secret, each by what says most of what takes it; and those run as
    /// operating-system commands. Each parameter once.
    pub fn secret_parameters(
        &self,
        sql: &str,
        places: &[SecretPlace],
    ) -> Vec<crate::SecretParameter> {
        let mut out: std::collections::BTreeMap<(u32, u32, IdentKey), (Naming, bool)> =
            std::collections::BTreeMap::new();
        let mut take = |(routine, name): (lexer::token::Span, IdentKey), naming, command| {
            let taken = out.entry((routine.start, routine.end, name)).or_default();
            *taken = (taken.0.max(naming), taken.1 || command);
        };
        let read = places
            .iter()
            .copied()
            .chain(self.secret_bound_arguments())
            .filter_map(|place| {
                let (start, variable) = self.variable_at(sql, place.at)?;
                Some((start, variable, place.naming))
            });
        let given = self
            .given_to_secrets
            .iter()
            .map(|(at, from, naming)| (at + 1, from.clone(), *naming));
        for (before, variable, naming) in read.chain(given) {
            for (_, variable) in self.made_of(before, variable) {
                if let Some(parameter) = self.parameter(variable) {
                    take(parameter, naming, false);
                }
            }
        }
        for variable in &self.command_parameters {
            if let Some(parameter) = self.parameter(variable.clone()) {
                take(parameter, Naming::Plain, true);
            }
        }
        out.into_iter()
            .map(
                |((start, end, name), (naming, command))| crate::SecretParameter {
                    routine: lexer::token::Span { start, end },
                    name,
                    naming,
                    command,
                },
            )
            .collect()
    }
    /// The synonyms in force over the script, each where it is in force.
    pub fn synonyms(&self) -> &ir::dynamic_sql::ScriptSynonyms {
        &self.synonyms
    }
    /// The variable the reference written at `reference` of `sql` reads, as
    /// the innermost statement of the script holding it scopes it, with
    /// where that statement starts. None for a reference in no statement of
    /// the script.
    pub(crate) fn variable_at(
        &self,
        sql: &str,
        reference: lexer::token::Span,
    ) -> Option<(u32, FlowVariable)> {
        let ((start, _), index) = self.statement_holding(reference)?;
        let names = VariableNames {
            sql,
            session_variables: self.session_variables,
            declared: &self.declared,
        };
        let variable = names.referenced(self.statements.get(index)?.scope, &reference)?;
        Some((start, variable))
    }
}

/// The principal of `namespace` named `key` that the dialect in force has
/// built in, where it has one.
pub fn dialect_principal(
    namespace: ir::privilege_plan::PrincipalNamespace,
    key: &IdentKey,
) -> Option<ir::privilege_plan::CreatedPrincipal> {
    use dialect::BuiltinPrincipalKind as Builtin;
    use ir::privilege_plan::CreatedPrincipal as Created;
    ir::normalize::dialect_in_force()
        .builtin_principals()
        .iter()
        .find_map(|principal| {
            let created = match principal.kind {
                Builtin::User => Created::User,
                Builtin::DatabaseRole => Created::Role,
                Builtin::ServerRole => Created::ServerRole,
            };
            (created.namespace() == namespace
                && IdentKey::new_as(principal.name, dialect::NameKind::Principal) == *key)
                .then_some(created)
        })
}
