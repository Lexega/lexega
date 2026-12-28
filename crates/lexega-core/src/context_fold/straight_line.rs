// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! A script's fold in plain order: the session each statement reads, and
//! the text each variable holds, as the statements before it in the script
//! leave them. No path is walked and no call is followed: a statement that
//! holds a body changing what it reads, calls a routine the script defines,
//! or runs SQL text whose effect is not read leaves what it may change not
//! known after it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::context_fold::held_texts::{SPLICED_LITERAL_BYTES, SPLICED_TEXT_PIECES};
use crate::context_fold::keys::VarId;
use crate::context_fold::namespace::{NamespaceSet, SetScope};
use crate::context_fold::objects::principal_key;
use crate::context_fold::prepass::{dialect_principal, ScriptPrepass};
use crate::context_fold::session::{self, PathSession, SessionReader};
use crate::context_fold::steps::{CallReach, StatementStep, StepAssignment};
use crate::context_fold::text_flows::ScriptRun;
use crate::context_fold::variables::{bound_markers, VariableNames, VariableScope};
use crate::dynamic_bodies::DynamicBodies;
use crate::flatten::held_statements;
use crate::ir::statement_values::{BoundValue, KnownValues, StatementValues};
use crate::lexer::token::Span;
use crate::read_relations::ReadRelations;
use crate::script_reader::{FoldReader, RunsFold, ScriptRequest};
use crate::script_state::{FoldStart, ScriptReasoningInputs, ScriptWalk};
use crate::{analyzer, ast, dialect, facts, ir, run_bodies, template, IdentKey};

/// What a variable holds before a statement, in plain order.
#[derive(Debug, Clone, PartialEq)]
enum Held {
    /// The text last assigned to it whole, and the pieces it is joined
    /// from, the pieces of each text it holds counted.
    Text { text: Arc<str>, pieces: usize },
    /// A value plain order does not know.
    NotKnown,
}

impl Held {
    fn text(&self) -> Option<String> {
        match self {
            Held::Text { text, .. } => Some(text.to_string()),
            Held::NotKnown => None,
        }
    }
}

/// The bodies put in force that may run with no call, in the script's
/// session, and change it.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Hooks {
    /// A trigger or a rule: at a write into a table.
    writes: bool,
    /// A trigger at a change of a definition, or a scheduled body: at any
    /// statement.
    any: bool,
}

impl Hooks {
    fn or(self, other: Hooks) -> Hooks {
        Hooks {
            writes: self.writes || other.writes,
            any: self.any || other.any,
        }
    }

    /// Whether one of them may run at the statement of `step`.
    fn run_at(self, step: &StatementStep) -> bool {
        self.any || (self.writes && !step.writes.is_empty())
    }
}

/// What the statements before a statement leave it, in plain order.
#[derive(Debug, Clone, Default)]
struct LineState {
    session: PathSession,
    /// The session before each routine the statements before create, by
    /// where its statement starts.
    owners: im::OrdMap<u32, Arc<PathSession>>,
    /// Each variable set before, with what it holds.
    variables: im::OrdMap<VarId, Held>,
    /// The bodies the statements before put in force.
    hooks: Hooks,
    /// The child jobs running that may change the session.
    jobs: BTreeSet<crate::context_fold::steps::JobOf>,
}

/// What a run of statements may change of what plain order reads.
#[derive(Debug, Clone, Default)]
struct Changes {
    /// The session's role and namespace.
    session: bool,
    /// The session variables: a routine or SQL text may set any.
    session_variables: bool,
    /// Every variable: statements nested too deep to be read.
    every_variable: bool,
    /// The variables they assign.
    variables: BTreeSet<VarId>,
    /// The bodies they put in force.
    hooks: Hooks,
    /// The child jobs they start that may change the session.
    jobs: BTreeSet<crate::context_fold::steps::JobOf>,
}

/// `job` started where `jobs` run: a job a `RESULTSET` held runs on unheld
/// once another is started for it.
fn start_job(
    jobs: &mut BTreeSet<crate::context_fold::steps::JobOf>,
    job: crate::context_fold::steps::JobOf,
) {
    if jobs.contains(&job) {
        jobs.insert(crate::context_fold::steps::JobOf::Unheld);
    }
    jobs.insert(job);
}

impl Changes {
    fn everything() -> Self {
        Self {
            session: true,
            session_variables: true,
            every_variable: true,
            variables: BTreeSet::new(),
            hooks: Hooks::default(),
            jobs: BTreeSet::new(),
        }
    }

    /// What may change the session where it is not read: its parts and
    /// its variables.
    fn session() -> Self {
        Self {
            session: true,
            session_variables: true,
            ..Changes::default()
        }
    }

    fn any(&self) -> bool {
        self.session
            || self.session_variables
            || self.every_variable
            || !self.variables.is_empty()
            || self.hooks != Hooks::default()
            || !self.jobs.is_empty()
    }

    fn add(&mut self, other: &Changes) {
        self.session |= other.session;
        self.session_variables |= other.session_variables;
        self.every_variable |= other.every_variable;
        self.variables.extend(other.variables.iter().copied());
        self.hooks = self.hooks.or(other.hooks);
        self.jobs.extend(other.jobs.iter().cloned());
    }
}

/// Whether `stmt` ends a transaction or returns to a savepoint, undoing
/// what the dialect undoes of the settings made since.
fn rolls_back(stmt: &ast::AstStmt) -> bool {
    matches!(stmt, ast::AstStmt::Rollback { .. })
}

/// Whether `stmt` is a label a `GOTO` anywhere in its batch may jump to.
fn is_label(stmt: &ast::AstStmt) -> bool {
    matches!(stmt, ast::AstStmt::MssqlLabel(_))
}

/// Whether a body of `role`, of the statement whose step is `step`, runs
/// where the statement runs: every body but a routine's, which runs where
/// it is called, unless the statement runs it in place (a `DO` block).
fn runs_with_holder(role: ast::BodyRole, step: Option<&StatementStep>) -> bool {
    match role {
        ast::BodyRole::Routine => step.is_some_and(StatementStep::runs_in_place),
        ast::BodyRole::Branch
        | ast::BodyRole::Else
        | ast::BodyRole::Loop
        | ast::BodyRole::Catch
        | ast::BodyRole::ExceptionHandler
        | ast::BodyRole::HandlerAction
        | ast::BodyRole::Declarations
        | ast::BodyRole::Block
        | ast::BodyRole::Pipe
        | ast::BodyRole::LoopQuery
        | ast::BodyRole::InsertExec
        | ast::BodyRole::Query => true,
    }
}

/// The reading of a script's statements in plain order.
struct Lines<'p> {
    prepass: &'p ScriptPrepass,
    sql: &'p str,
    dialect: dialect::DialectRef,
    bound: &'p BTreeMap<IdentKey, BoundValue>,
    /// The state before each statement, by its place among the statements.
    before: Vec<Option<Arc<LineState>>>,
    /// The bodies the routines defined so far put in force where they run.
    routines_hooks: Hooks,
    /// The names a statement of the script moves a routine to: a call of
    /// one may run it though no routine is defined under it.
    renamed_to: BTreeSet<IdentKey>,
    /// A body the script puts in force may change the session: one it
    /// starts again may be that body.
    started_may_change: bool,
}

impl<'p> Lines<'p> {
    fn step_of(&self, stmt: &ast::AstStmt) -> (Option<usize>, Option<&'p StatementStep>) {
        let span = stmt.span();
        let at = self
            .prepass
            .statement_at
            .get(&(span.start, span.end))
            .copied();
        (at, at.and_then(|at| self.prepass.steps.get(at)))
    }

    /// Whether what the statement of `step` does itself is not read: it
    /// calls a routine the script or SQL text it runs defines, by name or
    /// by a value that may name one, or by a name the script renames one
    /// to, runs a variable's whole text or a scheduled body, or
    /// runs SQL text that calls one. A call of a routine no statement read
    /// defines changes nothing.
    fn effect_unknown(&self, step: &StatementStep) -> bool {
        let routines = !self.prepass.routine_spans.is_empty();
        let calls = step.routine_calls.iter().any(|call| {
            !call.named.is_empty()
                || !call.text_named.is_empty()
                || (call.by_value.is_some() && routines)
                || (!call.builtin && !call.namesake && self.renamed_to.contains(&call.name.name))
        });
        let text_calls = match step.calls {
            CallReach::Routines => false,
            CallReach::Text => true,
        };
        calls
            || text_calls
            || step
                .runs_variables
                .as_deref()
                .is_some_and(|run| run.whole.is_some())
            || !step.text_runs.is_empty()
            || step.runs_now.is_some()
    }

    /// The child job the statement of `step` runs as, where what it runs
    /// may change the session.
    fn job_of(&self, step: &StatementStep) -> Option<crate::context_fold::steps::JobOf> {
        step.job
            .clone()
            .filter(|_| self.effect_unknown(step) || step.namespace.is_some())
    }

    /// The bodies the statement of `step` puts in force that may change the
    /// session: a trigger, a rule or a scheduled body it, or SQL text it
    /// runs, defines, starts or gives a body, and any body a routine it
    /// calls may put in force. A body that runs in a session of its own
    /// changes none of the script's.
    fn hooks_of(&self, step: &StatementStep) -> Hooks {
        use crate::context_fold::bodies::{BodyChange, BodyChangeKind, BodyKind, Unkeyed};
        use crate::context_fold::hooks::RunsAt;
        let scheduled = self.dialect.script_flow().scheduled_bodies;
        let of = |kind: BodyKind, runs_at: &RunsAt| match (kind.runs_apart(scheduled), runs_at) {
            (true, _) => Hooks::default(),
            (false, RunsAt::Writes { .. }) => Hooks {
                writes: true,
                any: false,
            },
            (false, RunsAt::Definitions(_) | RunsAt::NotWritten) => Hooks {
                writes: false,
                any: true,
            },
        };
        let mut hooks = Hooks::default();
        for change in step
            .objects
            .iter()
            .flat_map(|objects| objects.bodies.iter())
        {
            let put = match change {
                BodyChange::Named(written, kind) => match kind {
                    BodyChangeKind::Define { runs, .. } | BodyChangeKind::Rebody { runs } => {
                        match self.body_may_change(runs) {
                            true => of(written.kind, &written.runs_at),
                            false => Hooks::default(),
                        }
                    }
                    BodyChangeKind::Start => match self.started_may_change {
                        true => of(written.kind, &written.runs_at),
                        false => Hooks::default(),
                    },
                    BodyChangeKind::Drop { .. }
                    | BodyChangeKind::Stop
                    | BodyChangeKind::Rename { .. } => Hooks::default(),
                },
                BodyChange::StartAll(kind) => match self.started_may_change {
                    true => of(*kind, &RunsAt::NotWritten),
                    false => Hooks::default(),
                },
                BodyChange::Unkeyed(unkeyed) => match unkeyed {
                    Unkeyed::None | Unkeyed::Objects => Hooks::default(),
                    Unkeyed::Routines => Hooks {
                        writes: false,
                        any: true,
                    },
                },
                BodyChange::InText {
                    routines,
                    apart,
                    kind,
                    runs_at,
                    ..
                } => match !apart && self.body_may_change(routines) {
                    true => of(*kind, runs_at),
                    false => Hooks::default(),
                },
            };
            hooks = hooks.or(put);
        }
        match self.effect_unknown(step) {
            true => hooks.or(self.routines_hooks),
            false => hooks,
        }
    }

    /// Whether a body that runs `routines` may change the session: one of
    /// them may, or which it runs is not known.
    fn body_may_change(&self, routines: &[crate::context_fold::in_force::RoutinePlace]) -> bool {
        routines.is_empty()
            || routines
                .iter()
                .any(|place| self.prepass.touches.of(*place).is_none_or(touches_session))
    }

    /// Whether a body a statement of the script defines, gives routines to
    /// run, or puts in force from SQL text may change the session.
    fn any_body_may_change(&self) -> bool {
        use crate::context_fold::bodies::{BodyChange, BodyChangeKind, Unkeyed};
        self.prepass
            .steps
            .iter()
            .flat_map(|step| {
                step.objects
                    .iter()
                    .flat_map(|objects| objects.bodies.iter())
            })
            .any(|change| match change {
                BodyChange::Named(_, BodyChangeKind::Define { runs, .. })
                | BodyChange::Named(_, BodyChangeKind::Rebody { runs }) => {
                    self.body_may_change(runs)
                }
                BodyChange::InText {
                    routines, apart, ..
                } => !apart && self.body_may_change(routines),
                BodyChange::Unkeyed(unkeyed) => match unkeyed {
                    Unkeyed::Routines => true,
                    Unkeyed::None | Unkeyed::Objects => false,
                },
                BodyChange::Named(
                    _,
                    BodyChangeKind::Drop { .. }
                    | BodyChangeKind::Stop
                    | BodyChangeKind::Start
                    | BodyChangeKind::Rename { .. },
                )
                | BodyChange::StartAll(_) => false,
            })
    }

    /// The bodies `stmts`, and the bodies and statements they hold that run
    /// with them, put in force.
    fn hooks_created(&self, stmts: &[&ast::AstStmt]) -> Hooks {
        let Some(_frame) = ir::lower::enter_nested() else {
            return Hooks {
                writes: true,
                any: true,
            };
        };
        let mut hooks = Hooks::default();
        for stmt in stmts {
            let (_, step) = self.step_of(stmt);
            if let Some(step) = step {
                hooks = hooks.or(self.hooks_of(step));
            }
            for body in stmt.bodies() {
                if runs_with_holder(body.role, step) {
                    hooks = hooks.or(self.hooks_created(&body.stmts.iter().collect::<Vec<_>>()));
                }
            }
            hooks = hooks.or(self.hooks_created(&held_statements(stmt)));
        }
        hooks
    }

    /// What `stmts`, and the bodies and statements they hold that run with
    /// them, may change where `in_force` are in force before them, added to
    /// `changes`.
    fn changes_of(&self, stmts: &[&ast::AstStmt], in_force: Hooks, changes: &mut Changes) {
        let Some(_frame) = ir::lower::enter_nested() else {
            changes.add(&Changes::everything());
            return;
        };
        let created = self.hooks_created(stmts);
        let hooks = in_force.or(created);
        changes.hooks = changes.hooks.or(created);
        for stmt in stmts {
            let (_, step) = self.step_of(stmt);
            if is_label(stmt) {
                changes.add(&Changes::everything());
            }
            if rolls_back(stmt) {
                changes.add(&Changes::session());
            }
            if let Some(step) = step {
                if self.effect_unknown(step) || hooks.run_at(step) {
                    changes.add(&Changes::session());
                }
                if let Some(job) = self.job_of(step) {
                    changes.jobs.insert(job);
                }
                if step.namespace.is_some() {
                    changes.session = true;
                }
                changes
                    .variables
                    .extend(step.assigned.iter().map(|assigned| assigned.variable));
            }
            for body in stmt.bodies() {
                if runs_with_holder(body.role, step) {
                    self.changes_of(&body.stmts.iter().collect::<Vec<_>>(), hooks, changes);
                }
            }
            self.changes_of(&held_statements(stmt), hooks, changes);
        }
    }

    /// `state` with what `changes` may change not known.
    fn forgetting(&self, state: &LineState, changes: &Changes) -> LineState {
        let mut state = state.clone();
        if changes.session {
            state.session.role = None;
            state
                .session
                .forget(&[ir::SessionPart::Database, ir::SessionPart::Schema]);
        }
        let variables = &self.prepass.static_keys.variables;
        let is_session = |id: &VarId| {
            variables
                .key(id.0)
                .is_some_and(|(scope, _)| *scope == VariableScope::Session)
        };
        let mut changed: Vec<VarId> = changes.variables.iter().copied().collect();
        if changes.every_variable || changes.session_variables {
            let set = state.variables.keys();
            changed.extend(set.filter(|id| changes.every_variable || is_session(id)));
        }
        for id in changed {
            state.variables.insert(id, Held::NotKnown);
        }
        state.hooks = state.hooks.or(changes.hooks);
        for job in &changes.jobs {
            start_job(&mut state.jobs, job.clone());
        }
        state
    }

    /// What the variable of `assigned`, assigned by a statement of `scope`
    /// where the statements before leave `before`, holds after it: the text
    /// the statement writes to it once ([`Self::joined`]).
    fn held_by(&self, assigned: &StepAssignment, scope: VariableScope, before: &LineState) -> Held {
        let once = match assigned.rows {
            ir::dynamic_sql::SelectedRows::One => true,
            ir::dynamic_sql::SelectedRows::Each => false,
        };
        assigned
            .pieces
            .as_deref()
            .filter(|_| once && !assigned.by_text)
            .and_then(|pieces| self.joined(pieces, scope, before))
            .map_or(Held::NotKnown, |(text, pieces)| Held::Text {
                text: Arc::from(text),
                pieces,
            })
    }

    /// The text `pieces`, written in a statement of `scope` where the
    /// statements before leave `state`, join into, with the pieces it is
    /// joined from: each a literal, or a variable joined as it is whose
    /// text plain order holds; `None` for any other piece. A text of
    /// several pieces is held as the paths hold one: at most
    /// [`SPLICED_TEXT_PIECES`] pieces and [`SPLICED_LITERAL_BYTES`] bytes,
    /// so the texts held stay linear in the source.
    fn joined(
        &self,
        pieces: &[ir::dynamic_sql::TextPiece],
        scope: VariableScope,
        state: &LineState,
    ) -> Option<(String, usize)> {
        use ir::dynamic_sql::{HoleQuoting, TextPiece};
        let names = VariableNames {
            sql: self.sql,
            session_variables: self.prepass.session_variables,
            declared: &self.prepass.declared,
        };
        let mut text = String::new();
        let mut count = 0usize;
        // Whether a text of `count` pieces and `bytes` bytes is held.
        let fits = |count: usize, bytes: usize| {
            count <= 1
                || (count <= SPLICED_TEXT_PIECES
                    && u32::try_from(bytes).is_ok_and(|n| n <= SPLICED_LITERAL_BYTES))
        };
        for piece in ir::dynamic_sql::flattened(pieces) {
            match piece {
                TextPiece::Literal(span) => {
                    let raw = self.sql.get(span.start as usize..span.end as usize)?;
                    let (decoded, _) = ir::span_extract::decode_string_literal_text_with_map_in(
                        raw,
                        self.dialect.as_ref(),
                    )?;
                    count += 1;
                    if !fits(count, text.len() + decoded.len()) {
                        return None;
                    }
                    text.push_str(&decoded);
                }
                TextPiece::Variable {
                    name,
                    session,
                    quoting: HoleQuoting::Raw,
                    ..
                } => {
                    let variable = names.variable(scope, name, *session)?;
                    let id = self.prepass.static_keys.variables.id(&variable)?;
                    match state.variables.get(&VarId(id))? {
                        Held::Text { text: held, pieces } => {
                            count += pieces;
                            if !fits(count, text.len() + held.len()) {
                                return None;
                            }
                            text.push_str(held);
                        }
                        Held::NotKnown => return None,
                    }
                }
                TextPiece::Variable {
                    quoting:
                        HoleQuoting::IdentQuoter
                        | HoleQuoting::LitQuoter
                        | HoleQuoting::Number
                        | HoleQuoting::QuotesDoubled(_)
                        | HoleQuoting::OwnText,
                    ..
                }
                | TextPiece::QuotedLiteral(_)
                | TextPiece::QuotedName(_)
                | TextPiece::TemplateText { .. }
                | TextPiece::Verbatim(_)
                | TextPiece::Character { .. }
                | TextPiece::Value { .. }
                | TextPiece::Rewritten { .. }
                | TextPiece::Choice { .. }
                | TextPiece::Break => return None,
            }
        }
        Some((text, count))
    }

    /// `set`, set by the statement at `start` where the statements before
    /// leave `before`, in force in `state`: a session setting set as the
    /// `USE` or `SET` says, a target written with `IDENTIFIER(…)` read
    /// under the values in force there; one that may last only to the end
    /// of the transaction leaves what it sets not known.
    fn set_namespace(
        &self,
        state: &mut LineState,
        set: &NamespaceSet,
        start: u32,
        before: &LineState,
    ) {
        match set.scope {
            SetScope::Session => {
                let used = set.pending.as_ref().map(|pending| {
                    let (texts, bound) = values_in(self.prepass, self.bound, before, start);
                    let _values = StatementValues::enter(KnownValues { texts, bound });
                    pending.used()
                });
                state.session.apply(set, used);
            }
            SetScope::Transaction | SetScope::NotKnown => {
                if set.role.is_some() {
                    state.session.role = None;
                }
                let mut parts = Vec::new();
                if set.db.is_some() || set.pending.is_some() {
                    parts.push(ir::SessionPart::Database);
                }
                if set.schema.is_some()
                    || set.search_path.is_some()
                    || set.user_path.is_some()
                    || set.pending.is_some()
                {
                    parts.push(ir::SessionPart::Schema);
                }
                state.session.forget(&parts);
            }
        }
    }

    /// The statements `stmts` read in order from `state`; the state after
    /// them.
    fn block(&mut self, stmts: &[ast::AstStmt], mut state: Arc<LineState>) -> Arc<LineState> {
        for stmt in stmts {
            state = self.statement(stmt, state);
        }
        state
    }

    /// `stmt` read where the statements before leave `before`; the state
    /// after it.
    fn statement(&mut self, stmt: &ast::AstStmt, before: Arc<LineState>) -> Arc<LineState> {
        let (at, step) = self.step_of(stmt);
        if let Some(slot) = at.and_then(|at| self.before.get_mut(at)) {
            slot.get_or_insert_with(|| Arc::clone(&before));
        }
        // The statements it holds run where it runs, in order, before what
        // it does itself.
        let mut own_before = Arc::clone(&before);
        for held in held_statements(stmt) {
            own_before = self.statement(held, own_before);
        }
        let bodies = stmt.bodies();
        let mut held = match (bodies.is_empty(), ir::lower::enter_nested()) {
            (true, _) => Changes::default(),
            (false, Some(_frame)) => self.bodies(&bodies, step, &own_before),
            (false, None) => Changes::everything(),
        };
        // A block's end waits for the child jobs started in it.
        if matches!(stmt, ast::AstStmt::Block(_)) {
            held.jobs.clear();
        }
        // What it does itself is not read where it calls a routine the run
        // reads, a body in force may run at it, or it rolls back.
        // A child job running may change the session at any statement.
        let unknown = step
            .is_some_and(|step| self.effect_unknown(step) || before.hooks.run_at(step))
            || rolls_back(stmt)
            || !before.jobs.is_empty();
        let job = step.and_then(|step| self.job_of(step));
        let awaits = step.and_then(|step| step.awaits.as_ref());
        let hooks = step.map_or(Hooks::default(), |step| self.hooks_of(step));
        let changes_own = unknown
            || is_label(stmt)
            || job.is_some()
            || awaits.is_some()
            || hooks != Hooks::default()
            || step.is_some_and(|step| {
                step.namespace.is_some() || !step.assigned.is_empty() || step.routine.is_some()
            });
        if !held.any() && !changes_own {
            return own_before;
        }
        let mut state = self.forgetting(&own_before, &held);
        // A `GOTO` anywhere in its batch may jump to a label.
        if is_label(stmt) {
            state = self.forgetting(&state, &Changes::everything());
        }
        if unknown {
            state = self.forgetting(&state, &Changes::session());
        }
        if let Some(step) = step {
            let start = stmt.span().start;
            if step.routine.is_some() {
                state.owners.insert(start, Arc::new(before.session.clone()));
            }
            if let (false, Some(set)) = (unknown, step.namespace.as_deref()) {
                self.set_namespace(&mut state, set, start, &before);
            }
            for assigned in &step.assigned {
                let held = self.held_by(assigned, step.scope, &before);
                state.variables.insert(assigned.variable, held);
            }
        }
        state.hooks = state.hooks.or(hooks);
        if let Some(job) = job {
            start_job(&mut state.jobs, job);
        }
        match awaits {
            Some(crate::context_fold::steps::Awaited::All) => state.jobs.clear(),
            Some(crate::context_fold::steps::Awaited::Job(variable)) => {
                state
                    .jobs
                    .remove(&crate::context_fold::steps::JobOf::Held(variable.clone()));
            }
            Some(crate::context_fold::steps::Awaited::NotKnown) | None => {}
        }
        Arc::new(state)
    }

    /// Each body of `bodies`, held by the statement of `step`, read from
    /// where it starts: a routine's where it is written; a branch, and a
    /// body run in order, where those run in order before it leave the
    /// state; a loop where any of the statement's bodies may have left it;
    /// a handler there, the session not known. What the bodies that run
    /// with the statement may change.
    fn bodies(
        &mut self,
        bodies: &[ast::StatementBody<'_>],
        step: Option<&StatementStep>,
        before: &Arc<LineState>,
    ) -> Changes {
        let runs: Vec<Option<Changes>> = bodies
            .iter()
            .map(|body| {
                runs_with_holder(body.role, step).then(|| {
                    let mut changes = Changes::default();
                    let stmts: Vec<&ast::AstStmt> = body.stmts.iter().collect();
                    self.changes_of(&stmts, before.hooks, &mut changes);
                    changes
                })
            })
            .collect();
        let mut all = Changes::default();
        for changes in runs.iter().flatten() {
            all.add(changes);
        }
        // A handler starts where an error stopped the bodies it guards, and
        // the error may have rolled back the transaction open there.
        let mut failed = all.clone();
        failed.add(&Changes::session());
        let mut in_order = Arc::clone(before);
        let mut rounds = false;
        for (body, changes) in bodies.iter().zip(&runs) {
            let Some(_) = changes else {
                // A routine's body runs where it is called: what it puts in
                // force, a call of it does.
                let mut defined = Changes::default();
                let stmts: Vec<&ast::AstStmt> = body.stmts.iter().collect();
                self.changes_of(&stmts, Hooks::default(), &mut defined);
                self.routines_hooks = self.routines_hooks.or(defined.hooks);
                self.block(body.stmts, Arc::clone(before));
                continue;
            };
            match body.role {
                ast::BodyRole::Loop => {
                    // A job an earlier round started runs on unheld.
                    let mut repeated = all.clone();
                    if changes
                        .as_ref()
                        .is_some_and(|changes| !changes.jobs.is_empty())
                    {
                        repeated
                            .jobs
                            .insert(crate::context_fold::steps::JobOf::Unheld);
                        rounds = true;
                    }
                    let start = Arc::new(self.forgetting(&in_order, &repeated));
                    self.block(body.stmts, start);
                }
                ast::BodyRole::Catch
                | ast::BodyRole::ExceptionHandler
                | ast::BodyRole::HandlerAction => {
                    let start = Arc::new(self.forgetting(before, &failed));
                    self.block(body.stmts, start);
                }
                ast::BodyRole::Branch | ast::BodyRole::Else => {
                    self.block(body.stmts, Arc::clone(&in_order));
                }
                ast::BodyRole::Declarations
                | ast::BodyRole::Block
                | ast::BodyRole::Pipe
                | ast::BodyRole::LoopQuery
                | ast::BodyRole::InsertExec
                | ast::BodyRole::Query
                | ast::BodyRole::Routine => {
                    in_order = self.block(body.stmts, Arc::clone(&in_order));
                }
            }
        }
        if rounds {
            all.jobs.insert(crate::context_fold::steps::JobOf::Unheld);
        }
        all
    }
}

/// What the statement starting at `position` reads of the variables where
/// the statements before leave `state`, `bound` the values bound to the
/// text's markers ([`ScriptPrepass::values_at`]).
fn values_in(
    prepass: &ScriptPrepass,
    bound: &BTreeMap<IdentKey, BoundValue>,
    state: &LineState,
    position: u32,
) -> (
    BTreeMap<ir::statement_values::ReadVariable, String>,
    BTreeMap<IdentKey, BoundValue>,
) {
    prepass.values_at(
        position,
        |id| state.variables.get(&id).and_then(|held| held.text()),
        |id| state.variables.contains_key(&id),
        bound,
    )
}

/// A script's fold in plain order ([`self`]): the session and values each
/// statement reads, each statement read where it is written.
#[derive(Debug, Clone)]
pub(crate) struct StraightLineFold {
    prepass: ScriptPrepass,
    cut_statements: BTreeSet<(u32, u32)>,
    /// The state before each statement, by its place among the statements;
    /// `None` for one plain order does not reach.
    before: Vec<Option<Arc<LineState>>>,
    /// The state after each top-level statement, by where it starts.
    after: BTreeMap<u32, Arc<LineState>>,
    /// The state the script starts in, and the one it leaves.
    entry: Arc<LineState>,
    left: Arc<LineState>,
    /// The values bound to the text's markers.
    bound: BTreeMap<IdentKey, BoundValue>,
    /// The runs the statements make, as plain order reads them
    /// ([`plain_runs`]).
    runs: Vec<ScriptRun>,
    /// Each call of a routine the script creates, by the routines of its
    /// name.
    routine_calls: Vec<(Span, Span)>,
}

/// Whether a run of a routine `touches` says what of may change the
/// session: its namespace, user, path, role or variables, or a body it puts
/// in force.
fn touches_session(touches: &crate::context_fold::touches::RoutineTouches) -> bool {
    !touches.parts.is_empty()
        || touches.user.is_some()
        || touches.session_path
        || touches.role
        || !touches.session.is_empty()
        || touches.in_force != crate::context_fold::bodies::Unkeyed::None
}

/// The names the statements of `prepass` move a routine to, each its own
/// name: a rename to a name not read moves it where no call names it.
fn renamed_to(prepass: &ScriptPrepass) -> BTreeSet<IdentKey> {
    use crate::context_fold::in_force::{RoutineChange, RoutineName};
    prepass
        .steps
        .iter()
        .filter_map(|step| match step.routine_change.as_deref()? {
            RoutineChange::Rename { from, to, .. } => {
                to.of(&RoutineName::of(from)).map(|name| name.name)
            }
            RoutineChange::Define { .. }
            | RoutineChange::Drop { .. }
            | RoutineChange::MoveAny
            | RoutineChange::Rights { .. } => None,
        })
        .collect()
}

/// The runs the pre-pass reads, of `sql`, as plain order reads them: no
/// call is followed to give a routine's parameter the caller's text, so a
/// run of text a parameter may hold is not read, and a routine a parameter
/// names is not known.
fn plain_runs(prepass: &ScriptPrepass, sql: &str) -> Vec<ScriptRun> {
    use crate::context_fold::text_flows::{BodyText, ScriptRunText, TargetRun};
    use crate::context_fold::variables::variable_key;
    use ir::dynamic_sql::{parameter_at, TextPiece};
    // Whether `pieces`, run by the statement at `owner`, name a parameter
    // of the routine whose body holds it.
    let names_parameter = |pieces: &[TextPiece], owner: Span| {
        let parameters = prepass.parameters_at(owner);
        ir::dynamic_sql::flattened(pieces)
            .into_iter()
            .any(|piece| match piece {
                TextPiece::Variable { name, .. } => {
                    let written = sql.get(name.start as usize..name.end as usize);
                    written.is_some_and(|name| parameter_at(name, parameters).is_some())
                        || variable_key(name, sql).is_some_and(|key| parameters.contains(&key))
                }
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
    };
    prepass
        .runs_read
        .iter()
        .map(|run| {
            let text = match &run.text {
                ScriptRunText::Written(written) => match written.body_text {
                    Some(BodyText::Parameter) => {
                        ScriptRunText::NotRead(analyzer::RunUnread::HeldTextNotFollowed)
                    }
                    Some(BodyText::FromData | BodyText::ValueOnly | BodyText::Held) | None
                        if names_parameter(&written.pieces, run.owner) =>
                    {
                        ScriptRunText::NotRead(analyzer::RunUnread::HeldTextNotFollowed)
                    }
                    Some(BodyText::FromData | BodyText::ValueOnly | BodyText::Held) | None => {
                        run.text.clone()
                    }
                },
                ScriptRunText::Target(TargetRun::Variable(Some(BodyText::Parameter))) => {
                    ScriptRunText::NotRead(analyzer::RunUnread::TargetNotKnown)
                }
                ScriptRunText::Target(
                    TargetRun::Variable(
                        Some(BodyText::FromData | BodyText::ValueOnly | BodyText::Held) | None,
                    )
                    | TargetRun::Identifier { .. },
                )
                | ScriptRunText::NotRead(_) => run.text.clone(),
            };
            ScriptRun {
                owner: run.owner,
                text,
            }
        })
        .collect()
}

impl StraightLineFold {
    /// The fold of `script`, parsed from `sql`, over its pre-pass, starting
    /// in `start` with `bound` bound to its markers.
    fn read(
        prepass: ScriptPrepass,
        cut_statements: BTreeSet<(u32, u32)>,
        script: &ast::AstScript,
        sql: &str,
        start: &ir::SessionContext,
        bound: BTreeMap<IdentKey, BoundValue>,
    ) -> Self {
        let entry = Arc::new(LineState {
            session: PathSession::starting(start),
            ..LineState::default()
        });
        let mut after = BTreeMap::new();
        let mut state = Arc::clone(&entry);
        let before = {
            let mut lines = Lines {
                prepass: &prepass,
                sql,
                dialect: prepass
                    .dialect
                    .clone()
                    .unwrap_or_else(ir::normalize::dialect_in_force),
                bound: &bound,
                before: vec![None; prepass.statements.len()],
                routines_hooks: Hooks::default(),
                renamed_to: renamed_to(&prepass),
                started_may_change: false,
            };
            lines.started_may_change = lines.any_body_may_change();
            for stmt in &script.stmts {
                state = lines.statement(stmt, state);
                after.insert(stmt.span().start, Arc::clone(&state));
            }
            lines.before
        };
        let runs = plain_runs(&prepass, sql);
        let routine_calls = prepass.calls_into(|at| {
            prepass
                .steps
                .get(at)
                .into_iter()
                .flat_map(|step| step.routine_calls.iter())
                .flat_map(|call| call.named.iter().copied())
                .collect()
        });
        Self {
            prepass,
            cut_statements,
            before,
            after,
            entry,
            left: state,
            bound,
            runs,
            routine_calls,
        }
    }

    /// The state the statement holding `position` begins in, where it is
    /// written; an offset no statement holds reads the state after the
    /// last top-level statement before it.
    fn state_at(&self, position: u32) -> &LineState {
        let span = Span {
            start: position,
            end: position.saturating_add(1),
        };
        let mut holder = self.prepass.statement_holding(span).map(|(_, at)| at);
        while let Some(at) = holder {
            if let Some(Some(state)) = self.before.get(at) {
                return state;
            }
            holder = self
                .prepass
                .statements
                .get(at)
                .and_then(|statement| statement.parent);
        }
        self.after
            .range(..=position)
            .next_back()
            .map_or(&self.entry, |(_, state)| state)
    }

    fn reader(&self) -> SessionReader<'_> {
        SessionReader {
            prepass: &self.prepass,
            where_written: true,
        }
    }
}

impl facts::reasoning::ScriptFold for StraightLineFold {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn session_context_at(&self, position: u32) -> ir::SessionContext {
        let state = self.state_at(position);
        self.reader()
            .session_in(&state.session, &state.owners, position, true)
    }

    fn stated_session_at(&self, position: u32) -> ir::SessionContext {
        let state = self.state_at(position);
        self.reader()
            .session_in(&state.session, &state.owners, position, false)
    }

    fn namespace_at(
        &self,
        position: u32,
    ) -> (Option<&facts::IdentName>, Option<&facts::IdentName>) {
        let state = self.state_at(position);
        self.reader()
            .namespace_in(&state.session, &state.owners, position)
    }

    fn role_at(&self, position: u32) -> Option<&facts::IdentName> {
        self.state_at(position).session.role.as_ref()
    }

    fn last_role(&self) -> Option<&facts::IdentName> {
        self.left.session.role.as_ref()
    }

    fn namespace_left(&self) -> analyzer::NamespaceLeft {
        session::namespace_left(&self.left.session)
    }

    /// The role in force, and the bodies holding the statement: no call is
    /// resolved.
    fn context_for(&self, span: Span) -> facts::ScriptContext {
        facts::ScriptContext {
            session: self
                .role_at(span.start)
                .cloned()
                .map(|role| facts::SessionContextFacts {
                    active_role: Some(role),
                }),
            enclosing: self.prepass.bodies_holding(span),
            ..facts::ScriptContext::default()
        }
    }

    fn bodies_of(&self, span: Span) -> Vec<facts::EnclosingKind> {
        self.prepass.bodies_of(span)
    }

    fn enter_statement(&self, position: u32) -> StatementValues {
        let variables = self.state_at(position).variables.clone();
        let held = variables.clone();
        StatementValues::enter(self.prepass.values_asked_at(
            position,
            move |id| held.get(&id).and_then(Held::text),
            |id| variables.contains_key(&id),
            &self.bound,
        ))
    }

    fn readings_of(&self, _span: Span) -> Vec<facts::reasoning::Reading> {
        Vec::new()
    }

    fn read_in_each(&self, _span: Span, read: &mut dyn FnMut(bool)) {
        read(true);
    }

    fn reading(&self) -> Option<facts::reasoning::Reading> {
        None
    }

    fn set_reading(&self, _reading: Option<facts::reasoning::Reading>) {}

    fn is_cut(&self, span: Span) -> bool {
        self.cut_statements.contains(&(span.start, span.end))
    }

    fn created_principal_at(
        &self,
        sql: &str,
        name: Span,
        _at: u32,
        namespace: ir::privilege_plan::PrincipalNamespace,
    ) -> Option<ir::privilege_plan::CreatedPrincipal> {
        dialect_principal(namespace, &principal_key(sql, name)?)
    }

    fn network_rule_mode(
        &self,
        plan: &ir::NetworkRulePlan,
        _statement: Span,
    ) -> ir::NetworkRuleModeKnown {
        match plan.mode_given() {
            Some(given) => ir::NetworkRuleModeKnown::Given(given),
            None => ir::NetworkRuleModeKnown::Unknown,
        }
    }

    fn declared_at(&self, position: u32) -> ir::lower::DeclaredNames {
        self.prepass.declared_at(position)
    }

    fn declared_tables_at(&self, at: u32) -> Vec<(IdentKey, Vec<String>)> {
        self.prepass.declared_tables_at(at)
    }

    fn declared_functions(&self) -> &[(u32, String, ast::AstFunctionReturns)] {
        self.prepass.declared_functions()
    }

    fn parameters_at(&self, span: Span) -> &[IdentKey] {
        self.prepass.parameters_at(span)
    }

    fn routine_holding(&self, span: Span) -> Option<usize> {
        self.prepass.routine_holding(span)
    }

    fn synonyms(&self) -> &ir::dynamic_sql::ScriptSynonyms {
        self.prepass.synonyms()
    }

    fn command_passwords(&self) -> &crate::secrets::CommandPasswords {
        &self.prepass.command_passwords
    }

    fn literals_held_at(
        &self,
        sql: &str,
        dialect: &dyn dialect::Dialect,
        reference: Span,
    ) -> Vec<Span> {
        self.prepass.literals_held_at(sql, dialect, reference)
    }

    fn secret_parameters(
        &self,
        sql: &str,
        places: &[lexega_syntax::secrets::SecretPlace],
    ) -> Vec<crate::SecretParameter> {
        self.prepass.secret_parameters(sql, places)
    }

    fn secret_parameter_arguments(&self, sql: &str, dialect: &dyn dialect::Dialect) -> Vec<Span> {
        self.prepass.secret_parameter_arguments(sql, dialect)
    }

    fn executions_of(&self, text: Span) -> Vec<Vec<(Option<IdentKey>, Span)>> {
        self.prepass.executions_of(text)
    }

    fn text_session_at(&self, owner: Span) -> Option<ir::SessionContext> {
        self.prepass
            .text_session(owner, self.session_context_at(owner.start))
    }
}

impl RunsFold for StraightLineFold {
    fn prepass(&self) -> &ScriptPrepass {
        &self.prepass
    }

    fn runs(&self) -> &[ScriptRun] {
        &self.runs
    }

    fn routine_calls(&self) -> &[(Span, Span)] {
        &self.routine_calls
    }

    fn text_runs(
        &self,
        owner: Span,
        _origin: run_bodies::RunOrigin,
        _pieces: &[ir::dynamic_sql::TextPiece],
        _sql: &str,
    ) -> Vec<crate::script_reader::TextRun> {
        vec![crate::script_reader::TextRun {
            runner: owner,
            reading: None,
        }]
    }

    fn text_calls_at(
        &self,
        _runner: Span,
        _literal: Span,
    ) -> Option<crate::script_reader::ReadingState> {
        None
    }

    fn filled_texts(&self, _runner: Span) -> Option<&[crate::run_bodies::FilledText]> {
        None
    }

    fn walked_literals(&self, _runner: Span) -> Option<Vec<Span>> {
        None
    }

    fn under_caller(
        &self,
        _calls: Option<crate::script_reader::ReadingState>,
        within: Vec<facts::EnclosingKind>,
    ) -> Box<dyn RunsFold> {
        Box::new(Self {
            prepass: self.prepass.run_within(within),
            ..self.clone()
        })
    }

    fn script_state<'r>(
        &'r self,
        bodies: &'r DynamicBodies,
        request: ScriptRequest<'r, '_>,
    ) -> Box<dyn ScriptWalk + 'r> {
        let (start, bound) = plain_start(&request.start);
        let fold = StraightLineFold::read(
            self.prepass.clone(),
            self.cut_statements.clone(),
            request.script,
            request.src,
            &start,
            bound,
        );
        Box::new(StraightLineScript::of(
            fold,
            Bodies::Recorded(bodies),
            request,
        ))
    }
}

/// The session a fold starting as `start` says starts in, and the values it
/// binds to the text's markers: the principals and routines the scripts run
/// before leave are not read in plain order.
fn plain_start(start: &FoldStart<'_>) -> (ir::SessionContext, BTreeMap<IdentKey, BoundValue>) {
    match start {
        FoldStart::AsWritten => (ir::SessionContext::default(), BTreeMap::new()),
        FoldStart::Session(session) => ((*session).clone(), BTreeMap::new()),
        FoldStart::Under {
            session,
            parameters,
            principals: _,
            routines: _,
        } => ((*session).clone(), bound_markers(parameters)),
    }
}

/// The reader of a script in plain order ([`StraightLineFold`]).
pub(crate) struct StraightLineReader;

impl StraightLineReader {
    /// The fold of `script`, parsed from `sql`, in plain order, and
    /// `reading` after it read the SQL text the script runs, `elsewhere`
    /// telling the routines another script of the run defines.
    fn fold(
        script: &ast::AstScript,
        sql: &str,
        elsewhere: &dyn facts::reasoning::Reasoning,
        reading: DynamicBodies,
        start: &FoldStart<'_>,
    ) -> (StraightLineFold, DynamicBodies) {
        let super::read::PrepassRead {
            prepass,
            cut_statements,
            reading: bodies,
            ..
        } = super::read::read_prepass(
            script,
            sql,
            elsewhere,
            reading,
            &super::touches::NothingCarried,
            super::settle::TextsOf::Assignments,
        );
        let (session, bound) = plain_start(start);
        let fold = StraightLineFold::read(prepass, cut_statements, script, sql, &session, bound);
        (fold, bodies)
    }
}

impl FoldReader for StraightLineReader {
    fn text_fold(
        &self,
        script: &ast::AstScript,
        text: &str,
        reading: DynamicBodies,
    ) -> (Box<dyn RunsFold>, DynamicBodies) {
        let (fold, bodies) = Self::fold(
            script,
            text,
            &facts::reasoning::RecognitionOnly,
            reading,
            &FoldStart::AsWritten,
        );
        (Box::new(fold), bodies)
    }

    fn script_state<'r>(
        &self,
        reading: DynamicBodies,
        request: ScriptRequest<'r, '_>,
    ) -> Box<dyn ScriptWalk + 'r> {
        let (fold, bodies) = Self::fold(
            request.script,
            request.src,
            request.elsewhere,
            reading,
            &request.start,
        );
        Box::new(StraightLineScript::of(fold, Bodies::Own(bodies), request))
    }
}

/// The reading of the SQL text a script runs: its own, or that of the text
/// that runs the script.
enum Bodies<'r> {
    Own(DynamicBodies),
    Recorded(&'r DynamicBodies),
}

impl Bodies<'_> {
    fn get(&self) -> &DynamicBodies {
        match self {
            Bodies::Own(bodies) => bodies,
            Bodies::Recorded(bodies) => bodies,
        }
    }
}

/// A script read in plain order: its fold, its function catalogs and the
/// SQL text it runs. It reads no relation its statements make, and leaves
/// the scripts run after it nothing.
pub(crate) struct StraightLineScript<'r> {
    script: &'r ast::AstScript,
    src: &'r str,
    fold: StraightLineFold,
    bodies: Bodies<'r>,
    functions: ir::ScriptFunctions,
    relations: ReadRelations,
    reasoning: &'r dyn facts::reasoning::Reasoning,
}

impl<'r> StraightLineScript<'r> {
    fn of(fold: StraightLineFold, bodies: Bodies<'r>, request: ScriptRequest<'r, '_>) -> Self {
        let functions = request.functions.over(&fold);
        let names = {
            use facts::reasoning::ScriptFold;
            let session_at = |at| fold.session_context_at(at);
            crate::relations::triggers::own_row_names(
                &request.script.stmts,
                request.src,
                &session_at,
            )
        };
        let state: Option<Box<dyn crate::read_relations::RelationsRead>> = match names.is_empty() {
            true => None,
            false => Some(Box::new(crate::catalog::RowNames(Arc::new(names)))),
        };
        Self {
            script: request.script,
            src: request.src,
            fold,
            bodies,
            functions,
            relations: ReadRelations {
                state,
                ..ReadRelations::default()
            },
            reasoning: request.relations.reasoning,
        }
    }
}

impl ScriptWalk for StraightLineScript<'_> {
    fn fold(&self) -> &dyn facts::reasoning::ScriptFold {
        &self.fold
    }

    fn functions(&self) -> &ir::ScriptFunctions {
        &self.functions
    }

    fn relations(&self) -> &ReadRelations {
        &self.relations
    }

    fn bodies(&self) -> &DynamicBodies {
        self.bodies.get()
    }

    fn secrets(
        &self,
        dialect: &dyn dialect::Dialect,
        withheld: &template::WithheldTexts,
    ) -> std::rc::Rc<facts::secrets::Secrets> {
        crate::secrets::script_secrets(
            self.script,
            self.src,
            dialect,
            self.bodies.get(),
            &self.fold,
            withheld,
        )
    }

    fn reasoning<'a>(
        &'a self,
        _inputs: ScriptReasoningInputs<'a>,
    ) -> Box<dyn facts::reasoning::ScriptReasoning + 'a> {
        Box::new(facts::reasoning::NoScriptReasoning {
            classifier: facts::reasoning::SyntacticClassifier,
        })
    }

    fn run_bodies(
        &self,
        config: &analyzer::AnalysisConfig,
        script_reasoning: &dyn facts::reasoning::ScriptReasoning,
        catalog: Option<&crate::catalog::CatalogIndex>,
        models: Option<&crate::ir::model_catalog::ModelCatalog>,
    ) -> facts::reasoning::DynamicBodyOutcome {
        run_bodies::analyze_run_bodies(
            self.src,
            &self.fold,
            self.bodies.get(),
            config,
            self.reasoning,
            script_reasoning,
            run_bodies::Around {
                catalog,
                models,
                // Read in plain order, nothing a statement changes is
                // followed.
                left: &|_| None,
            },
        )
    }

    fn leave_for_next(&self, _carried: &mut crate::run_scripts::CarriedRelations) {}
}
