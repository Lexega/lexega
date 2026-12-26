// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The SQL text statements run through variables, settled along the script's
//! paths ([`settle_runs`]).

use crate::context_fold::held_texts::{
    held_text_read, routine_names, writes_variable_text, AssignedTexts, SplicedTexts,
};
use crate::context_fold::in_force::RoutinePlace;
use crate::context_fold::keys::{StaticKeys, VarId};
use crate::context_fold::namespace::NamespaceSet;
use crate::context_fold::read::budget_scope_in;
use crate::context_fold::steps::{
    resolve_steps, DefinedInText, PendingStep, StatementStep, StepAssignment, TextOrigin,
};
use crate::context_fold::text_effects::{text_place, text_session_kept, TextStart};
use crate::context_fold::touches::{CarriedInto, Leaves, ScriptTouches};
use crate::context_fold::variables::{FlowVariable, VariableScope};
use crate::dynamic_bodies::{BuiltSteps, DynamicBodies};
use crate::span_order::SpanOrder;
use crate::{ast, dialect, ir, lexer, IdentKey};

/// A statement whose SQL text writes a variable raw, or that calls the
/// routine a variable's value names, read again once every statement is
/// ([`AssignedTexts`]).
pub(super) struct HeldRun<'s> {
    /// Its place among the steps.
    pub(super) step: usize,
    pub(super) stmt: &'s ast::AstStmt,
    pub(super) scope: VariableScope,
    /// The pieces of the text it runs; none for a call by value.
    pub(super) pieces: Vec<ir::dynamic_sql::TextPiece>,
    /// What it sets of the namespace apart from the text it runs.
    pub(super) namespace: NamespaceSet,
    /// The routine its value names, where it calls one by value.
    pub(super) target: Option<ValueTarget<'s>>,
}

/// A [`HeldRun`] with what the flow-insensitive reading of the variables
/// ([`AssignedTexts`]) knows of the text it runs.
pub struct PreparedRun<'s> {
    pub step: usize,
    stmt: &'s ast::AstStmt,
    scope: VariableScope,
    /// The pieces of the text it runs: where it calls a routine by value,
    /// those of the argument that routine runs as SQL text.
    pub pieces: Vec<ir::dynamic_sql::TextPiece>,
    /// What it sets of the namespace apart from the text it runs.
    namespace: NamespaceSet,
    /// The routine's run, where it calls one by value that runs SQL text.
    run: Option<ir::dynamic_sql::SqlRun<'s>>,
    /// The value may name another routine than `run`'s: the text may not run.
    may_not_run: bool,
    /// Each variable written raw read as each text it may hold, a value not
    /// known standing where it is written.
    texts: Option<SplicedTexts>,
    /// Whether `texts` holds the text of every variable written raw in it.
    known: bool,
}

impl<'s> PreparedRun<'s> {
    pub(super) fn of(
        held: HeldRun<'s>,
        assigned: &AssignedTexts<'_>,
        synonyms: &ir::dynamic_sql::ScriptSynonyms,
        sql: &str,
        dialect: &dyn dialect::Dialect,
    ) -> Self {
        let HeldRun {
            step,
            stmt,
            scope,
            pieces,
            namespace,
            target,
        } = held;
        // The routines a value names: those the texts the value may hold
        // name; a value not known names no routine the run knows. Where
        // those of them that run SQL text run it in one place, keeping
        // alike, the statement runs one of their texts as they do, and may
        // run none where the value may name another.
        let (run, may_not_run, pieces) = match &target {
            Some(ValueTarget { variable, exec }) => {
                let (names, unknown) = assigned
                    .texts(variable, &mut Vec::new())
                    .map_or((Vec::new(), true), |texts| routine_names(&texts.list, sql));
                let running: Vec<ir::dynamic_sql::SqlRun<'s>> = names
                    .iter()
                    .filter_map(|name| {
                        ir::dynamic_sql::sql_run_named(exec, name.clone(), sql, synonyms)
                    })
                    .collect();
                let session = dialect.script_flow().run_session;
                let alike = running.split_first().is_some_and(|(first, rest)| {
                    rest.iter().all(|run| {
                        text_place(run) == text_place(first)
                            && text_session_kept(session, run) == text_session_kept(session, first)
                    })
                });
                match alike {
                    true => {
                        // Each runner's text, one of them run; two that run
                        // the same text (`sp_executesql` and
                        // `sys.sp_executesql`) run it as one.
                        let mut choices: Vec<Vec<ir::dynamic_sql::TextPiece>> = Vec::new();
                        for run in &running {
                            let text = ir::dynamic_sql::run_pieces(run, sql, dialect);
                            if !choices.contains(&text) {
                                choices.push(text);
                            }
                        }
                        let pieces = match choices.len() {
                            1 => choices.pop().unwrap_or_default(),
                            _ => vec![ir::dynamic_sql::TextPiece::Choice {
                                at: exec.args_span.unwrap_or(exec.span),
                                choices,
                            }],
                        };
                        let may_not_run = unknown || names.len() > running.len();
                        (running.into_iter().next(), may_not_run, pieces)
                    }
                    // None that runs text, or several that run theirs in
                    // places of their own: which runs is not read.
                    false => (None, false, pieces),
                }
            }
            None => (None, false, pieces),
        };
        let texts = assigned.spliced(&pieces, scope, &mut Vec::new());
        let known = texts.as_ref().is_some_and(SplicedTexts::known);
        Self {
            step,
            stmt,
            scope,
            pieces,
            namespace,
            run,
            may_not_run,
            texts,
            known,
        }
    }

    /// The pieces of the text it runs where it calls a routine by value and
    /// every routine the value may name runs SQL text in one place: the
    /// statement runs that text, and calls no routine.
    pub fn text_alone(&self) -> Option<&[ir::dynamic_sql::TextPiece]> {
        (self.run.is_some() && !self.may_not_run).then_some(self.pieces.as_slice())
    }

    /// Where it is written.
    pub fn owner(&self) -> lexer::token::Span {
        self.stmt.span()
    }

    /// The scope its variables are read in.
    pub fn scope(&self) -> VariableScope {
        self.scope
    }

    /// Whether the text it runs is read along the script's paths: a
    /// variable is written raw in it, and each path holds the text it was
    /// last given.
    pub fn along_paths(&self) -> bool {
        writes_variable_text(&self.pieces)
    }
}

/// The steps, before the texts statements run are read into them, and what
/// [`settle_runs`] reads them against, kept to settle them again.
pub struct SettleBase {
    pub steps: Vec<StatementStep>,
    pub pending: Vec<PendingStep>,
    pub keys: StaticKeys,
    pub named: std::collections::BTreeMap<IdentKey, Vec<usize>>,
    pub routines: usize,
}

/// The texts a run that writes a variable's text in is read with
/// ([`settle_runs`]).
#[derive(Clone, Copy)]
pub enum TextsOf<'p> {
    /// Those its variables are ever assigned.
    Assignments,
    /// The one the statement writes, its variables not known: the script's
    /// paths are walked next, and say which they hold.
    PathsNext,
    /// Those the script's paths reach it with, by its step.
    Paths(&'p std::collections::BTreeMap<usize, Vec<Vec<ir::dynamic_sql::TextPiece>>>),
}

/// What [`settle_runs`] reads and settles.
pub struct SettleInputs<'a> {
    pub steps: &'a mut Vec<StatementStep>,
    pub pending: Vec<PendingStep>,
    pub keys: &'a mut StaticKeys,
    pub reading: &'a mut DynamicBodies,
    pub text_starts: &'a mut std::collections::BTreeMap<(u32, u32), TextStart>,
    pub routine_order: &'a SpanOrder,
    pub named: &'a std::collections::BTreeMap<IdentKey, Vec<usize>>,
    pub holders: &'a [Option<usize>],
    /// What a run of each routine leaves its caller.
    pub leaves: &'a [Leaves],
    pub routines: usize,
    /// The routines the scripts run before leave in force.
    pub carried: &'a dyn CarriedInto,
    pub sql: &'a str,
    pub dialect: &'a dyn dialect::Dialect,
}

/// The steps of `inputs` with the SQL text each of `runs` runs read: where
/// `texts_of` gives its step, the texts the script's paths reach it with,
/// each alone, as a path that reaches it with a variable unassigned holds a
/// value not known there; where they do not, or hold one not known that the
/// flow-insensitive reading knows, the texts that reading gives; else the
/// text as written. Then what each statement's text calls,
/// defines and puts in force, and the steps resolved against the routines
/// ([`resolve_steps`]).
pub fn settle_runs(
    runs: &[PreparedRun<'_>],
    texts_of: TextsOf<'_>,
    inputs: SettleInputs<'_>,
) -> ScriptTouches {
    let SettleInputs {
        steps,
        mut pending,
        keys,
        reading,
        text_starts,
        routine_order,
        named,
        holders,
        leaves,
        routines,
        carried,
        sql,
        dialect,
    } = inputs;
    for held in runs {
        let (Some(effect_step), Some(pending_step)) =
            (steps.get_mut(held.step), pending.get_mut(held.step))
        else {
            continue;
        };
        reading.spend_as(budget_scope_in(routine_order, held.stmt.span()));
        if let Some(run) = &held.run {
            // The value names a routine that runs SQL text: the
            // statement runs it as that routine does.
            effect_step.text_keeps = text_session_kept(dialect.script_flow().run_session, run);
            effect_step.text_may_not_run = held.may_not_run;
            pending_step.text_run = Some(held.stmt.span());
            pending_step.runs = pending_step
                .runs
                .map(|_| crate::statement_runs::ContextKind::Dynamic);
            let start = match text_place(run) {
                ir::dynamic_sql::RunPlace::Session => Some(TextStart::Caller),
                ir::dynamic_sql::RunPlace::SessionDatabase(database) => {
                    Some(TextStart::Database(database))
                }
                ir::dynamic_sql::RunPlace::Elsewhere => None,
            };
            if let Some(start) = start {
                let span = held.stmt.span();
                text_starts.insert((span.start, span.end), start);
            }
        }
        if held.pieces.is_empty() {
            continue;
        }
        // Past what one reading holds, the text as the statement writes
        // it, which its first reading read.
        let along = match texts_of {
            TextsOf::PathsNext if held.along_paths() => Some((vec![held.pieces.clone()], true)),
            TextsOf::PathsNext | TextsOf::Assignments => None,
            TextsOf::Paths(paths) => paths
                .get(&held.step)
                .filter(|texts| !held.known || !texts.iter().any(|text| writes_variable_text(text)))
                .map(|texts| (texts.clone(), false)),
        };
        let (texts, none_yet) = along.unwrap_or_else(|| {
            let assigned = held.texts.as_ref().map(SplicedTexts::each);
            (assigned.unwrap_or_else(|| vec![held.pieces.clone()]), true)
        });
        if held.run.is_none() && none_yet && texts.iter().all(|text| *text == held.pieces) {
            continue;
        }
        let texts = match texts.iter().all(|text| held_text_read(text)) {
            true => texts,
            false => vec![held.pieces.clone()],
        };
        // The walk reads its statements where it runs them, and a call may
        // bind the whole text of a variable it runs.
        let set = reading
            .read_statement_texts(held.stmt.span(), &texts, none_yet, sql, BuiltSteps::Kept)
            .lasting(effect_step.text_keeps);
        effect_step.walks = reading.walks_of(held.stmt.span());
        let mut namespace = held.namespace.clone();
        if !set.is_empty() {
            namespace.follow(set);
        }
        effect_step.namespace = (!namespace.is_empty()).then(|| Box::new(namespace));
    }
    // What the SQL text each statement runs, read, calls, defines and puts
    // in force; text not read calls, defines and puts in force nothing.
    let mut text_routines: Vec<DefinedInText> = Vec::new();
    for (at, pending_step) in pending.iter_mut().enumerate() {
        let Some(read) = pending_step
            .text_run
            .and_then(|span| reading.text_calls(span))
        else {
            continue;
        };
        // A session variable the text assigns holds, after it, a value
        // the statement does not write.
        if let Some(step) = steps.get_mut(at) {
            for key in &read.session {
                let Some(id) = keys.variables.intern((VariableScope::Session, key.clone())) else {
                    continue;
                };
                if !step
                    .assigned
                    .iter()
                    .any(|assigned| assigned.variable.0 == id)
                {
                    step.assigned.push(StepAssignment {
                        variable: VarId(id),
                        pieces: None,
                        rows: ir::dynamic_sql::SelectedRows::One,
                        by_text: true,
                        argument: None,
                        marked: false,
                    });
                }
            }
        }
        pending_step.text_read = true;
        // What text run elsewhere calls, defines and puts in force is none
        // of this session's.
        if steps
            .get(at)
            .is_some_and(StatementStep::runs_text_elsewhere)
        {
            continue;
        }
        pending_step.text_table_called = read.table_called.clone();
        pending_step.text_called = read.called.clone();
        pending_step.text_executes = read.executes.clone();
        pending_step.text_rights = read.rights.clone();
        let before = text_routines.len();
        // A routine a text routine's body defines is one of the text's, by
        // its place among the text's routines.
        let in_script = |of: &std::sync::Arc<StaticKeys>, place: RoutinePlace| {
            let place = place.script()?;
            read.routines
                .iter()
                .position(|other| std::sync::Arc::ptr_eq(&other.keys, of) && other.place == place)
                .map(|at| RoutinePlace::Text(before + at))
        };
        text_routines.extend(read.routines.iter().map(|routine| {
            DefinedInText {
                name: routine.name.clone(),
                touches: routine
                    .touches
                    .rekeyed(&routine.keys, keys, |place| in_script(&routine.keys, place)),
                leaves: routine.leaves,
                origin: TextOrigin {
                    keys: std::sync::Arc::clone(&routine.keys),
                    place: routine.place,
                },
            }
        }));
        if let Some(step) = steps.get_mut(at) {
            step.text_routines = before..text_routines.len();
        }
        pending_step.in_text = read
            .in_force
            .iter()
            .map(|body| body.placed(before))
            .collect();
    }
    // What each statement runs, now that every routine is known, and what
    // each routine may change where it runs.
    let carried = carried.read_into(keys);
    let in_text = reading.reads_text();
    resolve_steps(
        steps,
        pending,
        named,
        &text_routines,
        &carried,
        holders,
        leaves,
        routines,
        keys,
        in_text,
        dialect.script_flow().scheduled_bodies,
        dialect.script_flow().run_session.routine_body,
    )
}

/// The routine a T-SQL `EXEC @p …` calls by value: the variable whose value
/// names it, and the `EXEC`.
pub(super) struct ValueTarget<'s> {
    pub(super) variable: FlowVariable,
    pub(super) exec: &'s ast::AstMssqlExec,
}
