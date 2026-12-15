// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The fold's domain on the path driver ([`ContextDomain`]).

use crate::context_fold::bodies::{
    sp_renamed_to, BodyChange, BodyChangeKind, BodyKey, BodyKind, BodyRenamedTo, BodyWritten,
    Identity, KeyOn, Replaces, TriggerScope, Unkeyed, WrittenOn, WrittenOrder,
};
use crate::context_fold::held_texts::{
    held_string, held_text_pieces, splice_variables, HeldId, HeldPiece, HeldText,
};
use crate::context_fold::hooks::{
    definition_event, hook_views_of, sp_renames, written_table, DatabaseIs, DefinitionEvent,
    FilledWrite, HookOrder, RunsAt, TouchWrite,
};
use crate::context_fold::in_force::{
    filled_identity, CallResolution, DroppedRoutine, InForce, LaterRoutines, RenamedTo,
    RoutineChange, RoutineKey, RoutineName, RoutinePlace,
};
use crate::context_fold::keys::{
    rule_identity, rule_key, BodyId, PathKeys, PrincipalId, RuleId, RuleKey, StaticKeys, TableId,
    TextSets, TextsId, VarId,
};
use crate::context_fold::namespace::{use_namespace, NamespaceSet, Naming, PartSet, PendingUse};
use crate::context_fold::objects::PropertyChangeKind;
use crate::context_fold::path_state::{
    one_text, routines_union, Before, CallReadings, ClauseValue, ContextState, HookIn, HookPlace,
    JobEnd, LocalEnd, PathContext, PathSession, PathTexts, Routines, RunningJob, TextBodyIn,
    TextCallResolutions, UsedNamespace, SPLICED_TEXT_CHOICES,
};
use crate::context_fold::steps::{
    ArgumentNull, Awaited, CallReach, JobOf, PassedBack, PathClause, StatementStep, StepAssignment,
    StepCall, StepObjects, StepParameter, TextSteps, WholeRun,
};
use crate::context_fold::touches::{weaker_rights, CarriedBody, Leaves, RoutineTouches};
use crate::context_fold::variables::{FlowVariable, VariableNames, VariableScope};
use crate::context_fold::{CallDepth, ScriptContextFold};
use crate::dynamic_bodies::{run_text_place, DecodedLiterals, JoinedRun};
use crate::relations::triggers::HookRun;
use crate::routines::{routine_parts_identity, signatures_may_match, BoundArgument, ParamType};
use crate::{dialect, driver, facts, ir, IdentKey};

/// The first ordinal of the sites of the triggers and rules a statement's
/// writes run ([`ContextDomain::hook_requests`]): past every call's.
const HOOK_ORDINALS: u32 = 1 << 20;

/// Rounds of a body's changes run with no context opened for it
/// ([`ContextDomain::put_bodies`]) joined before the texts they build are
/// widened.
const BODY_CHANGE_ROUNDS: u32 = 8;

/// The script context along a script's paths: the session's role and
/// namespace, the texts its variables hold, its network rules, principals
/// and table properties, and the bodies in force that run with no call. A
/// routine's body is read in its definition context, whose changes stay in
/// it and which knows none of the objects its caller leaves; a `DO`
/// block's where it is written, whose end the statement after it sees.
pub(super) struct ContextDomain<'f> {
    pub(super) fold: &'f ScriptContextFold,
    pub(super) sql: &'f str,
    pub(super) dialect: &'f dyn dialect::Dialect,
    pub(super) names: VariableNames<'f>,
    pub(super) entry: PathContext,
    pub(super) rollback: dialect::SessionRollback,
    pub(super) trigger_names: dialect::TriggerNames,
    pub(super) scheduled: dialect::ScheduledBodies,
    /// What a body a statement runs keeps of its changes to the session.
    pub(super) run_session: dialect::RunSession,
    pub(super) keys: PathKeys,
    /// The sets of texts variables may hold, each once.
    pub(super) sets: TextSets,
    /// The texts variables hold, each once.
    pub(super) held: Vec<HeldText>,
    pub(super) interned: std::collections::HashMap<Vec<HeldPiece>, HeldId>,
    /// The pieces of the SQL text each statement of these, by its step,
    /// runs through a variable ([`ScriptContextFold::read_paths`]).
    pub(super) runs: &'f std::collections::BTreeMap<usize, Vec<ir::dynamic_sql::TextPiece>>,
    /// The texts each of `runs` may run, over every path that reaches it.
    pub(super) run_texts: std::collections::BTreeMap<usize, PathTexts>,
    /// What each call of each statement, by its step, may run over every
    /// path and context that reaches it ([`StatementStep::routine_calls`]).
    pub(super) resolved: std::collections::BTreeMap<usize, Vec<CallResolution>>,
    /// The same, of the routines in force at each call alone: a body read
    /// where it is defined runs none put in force after it there
    /// ([`driver::ScriptDomain::callees`]).
    pub(super) callee_resolved: std::collections::BTreeMap<usize, Vec<CallResolution>>,
    /// The statement whose SQL text the walk reads now.
    pub(super) holder: Option<TextHolder>,
    /// The state each statement whose calls open contexts, and which sets
    /// session parts or variables itself, began in, by its position.
    pub(super) began: std::collections::HashMap<driver::Position, PathContext>,
    /// The routines each call site may run that no context there walks, by
    /// the site ([`Unwalked`]).
    pub(super) unwalked: std::collections::HashMap<driver::Site, Unwalked>,
    /// How the walk read each call of each statement, by its step
    /// ([`PathsRead::readings`]): where no context walks it.
    pub(super) readings: std::collections::BTreeMap<usize, Vec<CallReadings>>,
    /// The parameters each call site binds for each routine a context
    /// there runs, by the site and the routine's place.
    pub(super) bindings: std::collections::HashMap<(driver::Site, RoutinePlace), Vec<Binding>>,
    /// The routines a call in a body read where it is defined may run
    /// besides those in force at the call ([`ScriptContextFold::resolve_in`]).
    pub(super) later: std::sync::Arc<LaterRoutines>,
    /// Each such call the settled walk reached, as it resolved it.
    pub(super) unseen: Vec<UnseenCall>,
    /// The bodies each statement, by its position, defines, gives a new
    /// body or starts, on any path: none runs at that statement.
    pub(super) put_in_force:
        std::collections::HashMap<driver::Position, std::collections::BTreeSet<u32>>,
    /// What of the session the routines the statements of SQL text run (the
    /// triggers and rules their writes run, the routines their calls run)
    /// may change past the text, by the position of the statement running
    /// it: the Dynamic context's end gives it to that statement.
    pub(super) text_carried: std::collections::HashMap<driver::Position, RoutineTouches>,
    /// The routines the calls of the statements of SQL text each statement,
    /// by its step, runs may run, as the walk resolved each where it read
    /// the text ([`Self::text_statement`]).
    pub(super) text_resolved:
        std::collections::HashMap<usize, std::collections::BTreeSet<RoutinePlace>>,
    /// What each statement, by its text and span, does to a definition, as
    /// a database's or the server's trigger, or an event trigger, sees it.
    pub(super) definition_events:
        std::cell::RefCell<std::collections::HashMap<(usize, u32, u32), Option<DefinitionEvent>>>,
    /// The routines the triggers and rules SQL text put in force ran at each
    /// statement of the script, by its step, at its own writes and at those
    /// of the SQL text it runs ([`PathsRead::text_fired`]).
    pub(super) text_fired:
        std::collections::BTreeMap<usize, std::collections::BTreeSet<RoutinePlace>>,
    /// The place in the fold's `text_steps` of the statements of each text,
    /// by the address of its text ([`Self::text_steps`]).
    pub(super) texts_at: std::collections::HashMap<usize, usize>,
    /// A trigger or a rule may be in force at some point of the run: the
    /// scripts before left one, a routine carried from them, a statement
    /// or SQL text the fold reads puts a body in force. Where none may,
    /// no write or change of one is a point a run of a body reads apart
    /// ([`Piece::Write`], [`Piece::Hooks`]).
    pub(super) hooks_possible: bool,
    /// The statements of the script past the bound on the identities a run
    /// holds apart: read in part, by where they start.
    pub(super) read_in_part: std::collections::BTreeSet<u32>,
    /// The body each trigger or rule context the walk asked for runs, by its
    /// site ([`Self::hook_requests`]).
    pub(super) hook_sites: std::cell::RefCell<std::collections::HashMap<driver::Site, Fired>>,
}

/// A routine a trigger or a rule in force runs ([`ContextDomain::hooks_fired`]):
/// what of the session it keeps (`None` for a body run in a session of its
/// own), and whether SQL text put the body in force.
#[derive(Debug, Clone, Copy)]
pub(super) struct Fired {
    routine: RoutinePlace,
    kept: Option<dialect::SessionChangesKept>,
    by_text: bool,
    /// Every path to the write holds its hook in force; else it runs on
    /// some paths alone.
    surely: bool,
    /// The round of writes that ran it: those of one round, where the
    /// dialect states no order, run in any.
    round: usize,
    /// Where in its round's statement it runs ([`crate::catalog::HookView::phase`]):
    /// those of one phase run in an order the dialect may not state.
    phase: u8,
    /// The trigger or rule in force that runs it, where one does.
    body: Option<BodyId>,
}

/// The routines a call site may run that no context there walks
/// ([`ContextDomain::unwalked`]): the context with no body at the site runs
/// one of them ([`ContextDomain::summarised_call`]).
#[derive(Debug, Clone)]
pub(super) struct Unwalked {
    routines: Vec<RoutinePlace>,
    /// What of their changes reach past the call.
    leaves: Leaves,
    /// It may run none of the routines the run reads.
    absent: bool,
}

/// What [`ContextDomain::run_in_place`] runs statements of: the script, or
/// SQL text, by each statement's place among the text's (`at`, by its
/// address), what the routines they run may change gathered in `carried`.
pub(super) enum InPlace<'f> {
    Script,
    Text {
        text: &'f TextSteps,
        at: std::collections::HashMap<usize, usize>,
        carried: RoutineTouches,
    },
}

impl<'f> InPlace<'f> {
    /// The statements of `text`, each at its place among the text's.
    fn text(text: &'f TextSteps) -> Self {
        let mut flat = Vec::new();
        for stmt in &text.body.script.stmts {
            crate::flatten::flatten_statement_tree(stmt, None, &mut flat);
        }
        Self::Text {
            text,
            at: flat
                .iter()
                .enumerate()
                .map(|(index, (stmt, _))| (*stmt as *const crate::ast::AstStmt as usize, index))
                .collect(),
            carried: RoutineTouches::default(),
        }
    }
}

/// A call in a body read where it is defined, as the walk resolved it
/// ([`ContextDomain::unseen`]).
#[derive(Debug, Clone)]
pub(super) struct UnseenCall {
    /// Where the body's outermost definition starts.
    defined: Option<u32>,
    name: facts::reasoning::TableIdentity,
    routines: std::collections::BTreeSet<RoutinePlace>,
}

/// The statement of the script whose SQL text the walk reads now
/// ([`ContextDomain::holder`]).
#[derive(Debug, Clone, Copy)]
pub(super) struct TextHolder {
    step: usize,
    /// Its position.
    site: driver::Position,
    start: u32,
    /// The walk reads the text from the state ([`bound_run`]): it applied
    /// none of the text's effect at the statement.
    bound: bool,
}

/// A parameter of a routine a call runs, bound to the text of the call's
/// argument, or of its `DEFAULT`, where the statement began
/// ([`ContextDomain::bindings`]).
#[derive(Debug, Clone)]
pub(super) struct Binding {
    variable: VarId,
    texts: PathTexts,
    /// The variables the argument reads, with what each held where the
    /// statement began: where one holds other texts at the call, the
    /// argument may have been read either side of that change.
    reads: Vec<(VarId, Option<PathTexts>)>,
}

impl<'f> ContextDomain<'f> {
    fn text_of(&self, id: HeldId) -> Option<String> {
        held_string(
            &self.held,
            id,
            self.sql,
            self.dialect,
            &mut DecodedLiterals::new(),
        )
    }

    /// Whether the text `id` is built from a variable's text: computed, not
    /// written.
    fn built_from_variable(&self, id: HeldId) -> bool {
        self.held.get(id.0).is_some_and(|text| {
            text.pieces.iter().any(|piece| match piece {
                HeldPiece::Held { .. } => true,
                HeldPiece::Literal(_) | HeldPiece::Decoded(_) | HeldPiece::Break => false,
            })
        })
    }

    /// Each variable of `joined`, a loop head's state, whose texts grew
    /// past `previous`'s by a computed text made not known, in the ends of
    /// its jobs too: a value a loop computes from its own grows with each
    /// pass. Written literals are the script's, finite, and kept.
    fn widen_texts(&self, previous: &PathContext, joined: &mut PathContext) {
        let grown: Vec<VarId> = joined
            .variables
            .iter()
            .filter_map(|(id, texts)| {
                let now = match texts {
                    PathTexts::Held(now) => *now,
                    PathTexts::Unknown => return None,
                };
                let before: std::collections::BTreeSet<HeldId> = match previous.variables.get(id) {
                    Some(PathTexts::Held(before)) => self.sets.texts(*before).into_iter().collect(),
                    Some(PathTexts::Unknown) | None => std::collections::BTreeSet::new(),
                };
                self.sets
                    .texts(now)
                    .into_iter()
                    .any(|text| !before.contains(&text) && self.built_from_variable(text))
                    .then_some(*id)
            })
            .collect();
        for id in grown {
            joined.variables.insert(id, PathTexts::Unknown);
        }
        let jobs: Vec<(JobOf, RunningJob)> = joined
            .jobs
            .iter()
            .filter_map(|(of, job)| {
                let (now, before) =
                    match (&job.end, previous.jobs.get(of).map(|before| &before.end)) {
                        (JobEnd::Ended(now), Some(JobEnd::Ended(before))) => (now, before),
                        (JobEnd::Ended(_), Some(JobEnd::Starting | JobEnd::NotKnown) | None)
                        | (JobEnd::Starting | JobEnd::NotKnown, Some(_) | None) => return None,
                    };
                let mut end = (**now).clone();
                self.widen_texts(before, &mut end);
                Some((
                    of.clone(),
                    RunningJob {
                        end: JobEnd::Ended(std::sync::Arc::new(end)),
                        ..job.clone()
                    },
                ))
            })
            .collect();
        for (of, job) in jobs {
            joined.jobs.insert(of, job);
        }
    }

    /// The one text the set `id` holds.
    fn set_text(&self, id: TextsId) -> Option<String> {
        one_text(
            self.sets
                .texts(id)
                .into_iter()
                .map(|held| self.text_of(held)),
        )
    }

    fn intern(&mut self, text: HeldText) -> HeldId {
        if let Some(id) = self.interned.get(&text.pieces) {
            return *id;
        }
        let id = HeldId(self.held.len());
        self.interned.insert(text.pieces.clone(), id);
        self.held.push(text);
        id
    }

    /// The texts `pieces`, written in `scope`, make where the variables
    /// hold what `before` says: one per choice of each variable's texts; a
    /// variable written whole, the texts it holds. `text`: the SQL text the
    /// script runs that `pieces` index, its literals decoded from it;
    /// `None` where they index the script.
    fn splice(
        &mut self,
        before: &PathContext,
        scope: VariableScope,
        pieces: &[ir::dynamic_sql::TextPiece],
        text: Option<&str>,
    ) -> PathTexts {
        use ir::dynamic_sql::TextPiece;
        let names = self.names_in(text);
        let held_by = |name: &crate::lexer::token::Span, session: bool| {
            names.variable(scope, name, session).and_then(|variable| {
                let id = self.fold.static_keys.variables.id(&variable)?;
                Some((variable, before.variables.get(&VarId(id))))
            })
        };
        let flat = ir::dynamic_sql::flattened(pieces);
        if let [TextPiece::Variable {
            name,
            session,
            quoting: ir::dynamic_sql::HoleQuoting::Raw,
            ..
        }] = flat.as_slice()
        {
            if let Some((_, Some(PathTexts::Held(ids)))) = held_by(name, *session) {
                return PathTexts::Held(*ids);
            }
        }
        let mut written: Vec<(FlowVariable, Vec<HeldId>)> = Vec::new();
        for piece in flat {
            let (name, session_marked) = match piece {
                TextPiece::Variable { name, session, .. } => (name, session),
                TextPiece::Literal(_)
                | TextPiece::QuotedLiteral(_)
                | TextPiece::TemplateText { .. }
                | TextPiece::Verbatim(_)
                | TextPiece::Value { .. }
                | TextPiece::Rewritten { .. }
                | TextPiece::Choice { .. }
                | TextPiece::Break => continue,
            };
            let Some((variable, held)) = held_by(name, *session_marked) else {
                continue;
            };
            if written.iter().any(|(seen, _)| *seen == variable) {
                continue;
            }
            match held {
                Some(PathTexts::Held(ids)) => written.push((variable, self.sets.texts(*ids))),
                Some(PathTexts::Unknown) | None => {}
            }
        }
        // The texts it computes from the variables' are one per choice of
        // each one's texts: a bound on the work, past which the text is
        // computed and not known.
        let choices = written
            .iter()
            .try_fold(1usize, |n, (_, ids)| n.checked_mul(ids.len()));
        let Some(choices) = choices.filter(|n| *n <= SPLICED_TEXT_CHOICES) else {
            return PathTexts::Unknown;
        };
        let mut out = std::collections::BTreeSet::new();
        for choice in 0..choices {
            let mut rest = choice;
            let mut picked: std::collections::BTreeMap<FlowVariable, HeldId> =
                std::collections::BTreeMap::new();
            for (variable, ids) in &written {
                let len = ids.len().max(1);
                if let Some(id) = ids.get(rest % len) {
                    picked.insert(variable.clone(), *id);
                }
                rest /= len;
            }
            let spliced = splice_variables(
                pieces.to_vec(),
                scope,
                |variable| picked.get(&variable).copied(),
                &self.held,
                names,
            );
            let spliced = match text {
                Some(text) => self.decoded_in(text, spliced),
                None => spliced,
            };
            out.insert(self.intern(spliced));
        }
        self.sets.of(out)
    }

    /// The names of the variables `text` writes, of SQL text the script
    /// runs; `None`: the script's.
    fn names_in<'t>(&self, text: Option<&'t str>) -> VariableNames<'t>
    where
        'f: 't,
    {
        match text {
            Some(sql) => VariableNames {
                sql,
                session_variables: self.names.session_variables,
            },
            None => self.names,
        }
    }

    /// `spliced`, whose literals are of the SQL text `text`, with each
    /// literal decoded from it: text the script does not write.
    fn decoded_in(&self, text: &str, spliced: HeldText) -> HeldText {
        let mut decoded = DecodedLiterals::new();
        HeldText {
            pieces: spliced
                .pieces
                .into_iter()
                .map(|piece| match piece {
                    HeldPiece::Literal(part) => {
                        let joined = JoinedRun::of(text, &[part], self.dialect, &mut decoded);
                        match joined.places.own.len() == 1 {
                            true => HeldPiece::Decoded(joined.text.into()),
                            false => HeldPiece::Break,
                        }
                    }
                    HeldPiece::Decoded(_) | HeldPiece::Break | HeldPiece::Held { .. } => piece,
                })
                .collect(),
        }
    }

    /// The texts the variable of `assigned`, whose value writes `pieces` in
    /// `scope`, holds after its statement where the variables hold what
    /// `before` says. A `SELECT` that assigns it for each row it gives may
    /// give none, which leaves the text it held, or many, each built on the
    /// last: a value built from its own earlier value written first is the
    /// text the first row gives then text not known; built from it
    /// elsewhere, none known.
    fn assigned_texts(
        &mut self,
        before: &PathContext,
        scope: VariableScope,
        assigned: &StepAssignment,
        pieces: &[ir::dynamic_sql::TextPiece],
        text: Option<&str>,
    ) -> PathTexts {
        use ir::dynamic_sql::TextPiece;
        match assigned.rows {
            ir::dynamic_sql::SelectedRows::One => return self.splice(before, scope, pieces, text),
            ir::dynamic_sql::SelectedRows::Each => {}
        }
        let own = self.fold.static_keys.variables.key(assigned.variable.0);
        let names = self.names_in(text);
        let names_own = |piece: &TextPiece| match piece {
            TextPiece::Variable { name, session, .. } => {
                own.is_some() && names.variable(scope, name, *session).as_ref() == own
            }
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => false,
        };
        let first_own = pieces.first().filter(|piece| names_own(piece)).cloned();
        let built = ir::dynamic_sql::flattened(pieces)
            .into_iter()
            .any(names_own);
        let each = match (first_own, built) {
            (Some(_), true) => {
                let mut rows = pieces.to_vec();
                rows.push(TextPiece::Break);
                self.splice(before, scope, &rows, text)
            }
            (None, true) => PathTexts::Unknown,
            (Some(_) | None, false) => self.splice(before, scope, pieces, text),
        };
        let kept = before.variables.get(&assigned.variable);
        self.sets.join(kept, Some(&each))
    }

    /// What the `USE` `pending` at `start` sets, read under the values in
    /// force there.
    fn used(&self, before: &PathContext, start: u32, pending: &PendingUse) -> UsedNamespace {
        let (values, bound) = self.fold.values_in(before, start, |id| self.set_text(id));
        let _values = ir::statement_values::StatementValues::enter(values, bound);
        match ir::utils::identifier_string_name(&pending.text) {
            Some(name) => {
                let parts: Vec<facts::IdentName> = ir::lower_ddl::split_qualified(&name)
                    .iter()
                    .map(|part| {
                        facts::IdentName::plain_as(
                            part.as_str(),
                            crate::dialect::NameKind::Relation,
                        )
                    })
                    .collect();
                let (db, schema) = use_namespace(
                    pending.kind,
                    &parts,
                    pending.schema_after_catalog,
                    pending.database_level,
                );
                (db.map(PartSet::To), schema.map(PartSet::To))
            }
            None => (Some(PartSet::Unknown), Some(PartSet::Unknown)),
        }
    }

    /// The routine `written` names in a statement at `start` where the paths
    /// hold `before`, each part it leaves out the session's there, and
    /// whether it surely names one.
    fn routine_named(
        &self,
        before: &PathContext,
        written: &facts::reasoning::TableIdentity,
        start: u32,
    ) -> (facts::reasoning::TableIdentity, Identity) {
        self.fold.routine_named_in(before, written, start)
    }

    /// The routines in force after `change`, made by a statement at `start`
    /// where the paths held `before`, in `live`. A definition is in force
    /// under its identity, and any other it may be may be gone; a `DROP`
    /// ends each routine it surely names, and any other it may name may be
    /// gone. `scope`: where the variables the statement writes live, for one
    /// of the script; `None` for SQL text, whose variables the walk reads
    /// none of.
    fn change_routines(
        &self,
        live: &mut PathContext,
        before: &PathContext,
        change: &RoutineChange,
        start: u32,
        scope: Option<VariableScope>,
    ) {
        match change {
            RoutineChange::Define {
                place,
                written,
                signature,
                replaces,
            } => {
                let (name, identity) = self.routine_named(before, written, start);
                let key = RoutineKey {
                    name: RoutineName::of(&name),
                    signature: signature.clone(),
                    identity,
                };
                let defined: Routines = [*place].into_iter().collect();
                let standing = live.routines.get(&key);
                let entry = match replaces {
                    Replaces::ThatInForce => {
                        let named = key.name.identity();
                        live.routines_may_go(|other| {
                            *other != key && other.may_be(&named, signature.as_deref())
                        });
                        // It replaces the object standing under its identity.
                        let replaced = live
                            .routines
                            .get(&key)
                            .map(|standing| routines_union(&standing.routines, &standing.replaced))
                            .unwrap_or_else(|| std::iter::empty().collect());
                        InForce {
                            routines: defined,
                            absent: false,
                            replaced,
                        }
                    }
                    // Refused where a routine of its identity stands, which
                    // stays (PostgreSQL 16: "already exists with same
                    // argument types"; SQL Server, MySQL and Snowflake
                    // refuse an existing name or signature alike). A routine
                    // it may only name stands either way.
                    Replaces::Nothing => match standing {
                        Some(standing) if !standing.absent => return,
                        Some(standing) => InForce {
                            routines: routines_union(&standing.routines, &defined),
                            absent: false,
                            replaced: std::sync::Arc::clone(&standing.replaced),
                        },
                        None => InForce {
                            routines: defined,
                            absent: false,
                            replaced: std::iter::empty().collect(),
                        },
                    },
                };
                live.routines.insert(key, entry);
                // It runs with its definition's rights.
                live.rights.remove(place);
            }
            RoutineChange::Rename {
                from,
                signature,
                signature_read,
                to,
            } => {
                let (name, identity) = self.routine_named(before, from, start);
                let signature = signature.as_deref();
                // A name a variable's text writes: each it may hold there, a
                // move to one of several, or to one not known, not sure.
                let (values, unknown) = match to {
                    RenamedTo::Value((from_byte, to_byte)) => {
                        let span = crate::lexer::token::Span {
                            start: *from_byte,
                            end: *to_byte,
                        };
                        let id = scope
                            .and_then(|scope| self.names.variable(scope, &span, false))
                            .and_then(|variable| self.fold.static_keys.variables.id(&variable))
                            .map(VarId);
                        // Each text read as a literal `newname` is.
                        let (texts, unknown) = self.variable_texts(before, id);
                        let names: Vec<RoutineName> =
                            texts.iter().map(|text| sp_renamed_to(text)).collect();
                        (names, unknown)
                    }
                    RenamedTo::Name(_) | RenamedTo::Schema(_) | RenamedTo::NotRead => {
                        (Vec::new(), false)
                    }
                };
                let one = values.len() == 1 && !unknown;
                let moved: Vec<(RoutineKey, InForce, bool)> = live
                    .routines
                    .iter()
                    .filter(|(key, _)| key.may_be(&name, signature))
                    .map(|(key, entry)| {
                        let sure = *signature_read && key.surely_named(&name, identity, signature);
                        (key.clone(), entry.clone(), sure)
                    })
                    .collect();
                for (key, entry, sure) in moved {
                    match sure {
                        true => {
                            live.routines.remove(&key);
                        }
                        false => live.routines_may_go(|other| *other == key),
                    }
                    // Moved to a name not read, it answers no name the run
                    // knows.
                    if let Some(name) = to.of(&key.name) {
                        live.move_in(RoutineKey { name, ..key }, entry, sure);
                        continue;
                    }
                    for value in &values {
                        let moved = RoutineKey {
                            name: value.over(&key.name),
                            ..key.clone()
                        };
                        live.move_in(moved, entry.clone(), sure && one);
                    }
                }
            }
            // A routine named by a value not known is none the run knows by
            // name.
            RoutineChange::MoveAny => {}
            // Each routine it surely names has the new rights; any other it
            // may name, either.
            RoutineChange::Rights {
                from,
                signature,
                signature_read,
                rights,
            } => {
                let (name, identity) = self.routine_named(before, from, start);
                let signature = signature.as_deref();
                let named: Vec<(RoutinePlace, bool)> = live
                    .routines
                    .iter()
                    .filter(|(key, _)| key.may_be(&name, signature))
                    .flat_map(|(key, entry)| {
                        let sure = *signature_read && key.surely_named(&name, identity, signature);
                        entry.routines.iter().map(move |place| (*place, sure))
                    })
                    .collect();
                for (place, sure) in named {
                    let now = match sure {
                        true => *rights,
                        false => weaker_rights(self.rights_of(live, place), *rights),
                    };
                    live.rights.insert(place, now);
                }
            }
            RoutineChange::Drop(dropped) => {
                for routine in dropped {
                    let (written, signature, every) = match routine {
                        DroppedRoutine::Named {
                            written,
                            signature,
                            every,
                        } => (written, signature, every),
                        // A name not read drops no routine known by name.
                        DroppedRoutine::Unread => continue,
                    };
                    let (name, identity) = self.routine_named(before, written, start);
                    let signature = signature.as_deref();
                    let by_signature: Vec<RoutineKey> = live
                        .routines
                        .keys()
                        .filter(|key| key.surely_named(&name, identity, signature))
                        .cloned()
                        .collect();
                    // Looked up both ways too: by the types of every
                    // argument, each definition's own.
                    let every = every.as_deref();
                    let by_every: Vec<RoutineKey> = live
                        .routines
                        .iter()
                        .filter(|(key, entry)| {
                            every.is_some_and(|every| {
                                key.surely_named(&name, identity, None)
                                    && entry.routines.iter().all(|place| {
                                        self.every_type(*place).as_deref() == Some(every)
                                    })
                            })
                        })
                        .map(|(key, _)| key.clone())
                        .collect();
                    // Two procedures found two ways: the `DROP` fails.
                    let ended = match (by_signature.is_empty(), by_every.is_empty()) {
                        (false, false) if by_signature != by_every => Vec::new(),
                        (false, _) => by_signature,
                        (true, _) => by_every,
                    };
                    for key in ended {
                        live.routines.remove(&key);
                    }
                    let may_every: Vec<RoutineKey> = live
                        .routines
                        .iter()
                        .filter(|(key, entry)| {
                            every.is_some_and(|every| {
                                key.may_be(&name, None)
                                    && entry.routines.iter().any(|place| {
                                        self.every_type(*place)
                                            .is_none_or(|own| signatures_may_match(&own, every))
                                    })
                            })
                        })
                        .map(|(key, _)| key.clone())
                        .collect();
                    live.routines_may_go(|key| {
                        key.may_be(&name, signature) || may_every.contains(key)
                    });
                }
            }
        }
    }

    /// The types of every argument of the script's routine at `place`, as
    /// its definition writes them; `None` for one SQL text defines, or where
    /// a type is not written.
    fn every_type(&self, place: RoutinePlace) -> Option<Vec<ParamType>> {
        let fold = self.fold;
        let created = self.created(place)?;
        fold.steps
            .get(created.index)?
            .parameters
            .iter()
            .map(|parameter| parameter.type_key.clone())
            .collect()
    }

    /// The routines `call`, of the statement at step `at` starting at
    /// `start`, may run where the paths hold `before`: those of each name
    /// it may call there ([`Self::called_names`]), joined; a name not known
    /// calls none.
    fn resolve_call(
        &self,
        before: &PathContext,
        call: &StepCall,
        start: u32,
        at: usize,
        keys: Option<&StaticKeys>,
    ) -> CallResolution {
        let later = std::sync::Arc::clone(&self.later);
        self.resolve_call_with(before, call, start, at, keys, &later)
    }

    /// [`Self::resolve_call`], where a body read where it is defined runs,
    /// besides the routines in force at the call, those `later` shows put in
    /// force after its definition.
    fn resolve_call_with(
        &self,
        before: &PathContext,
        call: &StepCall,
        start: u32,
        at: usize,
        keys: Option<&StaticKeys>,
        later: &LaterRoutines,
    ) -> CallResolution {
        let (names, unknown) = self.called_names(before, call, start, keys);
        let mut resolution = CallResolution {
            routines: std::collections::BTreeSet::new(),
            absent: unknown || names.is_empty(),
        };
        for name in &names {
            resolution.join(&self.fold.resolve_in(before, name, start, at, later));
        }
        // Where no routine of its name is in force, a call of a name the
        // dialect builds in is its function's, none of the run's.
        if call.builtin && resolution.routines.is_empty() {
            resolution.absent = false;
        }
        resolution
    }

    /// The names `call` may call where the paths hold `before`, as written:
    /// its own; for one a value names, the name each text the value may
    /// hold there writes, and whether it may hold one not known. `keys` are
    /// those of the SQL text whose statement makes the call, where it is
    /// one: of its variables, only a session's is the script's.
    fn called_names(
        &self,
        before: &PathContext,
        call: &StepCall,
        start: u32,
        keys: Option<&StaticKeys>,
    ) -> (Vec<facts::reasoning::TableIdentity>, bool) {
        let Some(value) = &call.by_value else {
            return (vec![call.name.clone()], false);
        };
        let (texts, mut unknown) = match value.variable {
            Some(id) => {
                let id = match keys {
                    None => Some(id),
                    Some(keys) => keys
                        .variables
                        .key(id.0)
                        .filter(|(scope, _)| *scope == VariableScope::Session)
                        .and_then(|variable| self.fold.static_keys.variables.id(variable))
                        .map(VarId),
                };
                self.variable_texts(before, id)
            }
            // A name built of more than one variable's text: read under the
            // one text each holds, as a `USE` of one is.
            None => {
                let (values, bound) = self.fold.values_in(before, start, |id| self.set_text(id));
                let _values = ir::statement_values::StatementValues::enter(values, bound);
                match ir::utils::identifier_string_name(&value.written) {
                    Some(text) => (vec![text], false),
                    None => (Vec::new(), true),
                }
            }
        };
        let mut names = Vec::new();
        for text in texts {
            let parts = ir::lower::routine_name(&text);
            let parts = match self.fold.synonyms().resolve(&parts, start) {
                Some(synonym) => synonym.target.clone(),
                None => parts,
            };
            match routine_parts_identity(&parts) {
                Some(name) if !names.contains(&name) => names.push(name),
                Some(_) => {}
                None => unknown = true,
            }
        }
        (names, unknown)
    }

    /// The texts the variable `id` may hold where the paths hold `before`,
    /// each known one, and whether it may hold one not known.
    fn variable_texts(&self, before: &PathContext, id: Option<VarId>) -> (Vec<String>, bool) {
        match id.and_then(|id| before.variables.get(&id)) {
            Some(PathTexts::Held(ids)) => {
                let mut known = Vec::new();
                let mut unknown = false;
                for held in self.sets.texts(*ids) {
                    match self.text_of(held) {
                        Some(text) => known.push(text),
                        None => unknown = true,
                    }
                }
                (known, unknown)
            }
            Some(PathTexts::Unknown) | None => (Vec::new(), true),
        }
    }

    /// Whether `later` adds a routine to a call the walk resolved in a body
    /// read where it is defined.
    pub(super) fn later_adds(&self, later: &LaterRoutines) -> bool {
        self.unseen.iter().any(|call| {
            later
                .places(call.defined, &call.name)
                .any(|place| !call.routines.contains(&place))
        })
    }

    /// Whether the calls of `effect`, where the paths hold `live` and it
    /// runs what `reach` says, open a context for each routine of the
    /// script they may run: where calls are walked and what is in force
    /// there is known. A child job's end is where its calls end
    /// ([`RunningJob::end`]).
    fn walks_calls(&self, live: &PathContext, effect: &StatementStep, reach: &CallReach) -> bool {
        let depth = match self.fold.calls {
            CallDepth::Walked => true,
            CallDepth::Summarised => false,
        };
        let seen = match live.before {
            Before::Seen => true,
            Before::NotSeen => false,
        };
        let routines = match reach {
            CallReach::Routines => true,
            CallReach::Text => false,
        };
        depth && seen && routines && !effect.routine_calls.is_empty()
    }

    /// The statement creating the script's routine at `place`, where a
    /// context runs its body; `None` for one SQL text defines.
    fn created(&self, place: RoutinePlace) -> Option<driver::Position> {
        self.fold.created_at(place)
    }

    /// The call a call context runs, by its site, with the routine it runs.
    fn call_of(
        &self,
        context: &driver::ContextEntry<'_>,
    ) -> Option<(&'f StepCall, Option<RoutinePlace>)> {
        let fold = self.fold;
        let n = usize::try_from(context.site.ordinal.checked_sub(1)?).ok()?;
        let call = fold
            .steps
            .get(context.site.at.index)?
            .routine_calls
            .get(n)?;
        let place = context
            .callee
            .and_then(|callee| fold.steps.get(callee.index))
            .and_then(|step| step.routine)
            .map(RoutinePlace::Script);
        Some((call, place))
    }

    /// What of a routine's changes `call` lets past it where the paths hold
    /// `live`: its objects alone inside a routine that runs with its
    /// owner's rights, where every routine called does too.
    fn leaves_in(&self, live: &PathContext, call: &StepCall) -> Leaves {
        match live.as_owner {
            true => Leaves::Objects,
            false => call.leaves,
        }
    }

    /// What a call context leaves its caller, where the paths hold `live`:
    /// its objects alone where the call reads it as a table or the routine
    /// runs with its owner's rights.
    fn call_leaves(
        &self,
        live: &PathContext,
        call: &StepCall,
        place: Option<RoutinePlace>,
    ) -> Leaves {
        let rights = place.map_or(Leaves::All, |place| self.rights_of(live, place));
        match (self.leaves_in(live, call), rights) {
            (Leaves::All, Leaves::All) => Leaves::All,
            (Leaves::All, Leaves::Objects) | (Leaves::Objects, Leaves::All | Leaves::Objects) => {
                Leaves::Objects
            }
        }
    }

    /// Whether the variable `id` is a session's, which a routine run by a
    /// call shares with its caller.
    fn of_session(&self, id: VarId) -> bool {
        match self
            .fold
            .static_keys
            .variables
            .key(id.0)
            .map(|(scope, _)| scope)
        {
            Some(VariableScope::Session) => true,
            Some(VariableScope::Batch(_) | VariableScope::Routine(_)) | None => false,
        }
    }

    /// The state the routine at `place` begins in, run by `call` from
    /// `live`. Where its statement sets session parts or session variables
    /// itself, in an order against the call no vendor states, those enter
    /// as either; a variable of the caller's own, which no routine shares,
    /// the statement writes once the calls in its values have run, so it
    /// enters as the statement began. Its own variables are none of the
    /// caller's; run with its owner's rights, nor are the session's.
    fn enter_call(
        &self,
        live: &PathContext,
        context: &driver::ContextEntry<'_>,
        call: &StepCall,
        place: Option<RoutinePlace>,
    ) -> PathContext {
        let leaves = self.call_leaves(live, call, place);
        self.enter_body(live, context, place, leaves, true)
    }

    /// The state the body of the routine at `place` begins in, run from
    /// `live` by `context`, keeping of its caller's session what `leaves`
    /// says: a call's ([`Self::enter_call`], `from_call`), or a trigger's
    /// or rule's a write fires, which binds no argument and runs after its
    /// statement's own effect.
    fn enter_body(
        &self,
        live: &PathContext,
        context: &driver::ContextEntry<'_>,
        place: Option<RoutinePlace>,
        leaves: Leaves,
        from_call: bool,
    ) -> PathContext {
        let mut entering = live.clone();
        let site = self
            .fold
            .steps
            .get(context.site.at.index)
            .filter(|_| from_call);
        if let (Some(began), Some(site)) = (self.began.get(&context.site.at), site) {
            let either = began.join(live, &self.sets);
            if site.namespace().is_some() {
                entering.session = either.session.clone();
                entering.local = either.local.clone();
            }
            for assigned in &site.assigned {
                let at_call = match self.of_session(assigned.variable) {
                    true => &either,
                    false => began,
                };
                match at_call.variables.get(&assigned.variable) {
                    Some(texts) => entering.variables.insert(assigned.variable, *texts),
                    None => entering.variables.remove(&assigned.variable),
                };
            }
        }
        // A child job runs apart from the jobs running beside it: what
        // they change is read where they are awaited ([`Self::awaited`]).
        if site.is_some_and(|site| site.job.is_some()) {
            entering.jobs = im::OrdMap::new();
        }
        // What the variables hold where the call reads its arguments.
        let at_call = entering.variables.clone();
        let objects = match leaves {
            Leaves::All => false,
            Leaves::Objects => true,
        };
        let cleared: Vec<VarId> = entering
            .variables
            .keys()
            .copied()
            .filter(|id| {
                match self
                    .fold
                    .static_keys
                    .variables
                    .key(id.0)
                    .map(|(scope, _)| scope)
                {
                    Some(VariableScope::Routine(own)) => Some(RoutinePlace::Script(*own)) == place,
                    Some(VariableScope::Session) => objects,
                    Some(VariableScope::Batch(_)) | None => false,
                }
            })
            .collect();
        for id in cleared {
            entering.variables.remove(&id);
        }
        // Run with its owner's rights, it runs in the namespace it is
        // created in ([`Self::owner_session`]); so does every routine it
        // calls.
        if objects {
            match place.and_then(|place| self.owner_session(live, place)) {
                Some(session) => entering.session = session,
                None => {
                    entering.forget_parts(&[ir::SessionPart::Database, ir::SessionPart::Schema])
                }
            }
            entering.as_owner = true;
        }
        // Its parameters hold the texts of the arguments bound to them.
        let bound = place
            .filter(|_| from_call)
            .and_then(|place| self.bindings.get(&(context.site, place)));
        bind_parameters(&mut entering, &at_call, bound.map(Vec::as_slice));
        // Run as another user, the path that follows the user is not known.
        if self
            .callee_step(context)
            .is_some_and(|step| step.runs_as_other)
        {
            entering.change_user();
        }
        // A `SET search_path` clause sets the path while the body runs.
        match self.path_clause(context) {
            Some(PathClause::Listed(set)) => entering.enter_clause(ClauseValue::Listed(set)),
            Some(PathClause::FromCurrent) => {
                let created = place
                    .and_then(|place| self.fold.routine_spans.get(place.script()?))
                    .and_then(|span| live.owners.get(&span.start));
                entering.enter_clause(ClauseValue::Current(created.map(|session| &**session)));
            }
            None => {}
        }
        entering
    }

    /// The session a run of the script's routine at `place` with its
    /// owner's rights runs in, where the paths hold `live`: the namespace it
    /// is created in, its name's, each part the name does not write the
    /// session's at its creation; `None` where no path ran its creation.
    fn owner_session(
        &self,
        live: &PathContext,
        place: RoutinePlace,
    ) -> Option<std::sync::Arc<PathSession>> {
        let fold = self.fold;
        let span = fold.routine_spans.get(place.script()?)?;
        let session = live.owners.get(&span.start)?;
        let written = self
            .created(place)
            .and_then(|at| fold.steps.get(at.index))
            .and_then(|step| step.written_namespace.as_deref());
        Some(match written {
            Some(written) => std::sync::Arc::new(session.in_namespace(written)),
            None => std::sync::Arc::clone(session),
        })
    }

    /// The statement creating the routine a call context runs.
    fn callee_step(&self, context: &driver::ContextEntry<'_>) -> Option<&'f StatementStep> {
        let fold = self.fold;
        context
            .callee
            .and_then(|callee| fold.steps.get(callee.index))
    }

    /// The `SET search_path` clause of the routine a call context runs.
    fn path_clause(&self, context: &driver::ContextEntry<'_>) -> Option<&'f PathClause> {
        self.callee_step(context)
            .and_then(|step| step.path_clause.as_ref())
    }

    /// The state after a call context from `ended`, its body's end, where
    /// the caller held `live`. Run with the caller's rights, it is the end
    /// with the caller's own variables, which are none of the routine's,
    /// and its jobs, the routine's own ended with it; parts its statement
    /// sets itself, which the routine may set too, are either's. Run with
    /// its owner's rights, the caller's session, settings and variables
    /// stand, and the routine's objects, routines and bodies are the end's.
    fn leave_call(
        &self,
        live: &PathContext,
        ended: &PathContext,
        context: &driver::ContextEntry<'_>,
        call: &StepCall,
        place: Option<RoutinePlace>,
    ) -> PathContext {
        let mut left = self.left_by_call(live, ended, context, call, place);
        self.land_given_back(&mut left, ended, context, call, place);
        left
    }

    /// The variables the statement's own call is passed that the routine
    /// at `place` gives back, holding in `left` what it left its parameters
    /// at its return, `ended`: the statement's write, after its calls.
    fn land_given_back(
        &self,
        left: &mut PathContext,
        ended: &PathContext,
        context: &driver::ContextEntry<'_>,
        call: &StepCall,
        place: Option<RoutinePlace>,
    ) {
        let (Some(place), Some(own)) = (place, place.and_then(RoutinePlace::script)) else {
            return;
        };
        let (Some(site), Some(parameters)) = (
            self.fold.steps.get(context.site.at.index),
            self.callee_parameters(place),
        ) else {
            return;
        };
        if !call.statement {
            return;
        }
        for assigned in &site.assigned {
            let Some(argument) = assigned.argument else {
                continue;
            };
            let PassedBack::From(position) = call.passes_back(parameters, argument) else {
                continue;
            };
            let given = parameters
                .get(position)
                .and_then(|parameter| parameter.name.as_ref())
                .and_then(|name| {
                    let key = (VariableScope::Routine(own), name.clone());
                    self.fold.static_keys.variables.id(&key)
                })
                .and_then(|id| ended.variables.get(&VarId(id)));
            if let Some(texts) = given {
                left.variables.insert(assigned.variable, *texts);
            }
        }
    }

    /// The parameters of the routine at `place`, the script's, one SQL text
    /// defines or one the scripts before leave; `None` where its definition
    /// is not read.
    fn callee_parameters(&self, place: RoutinePlace) -> Option<&'f [StepParameter]> {
        let fold = self.fold;
        fold.parameters_of(place)
    }

    /// Whether the variable passed as the argument at `argument` of
    /// `effect`'s own call may hold after it what the routine run gives
    /// back (`marked` where the statement marks it so, T-SQL `OUTPUT`): one
    /// of the routines `resolved` says it may run gives back its parameter
    /// there, or its parameters are not read; where it runs no routine the
    /// run reads, only an argument the statement marks.
    fn may_give_back(
        &self,
        effect: &StatementStep,
        resolved: &[CallResolution],
        argument: usize,
        marked: bool,
    ) -> bool {
        let Some((n, call)) = effect
            .routine_calls
            .iter()
            .enumerate()
            .find(|(_, call)| call.statement)
        else {
            return marked;
        };
        let Some(resolution) = resolved.get(n) else {
            return marked;
        };
        if marked && resolution.absent {
            return true;
        }
        resolution
            .routines
            .iter()
            .any(|place| match self.callee_parameters(*place) {
                Some(parameters) => match call.passes_back(parameters, argument) {
                    PassedBack::From(_) | PassedBack::NotKnown => true,
                    PassedBack::No => false,
                },
                None => true,
            })
    }

    /// What a call context leaves its caller, before what the routine gives
    /// back lands ([`Self::leave_call`]).
    fn left_by_call(
        &self,
        live: &PathContext,
        ended: &PathContext,
        context: &driver::ContextEntry<'_>,
        call: &StepCall,
        place: Option<RoutinePlace>,
    ) -> PathContext {
        let leaves = self.call_leaves(live, call, place);
        self.left_by_body(live, ended, context, place, leaves, true)
    }

    /// What a context running the body of the routine at `place` leaves
    /// where it opened in `live`, its body's end `ended`, keeping of the
    /// session what `leaves` says: a call's ([`Self::left_by_call`],
    /// `from_call`), or a trigger's or rule's a write fires.
    fn left_by_body(
        &self,
        live: &PathContext,
        ended: &PathContext,
        context: &driver::ContextEntry<'_>,
        place: Option<RoutinePlace>,
        leaves: Leaves,
        from_call: bool,
    ) -> PathContext {
        match leaves {
            Leaves::Objects => live.with_objects_of(ended),
            Leaves::All => {
                let mut left = ended.clone();
                left.as_owner = live.as_owner;
                let own: Vec<VarId> = ended
                    .variables
                    .keys()
                    .copied()
                    .filter(|id| !self.of_session(*id))
                    .collect();
                for id in own {
                    left.variables.remove(&id);
                }
                for (id, texts) in live.variables.iter() {
                    if !self.of_session(*id) {
                        left.variables.insert(*id, *texts);
                    }
                }
                // A child job the routine started is cancelled at its end,
                // having run some of its body.
                let started: std::collections::BTreeSet<RoutinePlace> = ended
                    .jobs
                    .iter()
                    .filter(|(job, running)| {
                        live.jobs.get(*job).map(|standing| &standing.routines)
                            != Some(&running.routines)
                    })
                    .flat_map(|(_, running)| running.routines.iter().copied())
                    .collect();
                left.jobs = live.jobs.clone();
                for routine in started {
                    if let Some(touches) = self.run_of(live, routine) {
                        left.forget_touched(&self.keys, &touches, self.run_session.routine_body);
                    }
                }
                // What of the session the dialect keeps past a routine's
                // return; a routine not known changes nothing.
                let user = place
                    .and_then(|place| self.run_of(live, place))
                    .and_then(|touches| touches.user);
                left.returned_to(live, self.run_session.routine_body, user);
                if self.path_clause(context).is_some() {
                    left.leave_clause();
                }
                // Where the routine may have set the path too, either.
                if self
                    .callee_step(context)
                    .is_some_and(|step| step.runs_as_other)
                {
                    let mut returned = left.clone();
                    returned.end_user_change(&live.session);
                    let path_set = place
                        .and_then(|place| self.run_of(live, place))
                        .is_some_and(|touches| touches.parts.contains(&ir::SessionPart::Schema));
                    left = match path_set {
                        true => left.join(&returned, &self.sets),
                        false => returned,
                    };
                }
                let site = self
                    .fold
                    .steps
                    .get(context.site.at.index)
                    .filter(|_| from_call);
                if let (Some(_), Some(site)) = (self.began.get(&context.site.at), site) {
                    let touched = place.and_then(|place| self.run_of(live, place));
                    let sets_session = touched
                        .as_deref()
                        .is_some_and(|touches| !touches.parts.is_empty() || touches.role);
                    if site.namespace().is_some() {
                        let either = live.join(&left, &self.sets);
                        let (session, local) = match sets_session {
                            true => (either.session, either.local),
                            false => (live.session.clone(), live.local.clone()),
                        };
                        left.session = session;
                        left.local = local;
                    }
                    for assigned in &site.assigned {
                        let texts = self.sets.join(
                            live.variables.get(&assigned.variable),
                            left.variables.get(&assigned.variable),
                        );
                        left.variables.insert(assigned.variable, texts);
                    }
                }
                left
            }
        }
    }

    /// The database a statement at `start` runs in where the paths hold
    /// `live`: the session's where it is known; the run's own where no
    /// statement set one; else one not known.
    fn database_is(&self, live: &PathContext, start: u32) -> DatabaseIs {
        let (database, _) = self.fold.namespace_in(&live.session, &live.owners, start);
        match (database, &live.session.db) {
            (Some(database), _) => DatabaseIs::Named(IdentKey::new_as(
                &database.raw,
                crate::dialect::NameKind::Relation,
            )),
            (None, None) => DatabaseIs::RunsOwn,
            (None, Some(_)) => DatabaseIs::NotKnown,
        }
    }

    /// The table `written`, a trigger or a rule a statement at `start`
    /// defines where the paths hold `before`, is on, as the session fills
    /// it there, what it runs at, and the objects `function`, the function
    /// it names (PostgreSQL `EXECUTE FUNCTION`), binds there; `None` for a
    /// body that runs at no statement (a scheduled one).
    fn hook_in(
        &self,
        before: &PathContext,
        written: &BodyWritten,
        function: Option<&facts::reasoning::TableIdentity>,
        start: u32,
    ) -> Option<HookIn> {
        match written.runs_at {
            RunsAt::Writes { .. } | RunsAt::Definitions(_) => {}
            RunsAt::NotWritten => return None,
        }
        // A database's trigger is the database's where it is made.
        let runs_at = match (&written.on, &written.runs_at) {
            (WrittenOn::Database, RunsAt::Definitions(events)) => {
                let database = match &written.name.database {
                    Some(database) => DatabaseIs::Named(database.clone()),
                    None => self.database_is(before, start),
                };
                RunsAt::Definitions(events.in_database(database))
            }
            (
                WrittenOn::Database
                | WrittenOn::Server
                | WrittenOn::Table(_)
                | WrittenOn::Unwritten,
                RunsAt::Writes { .. } | RunsAt::Definitions(_) | RunsAt::NotWritten,
            ) => written.runs_at.clone(),
        };
        Some(HookIn {
            on: written
                .on
                .table()
                .map(|table| rule_key(&self.fold.qualified_in(before, &table, start)))
                .into_iter()
                .collect(),
            runs_at: std::sync::Arc::new(runs_at),
            binding: function
                .map(|function| std::sync::Arc::new(self.fold.binding_in(before, function, start))),
            surely: true,
            follows: im::OrdSet::new(),
        })
    }

    /// Where the trigger `written` defines, in a statement at `start` where
    /// the paths hold `before`, goes among those in force, where the
    /// dialect fires them in the order they were created: last, or next to
    /// the trigger its `FOLLOWS` / `PRECEDES` names, by that one's identity
    /// on the same table; `None` where the dialect fires them otherwise.
    fn hook_place(
        &mut self,
        before: &PathContext,
        written: &BodyWritten,
        start: u32,
    ) -> Option<HookPlace> {
        match self.dialect.trigger_order() {
            dialect::TriggerOrder::Created => {}
            dialect::TriggerOrder::Name | dialect::TriggerOrder::NotStated => return None,
        }
        let (other, follows) = match &written.order {
            None => return Some(HookPlace::Last),
            Some(WrittenOrder::Follows(other)) => (other, true),
            Some(WrittenOrder::Precedes(other)) => (other, false),
        };
        let named = BodyWritten {
            name: other.clone(),
            order: None,
            ..written.clone()
        };
        let (key, identity) = self.body_key(before, &named, start);
        let other = match (identity, self.keys.bodies.id(&key)) {
            (Identity::Complete, Some(other)) => BodyId(other),
            (Identity::Complete | Identity::Partial, _) => return Some(HookPlace::NotKnown),
        };
        Some(match follows {
            true => HookPlace::Follows(other),
            false => HookPlace::Precedes(other),
        })
    }

    /// Whether a definition of the trigger `written` names, `hook` where it
    /// runs, in a statement at `start` where the paths hold `before`, is
    /// refused: one whose `FOLLOWS` or `PRECEDES` names a trigger every
    /// path holds that is not on its table at its event and timing (MySQL:
    /// "the name of an existing trigger that also has the same trigger
    /// event and action time", else error 3011). One naming a trigger the
    /// run does not hold stands: that may exist unseen.
    fn order_refused(
        &self,
        before: &PathContext,
        written: &BodyWritten,
        start: u32,
        hook: Option<&HookIn>,
    ) -> bool {
        let (Some(other), Some(hook)) = (written.order.as_ref(), hook) else {
            return false;
        };
        let name = match other {
            WrittenOrder::Follows(name) | WrittenOrder::Precedes(name) => name,
        };
        let named = BodyWritten {
            name: name.clone(),
            order: None,
            ..written.clone()
        };
        let (key, identity) = self.body_key(before, &named, start);
        let held = match (identity, self.keys.bodies.id(&key)) {
            (Identity::Complete, Some(other)) => before.hooks.get(&BodyId(other)),
            (Identity::Complete | Identity::Partial, _) => None,
        };
        held.is_some_and(|held| held.surely && !held.same_slot(hook))
    }

    /// The identity of the body `written` names in a statement at `start`
    /// where the paths hold `before`, and whether it surely names one.
    fn body_key(
        &self,
        before: &PathContext,
        written: &BodyWritten,
        start: u32,
    ) -> (BodyKey, Identity) {
        let unknown = self.fold.unknown_in(&before.session, &before.owners, start);
        let complete = |written: &facts::reasoning::TableIdentity, parts: &[ir::SessionPart]| {
            filled_identity(written, &unknown, parts)
        };
        let alone = |database: Option<IdentKey>| {
            rule_key(&facts::reasoning::TableIdentity {
                database,
                schema: None,
                name: written.name.name.clone(),
            })
        };
        let table = match &written.on {
            WrittenOn::Table(table) => Some(table),
            WrittenOn::Database | WrittenOn::Server | WrittenOn::Unwritten => None,
        };
        match &written.on {
            // A database's trigger is the current database's.
            WrittenOn::Database => {
                let database = self
                    .fold
                    .qualified_in(before, &written.name, start)
                    .database;
                let identity = complete(&written.name, &[ir::SessionPart::Database]);
                let key = BodyKey {
                    kind: written.kind,
                    name: alone(database),
                    on: KeyOn::Database,
                    unnamed_at: None,
                };
                return (key, identity);
            }
            WrittenOn::Server => {
                let key = BodyKey {
                    kind: written.kind,
                    name: alone(None),
                    on: KeyOn::Server,
                    unnamed_at: None,
                };
                return (key, Identity::Complete);
            }
            WrittenOn::Table(_) | WrittenOn::Unwritten => {}
        }
        let by_table = match written.kind {
            BodyKind::Trigger => match self.trigger_names {
                dialect::TriggerNames::Table | dialect::TriggerNames::NotStated => true,
                dialect::TriggerNames::Schema => false,
            },
            BodyKind::Rule => true,
            BodyKind::Task | BodyKind::Alert | BodyKind::Event => false,
        };
        let written_table = table;
        let table = table.map(|table| self.fold.qualified_in(before, table, start));
        // A name written without a schema is of its table's schema where
        // the name is the schema's, and is alone where it is the table's.
        let name = match (by_table, &table, &written.name.schema) {
            (true, _, _) => written.name.clone(),
            (false, Some(table), None) => facts::reasoning::TableIdentity {
                database: written.name.database.clone().or(table.database.clone()),
                schema: table.schema.clone(),
                name: written.name.name.clone(),
            },
            (false, Some(_), Some(_)) | (false, None, _) => {
                self.fold.qualified_in(before, &written.name, start)
            }
        };
        let both = [ir::SessionPart::Database, ir::SessionPart::Schema];
        let identity = match (by_table, written_table, &written.name.schema) {
            (true, Some(table), _) | (false, Some(table), None) => complete(table, &both),
            (true, None, _) => Identity::Partial,
            (false, Some(_), Some(_)) | (false, None, _) => complete(&written.name, &both),
        };
        let on = match (by_table, table) {
            (true, Some(table)) => KeyOn::Table(rule_key(&table)),
            (true, None) | (false, Some(_) | None) => KeyOn::Unwritten,
        };
        let key = BodyKey {
            kind: written.kind,
            name: rule_key(&name),
            on,
            unnamed_at: None,
        };
        (key, identity)
    }

    /// The identity a rename `to` by a statement at `start`, where the paths
    /// hold `before`, gives the body `written` names under `key`: its new
    /// name as written, or as the one text of its variable there reads,
    /// else one no statement names. `scope`: where the statement's variables
    /// live, `None` where the walk reads none of them.
    fn renamed_key(
        &self,
        before: &PathContext,
        written: &BodyWritten,
        key: &BodyKey,
        to: &BodyRenamedTo,
        start: u32,
        scope: Option<VariableScope>,
    ) -> BodyKey {
        let to = match to {
            BodyRenamedTo::Name(to) => Some(to.clone()),
            BodyRenamedTo::Value((from_byte, to_byte)) => {
                let span = crate::lexer::token::Span {
                    start: *from_byte,
                    end: *to_byte,
                };
                let id = scope
                    .and_then(|scope| self.names.variable(scope, &span, false))
                    .and_then(|variable| self.fold.static_keys.variables.id(&variable))
                    .map(VarId);
                // `sp_rename` keeps the object's schema.
                match self.variable_texts(before, id) {
                    (texts, false) => match texts.as_slice() {
                        [text] => Some(facts::reasoning::TableIdentity {
                            name: sp_renamed_to(text).name,
                            ..written.name.clone()
                        }),
                        [] | [_, _, ..] => None,
                    },
                    (_, true) => None,
                }
            }
            BodyRenamedTo::NotRead => None,
        };
        match to {
            Some(to) => {
                let renamed = BodyWritten {
                    name: to,
                    ..written.clone()
                };
                self.body_key(before, &renamed, start).0
            }
            None => BodyKey {
                unnamed_at: Some(start),
                ..key.clone()
            },
        }
    }

    /// What `objects`, of a statement at `start` that began where the paths
    /// held `before`, does to the network rules, principals and table
    /// properties in `live`, each principal by its key `principal` gives.
    fn land_objects(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        objects: &StepObjects,
        start: u32,
        principal: impl Fn(PrincipalId) -> Option<PrincipalId>,
    ) {
        let fold = self.fold;
        if let Some(event) = objects.network.as_ref() {
            let name = fold.qualified_in(before, &event.name, start);
            // Past the bound on the identities a run holds apart, the
            // statement is read in part: this change of it is not read.
            match self.keys.rules.intern(rule_key(&name)) {
                Some(id) => {
                    live.land_rule(&self.keys, RuleId(id), &name, &event.left);
                }
                None => {
                    self.read_in_part.insert(start);
                }
            }
        }
        for (id, left, _) in &objects.principals {
            // A principal the script names nowhere is none it reads.
            let Some(id) = principal(*id) else {
                continue;
            };
            if live.principals.get(&id) != Some(left) {
                live.principals.insert(id, *left);
            }
        }
        for change in &objects.properties {
            let key = fold.table_key_in(before, &change.table, start);
            let to = match &change.change {
                PropertyChangeKind::Rename { to } => {
                    let key = fold.table_key_in(before, to, start);
                    Some(self.keys.tables.intern(key))
                }
                PropertyChangeKind::Replace(_)
                | PropertyChangeKind::Update(_)
                | PropertyChangeKind::Clear => None,
            };
            // Past the bound on the identities a run holds apart, the
            // statement is read in part: this change of it is not read.
            let id = self.keys.tables.intern(key);
            match (id, to) {
                (Some(id), Some(Some(to))) => {
                    live.change_properties(TableId(id), &change.change, Some(TableId(to)));
                }
                (Some(id), None) => live.change_properties(TableId(id), &change.change, None),
                (Some(_), Some(None)) | (None, _) => {
                    self.read_in_part.insert(start);
                }
            }
        }
        self.land_hooks(live, before, objects, start);
    }

    /// What `objects`, those a statement starting at `start` changes, do in
    /// `live` to the triggers, rules and links of tables, each named as
    /// where the paths hold `before`: a trigger or a rule on a table renamed
    /// moves with it, and goes where the table is dropped; a schema or a
    /// database dropped, replaced, renamed or swapped takes or moves those
    /// of the tables it holds; links made or ended; a table's triggers
    /// enabled or disabled.
    fn land_hooks(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        objects: &StepObjects,
        start: u32,
    ) {
        let fold = self.fold;
        for change in &objects.properties {
            let named = |table: &ir::TableTarget| {
                rule_key(&fold.qualified_in(
                    before,
                    &facts::reasoning::TableIdentity::from_components(
                        table.db.as_deref(),
                        table.schema.as_deref(),
                        &table.name,
                    ),
                    start,
                ))
            };
            match &change.change {
                PropertyChangeKind::Rename { to } => {
                    live.move_hooks(&named(&change.table), Some(&named(to)))
                }
                PropertyChangeKind::Clear => live.move_hooks(&named(&change.table), None),
                PropertyChangeKind::Replace(_) | PropertyChangeKind::Update(_) => {}
            }
        }
        let filled = |table: &facts::reasoning::TableIdentity| {
            rule_key(&fold.qualified_in(before, table, start))
        };
        // A schema or database dropped, replaced, renamed or swapped takes
        // or moves the triggers, rules and links of the tables it holds; a
        // schema written without its database is the session's database's.
        for change in &objects.namespaces {
            let fill = |name: &crate::catalog::NamespaceName| match (&name.schema, &name.database) {
                (Some(schema), None) => crate::catalog::NamespaceName {
                    database: fold
                        .qualified_in(
                            before,
                            &facts::reasoning::TableIdentity {
                                database: None,
                                schema: Some(schema.clone()),
                                name: schema.clone(),
                            },
                            start,
                        )
                        .database,
                    schema: Some(schema.clone()),
                },
                (Some(_), Some(_)) | (None, Some(_) | None) => name.clone(),
            };
            let change = match change {
                crate::catalog::NamespaceChange::Dropped(name) => {
                    crate::catalog::NamespaceChange::Dropped(fill(name))
                }
                crate::catalog::NamespaceChange::Moved { from, to } => {
                    crate::catalog::NamespaceChange::Moved {
                        from: fill(from),
                        to: fill(to),
                    }
                }
                crate::catalog::NamespaceChange::Swapped(a, b) => {
                    crate::catalog::NamespaceChange::Swapped(fill(a), fill(b))
                }
            };
            live.move_namespace_hooks(&change);
            self.move_database_hooks(live, &change, start);
        }
        for link in &objects.links {
            match link {
                crate::relations::triggers::LinkRead::Links {
                    child,
                    parent,
                    partition,
                } => live.link_tables(filled(child), filled(parent), *partition, true),
                crate::relations::triggers::LinkRead::Unlinks { child, parent } => {
                    live.link_tables(filled(child), filled(parent), false, false)
                }
            }
        }
        for (scope, enabled) in &objects.trigger_states {
            match scope {
                TriggerScope::Table(table) => {
                    live.table_triggers(&self.keys, &filled(table), *enabled)
                }
                // The session's database's, where it is known, or the run's
                // own where no statement set it (its triggers are keyed by
                // no name): those of a database that may be another, after a
                // `USE` of a value not known, are left as they are.
                TriggerScope::Database => {
                    let (database, _) = fold.namespace_in(&before.session, &before.owners, start);
                    let database = match (database, &before.session.db) {
                        (Some(database), _) => Some(Some(IdentKey::new_as(
                            &database.raw,
                            crate::dialect::NameKind::Relation,
                        ))),
                        (None, None) => Some(None),
                        (None, Some(_)) => None,
                    };
                    if let Some(database) = database {
                        live.scope_triggers(
                            &self.keys,
                            &KeyOn::Database,
                            database.as_ref(),
                            *enabled,
                        );
                    }
                }
                TriggerScope::Server => {
                    live.scope_triggers(&self.keys, &KeyOn::Server, None, *enabled)
                }
            }
        }
    }

    /// The database triggers (T-SQL `ON DATABASE`, PostgreSQL event
    /// triggers) of a database `change` drops, renames or swaps: gone with
    /// it where it is dropped, of its new name where it is renamed.
    fn move_database_hooks(
        &mut self,
        live: &mut PathContext,
        change: &crate::catalog::NamespaceChange,
        start: u32,
    ) {
        use crate::catalog::{NamespaceChange, NamespaceName};
        // A schema's change leaves the database's triggers.
        let database = |name: &NamespaceName| match name.schema {
            Some(_) => None,
            None => name.database.clone(),
        };
        let ids: Vec<BodyId> = live.hooks.keys().copied().collect();
        let mut moves: Vec<(BodyId, BodyId)> = Vec::new();
        let mut databases: Vec<(BodyId, IdentKey)> = Vec::new();
        for id in ids {
            let Some(key) = self.keys.bodies.key(id.0).cloned() else {
                continue;
            };
            let Some(held) = key.name.0.clone().filter(|_| key.on == KeyOn::Database) else {
                continue;
            };
            let to = match change {
                NamespaceChange::Dropped(name) => match database(name) == Some(held.clone()) {
                    true => {
                        live.end_body(id);
                        continue;
                    }
                    false => continue,
                },
                NamespaceChange::Moved { from, to } => match database(from) == Some(held.clone()) {
                    true => database(to),
                    false => continue,
                },
                NamespaceChange::Swapped(a, b) => {
                    if database(a) == Some(held.clone()) {
                        database(b)
                    } else if database(b) == Some(held.clone()) {
                        database(a)
                    } else {
                        continue;
                    }
                }
            };
            // A new name not read moves it to none the run knows.
            let Some(to) = to else {
                continue;
            };
            let renamed = BodyKey {
                name: (Some(to.clone()), key.name.1.clone(), key.name.2.clone()),
                ..key
            };
            // Past the bound on the identities a run holds apart, the
            // statement is read in part: this move of it is not read.
            match self.keys.bodies.intern(renamed) {
                Some(new) => {
                    moves.push((id, BodyId(new)));
                    databases.push((BodyId(new), to));
                }
                None => {
                    self.read_in_part.insert(start);
                }
            }
        }
        // All at once: a swap exchanges two databases' triggers.
        live.rename_bodies(&moves);
        for (id, database) in databases {
            live.hook_in_database(id, database);
        }
    }

    /// The statement `step` holding no body, or its effect up to its bodies.
    /// Where the walk reads the text it runs from the state ([`bound_run`]),
    /// what that text does is the text's walk's alone.
    fn apply(&mut self, live: &mut PathContext, effect: &StatementStep, step: &driver::Step<'_>) {
        let fold = self.fold;
        let start = step.stmt.span().start;
        let bound = bound_run(effect, step.context).is_some();
        let namespace = own_namespace(effect, step.context);
        let reach = step_reach(effect, step.context);
        // What the statement reads is the state it begins in.
        let before = live.clone();
        // What it may change runs after each job running already began.
        let began = |job: &RunningJob| match job.end {
            JobEnd::Ended(_) => true,
            JobEnd::Starting | JobEnd::NotKnown => false,
        };
        if live.jobs.values().any(began) {
            let set = self.statement_touches(&before, effect, step);
            let open: Vec<JobOf> = live
                .jobs
                .iter()
                .filter(|(_, job)| began(job))
                .map(|(of, _)| of.clone())
                .collect();
            for of in open {
                if let Some(job) = live.jobs.get_mut(&of) {
                    let mut since = (*job.since).clone();
                    if since.absorb(&set) {
                        job.since = std::sync::Arc::new(since);
                    }
                }
            }
        }
        // The session a routine is created in: where its body runs in its
        // own namespace, with its owner's rights or called by a routine that
        // runs with them, and where its path is set `FROM CURRENT`.
        if effect.routine.is_some() {
            live.owners
                .insert(start, std::sync::Arc::clone(&before.session));
        }
        // Past the work budget, a statement's own effect still applies: only
        // a text built of variables, whose reading grows with the walk, is
        // not read.
        if let Some(namespace) = namespace {
            let used = namespace
                .pending
                .as_ref()
                .map(|pending| self.used(&before, start, pending));
            live.set_namespace(namespace, used, namespace.scope);
        }
        if let Some(pieces) = self.runs.get(&step.at.index) {
            let texts = match step.past_budget && names_variable(pieces) {
                false => self.splice(&before, effect.scope, pieces, None),
                true => PathTexts::Unknown,
            };
            let texts = match self.run_texts.get(&step.at.index) {
                Some(seen) => self.sets.join(Some(seen), Some(&texts)),
                None => texts,
            };
            self.run_texts.insert(step.at.index, texts);
        }
        let resolved: Vec<CallResolution> = effect
            .routine_calls
            .iter()
            .map(|call| self.resolve_call(&before, call, start, step.at.index, None))
            .collect();
        self.statement_effect(
            live,
            &before,
            effect,
            (start, Some(step.at)),
            &resolved,
            (bound, step.past_budget),
        );
        // A routine a call runs, with no context opened for it, may change
        // what its body changes; SQL text that calls one, what any
        // routine's in force may: of the session, what lasts past the
        // routine's return (and the text). A routine not in force changes
        // nothing.
        let body = self.run_session.routine_body;
        // A child job's calls run on in the background ([`PathContext::jobs`]).
        if let Some(job) = &effect.job {
            let text: Vec<RoutinePlace> = match reach {
                CallReach::Routines => Vec::new(),
                CallReach::Text => self
                    .text_resolved
                    .get(&step.at.index)
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect(),
            };
            let places: Routines = resolved
                .iter()
                .flat_map(|resolution| resolution.routines.iter().copied())
                .chain(text)
                .collect::<Vec<RoutinePlace>>()
                .into();
            // The job a `RESULTSET` held before runs on, held by none; jobs
            // held by none are held as one.
            let started = RunningJob::starting(places);
            match job {
                JobOf::Held(_) => {
                    if let Some(earlier) = live.jobs.insert(job.clone(), started) {
                        let unheld = earlier.with(live.jobs.get(&JobOf::Unheld));
                        live.jobs.insert(JobOf::Unheld, unheld);
                    }
                }
                JobOf::Unheld => {
                    let unheld = match live.jobs.get(job) {
                        Some(standing) => started.with(Some(standing)),
                        None => started,
                    };
                    live.jobs.insert(job.clone(), unheld);
                }
            }
        }
        let walked = self.walks_calls(&before, effect, reach);
        // Where its calls open contexts, the state it began in, for those
        // its own effect may come after.
        match walked && (namespace.is_some() || !effect.assigned.is_empty()) {
            true => self.began.insert(step.at, before.clone()),
            false => self.began.remove(&step.at),
        };
        self.bindings.retain(|(site, _), _| site.at != step.at);
        if walked {
            self.bind_arguments(&before, effect, &resolved, step);
        }
        // Each call's routines no context walks, with what of their changes
        // reach past it and whether it may run none: the context with no
        // body at its site runs them ([`Self::summarised_call`]). Those of
        // the SQL text a statement runs are the text's walk's, carried out
        // where the text ends ([`Self::text_carried`]).
        for (n, (call, resolution)) in effect.routine_calls.iter().zip(&resolved).enumerate() {
            let unwalked: Vec<RoutinePlace> = resolution
                .routines
                .iter()
                .copied()
                .filter(|place| !self.fold.body_unread(*place))
                .filter(|place| !walked || self.created(*place).is_none())
                .collect();
            let site = driver::Site {
                at: step.at,
                ordinal: call_ordinal(n),
            };
            // A body the run does not read changes nothing it reads.
            let absent = resolution.absent
                || resolution
                    .routines
                    .iter()
                    .any(|place| self.fold.body_unread(*place));
            self.unwalked.insert(
                site,
                Unwalked {
                    routines: unwalked,
                    leaves: self.leaves_in(&before, call),
                    absent,
                },
            );
        }
        let settled = match step.round {
            driver::Round::Settled => true,
            driver::Round::Measuring(_) => false,
        };
        // Where calls are walked, how each call is read apart from the
        // contexts it opens.
        let full = match fold.calls {
            CallDepth::Walked => true,
            CallDepth::Summarised => false,
        };
        if settled && full && !effect.routine_calls.is_empty() {
            // A statement running SQL text that calls a routine opens no
            // context for its own calls.
            let any = match reach {
                CallReach::Routines => false,
                CallReach::Text => true,
            };
            let read: Vec<CallReadings> = effect
                .routine_calls
                .iter()
                .zip(&resolved)
                .map(|(call, resolution)| self.call_reading(&before, call, resolution, walked, any))
                .collect();
            let record = self
                .readings
                .entry(step.at.index)
                .or_insert_with(|| vec![CallReadings::new(); effect.routine_calls.len()]);
            for (seen, now) in record.iter_mut().zip(read) {
                seen.extend(now);
            }
        }
        // A call in a body read where it is defined, for the routines the
        // walk shows put in force later.
        match (settled, before.before) {
            (true, Before::NotSeen) => {
                let defined = fold.outermost_definition(step.at.index);
                for (call, resolution) in effect.routine_calls.iter().zip(&resolved) {
                    let (names, _) = self.called_names(&before, call, start, None);
                    for written in &names {
                        let (name, _) = self.routine_named(&before, written, start);
                        self.unseen.push(UnseenCall {
                            defined,
                            name,
                            routines: resolution.routines.clone(),
                        });
                    }
                }
            }
            (true, Before::Seen) | (false, Before::Seen | Before::NotSeen) => {}
        }
        if settled && !resolved.is_empty() {
            // What a run of the body may call: the routines in force at the
            // call, not those put in force after the body's definition.
            let callees: Vec<CallResolution> = match before.before {
                Before::Seen => resolved.clone(),
                Before::NotSeen => {
                    let none = LaterRoutines::default();
                    effect
                        .routine_calls
                        .iter()
                        .map(|call| {
                            self.resolve_call_with(&before, call, start, step.at.index, None, &none)
                        })
                        .collect()
                }
            };
            for (record, now) in [
                (&mut self.resolved, resolved),
                (&mut self.callee_resolved, callees),
            ] {
                let record = record.entry(step.at.index).or_default();
                if record.is_empty() {
                    *record = now;
                } else {
                    for (seen, now) in record.iter_mut().zip(&now) {
                        seen.join(now);
                    }
                }
            }
        }
        // A scheduled body run now, in its own session where it has one.
        let kept = match BodyKind::Task.runs_apart(self.scheduled) {
            true => None,
            false => Some(body),
        };
        for routine in effect
            .objects()
            .map_or(&[][..], |objects| objects.executes.as_slice())
        {
            if let Some(touches) = self.run_of(&before, *routine) {
                self.forget_run(live, &before, &touches, kept);
            }
        }
    }

    /// What `effect`, a statement of the script at `start` that began where
    /// the paths held `before`, does by itself in `live` beyond its
    /// namespace: the variables it assigns (one its own call is passed,
    /// where a routine of `resolved`, what its calls may run, gives it
    /// back), the network rules, principals and table properties, the
    /// bodies that run with no call, and the routines it changes. `bound`
    /// where the walk reads the text it runs from the state; `past_budget`
    /// where the walk is past its work budget; `at`, its position where the
    /// walk notes the bodies it puts in force there.
    fn statement_effect(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        effect: &StatementStep,
        (start, at): (u32, Option<driver::Position>),
        resolved: &[CallResolution],
        (bound, past_budget): (bool, bool),
    ) {
        let fold = self.fold;
        // A variable the statement's own call is passed is written where a
        // routine it may run gives it back.
        let written: Vec<&StepAssignment> = effect
            .assigned
            .iter()
            .filter(|assigned| !(bound && assigned.by_text))
            .filter(|assigned| {
                assigned.argument.is_none_or(|argument| {
                    self.may_give_back(effect, resolved, argument, assigned.marked)
                })
            })
            .collect();
        let assigned: Vec<(VarId, PathTexts)> = written
            .into_iter()
            .map(|assigned| match &assigned.pieces {
                Some(pieces) if !(past_budget && names_variable(pieces)) => {
                    let texts = self.assigned_texts(before, effect.scope, assigned, pieces, None);
                    (assigned.variable, texts)
                }
                Some(_) | None => (assigned.variable, PathTexts::Unknown),
            })
            .collect();
        for (id, texts) in assigned {
            if live.variables.get(&id) != Some(&texts) {
                live.variables.insert(id, texts);
            }
        }
        if let Some(objects) = effect.objects() {
            self.land_objects(live, before, objects, start, Some);
        }
        for change in effect.bodies() {
            match change {
                // Where the walk reads the text from the state, the bodies
                // the text puts in force are its walk's.
                BodyChange::Unkeyed(_) | BodyChange::InText { .. } if bound => {}
                BodyChange::Named(written, kind) => {
                    let (key, identity) = self.body_key(before, written, start);
                    match self.keys.bodies.intern(key.clone()) {
                        Some(id) => {
                            let renamed_to = match kind {
                                BodyChangeKind::Rename { to } => Some(to),
                                BodyChangeKind::Define { .. }
                                | BodyChangeKind::Rebody { .. }
                                | BodyChangeKind::Start
                                | BodyChangeKind::Drop
                                | BodyChangeKind::Stop => None,
                            };
                            // A body surely named moves to its new name.
                            if let Some(to) = renamed_to {
                                let to_key = self.renamed_key(
                                    before,
                                    written,
                                    &key,
                                    to,
                                    start,
                                    Some(effect.scope),
                                );
                                // Past the identity bound the statement is
                                // read in part.
                                match (identity, self.keys.bodies.intern(to_key)) {
                                    (Identity::Complete, Some(to)) => {
                                        live.rename_body(BodyId(id), BodyId(to))
                                    }
                                    (Identity::Complete, None) => {
                                        self.read_in_part.insert(start);
                                    }
                                    (Identity::Partial, _) => {}
                                }
                                continue;
                            }
                            let function = effect.bound_function.as_ref().map(|f| &f.name);
                            let (hook, place) = match kind {
                                BodyChangeKind::Define { .. } => {
                                    let hook = self.hook_in(before, written, function, start);
                                    // Refused, it changes nothing.
                                    if self.order_refused(before, written, start, hook.as_ref()) {
                                        continue;
                                    }
                                    (hook, self.hook_place(before, written, start))
                                }
                                BodyChangeKind::Rebody { .. }
                                | BodyChangeKind::Start
                                | BodyChangeKind::Drop
                                | BodyChangeKind::Stop
                                | BodyChangeKind::Rename { .. } => (None, None),
                            };
                            match kind {
                                BodyChangeKind::Define { .. }
                                | BodyChangeKind::Rebody { .. }
                                | BodyChangeKind::Start => {
                                    if let Some(at) = at {
                                        self.put_in_force.entry(at).or_default().insert(id);
                                    }
                                }
                                BodyChangeKind::Drop
                                | BodyChangeKind::Stop
                                | BodyChangeKind::Rename { .. } => {}
                            }
                            live.change_body(&self.keys, BodyId(id), identity, kind, hook, place)
                        }
                        // Past the bound on the identities a run holds apart,
                        // the statement is read in part: this change of it
                        // is not read, and changes nothing.
                        None => {
                            self.read_in_part.insert(start);
                        }
                    }
                }
                BodyChange::StartAll(kind) => live.start_all(&self.keys, *kind),
                BodyChange::Unkeyed(level) => live.unkeyed = live.unkeyed.max(*level),
                BodyChange::InText {
                    routines,
                    apart,
                    kind,
                    on,
                    runs_at,
                } => {
                    let on: std::collections::BTreeSet<RuleKey> = on
                        .iter()
                        .map(|table| rule_key(&fold.qualified_in(before, table, start)))
                        .collect();
                    let runs_at = std::sync::Arc::new(runs_at.clone());
                    for routine in routines {
                        let body = TextBodyIn {
                            kind: *kind,
                            apart: *apart,
                            on: on.clone(),
                            runs_at: std::sync::Arc::clone(&runs_at),
                            surely: on.len() <= 1,
                        };
                        if live.text_bodies.get(routine) != Some(&body) {
                            live.text_bodies.insert(*routine, body);
                        }
                    }
                }
            }
        }
        if let Some(change) = effect.routine_change.as_deref() {
            self.change_routines(live, before, change, start, Some(effect.scope));
        }
    }

    /// The parameters each call of `effect`, a statement that began where
    /// the paths held `before`, binds for each routine of the script a
    /// context there runs: by the routine's own parameters, each to the
    /// argument written to it by name or at its place, else to its
    /// `DEFAULT`; one that takes none, or is given none, is not bound.
    fn bind_arguments(
        &mut self,
        before: &PathContext,
        effect: &StatementStep,
        resolved: &[CallResolution],
        step: &driver::Step<'_>,
    ) {
        for (n, (call, resolution)) in effect.routine_calls.iter().zip(resolved).enumerate() {
            let site = driver::Site {
                at: step.at,
                ordinal: call_ordinal(n),
            };
            for place in &resolution.routines {
                if let Some(bound) = self.bound_for(before, effect, call, *place, step.past_budget)
                {
                    self.bindings.insert((site, *place), bound);
                }
            }
        }
    }

    /// The parameters `call`, of `effect`, a statement that began where the
    /// paths held `before`, binds for the script's routine at `place`
    /// ([`Self::bind_arguments`]); `None` for a routine whose creating
    /// statement the run does not hold.
    fn bound_for(
        &mut self,
        before: &PathContext,
        effect: &StatementStep,
        call: &StepCall,
        place: RoutinePlace,
        past_budget: bool,
    ) -> Option<Vec<Binding>> {
        let fold = self.fold;
        let callee = self
            .created(place)
            .and_then(|created| fold.steps.get(created.index))?;
        let own = place.script().map(VariableScope::Routine)?;
        let mut bound = Vec::new();
        for (position, parameter) in callee.parameters.iter().enumerate() {
            let Some(name) = parameter.name.as_ref().filter(|_| parameter.takes_argument) else {
                continue;
            };
            let Some(variable) = fold.static_keys.variables.id(&(own, name.clone())) else {
                continue;
            };
            let (pieces, scope) = match call.argument_for(&callee.parameters, position) {
                BoundArgument::At(argument) => (argument.pieces.as_deref(), effect.scope),
                BoundArgument::Unbound => (parameter.default.as_deref(), own),
                BoundArgument::NotKnown => continue,
            };
            let Some(pieces) = pieces else {
                continue;
            };
            let reads = ir::dynamic_sql::flattened(pieces)
                .into_iter()
                .filter_map(|piece| match piece {
                    ir::dynamic_sql::TextPiece::Variable { name, session, .. } => {
                        self.names.variable(scope, name, *session)
                    }
                    ir::dynamic_sql::TextPiece::Literal(_)
                    | ir::dynamic_sql::TextPiece::QuotedLiteral(_)
                    | ir::dynamic_sql::TextPiece::TemplateText { .. }
                    | ir::dynamic_sql::TextPiece::Verbatim(_)
                    | ir::dynamic_sql::TextPiece::Value { .. }
                    | ir::dynamic_sql::TextPiece::Rewritten { .. }
                    | ir::dynamic_sql::TextPiece::Choice { .. }
                    | ir::dynamic_sql::TextPiece::Break => None,
                })
                .filter_map(|variable| fold.static_keys.variables.id(&variable))
                .map(|id| (VarId(id), before.variables.get(&VarId(id)).cloned()))
                .collect();
            let texts = match past_budget {
                false => self.splice(before, scope, pieces, None),
                true => PathTexts::Unknown,
            };
            bound.push(Binding {
                variable: VarId(variable),
                texts,
                reads,
            });
        }
        Some(bound)
    }

    /// The statements, as the literal's fold reads them, of the literal
    /// whose body's text `text` is: that very text, not one that reads the
    /// same.
    fn text_steps(&self, text: &str) -> Option<&'f TextSteps> {
        let fold = self.fold;
        self.texts_at
            .get(&(text.as_ptr() as usize))
            .and_then(|at| fold.text_steps.get(*at))
            .filter(|steps| std::ptr::eq(steps.body.text.as_str(), text))
    }

    /// The state SQL text the statement at `holder`, by its step, runs
    /// reads names in, from `live`, a state of the text's walk: where the
    /// statement applied what the text does ([`TextHolder::bound`] not),
    /// the parts of the namespace the text may set are not known in it.
    fn text_names(&self, live: &PathContext, holder: usize, bound: bool) -> PathContext {
        let mut names = live.clone();
        let set = self
            .fold
            .steps
            .get(holder)
            .and_then(StatementStep::namespace)
            .filter(|_| !bound);
        if let Some(set) = set {
            names.forget_parts(&set.parts());
        }
        names
    }

    /// Note that SQL text the statement at `site` runs ran routines that
    /// change `touches` of the session past the text: the Dynamic
    /// context's end gives the statement that ([`Self::text_carried`]).
    fn carry_out_of_text(&mut self, site: driver::Position, touches: &RoutineTouches) {
        let session = !touches.parts.is_empty()
            || touches.role
            || touches.user.is_some()
            || !touches.session.is_empty();
        if session {
            self.text_carried.entry(site).or_default().absorb(touches);
        }
    }

    /// A statement of SQL text a statement of the script runs, where the
    /// walk reads it, as the literal's own fold reads it: what it sets of
    /// the session, its session variables not known (the texts it gives
    /// them are the text's), the network rules, principals and table
    /// properties it changes, the bodies it may put in force as ones the
    /// paths cannot hold apart, the routine it defines, drops or moves,
    /// named as where the running statement stands, and what the routines
    /// its calls run, by name, may change.
    fn text_statement(&mut self, state: &mut ContextState, step: &driver::Step<'_>) {
        let fold = self.fold;
        let Some(TextHolder {
            step: holder,
            site,
            start,
            ..
        }) = self.holder
        else {
            return;
        };
        let Some(text) = self.text_steps(step.text) else {
            return;
        };
        let Some(own) = text.steps.get(step.at.index) else {
            return;
        };
        let Some(live) = state.0.as_mut() else {
            return;
        };
        match step.phase {
            driver::Phase::Before => {}
            // The triggers and rules it runs; the settings made for a
            // transaction alone end with it.
            driver::Phase::After => {
                let after = live.clone();
                let fired = match hooks_in_force(&after) {
                    true => {
                        let writes = self.filled_statement_writes(&after, &own.writes, start);
                        let event = self.definition_event_of(
                            &after,
                            step.stmt,
                            step.text,
                            own.bodies(),
                            start,
                        );
                        self.hooks_fired(&after, writes, event, Some(step.at), true)
                    }
                    false => Vec::new(),
                };
                self.note_fired(step, holder, &fired);
                // What of the session they change lasts past the text as its
                // statement keeps it: the Dynamic context's end carries it.
                let keeps = fold
                    .steps
                    .get(holder)
                    .map_or(dialect::SessionChangesKept::Last, |runner| {
                        runner.text_keeps
                    });
                let mut carried = RoutineTouches::default();
                for Fired { routine, kept, .. } in &fired {
                    if let (Some(_), Some(touches)) = (kept, self.run_of(&after, *routine)) {
                        carried.absorb(&touches.past(keeps));
                    }
                }
                self.carry_out_of_text(site, &carried);
                self.run_fired(live, &after, fired);
                match driver::transaction_end(step.stmt) {
                    driver::TransactionEnd::Ends => live.end_transaction(LocalEnd::Reverts),
                    driver::TransactionEnd::MayEnd => live.end_transaction(LocalEnd::Either),
                    driver::TransactionEnd::Not => {}
                }
                return;
            }
            driver::Phase::Values | driver::Phase::HolderEnd => return,
        }
        let carried = self.text_own_effect(live, text, own, step.past_budget);
        self.carry_out_of_text(site, &carried);
    }

    /// What `own`, a statement of the SQL text `text` that the statement
    /// the walk reads now runs, does by itself in `live`
    /// ([`Self::text_statement`]), `past_budget` where the walk is past its
    /// work budget: what it sets of the session, the objects, bodies and
    /// routines it changes, and what the routines its calls run change.
    /// What those routines change of the session past their return and
    /// past the text, which the text's end gives its statement.
    fn text_own_effect(
        &mut self,
        live: &mut PathContext,
        text: &'f TextSteps,
        own: &'f StatementStep,
        past_budget: bool,
    ) -> RoutineTouches {
        let fold = self.fold;
        let Some(TextHolder {
            step: holder,
            start,
            bound,
            ..
        }) = self.holder
        else {
            return RoutineTouches::default();
        };
        let before = live.clone();
        // What the text names, it names as where the running statement
        // stands.
        let names = self.text_names(&before, holder, bound);
        // A statement holding a value the run does not know: what it names
        // by a name read holds a value not known; what it names through
        // that value is none the run knows. Past the work budget, its own
        // effect still applies; only a value built of variables is not read.
        let unknown = match own.named {
            Naming::Known => false,
            Naming::ThroughUnknown => true,
        };
        if let Some(set) = own.namespace() {
            // A `USE` of a value the text reads is not read here.
            let set = match unknown || set.pending.is_some() {
                true => std::borrow::Cow::Owned(set.named_unknown()),
                false => std::borrow::Cow::Borrowed(set),
            };
            live.set_namespace(&set, None, set.scope);
        }
        // A session variable it assigns holds the text its value writes,
        // where that value is text written of literals and session
        // variables; one whose name is not read is none the run knows.
        for assigned in &own.assigned {
            let session = text
                .keys
                .variables
                .key(assigned.variable.0)
                .filter(|(scope, _)| *scope == VariableScope::Session)
                .and_then(|variable| fold.static_keys.variables.id(variable));
            let Some(id) = session else {
                continue;
            };
            let outer = StepAssignment {
                variable: VarId(id),
                ..assigned.clone()
            };
            let pieces = assigned.pieces.as_deref();
            let read = !unknown
                && pieces.is_some_and(session_pieces)
                && !(past_budget && pieces.is_some_and(names_variable));
            let texts = match (&assigned.pieces, read) {
                (Some(pieces), true) => {
                    let text = Some(text.body.text.as_str());
                    self.assigned_texts(&before, VariableScope::Session, &outer, pieces, text)
                }
                (Some(_), false) | (None, _) => PathTexts::Unknown,
            };
            live.variables.insert(VarId(id), texts);
        }
        let principal_of = |id: PrincipalId| {
            text.keys
                .principals
                .key(id.0)
                .and_then(|principal| fold.static_keys.principals.id(principal))
                .map(PrincipalId)
        };
        match (own.objects(), unknown) {
            (Some(objects), false) => {
                self.land_objects(live, &names, objects, start, principal_of);
            }
            // Each object it names by a name read holds a value not known;
            // one named through the value is none the run knows.
            (Some(objects), true) => {
                let read = |at: &crate::lexer::token::Span| {
                    !text.holes.iter().any(|hole| hole.overlaps(*at))
                };
                let mut named = RoutineTouches::default();
                named.rules.extend(
                    objects
                        .network
                        .iter()
                        .filter(|event| read(&event.at))
                        .map(|event| event.name.name.clone()),
                );
                named.principals.extend(
                    objects
                        .principals
                        .iter()
                        .filter(|(_, _, at)| read(at))
                        .filter_map(|(id, _, _)| principal_of(*id)),
                );
                for change in &objects.properties {
                    if read(&change.table.span) {
                        named.tables.insert(IdentKey::new_as(
                            &change.table.name,
                            crate::dialect::NameKind::Relation,
                        ));
                    }
                }
                live.forget_objects(&self.keys, &named);
            }
            (None, _) => {}
        }
        let mut in_force = Unkeyed::None;
        for change in own.bodies() {
            let apart = match change {
                BodyChange::Named(
                    written,
                    BodyChangeKind::Define { .. }
                    | BodyChangeKind::Rebody { .. }
                    | BodyChangeKind::Start,
                ) => Some(written.kind.runs_apart(self.scheduled)),
                BodyChange::StartAll(kind) => Some(kind.runs_apart(self.scheduled)),
                BodyChange::InText { apart, .. } => Some(*apart),
                BodyChange::Unkeyed(level) => {
                    in_force = in_force.max(*level);
                    None
                }
                // A drop or stop may leave none; the body stays may-run.
                BodyChange::Named(
                    _,
                    BodyChangeKind::Drop | BodyChangeKind::Stop | BodyChangeKind::Rename { .. },
                ) => None,
            };
            let level = match apart {
                Some(true) => Unkeyed::Objects,
                Some(false) => Unkeyed::Routines,
                None => Unkeyed::None,
            };
            in_force = in_force.max(level);
        }
        live.unkeyed = live.unkeyed.max(in_force);
        // The routines its calls run, resolved where it stands, by their
        // names as the text writes them ([`Self::resolve_call`]), each what
        // its body read where it is defined leaves ([`Self::run_calls`]); of
        // the session, what lasts past their return, and past the text as
        // its statement keeps it, which the Dynamic context's end carries. A
        // name no routine of the run answers runs none; SQL text it runs in
        // turn is walked where it runs.
        let among = fold
            .steps
            .get(holder)
            .map_or(0..0, |runner| runner.text_routines.clone());
        let keeps = fold
            .steps
            .get(holder)
            .map_or(dialect::SessionChangesKept::Last, |runner| {
                runner.text_keeps
            });
        let mut runs: Vec<Unwalked> = Vec::new();
        let mut carried = RoutineTouches::default();
        for call in &own.routine_calls {
            let leaves = self.leaves_in(&names, call);
            let resolution = self.resolve_call(&names, call, start, holder, Some(&text.keys));
            for place in &resolution.routines {
                self.text_resolved.entry(holder).or_default().insert(*place);
                if let (Some(touches), Leaves::All) = (self.run_of(&before, *place), leaves) {
                    carried.absorb(&touches.past(keeps));
                }
            }
            let absent = resolution.absent
                || resolution
                    .routines
                    .iter()
                    .any(|place| self.fold.body_unread(*place));
            runs.push(Unwalked {
                routines: resolution
                    .routines
                    .into_iter()
                    .filter(|place| !self.fold.body_unread(*place))
                    .collect(),
                leaves,
                absent,
            });
        }
        self.run_calls(live, runs);
        // A scheduled body of the script's it runs now, as a statement of
        // the script running it does.
        if let Some((kind, name)) = &own.runs_now {
            let kept = match kind.runs_apart(self.scheduled) {
                true => None,
                false => Some(self.run_session.routine_body),
            };
            for routine in fold.touches.bodies_named(*kind, name) {
                if let Some(touches) = self.run_of(&before, *routine) {
                    if kept.is_some() {
                        carried.absorb(&touches.past(keeps));
                    }
                    self.forget_run(live, &before, &touches, kept);
                }
            }
        }
        let Some(change) = own.routine_change.as_deref() else {
            return carried;
        };
        // A routine it names through a value not known is none the run
        // knows by name: it defines, replaces, drops, moves and gives rights
        // to none of them.
        if unknown {
            return carried;
        }
        let change = match change {
            // A routine it defines is at its place among the script's.
            RoutineChange::Define {
                place,
                written,
                signature,
                replaces,
            } => {
                let Some(place) = fold.touches.text_place(among, &text.keys, *place) else {
                    return carried;
                };
                RoutineChange::Define {
                    place,
                    written: written.clone(),
                    signature: signature.clone(),
                    replaces: *replaces,
                }
            }
            RoutineChange::Drop(_)
            | RoutineChange::Rename { .. }
            | RoutineChange::MoveAny
            | RoutineChange::Rights { .. } => change.clone(),
        };
        self.change_routines(live, &names, &change, start, None);
        carried
    }

    /// What each call of each statement of each text a statement of the
    /// script runs may run, where the walk read the text's statements:
    /// resolved in the state the walk reached the statement in, its name
    /// filled as where the running statement stands.
    pub(super) fn text_calls(
        &self,
        tree: &driver::ContextTree,
        states: &driver::PathStates<ContextState>,
    ) -> TextCallResolutions {
        let fold = self.fold;
        let starts: std::collections::BTreeMap<usize, u32> = fold
            .statement_at
            .iter()
            .map(|(&(start, _), &at)| (at, start))
            .collect();
        let mut out = TextCallResolutions::new();
        for (id, info) in tree.contexts() {
            match info.kind {
                Some(driver::ContextKind::Dynamic) => {}
                Some(
                    driver::ContextKind::Definition
                    | driver::ContextKind::Call
                    | driver::ContextKind::Trigger
                    | driver::ContextKind::Rule
                    | driver::ContextKind::Prepared
                    | driver::ContextKind::Anonymous,
                )
                | None => continue,
            }
            let (Some(mut site), Some(text)) = (info.site, tree.own_text(id)) else {
                continue;
            };
            let mut parent = info.parent;
            // Text run by text: the statement of the script running the
            // outermost.
            while let Some(outer) = tree
                .info(site.at.context)
                .filter(|outer| outer.kind == Some(driver::ContextKind::Dynamic))
            {
                let Some(outer_site) = outer.site else {
                    break;
                };
                site = outer_site;
                parent = outer.parent;
            }
            let holder = site.at.index;
            let (Some(steps), Some(start)) = (self.text_steps(text), starts.get(&holder)) else {
                continue;
            };
            let within = parent
                .and_then(|parent| tree.info(parent))
                .and_then(|parent| parent.kind);
            let bound = fold
                .steps
                .get(holder)
                .and_then(|holder| bound_run(holder, within))
                .is_some();
            for (index, own) in steps.steps.iter().enumerate() {
                if own.routine_calls.is_empty() {
                    continue;
                }
                let at = driver::Position { context: id, index };
                let Some(live) = states.before(at).and_then(|state| state.0.as_ref()) else {
                    continue;
                };
                let names = self.text_names(live, holder, bound);
                let resolved: Vec<CallResolution> = own
                    .routine_calls
                    .iter()
                    .map(|call| self.resolve_call(&names, call, *start, holder, Some(&steps.keys)))
                    .collect();
                let record = out
                    .entry((holder, steps.place.clone()))
                    .or_default()
                    .entry(index)
                    .or_default();
                if record.is_empty() {
                    *record = resolved;
                } else {
                    for (seen, now) in record.iter_mut().zip(&resolved) {
                        seen.join(now);
                    }
                }
            }
        }
        out
    }

    fn rights_of(&self, live: &PathContext, routine: RoutinePlace) -> Leaves {
        self.fold.touches.rights_of(Some(live), routine)
    }

    fn run_of(
        &self,
        before: &PathContext,
        routine: RoutinePlace,
    ) -> Option<std::borrow::Cow<'f, RoutineTouches>> {
        let fold = self.fold;
        fold.touches.run_of(Some(before), routine)
    }

    /// What `effect`, a statement the walk reaches where the paths hold
    /// `live`, may change as it runs: its own changes, what the routines its
    /// calls may run may (a child job's apart, which are the job's), any
    /// routine's where it may run any, and what the bodies in force that
    /// run with no call may.
    fn statement_touches(
        &self,
        live: &PathContext,
        effect: &StatementStep,
        step: &driver::Step<'_>,
    ) -> RoutineTouches {
        let fold = self.fold;
        let mut set = RoutineTouches::default();
        set.read(
            effect,
            (step.at.index, step.stmt.span().start),
            &fold.static_keys,
            self.scheduled,
        );
        let mut routines: std::collections::BTreeSet<RoutinePlace> =
            std::collections::BTreeSet::new();
        // The routines each call may run where the paths hold `live`, by
        // place: one dropped on every path is none.
        if effect.job.is_none() {
            let start = step.stmt.span().start;
            for call in &effect.routine_calls {
                routines.extend(
                    self.resolve_call(live, call, start, step.at.index, None)
                        .routines,
                );
            }
        }
        routines.extend(live.running.values().flat_map(|run| run.iter().copied()));
        routines.extend(live.text_bodies.keys().copied());
        routines.extend(
            effect
                .objects()
                .map_or(&[][..], |objects| objects.executes.as_slice())
                .iter()
                .copied(),
        );
        for routine in routines {
            if let Some(touches) = self.run_of(live, routine) {
                set.absorb(&touches);
            }
        }
        // The routines the walk resolved the calls of the text it runs to.
        match step_reach(effect, step.context) {
            CallReach::Routines => {}
            CallReach::Text => {
                for place in self.text_resolved.get(&step.at.index).into_iter().flatten() {
                    if let Some(touches) = self.run_of(live, *place) {
                        set.absorb(&touches);
                    }
                }
            }
        }
        set.in_force = set.in_force.max(live.unkeyed);
        set
    }

    /// The child jobs `awaited` end at an `AWAIT`, in `live`: what one may
    /// change that nothing run since it began may, nor any other job, is
    /// its end's; what two of them may change and nothing else may, their
    /// ends' joined. What a job still running, or one whose end is not
    /// known, may change stays not known.
    fn awaited(&self, live: &mut PathContext, awaited: &[RunningJob]) {
        let before = live.clone();
        let touched = |routines: &Routines| {
            let mut out = RoutineTouches::default();
            for routine in routines.iter() {
                if let Some(touches) = self.run_of(&before, *routine) {
                    out.absorb(&touches);
                }
            }
            out
        };
        let mut blocked = RoutineTouches::default();
        for job in before.jobs.values() {
            blocked.absorb(&touched(&job.routines));
        }
        let mut ended: Vec<(RoutineTouches, &RunningJob, &PathContext)> = Vec::new();
        for job in awaited {
            match &job.end {
                JobEnd::Ended(end) => ended.push((touched(&job.routines), job, end)),
                JobEnd::Starting | JobEnd::NotKnown => {
                    blocked.absorb(&touched(&job.routines));
                }
            }
        }
        let mut since = RoutineTouches::default();
        for (_, job, _) in &ended {
            since.absorb(&job.since);
        }
        let mut shared = RoutineTouches::default();
        for (at, (touches, job, end)) in ended.iter().enumerate() {
            let mut others = blocked.clone();
            for (other, (theirs, _, _)) in ended.iter().enumerate() {
                if other != at {
                    others.absorb(theirs);
                    if other > at {
                        shared.absorb(&touches.shared(theirs));
                    }
                }
            }
            let own = touches.beyond(&job.since).beyond(&others);
            live.take_touched(&self.keys, end, &own);
        }
        let shared = shared.beyond(&blocked).beyond(&since);
        let mut ends = ended.iter().map(|(_, _, end)| *end);
        if let Some(first) = ends.next() {
            let joined = ends.fold(first.clone(), |joined, end| joined.join(end, &self.sets));
            live.take_touched(&self.keys, &joined, &shared);
        }
        // What they changed landed while each job still running ran.
        let mut landed = RoutineTouches::default();
        for job in awaited {
            landed.absorb(&touched(&job.routines));
        }
        let running: Vec<JobOf> = live.jobs.keys().cloned().collect();
        for of in running {
            if let Some(job) = live.jobs.get_mut(&of) {
                let mut since = (*job.since).clone();
                if since.absorb(&landed) {
                    job.since = std::sync::Arc::new(since);
                }
            }
        }
    }

    /// Each write of `writes`, a statement's at `start` (each as written),
    /// its table named as the session fills it where the paths hold `live`;
    /// none whose name is not known there.
    fn filled_statement_writes(
        &self,
        live: &PathContext,
        writes: &[crate::relations::writes::TableWrite],
        start: u32,
    ) -> Vec<FilledWrite> {
        writes
            .iter()
            .filter_map(|write| {
                Some(FilledWrite {
                    table: self.fold.qualified_in(live, &written_table(write)?, start),
                    events: write.events,
                    updated: write.updated.clone(),
                    only: write.only,
                    by: None,
                })
            })
            .collect()
    }

    /// Each of `writes`, a body's, its table named as the session fills it
    /// where its run holds `inside`.
    fn filled_writes<'w>(
        &self,
        inside: &PathContext,
        writes: impl IntoIterator<Item = &'w TouchWrite>,
    ) -> Vec<FilledWrite> {
        writes
            .into_iter()
            .map(|write| FilledWrite {
                table: self.fold.qualified_in(
                    inside,
                    &rule_identity(&write.table),
                    write.start.unwrap_or(u32::MAX),
                ),
                events: write.events,
                updated: write.updated.clone(),
                only: write.only,
                by: None,
            })
            .collect()
    }

    /// What the statement `stmt` of `text`, whose step's body changes are
    /// `bodies`, does to a definition, where a body in force in `live` runs
    /// at one ([`definition_event`]); `None` where none does, or the
    /// statement changes no definition.
    fn definition_event_of(
        &self,
        live: &PathContext,
        stmt: &crate::ast::AstStmt,
        text: &str,
        bodies: &[BodyChange],
        start: u32,
    ) -> Option<DefinitionEvent> {
        let at_definitions = |runs_at: &RunsAt| match runs_at {
            RunsAt::Definitions(_) => true,
            RunsAt::Writes { .. } | RunsAt::NotWritten => false,
        };
        let wanted = live
            .hooks
            .values()
            .any(|hook| at_definitions(&hook.runs_at))
            || live
                .text_bodies
                .values()
                .any(|body| at_definitions(&body.runs_at));
        if !wanted
            || !(driver::changes_definitions(stmt)
                || sp_renames(stmt, text)
                || crate::context_fold::hooks::event_object(stmt).raises)
        {
            return None;
        }
        // The database the statement runs in.
        let database = self.database_is(live, start);
        let span = stmt.span();
        let key = (text.as_ptr() as usize, span.start, span.end);
        if let Some(event) = self.definition_events.borrow().get(&key) {
            return event.clone().map(|event| event.in_database(database));
        }
        // A statement on a database's or the server's trigger, or an event
        // trigger.
        let on_hook = bodies.iter().any(|change| match change {
            BodyChange::Named(written, _) => match written.on {
                WrittenOn::Database | WrittenOn::Server => true,
                WrittenOn::Table(_) | WrittenOn::Unwritten => false,
            },
            BodyChange::StartAll(_) | BodyChange::Unkeyed(_) | BodyChange::InText { .. } => false,
        });
        let event = definition_event(stmt, text, self.dialect, on_hook);
        self.definition_events
            .borrow_mut()
            .insert(key, event.clone());
        event.map(|event| event.in_database(database))
    }

    /// The routines the triggers and rules in force in `live` run where a
    /// statement writes `writes` and changes a definition as `event` says,
    /// none the statement at `own` itself puts in force
    /// ([`Self::put_in_force`]), each once, with what of the session each
    /// keeps (`None` for a body run in a session of its own): those a write
    /// runs ([`crate::catalog::triggers_at`] over the hooks in force,
    /// [`hook_views`], gated by [`HookRun`]), the rows a parent's write
    /// takes into its children running theirs in turn; then those the
    /// writes of their bodies run in turn, named as the session fills them
    /// in each run, where the parts of the namespace the body sets are not
    /// known; where not `follow`, the statement's own writes alone (and the
    /// rows a parent's write takes into its children). A scheduled body's
    /// runs (a task, an alert, an event) are not seen in the script: they
    /// run at no statement.
    fn hooks_fired(
        &self,
        live: &PathContext,
        writes: Vec<FilledWrite>,
        event: Option<DefinitionEvent>,
        own: Option<driver::Position>,
        follow: bool,
    ) -> Vec<Fired> {
        let mut out = Vec::new();
        // A statement that writes no table and changes no definition runs
        // none.
        if !hooks_in_force(live) || (writes.is_empty() && event.is_none()) {
            return out;
        }
        let own = own.and_then(|at| self.put_in_force.get(&at));
        let body = self.run_session.routine_body;
        let order = HookOrder::of(self.dialect.trigger_order(), &self.keys.bodies);
        let by_name = match order {
            HookOrder::Name(bodies) => Some(bodies),
            HookOrder::Created | HookOrder::NotStated => None,
        };
        let (views, ids) =
            hook_views_of(live, |id| own.is_some_and(|own| own.contains(&id.0)), order);
        let views = crate::catalog::HookViews::new(views);
        let mut ran: std::collections::BTreeSet<RoutinePlace> = std::collections::BTreeSet::new();
        // Each table hook a write took rows through, with the table it took
        // them into: a link is followed once.
        let mut linked: std::collections::BTreeSet<(usize, RuleKey)> =
            std::collections::BTreeSet::new();
        let mut pending = writes;
        // A database's or the server's trigger, or an event trigger, runs
        // at the statement's change of a definition.
        if event.is_some() {
            // In the order they run: by name where the dialect says so.
            let mut running: Vec<(&BodyId, &Routines)> = live.running.iter().collect();
            if let Some(bodies) = by_name {
                running.sort_by(|(a, _), (b, _)| {
                    let name = |id: &BodyId| bodies.key(id.0).map(|key| &key.name.2);
                    name(a).cmp(&name(b)).then(a.cmp(b))
                });
            }
            for (id, routines) in running {
                let (Some(key), Some(hook)) = (self.keys.bodies.key(id.0), live.hooks.get(id))
                else {
                    continue;
                };
                if own.is_some_and(|own| own.contains(&id.0)) {
                    continue;
                }
                let runs = match key.kind {
                    BodyKind::Task | BodyKind::Alert | BodyKind::Event => None,
                    BodyKind::Trigger | BodyKind::Rule => {
                        hook.runs_at.runs_at_definition(event.as_ref())
                    }
                };
                if let Some(surely) = runs {
                    out.extend(routines.iter().map(|routine| Fired {
                        routine: *routine,
                        kept: Some(body),
                        by_text: false,
                        surely: surely && hook.surely,
                        round: 0,
                        phase: 0,
                        body: Some(*id),
                    }));
                }
            }
            for (routine, text_body) in live.text_bodies.iter() {
                let runs = match text_body.kind {
                    BodyKind::Task | BodyKind::Alert | BodyKind::Event => None,
                    BodyKind::Trigger | BodyKind::Rule => {
                        text_body.runs_at.runs_at_definition(event.as_ref())
                    }
                };
                if let Some(surely) = runs {
                    out.push(Fired {
                        routine: *routine,
                        kept: (!text_body.apart).then_some(body),
                        by_text: true,
                        surely: surely && text_body.surely,
                        round: 0,
                        phase: 0,
                        body: None,
                    });
                }
            }
            out.retain(|one| ran.insert(one.routine));
            for one in out.iter().filter(|_| follow) {
                if let Some(touches) = self.run_of(live, one.routine) {
                    if !touches.writes.is_empty() {
                        let inside = run_inside(live, &touches);
                        pending.extend(self.filled_writes(&inside, &touches.writes));
                    }
                }
            }
        }
        // Round by round: the hooks the writes of a round run, in the order
        // they fire, then the writes of those they ran.
        let mut round = 0;
        while !pending.is_empty() {
            round += 1;
            let mut run: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
            let mut next: Vec<FilledWrite> = Vec::new();
            for write in &pending {
                let hooks: Vec<crate::catalog::Hook> = crate::catalog::Hook::ALL
                    .into_iter()
                    .filter(
                        |hook| match HookRun::of(false, write.by, *hook, true, write.events) {
                            HookRun::Now => true,
                            HookRun::Returns | HookRun::Skipped => false,
                        },
                    )
                    .collect();
                let seen = crate::catalog::HookedWrite {
                    events: write.events,
                    updated: &write.updated,
                    only: write.only,
                    hooks: &hooks,
                };
                for index in crate::catalog::triggers_at(&views, &write.table, seen) {
                    let Some(view) = views.get(index) else {
                        continue;
                    };
                    match HookRun::of(false, write.by, view.hook, view.per_row, write.events) {
                        HookRun::Now => {}
                        HookRun::Returns | HookRun::Skipped => continue,
                    }
                    match &view.runs {
                        crate::catalog::HookRuns::Body { .. } => {
                            run.insert(index);
                        }
                        // A parent's write takes rows into its child, which
                        // runs the child's row triggers; a child's rows, being
                        // its parent's, run none of the parent's.
                        crate::catalog::HookRuns::Rows(child) => {
                            if view.hook != crate::catalog::Hook::Parent
                                || !linked.insert((index, rule_key(child)))
                            {
                                continue;
                            }
                            next.push(FilledWrite {
                                table: child.clone(),
                                events: view.events.intersection(write.events),
                                updated: write.updated.clone(),
                                only: false,
                                by: Some(crate::catalog::Hook::Parent),
                            });
                        }
                    }
                }
            }
            for index in run {
                let Some((
                    crate::catalog::HookRuns::Body {
                        routines,
                        apart,
                        by_text,
                        surely,
                    },
                    phase,
                )) = views.get(index).map(|view| (&view.runs, view.phase()))
                else {
                    continue;
                };
                for routine in routines {
                    if !ran.insert(*routine) {
                        continue;
                    }
                    if let Some(touches) = self.run_of(live, *routine).filter(|_| follow) {
                        if !touches.writes.is_empty() {
                            let inside = run_inside(live, &touches);
                            next.extend(self.filled_writes(&inside, &touches.writes));
                        }
                    }
                    out.push(Fired {
                        routine: *routine,
                        kept: (!*apart).then_some(body),
                        by_text: *by_text,
                        surely: *surely,
                        round,
                        phase,
                        body: ids.get(index).copied().flatten(),
                    });
                }
            }
            pending = next;
        }
        out
    }

    /// Run `fired`, routines the triggers and rules in force run, in `live`
    /// from `after`, the state they start in ([`Self::run_body`]): round by
    /// round, those of one round in the order they fire, or, where the
    /// dialect states none, in each order, their ends joined (past
    /// [`TEXT_CALL_ORDERS`], each from the state before the round, what each
    /// changes kept). One whose hook some path does not hold in force runs
    /// on the others alone: its end joined with the state it would change.
    fn run_fired(&mut self, live: &mut PathContext, after: &PathContext, fired: Vec<Fired>) {
        if fired.is_empty() {
            return;
        }
        self.run_fired_in(live, after, fired);
    }

    /// Whether `round`, bodies the hooks in force in `live` run at one round
    /// and phase of a statement's writes, run in the order listed: by name
    /// where the dialect says so; as created where each follows the one
    /// before it on every path.
    fn round_in_order(&self, live: &PathContext, round: &[Fired]) -> bool {
        match self.dialect.trigger_order() {
            dialect::TriggerOrder::Name => true,
            dialect::TriggerOrder::Created => {
                round
                    .windows(2)
                    .all(|pair| match (&pair[0].body, &pair[1].body) {
                        (Some(first), Some(next)) => live
                            .hooks
                            .get(next)
                            .is_some_and(|hook| hook.follows.contains(first)),
                        (Some(_) | None, Some(_) | None) => false,
                    })
            }
            dialect::TriggerOrder::NotStated => false,
        }
    }

    /// The contexts of the bodies the triggers and rules in force in `live`
    /// run where the script's statement `step` (its effect `effect`) writes
    /// tables and changes a definition, its own writes alone
    /// ([`Self::hooks_fired`]): each walked where the walk walks calls and
    /// the script defines the routine, else with no body
    /// ([`driver::ScriptDomain::summarised_call`]); the walk of a body's
    /// statements asks in turn for those its writes run. Each runs after the
    /// statement, once, or, where some path does not hold its hook in force,
    /// once or not at all. Where every one surely runs in an order the
    /// dialect states, each runs after the one before it and the
    /// statement's other sites before the first; else in every order. What
    /// each runs is kept by its site ([`Self::hook_sites`]).
    fn hook_requests(
        &self,
        live: &PathContext,
        effect: &StatementStep,
        step: &driver::Step<'_>,
    ) -> Vec<driver::ContextRequest> {
        if !hooks_in_force(live) {
            return Vec::new();
        }
        let start = step.stmt.span().start;
        let writes = self.filled_statement_writes(live, &effect.writes, start);
        let event = self.definition_event_of(live, step.stmt, step.text, effect.bodies(), start);
        let fired = self.hooks_fired(live, writes, event, Some(step.at), false);
        if fired.is_empty() {
            return Vec::new();
        }
        let walks = match (self.fold.calls, live.before) {
            (CallDepth::Walked, Before::Seen) => true,
            (CallDepth::Summarised, _) | (_, Before::NotSeen) => false,
        };
        let mut groups: Vec<&[Fired]> = Vec::new();
        let mut from = 0;
        for at in 1..=fired.len() {
            let ends = fired.get(at).is_none_or(|next| {
                fired
                    .get(from)
                    .is_none_or(|first| (first.round, first.phase) != (next.round, next.phase))
            });
            if ends {
                if let Some(group) = fired.get(from..at) {
                    groups.push(group);
                }
                from = at;
            }
        }
        let chained = fired.iter().all(|one| one.surely)
            && groups
                .iter()
                .all(|group| group.len() < 2 || self.round_in_order(live, group));
        let ordinal = |at: usize| {
            u32::try_from(at)
                .ok()
                .and_then(|at| HOOK_ORDINALS.checked_add(at))
                .unwrap_or(u32::MAX)
        };
        let mut sites = self.hook_sites.borrow_mut();
        fired
            .iter()
            .enumerate()
            .map(|(at, one)| {
                let site = driver::Site {
                    at: step.at,
                    ordinal: ordinal(at),
                };
                sites.insert(site, *one);
                let holder = match one.routine {
                    RoutinePlace::Script(_) => self.created(one.routine),
                    RoutinePlace::Text(_) | RoutinePlace::Carried(_) => None,
                };
                // A body SQL text put in force runs as a trigger.
                let kind = match one.body.and_then(|id| self.keys.bodies.key(id.0)) {
                    Some(key) => match key.kind {
                        BodyKind::Rule => driver::ContextKind::Rule,
                        BodyKind::Trigger | BodyKind::Task | BodyKind::Alert | BodyKind::Event => {
                            driver::ContextKind::Trigger
                        }
                    },
                    None => driver::ContextKind::Trigger,
                };
                driver::ContextRequest {
                    kind,
                    ordinal: site.ordinal,
                    timing: driver::Timing::After,
                    callee: holder,
                    body: holder
                        .filter(|_| walks)
                        .map(|holder| driver::BodySource::Routine { holder }),
                    order: driver::SiteOrder {
                        runs: match one.surely {
                            true => driver::SiteRuns::Once,
                            false => driver::SiteRuns::MayNotRun,
                        },
                        within: (chained && at + 1 < fired.len()).then(|| ordinal(at + 1)),
                    },
                }
            })
            .collect()
    }

    /// [`Self::run_fired`], what the hooks do recorded as any change is.
    fn run_fired_in(&mut self, live: &mut PathContext, after: &PathContext, fired: Vec<Fired>) {
        let mut rounds: Vec<Vec<Fired>> = Vec::new();
        for one in fired {
            match rounds.last_mut() {
                Some(last)
                    if last.first().is_some_and(|first| {
                        (first.round, first.phase) == (one.round, one.phase)
                    }) =>
                {
                    last.push(one)
                }
                Some(_) | None => rounds.push(vec![one]),
            }
        }
        for round in rounds {
            if round.len() < 2 || self.round_in_order(after, &round) {
                for one in &round {
                    self.run_one_fired(live, after, one);
                }
                continue;
            }
            if round.len() > TEXT_CALL_ORDERS {
                let mut left = live.clone();
                let mut left_sets = RoutineTouches::default();
                for one in &round {
                    let mut end = live.clone();
                    self.run_one_fired(&mut end, after, one);
                    let sets = match (self.run_of(after, one.routine), one.kept) {
                        (Some(touches), Some(_)) => touches.into_owned(),
                        (Some(touches), None) => touches.left(Leaves::Objects),
                        (None, _) => RoutineTouches::default(),
                    };
                    left = left.with_changes_of(live, &end, (&left_sets, &sets), &self.sets);
                    left_sets.absorb(&sets);
                }
                *live = left;
                continue;
            }
            let mut ends: Option<PathContext> = None;
            for order in orders(round.len()) {
                let mut end = live.clone();
                for at in order {
                    if let Some(one) = round.get(at) {
                        self.run_one_fired(&mut end, after, one);
                    }
                }
                ends = Some(match ends {
                    Some(standing) => standing.join(&end, &self.sets),
                    None => end,
                });
            }
            if let Some(ends) = ends {
                *live = ends;
            }
        }
    }

    /// `one`, a routine a hook in force runs, run in `live` from `after`;
    /// where some path does not hold its hook, joined with `live`.
    fn run_one_fired(&mut self, live: &mut PathContext, after: &PathContext, one: &Fired) {
        match one.surely {
            true => {
                self.run_body(live, after, one.routine, one.kept, false);
            }
            false => {
                let mut ran = live.clone();
                self.run_body(&mut ran, after, one.routine, one.kept, false);
                *live = live.join(&ran, &self.sets);
            }
        }
    }

    /// The state after `call` from `live`: what one of the routines it may
    /// run leaves, run with no context opened for it ([`Self::run_routine`]),
    /// or, where it may run none, `live`; their ends joined.
    fn run_unwalked(&mut self, live: &PathContext, call: &Unwalked) -> PathContext {
        let kept = match call.leaves {
            Leaves::All => Some(self.run_session.routine_body),
            Leaves::Objects => None,
        };
        let mut ends: Option<PathContext> = None;
        for place in &call.routines {
            let mut end = live.clone();
            self.run_routine(&mut end, live, *place, kept);
            ends = Some(match ends {
                Some(standing) => standing.join(&end, &self.sets),
                None => end,
            });
        }
        match (ends, call.absent) {
            (Some(ends), true) => ends.join(live, &self.sets),
            (Some(ends), false) => ends,
            (None, true | false) => live.clone(),
        }
    }

    /// `calls`, one statement's of SQL text, run in `live` in an order no
    /// vendor states: in each order where there are at most
    /// [`TEXT_CALL_ORDERS`], their ends joined. Past that, each from `live`,
    /// and what each changes kept ([`PathContext::with_changes_of`]): a part
    /// one call changes holds what it leaves; one several change, either's.
    fn run_calls(&mut self, live: &mut PathContext, calls: Vec<Unwalked>) {
        let calls: Vec<Unwalked> = calls
            .into_iter()
            .filter(|call| !call.routines.is_empty())
            .collect();
        if calls.len() > TEXT_CALL_ORDERS {
            let mut left = live.clone();
            let mut left_sets = RoutineTouches::default();
            for call in &calls {
                let end = self.run_unwalked(live, call);
                // What its routines may set of the session, as their runs
                // leave it to the caller.
                let mut sets = RoutineTouches::default();
                for place in &call.routines {
                    if let Some(touches) = self.run_of(live, *place) {
                        let leaves = match (call.leaves, self.rights_of(live, *place)) {
                            (Leaves::All, Leaves::All) => Leaves::All,
                            (Leaves::Objects, Leaves::All | Leaves::Objects)
                            | (Leaves::All, Leaves::Objects) => Leaves::Objects,
                        };
                        sets.absorb(&touches.left(leaves));
                    }
                }
                left = left.with_changes_of(live, &end, (&left_sets, &sets), &self.sets);
                left_sets.absorb(&sets);
            }
            *live = left;
            return;
        }
        let mut ends: Option<PathContext> = None;
        for order in orders(calls.len()) {
            let mut end = live.clone();
            for at in order {
                if let Some(call) = calls.get(at) {
                    end = self.run_unwalked(&end, call);
                }
            }
            ends = Some(match ends {
                Some(standing) => standing.join(&end, &self.sets),
                None => end,
            });
        }
        if let Some(ends) = ends {
            *live = ends;
        }
    }

    /// The routine at `place` run from `before` with no context opened for
    /// it, in `live` ([`Self::run_body`]), with the triggers and rules its
    /// writes may run ([`Self::put_bodies`]).
    fn run_routine(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        place: RoutinePlace,
        kept: Option<dialect::SessionChangesKept>,
    ) {
        self.run_body(live, before, place, kept, true);
    }

    /// The routine at `place` run from `before` with no context opened for
    /// it, in `live`: what its body touches is not known after it. Of the
    /// session, what `kept` keeps (`None`: its objects alone), and none
    /// where its rights in force at `before` keep its caller's session.
    /// Each body it may put in force may be in force after it; where
    /// `fires`, each trigger and rule its writes may run may have run
    /// ([`Self::put_bodies`]). What it may change, `None` for a routine the
    /// run does not hold.
    fn run_body(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        place: RoutinePlace,
        kept: Option<dialect::SessionChangesKept>,
        fires: bool,
    ) -> Option<std::borrow::Cow<'f, RoutineTouches>> {
        let touches = self.run_of(before, place)?;
        let kept = match self.rights_of(before, place) {
            Leaves::All => kept,
            Leaves::Objects => None,
        };
        // A `SET search_path` clause gives the caller's path back at the
        // routine's return over what `SET LOCAL` set inside it; a plain `SET`
        // inside it lasts ("an ordinary SET command (without LOCAL)
        // overrides the SET clause", PostgreSQL `CREATE FUNCTION`).
        match self.fold.sets_path_clause(place) && !touches.session_path {
            true => {
                let mut kept_path = touches.clone().into_owned();
                kept_path
                    .parts
                    .retain(|part| *part != ir::SessionPart::Schema);
                self.forget_touches(live, before, &kept_path, kept, fires);
            }
            false => self.forget_touches(live, before, &touches, kept, fires),
        }
        Some(touches)
    }

    /// What each of `routines`, by their places, run with no context opened
    /// for it from `before`, may change, not known in `live`, of the session
    /// what `kept` keeps ([`Self::forget_run`]): a child job's, whose run is
    /// not one point of the paths.
    fn forget_routines(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        routines: std::collections::BTreeSet<RoutinePlace>,
        kept: Option<dialect::SessionChangesKept>,
    ) {
        for routine in routines {
            if let Some(touches) = self.run_of(before, routine) {
                self.forget_run(live, before, &touches, kept);
            }
        }
    }

    /// [`Self::forget_touches`], with the triggers and rules the run's
    /// writes run in turn ([`Self::put_bodies`]).
    fn forget_run(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        touches: &RoutineTouches,
        kept: Option<dialect::SessionChangesKept>,
    ) {
        self.forget_touches(live, before, touches, kept, true);
    }

    /// What `touches`, a body's run from `before` with no context opened for
    /// it, may change, not known in `live`: of the session, what `kept`
    /// keeps (`None` for a body run in a session of its own, which changes
    /// objects alone); with the bodies it puts in force, and where `fires`,
    /// the triggers and rules its writes run ([`Self::put_bodies`]).
    fn forget_touches(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        touches: &RoutineTouches,
        kept: Option<dialect::SessionChangesKept>,
        fires: bool,
    ) {
        match kept {
            Some(kept) => live.forget_touched(&self.keys, touches, kept),
            None => live.forget_objects(&self.keys, touches),
        }
        self.put_bodies(live, before, touches, fires);
    }

    /// What a run of a routine whose body may change `touches`, with no
    /// context opened for it, does to the bodies that run with no call and
    /// to the triggers, rules and links of tables, in `live`, named as its
    /// statements name them where it runs, from `before`, the state it
    /// begins in. Its statements' order is not read: a body's branches and
    /// loops may run any of them, any number of times, in any order. So
    /// each change it or a routine it carries makes (moving, ending or
    /// putting a body in force), and, where `fires`, the triggers and rules
    /// in force its writes run, may have been made from any state the
    /// others leave: their joins taken until they settle, widened past
    /// [`BODY_CHANGE_ROUNDS`].
    fn put_bodies(
        &mut self,
        live: &mut PathContext,
        before: &PathContext,
        touches: &RoutineTouches,
        fires: bool,
    ) {
        let fires = fires && !touches.writes.is_empty();
        if touches.bodies.is_empty()
            && touches.hooks.is_empty()
            && touches.carried_bodies.is_empty()
            && !fires
        {
            return;
        }
        let inside = run_inside(before, touches);
        let statements: Vec<(usize, u32)> = touches.bodies.union(&touches.hooks).copied().collect();
        // One change and no write: there is no order to read. It is made,
        // as its own block may skip it or not.
        if !fires && touches.carried_bodies.len() + statements.len() == 1 {
            for change in &touches.carried_bodies {
                self.put_carried(live, &inside, change);
            }
            for &(at, start) in &statements {
                if touches.hooks.contains(&(at, start)) {
                    self.put_hooks(live, &inside, at, start);
                }
                if touches.bodies.contains(&(at, start)) {
                    self.put_body_changes(live, &inside, at, start);
                }
            }
            return;
        }
        let mut rounds = 0;
        loop {
            let from = live.clone();
            let mut next = from.clone();
            for change in &touches.carried_bodies {
                let mut one = from.clone();
                self.put_carried(&mut one, &inside, change);
                next = next.join(&one, &self.sets);
            }
            for &(at, start) in &statements {
                let mut one = from.clone();
                if touches.hooks.contains(&(at, start)) {
                    self.put_hooks(&mut one, &inside, at, start);
                }
                if touches.bodies.contains(&(at, start)) {
                    self.put_body_changes(&mut one, &inside, at, start);
                }
                next = next.join(&one, &self.sets);
            }
            if fires {
                let mut fired = next.clone();
                self.fire_writes(&mut fired, &inside, touches.writes.iter().collect());
                next = next.join(&fired, &self.sets);
            }
            rounds += 1;
            if rounds > BODY_CHANGE_ROUNDS {
                self.widen_texts(&from, &mut next);
            }
            if next == from {
                return;
            }
            *live = next;
        }
    }

    /// What `body`, a statement of a routine a script run before carried
    /// makes, does where its run stands now, named as `inside` names it; a
    /// statement a block of its body may skip, on some paths.
    fn put_carried(&mut self, live: &mut PathContext, inside: &PathContext, body: &CarriedBody) {
        // Moving or ending the triggers and rules of tables where none is in
        // force changes nothing, unless it links tables.
        let no_op = match body {
            CarriedBody::Hooks { objects, .. } => !hooks_in_force(live) && objects.links.is_empty(),
            CarriedBody::Named { .. } | CarriedBody::StartAll(_) => false,
        };
        if no_op {
            return;
        }
        let mut ran = match body {
            CarriedBody::Named { surely: false, .. } | CarriedBody::Hooks { surely: false, .. } => {
                Some(live.clone())
            }
            CarriedBody::Named { surely: true, .. }
            | CarriedBody::Hooks { surely: true, .. }
            | CarriedBody::StartAll(_) => None,
        };
        let into = ran.as_mut().unwrap_or(&mut *live);
        match body {
            CarriedBody::Named {
                written,
                change,
                function,
                ..
            } => self.land_body_change(into, inside, written, change, function.as_ref(), u32::MAX),
            CarriedBody::StartAll(kind) => into.start_all(&self.keys, *kind),
            CarriedBody::Hooks { objects, .. } => self.land_hooks(into, inside, objects, u32::MAX),
        }
        if let Some(ran) = ran {
            *live = live.join(&ran, &self.sets);
        }
    }

    /// The triggers and rules `writes`, of a body run with no context opened
    /// for it, named as where the paths hold `inside`, run in `live`, from
    /// the state they reach ([`Self::hooks_fired`]).
    fn fire_writes(
        &mut self,
        live: &mut PathContext,
        inside: &PathContext,
        writes: Vec<&TouchWrite>,
    ) {
        if writes.is_empty() || !hooks_in_force(live) {
            return;
        }
        let writes = self.filled_writes(inside, writes);
        let after = live.clone();
        let fired = self.hooks_fired(&after, writes, None, None, true);
        self.run_fired(live, &after, fired);
    }

    /// What the statement at step `at`, starting at `start`, of a body run
    /// with no context opened for it does to the triggers, rules and links
    /// of tables ([`RoutineTouches::hooks`], [`Self::land_hooks`]), named as
    /// where the paths hold `inside`; under a block of the body that may not
    /// run it, either its effect or none.
    fn put_hooks(&mut self, live: &mut PathContext, inside: &PathContext, at: usize, start: u32) {
        let fold = self.fold;
        let Some(objects) = fold.steps.get(at).and_then(StatementStep::objects) else {
            return;
        };
        match self.under_branch(at) {
            false => self.land_hooks(live, inside, objects, start),
            true => {
                let mut ran = live.clone();
                self.land_hooks(&mut ran, inside, objects, start);
                *live = live.join(&ran, &self.sets);
            }
        }
    }

    /// What the statement at step `at`, starting at `start`, of a body run
    /// with no context opened for it does to the bodies that run with no
    /// call ([`Self::land_bodies`]); under a block of the body that may not
    /// run it, either that or nothing.
    fn put_body_changes(
        &mut self,
        live: &mut PathContext,
        inside: &PathContext,
        at: usize,
        start: u32,
    ) {
        let fold = self.fold;
        let Some(step) = fold.steps.get(at) else {
            return;
        };
        match self.under_branch(at) {
            false => self.land_bodies(live, inside, step, start),
            true => {
                let mut ran = live.clone();
                self.land_bodies(&mut ran, inside, step, start);
                *live = live.join(&ran, &self.sets);
            }
        }
    }

    /// What `step`, a statement starting at `start` of a body run with no
    /// context opened for it, does to the bodies that run with no call,
    /// each named as where the paths hold `inside`, as the walk does it
    /// where the body is read: a definition, a new body, a start, a drop,
    /// a stop or a rename of one named whole surely, of one named in part
    /// on some paths. A body the paths cannot hold apart is among what the
    /// routine puts in force ([`RoutineTouches::in_force`]).
    fn land_bodies(
        &mut self,
        live: &mut PathContext,
        inside: &PathContext,
        step: &StatementStep,
        start: u32,
    ) {
        for change in step.bodies() {
            match change {
                BodyChange::Named(written, kind) => {
                    let function = step.bound_function.as_ref().map(|f| &f.name);
                    self.land_body_change(live, inside, written, kind, function, start);
                }
                BodyChange::StartAll(kind) => live.start_all(&self.keys, *kind),
                BodyChange::Unkeyed(_) | BodyChange::InText { .. } => {}
            }
        }
    }

    /// `kind` made to the body `written` names, by a statement starting at
    /// `start` whose name binds `function`, named as where the paths hold
    /// `inside`, as the walk makes it where the body is read: a body named
    /// whole surely, one named in part on some paths.
    fn land_body_change(
        &mut self,
        live: &mut PathContext,
        inside: &PathContext,
        written: &BodyWritten,
        kind: &BodyChangeKind,
        function: Option<&facts::reasoning::TableIdentity>,
        start: u32,
    ) {
        let (key, identity) = self.body_key(inside, written, start);
        // Past the bound on the identities a run holds apart, the statement
        // is read in part: this change of it is not read.
        let Some(id) = self.keys.bodies.intern(key.clone()) else {
            self.read_in_part.insert(start);
            return;
        };
        let (hook, place) = match kind {
            BodyChangeKind::Rename { to } => {
                // A body surely named moves to its new name; a variable's
                // text is not read here.
                let to_key = self.renamed_key(inside, written, &key, to, start, None);
                // Past the identity bound the statement is read in part.
                match (identity, self.keys.bodies.intern(to_key)) {
                    (Identity::Complete, Some(to)) => live.rename_body(BodyId(id), BodyId(to)),
                    (Identity::Complete, None) => {
                        self.read_in_part.insert(start);
                    }
                    (Identity::Partial, _) => {}
                }
                return;
            }
            BodyChangeKind::Define { .. } => {
                let hook = self.hook_in(inside, written, function, start);
                // Refused, it changes nothing.
                if self.order_refused(inside, written, start, hook.as_ref()) {
                    return;
                }
                (hook, self.hook_place(inside, written, start))
            }
            BodyChangeKind::Rebody { .. }
            | BodyChangeKind::Start
            | BodyChangeKind::Drop
            | BodyChangeKind::Stop => (None, None),
        };
        live.change_body(&self.keys, BodyId(id), identity, kind, hook, place);
    }

    /// [`ScriptContextFold::under_branch`].
    fn under_branch(&self, at: usize) -> bool {
        self.fold.under_branch(at)
    }

    /// Note, where the walk settled, the routines of `fired` the bodies SQL
    /// text put in force ran at `step`, a statement of the script at
    /// `holder` or of the SQL text it runs ([`Self::text_fired`]).
    fn note_fired(&mut self, step: &driver::Step<'_>, holder: usize, fired: &[Fired]) {
        let settled = match step.round {
            driver::Round::Settled => true,
            driver::Round::Measuring(_) => false,
        };
        let by_text: Vec<RoutinePlace> = fired
            .iter()
            .filter(|one| one.by_text)
            .map(|one| one.routine)
            .collect();
        if settled && !by_text.is_empty() {
            self.text_fired.entry(holder).or_default().extend(by_text);
        }
    }

    /// The step of the statement of the script at whose site `context`
    /// opens; `None` for a site in SQL text.
    fn script_site(&self, context: &driver::ContextEntry<'_>) -> Option<&'f StatementStep> {
        let fold = self.fold;
        match std::ptr::eq(context.site_text, self.sql) {
            true => fold.steps.get(context.site.at.index),
            false => None,
        }
    }

    /// `left`, what a call made by the statement at `at` leaves with no
    /// context opened for it, from `live`, the state after the statement's
    /// own effect: the session parts and the variables the statement sets
    /// itself, in an order against the call no vendor states, are either
    /// the statement's or the call's.
    fn either_with_own(&self, left: &mut PathContext, live: &PathContext, at: driver::Position) {
        let Some(site) = self.fold.steps.get(at.index) else {
            return;
        };
        if site.namespace().is_none() && site.assigned.is_empty() {
            return;
        }
        let either = live.join(left, &self.sets);
        if site.namespace().is_some() {
            left.session = either.session.clone();
            left.local = either.local.clone();
        }
        for assigned in &site.assigned {
            match either.variables.get(&assigned.variable) {
                Some(texts) => left.variables.insert(assigned.variable, *texts),
                None => left.variables.remove(&assigned.variable),
            };
        }
    }

    /// A `DO` block past the bounds on the walk, at `call`, run in place in
    /// `live`, `past_budget` where the walk is past its work budget: each
    /// statement of its body in order, as it does by itself with no context
    /// opened for what it runs (of the script, [`Self::script_past_effect`];
    /// of SQL text, [`Self::text_own_effect`]); one under a block of the
    /// body that may not run it (a branch, a loop, a handler), either its
    /// effect or none; none of a routine's body it defines.
    fn do_past(&mut self, live: &mut PathContext, call: &driver::CallSite<'_>, past_budget: bool) {
        match call.text_of {
            driver::TextOf::Script => {
                let mut how = InPlace::Script;
                self.run_bodies(live, call.stmt, &mut how, past_budget);
            }
            driver::TextOf::Own => {
                let (Some(text), Some(holder)) = (self.text_steps(call.text), self.holder) else {
                    return;
                };
                let mut how = InPlace::text(text);
                self.run_bodies(live, call.stmt, &mut how, past_budget);
                if let InPlace::Text { carried, .. } = how {
                    self.carry_out_of_text(holder.site, &carried);
                }
            }
        }
    }

    /// `stmt`, a statement of a body run in place past the bounds on the
    /// walk, run in `live` as `how` reads it: its own effect with no context
    /// opened for what it runs ([`Self::script_past_effect`],
    /// [`Self::text_own_effect`]), then, unless it defines a routine whose
    /// body runs where it is called, what its bodies run
    /// ([`Self::run_bodies`]).
    fn run_in_place(
        &mut self,
        live: &mut PathContext,
        stmt: &crate::ast::AstStmt,
        how: &mut InPlace<'f>,
        past_budget: bool,
    ) {
        let fold = self.fold;
        let step = match how {
            InPlace::Script => {
                let span = stmt.span();
                let Some(&at) = fold.statement_at.get(&(span.start, span.end)) else {
                    return;
                };
                self.script_past_effect(live, stmt, at, past_budget);
                fold.steps.get(at)
            }
            InPlace::Text { text, at, carried } => {
                let text: &'f TextSteps = text;
                let Some(own) = at
                    .get(&(stmt as *const crate::ast::AstStmt as usize))
                    .and_then(|index| text.steps.get(*index))
                else {
                    return;
                };
                carried.absorb(&self.text_own_effect(live, text, own, past_budget));
                Some(own)
            }
        };
        // A `DO` block's body runs where it is written; any other routine's
        // runs where it is called.
        let defines = step.is_some_and(|step| {
            step.routine.is_some() && step.opens != Some(driver::ContextKind::Anonymous)
        });
        if !defines {
            self.run_bodies(live, stmt, how, past_budget);
        }
    }

    /// The bodies `holder` holds, run in place in `live` in order, each
    /// statement as [`Self::run_in_place`] runs it: its branches (`THEN`,
    /// `ELSIF`, `WHEN`, `ELSE`) each from where they begin, joined, and with
    /// where none runs where no `ELSE` is among them; a loop's body once or
    /// not, what a pass grows widened; a handler's or a `CATCH` block's
    /// either run or not ([`super::body_may_skip`]).
    fn run_bodies(
        &mut self,
        live: &mut PathContext,
        holder: &crate::ast::AstStmt,
        how: &mut InPlace<'f>,
        past_budget: bool,
    ) {
        use crate::ast::BodyRole;
        // A body nested deeper than the stack lets the analyzer walk is not
        // read.
        let Some(_frame) = ir::lower::enter_nested() else {
            return;
        };
        let alternative = |role: BodyRole| match role {
            BodyRole::Branch | BodyRole::Else => true,
            BodyRole::Declarations
            | BodyRole::Block
            | BodyRole::Pipe
            | BodyRole::LoopQuery
            | BodyRole::Routine
            | BodyRole::InsertExec
            | BodyRole::Query
            | BodyRole::Loop
            | BodyRole::Catch
            | BodyRole::ExceptionHandler
            | BodyRole::HandlerAction => false,
        };
        let bodies = holder.bodies();
        let mut bodies = bodies.iter().peekable();
        while let Some(body) = bodies.next() {
            let run = |this: &mut Self,
                       state: &mut PathContext,
                       how: &mut InPlace<'f>,
                       stmts: &[crate::ast::AstStmt]| {
                for stmt in stmts {
                    this.run_in_place(state, stmt, how, past_budget);
                }
            };
            match body.role {
                BodyRole::Branch | BodyRole::Else => {
                    let start = live.clone();
                    let mut every = body.role == BodyRole::Else;
                    let mut ends = start.clone();
                    run(self, &mut ends, how, body.stmts);
                    while let Some(next) = bodies.next_if(|next| alternative(next.role)) {
                        every |= next.role == BodyRole::Else;
                        let mut ran = start.clone();
                        run(self, &mut ran, how, next.stmts);
                        ends = ends.join(&ran, &self.sets);
                    }
                    *live = match every {
                        true => ends,
                        false => ends.join(&start, &self.sets),
                    };
                }
                // A pass or none; what a pass grows widened.
                BodyRole::Loop => {
                    let mut pass = live.clone();
                    run(self, &mut pass, how, body.stmts);
                    let mut next = live.join(&pass, &self.sets);
                    self.widen_texts(live, &mut next);
                    *live = next;
                }
                BodyRole::Catch | BodyRole::ExceptionHandler | BodyRole::HandlerAction => {
                    let mut ran = live.clone();
                    run(self, &mut ran, how, body.stmts);
                    *live = live.join(&ran, &self.sets);
                }
                BodyRole::Declarations
                | BodyRole::Block
                | BodyRole::Pipe
                | BodyRole::LoopQuery
                | BodyRole::Routine
                | BodyRole::InsertExec
                | BodyRole::Query => run(self, live, how, body.stmts),
            }
        }
    }

    /// What `stmt`, the statement of the script at step `at`, does by itself
    /// in `live` with no context opened for what it runs, `past_budget`
    /// where the walk is past its work budget: what it sets of the session
    /// and its own effect ([`Self::statement_effect`]); the routines its
    /// calls run, each with no context opened for it ([`Self::run_calls`]); the
    /// SQL text it runs, each text it may be past the bounds
    /// ([`Self::text_past`]), joined, or none where it may not run; the
    /// scheduled bodies it runs now; the triggers and rules its writes and
    /// definitions run; and the end of a transaction it ends.
    fn script_past_effect(
        &mut self,
        live: &mut PathContext,
        stmt: &crate::ast::AstStmt,
        at: usize,
        past_budget: bool,
    ) {
        let fold = self.fold;
        let Some(effect) = fold.steps.get(at) else {
            return;
        };
        let start = stmt.span().start;
        let before = live.clone();
        if effect.routine.is_some() {
            live.owners
                .insert(start, std::sync::Arc::clone(&before.session));
        }
        if let Some(namespace) = effect.namespace() {
            let used = namespace
                .pending
                .as_ref()
                .map(|pending| self.used(&before, start, pending));
            live.set_namespace(namespace, used, namespace.scope);
        }
        let resolved: Vec<CallResolution> = effect
            .routine_calls
            .iter()
            .map(|call| self.resolve_call(&before, call, start, at, None))
            .collect();
        self.statement_effect(
            live,
            &before,
            effect,
            (start, None),
            &resolved,
            (false, past_budget),
        );
        let runs: Vec<Unwalked> = effect
            .routine_calls
            .iter()
            .zip(&resolved)
            .map(|(call, resolution)| Unwalked {
                routines: resolution
                    .routines
                    .iter()
                    .copied()
                    .filter(|place| !fold.body_unread(*place))
                    .collect(),
                leaves: self.leaves_in(&before, call),
                absent: resolution.absent
                    || resolution
                        .routines
                        .iter()
                        .any(|place| fold.body_unread(*place)),
            })
            .collect();
        self.run_calls(live, runs);
        // The SQL text it runs, as the statement holding it.
        let texts: Vec<&'f TextSteps> = effect
            .walks
            .iter()
            .flatten()
            .filter_map(|body| self.text_steps(&body.text))
            .collect();
        if !texts.is_empty() {
            let holder = self.holder.replace(TextHolder {
                step: at,
                site: driver::Position {
                    context: driver::ContextId::ROOT,
                    index: at,
                },
                start,
                bound: false,
            });
            let mut ends: Option<PathContext> = None;
            for text in texts {
                let mut end = live.clone();
                self.text_past(&mut end, text, past_budget);
                ends = Some(match ends {
                    Some(standing) => standing.join(&end, &self.sets),
                    None => end,
                });
            }
            if let Some(ends) = ends {
                *live = match effect.text_may_not_run {
                    true => ends.join(live, &self.sets),
                    false => ends,
                };
            }
            self.holder = holder;
        }
        // A scheduled body run now, in its own session where it has one.
        let kept = match BodyKind::Task.runs_apart(self.scheduled) {
            true => None,
            false => Some(self.run_session.routine_body),
        };
        for routine in effect
            .objects()
            .map_or(&[][..], |objects| objects.executes.as_slice())
        {
            if let Some(touches) = self.run_of(&before, *routine) {
                self.forget_run(live, &before, &touches, kept);
            }
        }
        if hooks_in_force(live) {
            let after = live.clone();
            let writes = self.filled_statement_writes(&after, &effect.writes, start);
            let event = self.definition_event_of(&after, stmt, self.sql, effect.bodies(), start);
            let fired = self.hooks_fired(&after, writes, event, None, true);
            self.run_fired(live, &after, fired);
        }
        match driver::transaction_end(stmt) {
            driver::TransactionEnd::Ends => live.end_transaction(LocalEnd::Reverts),
            driver::TransactionEnd::MayEnd => live.end_transaction(LocalEnd::Either),
            driver::TransactionEnd::Not => {}
        }
    }

    /// SQL text past the bounds on the walk, `text`, run by the statement
    /// whose text the walk reads now, in `live`, `past_budget` where the
    /// walk is past its work budget: its statements run in place
    /// ([`Self::run_in_place`]), each with no context opened for what it
    /// runs ([`Self::text_own_effect`]: what the routines its calls run
    /// touch is not known after them). Its end gives the statement what a walk
    /// of it gives ([`Self::leave`]): the objects its statements leave and,
    /// of the session, what the routines they ran change past the text.
    fn text_past(&mut self, live: &mut PathContext, text: &'f TextSteps, past_budget: bool) {
        let mut inside = live.clone();
        let mut how = InPlace::text(text);
        for stmt in &text.body.script.stmts {
            self.run_in_place(&mut inside, stmt, &mut how, past_budget);
        }
        let carried = match how {
            InPlace::Text { carried, .. } => carried,
            InPlace::Script => RoutineTouches::default(),
        };
        let mut left = live.with_objects_of(&inside);
        left.take_touched(&self.keys, &inside, &carried);
        *live = left;
    }
}

impl ContextDomain<'_> {
    /// How the walk read each call of each statement, by its step: those
    /// the walk recorded where no context runs the routine, and, for each
    /// call context, how the settled passes ran its body.
    pub(super) fn call_readings(
        &self,
        tree: &driver::ContextTree,
        states: &driver::PathStates<ContextState>,
    ) -> std::collections::BTreeMap<usize, Vec<CallReadings>> {
        let mut out = self.readings.clone();
        for (id, info) in tree.contexts() {
            match info.kind {
                Some(driver::ContextKind::Call) => {}
                Some(
                    driver::ContextKind::Definition
                    | driver::ContextKind::Trigger
                    | driver::ContextKind::Rule
                    | driver::ContextKind::Dynamic
                    | driver::ContextKind::Prepared
                    | driver::ContextKind::Anonymous,
                )
                | None => continue,
            }
            let Some(site) = info.site else {
                continue;
            };
            let Some(n) = site
                .ordinal
                .checked_sub(1)
                .and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            let calls = self
                .fold
                .steps
                .get(site.at.index)
                .map_or(0, |step| step.routine_calls.len());
            for run in states.body_runs(id) {
                let reading = match run {
                    driver::BodyRun::Walked => facts::CallReading::Walked,
                    driver::BodyRun::PastDepth => facts::CallReading::PastDepth,
                    driver::BodyRun::PastBudget => facts::CallReading::PastBudget,
                };
                let record = out
                    .entry(site.at.index)
                    .or_insert_with(|| vec![CallReadings::new(); calls]);
                if let Some(seen) = record.get_mut(n) {
                    seen.insert(reading);
                }
            }
        }
        out
    }

    /// The contexts at `effect`, a statement that runs the whole text of a
    /// variable, in a routine's body a call runs: one for each text the
    /// variable holds where the paths hold `state`, with the statements of
    /// it the statement's own reading of that text keeps for the walk
    /// ([`TextSteps`]), and with no body for any other text, or one not
    /// known. `None` elsewhere: the texts read along the paths the walk
    /// began with stand there.
    fn bound_requests(
        &self,
        state: &ContextState,
        effect: &StatementStep,
        step: &driver::Step<'_>,
    ) -> Option<Vec<driver::ContextRequest>> {
        let variable = bound_run(effect, step.context)?.variable;
        let request = |body: Option<driver::BodySource>| driver::ContextRequest {
            kind: driver::ContextKind::Dynamic,
            ordinal: 0,
            timing: driver::Timing::After,
            callee: None,
            body,
            order: driver::SiteOrder::ONCE,
        };
        let Some(live) = state.0.as_ref() else {
            return Some(Vec::new());
        };
        let ids = match live.variables.get(&variable) {
            Some(PathTexts::Held(ids)) => self.sets.texts(*ids),
            Some(PathTexts::Unknown) | None => return Some(vec![request(None)]),
        };
        let fold = self.fold;
        let at = step.stmt.span().start;
        let mut decoded = DecodedLiterals::new();
        Some(
            ids.into_iter()
                .map(|id| {
                    let body =
                        held_text_pieces(&self.held, id, self.sql, self.dialect, &mut decoded)
                            .and_then(|pieces| run_text_place(at, &pieces, self.sql, self.dialect))
                            .and_then(|place| {
                                fold.text_steps.iter().find(|steps| steps.place == place)
                            })
                            .map(|steps| {
                                driver::BodySource::Own(std::sync::Arc::clone(&steps.body))
                            });
                    request(body)
                })
                .collect(),
        )
    }

    /// What of the session SQL text a context runs keeps past it where its
    /// end is the state after its statement: text a variable holds in a
    /// routine's body a call runs ([`Self::bound_requests`]). `None` for
    /// other text, whose statement's own reading says what it does
    /// ([`StatementStep::namespace`]).
    fn bound_text_kept(
        &self,
        context: &driver::ContextEntry<'_>,
    ) -> Option<dialect::SessionChangesKept> {
        let site = self.script_site(context)?;
        bound_run(site, context.within).map(|_| site.text_keeps)
    }

    /// A context at each call of `effect` for each routine of the script it
    /// may run where the paths hold `live`, and one with no body where it
    /// may run none, or one no context walks; where calls are not `walked`,
    /// one with no body at each call that may run a routine
    /// ([`Self::summarised_call`]). Each call runs after the calls in its
    /// arguments, as often as it runs in its statement.
    fn call_requests(
        &self,
        live: &PathContext,
        effect: &StatementStep,
        step: &driver::Step<'_>,
        walked: bool,
    ) -> Vec<driver::ContextRequest> {
        let start = step.stmt.span().start;
        let mut out = Vec::new();
        for (n, call) in effect.routine_calls.iter().enumerate() {
            let resolution = self.resolve_call(live, call, start, step.at.index, None);
            let order = driver::SiteOrder {
                runs: call.runs,
                within: call.within.map(call_ordinal),
            };
            let request = |callee: Option<driver::Position>| driver::ContextRequest {
                kind: driver::ContextKind::Call,
                ordinal: call_ordinal(n),
                timing: driver::Timing::After,
                callee,
                body: callee.map(|holder| driver::BodySource::Routine { holder }),
                order,
            };
            if !walked {
                // A body the run does not read runs nothing it reads. One
                // routine of the script it runs is named, with no body to
                // walk: what its statements do to the transaction is read.
                let read: Vec<RoutinePlace> = resolution
                    .routines
                    .iter()
                    .copied()
                    .filter(|place| !self.fold.body_unread(*place))
                    .collect();
                if !read.is_empty() {
                    let callee = match read.as_slice() {
                        [one] => self.created(*one),
                        [] | [_, _, ..] => None,
                    };
                    out.push(driver::ContextRequest {
                        body: None,
                        ..request(callee)
                    });
                }
                continue;
            }
            let mut unwalked = resolution.absent
                || resolution
                    .routines
                    .iter()
                    .any(|place| self.fold.body_unread(*place));
            // A body the run does not read runs nothing it reads.
            for place in resolution
                .routines
                .iter()
                .filter(|place| !self.fold.body_unread(**place))
            {
                match self.created(*place) {
                    Some(holder) => {
                        // A routine that runs no body for a NULL argument
                        // runs none for a NULL, and may not for a value
                        // that may be one.
                        if let Some(runs) = self.null_runs(call, holder) {
                            let mut request = request(Some(holder));
                            request.order.runs = request.order.runs.max(runs);
                            out.push(request);
                        }
                    }
                    None => unwalked = true,
                }
            }
            if unwalked {
                out.push(request(None));
            }
        }
        out
    }
}

impl ContextDomain<'_> {
    /// How many times the routine created at `holder` runs its body for the
    /// arguments `call` passes, where it runs none for a NULL argument
    /// (`STRICT`, `RETURNS NULL ON NULL INPUT`): `None` where one is the
    /// literal `NULL`, at most once where one may be NULL. A parameter
    /// the call passes nothing binds its `DEFAULT`.
    fn null_runs(&self, call: &StepCall, holder: driver::Position) -> Option<driver::SiteRuns> {
        let Some(callee) = self.fold.steps.get(holder.index) else {
            return Some(driver::SiteRuns::Once);
        };
        match callee.null_skips {
            true => {}
            false => return Some(driver::SiteRuns::Once),
        }
        let defaults = callee
            .parameters
            .iter()
            .enumerate()
            .filter(|(_, parameter)| parameter.takes_argument)
            .filter_map(|(position, parameter)| {
                match call.argument_for(&callee.parameters, position) {
                    BoundArgument::At(_) => None,
                    BoundArgument::Unbound => Some(parameter.default_null),
                    BoundArgument::NotKnown => Some(ArgumentNull::May),
                }
            });
        let passed = call.arguments.iter().map(|argument| argument.null);
        match passed.chain(defaults).max() {
            Some(ArgumentNull::Is) => None,
            Some(ArgumentNull::May) => Some(driver::SiteRuns::MayNotRun),
            Some(ArgumentNull::IsNot) | None => Some(driver::SiteRuns::Once),
        }
    }

    /// How the walk reads `call`, resolved as `resolution` where the paths
    /// hold `before`, apart from the contexts it opens: in a body read
    /// where it is defined, not found where no routine of the run may
    /// answer it, as its definition says, else summarised; elsewhere not
    /// found where it may reach no routine, not run where a routine runs no
    /// body for its arguments,
    /// and summarised where it reaches one no context runs, every one
    /// where its calls open none (`walked`), or any (`any`).
    fn call_reading(
        &self,
        before: &PathContext,
        call: &StepCall,
        resolution: &CallResolution,
        walked: bool,
        any: bool,
    ) -> CallReadings {
        let mut seen = CallReadings::new();
        // A routine whose body the run does not read: the call changes
        // nothing it reads.
        let unread = |place: &&RoutinePlace| self.fold.body_unread(**place);
        if resolution.routines.iter().any(|place| unread(&place)) {
            seen.insert(facts::CallReading::BodyNotRead);
        }
        let read: Vec<RoutinePlace> = resolution
            .routines
            .iter()
            .filter(|place| !unread(place))
            .copied()
            .collect();
        match before.before {
            Before::Seen => {}
            Before::NotSeen => {
                if resolution.routines.is_empty() {
                    seen.insert(facts::CallReading::NotFound);
                }
                if !read.is_empty() {
                    seen.insert(facts::CallReading::Summarised);
                }
                return seen;
            }
        }
        if resolution.absent {
            seen.insert(facts::CallReading::NotFound);
        }
        let mut summarised = false;
        for place in &read {
            match (walked && !any, self.created(*place)) {
                (true, Some(holder)) => {
                    if self.null_runs(call, holder).is_none() {
                        seen.insert(facts::CallReading::NotRun);
                    }
                }
                (true, None) | (false, _) => summarised = true,
            }
        }
        if summarised {
            seen.insert(facts::CallReading::Summarised);
        }
        seen
    }
}

/// The parameters `bound` binds, in `state`, holding the texts of their
/// arguments; where a variable an argument reads holds other texts in
/// `at_call` than where the statement began, the argument may have been
/// read either side of that change: not known.
fn bind_parameters(
    state: &mut PathContext,
    at_call: &im::OrdMap<VarId, PathTexts>,
    bound: Option<&[Binding]>,
) {
    for binding in bound.into_iter().flatten() {
        let moved = binding
            .reads
            .iter()
            .any(|(id, held)| at_call.get(id) != held.as_ref());
        let texts = match moved {
            true => PathTexts::Unknown,
            false => binding.texts,
        };
        state.variables.insert(binding.variable, texts);
    }
}

/// Whether a trigger or a rule a statement or SQL text put in force may be
/// in force in `live`: none can run where none is.
fn hooks_in_force(live: &PathContext) -> bool {
    !live.hooks.is_empty() || !live.text_bodies.is_empty()
}

/// The state a body's run, `touches`, from `before` holds inside: the parts
/// of the namespace it sets, and those its run does not know, not known;
/// a user it changes, changed.
fn run_inside(before: &PathContext, touches: &RoutineTouches) -> PathContext {
    let mut inside = before.clone();
    inside.forget_parts(&touches.parts);
    inside.forget_parts(&touches.inside);
    if touches.user.is_some() {
        inside.change_user();
    }
    inside
}

/// The variable whose whole text `effect` runs where the walk reads that
/// text from the state: in a routine's body a call runs, `within` the
/// kind of the context the statement is in ([`ContextDomain::bound_requests`]).
fn bound_run(effect: &StatementStep, within: Option<driver::ContextKind>) -> Option<&WholeRun> {
    match within {
        Some(driver::ContextKind::Call) => effect.runs_whole.as_deref(),
        Some(
            driver::ContextKind::Definition
            | driver::ContextKind::Trigger
            | driver::ContextKind::Rule
            | driver::ContextKind::Dynamic
            | driver::ContextKind::Prepared
            | driver::ContextKind::Anonymous,
        )
        | None => None,
    }
}

/// What `effect`, in a context of kind `within`, sets of the session as
/// the walk applies it: apart from the text it runs where the walk reads
/// that text from the state ([`bound_run`]), else with the text read.
fn own_namespace(
    effect: &StatementStep,
    within: Option<driver::ContextKind>,
) -> Option<&NamespaceSet> {
    match bound_run(effect, within) {
        Some(run) => run.apart.as_deref(),
        None => effect.namespace(),
    }
}

/// What `effect`, in a context of kind `within`, runs with no context
/// opened for it: where the walk reads the text it runs from the state
/// ([`bound_run`]), the routines of its own calls, the text's being its
/// walk's.
fn step_reach(effect: &StatementStep, within: Option<driver::ContextKind>) -> &CallReach {
    match bound_run(effect, within) {
        Some(_) => &CallReach::Routines,
        None => &effect.calls,
    }
}

/// Whether `pieces`, a value SQL text writes, name no variable but a
/// session's: the script's state holds what each holds.
fn session_pieces(pieces: &[ir::dynamic_sql::TextPiece]) -> bool {
    use ir::dynamic_sql::TextPiece;
    ir::dynamic_sql::flattened(pieces)
        .into_iter()
        .all(|piece| match piece {
            TextPiece::Variable { session, .. } => *session,
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => true,
        })
}

/// Whether `pieces` name a variable: past the work budget, a text built of
/// one is not read.
fn names_variable(pieces: &[ir::dynamic_sql::TextPiece]) -> bool {
    use ir::dynamic_sql::TextPiece;
    ir::dynamic_sql::flattened(pieces)
        .into_iter()
        .any(|piece| match piece {
            TextPiece::Variable { .. } => true,
            TextPiece::Literal(_)
            | TextPiece::QuotedLiteral(_)
            | TextPiece::TemplateText { .. }
            | TextPiece::Verbatim(_)
            | TextPiece::Value { .. }
            | TextPiece::Rewritten { .. }
            | TextPiece::Choice { .. }
            | TextPiece::Break => false,
        })
}

/// The context of kind `kind` the body the statement at `holder` holds
/// opens: a `DO` block's, run in place; a routine's, where it is defined.
fn body_request(kind: driver::ContextKind, holder: driver::Position) -> driver::ContextRequest {
    driver::ContextRequest {
        kind,
        ordinal: 0,
        timing: driver::Timing::After,
        callee: (kind == driver::ContextKind::Definition).then_some(holder),
        body: Some(driver::BodySource::Routine { holder }),
        order: driver::SiteOrder::ONCE,
    }
}

/// The site of the statement's `n`th routine call: ordinal 0 is the
/// statement's own.
/// What of the session a body a trigger or rule runs keeps past it: none
/// of a body run in a session of its own.
fn fired_leaves(one: &Fired) -> Leaves {
    match one.kept {
        Some(_) => Leaves::All,
        None => Leaves::Objects,
    }
}

fn call_ordinal(n: usize) -> u32 {
    u32::try_from(n).map_or(u32::MAX, |n| n.saturating_add(1))
}

/// The most calls of one statement of SQL text whose orders are each read
/// ([`ContextDomain::run_calls`]).
const TEXT_CALL_ORDERS: usize = 3;

/// Every order of `n` items, by their places.
fn orders(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for shorter in orders(n - 1) {
        for at in 0..=shorter.len() {
            let mut order = shorter.clone();
            order.insert(at, n - 1);
            out.push(order);
        }
    }
    out
}

impl driver::ScriptDomain for ContextDomain<'_> {
    type State = ContextState;

    fn entry(&self, _before: &driver::Carried<'_>) -> ContextState {
        ContextState(Some(self.entry.clone()))
    }

    fn bottom(&self) -> ContextState {
        ContextState(None)
    }

    fn transfer(&mut self, state: &mut ContextState, step: &driver::Step<'_>) {
        match step.text_of {
            driver::TextOf::Script => {}
            driver::TextOf::Own => {
                self.text_statement(state, step);
                return;
            }
        }
        let fold = self.fold;
        let Some(effect) = fold.steps.get(step.at.index) else {
            return;
        };
        let Some(live) = state.0.as_mut() else {
            return;
        };
        match step.phase {
            driver::Phase::Before => {
                // The text it runs is walked next, from the state after it.
                if !effect.walks.is_empty() || effect.runs_whole.is_some() {
                    self.holder = Some(TextHolder {
                        step: step.at.index,
                        site: step.at,
                        start: step.stmt.span().start,
                        bound: bound_run(effect, step.context).is_some(),
                    });
                }
                self.apply(live, effect, step);
            }
            // A trigger or rule in force runs at a statement that writes a
            // table it is on, a database's or the server's at one that
            // changes a definition: what its body changes holds after it. A
            // scheduled body's runs (a task, an alert, an event) are not
            // seen in the script, so they change nothing between its
            // statements.
            driver::Phase::After => {
                let body = self.run_session.routine_body;
                // Each body runs from the state after the statement.
                let after = live.clone();
                if hooks_in_force(&after) {
                    let writes = self.filled_statement_writes(
                        &after,
                        &effect.writes,
                        step.stmt.span().start,
                    );
                    let event = self.definition_event_of(
                        &after,
                        step.stmt,
                        step.text,
                        effect.bodies(),
                        step.stmt.span().start,
                    );
                    // Their bodies run in their contexts ([`Self::hook_requests`]).
                    let fired = self.hooks_fired(&after, writes, event, Some(step.at), true);
                    self.note_fired(step, step.at.index, &fired);
                }
                // A job its statement starts ends as the statement does.
                let starting: Vec<JobOf> = live
                    .jobs
                    .iter()
                    .filter(|(_, job)| match job.end {
                        JobEnd::Starting => true,
                        JobEnd::Ended(_) | JobEnd::NotKnown => false,
                    })
                    .map(|(of, _)| of.clone())
                    .collect();
                if !starting.is_empty() {
                    let mut end = live.clone();
                    end.jobs = im::OrdMap::new();
                    let end = std::sync::Arc::new(end);
                    for of in starting {
                        if let Some(job) = live.jobs.get_mut(&of) {
                            job.end = JobEnd::Ended(std::sync::Arc::clone(&end));
                        }
                    }
                }
                // A child job may run on past each statement: an `AWAIT`
                // waits for it, and the outermost statement holding it
                // ends it (a job still running is cancelled).
                let running: std::collections::BTreeSet<RoutinePlace> = live
                    .jobs
                    .values()
                    .flat_map(|job| job.routines.iter().copied())
                    .collect();
                self.forget_routines(live, &after, running, Some(body));
                let awaited: Vec<RunningJob> = match &effect.awaits {
                    Some(Awaited::All) => std::mem::take(&mut live.jobs)
                        .into_iter()
                        .map(|(_, job)| job)
                        .collect(),
                    Some(Awaited::Job(job)) => live
                        .jobs
                        .remove(&JobOf::Held(job.clone()))
                        .into_iter()
                        .collect(),
                    Some(Awaited::NotKnown) | None => Vec::new(),
                };
                if !awaited.is_empty() {
                    self.awaited(live, &awaited);
                }
                if fold
                    .statements
                    .get(step.at.index)
                    .is_some_and(|statement| statement.parent.is_none())
                {
                    live.jobs = im::OrdMap::new();
                }
                // The settings made for a transaction alone end with it: at
                // a `COMMIT` or a `ROLLBACK`, and after a statement of the
                // script run outside a transaction, which is its own.
                let ended = match driver::transaction_end(step.stmt) {
                    driver::TransactionEnd::Ends => Some(LocalEnd::Reverts),
                    driver::TransactionEnd::MayEnd => Some(LocalEnd::Either),
                    driver::TransactionEnd::Not => match (step.at.context, step.transaction) {
                        (driver::ContextId::ROOT, driver::Transaction::Outside) => {
                            Some(LocalEnd::Reverts)
                        }
                        (driver::ContextId::ROOT, driver::Transaction::Either) => {
                            Some(LocalEnd::Either)
                        }
                        (
                            _,
                            driver::Transaction::Open
                            | driver::Transaction::Outside
                            | driver::Transaction::Either,
                        ) => None,
                    },
                };
                if let Some(end) = ended {
                    live.end_transaction(end);
                }
            }
            driver::Phase::Values | driver::Phase::HolderEnd => {}
        }
    }

    fn contexts_at(
        &self,
        state: &ContextState,
        step: &driver::Step<'_>,
    ) -> Vec<driver::ContextRequest> {
        match (step.phase, step.text_of) {
            (driver::Phase::Before, driver::TextOf::Script) => {}
            // A statement of SQL text opens the context of the body it
            // holds, as the script's own do, and one for each text it runs
            // in turn, whose statements the walk reads there.
            (driver::Phase::Before, driver::TextOf::Own) => {
                let Some(own) = self
                    .text_steps(step.text)
                    .and_then(|text| text.steps.get(step.at.index))
                else {
                    return Vec::new();
                };
                return match own.opens {
                    Some(kind) => vec![body_request(kind, step.at)],
                    None => own
                        .walks
                        .iter()
                        .filter_map(|walk| {
                            Some(driver::ContextRequest {
                                kind: driver::ContextKind::Dynamic,
                                ordinal: 0,
                                timing: driver::Timing::After,
                                callee: None,
                                body: Some(driver::BodySource::Own(walk.clone()?)),
                                order: driver::SiteOrder::ONCE,
                            })
                        })
                        .collect(),
                };
            }
            (
                driver::Phase::Values | driver::Phase::HolderEnd | driver::Phase::After,
                driver::TextOf::Script | driver::TextOf::Own,
            ) => return Vec::new(),
        }
        let Some(effect) = self.fold.steps.get(step.at.index) else {
            return Vec::new();
        };
        let reach = step_reach(effect, step.context);
        let calls = state
            .0
            .as_ref()
            .map(|live| {
                let walked = self.walks_calls(live, effect, reach);
                self.call_requests(live, effect, step, walked)
            })
            .unwrap_or_default();
        // A call of a routine nothing read defines is among them.
        let unread = match (effect.unread_run, calls.is_empty()) {
            (Some(driver::ContextKind::Call), false) => None,
            (unread, _) => unread,
        };
        let bound = self.bound_requests(state, effect, step);
        let mut requests = match (effect.opens, bound, unread) {
            (Some(kind), _, _) => vec![body_request(kind, step.at)],
            // The text a variable holds in a call's context.
            (None, Some(bound), _) => bound,
            // Code the run does not read runs here: a context with no body,
            // which changes nothing.
            (None, None, Some(kind)) => vec![driver::ContextRequest {
                kind,
                ordinal: 0,
                timing: driver::Timing::After,
                callee: None,
                body: None,
                order: driver::SiteOrder::ONCE,
            }],
            // SQL text read runs here: one context for each text it may be,
            // alternatives, each with the statements of it the walk reads; a
            // text with none, or not read, changes nothing. Run by a routine
            // a value may name, it may not run.
            (None, None, None) => effect
                .walks
                .iter()
                .map(|walk| driver::ContextRequest {
                    kind: driver::ContextKind::Dynamic,
                    ordinal: 0,
                    timing: driver::Timing::After,
                    callee: None,
                    body: walk.clone().map(driver::BodySource::Own),
                    order: driver::SiteOrder {
                        runs: match effect.text_may_not_run {
                            true => driver::SiteRuns::MayNotRun,
                            false => driver::SiteRuns::Once,
                        },
                        within: None,
                    },
                })
                .collect(),
        };
        // The statement's own context runs after the calls in its values.
        let own = !requests.is_empty();
        requests.extend(calls.into_iter().map(|mut request| {
            if own && request.order.within.is_none() {
                request.order.within = Some(0);
            }
            request
        }));
        // The triggers and rules its writes run, after all of it where they
        // run in a stated order.
        let hooks = state
            .0
            .as_ref()
            .map(|live| self.hook_requests(live, effect, step))
            .unwrap_or_default();
        if let Some(first) = hooks.first().filter(|first| {
            first.order.within.is_some()
                || hooks.len() == 1 && first.order.runs == driver::SiteRuns::Once
        }) {
            let first = first.ordinal;
            for request in requests
                .iter_mut()
                .filter(|request| request.order.within.is_none())
            {
                request.order.within = Some(first);
            }
        }
        requests.extend(hooks);
        requests
    }

    fn assume(
        &self,
        state: &ContextState,
        _guard: &driver::Guard<'_>,
        _holds: bool,
    ) -> ContextState {
        state.clone()
    }

    fn join(&self, a: &ContextState, b: &ContextState) -> ContextState {
        match (&a.0, &b.0) {
            (Some(a), Some(b)) => ContextState(Some(a.join(b, &self.sets))),
            (Some(_), None) => a.clone(),
            (None, Some(_) | None) => b.clone(),
        }
    }

    fn same(&self, a: &ContextState, b: &ContextState) -> bool {
        a == b
    }

    fn widen(&self, previous: &ContextState, next: ContextState) -> ContextState {
        let mut widened = self.join(previous, &next);
        if let (Some(previous), Some(joined)) = (&previous.0, &mut widened.0) {
            self.widen_texts(previous, joined);
        }
        widened
    }

    fn rolled_back(&self, before: &ContextState, after: &ContextState) -> ContextState {
        match (&before.0, &after.0) {
            (Some(before), Some(after)) => ContextState(Some(after.rolled_back_to(
                &self.fold.static_keys,
                &self.sets,
                before,
                self.rollback,
            ))),
            (None, Some(_)) | (Some(_) | None, None) => after.clone(),
        }
    }

    /// The session's settings and session variables a committed
    /// transaction keeps are `to`'s where a rollback keeps them, and either
    /// `start`'s or `to`'s where one may undo them.
    fn kept(&self, start: &ContextState, _from: &ContextState, to: &ContextState) -> ContextState {
        let rollback = match self.rollback {
            dialect::SessionRollback::Kept => dialect::SessionRollback::Kept,
            dialect::SessionRollback::Undone | dialect::SessionRollback::NotStated => {
                dialect::SessionRollback::NotStated
            }
        };
        match (&start.0, &to.0) {
            (Some(start), Some(to)) => ContextState(Some(to.rolled_back_to(
                &self.fold.static_keys,
                &self.sets,
                start,
                rollback,
            ))),
            (None, Some(_)) | (Some(_) | None, None) => to.clone(),
        }
    }

    fn enter(&self, outside: &ContextState, context: &driver::ContextEntry<'_>) -> ContextState {
        match context.kind {
            // Read where it is defined, a routine's body starts from what
            // the script shows there: no statement seen changes it before
            // a call.
            driver::ContextKind::Definition => {
                ContextState(outside.0.as_ref().map(|live| PathContext {
                    before: Before::NotSeen,
                    ..live.clone()
                }))
            }
            // A call this domain opened: the routine's body from its call.
            driver::ContextKind::Call => match (outside.0.as_ref(), self.call_of(context)) {
                (Some(live), Some((call, place))) => {
                    ContextState(Some(self.enter_call(live, context, call, place)))
                }
                (Some(_), None) | (None, _) => outside.clone(),
            },
            // A trigger or rule a write runs: its body from the state after
            // the write, as a call's, with no argument.
            driver::ContextKind::Trigger | driver::ContextKind::Rule => {
                match (
                    outside.0.as_ref(),
                    self.hook_sites.borrow().get(&context.site),
                ) {
                    (Some(live), Some(one)) => ContextState(Some(self.enter_body(
                        live,
                        context,
                        Some(one.routine),
                        fired_leaves(one),
                        false,
                    ))),
                    (Some(_) | None, _) => outside.clone(),
                }
            }
            driver::ContextKind::Anonymous
            | driver::ContextKind::Dynamic
            | driver::ContextKind::Prepared => outside.clone(),
        }
    }

    fn leave(
        &self,
        outside: &ContextState,
        end: &driver::ContextEnd<ContextState>,
        context: &driver::ContextEntry<'_>,
    ) -> ContextState {
        match context.kind {
            driver::ContextKind::Anonymous => end
                .normal
                .clone()
                .or_else(|| end.raised.clone())
                .unwrap_or_else(|| self.bottom()),
            // What SQL text read where it is written does to the session
            // and the variables is its statement's; the objects, routines
            // and bodies it changes stay so.
            driver::ContextKind::Dynamic => {
                let ended = end
                    .normal
                    .as_ref()
                    .or(end.raised.as_ref())
                    .and_then(|state| state.0.as_ref());
                match (&outside.0, ended, self.bound_text_kept(context)) {
                    // Text a variable holds in a call's context: its end,
                    // of the session what lasts past the text.
                    (Some(live), Some(ended), Some(kept)) => {
                        let user = self.text_steps(context.text).and_then(|text| {
                            text.steps
                                .iter()
                                .filter_map(|own| own.namespace().and_then(|set| set.user))
                                .max()
                        });
                        let mut left = ended.clone();
                        left.returned_to(live, kept, user);
                        ContextState(Some(left))
                    }
                    // Else the statement's own reading, with the objects the
                    // text leaves and the text each session variable it
                    // assigns holds at its end.
                    (Some(live), Some(ended), None) => {
                        let mut left = live.with_objects_of(ended);
                        // What the routines its statements ran change of the
                        // session, as the text's end holds it.
                        if let Some(carried) = self.text_carried.get(&context.site.at) {
                            left.take_touched(&self.keys, ended, carried);
                        }
                        // Text run by text: what it assigns is that text's
                        // statement's own reading.
                        let assigned = self
                            .script_site(context)
                            .map_or(&[][..], |site| site.assigned.as_slice());
                        for assigned in assigned.iter().filter(|assigned| assigned.by_text) {
                            let texts = ended
                                .variables
                                .get(&assigned.variable)
                                .copied()
                                .unwrap_or(PathTexts::Unknown);
                            left.variables.insert(assigned.variable, texts);
                        }
                        ContextState(Some(left))
                    }
                    (Some(_), None, _) | (None, Some(_) | None, _) => outside.clone(),
                }
            }
            driver::ContextKind::Call => {
                let ended = end.normal.as_ref().or(end.raised.as_ref());
                match (outside.0.as_ref(), ended, self.call_of(context)) {
                    (Some(live), Some(ContextState(Some(ended))), Some((call, place))) => {
                        ContextState(Some(self.leave_call(live, ended, context, call, place)))
                    }
                    // No path ends the body.
                    (Some(_), Some(ContextState(None)) | None, _) | (None, _, _) => self.bottom(),
                    (Some(_), Some(ContextState(Some(_))), None) => outside.clone(),
                }
            }
            // A trigger or rule a write runs: what its body leaves, as a
            // call's.
            driver::ContextKind::Trigger | driver::ContextKind::Rule => {
                let ended = end.normal.as_ref().or(end.raised.as_ref());
                let one = self.hook_sites.borrow().get(&context.site).copied();
                match (outside.0.as_ref(), ended, one) {
                    (Some(live), Some(ContextState(Some(ended))), Some(one)) => {
                        ContextState(Some(self.left_by_body(
                            live,
                            ended,
                            context,
                            Some(one.routine),
                            fired_leaves(&one),
                            false,
                        )))
                    }
                    // No path ends the body.
                    (Some(_), Some(ContextState(None)) | None, _) | (None, _, _) => self.bottom(),
                    (Some(_), Some(ContextState(Some(_))), None) => outside.clone(),
                }
            }
            driver::ContextKind::Definition | driver::ContextKind::Prepared => outside.clone(),
        }
    }

    /// A `DO` block runs its own body; a call, each routine of the script
    /// it was resolved to where the walk settled, by the statement creating
    /// it; one SQL text or a script run before defines, or SQL text the
    /// statement runs, is not here.
    fn callees(&self, index: usize) -> Option<Vec<driver::Position>> {
        let step = self.fold.steps.get(index)?;
        // SQL text it runs, read or not, is no routine's body here.
        if !step.walks.is_empty() || step.runs_whole.is_some() || step.unread_run.is_some() {
            return None;
        }
        if step.opens == Some(driver::ContextKind::Anonymous) && step.routine.is_some() {
            return Some(vec![driver::Position {
                context: driver::ContextId::ROOT,
                index,
            }]);
        }
        let mut out = Vec::new();
        for resolution in self.callee_resolved.get(&index)? {
            for place in &resolution.routines {
                if self.fold.body_unread(*place) {
                    continue;
                }
                out.push(self.created(*place)?);
            }
        }
        Some(out)
    }

    /// The routines the call at `site` may run, as the walk resolved it
    /// where it reads the statement now: the script's by the statements
    /// holding their bodies, one carried by what its body did to the
    /// transaction where it was read, one SQL text defines as not read
    /// where the run is ([`driver::BodyEffect::not_read`]).
    fn site_callees(&self, site: driver::Site) -> Option<Vec<driver::Callee>> {
        let unwalked = self.unwalked.get(&site)?;
        let fold = self.fold;
        let mut out = Vec::new();
        for place in &unwalked.routines {
            let callee = match place {
                RoutinePlace::Script(_) => driver::Callee::Body(self.created(*place)?),
                RoutinePlace::Carried(at) => driver::Callee::Read(
                    fold.carried
                        .as_deref()
                        .and_then(|carried| carried.effect(*at))
                        .unwrap_or_else(driver::BodyEffect::not_read),
                ),
                RoutinePlace::Text(_) => driver::Callee::Read(driver::BodyEffect::not_read()),
            };
            out.push(callee);
        }
        Some(out)
    }

    fn carries_routines(&self) -> bool {
        self.fold.carried.is_some()
    }

    fn summarised_call(
        &mut self,
        outside: &ContextState,
        call: &driver::CallSite<'_>,
    ) -> ContextState {
        let Some(live) = outside.0.as_ref() else {
            return outside.clone();
        };
        // A cycle's call leaves what the walker gives it.
        match call.why {
            driver::Summary::Cycle => return outside.clone(),
            driver::Summary::NoBody | driver::Summary::PastDepth | driver::Summary::PastBudget => {}
        }
        // A trigger or rule a write runs whose body no context walks (not
        // walked here, past the bounds, or SQL text's): what its body
        // touches is not known after it, and the hooks its own writes run
        // may run ([`Self::run_body`]).
        match call.kind {
            driver::ContextKind::Trigger | driver::ContextKind::Rule => {
                let mut left = live.clone();
                let one = self.hook_sites.borrow().get(&call.site).copied();
                if let Some(one) = one {
                    self.run_body(&mut left, live, one.routine, one.kept, true);
                }
                return ContextState(Some(left));
            }
            driver::ContextKind::Call
            | driver::ContextKind::Definition
            | driver::ContextKind::Dynamic
            | driver::ContextKind::Prepared
            | driver::ContextKind::Anonymous => {}
        }
        // Code the run does not read changes nothing; a call that may run a
        // routine no context there walks, what one of them leaves.
        match call.why {
            driver::Summary::NoBody => {
                let unwalked = match call.kind {
                    driver::ContextKind::Call => self.unwalked.get(&call.site).cloned(),
                    driver::ContextKind::Definition
                    | driver::ContextKind::Trigger
                    | driver::ContextKind::Rule
                    | driver::ContextKind::Dynamic
                    | driver::ContextKind::Prepared
                    | driver::ContextKind::Anonymous => None,
                };
                let Some(unwalked) = unwalked else {
                    return outside.clone();
                };
                let mut left = self.run_unwalked(live, &unwalked);
                self.either_with_own(&mut left, live, call.site.at);
                return ContextState(Some(left));
            }
            driver::Summary::PastDepth | driver::Summary::PastBudget | driver::Summary::Cycle => {}
        }
        let mut left = live.clone();
        match call.kind {
            // The routine it calls, as its body read where it is defined
            // leaves it ([`Self::run_routine`]).
            driver::ContextKind::Call => {
                let place = call
                    .callee
                    .and_then(|callee| self.fold.steps.get(callee.index))
                    .and_then(|step| step.routine)
                    .map(RoutinePlace::Script);
                let leaves = call
                    .site
                    .ordinal
                    .checked_sub(1)
                    .and_then(|n| usize::try_from(n).ok())
                    .and_then(|n| {
                        self.fold
                            .steps
                            .get(call.site.at.index)?
                            .routine_calls
                            .get(n)
                    })
                    .map_or(Leaves::All, |own| self.leaves_in(live, own));
                let kept = match leaves {
                    Leaves::All => Some(self.run_session.routine_body),
                    Leaves::Objects => None,
                };
                if let Some(place) = place {
                    self.run_routine(&mut left, live, place, kept);
                    self.either_with_own(&mut left, live, call.site.at);
                }
            }
            // A `DO` block's body, run in place: what its statements do
            // ([`Self::do_past`]).
            driver::ContextKind::Anonymous => {
                let past_budget = match call.why {
                    driver::Summary::PastBudget => true,
                    driver::Summary::PastDepth
                    | driver::Summary::NoBody
                    | driver::Summary::Cycle => false,
                };
                self.do_past(&mut left, call, past_budget);
            }
            // SQL text: what its own statements do, as the statement
            // running it leaves them ([`Self::text_past`]).
            driver::ContextKind::Dynamic => {
                let text = call.body.and_then(|body| self.text_steps(body));
                if let Some(text) = text {
                    let past_budget = match call.why {
                        driver::Summary::PastBudget => true,
                        driver::Summary::PastDepth
                        | driver::Summary::NoBody
                        | driver::Summary::Cycle => false,
                    };
                    self.text_past(&mut left, text, past_budget);
                }
            }
            // Run above.
            driver::ContextKind::Trigger | driver::ContextKind::Rule => {}
            // As their walks, which change nothing here: a definition's
            // changes stay in its body, and a prepared statement's are its
            // run's.
            driver::ContextKind::Definition | driver::ContextKind::Prepared => {}
        }
        ContextState(Some(left))
    }
}
