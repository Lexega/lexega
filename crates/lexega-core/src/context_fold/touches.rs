// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a routine's body may change wherever it runs, and what of that
//! reaches its caller ([`Leaves`]).

use crate::context_fold::bodies::{
    BodyChange, BodyChangeKind, BodyKind, BodyWritten, Identity, Replaces, Unkeyed,
};
use crate::context_fold::hooks::TouchWrite;
use crate::context_fold::in_force::{
    DroppedRoutine, RenamedTo, RoutineChange, RoutineKey, RoutineName, RoutinePlace,
};
use crate::context_fold::keys::{PrincipalId, StaticKeys, VarId};
use crate::context_fold::namespace::{NamespaceSet, SetScope, UserChange};
use crate::context_fold::objects::PropertyChangeKind;
use crate::context_fold::steps::{StatementStep, StepObjects, TextOrigin};
use crate::context_fold::text_effects::RunnableCall;
use crate::context_fold::variables::{FlowVariable, VariableScope};
use crate::{ast, dialect, facts, ir, IdentKey};

/// What a routine's body may change, wherever it runs, with what the
/// routines it calls or holds may: the namespace parts and session
/// variables it sets, whether it changes the session's user, the network
/// rules, principals and the tables whose properties it changes, by name.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RoutineTouches {
    pub parts: Vec<ir::SessionPart>,
    /// The parts of the namespace not known inside its run beyond `parts`,
    /// which what it leaves its caller does not say: a run with its owner's
    /// rights, or in a session of its own, and what it calls, run in a
    /// namespace not the caller's.
    pub inside: Vec<ir::SessionPart>,
    pub user: Option<UserChange>,
    /// It may set the path for the session: a plain `SET` of it, or one
    /// whose scope is not known, which a routine's `SET search_path`
    /// clause does not undo at its return.
    pub session_path: bool,
    /// It sets the session's role (Snowflake `USE ROLE`).
    pub role: bool,
    pub session: std::collections::BTreeSet<VarId>,
    pub rules: std::collections::BTreeSet<IdentKey>,
    pub principals: std::collections::BTreeSet<PrincipalId>,
    pub tables: std::collections::BTreeSet<IdentKey>,
    /// What a body it puts in force that the paths cannot hold apart may
    /// change.
    pub in_force: Unkeyed,
    /// The calls it makes that no routine of its script answers: read
    /// where a script holding it, such as one running the SQL text that
    /// defines it, answers them.
    pub calls_out: std::collections::BTreeSet<RunnableCall>,
    /// The routines it may define, each by its identity as written, its
    /// place among the routines, and whether it replaces one standing.
    pub defines: std::collections::BTreeSet<(RoutineKey, RoutinePlace, Replaces)>,
    /// The own names of the routines it may drop.
    pub drops: std::collections::BTreeSet<IdentKey>,
    /// The routines it may move, by their own names, and where to.
    pub renames: std::collections::BTreeSet<(IdentKey, RenamedTo)>,
    /// The own names of the routines whose rights it may change.
    pub rights_changed: std::collections::BTreeSet<IdentKey>,
    /// The statements of its body that change a body that runs with no
    /// call (a definition, a new body, a start, a drop, a stop, a rename),
    /// by their steps and where they start.
    pub bodies: std::collections::BTreeSet<(usize, u32)>,
    /// What those may put in force, as a body the paths cannot hold apart:
    /// read so where their statements are another fold's.
    pub bodies_unkeyed: Unkeyed,
    /// The statements of its body that move or end the triggers and rules
    /// of a table (a table renamed or dropped, a schema or database
    /// changed), link tables or enable or disable a table's triggers, by
    /// their steps and where they start.
    pub hooks: std::collections::BTreeSet<(usize, u32)>,
    /// The writes into tables it makes, each as written: a trigger or a
    /// rule on one runs where it does.
    pub writes: std::collections::BTreeSet<TouchWrite>,
    /// The bodies that run with no call it puts in force by statements of
    /// another fold's ([`CarriedBody`]), each with where its statement
    /// starts.
    pub carried_bodies: Vec<CarriedBody>,
}

/// A body that runs with no call a statement of another fold's puts in
/// force, as that statement changes it: named as written, with the
/// function its name binds, and the routines it runs by their places.
#[derive(Debug, Clone)]
pub enum CarriedBody {
    /// `surely` where no block of its routine's body may skip its
    /// statement.
    Named {
        written: BodyWritten,
        change: BodyChangeKind,
        function: Option<facts::reasoning::TableIdentity>,
        surely: bool,
    },
    /// Every stopped body of a kind runs again.
    StartAll(BodyKind),
    /// What a statement does to the triggers, rules and links of tables,
    /// named as written.
    Hooks {
        objects: std::sync::Arc<StepObjects>,
        surely: bool,
    },
}

impl PartialEq for CarriedBody {
    // A statement's hooks part is the one carried, by its identity.
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                CarriedBody::Named {
                    written,
                    change,
                    function,
                    surely,
                },
                CarriedBody::Named {
                    written: w,
                    change: c,
                    function: f,
                    surely: s,
                },
            ) => written == w && change == c && function == f && surely == s,
            (CarriedBody::StartAll(kind), CarriedBody::StartAll(other)) => kind == other,
            (
                CarriedBody::Hooks { objects, surely },
                CarriedBody::Hooks {
                    objects: o,
                    surely: s,
                },
            ) => std::sync::Arc::ptr_eq(objects, o) && surely == s,
            (
                CarriedBody::Named { .. } | CarriedBody::StartAll(_) | CarriedBody::Hooks { .. },
                CarriedBody::Named { .. } | CarriedBody::StartAll(_) | CarriedBody::Hooks { .. },
            ) => false,
        }
    }
}

impl CarriedBody {
    /// The same, with each routine it runs at its place `place` gives;
    /// those it gives none dropped.
    fn placed(&self, place: &impl Fn(RoutinePlace) -> Option<RoutinePlace>) -> Self {
        let placed = |runs: &[RoutinePlace]| runs.iter().filter_map(|at| place(*at)).collect();
        match self {
            CarriedBody::Named {
                written,
                change,
                function,
                surely,
            } => CarriedBody::Named {
                surely: *surely,
                written: written.clone(),
                change: match change {
                    BodyChangeKind::Define {
                        runs,
                        starts,
                        replaces,
                    } => BodyChangeKind::Define {
                        runs: placed(runs),
                        starts: *starts,
                        replaces: *replaces,
                    },
                    BodyChangeKind::Rebody { runs } => {
                        BodyChangeKind::Rebody { runs: placed(runs) }
                    }
                    BodyChangeKind::Drop { .. }
                    | BodyChangeKind::Stop
                    | BodyChangeKind::Start
                    | BodyChangeKind::Rename { .. } => change.clone(),
                },
                function: function.clone(),
            },
            CarriedBody::StartAll(kind) => CarriedBody::StartAll(*kind),
            CarriedBody::Hooks { .. } => self.clone(),
        }
    }
}

/// How the variables and principals one fold names are read in another
/// fold's keys ([`RoutineTouches::rekeyed`]).
pub trait KeysInto {
    fn variable(&mut self, variable: FlowVariable) -> Option<VarId>;
    fn principal(
        &mut self,
        principal: (ir::privilege_plan::PrincipalNamespace, IdentKey),
    ) -> Option<PrincipalId>;
}

/// Each key interned, met now or before.
impl KeysInto for StaticKeys {
    fn variable(&mut self, variable: FlowVariable) -> Option<VarId> {
        self.variables.intern(variable).map(VarId)
    }

    fn principal(
        &mut self,
        principal: (ir::privilege_plan::PrincipalNamespace, IdentKey),
    ) -> Option<PrincipalId> {
        self.principals.intern(principal).map(PrincipalId)
    }
}

/// What of a body's changes reach past its run: all of them, or its
/// objects alone, for a body run in a session of its own or a procedure
/// that may not change its caller's session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leaves {
    All,
    Objects,
}

/// What a run of the routine `stmt` creates leaves its caller: its objects
/// alone for a procedure that runs with its owner's rights where the
/// dialect says such a procedure changes none of its caller's session.
pub(super) fn run_leaves(stmt: &ast::AstStmt, dialect: &dyn dialect::Dialect) -> Leaves {
    rights_leaves(
        crate::statement_runs::procedure_rights(stmt, dialect),
        dialect,
    )
}

/// What a run of a routine with the rights `rights` (`None` for no
/// procedure's) leaves its caller in `dialect`.
pub fn rights_leaves(
    rights: Option<crate::statement_runs::Rights>,
    dialect: &dyn dialect::Dialect,
) -> Leaves {
    use crate::statement_runs::Rights;
    match (dialect.script_flow().owners_rights_session, rights) {
        (dialect::OwnersRightsSession::Unchanged, Some(Rights::Owners)) => Leaves::Objects,
        (
            dialect::OwnersRightsSession::Unchanged,
            Some(Rights::Callers | Rights::NotKnown) | None,
        )
        | (
            dialect::OwnersRightsSession::NotStated,
            Some(Rights::Callers | Rights::Owners | Rights::NotKnown) | None,
        ) => Leaves::All,
    }
}

impl RoutineTouches {
    /// What of these changes lasts past a boundary (SQL text, a routine's
    /// return) that keeps `kept` of the body's changes to the session: the
    /// session variables, objects, bodies put in force and routines
    /// defined, always; the namespace and the user, as `kept` keeps them.
    pub fn past(&self, kept: dialect::SessionChangesKept) -> Self {
        Self {
            parts: match kept.keeps_namespace() {
                true => self.parts.clone(),
                false => Vec::new(),
            },
            user: self.user.filter(|change| change.lasts(kept)),
            // The role lasts where the namespace does.
            role: self.role && kept.keeps_namespace(),
            ..self.clone()
        }
    }

    /// What of these changes `leaves` lets past a run: all, or the objects
    /// alone, with the bodies and routines it puts in force, defines, drops
    /// or moves.
    pub fn left(&self, leaves: Leaves) -> Self {
        match leaves {
            Leaves::All => self.clone(),
            Leaves::Objects => Self {
                parts: Vec::new(),
                inside: [ir::SessionPart::Database, ir::SessionPart::Schema]
                    .into_iter()
                    .chain(self.parts.iter().copied())
                    .chain(self.inside.iter().copied())
                    .fold(Vec::new(), |mut parts, part| {
                        if !parts.contains(&part) {
                            parts.push(part);
                        }
                        parts
                    }),
                user: None,
                role: false,
                session: std::collections::BTreeSet::new(),
                ..self.clone()
            },
        }
    }

    /// The same changes, of a routine in a fold whose keys are `from`, in a
    /// fold whose keys `into` gives and whose places of routines `place`
    /// gives.
    pub fn rekeyed(
        &self,
        from: &StaticKeys,
        into: &mut impl KeysInto,
        place: impl Fn(RoutinePlace) -> Option<RoutinePlace>,
    ) -> Self {
        Self {
            session: self
                .session
                .iter()
                .filter_map(|id| from.variables.key(id.0).cloned())
                .filter_map(|variable| into.variable(variable))
                .collect(),
            principals: self
                .principals
                .iter()
                .filter_map(|id| from.principals.key(id.0).cloned())
                .filter_map(|principal| into.principal(principal))
                .collect(),
            // A routine it defines, by its place in `from`'s fold, at its
            // place in `into`'s.
            defines: self
                .defines
                .iter()
                .filter_map(|(key, at, replaces)| Some((key.clone(), place(*at)?, *replaces)))
                .collect(),
            // Statements of `from`'s fold, which `into`'s cannot name: the
            // bodies carried apart are named in it.
            bodies: std::collections::BTreeSet::new(),
            hooks: std::collections::BTreeSet::new(),
            carried_bodies: self
                .carried_bodies
                .iter()
                .map(|carried| carried.placed(&place))
                .collect(),
            writes: self
                .writes
                .iter()
                .map(|write| TouchWrite {
                    start: None,
                    ..write.clone()
                })
                .collect(),
            in_force: match self.carried_bodies.is_empty() {
                true => self.in_force.max(self.bodies_unkeyed),
                false => self.in_force,
            },
            ..self.clone()
        }
    }

    /// Whether it says nothing by the keys, the places or the statements of
    /// one fold: it is the same in any ([`Self::rekeyed`]).
    pub fn names_no_fold(&self) -> bool {
        self.session.is_empty()
            && self.principals.is_empty()
            && self.defines.is_empty()
            && self.bodies.is_empty()
            && self.hooks.is_empty()
            && self.carried_bodies.is_empty()
            && self.bodies_unkeyed <= self.in_force
            && self.writes.iter().all(|write| write.start.is_none())
    }

    /// What `step` sets of the session read in, each variable it assigns as
    /// the one `variable` gives.
    pub fn read_session(
        &mut self,
        step: &StatementStep,
        variable: impl Fn(VarId) -> Option<VarId>,
    ) {
        for part in step
            .namespace()
            .map(NamespaceSet::parts)
            .unwrap_or_default()
        {
            if !self.parts.contains(&part) {
                self.parts.push(part);
            }
        }
        self.user = self.user.max(step.namespace().and_then(|set| set.user));
        self.session_path |= step.namespace().is_some_and(|set| {
            set.parts().contains(&ir::SessionPart::Schema)
                && match set.scope {
                    SetScope::Session | SetScope::NotKnown => true,
                    SetScope::Transaction => false,
                }
        });
        self.role |= step.namespace().is_some_and(|set| set.role.is_some());
        self.session.extend(
            step.assigned
                .iter()
                .filter_map(|assigned| variable(assigned.variable)),
        );
    }

    /// `step`, a statement of the body at `at` (its step, where it
    /// starts), read in; `scheduled` where the dialect's scheduled bodies
    /// run.
    pub fn read(
        &mut self,
        step: &StatementStep,
        at: (usize, u32),
        keys: &StaticKeys,
        scheduled: dialect::ScheduledBodies,
    ) {
        self.read_session(step, |id| {
            keys.variables
                .key(id.0)
                .is_some_and(|(scope, _)| *scope == VariableScope::Session)
                .then_some(id)
        });
        self.writes.extend(
            step.writes
                .iter()
                .filter_map(|write| TouchWrite::of(write, at.1)),
        );
        for change in step.bodies() {
            match change {
                BodyChange::Unkeyed(level) => self.in_force = self.in_force.max(*level),
                // Read from a body, a body text puts in force is one any of
                // the routines may run.
                BodyChange::InText { apart, .. } => {
                    self.in_force = self.in_force.max(match apart {
                        true => Unkeyed::Objects,
                        false => Unkeyed::Routines,
                    })
                }
                BodyChange::Named(
                    written,
                    BodyChangeKind::Define { .. }
                    | BodyChangeKind::Rebody { .. }
                    | BodyChangeKind::Start,
                ) => self.put_in_force(at, written.kind, scheduled),
                BodyChange::StartAll(kind) => self.put_in_force(at, *kind, scheduled),
                // Done where its body runs, as its statement is reached.
                BodyChange::Named(
                    _,
                    BodyChangeKind::Drop { .. }
                    | BodyChangeKind::Stop
                    | BodyChangeKind::Rename { .. },
                ) => {
                    self.bodies.insert(at);
                }
            }
        }
        match step.routine_change.as_deref() {
            Some(RoutineChange::Define {
                place,
                written,
                signature,
                replaces,
            }) => {
                // Named where it runs: surely only where the name writes
                // every part the session would fill.
                let identity = match (&written.database, &written.schema) {
                    (Some(_), Some(_)) => Identity::Complete,
                    (None, _) | (_, None) => Identity::Partial,
                };
                let key = RoutineKey {
                    name: RoutineName::of(written),
                    signature: signature.clone(),
                    identity,
                };
                self.defines.insert((key, *place, *replaces));
            }
            Some(RoutineChange::Drop {
                routines: dropped, ..
            }) => {
                for routine in dropped {
                    match routine {
                        DroppedRoutine::Named { written, .. } => {
                            self.drops.insert(written.name.clone());
                        }
                        // A name not read drops no routine known by name.
                        DroppedRoutine::Unread => {}
                    }
                }
            }
            Some(RoutineChange::Rename { from, to, .. }) => {
                self.renames.insert((from.name.clone(), to.clone()));
            }
            // A routine named by a value not known is none known by name.
            Some(RoutineChange::MoveAny) => {}
            Some(RoutineChange::Rights { from, .. }) => {
                self.rights_changed.insert(from.name.clone());
            }
            None => {}
        }
        let Some(objects) = step.objects() else {
            return;
        };
        if objects.moves_hooks() {
            self.hooks.insert(at);
        }
        self.rules
            .extend(objects.network.iter().map(|event| event.name.name.clone()));
        self.principals
            .extend(objects.principals.iter().map(|(id, _, _)| *id));
        for change in &objects.properties {
            self.tables.insert(IdentKey::new_as(
                &change.table.name,
                crate::dialect::NameKind::Relation,
            ));
            match &change.change {
                PropertyChangeKind::Rename { to } | PropertyChangeKind::Swap { with: to } => {
                    self.tables.insert(IdentKey::new_as(
                        &to.name,
                        crate::dialect::NameKind::Relation,
                    ));
                }
                PropertyChangeKind::Replace(_)
                | PropertyChangeKind::Update(_)
                | PropertyChangeKind::Clear => {}
            }
        }
    }

    /// The statement at `at` may put a body of `kind` in force.
    fn put_in_force(
        &mut self,
        at: (usize, u32),
        kind: BodyKind,
        scheduled: dialect::ScheduledBodies,
    ) {
        self.bodies.insert(at);
        self.bodies_unkeyed = self.bodies_unkeyed.max(match kind.runs_apart(scheduled) {
            true => Unkeyed::Objects,
            false => Unkeyed::Routines,
        });
    }

    /// What `leaves` lets past a run of `other` read in; whether that added
    /// anything.
    fn absorb_left(&mut self, other: &Self, leaves: Leaves) -> bool {
        match leaves {
            Leaves::All => self.absorb(other),
            Leaves::Objects => self.absorb(&other.left(Leaves::Objects)),
        }
    }

    /// `other` read in; whether that added anything.
    pub fn absorb(&mut self, other: &Self) -> bool {
        let before = (
            self.parts.len(),
            self.inside.len(),
            self.user,
            self.role,
            self.session.len(),
            self.rules.len(),
            self.principals.len(),
            self.tables.len(),
            self.in_force,
            self.calls_out.len(),
            (
                self.defines.len(),
                self.drops.len(),
                self.renames.len(),
                self.rights_changed.len(),
                self.bodies.len(),
                self.bodies_unkeyed,
                self.writes.len(),
                self.hooks.len(),
                self.carried_bodies.len(),
            ),
        );
        for part in &other.parts {
            if !self.parts.contains(part) {
                self.parts.push(*part);
            }
        }
        for part in &other.inside {
            if !self.inside.contains(part) {
                self.inside.push(*part);
            }
        }
        self.user = self.user.max(other.user);
        self.session_path |= other.session_path;
        self.role |= other.role;
        self.session.extend(other.session.iter().copied());
        self.rules.extend(other.rules.iter().cloned());
        self.principals.extend(other.principals.iter().copied());
        self.tables.extend(other.tables.iter().cloned());
        self.in_force = self.in_force.max(other.in_force);
        self.calls_out.extend(other.calls_out.iter().cloned());
        self.defines.extend(other.defines.iter().cloned());
        self.drops.extend(other.drops.iter().cloned());
        self.renames.extend(other.renames.iter().cloned());
        self.rights_changed
            .extend(other.rights_changed.iter().cloned());
        self.bodies.extend(other.bodies.iter().copied());
        self.bodies_unkeyed = self.bodies_unkeyed.max(other.bodies_unkeyed);
        self.writes.extend(other.writes.iter().cloned());
        self.hooks.extend(other.hooks.iter().copied());
        for body in &other.carried_bodies {
            if !self.carried_bodies.contains(body) {
                self.carried_bodies.push(body.clone());
            }
        }
        before
            != (
                self.parts.len(),
                self.inside.len(),
                self.user,
                self.role,
                self.session.len(),
                self.rules.len(),
                self.principals.len(),
                self.tables.len(),
                self.in_force,
                self.calls_out.len(),
                (
                    self.defines.len(),
                    self.drops.len(),
                    self.renames.len(),
                    self.rights_changed.len(),
                    self.bodies.len(),
                    self.bodies_unkeyed,
                    self.writes.len(),
                    self.hooks.len(),
                    self.carried_bodies.len(),
                ),
            )
    }
}

/// What each routine of a script may change where it runs, through the
/// routines it calls or holds at any depth ([`RoutineTouches`]).
#[derive(Debug, Clone, Default)]
pub struct ScriptTouches {
    /// By the routine's place ([`PlaceLayout`]).
    routines: Vec<std::sync::Arc<RoutineTouches>>,
    /// Where each routine SQL text the script runs defines is defined, in
    /// the order of their places.
    pub origins: Vec<TextOrigin>,
    /// What each routine's run leaves its caller by its definition's
    /// rights, by its place ([`PlaceLayout`]); `routines` holds what each
    /// may change inside its run.
    leaves: Vec<Leaves>,
    layout: PlaceLayout,
    /// The routines the bodies of each kind and name the script defines
    /// run: what a statement running one now runs.
    pub bodies_named: std::collections::BTreeMap<(BodyKind, IdentKey), Vec<RoutinePlace>>,
    /// The routines a call of each name may run, by the last part of it.
    named: std::collections::BTreeMap<IdentKey, Vec<RoutinePlace>>,
}

/// How many routines of each place a script's touches hold, in the order
/// they are held: the script's, then the text's, then those carried.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlaceLayout {
    pub(super) script: usize,
    pub(super) text: usize,
    pub(super) carried: usize,
}

impl PlaceLayout {
    /// Where `place` is held; `None` past the routines of its kind.
    pub(super) fn index(self, place: RoutinePlace) -> Option<usize> {
        match place {
            RoutinePlace::Script(at) => (at < self.script).then_some(at),
            RoutinePlace::Text(at) => (at < self.text).then_some(self.script + at),
            RoutinePlace::Carried(at) => {
                (at < self.carried).then_some(self.script + self.text + at)
            }
        }
    }

    /// How many routines it holds.
    pub(super) fn len(self) -> usize {
        self.script + self.text + self.carried
    }
}

/// The routines `routine` calls, holds or runs by `edges` or `text_edges`
/// ([`ScriptTouches::closed`]).
fn callees<'e>(
    edges: &'e [Vec<(usize, Leaves)>],
    text_edges: &'e [Vec<(usize, Option<dialect::SessionChangesKept>)>],
    routine: usize,
) -> impl Iterator<Item = usize> + 'e {
    let direct = edges.get(routine).into_iter().flatten();
    let by_text = text_edges.get(routine).into_iter().flatten();
    direct
        .map(|(callee, _)| *callee)
        .chain(by_text.map(|(callee, _)| *callee))
}

/// The routines `0..count`, each after those it leads to by [`callees`],
/// save on a cycle.
fn callees_first(
    count: usize,
    edges: &[Vec<(usize, Leaves)>],
    text_edges: &[Vec<(usize, Option<dialect::SessionChangesKept>)>],
) -> Vec<usize> {
    let mut order = Vec::with_capacity(count);
    let mut met = vec![false; count];
    for start in 0..count {
        if std::mem::replace(&mut met[start], true) {
            continue;
        }
        let mut open = vec![(start, callees(edges, text_edges, start))];
        while let Some((routine, rest)) = open.last_mut() {
            match rest.next() {
                Some(callee) => {
                    if met
                        .get_mut(callee)
                        .is_some_and(|met| !std::mem::replace(met, true))
                    {
                        open.push((callee, callees(edges, text_edges, callee)));
                    }
                }
                None => {
                    order.push(*routine);
                    open.pop();
                }
            }
        }
    }
    order
}

impl ScriptTouches {
    /// The closure of `own` over `edges` (a routine's callees, by name, the
    /// routines its body holds and the bodies it runs or defines, each with
    /// what of its changes reach the routine) and `text_edges` (the
    /// routines SQL text its body runs calls by name, each with what of its
    /// changes to the session lasts past the text, `None` for its objects
    /// alone). A callee's run leaves what calls it what `leaves` says of
    /// it; each routine's touches are what may change inside its run. Each
    /// list is by place, as `layout` holds them; `defined` what each run
    /// leaves by its definition's rights.
    pub(super) fn closed(
        layout: PlaceLayout,
        own: Vec<std::sync::Arc<RoutineTouches>>,
        edges: &[Vec<(usize, Leaves)>],
        text_edges: &[Vec<(usize, Option<dialect::SessionChangesKept>)>],
        leaves: &[Leaves],
        defined: Vec<Leaves>,
    ) -> Self {
        let leaves_of = |routine: usize| leaves.get(routine).copied().unwrap_or(Leaves::All);
        // What each may change inside its run; what of it its run leaves
        // a caller is the rights' in force there.
        let mut routines = own;
        let mut callers: Vec<Vec<usize>> = vec![Vec::new(); routines.len()];
        for routine in 0..routines.len() {
            for callee in callees(edges, text_edges, routine) {
                if let Some(callers) = callers.get_mut(callee) {
                    callers.push(routine);
                }
            }
        }
        let order = callees_first(routines.len(), edges, text_edges);
        // Each is read again once a callee grew after it was: a pass adds at
        // least one key or is the last, and the keys are finite.
        let mut unread = vec![true; routines.len()];
        while unread.contains(&true) {
            for &routine in &order {
                if !std::mem::replace(&mut unread[routine], false) {
                    continue;
                }
                if callees(edges, text_edges, routine).next().is_none() {
                    continue;
                }
                let mut added = RoutineTouches::default();
                for (callee, reach) in edges.get(routine).into_iter().flatten() {
                    if let Some(touches) = routines.get(*callee) {
                        let reach = match (leaves_of(*callee), *reach) {
                            (Leaves::All, Leaves::All) => Leaves::All,
                            (Leaves::Objects, Leaves::All | Leaves::Objects)
                            | (Leaves::All, Leaves::Objects) => Leaves::Objects,
                        };
                        added.absorb_left(touches, reach);
                    }
                }
                for (callee, kept) in text_edges.get(routine).into_iter().flatten() {
                    if let Some(touches) = routines.get(*callee) {
                        let left = touches.left(leaves_of(*callee));
                        match kept {
                            Some(kept) => added.absorb(&left.past(*kept)),
                            None => added.absorb(&left.left(Leaves::Objects)),
                        };
                    }
                }
                if routines
                    .get_mut(routine)
                    .is_some_and(|touches| std::sync::Arc::make_mut(touches).absorb(&added))
                {
                    for &caller in callers.get(routine).into_iter().flatten() {
                        unread[caller] = true;
                    }
                }
            }
        }
        Self {
            routines,
            leaves: defined,
            layout,
            ..Self::default()
        }
    }

    /// These touches, with the text's routines defined at `origins`.
    pub(super) fn with_origins(self, origins: Vec<TextOrigin>) -> Self {
        Self { origins, ..self }
    }

    /// These touches, with the routines a call of each name may run.
    pub(super) fn with_named(
        self,
        named: std::collections::BTreeMap<IdentKey, Vec<RoutinePlace>>,
    ) -> Self {
        Self { named, ..self }
    }

    /// Whether a call of `name` is read as one of the routine at `place`.
    pub fn names(&self, name: &IdentKey, place: RoutinePlace) -> bool {
        self.named
            .get(name)
            .is_some_and(|places| places.contains(&place))
    }

    /// These touches, with the routines the bodies of each kind and name
    /// the script defines run ([`Self::bodies_named`]).
    pub(super) fn with_bodies_named(
        self,
        bodies_named: std::collections::BTreeMap<(BodyKind, IdentKey), Vec<RoutinePlace>>,
    ) -> Self {
        Self {
            bodies_named,
            ..self
        }
    }

    /// What the routine at `place` may change inside its run.
    pub fn of(&self, place: RoutinePlace) -> Option<&RoutineTouches> {
        self.shared(place).map(|touches| &**touches)
    }

    /// [`Self::of`], to keep.
    pub fn shared(&self, place: RoutinePlace) -> Option<&std::sync::Arc<RoutineTouches>> {
        self.routines.get(self.layout.index(place)?)
    }

    /// What the routine at `place` leaves its callers by its definition's
    /// rights.
    pub fn defined_leaves(&self, place: RoutinePlace) -> Leaves {
        self.layout
            .index(place)
            .and_then(|index| self.leaves.get(index))
            .copied()
            .unwrap_or(Leaves::All)
    }

    /// What a run of the routine at `routine` may change: inside it, and of
    /// that what its definition's rights let past it.
    pub(super) fn defined_run(
        &self,
        routine: RoutinePlace,
    ) -> Option<std::borrow::Cow<'_, RoutineTouches>> {
        self.run_under(routine, self.defined_leaves(routine))
    }

    /// What a run of the routine at `routine` may change: inside it, and of
    /// that what `leaves` lets past it.
    pub fn run_under(
        &self,
        routine: RoutinePlace,
        leaves: Leaves,
    ) -> Option<std::borrow::Cow<'_, RoutineTouches>> {
        let touches = self.of(routine)?;
        Some(match leaves {
            Leaves::All => std::borrow::Cow::Borrowed(touches),
            Leaves::Objects => std::borrow::Cow::Owned(touches.left(Leaves::Objects)),
        })
    }
}

/// The routines the scripts read before a script leave in force, for its
/// steps to resolve calls against.
pub trait CarriedInto {
    /// Each, read into the keys `into`.
    fn read_into(&self, into: &mut StaticKeys) -> Vec<CarriedIn>;
}

/// No routine carried: a script read alone, or the first of a run.
pub struct NothingCarried;

impl CarriedInto for NothingCarried {
    fn read_into(&self, _into: &mut StaticKeys) -> Vec<CarriedIn> {
        Vec::new()
    }
}

/// A routine carried to the start of a script, read into its keys.
pub struct CarriedIn {
    pub names: std::sync::Arc<std::collections::BTreeSet<IdentKey>>,
    pub touches: std::sync::Arc<RoutineTouches>,
    pub leaves: Leaves,
    /// A name of it is new since the others carried were last read: what it
    /// may change is not yet in the touches of those that call it so.
    pub renamed: bool,
}
