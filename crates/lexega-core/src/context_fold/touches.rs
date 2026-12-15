// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a routine's body may change wherever it runs, and what of that
//! reaches its caller ([`Leaves`]).

use crate::context_fold::bodies::{
    BodyChange, BodyChangeKind, BodyKey, BodyKind, BodyWritten, Identity, Replaces, Unkeyed,
};
use crate::context_fold::hooks::{RunsAt, TouchWrite};
use crate::context_fold::in_force::{
    DroppedRoutine, InForce, RenamedTo, RoutineChange, RoutineKey, RoutineName, RoutinePlace,
};
use crate::context_fold::keys::{
    BodyId, Interned, PathKeys, PrincipalId, RuleKey, StaticKeys, VarId,
};
use crate::context_fold::namespace::{NamespaceSet, SetScope, UserChange};
use crate::context_fold::objects::PropertyChangeKind;
use crate::context_fold::path_state::{HookIn, PathContext, Routines, TableLink};
use crate::context_fold::steps::{StatementStep, StepObjects, StepParameter, TextOrigin};
use crate::context_fold::text_effects::RunnableCall;
use crate::context_fold::variables::{FlowVariable, VariableScope};
use crate::context_fold::FunctionBinding;
use crate::{ast, dialect, driver, facts, ir, IdentKey};

/// What a routine's body may change, wherever it runs, with what the
/// routines it calls or holds may: the namespace parts and session
/// variables it sets, whether it changes the session's user, the network
/// rules, principals and the tables whose properties it changes, by name.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct RoutineTouches {
    pub(super) parts: Vec<ir::SessionPart>,
    /// The parts of the namespace not known inside its run beyond `parts`,
    /// which what it leaves its caller does not say: a run with its owner's
    /// rights, or in a session of its own, and what it calls, run in a
    /// namespace not the caller's.
    pub(super) inside: Vec<ir::SessionPart>,
    pub(super) user: Option<UserChange>,
    /// It may set the path for the session: a plain `SET` of it, or one
    /// whose scope is not known, which a routine's `SET search_path`
    /// clause does not undo at its return.
    pub(super) session_path: bool,
    /// It sets the session's role (Snowflake `USE ROLE`).
    pub(super) role: bool,
    pub(super) session: std::collections::BTreeSet<VarId>,
    pub(super) rules: std::collections::BTreeSet<IdentKey>,
    pub(super) principals: std::collections::BTreeSet<PrincipalId>,
    pub(super) tables: std::collections::BTreeSet<IdentKey>,
    /// What a body it puts in force that the paths cannot hold apart may
    /// change.
    pub(super) in_force: Unkeyed,
    /// The calls it makes that no routine of its script answers: read
    /// where a script holding it, such as one running the SQL text that
    /// defines it, answers them.
    pub(super) calls_out: std::collections::BTreeSet<RunnableCall>,
    /// The routines it may define, each by its identity as written, its
    /// place among the routines, and whether it replaces one standing.
    pub(super) defines: std::collections::BTreeSet<(RoutineKey, RoutinePlace, Replaces)>,
    /// The own names of the routines it may drop.
    pub(super) drops: std::collections::BTreeSet<IdentKey>,
    /// The routines it may move, by their own names, and where to.
    pub(super) renames: std::collections::BTreeSet<(IdentKey, RenamedTo)>,
    /// The own names of the routines whose rights it may change.
    pub(super) rights_changed: std::collections::BTreeSet<IdentKey>,
    /// The statements of its body that change a body that runs with no
    /// call (a definition, a new body, a start, a drop, a stop, a rename),
    /// by their steps and where they start.
    pub(super) bodies: std::collections::BTreeSet<(usize, u32)>,
    /// What those may put in force, as a body the paths cannot hold apart:
    /// read so where their statements are another fold's.
    pub(super) bodies_unkeyed: Unkeyed,
    /// The statements of its body that move or end the triggers and rules
    /// of a table (a table renamed or dropped, a schema or database
    /// changed), link tables or enable or disable a table's triggers, by
    /// their steps and where they start.
    pub(super) hooks: std::collections::BTreeSet<(usize, u32)>,
    /// The writes into tables it makes, each as written: a trigger or a
    /// rule on one runs where it does.
    pub(super) writes: std::collections::BTreeSet<TouchWrite>,
    /// The bodies that run with no call it puts in force by statements of
    /// another fold's ([`CarriedBody`]), each with where its statement
    /// starts.
    pub(super) carried_bodies: Vec<CarriedBody>,
}

/// A body that runs with no call a statement of another fold's puts in
/// force, as that statement changes it: named as written, with the
/// function its name binds, and the routines it runs by their places.
#[derive(Debug, Clone)]
pub(super) enum CarriedBody {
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
    /// named as written ([`StepObjects::hooks_part`]).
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
                    BodyChangeKind::Drop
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

    /// The routines it runs, by their places.
    fn runs(&self) -> &[RoutinePlace] {
        match self {
            CarriedBody::Named {
                change: BodyChangeKind::Define { runs, .. } | BodyChangeKind::Rebody { runs },
                ..
            } => runs,
            CarriedBody::Named {
                change:
                    BodyChangeKind::Drop
                    | BodyChangeKind::Stop
                    | BodyChangeKind::Start
                    | BodyChangeKind::Rename { .. },
                ..
            }
            | CarriedBody::StartAll(_)
            | CarriedBody::Hooks { .. } => &[],
        }
    }

    /// What `step`, a statement of a fold, does to the bodies that run with no call (its bound function as it
    /// names it) and to the triggers, rules and links of tables; `surely`
    /// where no block of its routine's body may skip it.
    fn of_step(step: &StatementStep, surely: bool) -> Vec<CarriedBody> {
        let function = step.bound_function.as_ref().map(|bound| bound.name.clone());
        let mut out: Vec<CarriedBody> = step
            .bodies()
            .iter()
            .filter_map(|change| match change {
                BodyChange::Named(written, change) => Some(CarriedBody::Named {
                    written: written.clone(),
                    change: change.clone(),
                    function: function.clone(),
                    surely,
                }),
                BodyChange::StartAll(kind) => Some(CarriedBody::StartAll(*kind)),
                BodyChange::Unkeyed(_) | BodyChange::InText { .. } => None,
            })
            .collect();
        if let Some(objects) = step.objects().filter(|objects| objects.moves_hooks()) {
            out.push(CarriedBody::Hooks {
                objects: std::sync::Arc::new(objects.hooks_part()),
                surely,
            });
        }
        out
    }
}

/// How the variables and principals one fold names are read in another
/// fold's keys ([`RoutineTouches::rekeyed`]).
pub(super) trait KeysInto {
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
pub(super) enum Leaves {
    All,
    Objects,
}

/// What a run of the routine `stmt` creates leaves its caller: its objects
/// alone for a procedure that runs with its owner's rights where the
/// dialect says such a procedure changes none of its caller's session.
pub(super) fn run_leaves(stmt: &ast::AstStmt, dialect: &dyn dialect::Dialect) -> Leaves {
    rights_leaves(driver::procedure_rights(stmt), dialect)
}

/// What a run that leaves its caller `a` on one path and `b` on another
/// may leave it.
pub(super) fn weaker_rights(a: Leaves, b: Leaves) -> Leaves {
    match (a, b) {
        (Leaves::Objects, Leaves::Objects) => Leaves::Objects,
        (Leaves::All, Leaves::All | Leaves::Objects) | (Leaves::Objects, Leaves::All) => {
            Leaves::All
        }
    }
}

/// What a run of a routine with the rights `rights` (`None` for no
/// procedure's) leaves its caller in `dialect`.
pub(super) fn rights_leaves(
    rights: Option<driver::Rights>,
    dialect: &dyn dialect::Dialect,
) -> Leaves {
    use driver::Rights;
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
    /// defined, always; the namespace and the user, as `kept` keeps them
    /// ([`PathContext::forget_touched`] applies the same to a state).
    pub(super) fn past(&self, kept: dialect::SessionChangesKept) -> Self {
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
    pub(super) fn left(&self, leaves: Leaves) -> Self {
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
    pub(super) fn rekeyed(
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

    /// `step`, a statement of the body at `at` (its step, where it
    /// starts), read in; `scheduled` where the dialect's scheduled bodies
    /// run.
    pub(super) fn read(
        &mut self,
        step: &StatementStep,
        at: (usize, u32),
        keys: &StaticKeys,
        scheduled: dialect::ScheduledBodies,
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
                .map(|assigned| assigned.variable)
                .filter(|id| {
                    keys.variables
                        .key(id.0)
                        .is_some_and(|(scope, _)| *scope == VariableScope::Session)
                }),
        );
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
                    BodyChangeKind::Drop | BodyChangeKind::Stop | BodyChangeKind::Rename { .. },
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
            Some(RoutineChange::Drop(dropped)) => {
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
                PropertyChangeKind::Rename { to } => {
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

    /// What of these changes, to the namespace, the role, the user, the
    /// session variables and the objects named, `other` cannot change.
    pub(super) fn beyond(&self, other: &Self) -> Self {
        Self {
            parts: self
                .parts
                .iter()
                .filter(|part| !other.parts.contains(part))
                .copied()
                .collect(),
            user: match other.user {
                Some(_) => None,
                None => self.user,
            },
            role: self.role && !other.role,
            session: self.session.difference(&other.session).copied().collect(),
            rules: self.rules.difference(&other.rules).cloned().collect(),
            principals: self
                .principals
                .difference(&other.principals)
                .copied()
                .collect(),
            tables: self.tables.difference(&other.tables).cloned().collect(),
            ..Self::default()
        }
    }

    /// What of these changes, as [`Self::beyond`] reads them, `other` may
    /// change too.
    pub(super) fn shared(&self, other: &Self) -> Self {
        let beyond = self.beyond(other);
        Self {
            parts: self
                .parts
                .iter()
                .filter(|part| !beyond.parts.contains(part))
                .copied()
                .collect(),
            user: match beyond.user {
                Some(_) => None,
                None => self.user,
            },
            role: self.role && !beyond.role,
            session: self.session.difference(&beyond.session).copied().collect(),
            rules: self.rules.difference(&beyond.rules).cloned().collect(),
            principals: self
                .principals
                .difference(&beyond.principals)
                .copied()
                .collect(),
            tables: self.tables.difference(&beyond.tables).cloned().collect(),
            ..Self::default()
        }
    }

    /// `other` read in; whether that added anything.
    pub(super) fn absorb(&mut self, other: &Self) -> bool {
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
pub(crate) struct ScriptTouches {
    /// By the routine's place ([`PlaceLayout`]).
    routines: Vec<RoutineTouches>,
    /// Where each routine SQL text the script runs defines is defined, in
    /// the order of their places.
    pub(super) origins: Vec<TextOrigin>,
    /// What each routine's run leaves its caller by its definition's
    /// rights, by its place ([`PlaceLayout`]); `routines` holds what each
    /// may change inside its run.
    leaves: Vec<Leaves>,
    layout: PlaceLayout,
    /// The routines the bodies of each kind and name the script defines
    /// run: what a statement running one now runs.
    bodies_named: std::collections::BTreeMap<(BodyKind, IdentKey), Vec<RoutinePlace>>,
}

/// How many routines of each place a script's touches hold, in the order
/// they are held: the script's, then the text's, then those carried.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PlaceLayout {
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
        own: Vec<RoutineTouches>,
        edges: &[Vec<(usize, Leaves)>],
        text_edges: &[Vec<(usize, Option<dialect::SessionChangesKept>)>],
        leaves: &[Leaves],
        defined: Vec<Leaves>,
    ) -> Self {
        let leaves_of = |routine: usize| leaves.get(routine).copied().unwrap_or(Leaves::All);
        // What each may change inside its run; what of it its run leaves
        // a caller is the rights' in force there.
        let mut routines = own;
        // Each pass adds at least one key or ends: the keys are finite.
        loop {
            let mut grew = false;
            for routine in 0..routines.len() {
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
                if let Some(touches) = routines.get_mut(routine) {
                    grew |= touches.absorb(&added);
                }
            }
            if !grew {
                break;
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

    /// The routines a statement that runs the body of `kind` named `name`
    /// now (`EXECUTE TASK`) runs.
    pub(super) fn bodies_named(&self, kind: BodyKind, name: &IdentKey) -> &[RoutinePlace] {
        self.bodies_named
            .get(&(kind, name.clone()))
            .map_or(&[][..], Vec::as_slice)
    }

    /// What the routine at `place` may change inside its run.
    pub(super) fn of(&self, place: RoutinePlace) -> Option<&RoutineTouches> {
        self.routines.get(self.layout.index(place)?)
    }

    /// What the routine at `place` leaves its callers by its definition's
    /// rights.
    pub(super) fn defined_leaves(&self, place: RoutinePlace) -> Leaves {
        self.layout
            .index(place)
            .and_then(|index| self.leaves.get(index))
            .copied()
            .unwrap_or(Leaves::All)
    }

    /// What the routine at `routine` leaves its callers where the paths
    /// hold `live`: as its rights in force there say; its definition's
    /// where no path is given.
    pub(super) fn rights_of(&self, live: Option<&PathContext>, routine: RoutinePlace) -> Leaves {
        match live.and_then(|live| live.rights.get(&routine)) {
            Some(rights) => *rights,
            None => self.defined_leaves(routine),
        }
    }

    /// What a run of the routine at `routine` that starts where the paths
    /// hold `before` may change: inside it, and of that what its rights in
    /// force there let past it.
    pub(super) fn run_of(
        &self,
        before: Option<&PathContext>,
        routine: RoutinePlace,
    ) -> Option<std::borrow::Cow<'_, RoutineTouches>> {
        let touches = self.of(routine)?;
        Some(match self.rights_of(before, routine) {
            Leaves::All => std::borrow::Cow::Borrowed(touches),
            Leaves::Objects => std::borrow::Cow::Owned(touches.left(Leaves::Objects)),
        })
    }

    /// The place, of the text's places `among`, of the routine SQL text
    /// defines at `place` among the routines of the text's fold, whose keys
    /// are `keys`.
    pub(super) fn text_place(
        &self,
        among: std::ops::Range<usize>,
        keys: &std::sync::Arc<StaticKeys>,
        place: RoutinePlace,
    ) -> Option<RoutinePlace> {
        let own = place.script()?;
        among
            .into_iter()
            .find(|at| {
                self.origins.get(*at).is_some_and(|origin| {
                    std::sync::Arc::ptr_eq(&origin.keys, keys) && origin.place == own
                })
            })
            .map(RoutinePlace::Text)
    }
}

/// The routines in force where a script ends, carried to the start of the
/// script run after it ([`ScriptContextFold::routines_left`]), with the
/// triggers and rules in force there and the links of tables to others.
#[derive(Debug, Clone, Default)]
pub struct CarriedRoutines {
    /// Each routine, by its place among those carried.
    routines: Vec<CarriedRoutine>,
    /// The routines in force under each identity, by their places among
    /// those carried, and whether a path may hold none.
    in_force: Vec<(RoutineKey, Vec<usize>, bool)>,
    /// Each trigger and rule in force.
    hooks: Vec<CarriedHook>,
    /// The tables whose rows are rows of another.
    links: Vec<TableLink>,
}

/// A trigger or a rule in force where a script ends ([`CarriedRoutines`]):
/// its identity, where it is and what it runs at, the routines it runs and
/// the functions its name bound, by their places among those carried, and
/// whether it is enabled.
#[derive(Debug, Clone)]
struct CarriedHook {
    key: BodyKey,
    on: std::collections::BTreeSet<RuleKey>,
    runs_at: std::sync::Arc<RunsAt>,
    binding: Option<Vec<usize>>,
    routines: Vec<usize>,
    running: bool,
    /// Every path of the completed run holds it ([`HookIn::surely`]).
    surely: bool,
}

/// A routine carried to the start of a script ([`CarriedRoutines`]).
#[derive(Debug, Clone)]
struct CarriedRoutine {
    /// The own names it is in force under.
    names: std::collections::BTreeSet<IdentKey>,
    /// What it may change where it runs, in the keys `keys` are.
    touches: RoutineTouches,
    keys: std::sync::Arc<StaticKeys>,
    /// What its run leaves its caller by its rights where the script ended.
    leaves: Leaves,
    /// Where the script that left it held it.
    from: RoutinePlace,
    /// Its parameters, in order, where its definition is read.
    parameters: Option<Vec<StepParameter>>,
    /// What its body does to the transaction, as the script that left it
    /// read it; `None` where it read none.
    effect: Option<crate::driver::BodyEffect>,
}

/// A routine carried to the start of a script, read into its keys
/// ([`CarriedRoutines::read_into`]).
pub(super) struct CarriedIn {
    pub(super) names: std::collections::BTreeSet<IdentKey>,
    pub(super) touches: RoutineTouches,
    pub(super) leaves: Leaves,
}

impl CarriedRoutines {
    /// The routines `left`, the state a script whose touches are `touches`
    /// in the keys `keys` ends in, holds in force, each with the parameters
    /// `parameters` gives its place and the bodies that run with no call
    /// its run puts in force by the script's statements, `steps`
    /// ([`CarriedBody`]), the routines those run carried with it.
    pub(super) fn left_by(
        left: &PathContext,
        touches: &ScriptTouches,
        keys: &std::sync::Arc<StaticKeys>,
        bodies: Option<&Interned<BodyKey>>,
        parameters: &dyn Fn(RoutinePlace) -> Option<Vec<StepParameter>>,
        steps: &[StatementStep],
        under_branch: &dyn Fn(usize) -> bool,
        effect_of: &dyn Fn(RoutinePlace) -> Option<crate::driver::BodyEffect>,
    ) -> Self {
        let mut carried = Self::default();
        let mut index: std::collections::BTreeMap<RoutinePlace, usize> =
            std::collections::BTreeMap::new();
        let mut place_of = |place: RoutinePlace, name: Option<&IdentKey>, carried: &mut Self| {
            let at = match index.get(&place) {
                Some(at) => *at,
                None => {
                    let own = touches.of(place)?.clone();
                    carried.routines.push(CarriedRoutine {
                        names: std::collections::BTreeSet::new(),
                        touches: own,
                        keys: std::sync::Arc::clone(keys),
                        leaves: touches.rights_of(Some(left), place),
                        from: place,
                        parameters: parameters(place),
                        effect: effect_of(place),
                    });
                    let at = carried.routines.len() - 1;
                    index.insert(place, at);
                    at
                }
            };
            if let (Some(name), Some(routine)) = (name, carried.routines.get_mut(at)) {
                routine.names.insert(name.clone());
            }
            Some(at)
        };
        for (key, entry) in left.routines.iter() {
            let places: Vec<usize> = entry
                .routines
                .iter()
                .filter_map(|place| place_of(*place, Some(&key.name.name), &mut carried))
                .collect();
            // A place with no touches is not carried: the key may then
            // hold none.
            let dropped = places.len() < entry.routines.len();
            carried
                .in_force
                .push((key.clone(), places, entry.absent || dropped));
        }
        // Each trigger and rule in force, the routines it runs carried
        // with it; one whose routine is not carried runs none of it.
        for (id, hook) in left.hooks.iter() {
            let Some(key) = bodies.and_then(|bodies| bodies.key(id.0)) else {
                continue;
            };
            let (routines, running) = match (left.running.get(id), left.stopped.get(id)) {
                (Some(routines), _) => (routines, true),
                (None, Some(routines)) => (routines, false),
                (None, None) => continue,
            };
            let routines = routines
                .iter()
                .filter_map(|place| place_of(*place, None, &mut carried))
                .collect();
            let binding = hook.binding.as_ref().map(|binding| {
                binding
                    .objects
                    .iter()
                    .filter_map(|place| place_of(*place, None, &mut carried))
                    .collect()
            });
            carried.hooks.push(CarriedHook {
                key: key.clone(),
                on: hook.on.clone(),
                runs_at: std::sync::Arc::clone(&hook.runs_at),
                binding,
                routines,
                running,
                surely: hook.surely,
            });
        }
        // The bodies each carried routine puts in force, as its statements
        // name them, the routines they run carried in turn.
        let mut next = 0;
        while let Some(routine) = carried.routines.get(next) {
            let mut put: Vec<CarriedBody> = routine.touches.carried_bodies.clone();
            for (at, _) in routine.touches.bodies.union(&routine.touches.hooks) {
                let surely = !under_branch(*at);
                let read = steps
                    .get(*at)
                    .map(|step| CarriedBody::of_step(step, surely));
                for body in read.unwrap_or_default() {
                    if !put.contains(&body) {
                        put.push(body);
                    }
                }
            }
            for body in &put {
                for place in body.runs() {
                    place_of(*place, None, &mut carried);
                }
            }
            if let Some(routine) = carried.routines.get_mut(next) {
                routine.touches.carried_bodies = put;
            }
            next += 1;
        }
        carried.links = left.links.iter().cloned().collect();
        carried
    }

    /// What the body of the routine carried at `at` does to the
    /// transaction, as the script that left it read it.
    pub(super) fn effect(&self, at: usize) -> Option<crate::driver::BodyEffect> {
        self.routines.get(at)?.effect
    }

    /// Whether a routine carried puts a body that runs with no call in
    /// force.
    pub(super) fn puts_bodies(&self) -> bool {
        self.routines.iter().any(|routine| {
            routine.touches.carried_bodies.iter().any(|carried| match carried {
                CarriedBody::Named {
                    change:
                        BodyChangeKind::Define { .. } | BodyChangeKind::Rebody { .. } | BodyChangeKind::Start,
                    ..
                }
                | CarriedBody::StartAll(_) => true,
                CarriedBody::Named {
                    change:
                        BodyChangeKind::Drop | BodyChangeKind::Stop | BodyChangeKind::Rename { .. },
                    ..
                }
                | CarriedBody::Hooks { .. } => false,
            })
        })
    }

    /// `entry`, the state a script starts in, with the triggers and rules
    /// carried in force, each under the id `keys` gives its identity, and
    /// the links of tables carried.
    pub(super) fn put_hooks(&self, entry: &mut PathContext, keys: &mut PathKeys) {
        for hook in &self.hooks {
            let Some(id) = keys.bodies.intern(hook.key.clone()) else {
                continue;
            };
            let id = BodyId(id);
            let carried = |places: &[usize]| -> Routines {
                places.iter().copied().map(RoutinePlace::Carried).collect()
            };
            entry.hooks.insert(
                id,
                HookIn {
                    on: hook.on.clone(),
                    runs_at: std::sync::Arc::clone(&hook.runs_at),
                    binding: hook.binding.as_ref().map(|objects| {
                        std::sync::Arc::new(FunctionBinding {
                            objects: objects.iter().copied().map(RoutinePlace::Carried).collect(),
                        })
                    }),
                    surely: hook.surely,
                    // Its order among another file's triggers is not carried:
                    // it runs in either order with them.
                    follows: im::OrdSet::new(),
                },
            );
            match hook.running {
                true => entry.running.insert(id, carried(&hook.routines)),
                false => entry.stopped.insert(id, carried(&hook.routines)),
            };
        }
        for link in &self.links {
            entry.links.insert(link.clone());
        }
    }

    /// Each routine carried, its touches read into `into`.
    pub(super) fn read_into(&self, into: &mut StaticKeys) -> Vec<CarriedIn> {
        let carried_at = |from: RoutinePlace| {
            self.routines
                .iter()
                .position(|routine| routine.from == from)
                .map(RoutinePlace::Carried)
        };
        self.routines
            .iter()
            .map(|routine| CarriedIn {
                names: routine.names.clone(),
                touches: routine.touches.rekeyed(&routine.keys, into, carried_at),
                leaves: routine.leaves,
            })
            .collect()
    }

    /// The routines in force under each identity, by their places.
    pub(super) fn in_force(&self) -> im::OrdMap<RoutineKey, InForce> {
        self.in_force
            .iter()
            .map(|(key, places, absent)| {
                let routines = places.iter().copied().map(RoutinePlace::Carried).collect();
                (
                    key.clone(),
                    InForce {
                        routines,
                        absent: *absent,
                        replaced: std::iter::empty().collect(),
                    },
                )
            })
            .collect()
    }

    /// The own names the routine carried at `at` is in force under.
    pub(super) fn names(&self, at: usize) -> Option<&std::collections::BTreeSet<IdentKey>> {
        Some(&self.routines.get(at)?.names)
    }

    /// The parameters, in order, of the routine carried at `at`, where its
    /// definition is read.
    pub(super) fn parameters(&self, at: usize) -> Option<&[StepParameter]> {
        self.routines.get(at)?.parameters.as_deref()
    }

    /// Where the script that left each held it, in the order of their
    /// places.
    pub(crate) fn places(&self) -> Vec<RoutinePlace> {
        self.routines.iter().map(|routine| routine.from).collect()
    }
}
